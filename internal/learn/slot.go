package learn

import (
	"fmt"
	"math"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/stats"
	"github.com/hybridmind1337/adarga/internal/metrics"
)

const (
	hoursPerDay     = 24
	hoursPerWeek    = 168
	quantileP95     = 0.95
	quantileP99     = 0.99
	maxSeriesStates = 4096
)

type seriesKey struct {
	serviceID string
	metric    metrics.MetricID
}

type slotState struct {
	MAD  stats.StreamingMADState `json:"mad"`
	P95  stats.P2State           `json:"p95"`
	P99  stats.P2State           `json:"p99"`
	EWMA stats.EWMAState         `json:"ewma"`
}

type statSlot struct {
	mad  *stats.StreamingMAD
	p95  *stats.P2Quantile
	p99  *stats.P2Quantile
	ewma *stats.EWMA
}

func newStatSlot() *statSlot {
	p95, _ := stats.NewP2(quantileP95)                   //nolint:errcheck // Constant 0.95 is guaranteed valid.
	p99, _ := stats.NewP2(quantileP99)                   //nolint:errcheck // Constant 0.99 is guaranteed valid.
	ewma, _ := stats.NewEWMA(defaults.BaselineEWMAAlpha) //nolint:errcheck // Constant alpha is guaranteed valid.
	return &statSlot{
		mad:  stats.NewStreamingMAD(),
		p95:  p95,
		p99:  p99,
		ewma: ewma,
	}
}

func slotFromState(st *slotState) (*statSlot, error) {
	mad, err := stats.StreamingMADFromState(st.MAD)
	if err != nil {
		return nil, fmt.Errorf("restore MAD state: %w", err)
	}
	p95, err := stats.P2FromState(st.P95)
	if err != nil {
		return nil, fmt.Errorf("restore p95 state: %w", err)
	}
	p99, err := stats.P2FromState(st.P99)
	if err != nil {
		return nil, fmt.Errorf("restore p99 state: %w", err)
	}
	ewma, err := stats.EWMAFromState(st.EWMA)
	if err != nil {
		return nil, fmt.Errorf("restore EWMA state: %w", err)
	}
	return &statSlot{mad: mad, p95: p95, p99: p99, ewma: ewma}, nil
}

func (s *statSlot) add(x float64) {
	s.mad.Add(x)
	s.p95.Add(x)
	s.p99.Add(x)
	s.ewma.Add(x)
}

func (s *statSlot) count() uint64 { return s.mad.Count() }

func (s *statSlot) confidence(minSamples uint64) float64 {
	if minSamples == 0 {
		return 1.0
	}
	return math.Min(float64(s.count())/float64(minSamples), 1.0)
}

func (s *statSlot) toBaseline(serviceID string, metric metrics.MetricID, tier BaselineTier, minSamples uint64) Baseline {
	return Baseline{
		ServiceID:  serviceID,
		Metric:     metric,
		Tier:       tier,
		Median:     s.mad.Median(),
		P95:        s.p95.Value(),
		P99:        s.p99.Value(),
		MAD:        s.mad.MAD(),
		EWMA:       s.ewma.Value(),
		Samples:    s.count(),
		Confidence: s.confidence(minSamples),
	}
}

func (s *statSlot) state() slotState {
	return slotState{
		MAD:  s.mad.State(),
		P95:  s.p95.State(),
		P99:  s.p99.State(),
		EWMA: s.ewma.State(),
	}
}

// metricSeries holds the 3-tier seasonal hierarchy (global -> 24 hourly -> 168 weekly)
// for a single (serviceID, metric) pair. Unused hourly/weekly pointers remain nil.
type metricSeries struct {
	global *statSlot
	hourly [hoursPerDay]*statSlot
	weekly [hoursPerWeek]*statSlot
}

type persistedSeries struct {
	ServiceID string            `json:"service_id"`
	Metric    metrics.MetricID  `json:"metric"`
	Global    slotState         `json:"global"`
	Hourly    map[int]slotState `json:"hourly,omitempty"`
	Weekly    map[int]slotState `json:"weekly,omitempty"`
}

func newMetricSeries() *metricSeries {
	return &metricSeries{global: newStatSlot()}
}

func (ms *metricSeries) add(value float64, at time.Time) {
	utc := at.UTC()
	hour := utc.Hour()
	weekHour := int(utc.Weekday())*hoursPerDay + hour

	ms.global.add(value)
	if ms.hourly[hour] == nil {
		ms.hourly[hour] = newStatSlot()
	}
	ms.hourly[hour].add(value)

	if ms.weekly[weekHour] == nil {
		ms.weekly[weekHour] = newStatSlot()
	}
	ms.weekly[weekHour].add(value)
}

// query returns the most granular tier whose Confidence meets BaselineConfidenceReady,
// falling back cleanly: weekly (168) -> hourly (24) -> global.
func (ms *metricSeries) query(serviceID string, metric metrics.MetricID, at time.Time) (Baseline, bool) {
	utc := at.UTC()
	hour := utc.Hour()
	weekHour := int(utc.Weekday())*hoursPerDay + hour

	if s := ms.weekly[weekHour]; s != nil && s.confidence(defaults.BaselineWeeklyMinSamples) >= defaults.BaselineConfidenceReady {
		return s.toBaseline(serviceID, metric, TierWeekly, defaults.BaselineWeeklyMinSamples), true
	}
	if s := ms.hourly[hour]; s != nil && s.confidence(defaults.BaselineHourlyMinSamples) >= defaults.BaselineConfidenceReady {
		return s.toBaseline(serviceID, metric, TierHourly, defaults.BaselineHourlyMinSamples), true
	}
	if ms.global.count() == 0 {
		return Baseline{}, false
	}
	return ms.global.toBaseline(serviceID, metric, TierGlobal, defaults.BaselineGlobalMinSamples), true
}

func (ms *metricSeries) serialize(key seriesKey) persistedSeries {
	ps := persistedSeries{
		ServiceID: key.serviceID,
		Metric:    key.metric,
		Global:    ms.global.state(),
		Hourly:    make(map[int]slotState),
		Weekly:    make(map[int]slotState),
	}
	for h, s := range ms.hourly {
		if s != nil && s.count() > 0 {
			ps.Hourly[h] = s.state()
		}
	}
	for wh, s := range &ms.weekly {
		if s != nil && s.count() > 0 {
			ps.Weekly[wh] = s.state()
		}
	}
	return ps
}

func seriesFromPersisted(ps *persistedSeries) (*metricSeries, error) {
	g, err := slotFromState(&ps.Global)
	if err != nil {
		return nil, err
	}
	ms := &metricSeries{global: g}
	for h := range ps.Hourly {
		if h >= 0 && h < hoursPerDay {
			st := ps.Hourly[h]
			slot, sErr := slotFromState(&st)
			if sErr != nil {
				return nil, sErr
			}
			ms.hourly[h] = slot
		}
	}
	for wh := range ps.Weekly {
		if wh >= 0 && wh < hoursPerWeek {
			st := ps.Weekly[wh]
			slot, sErr := slotFromState(&st)
			if sErr != nil {
				return nil, sErr
			}
			ms.weekly[wh] = slot
		}
	}
	return ms, nil
}
