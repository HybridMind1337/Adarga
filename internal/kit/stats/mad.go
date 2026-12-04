package stats

import (
	"math"
	"slices"
)

const medianProb = 0.5

// StreamingMADState is the serializable state of StreamingMAD.
type StreamingMADState struct {
	Median P2State `json:"median"`
	Dev    P2State `json:"dev"`
}

// StreamingMAD maintains a bounded O(1)-memory streaming approximation of the
// median and Median Absolute Deviation (MAD) using two P² estimators:
//   - median: P²(0.5) over raw observations x
//   - dev:    P²(0.5) over |x - currentMedian|
//
// Because currentMedian evolves online, dev is a documented streaming
// approximation of exact MAD (validated against ExactMAD in unit tests).
type StreamingMAD struct {
	median *P2Quantile
	dev    *P2Quantile
}

// NewStreamingMAD constructs an initialized StreamingMAD estimator.
func NewStreamingMAD() *StreamingMAD {
	return &StreamingMAD{
		median: newP2Valid(medianProb),
		dev:    newP2Valid(medianProb),
	}
}

// StreamingMADFromState restores a StreamingMAD from persisted state.
func StreamingMADFromState(st StreamingMADState) (*StreamingMAD, error) {
	med, err := P2FromState(st.Median)
	if err != nil {
		return nil, err
	}
	dev, err := P2FromState(st.Dev)
	if err != nil {
		return nil, err
	}

	return &StreamingMAD{median: med, dev: dev}, nil
}

// Add updates the streaming median and absolute-deviation estimates with x.
func (s *StreamingMAD) Add(x float64) {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return
	}

	s.median.Add(x)
	curMed := s.median.Value()
	s.dev.Add(math.Abs(x - curMed))
}

// Median returns the current streaming median estimate.
func (s *StreamingMAD) Median() float64 {
	return s.median.Value()
}

// MAD returns the current streaming approximate MAD estimate.
func (s *StreamingMAD) MAD() float64 {
	return s.dev.Value()
}

// Count returns the number of finite observations processed.
func (s *StreamingMAD) Count() uint64 {
	return s.median.Count()
}

// State returns a value copy of the estimator state for persistence.
func (s *StreamingMAD) State() StreamingMADState {
	return StreamingMADState{
		Median: s.median.State(),
		Dev:    s.dev.State(),
	}
}

// Median returns the exact sample median of values without mutating the input slice.
func Median(values []float64) float64 {
	return Percentile(values, medianProb)
}

// Percentile returns the exact linearly interpolated p-th quantile (p in [0, 1])
// of finite elements in values without mutating the input slice.
func Percentile(values []float64, p float64) float64 {
	clean := filterFinite(values)
	if len(clean) == 0 {
		return 0
	}

	slices.Sort(clean)
	if p <= 0 {
		return clean[0]
	}
	if p >= 1 {
		return clean[len(clean)-1]
	}

	pos := p * float64(len(clean)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return clean[lo]
	}

	frac := pos - float64(lo)
	return clean[lo]*(1-frac) + clean[hi]*frac
}

// ExactMAD returns the exact Median Absolute Deviation median(|x_i - median(x)|)
// over finite elements in values without mutating the input slice.
func ExactMAD(values []float64) float64 {
	clean := filterFinite(values)
	if len(clean) == 0 {
		return 0
	}

	med := Median(clean)
	devs := make([]float64, len(clean))
	for i, v := range clean {
		devs[i] = math.Abs(v - med)
	}

	return Median(devs)
}

func filterFinite(values []float64) []float64 {
	out := make([]float64, 0, len(values))
	for _, v := range values {
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			out = append(out, v)
		}
	}

	return out
}
