// Package stats provides zero-dependency robust statistical primitives for
// baseline learning: P² streaming quantiles, approximate and exact MAD, median,
// percentiles, and EWMA.
package stats

import (
	"errors"
	"math"
	"slices"
)

const (
	p2MarkerCount = 5
	p2MedianIndex = 2
	p2UpperIndex  = 3
	p2LastIndex   = 4
	p2HalfFactor  = 0.5
	p2QuadFactor  = 4.0
	p2BaseUpper   = 3.0
)

var (
	// ErrInvalidQuantile is returned when a quantile probability is not strictly inside (0, 1).
	ErrInvalidQuantile = errors.New("stats: quantile p must be in (0, 1)")
	// ErrInvalidAlpha is returned when an EWMA smoothing factor is not in (0, 1].
	ErrInvalidAlpha = errors.New("stats: alpha must be in (0, 1]")
)

// P2State is the serializable snapshot of a P2Quantile estimator for persistent storage.
type P2State struct {
	P     float64                `json:"p"`
	Count uint64                 `json:"count"`
	Q     [p2MarkerCount]float64 `json:"q"`
	N     [p2MarkerCount]int64   `json:"n"`
	NP    [p2MarkerCount]float64 `json:"np"`
	DN    [p2MarkerCount]float64 `json:"dn"`
}

// P2Quantile estimates a target quantile p in (0, 1) in O(1) memory and O(1)
// time per observation using the Jain & Chlamtac (1985) piecewise-parabolic algorithm.
type P2Quantile struct {
	state P2State
}

// NewP2 creates a new P² streaming quantile estimator for probability p in (0, 1).
func NewP2(p float64) (*P2Quantile, error) {
	if p <= 0 || p >= 1 || math.IsNaN(p) {
		return nil, ErrInvalidQuantile
	}

	return newP2Valid(p), nil
}

func newP2Valid(p float64) *P2Quantile {
	return &P2Quantile{
		state: P2State{
			P: p,
			NP: [p2MarkerCount]float64{
				1,
				1 + 2*p,
				1 + p2QuadFactor*p,
				p2BaseUpper + 2*p,
				p2MarkerCount,
			},
			DN: [p2MarkerCount]float64{
				0,
				p * p2HalfFactor,
				p,
				(1 + p) * p2HalfFactor,
				1,
			},
		},
	}
}

// P2FromState restores a P2Quantile from a previously persisted P2State.
func P2FromState(st P2State) (*P2Quantile, error) {
	if st.P <= 0 || st.P >= 1 || math.IsNaN(st.P) {
		return nil, ErrInvalidQuantile
	}

	return &P2Quantile{state: st}, nil
}

// Add incorporates a finite observation x into the streaming quantile estimate.
// Non-finite values (NaN, Inf) are ignored to protect baseline integrity.
func (e *P2Quantile) Add(x float64) {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return
	}

	if e.state.Count < p2MarkerCount {
		e.state.Q[e.state.Count] = x
		e.state.Count++
		if e.state.Count == p2MarkerCount {
			slices.Sort(e.state.Q[:])
			for i := range p2MarkerCount {
				e.state.N[i] = int64(i + 1)
			}
		}
		return
	}

	cell := e.locateCell(x)
	for i := cell + 1; i < p2MarkerCount; i++ {
		e.state.N[i]++
	}
	for i := range p2MarkerCount {
		e.state.NP[i] += e.state.DN[i]
	}

	e.adjustMarkers()
	e.state.Count++
}

// Value returns the current estimated quantile.
//
// Small-sample behavior (Count < 5):
//   - Count == 0: returns 0.
//   - 1 <= Count <= 4: returns the exact linearly interpolated Percentile(buf, p)
//     over the buffered initial samples without altering the internal marker buffer.
//   - Count >= 5: returns the P² middle marker q[2] in O(1) time and zero allocations.
func (e *P2Quantile) Value() float64 {
	if e.state.Count == 0 {
		return 0
	}
	if e.state.Count < p2MarkerCount {
		buf := make([]float64, e.state.Count)
		copy(buf, e.state.Q[:e.state.Count])
		return Percentile(buf, e.state.P)
	}

	return e.state.Q[p2MedianIndex]
}

// Count returns the total number of finite observations processed.
func (e *P2Quantile) Count() uint64 {
	return e.state.Count
}

// State returns a value copy of the estimator state for persistence.
func (e *P2Quantile) State() P2State {
	return e.state
}

func (e *P2Quantile) locateCell(x float64) int {
	switch {
	case x < e.state.Q[0]:
		e.state.Q[0] = x
		return 0
	case x >= e.state.Q[p2LastIndex]:
		e.state.Q[p2LastIndex] = x
		return p2UpperIndex
	}

	for i := range p2LastIndex {
		if x >= e.state.Q[i] && x < e.state.Q[i+1] {
			return i
		}
	}

	return p2UpperIndex
}

func (e *P2Quantile) adjustMarkers() {
	for i := 1; i <= p2UpperIndex; i++ {
		diff := e.state.NP[i] - float64(e.state.N[i])
		canStepUp := diff >= 1 && e.state.N[i+1]-e.state.N[i] > 1
		canStepDown := diff <= -1 && e.state.N[i-1]-e.state.N[i] < -1
		if !canStepUp && !canStepDown {
			continue
		}

		sign := int64(1)
		if diff < 0 {
			sign = -1
		}

		candidate := e.parabolic(i, sign)
		if e.state.Q[i-1] < candidate && candidate < e.state.Q[i+1] {
			e.state.Q[i] = candidate
		} else {
			e.state.Q[i] = e.linear(i, sign)
		}
		e.state.N[i] += sign
	}
}

func (e *P2Quantile) parabolic(i int, d int64) float64 {
	df := float64(d)
	nPrev := float64(e.state.N[i-1])
	nCur := float64(e.state.N[i])
	nNext := float64(e.state.N[i+1])

	leftSlope := (e.state.Q[i+1] - e.state.Q[i]) / (nNext - nCur)
	rightSlope := (e.state.Q[i] - e.state.Q[i-1]) / (nCur - nPrev)

	term := (nCur-nPrev+df)*leftSlope + (nNext-nCur-df)*rightSlope
	return e.state.Q[i] + (df/(nNext-nPrev))*term
}

func (e *P2Quantile) linear(i int, d int64) float64 {
	neighbor := i + int(d)
	return e.state.Q[i] + float64(d)*(e.state.Q[neighbor]-e.state.Q[i])/float64(e.state.N[neighbor]-e.state.N[i])
}
