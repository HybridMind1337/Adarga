package stats

import "math"

// EWMAState is the serializable snapshot of an EWMA estimator.
type EWMAState struct {
	Alpha       float64 `json:"alpha"`
	Value       float64 `json:"value"`
	Initialized bool    `json:"initialized"`
	Count       uint64  `json:"count"`
}

// EWMA computes an exponentially weighted moving average with smoothing factor alpha.
type EWMA struct {
	state EWMAState
}

// NewEWMA constructs an EWMA with smoothing factor alpha in (0, 1].
func NewEWMA(alpha float64) (*EWMA, error) {
	if alpha <= 0 || alpha > 1 || math.IsNaN(alpha) {
		return nil, ErrInvalidAlpha
	}

	return &EWMA{
		state: EWMAState{Alpha: alpha},
	}, nil
}

// EWMAFromState restores an EWMA from persisted state.
func EWMAFromState(st EWMAState) (*EWMA, error) {
	if st.Alpha <= 0 || st.Alpha > 1 || math.IsNaN(st.Alpha) {
		return nil, ErrInvalidAlpha
	}

	return &EWMA{state: st}, nil
}

// Add incorporates finite observation x into the moving average.
func (e *EWMA) Add(x float64) {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return
	}

	if !e.state.Initialized {
		e.state.Value = x
		e.state.Initialized = true
	} else {
		e.state.Value = e.state.Alpha*x + (1-e.state.Alpha)*e.state.Value
	}
	e.state.Count++
}

// Value returns the current exponentially weighted moving average.
func (e *EWMA) Value() float64 {
	return e.state.Value
}

// Count returns the number of finite observations processed.
func (e *EWMA) Count() uint64 {
	return e.state.Count
}

// State returns a value copy of the estimator state for persistence.
func (e *EWMA) State() EWMAState {
	return e.state
}
