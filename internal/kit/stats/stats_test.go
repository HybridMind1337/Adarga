package stats_test

import (
	"errors"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/hybridmind1337/adarga/internal/kit/stats"
)

func TestExactMedianPercentileAndMAD(t *testing.T) {
	t.Parallel()

	input := []float64{10, 2, 38, 23, 38, 23, 21}
	orig := append([]float64(nil), input...)

	if got := stats.Median(input); got != 23 {
		t.Fatalf("Median = %v, want 23", got)
	}
	if got := stats.ExactMAD(input); got != 13 {
		t.Fatalf("ExactMAD = %v, want 13", got)
	}
	if got := stats.Percentile(input, 0); got != 2 {
		t.Fatalf("P0 = %v, want 2", got)
	}
	if got := stats.Percentile(input, 1); got != 38 {
		t.Fatalf("P100 = %v, want 38", got)
	}

	// Verify input slice was not mutated.
	for i := range input {
		if input[i] != orig[i] {
			t.Fatalf("input mutated at index %d", i)
		}
	}

	// Empty and non-finite inputs return 0 cleanly.
	if got := stats.Median([]float64{math.NaN(), math.Inf(1)}); got != 0 {
		t.Fatalf("non-finite median = %v, want 0", got)
	}
}

func TestP2SmallSampleBehaviorBelowFive(t *testing.T) {
	t.Parallel()

	est, err := stats.NewP2(0.5)
	if err != nil {
		t.Fatalf("NewP2 failed: %v", err)
	}

	if est.Count() != 0 || est.Value() != 0 {
		t.Fatalf("count=0: got (%d, %v), want (0, 0)", est.Count(), est.Value())
	}

	// Feed 1..4 samples in unsorted order and verify exact interpolated median at each step.
	inputs := []float64{40, 10, 30, 20, 50}
	wantByCount := []float64{40, 25, 30, 25, 30}

	for i, x := range inputs {
		est.Add(x)
		got := est.Value()
		if got != wantByCount[i] {
			t.Fatalf("after %d sample(s) (added %v): got %v, want %v", i+1, x, got, wantByCount[i])
		}
	}

	// Verify StreamingMAD also produces finite non-negative estimates for 0..4 samples.
	sm := stats.NewStreamingMAD()
	if sm.Median() != 0 || sm.MAD() != 0 {
		t.Fatalf("empty StreamingMAD got (%v, %v), want (0, 0)", sm.Median(), sm.MAD())
	}
	for i, x := range inputs[:4] {
		sm.Add(x)
		if math.IsNaN(sm.Median()) || math.IsNaN(sm.MAD()) || sm.MAD() < 0 {
			t.Fatalf("step %d invalid StreamingMAD: median=%v mad=%v", i+1, sm.Median(), sm.MAD())
		}
	}
}

func TestP2QuantileAccuracy(t *testing.T) {
	t.Parallel()

	if _, err := stats.NewP2(0); !errors.Is(err, stats.ErrInvalidQuantile) {
		t.Fatalf("got %v, want ErrInvalidQuantile", err)
	}
	if _, err := stats.NewP2(1); !errors.Is(err, stats.ErrInvalidQuantile) {
		t.Fatalf("got %v, want ErrInvalidQuantile", err)
	}

	rng := rand.New(rand.NewPCG(1337, 42))
	samples := make([]float64, 5000)
	for i := range samples {
		// Synthetic positive traffic-like distribution (normal around 1000, std 120).
		samples[i] = 1000 + rng.NormFloat64()*120
	}

	for _, tc := range []struct {
		name      string
		p         float64
		tolerance float64
	}{
		{name: "p50", p: 0.50, tolerance: 0.02},
		{name: "p95", p: 0.95, tolerance: 0.03},
		{name: "p99", p: 0.99, tolerance: 0.05},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			est, err := stats.NewP2(tc.p)
			if err != nil {
				t.Fatalf("NewP2 failed: %v", err)
			}
			for _, x := range samples {
				est.Add(x)
			}

			exact := stats.Percentile(samples, tc.p)
			got := est.Value()
			relErr := math.Abs(got-exact) / math.Abs(exact)
			if relErr > tc.tolerance {
				t.Fatalf("%s relative error %.4f > %.4f (got=%.2f exact=%.2f)", tc.name, relErr, tc.tolerance, got, exact)
			}

			// Verify serialization round-trip preserves exact state.
			restored, err := stats.P2FromState(est.State())
			if err != nil {
				t.Fatalf("P2FromState failed: %v", err)
			}
			if restored.Value() != got || restored.Count() != uint64(len(samples)) {
				t.Fatalf("round-trip mismatch: got=(%.4f,%d) want=(%.4f,%d)", restored.Value(), restored.Count(), got, len(samples))
			}
		})
	}
}

// TestStreamingMADAccuracyVsExact validates the streaming P² MAD approximation
// against ExactMAD across synthetic distributions (normal, exponential, outlier spikes).
func TestStreamingMADAccuracyVsExact(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		generate     func(rng *rand.Rand, n int) []float64
		maxRelErrMed float64
		maxRelErrMAD float64
	}{
		{
			name: "gaussian_baseline",
			generate: func(rng *rand.Rand, n int) []float64 {
				out := make([]float64, n)
				for i := range out {
					out[i] = 500 + rng.NormFloat64()*50
				}
				return out
			},
			maxRelErrMed: 0.02,
			maxRelErrMAD: 0.10,
		},
		{
			name: "exponential_skewed_traffic",
			generate: func(rng *rand.Rand, n int) []float64 {
				out := make([]float64, n)
				for i := range out {
					out[i] = rng.ExpFloat64() * 200
				}
				return out
			},
			maxRelErrMed: 0.05,
			maxRelErrMAD: 0.12,
		},
		{
			name: "gaussian_with_5pct_attack_spikes",
			generate: func(rng *rand.Rand, n int) []float64 {
				out := make([]float64, n)
				for i := range out {
					if rng.Float64() < 0.05 {
						out[i] = 50_000 + rng.Float64()*10_000
						continue
					}
					out[i] = 400 + rng.NormFloat64()*40
				}
				return out
			},
			maxRelErrMed: 0.03,
			maxRelErrMAD: 0.15,
		},
	}

	for idx, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rng := rand.New(rand.NewPCG(uint64(100+idx), uint64(900+idx)))
			samples := tc.generate(rng, 4000)

			sm := stats.NewStreamingMAD()
			for _, x := range samples {
				sm.Add(x)
			}

			exactMed := stats.Median(samples)
			exactMAD := stats.ExactMAD(samples)

			relMed := math.Abs(sm.Median()-exactMed) / math.Abs(exactMed)
			relMAD := math.Abs(sm.MAD()-exactMAD) / math.Abs(exactMAD)

			if relMed > tc.maxRelErrMed {
				t.Fatalf("median rel error %.4f > %.4f (got=%.2f exact=%.2f)", relMed, tc.maxRelErrMed, sm.Median(), exactMed)
			}
			if relMAD > tc.maxRelErrMAD {
				t.Fatalf("MAD rel error %.4f > %.4f (got=%.2f exact=%.2f)", relMAD, tc.maxRelErrMAD, sm.MAD(), exactMAD)
			}

			restored, err := stats.StreamingMADFromState(sm.State())
			if err != nil {
				t.Fatalf("StreamingMADFromState failed: %v", err)
			}
			if restored.Median() != sm.Median() || restored.MAD() != sm.MAD() {
				t.Fatalf("state restore mismatch")
			}
		})
	}
}

func TestEWMA(t *testing.T) {
	t.Parallel()

	if _, err := stats.NewEWMA(0); !errors.Is(err, stats.ErrInvalidAlpha) {
		t.Fatalf("got %v, want ErrInvalidAlpha", err)
	}
	if _, err := stats.NewEWMA(1.5); !errors.Is(err, stats.ErrInvalidAlpha) {
		t.Fatalf("got %v, want ErrInvalidAlpha", err)
	}

	e, err := stats.NewEWMA(0.5)
	if err != nil {
		t.Fatalf("NewEWMA failed: %v", err)
	}

	e.Add(10)
	if e.Value() != 10 {
		t.Fatalf("first value = %v, want 10", e.Value())
	}
	e.Add(20)
	if e.Value() != 15 {
		t.Fatalf("second value = %v, want 15", e.Value())
	}
	e.Add(math.NaN())
	if e.Count() != 2 || e.Value() != 15 {
		t.Fatalf("NaN must be ignored: count=%d val=%v", e.Count(), e.Value())
	}

	restored, err := stats.EWMAFromState(e.State())
	if err != nil {
		t.Fatalf("EWMAFromState failed: %v", err)
	}
	if restored.Value() != e.Value() || restored.Count() != e.Count() {
		t.Fatalf("EWMA restore mismatch")
	}
}
