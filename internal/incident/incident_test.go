package incident_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/incident"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestIncidentLifecycleTransitions(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	inc := incident.New("inc-1", detect.Finding{
		Detector:  "udp_flood",
		Category:  detect.CategoryUDPFlood,
		Severity:  detect.SeverityCritical,
		ServiceID: "udp:27015",
		DstPort:   27015,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Evidence:  detect.Evidence{Summary: "spike detected"},
	}, t0, 16)

	if inc.State != incident.StateOpen {
		t.Fatalf("initial state = %v, want open", inc.State)
	}
	// open -> mitigated directly is forbidden.
	if err := inc.Transition(incident.StateMitigated, t0.Add(time.Second), "respond", "invalid"); !errors.Is(err, incident.ErrInvalidTransition) {
		t.Fatalf("got %v, want ErrInvalidTransition", err)
	}

	if err := inc.Transition(incident.StateActive, t0.Add(5*time.Second), "respond", "ban applied"); err != nil {
		t.Fatalf("open->active failed: %v", err)
	}
	if err := inc.Transition(incident.StateMitigated, t0.Add(15*time.Second), "respond", "traffic dropped"); err != nil {
		t.Fatalf("active->mitigated failed: %v", err)
	}
	if inc.Stats.TimeToMitigate != 15*time.Second {
		t.Fatalf("TimeToMitigate = %v, want 15s", inc.Stats.TimeToMitigate)
	}
	if err := inc.Transition(incident.StateClosed, t0.Add(2*time.Minute), "respond", "resolved"); err != nil {
		t.Fatalf("mitigated->closed failed: %v", err)
	}
	if err := inc.Transition(incident.StateActive, t0.Add(3*time.Minute), "respond", "reopen"); !errors.Is(err, incident.ErrInvalidTransition) {
		t.Fatalf("closed->active must fail, got %v", err)
	}
}

func TestIncidentTimelineCompressionAndHardCap(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	inc := incident.New("inc-2", detect.Finding{
		Detector: "volumetric",
		Evidence: detect.Evidence{Summary: "opened"},
	}, t0, 5)

	// Five consecutive identical updates compress into ONE timeline entry with Count=5.
	for i := range 5 {
		inc.RecordUpdate(t0.Add(time.Duration(i+1)*time.Second), "respond", "attack ongoing")
	}
	if len(inc.Timeline) != 2 {
		t.Fatalf("expected compressed len 2, got %d", len(inc.Timeline))
	}
	if inc.Timeline[1].Count != 5 || inc.Timeline[1].LastAt != t0.Add(5*time.Second) {
		t.Fatalf("unexpected compressed entry: %+v", inc.Timeline[1])
	}

	// Push 20 distinct updates -> must remain capped at 5 while preserving opening entry at index 0.
	for i := range 20 {
		inc.RecordUpdate(t0.Add(time.Duration(10+i)*time.Second), "respond", fmt.Sprintf("step-%d", i))
	}
	if len(inc.Timeline) != 5 {
		t.Fatalf("timeline len = %d, want hard cap 5", len(inc.Timeline))
	}
	if inc.Timeline[0].Summary != "opened" || inc.Timeline[4].Summary != "step-19" {
		t.Fatalf("unexpected capped timeline bounds: first=%q last=%q", inc.Timeline[0].Summary, inc.Timeline[4].Summary)
	}
}
