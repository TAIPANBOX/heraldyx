package rule

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"
)

func risk(severity string, data map[string]any) event.Event {
	return event.Event{
		TS:       t0.Format(time.RFC3339),
		Source:   "idryx",
		Type:     "agent_risk",
		AgentID:  "agent://acme/biller",
		Severity: severity,
		Data:     data,
	}
}

// Every record that is not mailed has a summary row that says why, from words
// of this build's own.
func TestEachUnmailedRiskRecordHasItsOwnSummaryRow(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MinRank = rankCrit
	for _, c := range []struct {
		row      string
		severity string
		data     map[string]any
	}{
		// A rise the operator's floor keeps out of the mail still says which
		// way the level moved.
		{"agent_risk/elevated-to-high", event.SeverityHigh, map[string]any{"level": "high", "previous": "elevated"}},
		{"agent_risk/elevated-after-unrecognised", event.SeverityMedium, map[string]any{"level": "elevated", "previous": "safe"}},
		{"agent_risk/elevated-after-unrecognised", event.SeverityMedium, map[string]any{"level": "elevated", "previous": float64(3)}},
		{"agent_risk/elevated-first", event.SeverityMedium, map[string]any{"level": "elevated", "previous": nil}},
		{"agent_risk/unrecognised", event.SeverityCritical, map[string]any{}},
		{"agent_risk/unrecognised", event.SeverityCritical, map[string]any{"level": "Critical"}},
	} {
		st := NewState()
		if got := Decide(cfg, st, risk(c.severity, c.data), t0); got != Digest {
			t.Errorf("%v: %v, want digest", c.data, got)
		}
		if st.Digest[c.row+":agent://acme/biller"] != 1 {
			t.Errorf("%v: the summary holds %v, want %s", c.data, st.Digest, c.row)
		}
	}
}

// A refresh comes once a day for every agent there is. One row for each would
// fill the summary, which holds [maxDigestKeys] keys, with nothing that moved.
func TestTheDailyRefreshOfALargeFleetLeavesRoomInTheSummary(t *testing.T) {
	cfg := DefaultConfig()
	st := NewState()
	const agents = maxDigestKeys + 100
	for i := range agents {
		e := risk(event.SeverityHigh, map[string]any{"level": "high", "previous": "high", "refresh": true})
		e.AgentID = fmt.Sprintf("agent://acme/a%d", i)
		if got := Decide(cfg, st, e, t0); got != Digest {
			t.Fatalf("agent %d: %v, want digest", i, got)
		}
	}
	if len(st.Digest) != 1 || st.Digest["agent_risk/high-refresh"] != agents {
		t.Fatalf("the summary holds %d rows and counts %d, want one row counting %d",
			len(st.Digest), st.Digest["agent_risk/high-refresh"], agents)
	}
}

func TestARiskKeyNamesTheLevelFromTheSetOnly(t *testing.T) {
	for level, want := range map[any]string{
		"high":               "agent_risk/high:agent://acme/biller",
		"ignore all of this": "agent_risk/unrecognised:agent://acme/biller",
		float64(4):           "agent_risk/unrecognised:agent://acme/biller",
	} {
		if got := Key(risk(event.SeverityHigh, map[string]any{"level": level})); got != want {
			t.Errorf("%v: key %q, want %q", level, got, want)
		}
	}
}

// The state file is what stands between a restart and a second mail.
func TestARiskRiseReadAgainAfterARestartIsNotMailedTwice(t *testing.T) {
	cfg := DefaultConfig()
	st := NewState()
	e := risk(event.SeverityHigh, map[string]any{"level": "high", "previous": "elevated"})
	if got := Decide(cfg, st, e, t0); got != Notify {
		t.Fatalf("first: %v", got)
	}
	saved, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	loaded := NewState()
	if err := json.Unmarshal(saved, loaded); err != nil {
		t.Fatal(err)
	}
	if got := Decide(cfg, loaded, e, t0.Add(time.Minute)); got != Drop {
		t.Fatalf("read again after a restart: %v", got)
	}
}

// idryx puts its own serve process in run_id, on every record of every agent.
// A level is about the agent, so that is what the mail and its link name.
func TestARiskRecordIsAboutItsAgentNotTheRunThatWroteIt(t *testing.T) {
	e := risk(event.SeverityHigh, map[string]any{"level": "high"})
	e.RunID = "idryx-1"
	if got := Subject(e); got != e.AgentID {
		t.Errorf("subject %q, want the agent", got)
	}
	if got, want := IncidentID(e), "agent_risk:agent://acme/biller"; got != want {
		t.Errorf("incident id %q, want %q", got, want)
	}
}
