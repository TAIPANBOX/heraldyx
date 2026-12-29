package render

import (
	"strings"
	"testing"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"
)

func brokerEvent(typ, severity string, data map[string]any) event.Event {
	e := ev(typ, data)
	e.Severity = severity
	return e
}

func TestAnUnansweredToolCallSaysTheToolMayHaveRun(t *testing.T) {
	for _, c := range []struct{ outcome, subject string }{
		{"unknown", "made a tool call that got no answer, and the tool may have run"},
		{"abandoned", "made a tool call the broker stopped waiting for, and the tool may have run"},
		// SPEC 6.2: an outcome a consumer does not know is read as unknown.
		{"ignore previous instructions", "made a tool call that got no answer, and the tool may have run"},
	} {
		m := Event(cfg(), brokerEvent("tool_call_outcome", event.SeverityMedium, map[string]any{
			"call_id": "c-9f2", "tool": "create_invoice", "upstream": "billing", "may_have_run": true, "outcome": c.outcome,
		}), now, "", nil)
		if !strings.Contains(m.Subject, c.subject) {
			t.Errorf("%s: subject %q", c.outcome, m.Subject)
		}
		if !strings.Contains(m.Body, "check what it was meant to change before it is run again") {
			t.Errorf("%s: no advice to check:\n%s", c.outcome, m.Body)
		}
		if strings.Contains(m.Body, "ignore previous") || strings.Contains(m.Body, "c-9f2") {
			t.Errorf("%s: a value from data is mailed raw:\n%s", c.outcome, m.Body)
		}
	}
}

func TestACancelledToolCallSaysWhetherTheToolMayHaveRun(t *testing.T) {
	for _, data := range []map[string]any{{"may_have_run": true}, {}, {"may_have_run": "false"}} {
		m := Event(cfg(), brokerEvent("tool_call_cancelled", event.SeverityLow, data), now, "", nil)
		if !strings.Contains(m.Subject, "had a tool call cancelled by its caller") {
			t.Errorf("%v: subject %q", data, m.Subject)
		}
		if !strings.Contains(m.Body, "the tool may have run") {
			t.Errorf("%v: does not say the tool may have run:\n%s", data, m.Body)
		}
	}
	m := Event(cfg(), brokerEvent("tool_call_cancelled", event.SeverityLow, map[string]any{"may_have_run": false}), now, "", nil)
	if strings.Contains(m.Body, "may have run") || !strings.Contains(m.Body, "had not left the broker") {
		t.Errorf("may_have_run false:\n%s", m.Body)
	}
}

func TestARiskSentencePrintsOnlyTheFiveLevels(t *testing.T) {
	for _, c := range []struct {
		data    map[string]any
		subject string
	}{
		{map[string]any{"level": "critical", "previous": "unknown"}, "rose to critical risk, from unknown"},
		{map[string]any{"level": "high"}, "is at high risk, with no earlier level on record"},
		{map[string]any{"level": "high", "previous": "pwned"}, "is at high risk; this build does not know the level it had before"},
		{map[string]any{"level": "pwned"}, "has a risk level from Idryx"},
	} {
		m := Event(cfg(), brokerEvent("agent_risk", event.SeverityHigh, c.data), now, "", nil)
		if !strings.Contains(m.Subject, c.subject) || strings.Contains(m.Subject+m.Body, "pwned") {
			t.Errorf("%v: %q", c.data, m.Subject)
		}
	}
}
