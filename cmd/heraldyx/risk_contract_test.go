package main

import (
	"strings"
	"testing"
	"time"
)

// idryxRecord is the record idryx 1.6.0 writes to idryx-risk.ndjson, copied
// from the expected document of TestRiskDataCarriesNoSummaryAndNoPerson in its
// internal/events/risk_test.go (@claude 2026-12-30). It is on one line, as the
// journal holds it, and is an agent's first record, so it has no `previous`.
const idryxRecord = `{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-12-30T09:00:00.000Z","source":"idryx","type":"agent_risk","severity":"critical","agent_id":"agent://acme.example/ops-helper","run_id":"idryx-1","data":{"schema":"idryx.risk/v1","level":"critical","reasons":["excessive_agency:high","tainted_agent:high","not_observed:registry","not_observed:permissions"],"compound":["tainted_agent","excessive_agency"],"at_least":true,"not_read":["spend_firewall","egress"],"declared_out":["mcp"],"refresh":false}}` + "\n"

var idryxAt = time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)

func TestTheRecordIdryxWritesIsOneMailWithAConsoleLink(t *testing.T) {
	// The second record is the same one with the `previous` member idryx adds
	// to every record after an agent's first.
	rise := strings.Replace(idryxRecord, `"level":"critical"`, `"level":"critical","previous":"high"`, 1)
	for want, line := range map[string]string{
		"is at critical risk, with no earlier level on record": idryxRecord,
		"rose to critical risk, from high":                     rise,
	} {
		b := newStreamBenchEnv(t, "high", "", map[string]string{"HERALDYX_CONSOLE_URL": "https://console.example"})
		b.put(t, "idryx-risk", line)
		b.poll(idryxAt)
		b.put(t, "idryx-risk", line)
		b.poll(idryxAt.Add(time.Minute))
		out := b.out(t)
		if n := b.messages(t); n != 1 {
			t.Fatalf("%s: %d mails, want 1:\n%s", want, n, out)
		}
		for _, s := range []string{
			want,
			"Subject: [prod-box] agent://acme.example/ops-helper ",
			"\nAgent agent://acme.example/ops-helper ",
			"https://console.example/i/agent_risk:agent://acme.example/ops-helper",
			"https://console.example/a/agent://acme.example/ops-helper",
		} {
			if !strings.Contains(out, s) {
				t.Errorf("the mail does not hold %q:\n%s", s, out)
			}
		}
		// idryx's run_id is its own serve process, not a run of this agent.
		for _, s := range []string{"idryx-1", "excessive_agency", "tainted_agent", "not_observed", "spend_firewall"} {
			if strings.Contains(out, s) {
				t.Errorf("the mail carries %q out of data:\n%s", s, out)
			}
		}
	}
}

// Whatever can write the file writes the agent id too.
func TestAHostileAgentIDInARiskRecordIsEscapedAndBounded(t *testing.T) {
	hostile := `agent://acme.example/x\r\nBcc: other@example.com\u001b[2J` + strings.Repeat("a", 4000)
	b := newStreamBenchEnv(t, "high", "", map[string]string{"HERALDYX_CONSOLE_URL": "https://console.example"})
	b.put(t, "idryx-risk", strings.Replace(idryxRecord, "agent://acme.example/ops-helper", hostile, 1))
	b.poll(idryxAt)
	out := b.out(t)
	if n := b.messages(t); n != 1 {
		t.Fatalf("%d mails, want 1", n)
	}
	for _, s := range []string{"\nBcc:", "\x1b", strings.Repeat("a", 300), "console.example/a/"} {
		if strings.Contains(out, s) {
			t.Errorf("the mail holds %q:\n%s", s, out)
		}
	}
}
