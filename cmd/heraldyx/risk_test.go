package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// These tests are the behaviour of invariant 40: idryx's agent_risk is mailed
// only when the level rises to high or critical, and everything else it says
// goes to the daily summary.

const biller = "agent://acme/biller"

var riskSeverity = map[string]string{"critical": "critical", "high": "high", "elevated": "medium", "unknown": "low", "baseline": "info"}

// riskLine is one agent_risk envelope. previous "" leaves the member out, the
// way idryx writes an agent's first record. extra is more of `data`, with its
// leading comma.
func riskLine(agent, level, previous, extra string, ts time.Time) string {
	severity, ok := riskSeverity[level]
	if !ok {
		severity = "critical"
	}
	data := `"schema":"idryx.risk/v1","level":"` + level + `"`
	if previous != "" {
		data += `,"previous":"` + previous + `"`
	}
	return fmt.Sprintf(`{"schema":"taipanbox.dev/agent-event/v0.2","ts":%q,"source":"idryx","type":"agent_risk","agent_id":%q,"severity":%q,"data":{%s%s}}`+"\n",
		ts.UTC().Format(time.RFC3339), agent, severity, data, extra)
}

func (b *streamBench) digestKeys() string {
	var keys []string
	for k := range b.snap.Rule.Digest {
		keys = append(keys, k)
	}
	return strings.Join(keys, "\n")
}

func TestARisingRiskLevelIsOneMailNamingBothLevels(t *testing.T) {
	for _, c := range []struct{ previous, level string }{
		{"elevated", "high"}, {"unknown", "high"}, {"baseline", "critical"}, {"high", "critical"},
	} {
		b := newStreamBench(t, "high")
		b.put(t, "idryx-risk", riskLine(biller, c.level, c.previous, "", t0))
		b.poll(t0)
		if n := b.messages(t); n != 1 {
			t.Fatalf("%s to %s: %d mails, want 1:\n%s", c.previous, c.level, n, b.out(t))
		}
		want := "rose to " + c.level + " risk, from " + c.previous
		if !strings.Contains(b.out(t), want) {
			t.Errorf("%s to %s: the mail does not say %q:\n%s", c.previous, c.level, want, b.out(t))
		}
	}
}

func TestAFirstRiskRecordAtHighOrCriticalIsMailed(t *testing.T) {
	for _, level := range []string{"high", "critical"} {
		b := newStreamBench(t, "high")
		b.put(t, "idryx-risk", riskLine(biller, level, "", "", t0))
		b.poll(t0)
		want := "is at " + level + " risk, with no earlier level on record"
		if b.messages(t) != 1 || !strings.Contains(b.out(t), want) {
			t.Fatalf("%s with no previous: want one mail saying %q, got:\n%s", level, want, b.out(t))
		}
	}
}

// Every case here is run under a floor of info, so that it is the risk rule
// that keeps it out of the mail and not the severity floor.
func TestARefreshOrAFallIsNeverAMail(t *testing.T) {
	for _, c := range []struct{ name, level, previous, extra, row string }{
		{"critical to high", "high", "critical", "", "agent_risk/critical-to-high:"},
		{"high to elevated", "elevated", "high", "", "agent_risk/high-to-elevated:"},
		{"a rise below high", "elevated", "baseline", "", "agent_risk/baseline-to-elevated:"},
		{"to unknown", "unknown", "critical", "", "agent_risk/critical-to-unknown:"},
		{"to baseline", "baseline", "high", "", "agent_risk/high-to-baseline:"},
		{"high repeated", "high", "high", "", "agent_risk/high-unchanged:"},
		{"a refresh", "critical", "critical", `,"refresh":true`, "agent_risk/critical-refresh"},
		{"a refresh naming a lower level", "critical", "elevated", `,"refresh":true`, "agent_risk/critical-refresh"},
		{"a first record below high", "elevated", "", "", "agent_risk/elevated-first:"},
	} {
		b := newStreamBench(t, "info")
		b.put(t, "idryx-risk", riskLine(biller, c.level, c.previous, c.extra, t0))
		b.poll(t0)
		if n := b.messages(t); n != 0 {
			t.Errorf("%s: mailed:\n%s", c.name, b.out(t))
		}
		want := c.row
		if strings.HasSuffix(want, ":") {
			want += biller // a refresh is counted for the fleet, not by agent
		}
		if !strings.Contains(b.digestKeys(), want) {
			t.Errorf("%s: the daily summary holds %q, want %s", c.name, b.digestKeys(), want)
		}
	}
}

func TestARiskWordOutsideTheSetIsNeverReadAsBaseline(t *testing.T) {
	// An unrecognised level is not a rise and is not printed.
	b := newStreamBench(t, "info")
	b.put(t, "idryx-risk", riskLine(biller, "severe", "baseline", "", t0))
	b.poll(t0)
	if b.messages(t) != 0 || !strings.Contains(b.digestKeys(), "agent_risk/unrecognised:"+biller) {
		t.Errorf("level outside the set: mails %d, summary %q", b.messages(t), b.digestKeys())
	}
	if strings.Contains(b.digestKeys(), "severe") || strings.Contains(b.digestKeys(), "baseline") {
		t.Errorf("the summary repeats or reinterprets the word: %q", b.digestKeys())
	}

	// An unrecognised previous does not hide a high level, and is not printed.
	b = newStreamBench(t, "high")
	b.put(t, "idryx-risk", riskLine(biller, "high", "safe-word", "", t0))
	b.poll(t0)
	if b.messages(t) != 1 || !strings.Contains(b.out(t), "is at high risk; this build does not know the level it had before") {
		t.Fatalf("previous outside the set: %s", b.out(t))
	}
	if strings.Contains(b.out(t), "safe-word") || strings.Contains(b.out(t), "baseline") {
		t.Errorf("the mail repeats or reinterprets the word:\n%s", b.out(t))
	}
}

func TestARiskRecordOlderThanTwoDaysIsNotAMail(t *testing.T) {
	b := newStreamBench(t, "info")
	b.put(t, "idryx-risk", riskLine(biller, "critical", "baseline", "", t0.Add(-48*time.Hour-time.Second)))
	b.poll(t0)
	if b.messages(t) != 0 || !strings.Contains(b.digestKeys(), "agent_risk/unknown-stale:"+biller) {
		t.Errorf("a record older than 48 hours: mails %d, summary %q", b.messages(t), b.digestKeys())
	}
	b = newStreamBench(t, "info")
	b.put(t, "idryx-risk", riskLine(biller, "critical", "baseline", "", t0.Add(-48*time.Hour)))
	b.poll(t0)
	if b.messages(t) != 1 {
		t.Errorf("a record exactly 48 hours old is not older than that: %d mails", b.messages(t))
	}
}

// The same record read twice is one mail; a further rise inside the dedup
// window is a mail of its own.
func TestARiskRiseIsDeduplicatedByTheLevelItReached(t *testing.T) {
	b := newStreamBench(t, "high")
	high := riskLine(biller, "high", "elevated", "", t0)
	b.put(t, "idryx-risk", high)
	b.poll(t0)
	b.put(t, "idryx-risk", high)
	b.poll(t0.Add(time.Minute))
	if n := b.messages(t); n != 1 {
		t.Fatalf("the same record twice: %d mails", n)
	}
	b.put(t, "idryx-risk", riskLine(biller, "critical", "high", "", t0.Add(2*time.Minute)))
	b.poll(t0.Add(2 * time.Minute))
	if n := b.messages(t); n != 2 {
		t.Fatalf("a rise to critical two minutes later: %d mails, want 2:\n%s", n, b.out(t))
	}
}

func TestTwoAgentsRisingAreTwoMails(t *testing.T) {
	b := newStreamBench(t, "high")
	b.put(t, "idryx-risk",
		riskLine(biller, "high", "baseline", "", t0),
		riskLine("agent://acme/support", "high", "baseline", "", t0))
	b.poll(t0)
	if n := b.messages(t); n != 2 {
		t.Fatalf("two agents: %d mails:\n%s", n, b.out(t))
	}
}

func TestNoRiskReasonReachesTheMail(t *testing.T) {
	b := newStreamBench(t, "high")
	b.put(t, "idryx-risk", riskLine(biller, "critical", "high",
		`,"reasons":["tainted_agent:high","excessive_agency:high"],"compound":["tainted_agent"],"not_read":["egress"],"detector":"tainted_agent","count":7`, t0))
	b.poll(t0)
	if b.messages(t) != 1 {
		t.Fatalf("want one mail: %s", b.out(t))
	}
	for _, word := range []string{"tainted_agent", "excessive_agency", "egress", "Count 7"} {
		if strings.Contains(b.out(t), word) {
			t.Errorf("the mail carries %q out of data:\n%s", word, b.out(t))
		}
	}
}
