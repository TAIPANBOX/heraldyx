package rule

import (
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"
)

// riskType is idryx's one level for one agent (agent-passport SPEC 6.2).
const riskType = "agent_risk"

// riskOrder is the closed set of levels and their order,
// `critical > high > elevated > unknown > baseline`. No data is `unknown`,
// never `baseline`, so a word outside this set has no place in the order at
// all and nothing here gives it one.
var riskOrder = map[string]int{"baseline": 0, "unknown": 1, "elevated": 2, "high": 3, "critical": 4}

// riskStaleAfter is SPEC 6.2's bound: a consumer reads a record older than
// this as `unknown`.
const riskStaleAfter = 48 * time.Hour

// RiskLevel returns v when it is one of the five levels, spelled exactly.
func RiskLevel(v any) (string, bool) {
	s, ok := v.(string)
	if _, known := riskOrder[s]; !ok || !known {
		return "", false
	}
	return s, true
}

// riskStale reports a record older than [riskStaleAfter]. A time that does not
// parse says nothing about the age, so it does not silence a rise.
func riskStale(e event.Event, now time.Time) bool {
	t, err := time.Parse(time.RFC3339, e.TS)
	return err == nil && now.Sub(t) > riskStaleAfter
}

// riskRise reports whether an agent_risk record says the level rose to high or
// critical, which is the only thing about it worth a mail of its own. A first
// record (no `previous`) counts: a new agent already at critical is the last
// one to stay quiet about. So does a `previous` outside the set, which cannot
// show that the level was not lower. A refresh restates a level and never
// rises.
func riskRise(e event.Event, now time.Time) bool {
	level, ok := RiskLevel(e.Data["level"])
	if !ok || riskOrder[level] < riskOrder["high"] || riskStale(e, now) {
		return false
	}
	if refresh, _ := e.Data["refresh"].(bool); refresh {
		return false
	}
	previous, ok := RiskLevel(e.Data["previous"])
	return !ok || riskOrder[previous] < riskOrder[level]
}

// riskKey is the condition a mail about a rise is deduplicated under and
// acknowledged by: the level reached, for this agent. With the level left out,
// a rise to critical two minutes after a rise to high would be dropped as a
// repeat of it.
func riskKey(e event.Event) string {
	level, ok := RiskLevel(e.Data["level"])
	if !ok {
		level = "unrecognised"
	}
	return e.Type + "/" + level + ":" + e.AgentID
}

// riskDigestKey is the daily summary's row for a record that is not mailed. A
// row is a key and a count and nothing else, so the key itself says which way
// the level moved. Every word in it is from the closed set or is this file's
// own.
func riskDigestKey(e event.Event, now time.Time) string {
	level, ok := RiskLevel(e.Data["level"])
	move := level
	switch refresh, _ := e.Data["refresh"].(bool); {
	case riskStale(e, now):
		move = "unknown-stale"
	case !ok:
		move = "unrecognised"
	case refresh:
		// One row for the whole fleet: every agent restates its level once a
		// day, and a row for each would crowd out the rows that moved.
		return e.Type + "/" + level + "-refresh"
	case e.Data["previous"] == nil:
		move += "-first"
	default:
		previous, known := RiskLevel(e.Data["previous"])
		switch {
		case !known:
			move += "-after-unrecognised"
		case previous == level:
			move += "-unchanged"
		default:
			move = previous + "-to-" + level
		}
	}
	return e.Type + "/" + move + ":" + e.AgentID
}
