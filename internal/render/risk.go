package render

import (
	"github.com/TAIPANBOX/agent-stack-go/v2/event"

	"github.com/TAIPANBOX/heraldyx/internal/rule"
)

// riskQualify names both levels of a rise. Only a word from the closed set is
// ever printed; a `previous` outside it is said to be unknown to this build,
// which is not the same as the level `unknown` and is never `baseline`.
func riskQualify(e event.Event, p phrasing) phrasing {
	level, ok := rule.RiskLevel(e.Data["level"])
	if !ok {
		return p
	}
	previous, known := rule.RiskLevel(e.Data["previous"])
	switch {
	case known:
		p.what = "rose to " + level + " risk, from " + previous
	case e.Data["previous"] == nil:
		p.what = "is at " + level + " risk, the first level Idryx has recorded for it"
	default:
		p.what = "is at " + level + " risk; this build does not know the level it had before"
	}
	return p
}

// cancelledQualify reads `may_have_run`. Only an explicit false says the tool
// did not get the request; anything else keeps the wording that it may have
// run.
func cancelledQualify(e event.Event, p phrasing) phrasing {
	if ran, ok := e.Data["may_have_run"].(bool); ok && !ran {
		p.next = "Nothing automatic. The request had not left the broker when the caller cancelled it."
	}
	return p
}

// outcomeQualify separates the one outcome that differs. SPEC 6.2 reads an
// outcome a consumer does not know as `unknown`, which is the base wording.
func outcomeQualify(e event.Event, p phrasing) phrasing {
	if outcome, _ := e.Data["outcome"].(string); outcome == "abandoned" {
		p.what = "made a tool call the broker stopped waiting for, and the tool may have run"
		p.did = "Nothing. The caller left, or had cancelled the call, before any answer came, so no one was told the result."
	}
	return p
}
