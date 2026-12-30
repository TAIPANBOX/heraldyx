// Package render turns one agent-event into the message a human reads.
//
// Two rules here are not style, they are the reason this package exists as its
// own unit with its own tests:
//
//  1. The mail carries identifiers and numbers, never content. An event's
//     `data` may hold anything a producer put there, and some producers sit
//     next to prompts, model output and matched secrets. Mail leaves the
//     operator's perimeter through a server we do not control, so `data` is
//     rendered through an ALLOWLIST of keys whose values must also look like
//     identifiers or numbers. A denylist would be one new producer away from
//     leaking.
//  2. The mail never carries an action. It carries one link, into the
//     operator's own console, opened at the thing that happened. A link that
//     acts is an unauthenticated capability held by anyone who sees or
//     forwards the mail, and mail security gateways prefetch links, which
//     would fire the action before a human read the sentence next to it.
//  3. An identifier a producer wrote is rendered safely, or not at all, and
//     NEVER stops the message. `agent_id`, `run_id`, `type` and `source` come
//     off the wire, and in tokenfuse `agent_id` is whatever the caller put in
//     its own `x-fuse-agent-id` header. A line break in one of them used to
//     reach the subject, where `deliver.Compose` correctly refused to build a
//     message from it, and the alert was then never sent: an agent could mute
//     itself by choosing its own name. See [safeID].
package render

import (
	"fmt"
	"math"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"
	"github.com/TAIPANBOX/agent-stack-go/v2/passport"
	"github.com/TAIPANBOX/heraldyx/internal/rule"
	"github.com/TAIPANBOX/heraldyx/internal/stream"
)

// Around is one line of "and what else is going on", passed in by the caller
// rather than gathered here, because this package does no I/O and holds no
// state (see `scripts/one-way-out.sh`).
type Around struct {
	Label   string
	AgentID string
	What    string
}

// Config is what the renderer needs that an event cannot tell it.
type Config struct {
	// Box is the operator's own name for this deployment, used in the subject
	// line so mail rules can file it and a human with two boxes can tell them
	// apart.
	Box string
	// ConsoleURL is the base of the operator's console, e.g.
	// https://box.example.com. Empty means no link is rendered at all, which
	// is honest: a link to nowhere is worse than a sentence saying where to
	// look.
	ConsoleURL string
}

// Message is one rendered mail.
type Message struct {
	Subject string
	Body    string
}

// dataAllowlist is every `data` key that may reach a mailbox. Adding one is a
// deliberate act: the question to answer first is not "is this useful" but
// "can this key ever hold text a model wrote".
var dataAllowlist = map[string]bool{
	"org":           true,
	"occurrences":   true,
	"budget_micros": true,
	"spent_micros":  true,
	"actor":         true,
	"decision":      true,
	"tool":          true,
	"kind":          true,
	"count":         true,
	"window":        true,
	"upstream":      true,
	// Which identity detector fired. Approved by the user 2026-08-10, and the
	// question the escalation rule asks was answered before it went in: idryx
	// writes this from a detector's own Name() method, a compile-time constant
	// in that repository, never from anything a model produced. Without it an
	// identity finding mails as "raised an event this build does not have a
	// description for", which names no fault at all.
	"detector": true,
	// Numeric observations from tokenfuse Cloud store.rs, never model content.
	"last_call_millis": true,
	"silence_ms":       true,
	// typryx's own configuration identifiers, @decided 2026-09-26
	// together with the four catalog entries below: `template` and
	// `backend` name what the operator configured (a template id from a
	// file typryx loaded, one of a closed set of backend names), `model` is
	// what the operator set in `TYPRYX_OPENAI_MODEL`/`TYPRYX_JEV_*`, and
	// `template_version` is a sha256 content digest of the template file.
	// None of the four can ever hold text a model produced. `template_version`
	// and `bounds_crossed` (calibration_drift's crossed metric values) are
	// excluded from the generic per-key line below and rendered only through
	// `calibrationFacts`, the same way `last_call_millis`/`silence_ms` are
	// carved out for `run_stalled`: a raw 64-byte digest is not a fact a
	// human reads at three in the morning, and a nested map never survives
	// `safeValue` regardless.
	"template":         true,
	"template_version": true,
	"backend":          true,
	"model":            true,
	"bounds_crossed":   true,
	// tokenfuse's retained reservations: the three numbers `call_retained`
	// and `retained_closed` print, and nothing else of theirs
	// (@decided 2026-10-12: only these three numeric keys may reach a mail).
	// `reservation_id` is the gateway's own counter and the two amounts are
	// micro-dollars the gateway computed, so none of them can hold text a
	// model wrote. `evidence_ref` is deliberately NOT here and is never
	// mailed, in any form (same decision): it is free text typed in the
	// console, and tokenfuse's closure rule lets a model propose a closure
	// together with its evidence for a person to accept, so it may be text a
	// model wrote. The mail says where it is instead ([evidenceWhere]). All
	// three are in [typeSpecificOnly], so the generic per-key line never
	// prints them and another plane carrying one is not made renderable.
	// `model` above is shared with typryx and is held to the stricter
	// [tokenShape] on this path, because on a retained call it is the model
	// the agent asked for.
	"reservation_id":   true,
	"amount_microusd":  true,
	"settled_microusd": true,
}

// typeSpecificOnly are allowlisted keys the generic per-key line in
// [factLine] never prints. Each is read by one type's own fact function,
// through a check made for that field, and an unrelated plane that happens to
// carry the same key is not made renderable by the allowlist entry.
var typeSpecificOnly = map[string]bool{
	// run_stalled, through observationMillis.
	"last_call_millis": true,
	"silence_ms":       true,
	// calibration_drift, through calibrationFacts.
	"template_version": true,
	"bounds_crossed":   true,
	// call_retained and retained_closed, through retainedFacts and
	// retainedClosed.
	"reservation_id":   true,
	"amount_microusd":  true,
	"settled_microusd": true,
}

// safeString is the shape a string value must have to be rendered: short, one
// line, and made of the characters identifiers and ids are made of. A prompt
// fragment or a model's answer does not survive this.
var safeString = regexp.MustCompile(`^[A-Za-z0-9_:@./\- ]{1,64}$`)

// maxDataFields caps how much of `data` reaches the mail even when every key
// is allowlisted, so a producer that adds twenty fields does not turn the
// message into a dump.
const maxDataFields = 6

// maxOwnerLength bounds a passport's owner value before it can reach a mail
// or a console link. 64 mirrors the cap this file already holds every other
// short, identifier-shaped string reaching the mail to (see safeString
// above): long enough for a team name, an email address or a Slack handle,
// short enough that "Answerable for it: <owner>" stays one line a human
// reads at three in the morning rather than a paragraph a bad file dumped
// into it, and short enough that the console link stays a link.
const maxOwnerLength = 64

// ownerShape is the character set a passport's owner value must be made of to
// be rendered. Deliberately the same identifier-like set safeString holds
// `data` values to, so this file has one definition of "safe to put in a
// mail" rather than two that can drift apart. A team name, an email address
// and a Slack handle all fit it; a newline or another control character does
// not, which is the point: the first would inject a line into a plain-text
// mail body and either would still be a value not worth linking to even
// URL-escaped.
var ownerShape = regexp.MustCompile(`^[A-Za-z0-9_:@./\- ]+$`)

// sanitizeOwner returns owner unchanged when it is short enough and shaped
// like an owner, and "" otherwise.
//
// The owner's provenance is different from `data`'s: it comes from a file the
// operator wrote or generated, not from a producer that sits next to prompts
// and model output. That makes this check a defence against an oversized or
// oddly-shaped FILE rather than an adversarial one, and correspondingly lower
// severity than the allowlist above. It is not a reason to skip it: a
// passport directory can be large, machine-generated, or synced from an
// inventory system, and a multi-line owner value reaches this file's own
// `Fprintf` call with no escaping at all.
//
// "" is not a special case: it is exactly what [Event] already does for an
// agent with no passport, so a value that fails this check falls back to the
// no-owner rendering rather than being truncated or escaped into something
// that still reads as a real owner. A mangled owner is worse than none, for
// the same reason a guessed one is.
func sanitizeOwner(owner string) string {
	if owner == "" || len(owner) > maxOwnerLength || !ownerShape.MatchString(owner) {
		return ""
	}
	return owner
}

// maxIDBytes bounds an identifier out of the envelope before it is rendered.
// 255 is agent-passport SPEC 3.1's own cap on an agent:// URI, the number
// `agent-stack-go/passport` enforces, so nothing well-formed is anywhere near
// it. The bound is not decoration: an id is rendered in the subject, in the
// first sentence and in up to two links, and until 2026-08-05 only the first
// two were bounded, which left a producer able to set the SIZE of the message
// and push it past a mail server's limit. That is the same outcome as the line
// break, reached the long way round.
const maxIDBytes = 255

// idShape is the character set an identifier must be made of to be rendered as
// it was written. Deliberately the same class as [safeString] and [ownerShape],
// so this file has one definition of "safe to put in a mail" rather than three
// that can drift, minus their 64-byte cap, which an agent URI legitimately
// exceeds (`shortID` exists for exactly that).
var idShape = regexp.MustCompile(`^[A-Za-z0-9_:@./\- ]+$`)

// unusableID stands in for an identifier that carries nothing at all. The
// envelope requires `agent_id` (agent-passport SPEC 6.1), so an event with none
// is a producer breaking the contract, and "Agent " followed by nothing reads
// like this box lost it.
const unusableID = "(no id)"

// safeID returns an identifier as it may appear in a message, and reports
// whether it was already safe to render as written.
//
// The consequence of failing is deliberately NOT the one [sanitizeOwner] has.
// An owner that fails its check is dropped, because the mail is still about
// something without it. An identifier IS what the mail is about, so dropping it
// would leave an alert naming nothing, and refusing to build the message at all
// is how this defect worked in the first place. So an unusable id is escaped
// and bounded, never dropped and never fatal: fidelity in the id is what may be
// lost here, and the alert is not.
//
// `strconv.Quote` is the escape because of the one property this needs above
// readability: its output can contain no line break, no control character and
// no invalid byte, whatever the input was, so a value that reaches
// `deliver.Compose` through this function cannot make it refuse. It also keeps
// the bytes a human can still recognise, which a placeholder would not.
//
// The agent-passport URI grammar (`^agent://[a-z0-9.-]+/[a-z0-9._/-]+$`) was
// considered as the rule here and is not it, for three reasons. It is
// agent-specific, and `run_id`, `type` and `source` reach the same subject line
// with no grammar of their own, so a grammar-shaped gate would leave the
// identical hole open one field over. It rejects ids this box renders correctly
// today, uppercase among them, and a mail that mangles a working id to satisfy
// a grammar is a worse mail. And a grammar violation is not what breaks
// anything: a line break and an unbounded length are.
func safeID(id string) (string, bool) {
	if id == "" {
		return unusableID, false
	}
	if len(id) <= maxIDBytes && idShape.MatchString(id) {
		return id, true
	}
	cut := id
	if len(cut) > maxIDBytes {
		cut = cut[:maxIDBytes]
	}
	return strconv.Quote(cut), false
}

// addressable reports whether an id can be turned into a console link.
//
// A link is a coordinate, and a mangled id is not a coordinate: `escapePath`
// would percent-encode a line break into a well-formed URL that addresses
// nothing, which is exactly the reasoning already written down for
// [OwnerLink]. The mail says the link is missing and why, rather than leaving a
// gap an operator reads as a bug in this box.
func addressable(id string) bool {
	_, ok := safeID(id)
	return ok
}

// phrasing is what a type MEANS, in the three sentences a human needs: what
// happened, what the box already did about it, and what happens if nobody
// acts. Types the registry does not list fall back to a generic, honest line
// rather than a guess.
type phrasing struct {
	what string
	did  string
	next string
}

var catalog = map[string]phrasing{
	// Read from idryx's own detectors rather than from its README, per this
	// repo's own catalog rule. The wording is deliberately about the GRAPH and
	// not about the agent's intent: every one of those detectors reports a
	// discrepancy between two of the operator's own records, and several of
	// them say in their own doc comments that the likeliest cause is an
	// inventory gap.
	//
	// One entry covers all of them because the bus carries one type and the
	// detector name travels in `data.detector`, which is the decision recorded
	// in agent-passport SPEC 6.2. The detector is now allowlisted, so the mail
	// names which one fired.
	"identity_finding": {
		what: "matched an identity rule",
		did:  "Nothing. The identity plane reads; it never changes a directory, a permission or an agent.",
		next: "Nothing automatic. The finding stays in the identity graph until somebody looks at it.",
	},
	"budget_threshold": {
		what: "is approaching its budget",
		did:  "Nothing yet. The run is still inside its budget and is running normally.",
		next: "When the budget is gone, further calls are refused with a hard 402 and the run stops making progress.",
	},
	"budget_exhausted": {
		what: "has exhausted its budget",
		did:  "Calls from this run are being refused with a hard 402.",
		next: "The run cannot spend again until someone raises its budget.",
	},
	"run_stalled": {
		what: "went quiet",
		did:  "Nothing automatic. The control plane observed no calls for longer than the configured threshold and this run's previous longest gap.",
		next: "Look at the run. This observation cannot tell a failed node from a long generation or a run that ended without reporting it.",
	},
	"run_killed": {
		what: "was killed",
		did:  "The run is stopped. Gateways refuse its calls.",
		next: "Nothing. This is a final state until a new run is started.",
	},
	"sustained_loop": {
		what: "is repeating the same step",
		did:  "The loop detector has flagged the run. Spend continues unless a budget stops it.",
		next: "A loop that nobody interrupts spends the whole budget on the same step.",
	},
	// Since tokenfuse#156 this is a CHANGE, not a height: the last minute
	// against the org's own preceding half hour, times a multiple, with the
	// configured rate kept only as a floor. The old sentence, "faster than its
	// configured rate", described the predicate that was replaced.
	"spend_spike": {
		what: "is burning money far faster than it usually does",
		did:  "Nothing automatic. This is a rate observation across the whole org, against its own recent normal.",
		next: "If the rate holds, budgets set for a normal day are gone inside hours.",
	},
	// "Unusual" became true in tokenfuse#158: the count is measured against
	// this agent's own habit rather than a fixed number, so the word now
	// describes what fired. Saying which habit is the useful part.
	"fanout_explosion": {
		what: "is driving far more runs at once than it usually does",
		did:  "Nothing automatic. The runs are being attributed to one agent.",
		next: "Fan-out multiplies spend and makes per-run budgets ineffective.",
	},
	"breaker_tripped": {
		what: "was refused by the breaker",
		did:  "The call was refused with a hard 402 before it reached the provider.",
		next: "The agent sees an error. Whether it retries or stops is up to the agent.",
	},
	"dlp_block": {
		what: "tried to send something that matched a secret pattern",
		did:  "The call was blocked before it left the perimeter.",
		next: "The agent sees an error. The matched value is NOT included in this mail.",
	},
	// NOT "blocked before it left the perimeter", which is what this said
	// until 2026-08-03 and is the opposite of what happens. The firewall
	// evaluates the RESPONSE: the provider call already went out and its cost
	// is recorded as an ordinary allow, and what gets blocked is the answer
	// reaching the agent. An operator told the call was stopped assumes no
	// spend and no exposure, and is wrong about both.
	"taint_block": {
		what: "was refused a tool its taint labels do not allow",
		did:  "The provider call had already gone out and was paid for. What was blocked is the response reaching the agent.",
		next: "The agent sees an error. Its run continues under the same rules.",
	},
	"identity_mismatch": {
		what: "presented a credential that may not speak as the agent it claimed",
		did:  "The call was refused.",
		next: "Either the identity map is wrong or something is using the wrong key.",
	},
	"mcp_drift": {
		what: "is talking to an MCP tool that changed under its pinned lock",
		did:  "The drift was recorded. Whether calls are refused depends on the broker's mode.",
		next: "A tool that changed after it was approved is the rug-pull case this check exists for.",
	},
	// A business unit's monthly cap, refused at the gateway (tokenfuse
	// docs/20). Deliberately says "this gateway": the unit ledger is
	// in-process and per-gateway, resets on restart, and is not
	// fleet-consistent, which its own module says plainly. A sentence
	// implying a fleet-wide cap would be the same class of falsehood as the
	// four fixed on 2026-08-03.
	"unit_cap_exceeded": {
		what: "has spent its business unit's monthly cap",
		did:  "Calls attributed to that unit are being refused at this gateway with a hard 402.",
		next: "Every agent in the unit is refused there until someone raises the cap or the UTC month rolls over.",
	},
	"policy_deny": {
		what: "was denied by policy",
		did:  "The action was refused at the decision point.",
		next: "The agent cannot take this action until the policy changes.",
	},
	"approval_requested": {
		what: "is waiting for a human decision",
		did:  "The action is held. Nothing is running and nothing is refused yet.",
		// Nothing expires a hold. There is no sweeper in the policy plane and
		// `Pending()` there means only "no decision yet", so the previous
		// "it eventually times out" told an operator the system would resolve
		// this without them. It will not, and the agent stays blocked.
		next: "A held action stays held until a human decides. Nothing expires it on its own.",
	},
	// The hold nobody answered, which until 2026-08-03 had no event at all.
	// Its sentence has to be about the HUMAN, not the agent: the agent is
	// doing exactly what it was told, and the only thing that moves this is
	// somebody deciding.
	"approval_unanswered": {
		what: "is still waiting for a human decision nobody has made",
		did:  "The action is held. Nothing is running and nothing is refused.",
		next: "Nothing expires it. The agent waits until a person decides, however long that is.",
	},
	// Not a hold that nobody answered. The policy plane raises this when an
	// agent REDEEMS an approval whose window has closed, which means a human
	// very likely did decide, and the agent came back too late. Sending
	// somebody to look at an unattended approval queue is the wrong errand.
	"approval_timeout": {
		what: "presented an approval that had already expired",
		did:  "The action was refused. The approval was granted earlier and its window had closed by the time the agent redeemed it.",
		next: "Nothing further happens on its own. A fresh approval is needed.",
	},
	"quality_drift": {
		what: "is producing worse output than its baseline",
		did:  "The drift was measured and recorded. No traffic was stopped.",
		next: "Quality drift does not stop anything by itself. It is a signal to look.",
	},
	// `behavior_anomaly` and `excessive_privilege` were here until 2026-08-03
	// and were removed because nothing raises them. Both are concepts of the
	// identity plane, and idryx has no event writer at all: it READS this log
	// to build its graph and answers through its own API. Measured across the
	// producing repositories, neither type is emitted anywhere.
	//
	// A catalog entry is a claim about what another plane did. Keeping one for
	// an event that cannot arrive is the same defect as the four entries this
	// file already carries tests against, only quieter: nobody ever sees it be
	// wrong. If the identity plane grows a writer, add them back by reading its
	// code, not by copying these sentences out of git history.
	// ------------------------------------------- the box's own dependencies
	//
	// Every other entry in this catalog is about the agent: something it did,
	// or something this stack refused it. This one is about the BOX. A
	// dependency it needs died underneath a run that was behaving perfectly,
	// and the subject of the mail is a run that did nothing wrong.
	//
	// It exists because the failure had no event at all. `@decided 2026-08-25`:
	// when an upstream goes down the gateway answers a clean 502 and no plane
	// records it, because the event envelope had no type for the box's own
	// dependency failing, so it gets one.
	//
	// The sentences below are the NEUTRAL ones, for an event that does not say
	// which of three very different things happened. The type alone does not
	// carry enough to say anything more: it covers a call that never happened,
	// a call that went through with nothing governing it, and a call refused by
	// nobody's decision, and those want opposite moves from an operator.
	// [qualify] is what says which, off `data.effect`.
	//
	// They are written out in full here rather than left empty for qualify to
	// fill, because an entry that is only correct when another function also
	// runs is one that renders "What this box already did:" followed by nothing
	// the day somebody reorders two lines in [Event].
	"dependency_failed": {
		what: "was affected by a failure in one of this box's own dependencies",
		did:  "The failure is in something this box depends on, underneath a call this run made. Whether the call still went through, and what it cost, is what an operator needs next, and this event does not say.",
		next: "Nothing automatic. Open the console at this incident to see what the gateway returned for the call: that answer is what decides whether this cost anything and whether any policy saw it.",
	},

	// --------------------------------------------- tokenfuse: retained calls
	//
	// A call the gateway handed to the provider that ended before any answer
	// came back, because the caller left while the provider held the request
	// or the connection broke after it was sent. The gateway cannot tell
	// whether the provider did the work, so it neither settles nor releases
	// the money (tokenfuse invariant 50), keeps it across a restart when its
	// journal has it (invariant 88), and only a person with evidence closes
	// it (invariant 89). Read against tokenfuse's CLAUDE.md for those three
	// invariants and crates/gateway/src/closure.rs at cb15dc9, and against
	// agent-passport SPEC 6.2 as agent-passport#74 registers the two types,
	// per this catalog's rule. tokenfuse emits neither yet: its wire commit
	// follows the registry.
	//
	// @decided 2026-10-12: both go on the bus so a person is told.
	// `call_retained` (medium) asks a person to act soon rather than now;
	// `retained_closed` (high) is banded like `taint_cleared`, because it
	// lifts a money control. Severities are tokenfuse's own and are not
	// chosen here.
	//
	// The sentences below are the NEUTRAL ones, for an event that carries none
	// of what [callRetained] and [retainedClosed] read: the amount, whether
	// the reservation is journaled and listed, which kind of evidence closed
	// it. Written out in full for the reason `dependency_failed` above gives.
	"call_retained": {
		what: "made a call that was sent and never answered, and its money stays reserved until a person closes it",
		did:  "Nothing was charged and nothing was released. The gateway handed the call to the provider and the call ended before any answer came back, because the caller left while the provider held the request or the connection broke after it was sent, so the gateway cannot tell whether the provider did the work or will bill for it. What was reserved for the call stays reserved against the run, and against its business unit when the call charged one.",
		next: "It stays reserved until a person closes it with evidence in the console: the cost the provider's usage or invoice shows, or the provider's word that nothing was charged. Nothing on the gateway settles or releases it on its own, and while it is held the run and its unit have that much less room.",
	},
	// Who closed it is NOT in this event, and that is the registry's boundary
	// rather than a gap here: the gateway verifies a token, not a person, so
	// the person is in the console's own `console_command`
	// (`console.close_retained`), joined to this by `reservation_id`. The
	// mail says where to look rather than leaving the question open. The
	// evidence reference IS in the event and is never mailed
	// (@decided 2026-10-12, see `dataAllowlist`); the fact line says where it
	// is, without a word of it.
	"retained_closed": {
		what: "had a retained reservation closed by a person",
		did:  "A person closed it with evidence through the operator console, and the gateway applied that closure once: what was held for a call whose outcome was unknown is now settled at the amount the evidence shows, or released when the evidence is that nothing was charged. A money control was lifted on a person's word, which is why this is mailed.",
		next: "Nothing further happens on its own, and a restart of the gateway does not bring the reservation back. Who closed it is not in this event: the console's own record of the command, console.close_retained, names the person, joined to this one by the reservation id. If nobody you know made this closure, start there. The gateway checks a token signed with a secret it shares with the console, and it is the console that asks for the passkey.",
	},

	// ---------------------------------------------------------- costcrew
	//
	// The FinOps console. Read against its own code on 2026-08-23, which is
	// what this file requires of a catalog entry, and the one fact that shapes
	// every sentence below is that COSTCREW ENFORCES NOTHING. It records. It
	// has no gateway, no interceptor and no refusal path: `internal/enforce` is
	// a separate binary the console never calls, and everything here is a
	// statement about the console's own record, never about traffic.
	//
	// So no `did` says anything was stopped, and no `next` promises anything
	// will be. The one exception is a suspension, which does stop that agent
	// being given further work by this console, and says so in those words.
	"anomaly_triaged": {
		what: "was given a spend anomaly to investigate",
		did:  "The console assigned it. The money was already spent: an anomaly is found in the bill, after the fact.",
		next: "Nothing expires it. The finding stays open until somebody explains, accepts or dismisses it.",
	},
	"anomaly_explained": {
		what: "wrote up what caused a spend anomaly",
		did:  "The explanation was recorded against the finding. Nothing was refunded and nothing was stopped.",
		next: "The finding stays open until a person accepts or dismisses the explanation.",
	},
	"anomaly_accepted": {
		what: "had its explanation of a spend anomaly accepted",
		did:  "A person closed the finding. The spend stands as explained.",
		next: "Nothing further. The finding is closed and stays in the record.",
	},
	"anomaly_dismissed": {
		what: "had a spend anomaly dismissed",
		did:  "A person closed the finding without accepting the explanation. The spend stands either way.",
		next: "Nothing further. Dismissal closes the finding; it does not undo the charge.",
	},
	// The five that change the roster. An operator reads these to answer "who
	// changed what and does it still add up", so each says who acted where the
	// event carries it.
	"agent_hired": {
		what: "was added to the roster",
		did:  "The console recorded the hire, its guards and its rights. Nothing was provisioned anywhere else.",
		next: "It will be given work on the next sprint plan. Its identity is a name this console chose unless something attested it.",
	},
	"agent_removed": {
		what: "was taken off the roster",
		did:  "The console removed it and no longer publishes its passport. What it did stays on the board and in the journal.",
		next: "Nothing further. Removal does not touch anything it already spent or produced.",
	},
	"agent_transferred": {
		what: "changed hands",
		did:  "The console moved the agent and the work still open on it to the new owner. Work already closed stays charged to whoever authorised it.",
		next: "From here the new owner answers for what it spends. Nothing about the agent's behaviour changed.",
	},
	"agent_rebriefed": {
		what: "had its brief rewritten",
		did:  "The console recorded a new mission, rights or budget guard for it. Only its owner or an admin can do this.",
		next: "The new guard applies from now. A guard is a record, not a limit: this console does not refuse anything when one is passed.",
	},
	"agent_state_changed": {
		what: "was moved on or off the rota",
		did:  "The console recorded the new state with a reason. A suspended agent is given no further work by this console.",
		next: "It stays in that state until somebody changes it back. Suspension is a pause and undoes nothing already done.",
	},
	// The three an operator reads as governance rather than as an incident.
	"budgets_set": {
		what: "had team budgets written against it",
		did:  "The console recorded the budgets. Nothing was pushed to any gateway and no spend was capped.",
		next: "Variance is measured against these from now. Nothing enforces them.",
	},
	"forecast_frozen": {
		what: "had a forecast frozen for the period",
		did:  "The console pinned the forecast so later accuracy is measured against what was actually claimed at the time.",
		next: "Nothing further. The freeze is a record, and the period's accuracy is scored against it when it closes.",
	},
	"sprint_planned": {
		what: "had a sprint approved",
		did:  "The console created the tasks and assigned them. Each carries the guard its analyst was hired with.",
		next: "The work starts against those guards. Passing one is recorded, never refused.",
	},
	"explainer_published": {
		what: "published a written explanation to a team",
		did:  "A person stamped it. Only a stamp publishes: nothing an agent writes leaves the console unreviewed.",
		next: "Nothing further. A stamp is not taken back.",
	},
	"sim_finding": {
		what: "failed a rehearsal",
		// "Production was not touched" was a claim about the operator's setup
		// that this event does not carry: the drill runs against whichever
		// gateway it was pointed at, normally a pre-production one, and
		// nothing here can tell.
		did:  "The drill recorded a guardrail that did not hold, against the gateway it was pointed at.",
		next: "A guardrail that failed a drill will fail the same way in production.",
	},
	// The store's own generated estate, replaced deliberately by a person
	// rather than found broken, the decision-request chain that reviews
	// what an analyst proposes before it reaches an owner, the cadence
	// pair that lets a person opt the crew's own clock-driven run into
	// spending at all, and the one call that same run's own plan may ask
	// of a model beside it. All arrived after the thirteen above: the
	// first when SPEC 6.2 registered it (agent-passport#51, #52), three
	// more when SPEC 6.2 grew the same row again (agent-passport#53,
	// costcrew#23), two more the same way once more (agent-passport#54,
	// costcrew#28), and the last one the same way again
	// (agent-passport#55, costcrew#37). Same rule as everything above it:
	// no `did` says anything was stopped, and no `next` promises anything
	// will be.
	"generated_estate_replaced": {
		what: "had its generated estate replaced with a fresh one",
		did:  "A person did it deliberately, through the runner's -replace-generated flag. Nothing outside the store changed.",
		next: "Nothing, unless nobody expected it. Then it is a person to ask, not a fault to chase.",
	},
	"option_refused": {
		what: "wrote a deliverable whose options the console refused",
		did:  "The deliverable was saved without them, and the task went back to the role that wrote it with the reason attached.",
		next: "Nothing further from this console. The options are rewritten, or the deliverable stands without any.",
	},
	"option_applied": {
		what: "had one of its options stamped",
		did:  "A stamp applied it: the supervisor's own for a class its job decides alone, or an owner's for one carried up in a decision request. What happened next is the class's own, an anomaly explained, a drivers row, a period closed or a forecast frozen; some classes are only recorded.",
		next: "Nothing further from this console. The side effect already happened with the stamp.",
	},
	"decision_requested": {
		what: "sent one owner a decision request for the sprint",
		did:  "The supervisor's pass wrote it, carrying the options whose classes its job hands upward.",
		// costcrew writes a date into the request and enforces nothing by it:
		// no sweeper reads decision_requests.lapses, and the next supervisor's
		// pass rewrites the request with the options still carried. "Lapses
		// after 7 days" would be the same promise "eventually times out" was.
		next: "The owner stamps each option, applying or refusing it. The request names a date after which it counts as lapsed; nothing in the console enforces that date, so an unanswered request stays open until a person answers.",
	},
	"cadence_set": {
		what: "had the console's cadence switch changed",
		did:  "A person set the switch and its ceiling on the /cadence page. That switch is what the runner's -due mode reads before it will spend anything on a clock; nothing runs because of this event by itself.",
		next: "The routine itself runs only when the platform's operator also un-suspends it: this console owns the switch, not the schedule.",
	},
	"crew_ran": {
		what: "had a clock-driven run of the crew finish",
		did:  "The -due -live run priced and ran the sprint's cadence-due tasks under its ceiling. Tasks that would have gone over it were left undone rather than charged for. The cost of what ran is summed once, in micro-dollars, never rounded per task.",
		next: "Nothing further from this console. Nothing is enforced by this event: it records what the run spent and left undone, after the run already finished.",
	},
	"plan_asked": {
		what: "was asked to plan its sprint with a model, beside the deterministic plan",
		did:  "The call is priced against the worst case first. Over the supervisor's own per-task guard, or with no gateway configured, it is refused before being made and costs nothing; otherwise it settles at what the gateway actually spent. Either way the event carries the outcome, the cost in micro-dollars, the sprint and who asked.",
		next: "A person still approves one of the two plans through the unchanged approval; this event applies neither of them, and nothing runs on a clock because of it.",
	},
	// ---------------------------------------- an error budget nobody enforces
	//
	// The quality plane's error budget, and the entry where the honest `did`
	// line is the uncomfortable one. Every other type in this catalog reports
	// something that HAPPENED to the agent: a call refused, a budget cut off, a
	// hold placed. This one reports a MEASUREMENT. verdryx counted the eligible
	// runs in a window, compared the ratio of good ones to the objective, and
	// wrote down how much of the error budget is left. Nothing else occurred.
	//
	// That is not a gap somebody forgot to fill, and the sentences below must
	// not read as though it were. Read against the other planes on 2026-08-26:
	//
	//   - wardryx's decision-path packages, `internal/pdp` and
	//     `internal/policy`, directly import no clock, no randomness, no
	//     network and no database, which `scripts/decision-path-purity.sh` in
	//     that repository enforces, so a number computed somewhere else is not
	//     one they can consult. Take the limit of that as wardryx's own
	//     CLAUDE.md states it: the gate checks DIRECT imports, there is a
	//     transitive path to a database through the approval branch, and the
	//     honest claim is about the decision code's own determinism rather than
	//     about every decision ever made.
	//   - verdryx writes no policy. Grepped there the same day: not one of the
	//     four indicators this type names appears in that repository's code
	//     yet, let alone anything that acts on them.
	//   - and there is no autonomy tier anywhere in this stack to lower.
	//
	// An entry implying the agent had been restrained would be the 2026-08-03
	// defect again, where four entries described a consequence the producing
	// plane does not have, and it would be worse than any of those four: an
	// operator told the estate has already reined an agent in has been given a
	// reason not to do the thing this mail exists to prompt.
	//
	// It arrives on two triggers only, "exhausted" and "fast_burn", and
	// [sloBurn] is what tells them apart. A SLOW burn is computed and never
	// reaches this bus. Severity in this estate is fixed per type rather than
	// chosen at the emission site, so one type is one paging band, and "your
	// budget will be gone by Friday" does not belong in the band of "your budget
	// is gone": the slow figure lives in verdryx's report and its JSON output,
	// where a dashboard reads it, and it is deliberately not an alert. That is
	// the generalisation of tokenfuse's own lesson from 2026-08-03, when
	// `breaker_tripped` was lowered from critical, because a type that pages for
	// the design working teaches an operator to filter the sender.
	//
	// One condition makes those denials conditional, and every sentence that
	// denies something says so: [wardryxHold]. Wardryx 2.5.0 can read verdryx's
	// event file when it is started with `WARDRYX_SIGNAL_EVENTS`, and a policy of
	// its own with a `hold_if_signal` rule on `slo_burn` then puts the agent's
	// tool calls to a person while the budget is spent (its README, "An error
	// budget that puts an agent on hold"). That is a hold under Wardryx's own
	// policy, not a stop and not a demotion, and it is off unless somebody set it,
	// so the default box is still the one these sentences describe. The event
	// cannot tell which box it is on, though, and "there is no control in this
	// stack that a budget feeds into" was a flat statement that was false on the
	// box that had switched it on. The first bullet above predates that signal.
	// `TestSLOBurnDenialsNameTheWardryxHold` holds it.
	//
	// The sentences here are the NEUTRAL ones, for an event that does not say
	// which trigger fired. They are written out in full rather than left for
	// [sloBurn] to fill, for the reason `dependency_failed` above gives: an
	// entry that is only correct when another function also runs is one that
	// renders "What this box already did:" followed by nothing the day somebody
	// reorders two lines in [Event].
	"slo_burn": {
		what: "has an error budget this box was told about",
		did:  "Nothing. The quality plane measured the objective over its window and worked out how much of the error budget is left. That measurement is the whole of what happened: the quality plane stopped no traffic, wrote no policy and lowered nothing about this agent, and by default no control in this stack reads a budget. " + wardryxHold + " What to do about it is a decision nobody has made yet.",
		next: "Nothing happens by itself beyond the Wardryx hold named above, where this box has it on. This event does not say whether the budget is already gone or is only being spent too fast, and those are a statement about the past and a forecast, so open the console at this incident rather than reading one of them into it.",
	},

	// ------------------------------------------------------------- typryx
	//
	// typryx answers a typed question (a choice, a score, or a yes/no) with a
	// probability. It is an optional add-on (agent-passport SPEC.md 6.2): a
	// stack that never wired it in emits none of these four, and
	// @decided 2026-09-26 its journal moves onto the shared bus in all three
	// launchers. Read against typryx's own code
	// (internal/record/record.go, internal/service/service.go), the same
	// rule every entry in this catalog is held to.
	//
	// `typed_answer` and `typed_unanswered` are single, fixed sentences: an
	// answer or its absence is one fact, not several outcomes needing a
	// branch the way `dependency_failed` and `slo_burn` do. `typed_refused`
	// is the one that branches, in [typedRefused] below, because typryx's
	// own refusal reasons want opposite operator responses: a cap an
	// operator set on purpose reads nothing like a caller sending a
	// malformed question. `calibration_drift`'s three named facts (which
	// group, which metric, what value) come from [factLine]'s own
	// `calibrationFacts`, not from a branch here, because they are
	// additional detail rather than a different MEANING of the type: every
	// calibration_drift event says the same thing happened, a measured
	// group crossed a bound, whichever bound it was.
	"typed_answer": {
		what: "was given a typed answer with a probability behind it",
		did:  "typryx answered the question and recorded the probability distribution behind it. Nothing else happened.",
		next: "Nothing automatic. The answer sits in typryx's ledger until a later outcome is recorded to score it against.",
	},
	"typed_unanswered": {
		what: "asked a typed question that came back with no usable answer",
		did:  "Nothing automatic. A backend was reached, but gave nothing typryx could use as an answer, so none was recorded.",
		next: "Nothing further from typryx. A reason that repeats across many asks is usually the backend or the template, not the agent.",
	},
	// The neutral base for a refusal reason [typedRefused] does not know.
	// typryx refuses an ask before any backend is called for several
	// distinct reasons (a cap, a malformed question, an unregistered
	// template, freeform switched off); naming none of them here and
	// letting the reason decide is the same discipline `dependency_failed`
	// and `slo_burn` already hold themselves to.
	"typed_refused": {
		what: "asked a typed question that never reached a backend",
		did:  "typryx refused the ask before any backend was called. Nothing was spent on it.",
		next: "Nothing automatic. Open the console at this incident to see why.",
	},
	// A measurement, never an enforcement (typryx's own invariant: a
	// calibration verdict is reported and nothing here turns it into a cap
	// change or a deny). The group and the metric that crossed are named by
	// `calibrationFacts` in a separate fact line, off the event's own
	// `bounds_crossed`, never a bound this file would have to keep in sync
	// with typryx's own configuration.
	"calibration_drift": {
		what: "has a group of typed answers whose calibration crossed a configured bound",
		did:  "typryx's calibration check measured this template, backend and model group against its own ledger of outcomes and found it crossed the bound configured for it. Nothing about the deployment changed: typryx never turns a calibration verdict into an enforcement.",
		next: "Nothing automatic. Open the console at this incident to see the group and the numbers behind it.",
	},

	// ------------------------------------------------------- agent-conform
	//
	// agent-conform is the on-box hash-chain verifier
	// (`agent-conform watch-dir`, agent-stack-go cmd/agent-conform/watchdir.go
	// at v1.1.0), an optional add-on registered in agent-passport SPEC.md
	// 6.2: a stack that does not run it emits neither of these. It verifies
	// the `prev_hash` chain of every stream in the bus directory and writes
	// what it finds to its own stream, agent-conform.ndjson. Both types are
	// described here (@claude 2026-10-04, asked for by that day's estate audit
	// plan), because before this they mailed as the generic fallback, which
	// names no stream and no line.
	//
	// What each one is evidence OF is kept as narrow as the verifier's own
	// record of it (SPEC 6.2): a break is evidence that the stream was edited
	// after it was written or that two writers interleaved in it, and the
	// verifier does not say which or who; an unchained stream is NOT a break,
	// prev_hash being optional, and what it costs is that an edit to it would
	// not be seen. Which stream and which line are in the subject and the
	// fact line, off [conformFacts] and [conformSubject], never from a hash
	// the verifier clipped.
	"chain_broken": {
		what: "found a break in the hash chain of an event stream",
		did:  "Nothing. agent-conform read the stream and found a line whose prev_hash does not match the hash of the line before it, and reported that. It repairs, quarantines and stops nothing, and this box did not either. The line named is the first break; the count is how many the file holds.",
		next: "Nothing automatic. A break is tamper-evidence, not a verdict: the stream was edited after it was written, or two writers interleaved in it, and the verifier does not say which, or who. Check the verifier's own stream (agent-conform.ndjson in the same directory) and the pod or service log of whatever runs agent-conform watch-dir, then what wrote to that file around that line.",
	},
	"chain_unchained": {
		what: "found an event stream with no hash chain",
		did:  "Nothing. agent-conform read the stream and found events but not one carries a prev_hash, so there is no chain to check. It reports that and changes nothing.",
		next: "Nothing automatic. This is not a break: prev_hash is optional on an event. It does mean an edit to this stream would not be detected, because there is no chain to break. If the writer of this stream is meant to chain it, check that writer's configuration and version; if it is not, this is expected.",
	},
	// keyryx's nine types (agent-passport SPEC.md 6.2, reserved until its first
	// release, @decided 2026-10-18, which came the same day as v0.1.0) and
	// agent-conform's chain_restarted. Each
	// says what happened, what this box did and what happens if nobody acts.
	// `what` names the stream when a subject shows one (keyryxSubject); the
	// severity is the producer's, never chosen here.
	"witness_stream_rewritten": {
		what: "found that bytes an event stream had already held have changed",
		did:  "Nothing. keyryx's witness read the stream, compared it with a checkpoint or an observation it had kept, and found that the bytes it covered are not the bytes it read before. It repairs, quarantines and stops nothing, and this box did not either.",
		next: "Nothing automatic. A changed covered byte is tamper evidence, not a verdict: an earlier line was edited after it was signed or witnessed, or something rewrote the file. Check the witness's own log (keyryx.ndjson and the witness's data directory) and the producer's checkpoint file, then who can write to that stream.",
	},
	"witness_stream_truncated": {
		what: "found an event stream holding fewer lines than when it was last read",
		did:  "Nothing. keyryx's witness found the stream shorter than the lines it had already witnessed. It reports that and changes nothing, and this box did not either.",
		next: "Nothing automatic. Lines were removed from the end of the stream, or its writer restarted on a shorter file. Check the producer's own log and its checkpoint file, and whether anything else wrote to the file's directory around that time.",
	},
	"witness_chain_restarted": {
		what: "found that the hash chain of an event stream starts again",
		did:  "Nothing. keyryx's witness found a line that begins a new chain partway through a stream and reported it. It changes nothing, and this box did not either.",
		next: "Nothing automatic. A restart is what a writer does when it reopens a stream it cannot chain from, and a resume checkpoint explains it. Where this event is high, no resume checkpoint explains the restart: check the writer's log for that time, then whether lines were removed before this one.",
	},
	"witness_checkpoint_invalid": {
		what: "found a signed checkpoint that does not verify",
		did:  "Nothing. keyryx refused the checkpoint: its signature, its chain or the bytes it covers did not check out. It was not used as evidence, and this box did not use it either.",
		next: "Nothing automatic. A checkpoint that fails to verify is a broken writer or a file someone else put in the checkpoints directory. Check which key it names, the writer's version and log, and who can write to the checkpoints directory.",
	},
	"witness_checkpoint_unsigned": {
		what: "found a checkpoint written without a signature",
		did:  "Nothing. The writer could not sign the checkpoint, most likely because its key is past its not-after time, and keyryx reported it as unsigned. It is never reported as valid, and this box does not count it as coverage.",
		next: "Nothing automatic. Renew or rotate the writer's key. Until then this stream has no signed checkpoint, which is what the checkpoint gate checks when it is switched on.",
	},
	"witness_root_missing": {
		what: "found an event stream that grew with no new record-plane root",
		did:  "Nothing. keyryx's witness saw the stream grow and no new trailryx store root appeared within the expected interval. It reports the gap and changes nothing, and this box did not either.",
		next: "Nothing automatic. The record plane may be behind the stream, or it may have stopped sealing. Check trailryx-node's own log and whether its import of the stream is running.",
	},
	"witness_root_equivocated": {
		what: "found two different record-plane roots for one size of the trail",
		did:  "Nothing. keyryx's witness saw two roots for the same segment count and reported both. It does not decide which is genuine, and this box did not either.",
		next: "Nothing automatic. Two roots for one size is evidence that the record was rewritten or that two roots were issued for it. Check the record plane's own records for that segment count and who had write access to it.",
	},
	"key_rotated": {
		what: "rotated a signing key",
		did:  "Nothing. keyryx issued a new key for this name and kept the previous one valid for an overlap. This event says which key is new and which one it replaced.",
		next: "Nothing. This is expected after a rotation. A signature made with the previous key stays checkable until its overlap ends, so check it only if the rotation was not planned.",
	},
	"key_revoked": {
		what: "revoked a signing key",
		did:  "Nothing here. keyryx took the key out of every key set it publishes at once, so the key is no longer published and nothing new is accepted under it. This box holds no keys and did nothing to them.",
		next: "Check whether the revocation was planned. For a held key, a verifier stops accepting what it signed once it refreshes its copy of the key set. For a delegated key, keyryx keeps serving the statement that certified it together with revoked_at, so a verifier can still tell what it signed before that time from what came after. Either way, check what the key was used for, and anything it signed after it was compromised, if that is why it was revoked.",
	},
	// vouchryx's three types (agent-passport SPEC.md 6.2), read against the
	// code that writes them (vouchryx 22ad735: internal/api's tokenExchange,
	// revoke, tokenClientCredentials and the cross-app grant). vouchryx files a
	// revocation only when it names an agent as its subject (`emit` drops any
	// other), so delegation_revoked is always a revocation of that agent's
	// tokens issued before it, whether or not it also names a jti. The severities
	// are vouchryx's own (`severityFor`). Which grant, which kind of refusal,
	// whether a revocation is a ban and whether it reached disk are selected by
	// [vouchryxQualify] from closed sets of vouchryx's own values, and none of
	// those values is printed; `detail` (an error string), the scopes asked for
	// and held, the audience and a revoker's `reason` (free text an operator
	// typed) are never read. The generic per-key line still prints `actor` and
	// `org`, which are already allowlisted and shape checked.
	"delegation_issued": {
		what: "was issued a delegated token by vouchryx",
		did:  "Nothing. vouchryx checked the request and issued a short-lived token bound to the key the agent proved it holds. This is the delegation service working.",
		next: "Nothing. An issue is expected whenever an agent is given authority. Look at it only if this agent should not be acting for anyone right now.",
	},
	"delegation_denied": {
		what: "was refused a token by vouchryx",
		did:  "vouchryx refused the request and issued nothing. The caller was told only a coarse OAuth error; which check refused it is in vouchryx's own log and event.",
		next: "Nothing automatic. A single refusal is often a misconfigured client. Refusals that repeat for one agent are an agent asking for authority it was not given, or something using its name. Check vouchryx's log for this agent.",
	},
	"delegation_revoked": {
		what: "had its delegated authority revoked in vouchryx",
		did:  "Someone holding a vouchryx revoke key revoked every token issued so far that names this agent anywhere in a delegation chain. Enforcement points that poll vouchryx's revocation list refuse those tokens once they next read it.",
		next: "Nothing automatic. Check that the revocation was planned, and if it answered a compromise, what this agent did before it. A token issued to this agent after the revocation is not covered by it unless the agent was also banned.",
	},
	// idryx's level for one agent (agent-passport SPEC 6.2). The sentence that
	// names the levels is [riskQualify]'s; `reasons` and every other member of
	// `data` stay out of the mail.
	"agent_risk": {
		what: "has a risk level from Idryx",
		did:  "Nothing. Idryx reads and scores; it changes no permission, no directory and no agent.",
		next: "Nothing automatic. Scoring an agent does not stop it. The reasons for the level are not in this mail: they are in Idryx's record for this agent.",
	},
	// The broker's two records about how a tool call ended (agent-passport
	// SPEC 6.2). The wording claims what the event says and nothing about which
	// release writes it.
	"tool_call_cancelled": {
		what: "had a tool call cancelled by its caller",
		did:  "Nothing. The caller asked for the call to stop before an answer came back.",
		next: "Nothing automatic. A request to stop is no evidence that the tool stopped, so the tool may have run: check what it was meant to change before it is run again.",
	},
	"tool_call_outcome": {
		what: "made a tool call that got no answer, and the tool may have run",
		did:  "Nothing. The broker waited, got no answer it could use, and told the caller so.",
		next: "Nothing automatic. The tool may have run: check what it was meant to change before it is run again.",
	},
	"chain_restarted": {
		what: "found a hash chain starting again partway through an event stream",
		did:  "Nothing. agent-conform read the stream and found a line that begins a new chain after the first line. It reports that and changes nothing, and this box did not either.",
		next: "Nothing automatic. A restart is not a break: a resume checkpoint explains it when the writer reopened a stream it could not chain from. This event is high only when no resume checkpoint explains the restart, which means the writer may have lost its place or lines were removed before this one. Check the writer's log for that time.",
	},
}

// qualify adjusts a phrasing where the EVENT carries something that changes
// what it means, rather than letting the type alone decide.
//
// Two types need it today, and they need it for the same reason: one type over
// several outcomes an operator must not confuse, with the catalog keyed on type
// alone, so without this the mail would have to pick one of them and be wrong
// about the rest.
//
// `dependency_failed` covers three, and the worst of those confusions is the
// middle one: told "a call failed" when the truth is "the call went through and
// no policy examined it", an operator goes looking for a broken agent and never
// learns their estate spent an interval ungoverned. `slo_burn` covers two, an
// objective already missed against one being missed faster than its window
// allows, which are a statement about the past and a forecast: they want
// different moves and only one of them still has time in it.
//
// It reads `data` and renders NONE of it. Every sentence below is this file's
// own prose, selected by matching a closed set of values, so nothing a producer
// wrote reaches a mailbox and `dataAllowlist` is untouched. That is not a
// stylistic preference: `data.detail` on `dependency_failed` is a transport
// error string, which is exactly the "text somebody else wrote" the allowlist
// exists to keep out, and adding any key to that list is a decision CLAUDE.md
// sends to the user rather than a thing a change like this may do on its way
// past. The same answer covers `slo_burn`'s eleven fields, nine of which are
// numbers an operator would quite like to see, which is what makes that type
// the tempting one.
func qualify(e event.Event, p phrasing) phrasing {
	switch e.Type {
	case "dependency_failed":
		return dependencyFailed(e, p)
	case "slo_burn":
		return sloBurn(e, p)
	case "budget_threshold":
		return budgetThreshold(e, p)
	case "typed_refused":
		return typedRefused(e, p)
	case "chain_broken", "chain_unchained":
		return conformSubject(e, p)
	case "call_retained":
		return callRetained(e, p)
	case "retained_closed":
		return retainedClosed(e, p)
	case "witness_stream_rewritten", "witness_stream_truncated", "witness_chain_restarted",
		"witness_checkpoint_invalid", "chain_restarted":
		return keyryxSubject(e, p)
	case "key_rotated", "key_revoked":
		return keySubject(e, p)
	case "delegation_issued", "delegation_denied", "delegation_revoked":
		return vouchryxQualify(e, p)
	case "agent_risk":
		return riskQualify(e, p)
	case "tool_call_cancelled":
		return cancelledQualify(e, p)
	case "tool_call_outcome":
		return outcomeQualify(e, p)
	default:
		return p
	}
}

// typedRefused says which of typryx's own reasons stopped an ask before any
// backend was called, off `data.reason`. Read from internal/service/service.go
// on 2026-09-26. Named plainly rather than left as one generic "was refused",
// because a cap the operator configured on purpose and a caller sending a
// malformed question want opposite responses, and an operator who cannot
// tell them apart from the subject line has to open the console for every
// one of them.
//
// A `bad_run_id` refusal never reaches here: it is refused at the API/MCP
// boundary before `Service.Ask` runs, so it never reaches `Journal.Refused`
// and never becomes a `typed_refused` event on the bus.
//
// A reason this switch does not recognise keeps the base catalog entry's
// neutral wording rather than guessing, the same fallback [dependencyFailed]
// and [sloBurn] already use for an outcome outside the set their own
// contracts name.
func typedRefused(e event.Event, p phrasing) phrasing {
	switch reason, _ := e.Data["reason"].(string); reason {
	case "over_hourly_cap":
		p.what = "hit typryx's hourly call cap"
		p.did = "The ask was refused before any backend was called: this deployment's hourly cap on typryx calls is already spent."
		p.next = "Nothing automatic. Calls refused this way resume once the hour rolls over, or when the cap is raised."
	case "over_daily_spend_cap":
		p.what = "hit typryx's daily spend cap"
		p.did = "The ask was refused before any backend was called: this deployment's daily USD spend cap for typryx is already reached."
		p.next = "Nothing automatic. Calls refused this way resume once the day rolls over at UTC midnight, or when the cap is raised."
	case "unknown_template":
		p.what = "asked for a typed-answer template this deployment does not have registered"
		p.did = "The ask named a template id typryx's registry does not recognise, so no backend was called."
		p.next = "Nothing automatic. Check the template id the caller used against what this deployment has registered."
	case "freeform_disabled":
		p.what = "asked a freeform typed question on a box that has freeform switched off"
		p.did = "The ask was refused: this deployment has not set TYPRYX_ALLOW_FREEFORM."
		p.next = "Nothing automatic. Freeform stays off until an operator turns it on."
	case "bad_state", "state_too_large":
		p.what = "sent typryx a state it could not use"
		p.did = "The ask was refused before any backend was called: the state either did not parse or was larger than this deployment allows."
		p.next = "Nothing automatic. Check what the caller sent against this template's fields and typryx's state size limit."
	case "bad_question":
		p.what = "asked a malformed typed question"
		p.did = "The ask was refused before any backend was called: the question itself did not parse."
		p.next = "Nothing automatic. Check the shape of the question the caller sent."
	}
	return p
}

// dependencyFailed says which of three outcomes a failed dependency produced,
// off `data.effect`.
func dependencyFailed(e event.Event, p phrasing) phrasing {
	dep := dependencyName(e)

	// The three the contract names, plus the honest neutral for anything else.
	// A `default` that guessed at one of the three would be the fallback
	// problem in miniature: a confident sentence about somebody else's system,
	// with nothing behind it.
	switch effect, _ := e.Data["effect"].(string); effect {
	case "allowed_ungoverned":
		p.what = "was let through with no policy applied to it"
		p.did = "It let the call through: " + dep + " could not be reached, this gateway is configured to fail open, and it synthesized an allow in place of a decision. Nothing examined this call, and no policy of yours said yes to it."
		p.next = "While that plane stays unreachable every further call is let through the same way, and nothing goes back afterwards to mark which ones they were. A gateway failing open reports exactly what a governed one reports, which is why this arrives as mail rather than as a number on a dashboard."
	case "denied_unasked":
		p.what = "was refused because no policy plane could be asked about it"
		p.did = "It refused the call: " + dep + " could not be reached, this gateway is configured to fail closed, and it synthesized a deny in place of a decision. No policy refused this call. Nothing examined it, and the same call may well be allowed the moment that plane answers again."
		p.next = "Every call that needs a decision is refused the same way until it answers. This is an outage in the box's own dependency and not an agent doing something it should not, so freezing the agent is the wrong move here."
	case "call_failed":
		p = callFailed(e, p, dep)
	default:
		p.did = "The failure is in " + dep + ", underneath a call this run made. Whether the call still went through, and what it cost, is what an operator needs next, and this event does not say."
	}
	return p
}

// callFailed describes what the response stage establishes, without treating
// a transport error as proof that no provider work or charge occurred.
// @codex 2026-09-19: read against TokenFuse SettleGuard and the D9 real-HTTP
// probes. A send failure may retain exposure; a broken 2xx body may cost the
// reported usage or estimate. Neither is an unconditional refund.
func callFailed(e event.Event, p phrasing, dep string) phrasing {
	stage, _ := e.Data["stage"].(string)
	if stage == "response" {
		p.what = "was refused by a dependency of this box"
		p.did = "The call reached " + dep + ", which answered and refused it, and the agent was given that refusal through this gateway rather than an answer. The run was charged only what the provider reported generating, which for a refusal is usually nothing, and the rest of the money reserved against the run was released."
		p.next = "Nothing automatic. A refusal that repeats is the provider rate-limiting this box, a model id the provider no longer serves, or the provider down; the status in the event's detail says which."
		return p
	}
	if stage == "stream" {
		p.what = "had its answer cut off part way through"
		p.did = "Part of the answer had already reached the agent when " + dep + " broke, so this is not a call that never happened, and it was not free either: what the provider reported as used is charged to the run, and a stream that started successfully and then reported no usage at all is charged the estimate that was reserved for it."
		p.next = "Nothing automatic. The agent is holding a truncated answer rather than an error, which is the part worth looking at: a run that reads it as a whole one carries on from half a result."
		return p
	}
	if stage == "response_body" {
		p.what = "received an incomplete answer from a dependency of this box"
		p.did = "The response body from " + dep + " broke, so the agent received an error. A successful response is charged at reported usage or, if that is unavailable, the reserved estimate. A refused response is charged only for reported usage."
		p.next = "Inspect the run's recorded charge before retrying; an incomplete answer does not mean the provider did no work."
		return p
	}
	p.what = "could not be served, because a dependency of this box failed"
	p.did = "The agent received an error from this gateway rather than an answer from " + dep + ". This event does not establish whether the provider accepted the request. Check the run's charge and reservation: an uncertain outcome may keep its reserved exposure until reconciled."

	p.next = "Nothing automatic. The agent has an error rather than an answer, and whether it retries or stops is up to the agent."
	return p
}

// dependencyName is which of the box's own dependencies died, in this file's
// words rather than the producer's.
//
// An operator's first question on this type is who to call, and provider and
// policy plane are two different people. The value is matched against a closed
// set and a NAME OF OUR OWN is returned, which is why `dependency` is not in
// `dataAllowlist`: nothing a producer wrote is rendered, so there is no value
// here to shape-check, cap or escape.
//
// A dependency this build has not heard of is described as one rather than
// named. The producer may grow a third before this file learns of it, and a
// guessed name is worse than a general one, while dropping the sentence
// altogether would leave the operator with no idea what broke.
func dependencyName(e event.Event) string {
	switch d, _ := e.Data["dependency"].(string); d {
	case "provider":
		return "the provider"
	case "policy_plane":
		return "the policy plane"
	default:
		return "a dependency of this box"
	}
}

// wardryxHold is the one condition under which a budget feeds into a decision,
// and the sentence the slo_burn entry carries wherever it denies a consequence.
// It is a possibility and never a claim: the event cannot see Wardryx's
// environment or its policy, so it says what the setting does and that it does
// not know whether it is on. The two names in it are what an operator greps for
// on their own box.
const wardryxHold = "The one exception is Wardryx: started with WARDRYX_SIGNAL_EVENTS and given a hold_if_signal rule on slo_burn, it puts this agent's tool calls to a person while the budget is spent, and this event does not say whether this box has that on."

// sloBurn says WHICH objective and WHICH of the two triggers, because those are
// the two questions an operator asks on this type: which one, and is it already
// missed or about to be.
//
// The `did` line is deliberately untouched by either branch. The trigger changes
// what is TRUE about the budget and changes nothing about what was done, which
// on this type is nothing at all by the quality plane (and the `next` lines
// point back to [wardryxHold] for the one plane that may act on it), and a
// `did` that varied with the trigger would
// be this file inventing a consequence for the louder of the two.
//
// Neither answer is the producer's bytes. The objective's name comes from
// [objectiveName], a closed set matched to this file's own words in the same way
// [dependencyName] works, and the trigger picks between two sentences written
// here. So `sli` and `trigger` are controls for the phrasing and not values for
// the operator to read, and neither belongs in `dataAllowlist`: there is nothing
// here to shape-check, cap or escape.
//
// A trigger this build does not know keeps the neutral sentences rather than
// picking one of the two, for the reason [dependencyFailed]'s default gives.
// "Already missed" and "on course to be missed" are a fact and a forecast, and
// guessing which a future producer meant is the fallback problem in miniature.
// A SLOW burn lands there too, and that is correct rather than a gap: the
// contract emits this type on "exhausted" and "fast_burn" only, so an event
// carrying a slow burn is a producer that has broken it, and this build must not
// grow a confident description for a case it has agreed never to be paged about.
func sloBurn(e event.Event, p phrasing) phrasing {
	obj := objectiveName(e)

	switch trigger, _ := e.Data["trigger"].(string); trigger {
	case "exhausted":
		p.what = "has spent its whole error budget on " + obj
		p.next = "Nothing happens by itself beyond the Wardryx hold named above, where this box has it on. This is a statement about runs that have already happened, so it does not improve on its own: the objective stays missed until enough good runs push the bad ones out of the window it was measured over. What to do about that is a decision for a person, and the console at this incident is where the runs behind the number are."
	case "fast_burn":
		p.what = "is spending its error budget on " + obj + " far faster than the window allows"
		p.next = "Nothing happens by itself beyond the Wardryx hold named above, where this box has it on. The budget is not gone yet and at this rate it will be, well before the window ends, which is the part of this there is still time to act on. The runs spending it are running now, so the console at this incident is where to see which of them are failing and whether this is one bad change or something spread across the fleet."
	default:
		p.what = "raised an error budget signal about " + obj
	}
	return p
}

// objectiveName is which service level objective the budget belongs to, in this
// file's words rather than the producer's.
//
// "Which objective" is the first question this type raises, and the four are
// read by different people: a containment budget and a cost budget say very
// different things about the same agent on the same day. The value is matched
// against a closed set and a NAME OF OUR OWN is returned, which is why `sli` is
// not in `dataAllowlist`, exactly as [dependencyName] is the reason `dependency`
// is not. One mechanism for turning a control value into prose, not two.
//
// The names are the indicator said in English and nothing more. Each one could
// carry its formula ("the share of runs that finished the job"), and that would
// be this file making a claim about verdryx's arithmetic: grepped there on
// 2026-08-26, none of the four indicators exists in that repository's code yet,
// so a definition written here would be a guess dressed as a description, which
// is what this catalog's own rule forbids. What the ratio counts is verdryx's to
// state, in its report and in the console; what the mail owes the reader is
// which of the four this one is.
//
// An objective this build has not heard of is described as one rather than
// named, for [dependencyName]'s reason: a guessed name is worse than a general
// one, and dropping the phrase would leave the operator holding a budget with no
// idea what it was a budget for.
func objectiveName(e event.Event) string {
	switch sli, _ := e.Data["sli"].(string); sli {
	case "task_success":
		return "task success"
	case "quality_floor":
		return "the quality floor"
	case "containment":
		return "containment"
	case "cost_discipline":
		return "cost discipline"
	default:
		return "an objective this build does not have a name for"
	}
}

// qualify adjusts a phrasing where the EVENT carries something that changes
// what it means, rather than letting the type alone decide.
//
// One case today, and it was a live falsehood reaching a mailbox.
// budget_threshold's sentence promises "further calls are refused with a hard
// 402", which is true of the gateway that raises it and false of costcrew,
// which maps its own guard_passed onto the same shared word. That console has
// no refusal path at all: it records that an agent went past its guard and
// does not stop it, and it stamps `enforced: false` on the event to say so.
// The field exists precisely so a reader does not have to know which producer
// sent it.
//
// This reads the field and never renders it: what may reach a mailbox is
// governed by dataAllowlist, and nothing here adds to that.
func budgetThreshold(e event.Event, p phrasing) phrasing {
	enforced, present := e.Data["enforced"].(bool)
	if !present || enforced {
		return p
	}
	p.did = "Nothing. The plane that raised this records budgets and does not enforce them."
	p.next = "Nothing is refused when the budget is gone. This is a record that a guard was passed, not a limit that will bite."
	return p
}

// callRetained puts the amount held into the subject, and says what a restart
// and the console's list do to this one reservation, off
// `data.amount_microusd`, `data.journaled` and `data.listed`.
//
// The two booleans choose a sentence and are never printed, which is why
// neither is in [dataAllowlist]: the reading [budgetThreshold] gives
// `enforced`. A value that is absent or not a boolean says nothing either way,
// because "survives a restart" and "cannot be closed" are claims, and an event
// that does not make one gets no sentence that does. Read against tokenfuse
// invariant 88 (a journaled reservation is put back at startup; without the
// journal a restart forgets the exposure) and invariant 89 (`MAX_RETAINED`
// bounds what is listed, never what is held, and only a listed one can be
// closed).
func callRetained(e event.Event, p phrasing) phrasing {
	if v, ok := allowlisted(e, "amount_microusd"); ok {
		if n, ok := wholeCount(v, 0); ok {
			p.what = "made a call that was sent and never answered, and " + usdAmount(n) + " stays reserved until a person closes it"
		}
	}
	switch journaled, ok := e.Data["journaled"].(bool); {
	case ok && journaled:
		p.did += " The reservation is in the gateway's journal, so it survives a restart of the gateway."
	case ok:
		p.did += " The reservation did not reach the gateway's journal, so it lasts only as long as this gateway process: a restart forgets it, the money stops being held although the provider may already have billed the call, and there is then nothing left to close."
	}
	if listed, ok := e.Data["listed"].(bool); ok && !listed {
		p.next = "It cannot be closed from the console: the gateway's list of retained calls was full when this one was retained, so it is not on the list a closure is made from, and the money is still held. Nothing on the gateway settles or releases it on its own, and while it is held the run and its unit have that much less room."
	}
	return p
}

// retainedClosed names the reservation, the kind of evidence and the amount
// settled in the subject, off `data.reservation_id`, `data.evidence_kind` and
// `data.settled_microusd`.
//
// `evidence_kind` is a control for the phrasing, matched against tokenfuse's
// closed set (`observed`, `no_charge`) and turned into this file's own words,
// so it is never printed and is not in [dataAllowlist], exactly as
// [dependencyName] treats `dependency`. A kind this build does not know keeps
// the neutral sentence and adds no "as ...": guessing which kind a future
// producer meant is the fallback problem in miniature. An observed closure is
// spend: tokenfuse settles the run's half at the observed cost and writes it
// to the trace and the Cloud the way a settled call's row is written; a
// no-charge closure releases and writes no row.
func retainedClosed(e event.Event, p phrasing) phrasing {
	what := "had a retained reservation closed by a person"
	if id, ok := reservationID(e); ok {
		what = "had retained reservation " + id + " closed by a person"
	}
	switch kind, _ := e.Data["evidence_kind"].(string); kind {
	case "observed":
		what += " as observed"
		p.did = "A person closed it with evidence through the operator console, and the gateway applied that closure once: the evidence showed what the provider charged, so that amount is charged to the run in place of what was held, and recorded as spend the way a settled call is. A money control was lifted on a person's word, which is why this is mailed."
	case "no_charge":
		what += " as no charge"
		p.did = "A person closed it with evidence through the operator console, and the gateway applied that closure once: the evidence was that the provider charged nothing, so nothing is charged and what was held is released. A money control was lifted on a person's word, which is why this is mailed."
	}
	if v, ok := allowlisted(e, "settled_microusd"); ok {
		if n, ok := wholeCount(v, 0); ok {
			what += ", settling " + usdAmount(n)
		}
	}
	p.what = what
	return p
}

var fallback = phrasing{
	what: "raised an event this build does not have a description for",
	did:  "Nothing automatic.",
	next: "Open the console to see what the plane that raised it says about it.",
}

// Event renders one event into a message.
//
// `owner` is empty unless a passport directory was configured and had one: this
// process never invents an owner, and a mail with no owner line is better than
// a mail naming the wrong team at three in the morning. An owner that is too
// long or shaped wrong (see [sanitizeOwner]) is treated exactly the same way:
// dropped, never truncated or escaped into something that still reads like a
// real one.
//
// `around` is what else the notifier has seen recently. An alert about one
// agent is a fact without a situation, and the first thing the operator wants
// to know is whether this is one bad night or the first of several.
func Event(cfg Config, e event.Event, now time.Time, owner string, around []Around) Message {
	owner = sanitizeOwner(owner)
	subject := rule.Subject(e)
	p, known := catalog[e.Type]
	if !known {
		p = fallback
	}
	// Before `head`, deliberately: [qualify] may change `what`, and on this
	// type it is the SUBJECT LINE that has to be right first. A mailbox is read
	// as a list of subjects before any one of them is opened, and "was let
	// through with no policy applied to it" and "could not be served" are read
	// differently at three in the morning.
	p = qualify(e, p)

	head := fmt.Sprintf("[%s] %s %s", boxName(cfg), shortID(subject), p.what)
	if !known {
		// The TYPE is producer-written too, and this is the one branch that
		// puts it in the subject line, so it needs the same treatment as the
		// ids beside it. A known type never reaches a header: what is rendered
		// then is this file's own sentence for it.
		head = fmt.Sprintf("[%s] %s: %s", boxName(cfg), shortID(subject), shortID(e.Type))
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s.\n", describe(e), p.what)
	if facts := factLine(e); facts != "" {
		fmt.Fprintf(&b, "%s\n", facts)
	}
	// The key an operator acknowledges this condition by, copied from here.
	// Only when it is shape-safe and the command would accept it: --ack
	// refuses a key with a space, so a line offering one is a line to a dead
	// end.
	if key, ok := safeID(rule.Key(e)); ok && !strings.Contains(key, " ") {
		fmt.Fprintf(&b, "Key: %s\n", key)
	}
	if !identifiersAreSafe(e) {
		b.WriteString(unusableIDNote)
	}
	fmt.Fprintf(&b, "\nWhat this box already did: %s\n", p.did)
	fmt.Fprintf(&b, "\nIf nobody acts: %s\n", p.next)

	if owner != "" {
		fmt.Fprintf(&b, "\nAnswerable for it: %s\n", owner)
	}

	if len(around) > 0 {
		b.WriteString("\nAround it right now:\n")
		for _, a := range around {
			// The agent id of a context row comes off the same log as the one
			// the alert is about, so it gets the same treatment. `Label` and
			// `What` do not: `internal/fleet` builds both from its own
			// constants and from allowlisted numbers, never from anything a
			// producer wrote, which its package doc states as its own rule.
			agentID, _ := safeID(a.AgentID)
			fmt.Fprintf(&b, "  %-14s  %-40s  %s\n", a.Label, agentID, a.What)
		}
	}

	// Three coordinates, never an action. The console is where a freeze or a
	// kill happens, after a sign-in and, for the destructive ones, a passkey.
	// A link that acted would be an unauthenticated capability held by whoever
	// forwards the message, and mail gateways prefetch links.
	if base := consoleBase(cfg); base != "" {
		incident, agent := Link(cfg, e), AgentLink(cfg, e.AgentID)
		// A CLAIMED subject gets no agent coordinate at all.
		//
		// The link would be well formed and would address `claimed:agent://...`,
		// which is NOT the established agent's card, so nothing here was ever
		// going to send a woken operator to the wrong agent's kill button: the
		// marker is part of the subject and the console addresses what it is
		// given. What it WOULD do is offer "(freeze, kill)" beside a card that
		// does not exist, and a coordinate that names an action nobody can take
		// is worse than no coordinate, because it is read at three in the
		// morning by somebody deciding whether to click.
		//
		// There is nothing to freeze under that name yet. Whoever the process
		// is, the operator's next move is to find out, which is what the
		// incident link above is for.
		claimedSubject := passport.IsClaimedSubject(e.AgentID)
		if claimedSubject {
			agent = ""
		}
		ownerLink := ""
		if owner != "" {
			ownerLink = OwnerLink(cfg, owner)
		}
		if incident == "" && agent == "" && ownerLink == "" {
			// A console is configured and nothing in this event can be
			// addressed in it. Saying so is not the same sentence as "no
			// console is configured", and telling an operator the wrong one of
			// those two sends them to change a setting that is already right.
			b.WriteString("\nNothing here can be opened in your console: the identifiers this event carries are not ones a link can be built from.\n")
		} else {
			b.WriteString("\nOpen in your console:\n")
			if incident != "" {
				fmt.Fprintf(&b, "  what happened   %s\n", incident)
			}
			if agent != "" {
				fmt.Fprintf(&b, "  this agent      %s   (freeze, kill)\n", agent)
			}
			if claimedSubject {
				b.WriteString("  this agent      no card: the identity here is one the process asserted about itself, not one your estate issued\n")
			}
			if ownerLink != "" {
				fmt.Fprintf(&b, "  its owner       %s   (everything they run)\n", ownerLink)
			}
		}
	} else {
		b.WriteString("\nNo console address is configured for this box, so this mail carries no link.\n")
	}
	fmt.Fprintf(&b, "\nRaised by %s at %s. This mail carries identifiers and numbers only, never the content of a call.\n",
		sourceName(e), stamp(e, now))

	return Message{Subject: head, Body: b.String()}
}

// Test renders the message an installer sends while the operator is still at
// the keyboard.
//
// It is written here, as its own message, rather than by handing [Event] a
// synthetic event. That was the first version, and a live install showed what
// it produces: `--test-mail` invented an event of type `install_check`, which
// no catalog entry describes, so the very first mail a box ever sends read
// "raised an event this build does not have a description for", followed by a
// deep link to an incident that does not exist. The one message whose entire
// job is to say "this works" said something is wrong with it.
//
// It carries no link for the same reason. There is nothing to open: no event
// happened. A link to the console root would be a link the operator cannot use
// yet on a box they are still installing, and a link to a fabricated id is
// worse than none.
func Test(cfg Config, now time.Time) Message {
	body := strings.Join([]string{
		"This box can send you mail. Nothing is wrong: an installer sent this so",
		"that a mistake in the address or the mail server is found now, rather than",
		"through an alert that never arrives.",
		"",
		"What a real one looks like: what happened and its numbers, what this box",
		"already did about it, what happens if nobody acts, and one link into your",
		"own console. Never a button that acts from inside the mail.",
		"",
		"Sent by heraldyx at " + stampTime(now) + ". Nothing else in your install",
		"depends on this message arriving.",
		"",
	}, "\n")
	return Message{
		Subject: fmt.Sprintf("[%s] notifications are working", boxName(cfg)),
		Body:    body,
	}
}

// Suppression renders the summary sent while the hourly ceiling is holding
// alerts back: how many since the previous summary, since when, and how bad
// the worst of them was. It deliberately says nothing about the individual
// events: if the mailbox is the thing under pressure, the fix is fewer
// messages, not a summary of the flood inside one of them.
//
// The subject carries the three facts an operator triages on, in the shape
// issue #71 asked for: `N alerts suppressed since HH:MM UTC, worst high`. The
// two qualifiers are dropped rather than faked when the state that held the
// count predates them; a zero time in a subject line is a lie with a
// timestamp.
func Suppression(cfg Config, n rule.Notice, now time.Time) Message {
	head := fmt.Sprintf("[%s] %d alerts suppressed", boxName(cfg), n.Count)
	if !n.Since.IsZero() {
		head += " since " + n.Since.UTC().Format("15:04 UTC")
	}
	if n.Worst != "" {
		head += ", worst " + n.Worst
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%d further alerts were not sent, because this box reached its hourly limit on mail.\n", n.Count)
	if !n.Since.IsZero() {
		fmt.Fprintf(&b, "The first of them was held at %s", stampTime(n.Since))
		if n.Worst != "" {
			fmt.Fprintf(&b, " and the worst of them was %s", n.Worst)
		}
		b.WriteString(".\n")
	} else if n.Worst != "" {
		fmt.Fprintf(&b, "The worst of them was %s.\n", n.Worst)
	}
	b.WriteString("\nThis is a limit on messages, not on the stack: every event is still recorded, and every control still works.\n")
	b.WriteString("A critical alert is never held back by this limit: it is sent at once, one message per condition.\n")
	if n.Every > 0 {
		fmt.Fprintf(&b, "\nWhile alerts keep being held, a summary like this one goes out every %s, sooner for a large burst, each naming the count and the worst severity since the previous one.\n", plainDuration(n.Every))
	}
	if cfg.ConsoleURL != "" {
		fmt.Fprintf(&b, "\nOpen your console to see them:\n%s\n", strings.TrimRight(cfg.ConsoleURL, "/"))
	}
	return Message{Subject: head, Body: b.String()}
}

// Foreign is one (file, claimed source) pair whose events the watcher
// refused, as the renderer needs it. The caller passes it in rather than this
// package reaching for the watcher, which does I/O (see
// `scripts/one-way-out.sh`).
type Foreign struct {
	// File is the path the events were read from; only its base name is
	// shown, since a mail is read far from the box's directory layout.
	File string
	// Claimed is the `source` the events carried. Producer-written text, and
	// rendered as such: bounded and escaped, never trusted.
	Claimed string
	// Count is how many events of the pair were refused in the poll that
	// raised this notice.
	Count int
	// Allowed is what the file may carry.
	Allowed []string
}

// maxClaimShown bounds how much of a claimed source a mail repeats. A source
// is a short name; one longer than this is not one, and the whole of it is not
// worth putting in a header.
const maxClaimShown = 64

// shownName makes producer-written text safe to put in a subject and a body:
// bounded, then escaped by [safeID] when it is not plainly an identifier.
func shownName(s string) string {
	if len(s) > maxClaimShown {
		s = s[:maxClaimShown] + "..."
	}
	out, _ := safeID(s)
	return out
}

// ForeignSource renders the one notice raised for a (file, claimed source)
// pair: events inside a stream file said they were raised by a source that
// file may not carry, and were not processed as that source.
//
// It says what was refused and where, and says nothing the refused lines
// themselves carried: the run, the agent and the data of a line this box does
// not believe are exactly what a forger would want an operator to read.
func ForeignSource(cfg Config, f Foreign, now time.Time) Message {
	file := shownName(filepath.Base(f.File))
	claimed := shownName(f.Claimed)
	allowed := make([]string, 0, len(f.Allowed))
	for _, a := range f.Allowed {
		allowed = append(allowed, shownName(a))
	}
	may := strings.Join(allowed, ", ")
	if may == "" {
		may = "nothing"
	}

	head := fmt.Sprintf("[%s] events in %s claim to be from %s", boxName(cfg), file, claimed)

	var b strings.Builder
	fmt.Fprintf(&b, "%d event(s) in %s say they were raised by %s, and that file may only carry: %s.\n", f.Count, file, claimed, may)
	b.WriteString("They were not processed as that source: they are in no mail, they are not counted as that source's events, and they are not in the daily summary.\n")
	b.WriteString("\nWhat this box already did: refused them and kept reading. This process only reads the event log, so it cannot remove them, and they are still in the file.\n")
	b.WriteString("\nIf nobody acts: whatever wrote them can keep writing in that name, and this box will not mail about this file and this source again (it counts them in its own log). ")
	b.WriteString("Either a producer is appending to a file that is not its own, or something that can write to the event directory is writing in another plane's name. This box cannot tell which from the file alone.\n")
	b.WriteString(declareHint(stream.Stem(f.File), f.Claimed, "If the file is meant to carry that source"))
	return Message{Subject: head, Body: b.String()}
}

// declareHint is the paragraph that tells an operator how to say a stream is
// expected. It is built from producer-written names, so it is only offered when
// they are plain names an operator could type back in; otherwise it says there
// is nothing to declare, rather than printing text written by whoever the
// operator is trying to tell apart from a legitimate producer.
func declareHint(stem, source, lead string) string {
	if !stream.ValidName(stem) || !stream.ValidName(source) {
		return "\nThe names involved are not plain names, so there is nothing to declare.\n"
	}
	return fmt.Sprintf("\n%s, declare it and this stops: HERALDYX_STREAMS=%s=%s\n", lead, stem, source)
}

// Unknown is one file of a stream nothing declares, as the renderer needs it.
type Unknown struct {
	File  string
	Count int
}

// UnknownStream renders the one notice raised for a stream file whose name
// nothing declares. Its events were read, because their source is the file's
// own name and a plane this box has not heard of must not go deaf; the notice
// is that this was trusted by convention and not by declaration.
func UnknownStream(cfg Config, u Unknown, now time.Time) Message {
	file := shownName(filepath.Base(u.File))
	stem := stream.Stem(u.File)
	head := fmt.Sprintf("[%s] %s is not a stream this box knows", boxName(cfg), file)

	var b strings.Builder
	fmt.Fprintf(&b, "%d event(s) were read from %s, a file this box has no declaration for. They claim the file's own name as their source, so they were processed as that source: a plane that is new here is not ignored.\n", u.Count, file)
	b.WriteString("\nWhat this box already did: read them and counted them as an unrecognised stream. Events in that file that claim any other source are refused.\n")
	b.WriteString("\nIf nobody acts: nothing changes, and this box will not mail about this file again. Anything that can create a file in the event directory can start a stream like this one under a name of its choosing and be read, which is why it is said once.\n")
	b.WriteString(declareHint(stem, stem, "If the stream is expected"))
	return Message{Subject: head, Body: b.String()}
}

// plainDuration writes a duration the way a sentence would: "10 minutes",
// not "10m0s". Whole minutes only, which is what a cadence is made of;
// anything else falls back to Go's own spelling rather than rounding a
// promise.
func plainDuration(d time.Duration) string {
	switch {
	case d == time.Minute:
		return "minute"
	case d > time.Minute && d%time.Minute == 0:
		return fmt.Sprintf("%d minutes", int(d/time.Minute))
	default:
		return d.String()
	}
}

// pulseEvery says the pulse period the way a sentence would. The period is set
// in hours, so a day reads as "24 hours" and not as "1440 minutes". plainDuration
// stays about cadences, which are minutes.
func pulseEvery(d time.Duration) string {
	if d%time.Hour == 0 {
		if h := int(d / time.Hour); h != 1 {
			return fmt.Sprintf("%d hours", h)
		}
		return "hour"
	}
	return plainDuration(d)
}

// Digest renders the daily summary of everything below the immediate floor.
func Digest(cfg Config, entries []rule.DigestEntry, since time.Time, now time.Time) Message {
	var b strings.Builder
	fmt.Fprintf(&b, "Everything this box saw below its alert threshold since %s.\n\n", stampTime(since))
	for _, e := range entries {
		// Every row is `type:subject`, both halves off the wire, so a digest
		// row can inject a line into this body exactly as an alert's subject
		// could inject a header. Same check, same reason.
		key, _ := safeID(e.Key)
		fmt.Fprintf(&b, "  %6d  %s\n", e.Count, key)
	}
	b.WriteString("\nNone of these were judged worth waking anyone for. They are here so that\n")
	b.WriteString("a pattern nobody alerted on is still something you can see.\n")
	if cfg.ConsoleURL != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimRight(cfg.ConsoleURL, "/"))
	}
	return Message{
		Subject: fmt.Sprintf("[%s] daily summary: %d conditions below the alert line", boxName(cfg), len(entries)),
		Body:    b.String(),
	}
}

// AckReleased reports what an acknowledgement held back, sent when it ends.
func AckReleased(cfg Config, rel rule.AckRelease, now time.Time) Message {
	key, _ := safeID(rel.Key)
	var b strings.Builder
	fmt.Fprintf(&b, "The acknowledgement of %s has ended. While it was in force, %d further alert(s) about it were held instead of mailed", key, rel.Count)
	if rel.First > 0 {
		fmt.Fprintf(&b, ", the first at %s", stampTime(time.UnixMilli(rel.First)))
	}
	if rel.Worst != "" {
		fmt.Fprintf(&b, ", the worst %s", rel.Worst)
	}
	b.WriteString(".\n\nFrom now on alerts about it are mailed again as usual. Every held event is still in the log and the console.\n")
	if cfg.ConsoleURL != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimRight(cfg.ConsoleURL, "/"))
	}
	return Message{
		Subject: fmt.Sprintf("[%s] acknowledgement ended: %d alert(s) held about %s", boxName(cfg), rel.Count, shortID(rel.Key)),
		Body:    b.String(),
	}
}

// AckedCritical is the line a critical carries when its key is acknowledged.
func AckedCritical(a rule.Ack) string {
	by := "an operator"
	if s, ok := safeID(a.By); ok && a.By != "" {
		by = s
	}
	return fmt.Sprintf("\nThis condition is acknowledged by %s until %s. It is still sent because it is critical: nothing holds a critical.\n",
		by, stampTime(time.UnixMilli(a.Until)))
}

// safeNote returns operator text (--note) as it may appear in a mail: one
// printable line, at most 200 bytes, with no angle brackets. Anything else is
// withheld, and the caller says so rather than printing it. The operator typed
// it, but it reaches an inbox, and a note is not an identifier, so it gets its
// own check instead of [safeID]'s, which refuses ordinary punctuation.
func safeNote(s string) (string, bool) {
	if s == "" || len(s) > 200 || strings.ContainsAny(s, "<>") {
		return "", false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return "", false
		}
	}
	return s, true
}

// scopeText says which alerts a window holds, in words an operator reads.
func scopeText(m rule.Maintenance) string {
	if m.Scope == "" {
		return "every source"
	}
	s, _ := safeID(m.Scope)
	return s
}

// MaintenanceOpened is the mail sent when a maintenance window opens: what it
// holds, until when, and that a critical is still sent. Sent once, at the
// opening, so an operator who opened it is not left wondering whether it took.
func MaintenanceOpened(cfg Config, m rule.Maintenance, now time.Time) Message {
	until := stampTime(time.UnixMilli(m.Until))
	var b strings.Builder
	fmt.Fprintf(&b, "A maintenance window is open until %s. Alerts below critical from %s are held until then and reported when the window closes; a critical is still sent at once, one message per condition.\n",
		until, scopeText(m))
	if by, ok := safeID(m.By); ok && m.By != "" {
		fmt.Fprintf(&b, "\nOpened by %s", by)
	} else {
		b.WriteString("\nOpened")
	}
	if note, ok := safeNote(m.Note); ok {
		fmt.Fprintf(&b, ": %s", note)
	}
	b.WriteString(".\n")
	if cfg.ConsoleURL != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimRight(cfg.ConsoleURL, "/"))
	}
	return Message{
		Subject: fmt.Sprintf("[%s] maintenance window open until %s", boxName(cfg), until),
		Body:    b.String(),
	}
}

// MaintenanceClosed is the mail sent when a maintenance window closes. It is
// sent even when nothing was held: that mail is how the operator knows alerting
// is back.
func MaintenanceClosed(cfg Config, m rule.Maintenance, h rule.HeldCount, now time.Time) Message {
	var b strings.Builder
	if note, ok := safeNote(m.Note); ok {
		fmt.Fprintf(&b, "The maintenance window (%s) has closed. ", note)
	} else {
		b.WriteString("The maintenance window has closed. ")
	}
	fmt.Fprintf(&b, "%d alert(s) below critical were held while it was open", h.Count)
	if h.Count > 0 {
		if h.First > 0 {
			fmt.Fprintf(&b, ", the first at %s", stampTime(time.UnixMilli(h.First)))
		}
		if h.Worst != "" {
			fmt.Fprintf(&b, ", the worst %s", h.Worst)
		}
	}
	b.WriteString(".\n\nAlerting is back to normal from now on. Every held event is still in the log and the console.\n")
	if cfg.ConsoleURL != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimRight(cfg.ConsoleURL, "/"))
	}
	return Message{
		Subject: fmt.Sprintf("[%s] maintenance window closed: %d alert(s) held", boxName(cfg), h.Count),
		Body:    b.String(),
	}
}

// QuietEnded is the mail sent when quiet hours end, if anything was held in
// them. It says what was held, and that the events are still in the log.
func QuietEnded(cfg Config, h rule.HeldCount, now time.Time) Message {
	var b strings.Builder
	fmt.Fprintf(&b, "Quiet hours have ended. %d alert(s) below critical arrived during them and were held instead of mailed", h.Count)
	if h.First > 0 {
		fmt.Fprintf(&b, ", the first at %s", stampTime(time.UnixMilli(h.First)))
	}
	if h.Worst != "" {
		fmt.Fprintf(&b, ", the worst %s", h.Worst)
	}
	b.WriteString(".\n\nEvery held event is still in the log and the console.\n")
	if cfg.ConsoleURL != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimRight(cfg.ConsoleURL, "/"))
	}
	return Message{
		Subject: fmt.Sprintf("[%s] quiet hours over: %d alert(s) held", boxName(cfg), h.Count),
		Body:    b.String(),
	}
}

// WindowCritical is the line a critical carries when it is sent while a hold
// window is open. It names the window, and says what the window has held so
// far, so the operator reads a critical that arrived in a quiet period as
// deliberate rather than as the hold failing.
func WindowCritical(window string, m *rule.Maintenance, held int) string {
	what := "during quiet hours"
	if window == rule.WindowMaintenance {
		what = "during a maintenance window"
		if m != nil {
			if note, ok := safeNote(m.Note); ok {
				what += " (" + note + ")"
			}
		}
	}
	return fmt.Sprintf("\nSent %s: a critical is never held. %d alert(s) below critical are held so far.\n", what, held)
}

// Pulse is the mail that says this notifier is alive, sent when no digest
// went out in the period. Numbers and the box name only (invariant 1).
func Pulse(cfg Config, p rule.Pulse, files int, every time.Duration, now time.Time, acks []rule.Ack, m *rule.Maintenance) Message {
	var b strings.Builder
	b.WriteString("This notifier is running, and this mail is the proof that its mail path works.\n\n")
	b.WriteString(PulseLines(p, files, every, acks, m))
	if cfg.ConsoleURL != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimRight(cfg.ConsoleURL, "/"))
	}
	return Message{
		Subject: fmt.Sprintf("[%s] daily pulse: notifier alive, %d events read, %d alerts", boxName(cfg), p.Read, p.Sent),
		Body:    b.String(),
	}
}

// PulseLines is the pulse's report, shared by the standalone pulse and the
// digest that carries it, so the two cannot say different things.
func PulseLines(p rule.Pulse, files int, every time.Duration, acks []rule.Ack, m *rule.Maintenance) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Since %s: %d events read from %d file(s), %d alerts handed to the mail transport, %d held at the hourly limit, %d held by acknowledgement.\n",
		stampTime(p.Since), p.Read, files, p.Sent, p.Held, p.AckHeld)
	fmt.Fprintf(&b, "%d held by a quiet or maintenance window.\n", p.WindowHeld)
	if p.LastEventAt.IsZero() {
		b.WriteString("No event was read in this period. A quiet fleet and a stopped producer look the same from here.\n")
	} else {
		fmt.Fprintf(&b, "The last event was read at %s.\n", stampTime(p.LastEventAt))
	}
	// The acknowledgements in force now, in the order the loop gives them. An
	// operator reading the pulse sees what is being held on purpose.
	for _, a := range acks {
		key, _ := safeID(a.Key)
		by := ""
		if s, ok := safeID(a.By); ok && a.By != "" {
			by = " by " + s
		}
		fmt.Fprintf(&b, "Acknowledged now: %s until %s%s.\n", key, stampTime(time.UnixMilli(a.Until)), by)
	}
	if m != nil {
		fmt.Fprintf(&b, "A maintenance window is in force until %s.\n", stampTime(time.UnixMilli(m.Until)))
	}
	fmt.Fprintf(&b, "If this report stops arriving every %s, this notifier or its mail path is down. HERALDYX_PULSE_HOURS=0 turns it off.\n", pulseEvery(every))
	return b.String()
}

// Link returns the console deep link for an event, or "" when no console
// address is configured.
//
// The path is `/i/{type}:{subject}`, which is the money plane's own incident
// id scheme (`"{kind}:{scope}"`, see tokenfuse `crates/cloud/src/store.rs`),
// so a link built here names the same thing the console already stores. It is
// a GET at a view. There is no action in it, and there is no token in it.
func Link(cfg Config, e event.Event) string {
	base := consoleBase(cfg)
	// The run's incident id, not the dedup key: a dependency_failed event is
	// deduplicated by the dependency it names, and the link in the mail must
	// keep pointing where it always did.
	key := rule.IncidentID(e)
	if base == "" || !addressable(key) {
		return ""
	}
	return base + "/i/" + escapePath(key)
}

// escapePath escapes an id for a URL path WITHOUT escaping the separators it is
// already made of.
//
// `url.PathEscape` turns every `/` into `%2F`, so
// `agent://meridian.io/finops/unit-economics-analyst` reached a mailbox as
// `agent:%2F%2Fmeridian.io%2Ffinops%2Funit-economics-analyst`: eight characters
// longer than the id and, at three in the morning, unreadable. A mail is
// text/plain, so the address IS the link text. There is no shorter label to
// show instead, and no styling to lean on: what is in the URL is what the
// operator reads.
//
// A path is a sequence of segments separated by slashes, so the slashes belong
// there. Each segment is escaped on its own and they are rejoined, which leaves
// an agent id looking like itself and still escapes anything inside a segment
// that would change the shape of the URL. The console reads everything after
// its prefix, so more segments cost it nothing.
//
// This drops sixteen characters and every `%2F`. Two things it deliberately
// does NOT do: strip the `agent://` scheme, and strip the organisation. Both
// are shorter still, and both would need the console to GUESS which of several
// id shapes it was handed. An earlier version of this did strip the scheme, and
// the guess it forced on the other side turned `run/42 a` into an agent id in
// the console's own tests.
//
// Applied to what goes in the URL only. `rule.Key` is the dedup key and the
// journal's subject, and neither may change shape.
func escapePath(id string) string {
	parts := strings.Split(id, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// AgentLink opens the agent's own card, which is where freeze and kill are.
//
// It refuses an id that is not [addressable] for the same reason [OwnerLink]
// refuses an owner: percent-encoding a line break produces a well-formed URL
// pointing at nothing. Refusing the link never costs the message, which is
// built and sent either way.
func AgentLink(cfg Config, agentID string) string {
	base := consoleBase(cfg)
	if base == "" || !addressable(agentID) {
		return ""
	}
	return base + "/a/" + escapePath(agentID)
}

// OwnerLink opens who is answerable, and what else they run.
//
// The OWNER, which agent-passport SPEC.md section 4 makes a required passport
// field, and not the `on_behalf_of` principal, which says who the agent was
// acting for at that moment. Often the same human, not always, and the two are
// a different blast radius for a stop (@decided 2026-08-02).
//
// [sanitizeOwner] runs here too, not only in [Event]: this function is
// exported and callable on its own, so it has to be safe to call directly
// rather than relying on its one current caller having already checked.
// escapePath alone is not enough, because it makes the URL well-formed, not
// the value worth linking to: escapePath percent-encodes a control character
// rather than refusing it, so an unsanitized owner reached this link exactly
// as unsafely as it reached the body, only URL-encoded.
func OwnerLink(cfg Config, owner string) string {
	base := consoleBase(cfg)
	owner = sanitizeOwner(owner)
	if base == "" || owner == "" {
		return ""
	}
	return base + "/o/" + escapePath(owner)
}

func consoleBase(cfg Config) string { return strings.TrimRight(cfg.ConsoleURL, "/") }

// describe names the actor in the first sentence: the run when there is one,
// with its agent, else the agent alone.
// describe names the subject in the sentence that opens the mail.
//
// A CLAIMED subject gets a different sentence, and this is the only place that
// distinction can be made once for every event type. agent-passport SPEC 3.3
// says an identity read out of a process's own AGENT_PASSPORT_ID is a
// self-declaration and that an observer reporting it must make the distinction
// visible in what it reports. "Agent X did something" would be this process
// making exactly the claim the spec forbids, in the one place a human reads at
// three in the morning.
//
// Both readings stay open in the wording, because both are worth acting on: an
// agent may be doing this, or something may be using its name.
func describe(e event.Event) string {
	// idryx's run_id on an agent_risk record is its serve process, not a run of
	// the agent (see [rule.Subject]).
	if e.Type == "agent_risk" {
		e.RunID = ""
	}
	if passport.IsClaimedSubject(e.AgentID) {
		inner, _ := passport.ClaimedInner(e.AgentID)
		if e.RunID != "" {
			return fmt.Sprintf("Run %s (a process claiming to be agent %s)", shortID(e.RunID), shortID(inner))
		}
		return fmt.Sprintf("A process claiming to be agent %s", shortID(inner))
	}
	if e.RunID != "" {
		return fmt.Sprintf("Run %s (agent %s)", shortID(e.RunID), shortID(e.AgentID))
	}
	return fmt.Sprintf("Agent %s", shortID(e.AgentID))
}

// factLine renders the allowlisted parts of `data` as one line, or "" when
// nothing survived the allowlist.
func factLine(e event.Event) string {
	// An agent_risk mail is its two level words and nothing else out of
	// `data`, whatever a record carries under an allowlisted key.
	if e.Type == "agent_risk" {
		return ""
	}

	if e.Type == "run_stalled" {
		var parts []string
		if n, ok := observationMillis(e.Data["last_call_millis"]); ok && n <= 253402300799999 {
			parts = append(parts, "Last call at "+time.UnixMilli(n).UTC().Format(time.RFC3339))
		}
		if n, ok := observationMillis(e.Data["silence_ms"]); ok {
			parts = append(parts, fmt.Sprintf("silent for %g seconds", float64(n)/1000))
		}
		if len(parts) > 0 {
			return strings.Join(parts, ", ") + "."
		}
		return ""
	}

	if e.Type == "calibration_drift" {
		return calibrationFacts(e)
	}

	if e.Type == "chain_broken" || e.Type == "chain_unchained" {
		return conformFacts(e)
	}

	if keyryxTypeSet[e.Type] || e.Type == "chain_restarted" {
		return keyryxFacts(e)
	}

	if e.Type == "call_retained" || e.Type == "retained_closed" {
		return retainedFacts(e)
	}

	if len(e.Data) == 0 {
		return ""
	}

	// Budget events get the one sentence a human actually wants, built from
	// two allowlisted numbers, instead of two raw micro-dollar integers.
	if spent, ok := micros(e.Data["spent_micros"]); ok {
		if budget, ok2 := micros(e.Data["budget_micros"]); ok2 && budget > 0 {
			pct := float64(spent) / float64(budget) * 100
			return fmt.Sprintf("Spent %s of %s (%.0f%%).", usd(spent), usd(budget), pct)
		}
	}

	keys := make([]string, 0, len(e.Data))
	for k := range e.Data {
		if dataAllowlist[k] && !typeSpecificOnly[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	parts := make([]string, 0, maxDataFields)
	for _, k := range keys {
		if len(parts) >= maxDataFields {
			break
		}
		if v, ok := safeValue(e.Data[k]); ok {
			parts = append(parts, k+" "+v)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.ToUpper(parts[0][:1]) + parts[0][1:] + func() string {
		if len(parts) == 1 {
			return "."
		}
		return ", " + strings.Join(parts[1:], ", ") + "."
	}()
}

// calibrationFacts names the calibration group and the metric that crossed
// its configured bound, off `data.template`, `data.template_version`,
// `data.backend`, `data.model` and `data.bounds_crossed`.
//
// It reads these directly rather than through the generic per-key loop
// above, the same way [factLine]'s `run_stalled` branch reads its own two
// numeric fields directly: `template_version` wants a SHORTENED form, never
// its full 64-byte digest, and `bounds_crossed` is a nested map, which
// `safeValue` already refuses to render at all. Every value is still shape
// or range checked before it reaches this line; nothing here trusts typryx's
// bytes any less than the generic path trusts a producer's.
//
// The metric NAME is mapped through a closed set to this file's own words
// ("Brier score", "ECE"), the same pattern [dependencyName] and
// [objectiveName] use for a producer's own enum, so a bound name this build
// has not learned yet is dropped rather than shown as typryx's own internal
// key. The measured VALUE that crossed it is a plain float and is rendered
// once it passes the same finite, non-negative check [observationMillis]
// already holds numeric observations to.
func calibrationFacts(e event.Event) string {
	var parts []string
	if t, ok := e.Data["template"].(string); ok && safeString.MatchString(t) {
		part := "template " + t
		if v, ok := e.Data["template_version"].(string); ok && safeString.MatchString(v) {
			part += " version " + shorten(v)
		}
		parts = append(parts, part)
	}
	if b, ok := e.Data["backend"].(string); ok && safeString.MatchString(b) {
		parts = append(parts, "backend "+b)
	}
	if m, ok := e.Data["model"].(string); ok && safeString.MatchString(m) {
		parts = append(parts, "model "+m)
	}

	names := map[string]string{"max_brier": "Brier score", "max_ece": "ECE"}
	if crossed, ok := e.Data["bounds_crossed"].(map[string]any); ok {
		keys := make([]string, 0, len(crossed))
		for k := range crossed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			name, known := names[k]
			if !known {
				continue
			}
			if v, ok := calibrationMetric(crossed[k]); ok {
				parts = append(parts, fmt.Sprintf("%s %.3f", name, v))
			}
		}
	}

	if len(parts) == 0 {
		return ""
	}
	joined := parts[0]
	if len(parts) > 1 {
		joined += ", " + strings.Join(parts[1:], ", ")
	}
	return strings.ToUpper(joined[:1]) + joined[1:] + " crossed its configured bound."
}

// `file`, `line`, `breaks` and `events` are deliberately NOT in
// [dataAllowlist]: `events` is a key verdryx's slo_burn carries and
// TestTheSLOFieldsAreNotMailedRaw holds it out, and a `file` or `line` an
// unrelated plane carries must stay unrendered. [conformFacts] reads these
// four, and only for agent-conform's two types, each through its own shape
// check below, which is the same discipline [calibrationFacts] applies to
// `template_version` and `bounds_crossed`.
//
// streamFile is the shape a stream's base name must have to be rendered.
// Stricter than [safeString] on purpose: the name comes off a directory the
// writers of the bus can create files in, so it is held to what a file name
// is made of (no space, no colon, no slash, no `@`) and a name that is a
// sentence, a path or a right-to-left override never becomes mail text.
var streamFile = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)

// maxCount bounds a count the verifier computed to what a float64 holds
// exactly, so a number a JSON decoder rounded is not printed as though it
// were a measurement.
const maxCount = 1 << 53

// wholeCount accepts only an integer of at least `min` and at most
// [maxCount]. Text, a fraction, a negative, a non-finite or an overflowing
// number never becomes message content.
func wholeCount(v any, min int64) (int64, bool) {
	var n int64
	switch t := v.(type) {
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) || math.Trunc(t) != t || t > maxCount || t < min64 {
			return 0, false
		}
		n = int64(t)
	case int:
		n = int64(t)
	case int64:
		n = t
	default:
		return 0, false
	}
	if n < min || n > maxCount {
		return 0, false
	}
	return n, true
}

// min64 keeps a hostile float far below zero from converting to an int64 in
// an unspecified way before the range check runs.
const min64 = -maxCount

// conformFile returns agent-conform's `data.file`, or false when it is absent
// or not a name this box will print as written.
func conformFile(e event.Event) (string, bool) {
	f, ok := e.Data["file"].(string)
	if !ok || !streamFile.MatchString(f) {
		return "", false
	}
	return f, true
}

// conformSubject puts the stream into the subject line, because a mailbox is
// read as a list of subjects before any one is opened and "a break in the
// chain" with no stream named sends the operator to open every one. A file
// name that is missing or fails [streamFile] leaves the base wording.
func conformSubject(e event.Event, p phrasing) phrasing {
	f, ok := conformFile(e)
	if !ok {
		return p
	}
	if e.Type == "chain_broken" {
		p.what = "found a break in the hash chain of " + f
	} else {
		p.what = "found no hash chain in " + f
	}
	return p
}

// conformFacts names the stream, the first broken line and how many breaks
// (chain_broken), or the stream and how many events carry no prev_hash
// (chain_unchained), off `data.file`, `data.line`, `data.breaks`,
// `data.events` and `data.kind`, the keys agent-conform's `alertFor` writes.
//
// It reads them directly rather than through the generic per-key loop, the
// same way [calibrationFacts] does, because `line` and `breaks` want a
// sentence and not `Line 12, breaks 3`. Each value is checked on its own, so
// one hostile field costs only itself. `expected` and `found`, the two hash
// strings, are never read: the verifier clips them because the writer of the
// stream under check controls what they hold. A file name that is present but
// not one this box will print is said out loud, for the same reason an unusable
// id is: leaving a gap would look like the verifier named nothing.
func conformFacts(e event.Event) string {
	var parts []string
	file, haveFile := conformFile(e)
	if haveFile {
		parts = append(parts, "Stream file "+file)
	}
	if e.Type == "chain_broken" {
		if n, ok := wholeCount(e.Data["line"], 1); ok {
			parts = append(parts, fmt.Sprintf("first broken line %d", n))
		}
		if n, ok := wholeCount(e.Data["breaks"], 1); ok {
			word := "breaks"
			if n == 1 {
				word = "break"
			}
			parts = append(parts, fmt.Sprintf("%d %s in all", n, word))
		}
	} else if n, ok := wholeCount(e.Data["events"], 1); ok {
		word := "events"
		if n == 1 {
			word = "event"
		}
		parts = append(parts, fmt.Sprintf("%d %s and none with a prev_hash", n, word))
	}
	if k, ok := e.Data["kind"].(string); ok && safeString.MatchString(k) {
		parts = append(parts, "kind "+k)
	}

	var out string
	if len(parts) > 0 {
		out = strings.ToUpper(parts[0][:1]) + parts[0][1:]
		if len(parts) > 1 {
			out += ", " + strings.Join(parts[1:], ", ")
		}
		out += "."
	}
	if _, present := e.Data["file"]; present && !haveFile {
		if out != "" {
			out += " "
		}
		out += "The file name in this event is not one this box can print as written, so it is left out; the verifier's own stream, agent-conform.ndjson, has it."
	}
	return out
}

// allowlisted returns a `data` value only when its key is in [dataAllowlist].
// The retained types read their values through it, so the allowlist is what
// lets one of them into a mail rather than a list kept beside a function that
// reads `data` on its own: take a key out and its value is gone
// (TestRetainedValuesReachTheMailOnlyThroughTheAllowlist).
func allowlisted(e event.Event, key string) (any, bool) {
	if !dataAllowlist[key] {
		return nil, false
	}
	v, ok := e.Data[key]
	return v, ok
}

// tokenShape is the shape a model name or a string reservation id must have to
// be printed on the retained path: [safeString] without the space. Both sit
// inside a sentence, and a value with spaces in it can finish that sentence
// differently ("reservation 1234 was never closed"). On a retained call the
// model is the one the AGENT asked for, so it is held to this rather than to
// the looser check `calibrationFacts` gives typryx's operator-configured one.
var tokenShape = regexp.MustCompile(`^[A-Za-z0-9_.:/@\-]{1,64}$`)

// linkFree reports whether text that passed a shape check still reads as a
// link to a mail client. The mail carries one kind of link, into the
// operator's own console (CLAUDE.md invariant 2), and `:` and `/` are
// identifier characters, so a shape check alone lets `https://...` through.
// What it does not catch: a bare host and path with no scheme and no `www.`,
// which some clients still turn into a link.
func linkFree(s string) bool {
	l := strings.ToLower(s)
	return !strings.Contains(l, "://") && !strings.HasPrefix(l, "www.") && !strings.Contains(l, " www.")
}

// reservationID is tokenfuse's reservation id as it may appear in a sentence.
// tokenfuse writes a u64, which arrives as a float64; a whole number is printed
// as one, and a string id (in case a producer ever writes one) only when it
// passes [tokenShape] and [linkFree]. Anything else is left out, and the
// sentence says "a retained reservation" instead.
func reservationID(e event.Event) (string, bool) {
	v, ok := allowlisted(e, "reservation_id")
	if !ok {
		return "", false
	}
	if n, ok := wholeCount(v, 0); ok {
		return strconv.FormatInt(n, 10), true
	}
	if s, ok := v.(string); ok && tokenShape.MatchString(s) && linkFree(s) {
		return s, true
	}
	return "", false
}

// retainedFacts is the fact line for tokenfuse's two retained types: the
// reservation and the model the call asked for (call_retained), or where the
// evidence of a closure is (retained_closed). The amount and the reservation
// of a closure are already in the subject, put there by [callRetained] and
// [retainedClosed].
func retainedFacts(e event.Event) string {
	if e.Type == "retained_closed" {
		return evidenceWhere
	}
	var parts []string
	if id, ok := reservationID(e); ok {
		parts = append(parts, "reservation "+id)
	}
	if v, ok := allowlisted(e, "model"); ok {
		if m, ok := v.(string); ok && tokenShape.MatchString(m) && linkFree(m) {
			parts = append(parts, "model "+m)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	out := strings.Join(parts, ", ")
	return strings.ToUpper(out[:1]) + out[1:] + "."
}

// evidenceWhere is all a closure's mail says about its evidence, and it reads
// nothing from the event. `evidence_ref` is never mailed, in any form
// (@decided 2026-10-12): it is free text typed in the console, and
// tokenfuse's closure rule lets a model propose a closure with its evidence
// for a person to accept, so even a reference that looks like a plain
// identifier may be text a model wrote. Shaping or cutting it would still be
// mailing it. So the mail names where the operator reads it instead: the
// console, and its record of the command that closed the reservation.
const evidenceWhere = "The evidence reference the person gave is not in this mail: it is in the operator console, with the record of the command, console.close_retained."

// calibrationMetric accepts only a finite, non-negative number: a Brier
// score or an ECE outside that shape is not one this build's arithmetic
// could have produced, and rendering it would be trusting bytes typryx never
// wrote as a measurement.
func calibrationMetric(v any) (float64, bool) {
	n, ok := floatValue(v)
	if !ok || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
		return 0, false
	}
	return n, true
}

// floatValue reads a JSON-decoded number in whatever concrete type it
// arrived as. `encoding/json` always decodes a bare number into `float64`;
// the other cases are for a caller that built the value directly, as this
// package's own tests do.
func floatValue(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	default:
		return 0, false
	}
}

// safeValue renders one `data` value, or reports that it must not be rendered.
func safeValue(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		if !safeString.MatchString(t) {
			return "", false
		}
		return t, true
	case bool:
		return fmt.Sprintf("%t", t), true
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t)), true
		}
		return fmt.Sprintf("%.2f", t), true
	case int:
		return fmt.Sprintf("%d", t), true
	case int64:
		return fmt.Sprintf("%d", t), true
	default:
		// Objects, arrays, null: never rendered. A nested object is exactly
		// where a producer would put something long and human-written.
		return "", false
	}
}

func micros(v any) (int64, bool) {
	switch t := v.(type) {
	case float64:
		return int64(t), true
	case int64:
		return t, true
	case int:
		return int64(t), true
	default:
		return 0, false
	}
}

func usd(micro int64) string {
	return fmt.Sprintf("$%.2f", float64(micro)/1_000_000)
}

// usdAmount is [usd], except that an amount above zero and under one cent is
// written out to the micro-dollar ("$0.0025") rather than rounded to "$0.00".
// A single call's reservation is often under a cent, and "$0.00 stays
// reserved" reads as nothing held, which is the reservation nobody closes.
// Integer arithmetic, so the digits shown are the ones the event carried.
func usdAmount(micro int64) string {
	if micro > 0 && micro < 10_000 {
		return "$0." + strings.TrimRight(fmt.Sprintf("%06d", micro), "0")
	}
	return usd(micro)
}

// shortID renders one identifier for a human: safe first, then short. Every
// path in this file that puts an id into a sentence goes through here, so no
// caller can forget the first half.
func shortID(id string) string {
	text, _ := safeID(id)
	return shorten(text)
}

// shorten keeps a long agent URI readable in a subject line without losing the
// part a human recognises.
func shorten(id string) string {
	if len(id) <= 48 {
		return id
	}
	return id[:20] + "..." + id[len(id)-24:]
}

// identifiersAreSafe reports whether every identifier this file will render out
// of e was written in a shape it can render as-is.
func identifiersAreSafe(e event.Event) bool {
	for _, id := range []string{e.Type, e.AgentID, e.Source} {
		if _, ok := safeID(id); !ok {
			return false
		}
	}
	// The run id is optional, and an event about an agent rather than a run has
	// none. Absent is not unusable.
	if e.RunID != "" {
		if _, ok := safeID(e.RunID); !ok {
			return false
		}
	}
	return true
}

// unusableIDNote is what the mail says about its own rendering when an
// identifier had to be escaped. It is said out loud rather than left to be
// noticed, because the operator is looking at a mangled id and the two
// explanations they would reach for, this box is broken or somebody renamed an
// agent, are both wrong and both send them somewhere useless.
const unusableIDNote = "\nAn identifier in this event is not the shape this box can render as written: " +
	"identifier-like characters only, at most 255 bytes, the cap agent-passport SPEC 3.1 puts on an agent:// URI. " +
	"It is shown above escaped, and no console link is built from it, because a mangled id addresses nothing. " +
	"The alert was sent anyway: an id nobody can parse is a reason to look, not a reason to say nothing.\n"

func boxName(cfg Config) string {
	if cfg.Box == "" {
		return "agent stack"
	}
	return cfg.Box
}

// sourceName names the plane that raised the event. Producer-written like the
// ids, and rendered into the body rather than a header, so it cannot break a
// message and it CAN add lines: an "Open in your console" block of its own,
// with an address of its own, under a sentence the operator trusts. It goes
// through the same check for that reason.
func sourceName(e event.Event) string {
	if e.Source == "" {
		return "an unnamed plane"
	}
	name, _ := safeID(e.Source)
	return name
}

// stamp prefers the event's own timestamp and falls back to now, so a producer
// with a broken clock cannot produce a mail with no time in it at all.
func stamp(e event.Event, now time.Time) string {
	if t, err := time.Parse(time.RFC3339, e.TS); err == nil {
		return stampTime(t)
	}
	return stampTime(now)
}

func stampTime(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

// observationMillis accepts only non-negative integer numbers. Strings and
// fractional, non-finite or overflowing numbers never become message content.
func observationMillis(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), n >= 0
	case int64:
		return n, n >= 0
	case float64:
		if n >= 0 && n < math.Exp2(63) && math.Trunc(n) == n {
			return int64(n), true
		}
	}
	return 0, false
}
