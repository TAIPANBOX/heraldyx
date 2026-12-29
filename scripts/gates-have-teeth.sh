#!/usr/bin/env bash
# Checks that the gates in `scripts/` still FAIL on the faults they exist to
# catch, still PASS on what they must not catch, and REFUSE to report success
# when they measured nothing at all.
#
# WHY
#
# Every gate here parses text, and a text parser does not break loudly: it
# stops matching and reports success. The mutants that proved each one existed
# as prose, in commit messages and in the `*(gate: ...)*` markers in CLAUDE.md,
# which is a record of what was true once. Nothing ran them again.
#
# A gate that has quietly stopped catching anything looks exactly like a gate
# with nothing to catch, and stays that way until the fault it guards ships.
#
# WHY THE THIRD PROPERTY IS SEPARATE FROM THE FIRST
#
# `readme-numbers.sh` already refuses when its subject is absent, and says so
# in two distinct ways: no test functions at all, and no badge to compare
# against. Both sentences were true, were established by hand once in the
# session that wrote it, and nothing re-ran them.
#
# `one-way-out.sh` is the more interesting one. It reads `go list` output with
# a case statement, and a case statement that stops matching does not fail: it
# falls through and the loop finds nothing to complain about. That is exactly
# the shape where a green result and an absent check are the same output. A check that cannot tell "did not fail" from
# "did not run" is the most expensive recurring mistake in this estate's
# tooling, and it lives in tooling rather than product code because tooling is
# where a silent pass looks like a result.
#
# HOW IT MUTATES WITHOUT LEAVING A MESS
#
# It edits tracked files in place, so it refuses to start unless the tree is
# clean, restores with `git checkout` after every case, restores again from a
# trap on any exit path including a kill, and asserts the tree is clean before
# reporting success.
#
#
# A GATE THAT IS ALREADY FAILING CANNOT BE JUDGED
#
# No case proves anything if the gate was already failing before the mutation.
# So every case runs the gate on the UNMUTATED tree first and reports
# UNJUDGEABLE. Found on 2026-08-09 in it-rat, where one gate was legitimately
# red and a case against it would have been indistinguishable from a working
# one.
#
# It covered only the fail-cases at first, which left the mirror of the same
# bug: on a red gate a pass-case reports OVEREAGER, "the gate failed on
# something it must not catch", and sends the reader to look at a harmless
# mutation. The verdict was being given without the predicate it depends on.
#
# A MUTATION THAT DID NOT APPLY PROVES NOTHING
#
# Every edit asserts it changed the file. A case whose edit applied nothing is
# a failure here, not a pass. That is not hypothetical: five such mutations
# were caught across idryx and tokenfuse on 2026-08-09, and three of the five
# had been verified BY HAND against the same gate minutes earlier. The hand
# version and the harness version differ only in how many layers of quoting sit
# between the text and python, which is exactly the difference nobody sees.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

if [ -n "$(git status --porcelain)" ]; then
	printf 'this script mutates tracked files, so it needs a clean tree.\n'
	printf 'commit or stash first; it restores with git checkout and cannot\n'
	printf 'tell your edits from its own.\n'
	exit 1
fi

# Untracked files too: a mutation may RENAME a tracked file, and `git checkout`
# restores the original while leaving the new name behind. And the INDEX, since
# a gate may read `git ls-files` rather than the disk, so a mutation has to move
# the file in both. Safe because this
# script refuses to start unless the tree is clean, so anything untracked
# during a run was created by the run. `-x` is deliberately absent: ignored
# build output is not ours to delete.
restore() {
	git reset -q --hard HEAD 2>/dev/null
	git clean -fdq 2>/dev/null
}
baseline_dir="$(mktemp -d)"

# One trap for both, because a second `trap ... EXIT` REPLACES the first
# rather than adding to it. Writing them separately disarmed `restore` on
# every interrupt path, which would leave a mutated tree behind on Ctrl-C.
cleanup() {
	restore
	rm -rf "$baseline_dir"
}
trap cleanup EXIT INT TERM


failures=0
cases=0

# run_case <name> <expect: fail|pass> <gate> <python edit> [required output]
#
# The needle separates "it failed" from "it failed for the reason this case is
# about". Without it, a case expecting failure is satisfied by any failure,
# including one this harness caused itself.
run_case() {
	local name="$1" expect="$2" gate="$3" edit="$4" needle="${5:-}"
	cases=$((cases + 1))

	# The baseline applies to EVERY case, not only the ones expecting a failure.
	# It was `fail`-only until 2026-08-09, which left the mirror of the bug it was
	# written for: on a gate that is already red, a `pass` case reports OVEREAGER,
	# "the gate failed on something it must not catch", and sends the reader to
	# look at a harmless mutation while the gate was failing without it. Neither
	# verdict means anything on a red gate, so neither is given.
	skip_baseline=0
	if [ "$expect" = fail_env ]; then
		# `fail` with the baseline skipped, for cases whose fault IS the command
		# rather than a mutation: red before and after is the point there.
		expect=fail
		skip_baseline=1
	fi

	if [ "$skip_baseline" = 0 ]; then
		local key base_out
		key="$baseline_dir/$(printf '%s' "$gate" | cksum | tr -d ' ')"
		if [ ! -f "$key" ]; then
			if eval "$gate" >/dev/null 2>&1; then printf 'green' >"$key"; else printf 'red' >"$key"; fi
		fi
		base_out="$(cat "$key")"
		if [ "$base_out" = red ]; then
			printf 'UNJUDGEABLE  %s\n             the gate is already failing on a clean tree, so neither a\n             failure nor a pass after the mutation would prove anything\n' "$name"
			failures=$((failures + 1))
			return
		fi
	fi

	if ! python3 -c "$edit"; then
		printf 'BROKEN  %s\n        its mutation did not apply, so this case proved nothing\n' "$name"
		failures=$((failures + 1))
		restore
		return
	fi

	local out rc
	out=$(eval "$gate" 2>&1)
	rc=$?
	restore

	# Exit code first, then wording. Checking the needle before the expectation
	# turns "it did not fail at all" into "it failed for the wrong reason",
	# which sends the reader to look at prose when the gate is toothless.
	#
	# A here-string, not `printf | grep -q`. Under `pipefail` that pipe reports
	# failure whenever grep finds the needle early and exits before printf has
	# written a large output: printf gets SIGPIPE, or "write error: Broken
	# pipe" under the Actions runner, which ignores SIGPIPE, and a needle that
	# IS there reads as WRONG REASON. Found 2026-10-12 on a case whose failing
	# test printed about 55 KB; reproduced with GNU grep on 1.2 MB of lines
	# (PIPESTATUS 141 0, and 1 0 with SIGPIPE ignored), never with this form.
	if [ "$expect" = fail ] && [ "$rc" -ne 0 ] && [ -n "$needle" ] &&
		! grep -qF -- "$needle" <<<"$out"; then
		printf 'WRONG REASON  %s\n              it failed, but not saying: %s\n' "$name" "$needle"
		failures=$((failures + 1))
		return
	fi
	if [ "$expect" = fail ] && [ "$rc" -eq 0 ]; then
		printf 'TOOTHLESS  %s\n           the gate passed on a fault it exists to catch\n' "$name"
		failures=$((failures + 1))
	elif [ "$expect" = pass ] && [ "$rc" -ne 0 ]; then
		printf 'OVEREAGER  %s\n           the gate failed on something it must not catch\n' "$name"
		failures=$((failures + 1))
		printf '%s\n' "$out" | head -4 | sed 's/^/           /'
	else
		printf 'ok  %-58s (%s)\n' "$name" "$expect"
	fi
}

py() { printf 'def edit(p, a, b):\n    s = open(p).read()\n    assert a in s, "pattern not found in " + p\n    open(p, "w").write(s.replace(a, b, 1))\n%s\n' "$1"; }

echo "=== faults each gate must catch ==="

# Invariant 40's mutant script: a killing test that no longer asserts, and an
# anchor the code has moved away from, must both be red rather than "killed".
run_case "agent-risk-mutants: a killing test stops asserting" fail \
	'MUTANTS=M7 ./scripts/agent-risk-mutants.sh' \
	"$(py 'edit("cmd/heraldyx/risk_test.go", "func TestARiskRiseIsDeduplicatedByTheLevelItReached(t *testing.T) {\n\tb := newStreamBench(t, \"high\")", "func TestARiskRiseIsDeduplicatedByTheLevelItReached(t *testing.T) {\n\tif t != nil {\n\t\treturn\n\t}\n\tb := newStreamBench(t, \"high\")")')" \
	"SURVIVED"

run_case "agent-risk-mutants: an anchor moves away" fail \
	'MUTANTS=M5 ./scripts/agent-risk-mutants.sh' \
	"$(py 'edit("internal/rule/risk.go", "riskOrder[level] < riskOrder[\"high\"]", "riskOrder[\"high\"] > riskOrder[level]")')" \
	"STALE"

# The whole invariant in one line: SMTP lives in internal/deliver and nowhere
# else. The blank import resolves without changing behaviour, so the tree still
# builds and the gate fails on what it is for rather than on a broken package.
run_case "one-way-out: a package outside deliver speaks SMTP" fail \
	'./scripts/one-way-out.sh' \
	"$(py 'edit("internal/state/state.go", "import (", "import (\n\t_ \"net/smtp\"")')" \
	"only internal/deliver may speak SMTP"

# This process is not a client of anything: it is fed, it does not fetch.
run_case "one-way-out: a package becomes an HTTP client" fail \
	'./scripts/one-way-out.sh' \
	"$(py 'edit("internal/state/state.go", "import (", "import (\n\t_ \"net/http\"")')" \
	"this process is not a client of anything"

# The decision packages are pure by design, and `os` is the cheapest way to
# stop being pure.
run_case "one-way-out: a decision package reaches for the filesystem" fail \
	'./scripts/one-way-out.sh' \
	"$(py 'edit("internal/rule/rule.go", "import (", "import (\n\t_ \"os\"")')" \
	"rule, render and fleet do no I/O"

run_case "readme-numbers: a stale test badge" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"badge/tests-(\d+)-", s)
assert m, "no test badge in README.md"
open("README.md","w").write(s.replace(m.group(0), "badge/tests-%d-" % (int(m.group(1))+7), 1))')" \
	"badge"

# The second number that README states about this repository, checked since
# 2026-08-25 after it was found stale: `identity_finding` went into the catalog
# on 2026-08-10 and into the README never, so the summary said 18 while the
# build described 19.
run_case "readme-numbers: a stale count of described event types" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"The (\d+) event types", s)
assert m, "no event-type count in README.md"
open("README.md","w").write(s.replace(m.group(0), "The %d event types" % (int(m.group(1))+3), 1))')" \
	"event types have a sentence"

# The drift as it actually happened: an entry described in the code and
# documented nowhere. The count and the table both disagree with the catalog,
# and this pins the TABLE half, because a README whose prose was corrected and
# whose table was not is the shape that got past a human reader.
#
# `chr(123)` and `chr(125)` rather than the braces they stand for, and this is
# not squeamishness. Planting a Go struct literal means writing `{what: "w",
# did: "d"}` into a shell word, and bash BRACE-EXPANDS that into one word per
# comma even inside the quotes here: written the obvious way this case reached
# `run_case` as eight arguments instead of five, so the mutation applied a
# fragment, the gate failed for its own reason, and the needle it was checked
# against was a piece of the python program. The harness caught it, which is
# what it is for, and this is the shape that does not need catching. Do not
# tidy the `chr` calls back into braces.
run_case "readme-numbers: a catalog entry with no README row" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'ob, cb = chr(123), chr(125)
p = "internal/render/render.go"
anchor = "\t\"sim_finding\": " + ob
planted = "\t\"planted_by_the_teeth_gate\": " + ob + "what: \"w\"" + cb + ",\n"
s = open(p).read()
assert anchor in s, "anchor not found in " + p
open(p, "w").write(s.replace(anchor, planted + anchor, 1))')" \
	"the README's table lists"

# The scenarios in features/ are what a person reads instead of the code, and
# the binding is a pointer. A scenario pointing at a test that has been
# renamed reads as held, and only this direction can see it.
run_case "features-are-bound: a scenario names a test that is gone" fail \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/ceiling.feature", "@test:TestACriticalIsSentThroughTheCeiling", "@test:TestACriticalWasOnceSentThroughTheCeiling")')" \
	"no such test exists"

# Position, which counting cannot see: one binding moved from below its
# scenario to above it. The counts stay equal and every named test exists, so
# only the position check can fail here.
run_case "features-are-bound: a binding moved above its scenario" fail \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/ceiling.feature", "  Scenario: alerts held after the first summary are summarised again\n", "  # @test:TestHeldAlertsAreSummarisedAgainWithinABoundedInterval\n  Scenario: alerts held after the first summary are summarised again\n")
edit("features/ceiling.feature", "and their worst severity\n  # @test:TestHeldAlertsAreSummarisedAgainWithinABoundedInterval\n", "and their worst severity\n")')" \
	"binding is not attached to a scenario"

# A scenario whose binding was separated from its last step by a blank line:
# the pointer now sits between two scenarios and belongs to neither.
run_case "features-are-bound: a blank line between the steps and the binding" fail \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/ceiling.feature", "inside the dedup window is not\n  # @test:", "inside the dedup window is not\n\n  # @test:")')" \
	"scenario has no binding on the line after its last step"

# And the other direction: a scenario nobody bound is a wish, not a proof.
run_case "features-are-bound: a scenario with no binding at all" fail \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/ceiling.feature", "  Scenario: the ceiling itself is unchanged", "  Scenario: something nobody bound\n    Given a paragraph\n\n  Scenario: the ceiling itself is unchanged")')" \
	"binding(s)"

echo
echo "=== and what they must NOT catch ==="

# internal/deliver is the one place SMTP belongs. A gate that flagged it would
# be flagging the design it exists to protect.
run_case "one-way-out: deliver keeps speaking SMTP" pass \
	'./scripts/one-way-out.sh' \
	"$(py 'import glob, re
for f in glob.glob("internal/deliver/*.go"):
    if f.endswith("_test.go"):
        continue
    t = open(f).read()
    if "net/smtp" in t and "import (" in t:
        open(f, "w").write(t.replace("import (", "import (\n\t_ \"strings\"", 1))
        break
else:
    raise AssertionError("no non-test file in internal/deliver imports net/smtp")')"

# A decision package may still use the standard library for pure work.
run_case "one-way-out: a decision package adds a pure stdlib import" pass \
	'./scripts/one-way-out.sh' \
	"$(py 'edit("internal/rule/rule.go", "import (", "import (\n\t_ \"sort\"")')"

# Mail leaves the box only through the one dialler, and that dialler takes a
# TLS mode. Each case plants one way of going around it.
run_case "smtp-tls: a plain SMTP call outside a comment" fail \
	'./scripts/smtp-tls-is-explicit.sh' \
	"$(py 'open("internal/deliver/deliver.go","a").write("\nfunc plantedSend() { _ = smtp.SendMail(\"\", nil, \"\", nil, nil) }\n")')" \
	"bypass the TLS mode"

run_case "smtp-tls: certificate verification switched off" fail \
	'./scripts/smtp-tls-is-explicit.sh' \
	"$(py 'edit("internal/deliver/deliver.go", "RootCAs: s.roots}", "RootCAs: s.roots, InsecureSkipVerify: true}")')" \
	"certificate verification is off"

run_case "smtp-tls: the STARTTLS offer is no longer checked" fail \
	'./scripts/smtp-tls-is-explicit.sh' \
	"$(py 'edit("internal/deliver/deliver.go", "Extension(\"STARTTLS\")", "Extension(\"STARTTLX\")")')" \
	"no longer required"

# A comment that names the old call is prose, and must not trip the gate.
run_case "smtp-tls: a comment that names the old call" pass \
	'./scripts/smtp-tls-is-explicit.sh' \
	"$(py 'open("internal/deliver/deliver.go","a").write("\n// smtp.SendMail( is what this file called before the TLS mode existed.\n")')"

# If the dialler is renamed away, the checks would find nothing and pass. The
# gate must say it measured nothing instead.
run_case "smtp-tls: the dialler is renamed away" fail \
	'./scripts/smtp-tls-is-explicit.sh' \
	"$(py 'edit("internal/deliver/deliver.go", "func (s *SMTP) connect(", "func (s *SMTP) dialOut(")')" \
	"measured nothing"

# The event-type count is a count, not a proofread. Rewriting a described
# sentence changes what the mail SAYS and changes no number, and a gate that
# went red on prose would be one nobody could edit a catalog entry past.
run_case "readme-numbers: a described sentence is reworded" pass \
	'./scripts/readme-numbers.sh' \
	"$(py 'edit("internal/render/render.go", "what: \"failed a rehearsal\",", "what: \"did not survive a rehearsal\",")')"

# A test named in a scenario's prose is prose. Only the binding line is a
# pointer, and a gate that read every mention as one would fire on a correct
# file and be deleted by whoever is unblocking CI.
run_case "features-are-bound: a test named in prose rather than in a binding" pass \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/ceiling.feature", "  # @test:TestDedupHolds", "  # @test:TestDedupHolds\n  # See also TestSomethingThatDoesNotExistAtAll.")')"

# The position is the line after the last step, and a step of any keyword ends
# where the scenario ends: a scenario that grows an And keeps its binding.
run_case "features-are-bound: a scenario grows an And step above its binding" pass \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/ceiling.feature", "inside the dedup window is not\n  # @test:", "inside the dedup window is not\n    And nothing else is mailed about it\n  # @test:")')"

echo
echo "=== and the one this estate learned the hard way ==="
echo "    a gate whose subject is gone must SAY so, not report OK on nothing"

run_case "readme-numbers: no badge left to compare against" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"badge/tests-\d+-", s)
assert m, "no test badge in README.md"
open("README.md","w").write(s.replace(m.group(0), "badge/nothing-", 1))')" \
	"nothing to compare against"

# The catalog half of the same property. This mutation still COMPILES and still
# holds every entry: it only stops the declaration matching what the gate reads
# for, which is exactly how a text parser goes blind without going red.
run_case "readme-numbers: nothing left that counts as the catalog" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'edit("internal/render/render.go", "var catalog = map[string]phrasing{", "var catalog map[string]phrasing = map[string]phrasing{")')" \
	"measured nothing"

# And the README half. The table is still there and still correct; only the
# header the gate anchors on has been reworded.
run_case "readme-numbers: no table of event types to count" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'edit("README.md", "| type | the mail", "| event type | the mail")')" \
	"measured nothing"

# Every feature file removed from the index and the disk: the gate must say it
# measured nothing rather than report zero broken bindings out of zero.
run_case "features-are-bound: no scenarios left to check" fail \
	'./scripts/features-are-bound.sh' \
	"$(py 'import subprocess
out = subprocess.run(["git", "ls-files", "features"], capture_output=True, text=True).stdout.split()
assert out, "no feature files tracked in this repo"
for f in out:
    subprocess.run(["git", "rm", "-q", f], check=True)')" \
	"measured nothing"

# The numeric boundary is exercised through the rendered message.
run_case "run-stalled: invalid timing converted" fail \
    './scripts/features-are-bound.sh && go test ./internal/render -run TestRunStalled' \
    "$(py 'edit("internal/render/render.go", "if n >= 0 && n < math.Exp2(63) && math.Trunc(n) == n {", "if !math.IsNaN(n) {")')" \
    "invalid -0.5 rendered"
run_case "run-stalled: harmless phrasing comment" pass \
    './scripts/features-are-bound.sh && go test ./internal/render -run TestRunStalled' \
    "$(py 'edit("internal/render/render.go", "func observationMillis(v any)", "// harmless comment\nfunc observationMillis(v any)")')"
run_case "run-stalled: missing tests are not a pass" fail \
    './scripts/features-are-bound.sh && go test ./internal/render -run TestRunStalled' \
    "$(py 'import os; os.remove("internal/render/stalled_test.go")')" \
    "no such test exists"

run_case "failed-call: refund promise returns" fail \
    './scripts/features-are-bound.sh && go test ./internal/render' \
    "$(py 'edit("internal/render/render.go", "The agent received an error from this gateway", "Nothing was charged. The agent received an error from this gateway")')" \
    'promises "nothing was charged"'
run_case "failed-call: harmless comment" pass \
    './scripts/features-are-bound.sh && go test ./internal/render' \
    "$(py 'edit("internal/render/render.go", "func callFailed(", "// harmless comment\nfunc callFailed(")')"
run_case "failed-call: absent tests refuse success" fail \
    './scripts/features-are-bound.sh && go test ./internal/render' \
    "$(py 'import os; os.remove("internal/render/dependency_test.go")')" \
    'no such test exists'

# Invariant 24: a closure's evidence reference is never mailed, in any form.
# The fault appends it to the one sentence the mail says about the evidence.
run_case "retained: the evidence reference is mailed" fail \
    './scripts/features-are-bound.sh && go test ./internal/render -run "Retained|Evidence"' \
    "$(py 'edit("internal/render/render.go", "\t\treturn evidenceWhere\n", "\t\treturn fmt.Sprint(evidenceWhere, \" \", e.Data[\"evidence_ref\"])\n")')" \
    'the evidence reference reached the mail'
run_case "retained: harmless comment" pass \
    './scripts/features-are-bound.sh && go test ./internal/render -run "Retained|Evidence"' \
    "$(py 'edit("internal/render/render.go", "func retainedFacts(e event.Event) string {", "// harmless comment\nfunc retainedFacts(e event.Event) string {")')"
run_case "retained: absent tests refuse success" fail \
    './scripts/features-are-bound.sh && go test ./internal/render -run "Retained|Evidence"' \
    "$(py 'import os; os.remove("internal/render/retained_test.go")')" \
    'no such test exists'

# Invariant 33: an entry that names one stream file is read only while it is
# a regular file. The faults: Stat in place of Lstat, which follows a link;
# and the entry treated as a directory again.
run_case "stream-entry: a link named as a stream file is followed" fail \
    './scripts/features-are-bound.sh && go test ./internal/config -run "NamedStreamFile|NamedRegular"' \
    "$(py 'edit("internal/config/config.go", "\tinfo, err := os.Lstat(p)\n\treturn err == nil && info.Mode().IsRegular()", "\tinfo, err := os.Stat(p)\n\treturn err == nil && info.Mode().IsRegular()")')" \
    'a link named as a stream file was read'
run_case "stream-entry: a stream file entry is expanded as a directory" fail \
    './scripts/features-are-bound.sh && go test ./internal/config -run "NamedStreamFile|NamedRegular"' \
    "$(py 'edit("internal/config/config.go", "\t\tif isStreamEntry(p) {\n\t\t\tif regularStreamFile(p)", "\t\tif false && isStreamEntry(p) {\n\t\t\tif regularStreamFile(p)")')" \
    'a directory named as a stream file was expanded'
run_case "stream-entry: a stream is opened through a link" fail \
    './scripts/features-are-bound.sh && go test ./internal/watch -run SwappedFor' \
    "$(py 'edit("internal/regular/regular.go", "os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK", "os.O_RDONLY|syscall.O_NONBLOCK")')" \
    'a link at a stream'"'"'s name was followed'
run_case "stream-entry: a FIFO swapped in for a stream blocks the poll" fail \
    './scripts/features-are-bound.sh && go test ./internal/watch -run SwappedFor' \
    "$(py 'edit("internal/regular/regular.go", "os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK", "os.O_RDONLY|syscall.O_NOFOLLOW")')" \
    'stopped the poll loop'
run_case "stream-entry: harmless comment" pass \
    './scripts/features-are-bound.sh && go test ./internal/config -run "NamedStreamFile|NamedRegular"' \
    "$(py 'edit("internal/config/config.go", "func regularStreamFile(p string) bool {", "// harmless comment\nfunc regularStreamFile(p string) bool {")')"
run_case "stream-entry: absent tests refuse success" fail \
    './scripts/features-are-bound.sh && go test ./internal/config -run "NamedStreamFile|NamedRegular"' \
    "$(py 'import os; os.remove("internal/config/stream_entry_test.go")')" \
    'no such test exists'

# Invariant 35. Under pipefail a pipe into grep -q fails when the writer is still writing, so a healthy tree
# goes red at random on a loaded machine. The first cases plant the construct; the middle ones are what
# must not be flagged; the last ones break the gate itself, because a reader that has stopped matching
# reports what a clean tree reports.

run_case "no-reader-leaves-a-pipe-early: a gate pipes its text into grep -q again" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/smtp-tls-is-explicit.sh", "if ! grep -q \x27Extension(\"STARTTLS\")\x27 <<<\"$(code \"$src\")\"; then", "if ! code \"$src\" | grep -q \x27Extension(\"STARTTLS\")\x27; then")')" \
	'scripts/smtp-tls-is-explicit.sh:'

run_case "no-reader-leaves-a-pipe-early: the pipe is carried over a line" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/one-way-out.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nprintf \x27%s\\n\x27 \"$x\" \\\n  | grep -q y\n")')" \
	'scripts/one-way-out.sh:'

run_case "no-reader-leaves-a-pipe-early: a workflow step reads through the pipe" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit(".github/workflows/ci.yml", "run: ./scripts/one-way-out.sh", "run: printf x | grep -q x")')" \
	'.github/workflows/ci.yml:'

run_case "no-reader-leaves-a-pipe-early: the words are only in a comment" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/one-way-out.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\n# printf x | grep -q x\n")')"

run_case "no-reader-leaves-a-pipe-early: the words are a command handed to another shell" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/one-way-out.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nsh -c \"printf x | grep -q x\"\n")')"

run_case "no-reader-leaves-a-pipe-early: the words are in a here-document" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/one-way-out.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\ncat <<\x27EOF\x27\nprintf x | grep -q x\nEOF\n")')"

run_case "no-reader-leaves-a-pipe-early: grep -c reads to the end of a pipe" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/one-way-out.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nprintf x | grep -c x >/dev/null\n")')"

run_case "no-reader-leaves-a-pipe-early: a here-string has no pipe to leave" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/one-way-out.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\ngrep -q x <<<x\n")')"

run_case "no-reader-leaves-a-pipe-early: a substitution in quotes reads through the pipe" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/one-way-out.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nx=\"$(printf y | grep -m1 y)\"\n")')" \
	'scripts/one-way-out.sh:2 pipes into `grep -m1`'

run_case "no-reader-leaves-a-pipe-early: a long option leaves as early as a short one" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/one-way-out.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nprintf y | grep --quiet y\n")')" \
	'scripts/one-way-out.sh:2 pipes into `grep --quiet`'

run_case "no-reader-leaves-a-pipe-early: a quote left open loses the reader its place" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 's = open("scripts/one-way-out.sh").read()
open("scripts/one-way-out.sh", "w").write(s + "echo \"open\n")')" \
	'lost its place'

run_case "no-reader-leaves-a-pipe-early: the reader stops knowing -q" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "if ch in \"qmlL\":", "if ch in \"mlL\":")')" \
	'the reader missed'

run_case "no-reader-leaves-a-pipe-early: the reader stops reporting what it finds" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "found.append((m.start(), flag))", "pass")')" \
	'the reader missed'

run_case "no-reader-leaves-a-pipe-early: the reader starts reading quoted text" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "blank(i, end + 1)", "pass")')" \
	'the reader flagged'

run_case "no-reader-leaves-a-pipe-early: the control writes less than a pipe holds" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "WRITER = \"seq 1 400000\"", "WRITER = \"seq 1 3\"")')" \
	'it must fail every time'

run_case "no-reader-leaves-a-pipe-early: no pipe is read" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "pipes += len(PIPE.findall(masked))", "pipes += 0")')" \
	'measured NOTHING'

run_case "no-reader-leaves-a-pipe-early: no shell file is read" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "if path.endswith(\".sh\") or path.startswith(\".githooks/\") or (first.startswith(\"#!\") and \"bash\" in first):", "if False:")')" \
	'measured NOTHING'

run_case "no-reader-leaves-a-pipe-early: no workflow step is read" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "elif path.startswith(\".github/workflows/\") and", "elif path.startswith(\".github/flows/\") and")')" \
	'measured NOTHING'

echo
if [ -n "$(git status --porcelain)" ]; then
	printf 'FAIL: this script left the tree dirty, so it cannot be trusted about anything above\n'
	git status --porcelain | head -5
	exit 1
fi

# --- ./scripts/coverage-floor.sh -------------------------------------------
# The coverage floor reads a report the toolchain wrote, so its cases plant
# reports in a scratch directory instead of mutating a tracked file: one per
# format the gate reads (go, rust, python, js), each below the floor (must
# fail), above it (must pass), and with nothing in it (must say MEASURED
# NOTHING). Then the ratchet: a floor that went down must fail, one that rose
# must pass, and no floor file at all is MEASURED NOTHING.
cov_dir="$(mktemp -d)"
cov_failures=0
cov_case() { # name, expect (fail|pass|nothing), command...
	local name="$1" expect="$2" out rc ok=0 said=0
	shift 2
	cases=$((cases + 1))
	if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
	if grep -q 'MEASURED NOTHING' <<<"$out"; then said=1; fi
	case "$expect" in
	fail) if [ "$rc" -ne 0 ] && [ "$said" -eq 0 ]; then ok=1; fi ;;
	pass) if [ "$rc" -eq 0 ]; then ok=1; fi ;;
	nothing) if [ "$rc" -ne 0 ] && [ "$said" -eq 1 ]; then ok=1; fi ;;
	esac
	if [ "$ok" -eq 1 ]; then
		printf 'ok    coverage-floor: %s\n' "$name"
	else
		printf 'FAIL  coverage-floor: %s (expected %s, exit %s)\n' "$name" "$expect" "$rc"
		printf '%s\n' "$out" | sed 's/^/      /'
		cov_failures=$((cov_failures + 1))
	fi
}
printf '50\n' >"$cov_dir/floor"
printf 'a.go:1:\tF\t40.0%%\ntotal:\t(statements)\t40.0%%\n' >"$cov_dir/go-low"
printf 'a.go:1:\tF\t60.0%%\ntotal:\t(statements)\t60.0%%\n' >"$cov_dir/go-high"
printf 'total:\t(statements)\t0.0%%\n' >"$cov_dir/go-empty"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":4,"percent":40.0}}}]}' >"$cov_dir/rust-low"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":6,"percent":60.0}}}]}' >"$cov_dir/rust-high"
printf '{"data":[{"totals":{"lines":{"count":0,"covered":0,"percent":0}}}]}' >"$cov_dir/rust-empty"
printf '{"totals":{"num_statements":10,"percent_covered":40.0}}' >"$cov_dir/py-low"
printf '{"totals":{"num_statements":10,"percent_covered":60.0}}' >"$cov_dir/py-high"
printf '{"totals":{"num_statements":0,"percent_covered":100.0}}' >"$cov_dir/py-empty"
printf '{"total":{"lines":{"total":10,"covered":4,"pct":40}}}' >"$cov_dir/js-low"
printf '{"total":{"lines":{"total":10,"covered":6,"pct":60}}}' >"$cov_dir/js-high"
printf '{"total":{"lines":{"total":0,"covered":0,"pct":100}}}' >"$cov_dir/js-empty"
for f in go rust py js; do
	cov_case "$f below the floor" fail ./scripts/coverage-floor.sh check "$cov_dir/$f-low" "$cov_dir/floor"
	cov_case "$f above the floor" pass ./scripts/coverage-floor.sh check "$cov_dir/$f-high" "$cov_dir/floor"
	cov_case "$f counting nothing" nothing ./scripts/coverage-floor.sh check "$cov_dir/$f-empty" "$cov_dir/floor"
done
cov_case "no report at all" nothing ./scripts/coverage-floor.sh check "$cov_dir/absent" "$cov_dir/floor"
printf 'not a report\n' >"$cov_dir/garbage"
cov_case "a file that is not a report" nothing ./scripts/coverage-floor.sh check "$cov_dir/garbage" "$cov_dir/floor"
cov_case "no floor recorded" nothing ./scripts/coverage-floor.sh check "$cov_dir/go-high" "$cov_dir/absent"
printf '49.5\n' >"$cov_dir/lower"
printf '# comment\n51\n' >"$cov_dir/higher"
cov_case "ratchet: floor went down" fail ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/lower"
cov_case "ratchet: floor rose" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/higher"
cov_case "ratchet: no floor file" nothing ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/absent"
# The floor this repository actually records must be one the gate can read.
cov_case "the recorded floor parses" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/absent" "${COVERAGE_FLOOR_FILE:-.coverage-floor}"
rm -rf "$cov_dir"
if [ "$cov_failures" -gt 0 ]; then
	if [ -n "${failures+x}" ]; then
		failures=$((failures + cov_failures))
	else
		echo "TOOTHLESS: coverage-floor, $cov_failures case(s) above" >&2
		exit 1
	fi
fi
# ---------------------------------------------------------------------------

if [ "$failures" -gt 0 ]; then
	printf '%d of %d cases failed.\n' "$failures" "$cases"
	printf 'A gate that has quietly stopped catching anything looks exactly like a gate\n'
	printf 'with nothing to catch, and stays that way until the fault it guards ships.\n'
	exit 1
fi

printf 'OK: %d cases. Every gate fails on its own fault, passes on a non-fault,\n' "$cases"
printf '    and refuses to report success when it measured nothing.\n'
