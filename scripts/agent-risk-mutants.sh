#!/usr/bin/env bash
# Named mutants of invariant 40: each one plants a single fault in the code that
# handles idryx's agent_risk and the broker's two records, and the test named
# beside it must fail on an assertion.
#
# The named tests run on the unchanged tree first. Each mutant is planted alone,
# its anchor must stand exactly once, the planted tree must build (a build
# failure is not a kill, and nor is a panic), and the file is restored from
# memory. MUTANTS="M1 M5" runs a subset.
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 -I - <<'PY'
import os, subprocess, sys

RISK, RULE, RENDER = "internal/rule/risk.go", "internal/rule/rule.go", "internal/render/render.go"
WORDS = "internal/render/risk.go"
CMD, PKG = "./cmd/heraldyx", "./internal/render"

# id, file, old, new, package, test, what the fault is
M = [
    ("M1", RISK, "riskOrder[previous] < riskOrder[level]", "riskOrder[previous] <= riskOrder[level]",
     CMD, "TestARefreshOrAFallIsNeverAMail", "a repeated level is a rise"),
    ("M2", RISK, "); refresh {\n\t\treturn false", "); refresh && false {\n\t\treturn false",
     CMD, "TestARefreshOrAFallIsNeverAMail", "a refresh is mailed"),
    ("M3", RISK, "|| riskStale(e, now) {", "|| (riskStale(e, now) && false) {",
     CMD, "TestARiskRecordOlderThanTwoDaysIsNotAMail", "a record over 48 hours old is mailed"),
    ("M4", RISK, "now.Sub(t) > riskStaleAfter", "now.Sub(t) >= riskStaleAfter",
     CMD, "TestARiskRecordOlderThanTwoDaysIsNotAMail", "exactly 48 hours is read as older"),
    ("M5", RISK, 'riskOrder[level] < riskOrder["high"]', 'riskOrder[level] < riskOrder["elevated"]',
     CMD, "TestARefreshOrAFallIsNeverAMail", "a rise to elevated is mailed"),
    ("M6", RISK, "return !ok || riskOrder", "return ok && riskOrder",
     CMD, "TestAFirstRiskRecordAtHighOrCriticalIsMailed", "a first record is never mailed"),
    ("M7", RISK, 'return e.Type + "/" + level + ":" + e.AgentID', 'return e.Type + ":" + e.AgentID + level[:0]',
     CMD, "TestARiskRiseIsDeduplicatedByTheLevelItReached", "the key forgets the level"),
    ("M8", RULE, "(!riskRise(e, now) || ", "(!riskRise(e, now) && false || ",
     CMD, "TestARefreshOrAFallIsNeverAMail", "a fall goes by severity and is mailed"),
    ("M9", RENDER, 'if e.Type == "agent_risk" {\n\t\treturn ""', 'if e.Type == "agent_risk" && false {\n\t\treturn ""',
     CMD, "TestNoRiskReasonReachesTheMail", "data reaches the mail"),
    ("M10", WORDS, 'case e.Data["previous"] == nil:', 'case e.Data["previous"] != 0:',
     CMD, "TestARiskWordOutsideTheSetIsNeverReadAsBaseline", "an unrecognised previous reads as a first record"),
    ("M11", WORDS, "ok && !ran {", "ok && ran {",
     PKG, "TestACancelledToolCallSaysWhetherTheToolMayHaveRun", "may_have_run is read backwards"),
    ("M12", WORDS, 'outcome == "abandoned"', 'outcome == "abandonned"',
     PKG, "TestAnUnansweredToolCallSaysTheToolMayHaveRun", "abandoned reads as unknown"),
    ("M13", "internal/stream/stream.go", '"idryx-risk":       {"idryx"},', '"idryx-risk-off":   {"idryx"},',
     "./internal/stream", "TestIdryxRiskStreamCarriesIdryxAndNothingElse", "idryx's risk stream is not idryx's"),
    ("M14", RISK, 'return e.Type + "/" + level + "-refresh"', 'return e.Type + "/" + level + "-refresh:" + e.AgentID',
     "./internal/rule", "TestTheDailyRefreshOfALargeFleetLeavesRoomInTheSummary", "a refresh is a row for every agent"),
    ("M15", "internal/rule/rule.go", 'e.RunID != "" && e.Type != riskType', 'e.RunID != ""',
     "./internal/rule", "TestARiskRecordIsAboutItsAgentNotTheRunThatWroteIt", "the writer's run is the subject"),
    ("M16", RENDER, 'if e.Type == "agent_risk" {\n\t\te.RunID = ""', 'if e.Type == "agent_risk" && false {\n\t\te.RunID = ""',
     CMD, "TestTheRecordIdryxWritesIsOneMailWithAConsoleLink", "the mail calls idryx's process the run"),
]

def go(*args):
    r = subprocess.run(["go", *args], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

wanted = os.environ.get("MUTANTS", "").split() or [m[0] for m in M]
unknown = set(wanted) - {m[0] for m in M}
chosen = [m for m in M if m[0] in wanted]
if unknown or not chosen:
    sys.exit(f"FAIL: no such mutant: {sorted(unknown)}, so this run measured nothing")

for pkg in sorted({m[4] for m in chosen}):
    names = sorted({m[5] for m in chosen if m[4] == pkg})
    rc, out = go("test", "-count=1", "-v", "-run", "^(" + "|".join(names) + ")$", pkg)
    ran = [n for n in names if f"--- PASS: {n} " in out]
    if rc != 0 or ran != names:
        sys.exit(f"FAIL: the unchanged tree does not pass {names} in {pkg}:\n{out}")

bad = 0
for mid, path, old, new, pkg, test, why in chosen:
    original = open(path).read()
    if original.count(old) != 1:
        print(f"STALE     {mid}: its anchor stands {original.count(old)} times in {path}")
        bad += 1
        continue
    try:
        open(path, "w").write(original.replace(old, new))
        rc, out = go("test", "-run", "^$", pkg)
        if rc != 0:
            print(f"NO BUILD  {mid}: {why}\n{out}")
            bad += 1
            continue
        rc, out = go("test", "-count=1", "-run", f"^{test}$", pkg)
        if rc != 0 and f"--- FAIL: {test} " in out and "panic:" not in out:
            print(f"killed    {mid}: {why} ({test})")
        else:
            print(f"SURVIVED  {mid}: {why} ({test} did not fail on an assertion)")
            bad += 1
    finally:
        open(path, "w").write(original)

if bad:
    sys.exit(f"FAIL: {bad} of {len(chosen)} mutants not killed")
print(f"OK: {len(chosen)} of {len(chosen)} mutants killed")
PY
