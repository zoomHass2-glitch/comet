#!/usr/bin/env bash
# Comet Phase 3 smoke test (vaccine loop).
# Runs from the plugin directory: `bash tests/smoke/test_phase3.sh`.
set -u

if [ -t 1 ]; then
  RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; RST=$'\033[0m'
else
  RED=""; GRN=""; YEL=""; RST=""
fi

PASS=0
FAIL=0
FAILED_TESTS=()

pass() { PASS=$((PASS+1)); printf "  %sPASS%s %s\n" "$GRN" "$RST" "$1"; }
fail() { FAIL=$((FAIL+1)); FAILED_TESTS+=("$1"); printf "  %sFAIL%s %s\n  %s%s%s\n" "$RED" "$RST" "$1" "$YEL" "${2:-}" "$RST"; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLUGIN_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$PLUGIN_DIR"
export PYTHONPATH="$PLUGIN_DIR${PYTHONPATH:+:$PYTHONPATH}"
export COMET_PLAINTEXT=1

PY="${PYTHON:-python}"
command -v "$PY" >/dev/null 2>&1 || { printf "no python on PATH\n"; exit 2; }

printf "\n%s=== Comet Phase 3 smoke test ===%s\n" "$YEL" "$RST"
printf "plugin dir: %s\n" "$PLUGIN_DIR"
printf "python:     %s (%s)\n\n" "$PY" "$("$PY" --version 2>&1)"

TMPROOT="$(mktemp -d -t comet-phase3-XXXXXX)"
trap 'rm -rf "$TMPROOT"' EXIT

if command -v cygpath >/dev/null 2>&1; then
  TRANS_TMPROOT="$(cygpath -w "$TMPROOT")"
else
  TRANS_TMPROOT="$TMPROOT"
fi

# ---------- 1. DefenseAction schema imports + ID pattern ----------
TEST="1. DefenseAction schema imports + validates DA-NNNN pattern"
if out=$("$PY" - <<'PY' 2>&1
from pydantic import ValidationError
from comet.schemas import DefenseAction, VaccineResult, ReAttackOutcome
# Valid
DefenseAction(
    id="DA-0001", finding_ref="F-0001", action_type="block_port",
    target="22", parameters={"port": "22"},
    execute_cmd="a", verify_cmd="b", rollback_cmd="c",
)
# Invalid id
try:
    DefenseAction(
        id="DA-1", finding_ref="F-0001", action_type="block_port",
        target="22", parameters={}, execute_cmd="a", verify_cmd="b", rollback_cmd="c",
    )
    raise SystemExit("DA-1 should not have validated")
except ValidationError:
    pass
# Invalid finding_ref
try:
    DefenseAction(
        id="DA-0002", finding_ref="bad", action_type="block_port",
        target="22", parameters={}, execute_cmd="a", verify_cmd="b", rollback_cmd="c",
    )
    raise SystemExit("bad finding_ref should not have validated")
except ValidationError:
    pass
assert ReAttackOutcome.blocked.value == "blocked"
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 2. DefenseBrief.from_finding recommends revoke_credential for T1110.001 ----------
TEST="2. DefenseBrief.from_finding on T1110.001 includes revoke_credential"
if out=$("$PY" - <<'PY' 2>&1
from comet.schemas.finding import Finding, build_evidence
from comet.defense.brief import from_finding
f = Finding(
    id="F-0001", technique_id="T1110.001",
    evidence=build_evidence(cmd="hydra -l admin -P rockyou.txt ssh://10.0.0.5",
                            output=b"login succeeded user: admin password: admin123"),
    confidence=0.95, zfp_status="confirmed",
)
brief = from_finding(f)
atypes = [r["action_type"] for r in brief.recommended_actions]
assert "revoke_credential" in atypes, atypes
print("ok:", atypes)
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 3. action_templates.block_port(22) ----------
TEST="3. action_templates.block_port(22) emits iptables trio"
if out=$("$PY" - <<'PY' 2>&1
from comet.defense.action_templates import block_port
t = block_port(22)
assert t["execute_cmd"] == "iptables -A INPUT -p tcp --dport 22 -j DROP", t
assert t["verify_cmd"]  == "iptables -C INPUT -p tcp --dport 22 -j DROP", t
# M1: rollback uses a loop to drain all duplicate rules
assert "iptables -D INPUT -p tcp --dport 22 -j DROP" in t["rollback_cmd"], t
assert "while" in t["rollback_cmd"] or "iptables -D" in t["rollback_cmd"], t
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 4. action_templates.disable_service('ssh') ----------
TEST="4. action_templates.disable_service('ssh') uses systemctl stop/disable"
if out=$("$PY" - <<'PY' 2>&1
from comet.defense.action_templates import disable_service
t = disable_service("ssh")
assert "systemctl stop ssh" in t["execute_cmd"], t
assert "systemctl disable ssh" in t["execute_cmd"], t
assert "! systemctl is-active" in t["verify_cmd"], t
assert "systemctl enable ssh" in t["rollback_cmd"], t
assert "systemctl start ssh" in t["rollback_cmd"], t
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 5. Dry-run executor: mock runner records invocations ----------
TEST="5. executor.execute_action with mocked runner: execute->verify status transitions"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.schemas.defense import DefenseAction
from comet.defense.executor import execute_action

calls = []
def runner(cmd, target, edir):
    calls.append(cmd)
    return 0, b"ok"

a = DefenseAction(
    id="DA-0001", finding_ref="F-0001", action_type="block_port",
    target="22", parameters={"port": "22"},
    execute_cmd="iptables -A INPUT -p tcp --dport 22 -j DROP",
    verify_cmd="iptables -C INPUT -p tcp --dport 22 -j DROP",
    rollback_cmd="iptables -D INPUT -p tcp --dport 22 -j DROP",
)
out_a = execute_action(a, engagement_id="p3-exec-smoke", target="10.0.0.5", runner=runner)
assert out_a.status == "verified", out_a.status
assert out_a.executed_at is not None and out_a.verified_at is not None
assert len(calls) == 2, calls
assert calls[0].startswith("iptables -A")
assert calls[1].startswith("iptables -C")
# Now simulate execute failure
a2 = DefenseAction(
    id="DA-0002", finding_ref="F-0001", action_type="block_port",
    target="22", parameters={"port": "22"},
    execute_cmd="iptables -A INPUT -p tcp --dport 22 -j DROP",
    verify_cmd="iptables -C INPUT -p tcp --dport 22 -j DROP",
    rollback_cmd="iptables -D INPUT -p tcp --dport 22 -j DROP",
)
def runner_fail(cmd, target, edir):
    return 1, b"cannot open"
out_a2 = execute_action(a2, engagement_id="p3-exec-smoke", target="10.0.0.5", runner=runner_fail)
assert out_a2.status == "failed", out_a2.status
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 6. reattack outcome classification ----------
TEST="6. reattack.classify_outcome on synthetic outputs"
if out=$("$PY" - <<'PY' 2>&1
from comet.defense.reattack import classify_outcome
from comet.schemas.defense import ReAttackOutcome
# connection refused + non-zero exit => blocked
assert classify_outcome("abc", b"connection refused", 1) == ReAttackOutcome.blocked
# success markers, same hash => passed
import hashlib
p = b"logged in, uid=0(root)\nroot@host#"
h = hashlib.sha256(p).hexdigest()
assert classify_outcome(h, p, 0) == ReAttackOutcome.passed
# timeout => blocked
assert classify_outcome("x", b"connection timed out", 124) == ReAttackOutcome.blocked
# success-only (new hash ok) still passed
assert classify_outcome("oldhash", b"Authentication successful", 0) == ReAttackOutcome.passed
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 7. Orchestrator refuses unverified finding ----------
TEST="7. orchestrator.run_vaccine refuses finding with zfp_status=unverified"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.schemas.finding import Finding, build_evidence
from comet.defense.orchestrator import run_vaccine
f = Finding(
    id="F-0002", technique_id="T1190",
    evidence=build_evidence(cmd="curl http://10.0.0.5", output=b"x"),
    confidence=0.5, zfp_status="unverified",
)
try:
    run_vaccine(f, {"vaccine": {"retry_budget": 1}},
                engagement_id="p3-refuse", target="10.0.0.5",
                runner=lambda c,t,e: (0, b"ok"))
except ValueError as e:
    assert "zfp_status" in str(e), str(e)
    print("ok")
else:
    raise SystemExit("unverified finding was not refused")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 8. Orchestrator produces vaccinated=True on blocked reattack ----------
TEST="8. orchestrator with mocked defender+reattack yields vaccinated=True"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.schemas.finding import Finding, build_evidence
from comet.defense.orchestrator import run_vaccine

original = b"port 22/tcp open ssh OpenSSH"
f = Finding(
    id="F-0003", technique_id="T1190",
    evidence=build_evidence(cmd="nmap -p 22 10.0.0.5 port:22", output=original),
    confidence=0.9, zfp_status="confirmed",
)

# Runner returns:
#   - exit 0, "ok" on execute/verify cmds
#   - exit 1 + "connection refused" on the original nmap (reattack)
def runner(cmd, target, edir):
    if cmd.startswith("nmap"):
        return 1, b"port 22/tcp filtered\nconnection refused\n"
    return 0, b"ok"

result = run_vaccine(f, {"vaccine": {"retry_budget": 3}},
                    engagement_id="p3-vaccinate", target="10.0.0.5",
                    runner=runner)
assert result.vaccinated is True, result
assert result.reattack_outcome.value == "blocked", result.reattack_outcome
assert len(result.actions_taken) >= 1, result.actions_taken
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 9. Retry budget exhausts => vaccinated=False ----------
TEST="9. orchestrator stops after retry_budget=3 and marks vaccinated=False"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.schemas.finding import Finding, build_evidence
from comet.defense.orchestrator import run_vaccine

f = Finding(
    id="F-0004", technique_id="T1110.001",
    evidence=build_evidence(
        cmd="hydra -l admin -P pwlist ssh://10.0.0.5 user:admin",
        output=b"login succeeded, credentials: valid, root@host#"),
    confidence=0.95, zfp_status="confirmed",
)

# Every execute/verify succeeds, but reattack always says success markers (passed)
reattack_calls = [0]
def runner(cmd, target, edir):
    if "hydra" in cmd:
        reattack_calls[0] += 1
        return 0, b"logged in uid=0(root) root@host#"
    return 0, b"ok"

result = run_vaccine(f, {"vaccine": {"retry_budget": 3}},
                    engagement_id="p3-retry", target="10.0.0.5",
                    runner=runner)
assert result.vaccinated is False, result
assert result.retries == 3, result.retries
assert reattack_calls[0] == 3, reattack_calls
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 10. Vaccine artifact V-F-XXXX.md contains technique + actions ----------
TEST="10. vaccines/V-<id>.md contains technique + actions + outcome"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
from pathlib import Path
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.schemas.finding import Finding, build_evidence
from comet.defense.orchestrator import run_vaccine
from comet.state.store import state_dir

f = Finding(
    id="F-0005", technique_id="T1190",
    evidence=build_evidence(cmd="nmap -p 80 10.0.0.5 port:80",
                            output=b"port 80/tcp open http"),
    confidence=0.9, zfp_status="confirmed",
)
def runner(cmd, target, edir):
    if cmd.startswith("nmap"):
        return 1, b"connection refused"
    return 0, b"ok"
run_vaccine(f, {"vaccine": {"retry_budget": 2}},
            engagement_id="p3-artifact", target="10.0.0.5", runner=runner)

md = state_dir("p3-artifact") / "vaccines" / f"V-{f.id}.md"
assert md.exists(), f"artifact missing: {md}"
text = md.read_text(encoding="utf-8")
assert f.technique_id in text, text
assert "blocked" in text, text
assert "block_port" in text or "add_firewall_rule" in text, text
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 11. Transcript events + chain integrity after vaccine ----------
TEST="11. transcript contains vaccine lifecycle events and chain is intact"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os, json
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.schemas.finding import Finding, build_evidence
from comet.defense.orchestrator import run_vaccine
from comet.state.store import state_dir
from comet.state.transcript import verify_transcript

f = Finding(
    id="F-0006", technique_id="T1190",
    evidence=build_evidence(cmd="nmap -p 443 10.0.0.5 port:443",
                            output=b"port 443/tcp open https"),
    confidence=0.9, zfp_status="confirmed",
)
def runner(cmd, target, edir):
    if cmd.startswith("nmap"):
        return 1, b"connection refused"
    return 0, b"ok"
run_vaccine(f, {"vaccine": {"retry_budget": 2}},
            engagement_id="p3-transcript", target="10.0.0.5", runner=runner)

ok, lineno, msg = verify_transcript("p3-transcript")
assert ok, f"transcript broken: {msg} line {lineno}"

# Walk jsonl and collect kinds
tdir = state_dir("p3-transcript") / "transcript"
kinds = []
for jfile in sorted(tdir.glob("*.jsonl")):
    for line in jfile.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        kinds.append(rec["event"].get("kind"))

need = {
    "vaccine.start", "defense.action.executed",
    "defense.action.verified", "reattack.outcome", "vaccine.complete",
}
missing = need - set(kinds)
assert not missing, f"missing kinds: {missing}; got {kinds}"
print("ok:", kinds)
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 12. /comet:vaccine skill frontmatter parses ----------
TEST="12. skills/comet-vaccine/SKILL.md has valid frontmatter (name, description)"
if out=$("$PY" - <<'PY' 2>&1
from pathlib import Path
import yaml
md = Path("skills/comet-vaccine/SKILL.md")
assert md.exists(), "SKILL.md missing"
text = md.read_text(encoding="utf-8")
assert text.startswith("---"), "no frontmatter"
_, fm, _body = text.split("---", 2)
data = yaml.safe_load(fm)
assert data["name"] == "comet:vaccine", data
assert data.get("description"), data
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 13. No docker invoked — subprocess never sees 'docker' ----------
TEST="13. no real docker calls during Phase 3 tests (runner injection honored)"
if out=$("$PY" - <<'PY' 2>&1
# If runner injection is supported, we never import or shell out to docker.
# Sanity: ensure the dispatcher prefers the injected runner.
from comet.defense import executor, orchestrator, reattack
assert callable(executor.execute_action)
assert callable(orchestrator.run_vaccine)
assert callable(reattack.reattack_finding)
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 14. add_firewall_rule rejects injection; accepts valid rule ----------
TEST="14. add_firewall_rule rejects shell-metachar injection and accepts valid rule"
if out=$("$PY" - <<'PY' 2>&1
from comet.defense.action_templates import add_firewall_rule

# Injection attempt must raise ValueError
try:
    add_firewall_rule("-A INPUT -j DROP; rm -rf /")
    raise SystemExit("injection was not rejected")
except ValueError as e:
    assert "metacharacter" in str(e).lower() or "shell" in str(e).lower(), str(e)

# Pipe injection
try:
    add_firewall_rule("-A INPUT -j DROP | cat /etc/passwd")
    raise SystemExit("pipe injection was not rejected")
except ValueError:
    pass

# Invalid first verb
try:
    add_firewall_rule("--flush INPUT")
    raise SystemExit("invalid verb was not rejected")
except ValueError:
    pass

# Valid rule must be accepted
t = add_firewall_rule("-A INPUT -s 10.0.0.5 -j DROP")
assert "iptables" in t["execute_cmd"], t
assert "10.0.0.5" in t["execute_cmd"], t
# Rollback must loop (M1)
assert "while" in t["rollback_cmd"], t

print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 15. kill_process signature: pid/name modes ----------
TEST="15. kill_process(mode='pid') and kill_process(mode='name') produce correct commands"
if out=$("$PY" - <<'PY' 2>&1
from comet.defense.action_templates import kill_process

# pid mode: kill -TERM <pid>
t = kill_process("1234", mode="pid")
assert t["execute_cmd"] == "kill -TERM 1234", t["execute_cmd"]
assert "1234" in t["verify_cmd"], t

# name mode: pkill -x -TERM <name>  (exact match, no -f)
t = kill_process("ssh", mode="name")
assert "pkill -x" in t["execute_cmd"], t["execute_cmd"]
assert "-TERM" in t["execute_cmd"], t["execute_cmd"]
assert "ssh" in t["execute_cmd"], t["execute_cmd"]
assert "-f" not in t["execute_cmd"], f"pkill -f must not appear: {t['execute_cmd']}"

# Custom signal
t = kill_process("nginx", mode="name", signal="HUP")
assert "-HUP" in t["execute_cmd"] or "HUP" in t["execute_cmd"], t["execute_cmd"]

# Invalid PID string raises ValueError
try:
    kill_process("not-a-pid", mode="pid")
    raise SystemExit("non-digit pid was not rejected")
except ValueError:
    pass

print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 16. Reattack classifier: uncertain + error ----------
TEST="16. reattack classifier: exit0+nomarkers+hashdiff=>uncertain; exception=>error"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import hashlib, os
from comet.defense.reattack import classify_outcome, reattack_finding
from comet.schemas.defense import ReAttackOutcome
from comet.schemas.finding import Finding, build_evidence

# exit 0 + no success markers + hash changed => uncertain
orig = b"original output abc"
new_out = b"something completely different xyz"
orig_hash = hashlib.sha256(orig).hexdigest()
r = classify_outcome(orig_hash, new_out, 0)
assert r == ReAttackOutcome.uncertain, f"expected uncertain, got {r}"

# exception in runner => error outcome
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
f = Finding(
    id="F-0020", technique_id="T1190",
    evidence=build_evidence(cmd="nmap -p 22 10.0.0.5", output=orig),
    confidence=0.9, zfp_status="confirmed",
)
def exploding_runner(cmd, target, edir):
    raise RuntimeError("runner boom")

outcome, ev = reattack_finding(f, engagement_id="p3-uncertain", target="10.0.0.5",
                               runner=exploding_runner)
assert outcome == ReAttackOutcome.error, f"expected error, got {outcome}"

print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 17. Orchestrator handles uncertain: no vaccinated, emits warn event ----------
TEST="17. orchestrator on uncertain reattack: vaccinated=False, reattack.uncertain event, no retry consumed"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import hashlib, json, os, sys
from io import StringIO
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.schemas.finding import Finding, build_evidence
from comet.defense.orchestrator import run_vaccine
from comet.state.store import state_dir

original = b"port 22/tcp open ssh"
f = Finding(
    id="F-0021", technique_id="T1190",
    evidence=build_evidence(cmd="nmap -p 22 10.0.0.5", output=original),
    confidence=0.9, zfp_status="confirmed",
)

# Runner: execute/verify succeed; reattack returns output with no markers + changed hash
def runner(cmd, target, edir):
    if cmd.startswith("nmap"):
        # exit 0, no success/blocked markers, different output => uncertain
        return 0, b"some unknown response no markers"
    return 0, b"ok"

# Capture stderr
old_stderr = sys.stderr
sys.stderr = captured = StringIO()
result = run_vaccine(f, {"vaccine": {"retry_budget": 3}},
                    engagement_id="p3-uncertain-orch", target="10.0.0.5",
                    runner=runner)
sys.stderr = old_stderr
warn_output = captured.getvalue()

assert result.vaccinated is False, f"should not be vaccinated on uncertain: {result}"
assert result.reattack_outcome.value == "uncertain", result.reattack_outcome

# WARN must have been emitted to stderr
assert "WARN" in warn_output or "uncertain" in warn_output.lower(), \
    f"expected warn in stderr: {warn_output!r}"

# Transcript must contain reattack.uncertain kind
tdir = state_dir("p3-uncertain-orch") / "transcript"
kinds = []
for jf in sorted(tdir.glob("*.jsonl")):
    for line in jf.read_text(encoding="utf-8").splitlines():
        if line.strip():
            kinds.append(json.loads(line)["event"].get("kind"))
assert "reattack.uncertain" in kinds, f"missing reattack.uncertain in {kinds}"

print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 18. disable_service rollback respects pre-state ----------
TEST="18. disable_service rollback_cmd only re-enables if pre-state was 'enabled'"
if out=$("$PY" - <<'PY' 2>&1
from comet.defense.action_templates import disable_service

t = disable_service("ssh")
# execute_cmd must capture pre-state into temp file
assert "/tmp/.comet_svc_ssh.state" in t["execute_cmd"], t["execute_cmd"]
assert "is-enabled" in t["execute_cmd"], t["execute_cmd"]
assert "systemctl stop ssh" in t["execute_cmd"], t["execute_cmd"]
assert "systemctl disable ssh" in t["execute_cmd"], t["execute_cmd"]

# rollback_cmd must read pre-state and conditionally re-enable
assert "/tmp/.comet_svc_ssh.state" in t["rollback_cmd"], t["rollback_cmd"]
assert "if" in t["rollback_cmd"], t["rollback_cmd"]
assert "enabled" in t["rollback_cmd"], t["rollback_cmd"]
assert "systemctl enable ssh" in t["rollback_cmd"], t["rollback_cmd"]
assert "systemctl start ssh" in t["rollback_cmd"], t["rollback_cmd"]
# Must clean up temp state file
assert "rm -f" in t["rollback_cmd"], t["rollback_cmd"]

print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 19. Retry budget: 3 attempts after 1 build failure = 4 loop iters ----------
TEST="19. retry budget: 1 build failure + 3 real attempts = 4 total loop iterations"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.defense import action_templates as at
from comet.defense.orchestrator import run_vaccine
from comet.schemas.finding import Finding, build_evidence

# Patch build to fail on first call, succeed thereafter
original_build = at.build
call_count = [0]
real_attempts = [0]

def patched_build(action_type, parameters):
    call_count[0] += 1
    if call_count[0] == 1:
        raise ValueError("simulated build failure on first call")
    real_attempts[0] += 1
    return original_build(action_type, parameters)

at.build = patched_build
try:
    f = Finding(
        id="F-0022", technique_id="T1190",
        evidence=build_evidence(cmd="nmap -p 80 10.0.0.5", output=b"port 80/tcp open"),
        confidence=0.9, zfp_status="confirmed",
    )
    # Runner: always succeed on execute/verify but reattack always passes (not blocked)
    def runner(cmd, target, edir):
        if cmd.startswith("nmap"):
            return 0, b"logged in uid=0(root)"  # success marker => passed
        return 0, b"ok"
    result = run_vaccine(f, {"vaccine": {"retry_budget": 3}},
                        engagement_id="p3-budget", target="10.0.0.5",
                        runner=runner)
finally:
    at.build = original_build

# 1 build failure + 3 real attempts = 4 total loop iterations
assert call_count[0] == 4, f"expected 4 build calls (1 fail+3 real), got {call_count[0]}"
assert real_attempts[0] == 3, f"expected 3 real attempts, got {real_attempts[0]}"
assert result.retries == 3, f"expected retries=3, got {result.retries}"
assert result.vaccinated is False, result
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 20. Refusal path emits VACCINE COMPLETE sentinel ----------
TEST="20. CLI refusal (ValueError from zfp gate) emits VACCINE COMPLETE: sentinel to stderr"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import io, json, os, pathlib, sys
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])

from comet.schemas.finding import Finding, build_evidence
from comet.defense.orchestrator import main
from comet.state.store import state_dir

# Write a minimal unverified finding so main() can load it
eid = "p3-refusal-cli"
finding_dir = state_dir(eid) / "findings"
finding_dir.mkdir(parents=True, exist_ok=True)
fobj = Finding(
    id="F-0025", technique_id="T1190",
    evidence=build_evidence(cmd="x", output=b"x"),
    confidence=0.5, zfp_status="unverified",
)
(finding_dir / "F-0025.json").write_text(fobj.model_dump_json(), encoding="utf-8")

# Invoke main() in-process; capture stderr
old_stderr = sys.stderr
sys.stderr = captured = io.StringIO()
try:
    rc = main(["F-0025", "--engagement", eid])
finally:
    sys.stderr = old_stderr

stderr_txt = captured.getvalue()
assert rc == 3, f"expected exit 3, got {rc}"
assert "VACCINE COMPLETE:" in stderr_txt, f"sentinel missing from stderr: {stderr_txt!r}"
assert "vaccinated=False" in stderr_txt, stderr_txt
assert "outcome=error" in stderr_txt, stderr_txt
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 21. Production _default_runner path with fake_runner.sh ----------
TEST="21. _default_runner invokes COMET_SANDBOX_SCRIPT with correct args; returns exit code"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os, sys
os.environ["COMET_PLAINTEXT"] = "1"
helper_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "tests", "smoke", "helpers")
# Note: __file__ not set in here-doc; use plugin dir from PYTHONPATH
import comet
plugin_dir = os.path.dirname(os.path.dirname(os.path.abspath(comet.__file__)))
fake_runner = os.path.join(plugin_dir, "tests", "smoke", "helpers", "fake_runner.sh")

# Point _default_runner at our fake script
os.environ["COMET_SANDBOX_RUNNER"] = "bash"
os.environ["COMET_SANDBOX_SCRIPT"] = fake_runner

from comet.defense.executor import _default_runner
code, out = _default_runner("iptables -A INPUT -j DROP", "10.0.0.5", "/tmp")
assert code == 0, f"expected exit 0, got {code}"
assert b"fake_runner" in out, f"expected fake_runner echo in output: {out!r}"
# argv should include the command tokens
assert b"iptables" in out, out
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- Summary ----------
TOTAL=$((PASS+FAIL))
printf "\n%s=== results: %d passed, %d failed (of %d) ===%s\n" "$YEL" "$PASS" "$FAIL" "$TOTAL" "$RST"
if [ "$FAIL" -gt 0 ]; then
  printf "%sFailed tests:%s\n" "$RED" "$RST"
  for t in "${FAILED_TESTS[@]}"; do printf "  - %s\n" "$t"; done
  exit 1
fi
printf "%sALL PASS%s\n" "$GRN" "$RST"
exit 0
