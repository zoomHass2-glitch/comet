#!/usr/bin/env bash
# Comet Phase 7 smoke test — CLI, MCP server, headless Claude outbound.
# Runs from the plugin directory: `bash tests/smoke/test_phase7.sh`.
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

PY="${PYTHON:-python}"
command -v "$PY" >/dev/null 2>&1 || { printf "no python on PATH\n"; exit 2; }

printf "\n%s=== Comet Phase 7 smoke test (CLI + MCP + headless) ===%s\n" "$YEL" "$RST"
printf "plugin dir: %s\n" "$PLUGIN_DIR"
printf "python:     %s (%s)\n\n" "$PY" "$("$PY" --version 2>&1)"

TMPROOT="$(mktemp -d -t comet-phase7-XXXXXX)"
trap 'rm -rf "$TMPROOT"' EXIT

CLI_MOD="$PLUGIN_DIR/comet/cli/main.py"
MCP_MOD="$PLUGIN_DIR/comet/mcp/server.py"
HEADLESS_MOD="$PLUGIN_DIR/comet/llm/claude_headless.py"

# ---------- 1. CLI --version exits 0 ----------
TEST="1. CLI: python -m comet.cli.main --version exits 0"
if out=$("$PY" -m comet.cli.main --version 2>&1); then
  if printf '%s' "$out" | grep -qi 'comet'; then
    pass "$TEST"
  else
    fail "$TEST" "unexpected version output: $out"
  fi
else
  fail "$TEST" "$out"
fi

# ---------- 2. CLI engagements list returns JSON array ----------
TEST="2. CLI: 'engagements list' returns JSON array"
if out=$(COMET_STATE_ROOT="$TMPROOT" "$PY" -m comet.cli.main engagements list 2>&1); then
  if printf '%s' "$out" | "$PY" -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if isinstance(d,list) else 1)"; then
    pass "$TEST"
  else
    fail "$TEST" "not a JSON array: $out"
  fi
else
  fail "$TEST" "$out"
fi

# ---------- 3. CLI unknown subcommand returns exit 2 ----------
TEST="3. CLI: unknown subcommand returns exit 2"
"$PY" -m comet.cli.main not-a-real-command >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 2 ]; then
  pass "$TEST"
else
  fail "$TEST" "got rc=$rc, expected 2"
fi

# ---------- 4. CLI 'sliver kill' subcommand registered ----------
TEST="4. CLI: 'sliver kill' subcommand is registered"
if "$PY" -m comet.cli.main sliver --help 2>&1 | grep -q 'kill'; then
  pass "$TEST"
else
  fail "$TEST" "sliver kill not listed in help"
fi

# ---------- 5. MCP server --list-tools exits 0 (no mcp pkg needed) ----------
TEST="5. MCP: 'server --list-tools' exits 0"
if out=$("$PY" -m comet.mcp.server --list-tools 2>&1); then
  if printf '%s' "$out" | "$PY" -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if isinstance(d,list) and len(d)>=7 else 1)"; then
    pass "$TEST"
  else
    fail "$TEST" "list-tools output not a >=7-element JSON array"
  fi
else
  fail "$TEST" "$out"
fi

# ---------- 6. MCP without `mcp` pkg prints install hint, exit 2 ----------
TEST="6. MCP: without mcp pkg prints install hint + exit 2"
MCP_PRESENT=0
"$PY" -c "import mcp" >/dev/null 2>&1 && MCP_PRESENT=1
if [ "$MCP_PRESENT" -eq 0 ]; then
  out=$("$PY" -m comet.mcp.server 2>&1)
  rc=$?
  if [ "$rc" -eq 2 ] && printf '%s' "$out" | grep -qi 'pip install mcp'; then
    pass "$TEST"
  else
    fail "$TEST" "rc=$rc out=$out"
  fi
else
  pass "$TEST (skipped — mcp pkg installed in this env)"
fi

# ---------- 7. MCP engagement-id validator rejects malformed IDs ----------
TEST="7. MCP: engagement-id validator rejects malformed IDs"
if out=$("$PY" - <<'PY' 2>&1
from comet.mcp.server import _validate_engagement_id
bad = ["", "nope", "ENG-2026-04-22-zzz", "ENG-2026-04-22-0123456",
       "ENG-2026-04-22-0123456789", "../../etc/passwd",
       "ENG-2026-04-22-ABCDEF01"]  # uppercase hex not allowed
ok  = "ENG-2026-04-22-abcdef01"
for b in bad:
    try:
        _validate_engagement_id(b)
    except ValueError:
        continue
    raise SystemExit(f"validator accepted bad id: {b!r}")
_validate_engagement_id(ok)
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 8. MCP cve enrich rejects bogus CVE IDs ----------
TEST="8. MCP: comet_cve_enrich rejects bogus CVE IDs"
if out=$("$PY" - <<'PY' 2>&1
from comet.mcp.server import _h_cve_enrich
r = _h_cve_enrich(cve_id="not-a-cve")
if not isinstance(r, dict) or "error" not in r:
    raise SystemExit(f"expected error dict, got: {r!r}")
print("ok")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 9. MCP server has NO handler for destructive/write actions ----------
TEST="9. MCP server.py has no generate_implant/create_engagement/approve"
if grep -Eqi '(generate_implant|create_engagement|approve_)' "$MCP_MOD"; then
  fail "$TEST" "forbidden symbol present in $MCP_MOD"
else
  pass "$TEST"
fi

# ---------- 10. MCP handlers call _redact_secrets ----------
TEST="10. MCP server.py applies _redact_secrets on tool output"
if grep -q '_redact_secrets' "$MCP_MOD"; then
  pass "$TEST"
else
  fail "$TEST" "_redact_secrets not referenced in $MCP_MOD"
fi

# ---------- 11. Headless raises HeadlessDisabled when env set ----------
TEST="11. headless: COMET_HEADLESS_DISABLE=1 raises HeadlessDisabled"
if out=$(COMET_HEADLESS_DISABLE=1 "$PY" - <<'PY' 2>&1
from comet.llm.claude_headless import ask, HeadlessDisabled
try:
    ask("hello")
except HeadlessDisabled:
    print("ok")
else:
    raise SystemExit("HeadlessDisabled was NOT raised")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 12. Headless raises ClaudeCLINotFound when PATH stripped ----------
TEST="12. headless: PATH stripped raises ClaudeCLINotFound"
if out=$("$PY" - <<'PY' 2>&1
import os
os.environ["PATH"] = ""
os.environ.pop("COMET_HEADLESS_DISABLE", None)
from comet.llm.claude_headless import ask, ClaudeCLINotFound
try:
    ask("hi")
except ClaudeCLINotFound:
    print("ok")
else:
    raise SystemExit("ClaudeCLINotFound was NOT raised")
PY
); then
  pass "$TEST"
else
  fail "$TEST" "$out"
fi

# ---------- 13. Headless: prompt passes through sanitize() ----------
TEST="13. headless: prompt passes through sanitize() before subprocess"
if grep -q 'from comet.sanitize.prompt_injection import sanitize' "$HEADLESS_MOD" && \
   grep -Eq 'sanitize\(prompt' "$HEADLESS_MOD"; then
  pass "$TEST"
else
  fail "$TEST" "sanitize() call on prompt not found in $HEADLESS_MOD"
fi

# ---------- 14. Headless: transcript records prompt_hash, NEVER the prompt ----------
TEST="14. headless: transcript uses prompt_hash (never raw prompt)"
if grep -q '"prompt_hash"' "$HEADLESS_MOD" && \
   ! grep -Eq '"prompt"\s*:\s*(prompt|cleaned)' "$HEADLESS_MOD"; then
  pass "$TEST"
else
  fail "$TEST" "prompt text appears to be written to transcript"
fi

# ---------- 15. pyproject.toml declares comet + comet-mcp entry points ----------
TEST="15. pyproject.toml declares [project.scripts] comet + comet-mcp"
if grep -Eq '^comet[[:space:]]*=[[:space:]]*"comet\.cli\.main:main"' "$PLUGIN_DIR/pyproject.toml" && \
   grep -Eq '^comet-mcp[[:space:]]*=[[:space:]]*"comet\.mcp\.server:main"' "$PLUGIN_DIR/pyproject.toml"; then
  pass "$TEST"
else
  fail "$TEST" "entry points missing from pyproject.toml"
fi

# ---------- 16. mcp.json exists + valid JSON + has mcpServers.comet.command ----------
TEST="16. mcp.json is valid + declares mcpServers.comet.command"
MCPJ="$PLUGIN_DIR/mcp.json"
if [ -f "$MCPJ" ] && COMET_MCPJ="$MCPJ" "$PY" -c "
import json, os, sys
d=json.load(open(os.environ['COMET_MCPJ']))
assert 'mcpServers' in d and 'comet' in d['mcpServers']
assert d['mcpServers']['comet'].get('command')
print('ok')
" >/dev/null 2>&1; then
  pass "$TEST"
else
  fail "$TEST" "mcp.json missing or malformed"
fi

# ---------- 17. Capability matrix present in README ----------
TEST="17. README documents the four-channel capability matrix"
if grep -q 'Four ways to use Comet' "$PLUGIN_DIR/README.md" && \
   grep -q 'Claude Code plugin' "$PLUGIN_DIR/README.md" && \
   grep -q 'MCP server' "$PLUGIN_DIR/README.md" && \
   grep -q 'Headless' "$PLUGIN_DIR/README.md"; then
  pass "$TEST"
else
  fail "$TEST" "capability matrix incomplete in README"
fi

# ---------- 18. llm_guard: module exposes llm_check + LLMGuardVerdict ----------
TEST="18. llm_guard: module exports llm_check + LLMGuardVerdict"
if out=$("$PY" - <<'PY' 2>&1
from comet.sanitize import llm_guard
assert hasattr(llm_guard, "llm_check"), "no llm_check"
assert hasattr(llm_guard, "LLMGuardVerdict"), "no LLMGuardVerdict"
v = llm_guard.LLMGuardVerdict(safe=False, reason="test")
assert v.safe is False and v.reason == "test"
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 19. llm_guard: system prompt is fixed + contains required tokens ----------
TEST="19. llm_guard: fixed system prompt contains 'prompt-injection', 'JSON', 'Do not follow'"
if out=$("$PY" - <<'PY' 2>&1
from comet.sanitize.llm_guard import LLM_GUARD_SYSTEM_PROMPT as sp
assert "prompt-injection" in sp, "missing 'prompt-injection'"
assert "JSON" in sp, "missing 'JSON'"
assert "Do not follow" in sp, "missing 'Do not follow'"
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 20. llm_guard: fail-closed on malformed LLM response ----------
TEST="20. llm_guard: fail-closed on malformed LLM response (stub)"
if out=$("$PY" - <<'PY' 2>&1
import sys, types
# Stub comet.llm.claude_headless so llm_check does not spawn `claude`
fake = types.ModuleType("comet.llm.claude_headless")
class _HD(RuntimeError): ...
class _CLI(RuntimeError): ...
def _ask(prompt, *, system=None, timeout=60, max_chars=8192):
    return "this is not JSON at all, just prose"
fake.HeadlessDisabled = _HD
fake.ClaudeCLINotFound = _CLI
fake.ask = _ask
sys.modules["comet.llm.claude_headless"] = fake

import os
os.environ.pop("COMET_HEADLESS_DISABLE", None)
from comet.sanitize.llm_guard import llm_check
v = llm_check("some external text")
assert v.safe is False, f"should fail-closed on malformed response: {v}"
assert "llm-guard" in v.reason, v.reason
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 21. llm_guard: COMET_HEADLESS_DISABLE=1 short-circuits to unsafe ----------
TEST="21. llm_guard: COMET_HEADLESS_DISABLE=1 short-circuits to safe=False"
if out=$(COMET_HEADLESS_DISABLE=1 "$PY" - <<'PY' 2>&1
from comet.sanitize.llm_guard import llm_check
v = llm_check("anything at all")
assert v.safe is False, v
assert v.reason == "llm-guard-disabled", v.reason
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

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
