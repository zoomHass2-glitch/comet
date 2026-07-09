#!/usr/bin/env bash
# Comet Phase 6 smoke test — structural checks for the read-only Next.js UI.
# Runs from the plugin directory: `bash tests/smoke/test_phase6.sh`.
# No Node runtime required: grep-based structural assertions only.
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

UI="$PLUGIN_DIR/ui"

printf "\n%s=== Comet Phase 6 smoke test (UI dashboard) ===%s\n" "$YEL" "$RST"
printf "plugin dir: %s\n" "$PLUGIN_DIR"
printf "ui dir:     %s\n\n" "$UI"

# ---------- 1. package.json has Next 14 ----------
TEST="1. package.json declares Next 14"
if [ -f "$UI/package.json" ] && grep -Eq '"next"[[:space:]]*:[[:space:]]*"1?14\.' "$UI/package.json"; then
  pass "$TEST"
else
  fail "$TEST" "missing or wrong next version"
fi

# ---------- 2. next.config.js has standalone + no telemetry ----------
TEST="2. next.config.js has output=standalone and disables telemetry"
if grep -q 'output:[[:space:]]*"standalone"' "$UI/next.config.js" && \
   grep -q 'NEXT_TELEMETRY_DISABLED' "$UI/next.config.js"; then
  pass "$TEST"
else
  fail "$TEST" "missing standalone output or telemetry disable"
fi

# ---------- 3. middleware has CSP with default-src 'self' ----------
TEST="3. middleware.ts declares CSP with default-src 'self'"
if grep -q "default-src 'self'" "$UI/middleware.ts"; then
  pass "$TEST"
else
  fail "$TEST" "CSP not declared"
fi

# ---------- 4. API routes export only GET (no POST|PUT|PATCH|DELETE functional) ----------
TEST="4. API routes only expose GET (non-GET verbs return 405)"
bad=""
while IFS= read -r f; do
  # Each route file is allowed to declare POST/PUT/PATCH/DELETE handlers
  # BUT every such handler must return a 405 (method not allowed).
  # We grep for the verb exports and require each one to be immediately
  # followed by a 405 response within a few lines.
  for verb in POST PUT PATCH DELETE; do
    if grep -Eq "export[[:space:]]+async[[:space:]]+function[[:space:]]+${verb}\b" "$f"; then
      if ! grep -A5 "export async function ${verb}" "$f" | grep -q '405'; then
        bad="$bad $f:${verb}"
      fi
    fi
  done
done < <(find "$UI/app/api" -type f -name "route.ts")
if [ -z "$bad" ]; then
  pass "$TEST"
else
  fail "$TEST" "non-GET handler without 405 in:$bad"
fi

# ---------- 5. Engagement ID regex present in every api route ----------
TEST="5. engagement-id regex present in every api route"
missing=""
while IFS= read -r f; do
  if ! grep -q 'ENG-\\d{4}-\\d{2}-\\d{2}-\[a-f0-9\]{8}' "$f"; then
    missing="$missing $f"
  fi
done < <(find "$UI/app/api" -type f -name "route.ts")
if [ -z "$missing" ]; then
  pass "$TEST"
else
  fail "$TEST" "regex missing in:$missing"
fi

# ---------- 6. Path-traversal guard: path.resolve + startsWith on state root ----------
TEST="6. every route that builds a path uses path.resolve + startsWith guard"
missing=""
while IFS= read -r f; do
  # Skip files that don't build per-engagement paths (the _guard module
  # itself is exempt because it IS the guard definition).
  base="$(basename "$(dirname "$f")")"
  if grep -q 'path.resolve' "$f" && grep -q 'startsWith' "$f"; then
    continue
  fi
  # Accept routes that import from _guard and use safe() wrapper:
  if grep -q 'from "@/app/api/_guard"' "$f" && grep -q 'stateRoot' "$f" && \
     grep -q 'path.resolve' "$f" && grep -q 'startsWith' "$f"; then
    continue
  fi
  # engagements/route.ts only lists the root — guard by path.resolve on root
  if [ "$base" = "engagements" ] && grep -q 'path.resolve' "$f"; then
    continue
  fi
  missing="$missing $f"
done < <(find "$UI/app/api" -type f -name "route.ts")
if [ -z "$missing" ]; then
  pass "$TEST"
else
  fail "$TEST" "guard missing in:$missing"
fi

# ---------- 7. middleware binds to 127.0.0.1 ----------
TEST="7. middleware.ts enforces 127.0.0.1 binding"
if grep -q '127.0.0.1' "$UI/middleware.ts"; then
  pass "$TEST"
else
  fail "$TEST" "no 127.0.0.1 binding"
fi

# ---------- 8. No fetch() to external origins ----------
TEST="8. no fetch() to external origins (only self/loopback)"
if grep -REn 'https?://' "$UI/app" "$UI/lib" "$UI/middleware.ts" 2>/dev/null | \
   grep -vE '(127\.0\.0\.1|localhost|://self)' | grep -q .; then
  # found external URL in source — fail with details
  details="$(grep -REn 'https?://' "$UI/app" "$UI/lib" "$UI/middleware.ts" 2>/dev/null | grep -vE '(127\.0\.0\.1|localhost|://self)' | head -3)"
  fail "$TEST" "$details"
else
  pass "$TEST"
fi

# ---------- 9. README documents read-only guarantee ----------
TEST="9. README documents read-only guarantee"
if [ -f "$UI/README.md" ] && grep -qi 'read-only' "$UI/README.md"; then
  pass "$TEST"
else
  fail "$TEST" "README missing read-only guarantee"
fi

# ---------- 10. X-Frame-Options is DENY ----------
TEST="10. X-Frame-Options is DENY (no other value)"
bad=""
# Any other xfo value would be caught by grepping for alternative directives
while IFS= read -r f; do
  if grep -iE 'x-frame-options' "$f" | grep -ivq 'DENY'; then
    bad="$bad $f"
  fi
done < <(find "$UI" -type d \( -name node_modules -o -name .next \) -prune -o -type f \( -name "*.ts" -o -name "*.tsx" -o -name "*.js" \) -print)
if [ -z "$bad" ]; then
  pass "$TEST"
else
  fail "$TEST" "non-DENY value in:$bad"
fi

# ---------- 11. No eval / new Function ----------
TEST="11. no eval() or new Function() in UI"
if grep -REn '(^|[^a-zA-Z_])eval\(|new Function\(' "$UI/app" "$UI/lib" "$UI/middleware.ts" 2>/dev/null | grep -q .; then
  fail "$TEST" "eval/new Function found"
else
  pass "$TEST"
fi

# ---------- 12. No axios or other HTTP libs in package.json ----------
TEST="12. no axios / got / node-fetch / superagent in package.json"
if grep -Eq '"(axios|got|node-fetch|superagent|request)"' "$UI/package.json"; then
  fail "$TEST" "disallowed HTTP lib present"
else
  pass "$TEST"
fi

# ---------- 13. Transcript route spawns python -m comet.state.transcript verify ----------
TEST="13. transcript API spawns comet.state.transcript verify"
if grep -q 'comet.state.transcript' "$UI/app/api/engagement/[id]/transcript/route.ts" && \
   grep -q '"verify"' "$UI/app/api/engagement/[id]/transcript/route.ts"; then
  pass "$TEST"
else
  fail "$TEST" "verify spawn not found"
fi

# ---------- 14. KG route spawns the comet KG CLI ----------
TEST="14. kg API spawns comet.kg.duckdb_fallback stats"
if grep -q 'comet.kg.duckdb_fallback' "$UI/app/api/engagement/[id]/kg/route.ts" && \
   grep -q '"stats"' "$UI/app/api/engagement/[id]/kg/route.ts"; then
  pass "$TEST"
else
  fail "$TEST" "kg spawn not found"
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
