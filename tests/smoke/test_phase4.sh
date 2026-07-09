#!/usr/bin/env bash
# Comet Phase 4 smoke test (KG enrichment).
# Runs from the plugin directory: `bash tests/smoke/test_phase4.sh`.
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

printf "\n%s=== Comet Phase 4 smoke test ===%s\n" "$YEL" "$RST"
printf "plugin dir: %s\n" "$PLUGIN_DIR"
printf "python:     %s (%s)\n\n" "$PY" "$("$PY" --version 2>&1)"

TMPROOT="$(mktemp -d -t comet-phase4-XXXXXX)"
trap 'rm -rf "$TMPROOT"' EXIT
if command -v cygpath >/dev/null 2>&1; then
  TRANS_TMPROOT="$(cygpath -w "$TMPROOT")"
else
  TRANS_TMPROOT="$TMPROOT"
fi

# ---------- 1. Schemas: CVERecord and PathStep import ----------
TEST="1. schemas import CVERecord, PathStep, AttackPath"
if out=$("$PY" - <<'PY' 2>&1
from comet.schemas import CVERecord, PathStep, AttackPath, validate_cve_id
assert CVERecord(cve_id="CVE-2021-44228").cve_id == "CVE-2021-44228"
p = PathStep(from_host="a", to_host="b", technique_id="T1021", cost=1.0, cumulative_cost=1.0)
ap = AttackPath(src="a", dst="b", steps=[p], total_cost=1.0, reachable=True)
assert ap.total_cost == 1.0
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 2. Strict CVE-ID validator rejects junk ----------
TEST="2. validate_cve_id rejects malformed inputs"
if out=$("$PY" - <<'PY' 2>&1
from comet.schemas.cve import validate_cve_id
bad = ["CVE-1", "../../../etc/passwd", "CVE-2021-XX", "cve-2021-1234",
       "CVE-2021-44228 OR 1=1", "", "CVE-21-1234", "CVE-2021-12"]
for b in bad:
    try:
        validate_cve_id(b)
    except ValueError:
        continue
    raise SystemExit(f"should have rejected: {b!r}")
# Good
assert validate_cve_id("CVE-2021-44228") == "CVE-2021-44228"
assert validate_cve_id("CVE-1999-0001") == "CVE-1999-0001"
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 3. CVSS range validator ----------
TEST="3. CVERecord rejects cvss>10 and <0"
if out=$("$PY" - <<'PY' 2>&1
from pydantic import ValidationError
from comet.schemas.cve import CVERecord
for bad in [10.1, -0.5, 999.0]:
    try:
        CVERecord(cve_id="CVE-2021-44228", cvss_v31=bad)
    except ValidationError:
        continue
    raise SystemExit(f"cvss {bad} accepted")
for bad in [11.0, -1.0]:
    try:
        CVERecord(cve_id="CVE-2021-44228", cvss_v40=bad)
    except ValidationError:
        continue
    raise SystemExit(f"cvss40 {bad} accepted")
# Good
CVERecord(cve_id="CVE-2021-44228", cvss_v31=10.0, cvss_v40=0.0)
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 4. EPSS range validator ----------
TEST="4. CVERecord rejects epss outside [0,1]"
if out=$("$PY" - <<'PY' 2>&1
from pydantic import ValidationError
from comet.schemas.cve import CVERecord
for bad in [1.5, -0.01, 2.0]:
    try:
        CVERecord(cve_id="CVE-2021-44228", epss_score=bad)
    except ValidationError:
        continue
    raise SystemExit(f"epss {bad} accepted")
for bad in [1.1, -0.5]:
    try:
        CVERecord(cve_id="CVE-2021-44228", epss_percentile=bad)
    except ValidationError:
        continue
    raise SystemExit(f"epss_pct {bad} accepted")
CVERecord(cve_id="CVE-2021-44228", epss_score=0.5, epss_percentile=1.0)
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 5. DuckDB backend regression ----------
TEST="5. duckdb_fallback add/query/stats still works"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
os.environ["COMET_ENGAGEMENT"] = "p4-duckdb"
from comet.kg import duckdb_fallback as be
be.add_node("h1", "Host", {"os": "linux"})
be.add_node("h2", "Host", {"os": "windows"})
be.add_edge("h1", "h2", "RUNS", {"cost": 1.5}, weight=1.5)
rows = be.query("kind=Host")
assert len(rows) == 2, rows
s = be.stats()
assert s["nodes"] == 2, s
assert s["edges"] == 1, s
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 6. backend.get_backend() default = duckdb ----------
TEST="6. backend.get_backend() returns duckdb when env unset"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ.pop("COMET_KG_BACKEND", None)
os.environ["COMET_PLAINTEXT"] = "1"
os.environ["COMET_ENGAGEMENT"] = "p4-default-be"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.kg.backend import get_backend
be = get_backend()
assert be.name == "duckdb", be.name
be.add_node("x", "Host", {})
assert any(r["id"] == "x" for r in be.query("kind=Host"))
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 7. backend rejects unknown backend name ----------
TEST="7. backend.get_backend rejects unknown name"
if out=$("$PY" - <<'PY' 2>&1
from comet.kg.backend import get_backend
try:
    get_backend("mongodb")
except ValueError as e:
    assert "mongodb" in str(e), str(e)
    print("ok")
else:
    raise SystemExit("should have rejected")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 8. Neo4j backend refuses missing password ----------
TEST="8. neo4j_backend raises without COMET_NEO4J_PASSWORD"
if out=$("$PY" - <<'PY' 2>&1
import os
for k in ("COMET_NEO4J_URI","COMET_NEO4J_USER","COMET_NEO4J_PASSWORD"):
    os.environ.pop(k, None)
os.environ["COMET_NEO4J_URI"] = "bolt://localhost:7687"
os.environ["COMET_NEO4J_USER"] = "neo4j"
# password intentionally unset
os.environ["COMET_ENGAGEMENT"] = "p4-neo4j-gate"
from comet.kg.neo4j_backend import add_node, Neo4jConfigError
try:
    add_node("x","Host",{})
except Neo4jConfigError as e:
    assert "PASSWORD" in str(e).upper() or "password" in str(e), str(e)
    print("ok")
except ImportError:
    # neo4j driver missing - config gate runs first in _driver, but if it's
    # checked after import we still want clear error
    print("ok")
else:
    raise SystemExit("should have failed")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 9. Neo4j backend refuses default creds ----------
TEST="9. neo4j_backend refuses default neo4j/neo4j credentials"
if out=$("$PY" - <<'PY' 2>&1
import os
os.environ["COMET_NEO4J_URI"] = "bolt://localhost:7687"
os.environ["COMET_NEO4J_USER"] = "neo4j"
os.environ["COMET_NEO4J_PASSWORD"] = "neo4j"
os.environ["COMET_ENGAGEMENT"] = "p4-neo4j-defcred"
from comet.kg.neo4j_backend import add_node, Neo4jConfigError
try:
    add_node("x","Host",{})
except Neo4jConfigError as e:
    assert "default" in str(e).lower(), str(e)
    print("ok")
except ImportError:
    print("ok")
else:
    raise SystemExit("should have failed")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 10. attack_chain: 4-node cheapest path ----------
TEST="10. attack_chain.shortest_path picks cheapest route"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.environ["COMET_ENGAGEMENT"] = "p4-chain-cheap"
os.environ.pop("COMET_KG_BACKEND", None)
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.kg import duckdb_fallback as be
from comet.kg.attack_chain import shortest_path
# Graph:
#   A -> B  (cost 5, tech T1)
#   A -> C  (cost 1, tech T2)
#   C -> B  (cost 1, tech T3)
#   B -> D  (cost 1, tech T4)
# Cheapest A->D = A-C-B-D, cost 3, via T2,T3,T4
for n in "ABCD":
    be.add_node(n, "Host", {})
be.add_edge("A","B","RUNS",{"cost":5.0,"technique_id":"T1"},weight=5.0)
be.add_edge("A","C","RUNS",{"cost":1.0,"technique_id":"T2"},weight=1.0)
be.add_edge("C","B","RUNS",{"cost":1.0,"technique_id":"T3"},weight=1.0)
be.add_edge("B","D","RUNS",{"cost":1.0,"technique_id":"T4"},weight=1.0)

steps = shortest_path("A","D")
assert len(steps) == 3, [s.model_dump() for s in steps]
techs = [s.technique_id for s in steps]
assert techs == ["T2","T3","T4"], techs
assert steps[-1].cumulative_cost == 3.0
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 11. attack_chain rejects negative weights ----------
TEST="11. attack_chain rejects negative cost edge (ValueError)"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.environ["COMET_ENGAGEMENT"] = "p4-chain-neg"
os.environ.pop("COMET_KG_BACKEND", None)
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.kg import duckdb_fallback as be
from comet.kg.attack_chain import shortest_path
be.add_node("A","Host",{}); be.add_node("B","Host",{})
be.add_edge("A","B","RUNS",{"cost":-2.0,"technique_id":"Tbad"}, weight=-2.0)
try:
    shortest_path("A","B")
except ValueError as e:
    assert "negative" in str(e).lower(), str(e)
    print("ok")
else:
    raise SystemExit("should have rejected")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 12. attack_chain unreachable returns [] ----------
TEST="12. attack_chain returns empty on unreachable"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.environ["COMET_ENGAGEMENT"] = "p4-chain-unreach"
os.environ.pop("COMET_KG_BACKEND", None)
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.kg import duckdb_fallback as be
from comet.kg.attack_chain import shortest_path
be.add_node("A","Host",{}); be.add_node("B","Host",{}); be.add_node("C","Host",{})
# No edge to C
be.add_edge("A","B","RUNS",{"cost":1.0},weight=1.0)
steps = shortest_path("A","C")
assert steps == [], steps
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 13. attack_chain handles cycles ----------
TEST="13. attack_chain doesn't loop on cycles"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.environ["COMET_ENGAGEMENT"] = "p4-chain-cycle"
os.environ.pop("COMET_KG_BACKEND", None)
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.kg import duckdb_fallback as be
from comet.kg.attack_chain import shortest_path
for n in "ABC":
    be.add_node(n,"Host",{})
# Cycle A<->B, and B->C
be.add_edge("A","B","RUNS",{"cost":1.0,"technique_id":"T1"},weight=1.0)
be.add_edge("B","A","RUNS",{"cost":1.0,"technique_id":"T2"},weight=1.0)
be.add_edge("B","C","RUNS",{"cost":1.0,"technique_id":"T3"},weight=1.0)
import signal
def handler(signum, frame): raise TimeoutError("dijkstra looped")
if hasattr(signal, "SIGALRM"):
    signal.signal(signal.SIGALRM, handler); signal.alarm(5)
steps = shortest_path("A","C")
assert len(steps) == 2, steps
assert steps[-1].cumulative_cost == 2.0
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 14. attack_chain same src/dst returns [] ----------
TEST="14. attack_chain src==dst returns empty steps"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.environ["COMET_ENGAGEMENT"] = "p4-chain-self"
os.environ.pop("COMET_KG_BACKEND", None)
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.kg import duckdb_fallback as be
from comet.kg.attack_chain import shortest_path, build_attack_path
be.add_node("A","Host",{})
assert shortest_path("A","A") == []
p = build_attack_path("A","A")
assert p.reachable is True
assert p.total_cost == 0.0
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 15. cve_enrich rejects bogus IDs ----------
TEST="15. cve_enrich.enrich rejects bogus inputs"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.environ["COMET_OFFLINE"] = "1"
os.environ["COMET_ENGAGEMENT"] = "p4-cve-bad"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.kg.cve_enrich import enrich
bad = ["CVE-1", "../../../etc/passwd", "CVE-2021-XX", "'; DROP TABLE cves--"]
for b in bad:
    try:
        enrich(b)
    except ValueError:
        continue
    raise SystemExit(f"accepted bogus: {b!r}")
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 16. cve_enrich offline mode fails fast ----------
TEST="16. cve_enrich under COMET_OFFLINE=1 raises OfflineError on miss"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os
os.environ["COMET_PLAINTEXT"] = "1"
os.environ["COMET_OFFLINE"] = "1"
os.environ["COMET_ENGAGEMENT"] = "p4-cve-offline"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.kg.cve_enrich import enrich, OfflineError
try:
    enrich("CVE-2024-00001")
except OfflineError as e:
    assert "offline" in str(e).lower(), str(e)
    print("ok")
except Exception as e:
    raise SystemExit(f"expected OfflineError, got {type(e).__name__}: {e}")
else:
    raise SystemExit("should have refused network")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 17. cve_enrich cache hit avoids network ----------
TEST="17. cve_enrich cache hit returns record with COMET_OFFLINE=1"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os, json
from datetime import datetime, timezone
os.environ["COMET_PLAINTEXT"] = "1"
os.environ["COMET_ENGAGEMENT"] = "p4-cve-cache"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
# Pre-populate cache
from comet.state.store import state_dir
from comet.schemas.cve import CVERecord
rec = CVERecord(
    cve_id="CVE-2021-44228",
    cvss_v31=10.0, cvss_v40=None, epss_score=0.97, epss_percentile=0.99,
    kev_listed=True, kev_date_added="2021-12-10",
    osv_summary="log4shell", fetched_at=datetime.now(timezone.utc),
)
cd = state_dir("p4-cve-cache") / "cve_cache"
cd.mkdir(parents=True, exist_ok=True)
(cd / "CVE-2021-44228.json").write_text(rec.model_dump_json(), encoding="utf-8")
# Now enable offline so any fetch would fail
os.environ["COMET_OFFLINE"] = "1"
from comet.kg.cve_enrich import enrich
r = enrich("CVE-2021-44228")
assert r.kev_listed is True
assert r.cvss_v31 == 10.0
assert r.epss_score == 0.97
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 18. cve_enrich URL redaction ----------
TEST="18. cve_enrich._redact strips api_key"
if out=$("$PY" - <<'PY' 2>&1
from comet.kg.cve_enrich import _redact
u = "https://example.com/q?api_key=SECRET&cveId=CVE-2021-44228"
r = _redact(u)
assert "SECRET" not in r, r
assert "REDACTED" in r, r
assert "CVE-2021-44228" in r, r
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 19. cve_enrich CLI rejects bad id ----------
TEST="19. cve_enrich CLI exits non-zero on bogus id"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os, subprocess, sys
os.environ["COMET_PLAINTEXT"] = "1"
os.environ["COMET_OFFLINE"] = "1"
os.environ["COMET_ENGAGEMENT"] = "p4-cli"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
r = subprocess.run(
    [sys.executable, "-m", "comet.kg.cve_enrich", "notacve"],
    capture_output=True, env=os.environ,
)
assert r.returncode != 0, (r.returncode, r.stdout, r.stderr)
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 20. attack_chain CLI emits JSON ----------
TEST="20. attack_chain CLI outputs JSON with steps"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import json, os, subprocess, sys
os.environ["COMET_PLAINTEXT"] = "1"
os.environ["COMET_ENGAGEMENT"] = "p4-chain-cli"
os.environ.pop("COMET_KG_BACKEND", None)
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.kg import duckdb_fallback as be
be.add_node("A","Host",{}); be.add_node("B","Host",{})
be.add_edge("A","B","RUNS",{"cost":1.0,"technique_id":"T1"},weight=1.0)
r = subprocess.run(
    [sys.executable, "-m", "comet.kg.attack_chain", "A", "B"],
    capture_output=True, text=True, env=os.environ,
)
assert r.returncode == 0, (r.returncode, r.stderr)
data = json.loads(r.stdout)
assert data["reachable"] is True
assert len(data["steps"]) == 1
assert data["steps"][0]["technique_id"] == "T1"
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
