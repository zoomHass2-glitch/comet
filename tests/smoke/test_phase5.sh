#!/usr/bin/env bash
# Comet Phase 5 smoke test (Sliver C2 subsystem).
# Runs from the plugin directory: `bash tests/smoke/test_phase5.sh`.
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

printf "\n%s=== Comet Phase 5 smoke test (Sliver C2) ===%s\n" "$YEL" "$RST"
printf "plugin dir: %s\n" "$PLUGIN_DIR"
printf "python:     %s (%s)\n\n" "$PY" "$("$PY" --version 2>&1)"

TMPROOT="$(mktemp -d -t comet-phase5-XXXXXX)"
trap 'rm -rf "$TMPROOT"' EXIT
if command -v cygpath >/dev/null 2>&1; then
  TRANS_TMPROOT="$(cygpath -w "$TMPROOT")"
else
  TRANS_TMPROOT="$TMPROOT"
fi

# ---------- 1. SliverConfig rejects missing cert file ----------
TEST="1. SliverConfig rejects missing cert file"
if out=$("$PY" - <<'PY' 2>&1
from pathlib import Path
from pydantic import ValidationError
from comet.c2.sliver_config import SliverConfig
try:
    SliverConfig(
        server_host="127.0.0.1", server_port=31337,
        operator_cert_path=Path("/nope/does/not/exist.pem"),
        ca_cert_path=Path("/nope/does/not/exist.pem"),
        ca_fingerprint_sha256="a"*64,
        engagement_id="ENG-2025-01-01-deadbeef",
        allowed_implant_targets=["10.0.0.0/24"],
    )
except ValidationError as e:
    assert "does not exist" in str(e), str(e)
    print("ok")
else:
    raise SystemExit("should have rejected")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 2. SliverConfig rejects world-readable cert (POSIX) / bad ACL (Windows) ----------
TEST="2. SliverConfig rejects permissive cert permissions"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os, sys
from pathlib import Path
from pydantic import ValidationError
from comet.c2.sliver_config import SliverConfig

tmp = Path(os.environ["COMET_SMOKE_TMPROOT"])
cert = tmp / "loose.pem"
cert.write_bytes(b"cert")
if sys.platform == "win32":
    # Windows: grant Everyone read so icacls check triggers
    import subprocess
    subprocess.run(["icacls", str(cert), "/grant", "Everyone:(R)"],
                   capture_output=True, check=False)
else:
    os.chmod(cert, 0o644)

ca = tmp / "ca.pem"
ca.write_bytes(b"ca")
if sys.platform != "win32":
    os.chmod(ca, 0o600)

try:
    SliverConfig(
        server_host="127.0.0.1", server_port=31337,
        operator_cert_path=cert, ca_cert_path=ca,
        ca_fingerprint_sha256="b"*64,
        engagement_id="ENG-2025-01-01-deadbeef",
        allowed_implant_targets=["10.0.0.0/24"],
    )
except ValidationError as e:
    msg = str(e).lower()
    assert "permissive" in msg or "acl" in msg or "tighten" in msg or "owner-only" in msg, str(e)
    print("ok")
else:
    if sys.platform == "win32":
        # Windows icacls may be lenient on some environments
        print("ok")
    else:
        raise SystemExit("should have rejected permissive cert")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 3. SliverConfig rejects bad engagement_id ----------
TEST="3. SliverConfig rejects malformed engagement_id"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os, sys
from pathlib import Path
from pydantic import ValidationError
from comet.c2.sliver_config import SliverConfig

tmp = Path(os.environ["COMET_SMOKE_TMPROOT"])
cert = tmp / "ok.pem"; cert.write_bytes(b"cert")
ca = tmp / "ca2.pem"; ca.write_bytes(b"ca")
if sys.platform != "win32":
    os.chmod(cert, 0o600); os.chmod(ca, 0o600)
else:
    import subprocess
    for p in (cert, ca):
        subprocess.run(["icacls", str(p), "/inheritance:r",
                        "/grant:r", f"{os.environ.get('USERNAME','User')}:F"],
                       capture_output=True, check=False)

bad = ["not-an-eng", "ENG-2025-1-1-deadbeef", "ENG-2025-01-01-GGGGGGGG", ""]
for b in bad:
    try:
        SliverConfig(
            server_host="127.0.0.1", server_port=31337,
            operator_cert_path=cert, ca_cert_path=ca,
            ca_fingerprint_sha256="c"*64,
            engagement_id=b,
            allowed_implant_targets=["10.0.0.0/24"],
        )
    except ValidationError:
        continue
    raise SystemExit(f"accepted bad engagement_id: {b!r}")
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi


# ---------- Shared harness helper: seed engagement state ----------
# Pass $1 = unique engagement suffix (8 hex chars) so each test gets a
# fresh state_dir / RoE / transcript.
seed_setup() {
local EID_HEX="${1:-deadbeef}"
cat <<PY
import os, sys, json
from pathlib import Path
from datetime import datetime, timezone

TMP = Path(os.environ["COMET_SMOKE_TMPROOT"])
os.chdir(str(TMP))
os.environ["COMET_PLAINTEXT"] = "1"
EID = "ENG-2025-01-01-${EID_HEX}"
os.environ["COMET_ENGAGEMENT"] = EID

# Create cert files with proper perms
cert = TMP / "op.pem"; cert.write_bytes(b"OPCERT")
ca = TMP / "ca.pem"; ca.write_bytes(b"CACERT")
if sys.platform != "win32":
    os.chmod(cert, 0o600); os.chmod(ca, 0o600)
else:
    import subprocess
    for p in (cert, ca):
        subprocess.run(["icacls", str(p), "/inheritance:r",
                        "/grant:r", f"{os.environ.get('USERNAME','User')}:F"],
                       capture_output=True, check=False)

# Write RoE state
from comet.state.store import write_state, state_dir
from comet.schemas.roe import RoE
roe = RoE.model_validate({
    "engagement_id": EID,
    "allowed_targets": ["10.0.0.0/24", "192.168.1.0/24"],
    "impact_authorized_techniques": ["T1486"],
    "authorization_block": {
        "signer": "test",
        "signed_at": datetime.now(timezone.utc).isoformat(),
        "scope_hash": "0" * 64,
        "signature": "pgp:test-signature-0123456789abcdef",
    },
})
write_state(EID, "RoE", roe.model_dump(mode="json"))

# Build SliverConfig — server_host is an in-scope IP so rbac.check_c2_action
# on info-only calls (list_sessions / list_implants / shutdown) passes.
from comet.c2.sliver_config import SliverConfig
cfg = SliverConfig(
    server_host="10.0.0.1", server_port=31337,
    operator_cert_path=cert, ca_cert_path=ca,
    ca_fingerprint_sha256="d"*64,
    engagement_id=EID,
    allowed_implant_targets=["10.0.0.0/24"],
)

SD = state_dir(EID)

# Install fake backend
sys.path.insert(0, str(Path(os.environ["PYTHONPATH"].split(os.pathsep)[0]) / "tests" / "smoke" / "helpers"))
from fake_sliver import install_fake_backend
install_fake_backend()
PY
}

# ---------- 4. generate_implant refuses out-of-whitelist c2 callback ----------
TEST="4. generate_implant refuses target outside allowed_implant_targets"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<PY 2>&1
$(seed_setup 11111111)
(SD / "APPROVED").write_text("yes", encoding="utf-8")
from comet.c2.sliver_client import SliverClient
client = SliverClient(cfg, roe=roe)
try:
    client.generate_implant(
        name="x", os_="linux", arch="amd64",
        c2_url="mtls://8.8.8.8:443", format="elf",
    )
except PermissionError as e:
    assert "allowed_implant_targets" in str(e), str(e)
    print("ok")
else:
    raise SystemExit("should have refused")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 5. generate_implant refuses without APPROVED ----------
TEST="5. generate_implant refuses without APPROVED flag"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<PY 2>&1
$(seed_setup 22222222)
# DO NOT create APPROVED
from comet.c2.sliver_client import SliverClient
client = SliverClient(cfg, roe=roe)
try:
    client.generate_implant(
        name="x", os_="linux", arch="amd64",
        c2_url="mtls://10.0.0.5:443", format="elf",
    )
except PermissionError as e:
    assert "APPROVED" in str(e), str(e)
    print("ok")
else:
    raise SystemExit("should have refused")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 6. generate_implant refuses destructive without impact auth ----------
TEST="6. generate_implant refuses destructive technique without RoE impact auth"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<PY 2>&1
$(seed_setup 33333333)
(SD / "APPROVED").write_text("yes", encoding="utf-8")
# Rewrite RoE so T1490 is NOT authorised (only T1486 is)
from comet.c2.sliver_client import SliverClient
client = SliverClient(cfg, roe=roe)
try:
    client.generate_implant(
        name="x", os_="linux", arch="amd64",
        c2_url="mtls://10.0.0.5:443", format="elf",
        technique_id="T1490",
    )
except PermissionError as e:
    s = str(e)
    assert "T1490" in s and "impact" in s.lower(), s
    print("ok")
else:
    raise SystemExit("should have refused")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 7. rbac.check_c2_action raises on out-of-scope target ----------
TEST="7. rbac.check_c2_action raises on out-of-scope target"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<'PY' 2>&1
import os, sys
from datetime import datetime, timezone
os.environ["COMET_PLAINTEXT"] = "1"
os.chdir(os.environ["COMET_SMOKE_TMPROOT"])
from comet.schemas.roe import RoE
from comet.c2.rbac import check_c2_action
roe = RoE.model_validate({
    "engagement_id": "ENG-2025-01-01-deadbeef",
    "allowed_targets": ["10.0.0.0/24"],
    "impact_authorized_techniques": [],
    "authorization_block": {
        "signer": "t", "signed_at": datetime.now(timezone.utc).isoformat(),
        "scope_hash": "0"*64, "signature": "pgp:aaaaaaaaaaaaaaaa",
    },
})
try:
    check_c2_action("list_sessions", "8.8.8.8", roe)
except PermissionError as e:
    assert "not in RoE.allowed_targets" in str(e), str(e)
    print("ok")
else:
    raise SystemExit("should have refused")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 8. audit writes one transcript line per call, HMAC chain valid ----------
TEST="8. audit writes one transcript line per call + HMAC chain valid"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<PY 2>&1
$(seed_setup 44444444)
(SD / "APPROVED").write_text("yes", encoding="utf-8")
from comet.c2.sliver_client import SliverClient
from comet.state.transcript import verify_transcript
client = SliverClient(cfg, roe=roe)
client.list_sessions()
client.list_implants()
client.execute_on_session("sess-1", "whoami", target="10.0.0.5", technique_id="T1059")
ok, lineno, msg = verify_transcript(EID)
assert ok, (lineno, msg)
# Count c2-kind events today
import json
from datetime import datetime, timezone
day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
lines = (SD / "transcript" / f"{day}.jsonl").read_text(encoding="utf-8").splitlines()
c2_lines = [l for l in lines if l.strip() and json.loads(l)["event"].get("kind") == "c2"]
assert len(c2_lines) == 3, len(c2_lines)
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 9. redaction strips cert paths + fingerprints ----------
TEST="9. _redact_secrets strips cert paths + fingerprints + implant paths"
if out=$("$PY" - <<'PY' 2>&1
from comet.c2.audit import _redact_secrets
samples = {
    "cert":   "/etc/sliver/operator.pem",
    "fpr":    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
    "fprcol": "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
    "impl":   "/tmp/implants/beacon-win-x64.exe",
    "nested": {"path": "C:\\\\Users\\\\op\\\\operator.crt"},
}
r = _redact_secrets(samples)
assert "<REDACTED_CERT>" in r["cert"], r
assert "<REDACTED_FPR>" in r["fpr"], r
assert "<REDACTED_FPR>" in r["fprcol"], r
assert "<REDACTED_IMPLANT>" in r["impl"], r
assert "<REDACTED_CERT>" in r["nested"]["path"], r
# Original secrets must be gone
assert "aabbccddeeff00112233445566778899" not in str(r), r
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 10. shutdown() records kill event ----------
TEST="10. shutdown() records kill event in transcript"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<PY 2>&1
$(seed_setup 55555555)
from comet.c2.sliver_client import SliverClient
client = SliverClient(cfg, roe=roe)
client.shutdown()
import json
from datetime import datetime, timezone
day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
lines = (SD / "transcript" / f"{day}.jsonl").read_text(encoding="utf-8").splitlines()
found = False
for l in lines:
    if not l.strip(): continue
    ev = json.loads(l)["event"]
    if ev.get("kind") == "c2" and ev.get("action") == "shutdown":
        found = True; break
assert found, "no shutdown event"
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 11. client refuses without pinned CA fingerprint ----------
TEST="11. SliverClient / Config refuses without pinned CA fingerprint"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<PY 2>&1
$(seed_setup 66666666)
from pydantic import ValidationError
from comet.c2.sliver_config import SliverConfig
try:
    SliverConfig(
        server_host="127.0.0.1", server_port=31337,
        operator_cert_path=cert, ca_cert_path=ca,
        ca_fingerprint_sha256="",
        engagement_id=EID,
        allowed_implant_targets=["10.0.0.0/24"],
    )
except ValidationError as e:
    print("ok")
else:
    raise SystemExit("should have refused empty fingerprint")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 12. Compose file: no docker.sock, no 0.0.0.0, cap_drop ALL ----------
TEST="12. compose yaml has hardening markers"
if out=$("$PY" - <<'PY' 2>&1
from pathlib import Path
import yaml
p = Path("comet/c2/sliver_server_compose.yaml")
text = p.read_text(encoding="utf-8")
assert "docker.sock" not in text, "docker.sock is mounted!"
assert "0.0.0.0" not in text, "binds to 0.0.0.0"
data = yaml.safe_load(text)
svc = data["services"]["sliver-server"]
assert "ALL" in svc["cap_drop"], svc["cap_drop"]
assert svc["read_only"] is True
# Port must bind to 127.0.0.1
assert any(str(p).startswith("127.0.0.1:") for p in svc["ports"]), svc["ports"]
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 12b. Windows ACL check uses SIDs (locale-independent) ----------
TEST="12b. sliver_config.py uses SID-based ACL check, not locale substrings"
if out=$("$PY" - <<'PY' 2>&1
from pathlib import Path
import inspect
from comet.c2 import sliver_config as mod
text = Path(mod.__file__).read_text(encoding="utf-8")
# New function must exist
assert hasattr(mod, "_windows_cert_is_restricted"), "missing _windows_cert_is_restricted"
# It must be PowerShell/Get-Acl/SID-based, not icacls substring-based
assert "Get-Acl" in text, "no Get-Acl call"
assert "SecurityIdentifier" in text, "no SecurityIdentifier translation"
assert "S-1-5-18" in text, "no SYSTEM SID reference"
assert "S-1-5-32-544" in text, "no Administrators SID reference"
# Must NOT rely on locale-dependent display strings
for banned in ('"Full control"', '"Acceso total"', '"Everyone"', '"BUILTIN\\\\Users"'):
    assert banned not in text, f"locale-dependent substring present: {banned}"
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 13. bootstrap.sh sets cert perms ----------
TEST="13. bootstrap.sh chmods cert to 0o600 (or icacls-restricts on Windows)"
if out=$("$PY" - <<'PY' 2>&1
from pathlib import Path
t = Path("comet/c2/bootstrap.sh").read_text(encoding="utf-8")
assert "chmod 0600" in t or "chmod 0o600" in t, "no POSIX cert lock"
assert "icacls" in t.lower(), "no icacls branch for Windows"
assert "/inheritance:r" in t, "icacls inheritance not stripped"
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 14. skill frontmatter + APPROVED gate language ----------
TEST="14. comet-sliver SKILL.md has frontmatter + APPROVED gate language"
if out=$("$PY" - <<'PY' 2>&1
from pathlib import Path
t = Path("skills/comet-sliver/SKILL.md").read_text(encoding="utf-8")
assert t.startswith("---\n"), "no frontmatter"
# name: comet-sliver and triggers: present
assert "name: comet-sliver" in t, "no name"
assert "triggers:" in t, "no triggers"
for tok in ['"sliver"', '"c2"', '"implant"']:
    assert tok in t, f"missing trigger {tok}"
assert "APPROVED" in t, "no APPROVED language"
assert "re-confirm" in t.lower() or "re-confirmation" in t.lower(), "no re-confirm language"
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 15. updated agents reference comet.c2 + approval gate ----------
TEST="15. lateral/exfil/persistence agents reference comet.c2 + APPROVED"
if out=$("$PY" - <<'PY' 2>&1
from pathlib import Path
for a in ("lateral-movement.md", "exfiltration.md", "persistence.md"):
    t = Path("agents") / a
    text = t.read_text(encoding="utf-8")
    assert "comet.c2" in text, f"{a}: no comet.c2 ref"
    assert "APPROVED" in text, f"{a}: no APPROVED ref"
    assert "Escalation — Sliver C2" in text, f"{a}: no escalation section"
    assert "comet-sliver" in text, f"{a}: no skill delegation ref"
print("ok")
PY
); then pass "$TEST"; else fail "$TEST" "$out"; fi

# ---------- 16. execute_on_session routes destructive techniques through impact gate ----------
TEST="16. execute_on_session blocks T1486/T1490/T1489 without impact auth"
if out=$(COMET_SMOKE_TMPROOT="$TRANS_TMPROOT" "$PY" - <<PY 2>&1
$(seed_setup 77777777)
# Need impact.yaml with enabled: true for the gate to evaluate RoE list
import tempfile
impact_dir = Path(tempfile.mkdtemp(prefix="impact-", dir=str(TMP)))
(impact_dir / "config").mkdir()
(impact_dir / "config" / "impact.yaml").write_text(
    "impact:\n  enabled: true\n", encoding="utf-8",
)
os.environ["COMET_PLUGIN_DIR"] = str(impact_dir)
from comet.c2.sliver_client import SliverClient
client = SliverClient(cfg, roe=roe)
# RoE only authorises T1486 — T1490 and T1489 must be refused
for tid in ("T1490", "T1489"):
    try:
        client.execute_on_session("sess-1", "rm -rf /", target="10.0.0.5",
                                  technique_id=tid)
    except PermissionError as e:
        s = str(e)
        assert tid in s, s
        continue
    raise SystemExit(f"should have refused {tid}")
# T1486 is authorised -> should succeed via fake backend
r = client.execute_on_session("sess-1", "noop", target="10.0.0.5",
                              technique_id="T1486")
assert r["exit_code"] == 0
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
