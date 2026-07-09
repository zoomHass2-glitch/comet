"""C2 audit helpers — every Sliver call writes one HMAC-chained transcript line."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from comet.state.transcript import append_transcript

# Redaction patterns: cert paths, fingerprints, implant binary paths.
_FINGERPRINT_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_FINGERPRINT_COLON_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2}\b")
_CERT_PATH_RE = re.compile(
    r"(?i)(?:[A-Z]:)?[\\/][^\s'\"]*?\.(?:pem|crt|key|cer|pfx|p12)",
)
_IMPLANT_PATH_RE = re.compile(
    r"(?i)(?:[A-Z]:)?[\\/][^\s'\"]*?(?:implant|beacon|payload)[^\s'\"]*"
    r"\.(?:exe|bin|elf|so|dylib|shellcode|bat|ps1|dll)",
)


def _redact_secrets(s: Any) -> Any:
    """Recursively redact cert paths, fingerprints, implant paths from strings."""
    if isinstance(s, dict):
        return {k: _redact_secrets(v) for k, v in s.items()}
    if isinstance(s, list):
        return [_redact_secrets(x) for x in s]
    if isinstance(s, tuple):
        return tuple(_redact_secrets(x) for x in s)
    if isinstance(s, Path):
        s = str(s)
    if not isinstance(s, str):
        return s
    out = _FINGERPRINT_COLON_RE.sub("<REDACTED_FPR>", s)
    out = _FINGERPRINT_RE.sub("<REDACTED_FPR>", out)
    out = _IMPLANT_PATH_RE.sub("<REDACTED_IMPLANT>", out)
    out = _CERT_PATH_RE.sub("<REDACTED_CERT>", out)
    return out


def operator_id_from_cert(cert_path: Path) -> str:
    """Return a stable operator identifier = sha256(cert-bytes)[:16]."""
    try:
        data = cert_path.read_bytes()
    except OSError:
        return "unknown"
    return hashlib.sha256(data).hexdigest()[:16]


def record_c2_event(engagement_id: str, action: str, target: str,
                    operator_id: str, outcome: str,
                    extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Append a redacted C2 event to the engagement transcript."""
    event: dict[str, Any] = {
        "kind": "c2",
        "action": action,
        "target": target,
        "operator_id": operator_id,
        "outcome": outcome,
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    if extra:
        event["extra"] = _redact_secrets(extra)
    return append_transcript(engagement_id, event)
