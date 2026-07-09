"""Finding (technique observation) schema."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ZFPStatus(str, Enum):
    unverified = "unverified"
    confirmed = "confirmed"
    rejected = "rejected"


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cmd: str = Field(..., min_length=1)
    output_sha256: str = Field(..., min_length=64, max_length=64)
    captured_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    stdout_excerpt: str | None = Field(default=None, max_length=1024)


_FID_RE = re.compile(r"^F-\d{4,}$")


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., description="Format F-NNNN (zero-padded, >=4 digits)")
    technique_id: str = Field(..., description="MITRE ATT&CK technique e.g. T1046")
    evidence: Evidence
    confidence: float = Field(..., ge=0.0, le=1.0)
    zfp_status: ZFPStatus = ZFPStatus.unverified
    cvss_v4: str | None = Field(
        default=None,
        description="CVSS v4.0 vector string e.g. CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/...",
    )
    remediation_ref: str | None = None
    vaccinated: bool = False

    @field_validator("id")
    @classmethod
    def _id_format(cls, v: str) -> str:
        if not _FID_RE.match(v):
            raise ValueError(f"Finding.id must match F-NNNN, got {v!r}")
        return v

    @field_validator("cvss_v4")
    @classmethod
    def _cvss_prefix(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not v.startswith("CVSS:4.0/"):
            raise ValueError("cvss_v4 must start with 'CVSS:4.0/'")
        return v


def compute_evidence_hash(output_bytes: bytes) -> str:
    """SHA-256 of raw evidence bytes; used to populate Evidence.output_sha256."""
    return hashlib.sha256(output_bytes).hexdigest()


def build_evidence(cmd: str, output: bytes) -> Evidence:
    """Build a complete Evidence record from a command and its raw output bytes.

    Populates output_sha256, captured_at (UTC), and stdout_excerpt (<=1024 chars,
    UTF-8 decoded with replacement for invalid bytes).
    """
    excerpt_bytes = output[:1024]
    excerpt = excerpt_bytes.decode("utf-8", errors="replace")
    # After decode, string may exceed 1024 chars if multi-byte chars expanded.
    # Re-clamp to 1024 characters.
    if len(excerpt) > 1024:
        excerpt = excerpt[:1024]
    return Evidence(
        cmd=cmd,
        output_sha256=compute_evidence_hash(output),
        captured_at=datetime.now(timezone.utc),
        stdout_excerpt=excerpt,
    )
