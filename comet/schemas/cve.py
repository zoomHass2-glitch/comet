"""CVE enrichment record schema."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, field_validator

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class CVERecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cve_id: str = Field(..., description="CVE-YYYY-NNNN[N...]")
    cvss_v31: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_v40: float | None = Field(default=None, ge=0.0, le=10.0)
    epss_score: float | None = Field(default=None, ge=0.0, le=1.0)
    epss_percentile: float | None = Field(default=None, ge=0.0, le=1.0)
    kev_listed: bool = False
    kev_date_added: str | None = None
    osv_summary: str | None = None
    fetched_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("cve_id")
    @classmethod
    def _cve_id(cls, v: str) -> str:
        if not _CVE_RE.fullmatch(v):
            raise ValueError(f"invalid CVE id: {v!r}")
        return v


def validate_cve_id(cve_id: str) -> str:
    """Strict CVE-ID validator. Raises ValueError on anything suspicious."""
    if not isinstance(cve_id, str):
        raise ValueError("cve_id must be a string")
    if not _CVE_RE.fullmatch(cve_id):
        raise ValueError(f"invalid CVE id: {cve_id!r}")
    return cve_id
