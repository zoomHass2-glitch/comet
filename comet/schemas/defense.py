"""DefenseAction + VaccineResult schemas (Phase 3)."""
from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from comet.schemas.finding import Evidence

ActionType = Literal[
    "block_port",
    "add_firewall_rule",
    "disable_service",
    "restart_service",
    "update_config",
    "kill_process",
    "revoke_credential",
]

ActionStatus = Literal[
    "pending",
    "executed",
    "verified",
    "rolled_back",
    "failed",
]


class ReAttackOutcome(str, Enum):
    blocked = "blocked"
    passed = "passed"
    partial = "partial"
    uncertain = "uncertain"
    error = "error"


_DA_RE = re.compile(r"^DA-\d{4,}$")


class DefenseAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., description="DA-NNNN (zero-padded, >=4 digits)")
    finding_ref: str = Field(..., description="Finding id e.g. F-0001")
    action_type: ActionType
    target: str = Field(..., min_length=1)
    parameters: dict[str, str] = Field(default_factory=dict)
    execute_cmd: str = Field(..., min_length=1)
    verify_cmd: str = Field(..., min_length=1)
    rollback_cmd: str = Field(..., min_length=1)
    status: ActionStatus = "pending"
    executed_at: datetime | None = None
    verified_at: datetime | None = None
    evidence: Evidence | None = None

    @field_validator("id")
    @classmethod
    def _id_format(cls, v: str) -> str:
        if not _DA_RE.match(v):
            raise ValueError(f"DefenseAction.id must match DA-NNNN, got {v!r}")
        return v

    @field_validator("finding_ref")
    @classmethod
    def _finding_ref_format(cls, v: str) -> str:
        if not re.match(r"^F-\d{4,}$", v):
            raise ValueError(f"finding_ref must match F-NNNN, got {v!r}")
        return v


class VaccineResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_ref: str
    actions_taken: list[str] = Field(default_factory=list)
    reattack_outcome: ReAttackOutcome
    reattack_evidence: Evidence | None = None
    vaccinated: bool
    retries: int = 0
    completed_at: datetime

    @field_validator("finding_ref")
    @classmethod
    def _finding_ref_format(cls, v: str) -> str:
        if not re.match(r"^F-\d{4,}$", v):
            raise ValueError(f"finding_ref must match F-NNNN, got {v!r}")
        return v
