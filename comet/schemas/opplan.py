"""Operational Plan schema."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class OpplanStatus(str, Enum):
    draft = "draft"
    approved = "approved"
    active = "active"
    paused = "paused"
    complete = "complete"
    aborted = "aborted"


class OPPLAN(BaseModel):
    """Top-level engagement plan; references RoE, CONOPS, Deconfliction, PTT by id."""
    model_config = ConfigDict(extra="forbid")

    id: UUID = Field(default_factory=uuid4)
    target: str = Field(..., min_length=1, description="Primary target (CIDR or hostname)")
    scope: str = Field(default="", description="Free-form scope description")
    roe_ref: str = Field(..., description="Path or ID of the bound RoE document")
    conops_ref: str = Field(..., description="Path or ID of the bound CONOPS document")
    deconfliction_ref: str = Field(
        default="",
        description="Path or ID of the bound Deconfliction document (optional)",
    )
    ptt_ref: str = Field(..., description="Path or ID of the bound PTT document")
    status: OpplanStatus = OpplanStatus.draft
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    approved_at: datetime | None = None
    approved_by: str | None = None
