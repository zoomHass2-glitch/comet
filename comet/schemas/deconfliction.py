"""Deconfliction schema (avoid stepping on blue-team activity)."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class ScheduledWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: datetime
    end: datetime
    description: str = ""


class Deconfliction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    blue_team_activity: list[str] = Field(default_factory=list)
    scheduled_windows: list[ScheduledWindow] = Field(default_factory=list)
    do_not_touch: list[str] = Field(
        default_factory=list,
        description="Hostnames, IPs, or CIDRs explicitly excluded even if in scope",
    )
