"""Concept of Operations schema."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class CONOPS(BaseModel):
    """High-level concept of operations for an engagement."""
    model_config = ConfigDict(extra="forbid")

    objectives: list[str] = Field(..., min_length=1)
    success_criteria: list[str] = Field(..., min_length=1)
    abort_criteria: list[str] = Field(default_factory=list)
    kill_chain_phases: list[str] = Field(
        ...,
        description="MITRE ATT&CK tactic IDs (e.g. TA0043 Reconnaissance, TA0001 Initial Access)",
        min_length=1,
    )
