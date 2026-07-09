"""Attack chain path schemas."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class PathStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_host: str
    to_host: str
    technique_id: str | None = None
    cost: float = Field(..., ge=0.0)
    cumulative_cost: float = Field(..., ge=0.0)


class AttackPath(BaseModel):
    model_config = ConfigDict(extra="forbid")

    src: str
    dst: str
    steps: list[PathStep] = Field(default_factory=list)
    total_cost: float = 0.0
    reachable: bool = True
