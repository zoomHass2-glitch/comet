"""Rules of Engagement schema."""
from __future__ import annotations

import ipaddress
from datetime import datetime, time

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class TimeWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: time = Field(..., description="UTC start time (HH:MM:SS)")
    end: time = Field(..., description="UTC end time (HH:MM:SS)")
    days_of_week: list[int] = Field(
        default_factory=lambda: list(range(7)),
        description="0=Mon ... 6=Sun",
    )

    @field_validator("days_of_week")
    @classmethod
    def _valid_days(cls, v: list[int]) -> list[int]:
        for d in v:
            if d < 0 or d > 6:
                raise ValueError(f"day {d} out of range 0..6")
        return v


class Contact(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    email: str
    phone: str | None = None
    role: str = "escalation"


class AuthorizationBlock(BaseModel):
    """Mandatory signed authorization block. Setup refuses to load RoE without one."""
    model_config = ConfigDict(extra="forbid")
    signer: str = Field(..., min_length=1, description="Authorising party (legal name)")
    signed_at: datetime = Field(..., description="UTC timestamp of signature")
    scope_hash: str = Field(..., min_length=16, description="SHA-256 of normalised scope")
    signature: str = Field(..., min_length=16, description="PGP / ed25519 / wet-ink reference")


class RoE(BaseModel):
    """Rules of Engagement for a single Comet engagement."""
    model_config = ConfigDict(extra="forbid")

    engagement_id: str = Field(..., min_length=1)
    allowed_targets: list[str] = Field(
        ...,
        description="CIDR strings (IPv4 or IPv6). Validated via ipaddress.",
    )
    forbidden_actions: list[str] = Field(default_factory=list)
    time_windows: list[TimeWindow] = Field(default_factory=list)
    blast_radius: str = Field(
        default="contained",
        description="Free-form: contained | service | host | network | unrestricted",
    )
    escalation_contacts: list[Contact] = Field(default_factory=list)
    authorization_block: AuthorizationBlock

    impact_authorized_techniques: list[str] = Field(
        default_factory=list,
        description=(
            "TA0040 technique IDs explicitly authorized for this engagement "
            "(e.g. ['T1486', 'T1489']). Required non-empty for impact agent to operate."
        ),
    )

    @field_validator("allowed_targets")
    @classmethod
    def _valid_cidrs(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("allowed_targets must contain at least one CIDR")
        for cidr in v:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid CIDR {cidr!r}: {exc}") from exc
        return v

    @model_validator(mode="after")
    def _has_auth(self) -> RoE:
        # AuthorizationBlock presence is enforced by the type annotation.
        # Re-assert here so loading code can rely on a single failure mode.
        if self.authorization_block is None:  # pragma: no cover  (defensive)
            raise ValueError("RoE requires a signed authorization_block")
        return self

    def target_in_scope(self, ip_or_cidr: str) -> bool:
        """Return True iff the given IP or CIDR is contained by an allowed_target."""
        try:
            net = ipaddress.ip_network(ip_or_cidr, strict=False)
        except ValueError:
            return False
        for allowed in self.allowed_targets:
            allowed_net = ipaddress.ip_network(allowed, strict=False)
            if net.version != allowed_net.version:
                continue
            if net.subnet_of(allowed_net):
                return True
        return False
