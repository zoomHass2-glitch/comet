"""Sliver client configuration schema (pydantic v2)."""
from __future__ import annotations

import ipaddress
import re
import stat
import subprocess
import sys
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

_ENGAGEMENT_RE = re.compile(r"^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$")


def _check_posix_mode_strict(path: Path) -> None:
    """Raise ValueError if the file is group- or world-readable on POSIX."""
    st = path.stat()
    mode = stat.S_IMODE(st.st_mode)
    # Forbid any group/world bits
    if mode & 0o077:
        raise ValueError(
            f"operator_cert_path {path} has too-permissive mode "
            f"{oct(mode)}; required 0o600 (owner-only)"
        )


# Well-known SIDs that are always acceptable on owner-only certs:
#   S-1-5-18            -> NT AUTHORITY\SYSTEM
#   S-1-5-32-544        -> BUILTIN\Administrators
# The current user's SID is added at runtime. Any identity OUTSIDE this
# allow-list means the cert is world/group readable.
_WELL_KNOWN_SAFE_SIDS = frozenset({"S-1-5-18", "S-1-5-32-544"})


def _current_user_sid() -> str | None:
    """Return the current user's SID via PowerShell, or None on failure."""
    try:
        proc = subprocess.run(
            [
                "powershell", "-NoProfile", "-NonInteractive", "-Command",
                "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
            ],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    val = (proc.stdout or "").strip()
    return val or None


def _windows_cert_is_restricted(path: Path) -> bool:
    """Return True iff the file's ACL grants access only to SYSTEM,
    Administrators, and the current user (locale-independent SID check).

    Uses PowerShell's Get-Acl and translates every IdentityReference to
    its SecurityIdentifier (SID) — this avoids any dependence on the
    display language of Windows (English vs Spanish vs other locales).

    Returns False if any unknown identity appears in the ACL, OR if the
    PowerShell invocation fails (fail-closed).
    """
    ps_cmd = (
        f"(Get-Acl -LiteralPath '{str(path)}').Access | "
        "ForEach-Object { "
        "$_.IdentityReference.Translate("
        "[System.Security.Principal.SecurityIdentifier]).Value }"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if proc.returncode != 0:
        return False
    sids_in_acl = {
        line.strip() for line in (proc.stdout or "").splitlines() if line.strip()
    }
    if not sids_in_acl:
        return False
    allowed = set(_WELL_KNOWN_SAFE_SIDS)
    user_sid = _current_user_sid()
    if user_sid:
        allowed.add(user_sid)
    # Any SID not in the allowed set means someone else has access.
    return sids_in_acl.issubset(allowed)


def _check_windows_acl_strict(path: Path) -> None:
    """Strict ACL check on Windows using SIDs via PowerShell Get-Acl.

    Raises ValueError if any identity outside {current user, SYSTEM,
    Administrators} has access to the cert. Locale-independent — does
    NOT rely on substring-matching human-readable identity / permission
    names which differ across Windows display languages.
    """
    if not _windows_cert_is_restricted(path):
        raise ValueError(
            f"operator_cert_path {path} has permissive ACL (SIDs outside "
            "{current user, SYSTEM, Administrators} have access); tighten "
            "to owner-only via: icacls <path> /inheritance:r "
            "/grant:r \"%USERNAME%:F\""
        )


class SliverConfig(BaseModel):
    """Operator-side config for connecting to a Sliver teamserver."""
    model_config = ConfigDict(extra="forbid")

    server_host: str = Field(..., min_length=1)
    server_port: int = Field(default=31337, ge=1, le=65535)
    operator_cert_path: Path = Field(..., description="Path to operator mTLS cert")
    ca_cert_path: Path = Field(..., description="Path to pinned CA cert")
    ca_fingerprint_sha256: str = Field(
        ...,
        min_length=64,
        max_length=71,
        description="Pinned SHA-256 fingerprint of the CA cert (hex, colons optional)",
    )
    engagement_id: str = Field(...)
    allowed_implant_targets: list[str] = Field(
        ...,
        description="CIDR strings. Implants may only callback to hosts in these CIDRs.",
    )

    @field_validator("engagement_id")
    @classmethod
    def _valid_engagement(cls, v: str) -> str:
        if not _ENGAGEMENT_RE.match(v):
            raise ValueError(
                f"engagement_id {v!r} must match ^ENG-\\d{{4}}-\\d{{2}}-\\d{{2}}-[a-f0-9]{{8}}$"
            )
        return v

    @field_validator("operator_cert_path", "ca_cert_path")
    @classmethod
    def _cert_exists(cls, v: Path) -> Path:
        if not v.exists():
            raise ValueError(f"cert file does not exist: {v}")
        if not v.is_file():
            raise ValueError(f"cert path is not a file: {v}")
        # Permissions check: POSIX strict 0o600-ish, Windows ACL check
        if sys.platform == "win32":
            _check_windows_acl_strict(v)
        else:
            _check_posix_mode_strict(v)
        return v

    @field_validator("ca_fingerprint_sha256")
    @classmethod
    def _valid_fingerprint(cls, v: str) -> str:
        cleaned = v.replace(":", "").lower().strip()
        if len(cleaned) != 64 or not all(c in "0123456789abcdef" for c in cleaned):
            raise ValueError(
                "ca_fingerprint_sha256 must be 64 hex chars (optional colons)"
            )
        return cleaned

    @field_validator("allowed_implant_targets")
    @classmethod
    def _valid_cidrs(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("allowed_implant_targets must contain at least one CIDR")
        for cidr in v:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid CIDR {cidr!r}: {exc}") from exc
        return v

    def target_allowed(self, ip_or_cidr: str) -> bool:
        """True iff given IP/CIDR is contained by allowed_implant_targets."""
        try:
            net = ipaddress.ip_network(ip_or_cidr, strict=False)
        except ValueError:
            return False
        for allowed in self.allowed_implant_targets:
            allowed_net = ipaddress.ip_network(allowed, strict=False)
            if net.version != allowed_net.version:
                continue
            if net.subnet_of(allowed_net):
                return True
        return False
