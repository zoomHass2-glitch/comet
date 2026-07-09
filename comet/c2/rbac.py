"""C2 action RBAC / scope gate.

Checks:
- target must lie inside RoE.allowed_targets
- destructive actions must appear in RoE.impact_authorized_techniques

Raises PermissionError on violation; returns None on success.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from comet.schemas.roe import RoE


# Actions that are inherently destructive / impactful. Any of these that
# carry a MITRE technique ID must be authorised through RoE's impact list.
_IMPACT_ACTIONS = {
    "execute_destructive",
    "shutdown_host",
    "delete_data",
    "encrypt_data",
    "stop_service",
    "wipe_disk",
}

# MITRE technique IDs explicitly considered destructive (sliver execute_on_session
# inspects its command for a technique_id arg and routes through impact gate).
_IMPACT_TECHNIQUES = {"T1486", "T1490", "T1489", "T1561", "T1529"}


def check_c2_action(action: str, target: str, roe: RoE,
                    technique_id: str | None = None) -> None:
    """Raise PermissionError if action/target/technique is out-of-scope."""
    if not roe.target_in_scope(target):
        raise PermissionError(
            f"c2 RBAC: target {target!r} not in RoE.allowed_targets "
            f"({roe.allowed_targets})"
        )
    authorised = set(roe.impact_authorized_techniques or [])
    if action in _IMPACT_ACTIONS:
        if not technique_id:
            raise PermissionError(
                f"c2 RBAC: destructive action {action!r} requires technique_id"
            )
        if technique_id not in authorised:
            raise PermissionError(
                f"c2 RBAC: technique {technique_id!r} not in "
                f"RoE.impact_authorized_techniques ({sorted(authorised)})"
            )
    if technique_id and technique_id in _IMPACT_TECHNIQUES:
        if technique_id not in authorised:
            raise PermissionError(
                f"c2 RBAC: impact technique {technique_id!r} not authorised "
                f"(RoE.impact_authorized_techniques={sorted(authorised)})"
            )


def is_impact_technique(technique_id: str | None) -> bool:
    """Return True if technique_id is in the destructive set."""
    return bool(technique_id) and technique_id in _IMPACT_TECHNIQUES
