"""MITRE ATT&CK technique-ID validation helpers.

A technique ID is well-formed if it matches `T\\d{4}(\\.\\d{3})?`.
`validate_technique_id` goes a step further and requires the ID to be
present in `ATTACK_MAP` — so unknown IDs are rejected even when
well-formed, forcing mapping updates when new techniques are added.
"""
from __future__ import annotations

import re

from comet.mitre.attack_map import ATTACK_MAP
from comet.mitre.attack_map import agent_for_technique as _agent_for_technique

_TID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def is_well_formed(tid: str) -> bool:
    """Regex shape check only. Does NOT consult ATTACK_MAP."""
    return bool(_TID_RE.match(tid))


def validate_technique_id(tid: str) -> bool:
    """True iff `tid` is well-formed AND present in ATTACK_MAP."""
    if not is_well_formed(tid):
        return False
    return tid in ATTACK_MAP


def agent_for_technique(tid: str, tactic: str | None = None) -> str | None:
    """Return the Comet agent name responsible for this technique, or None.

    Parameters
    ----------
    tid:    MITRE ATT&CK technique ID, e.g. 'T1053.005'.
    tactic: Optional tactic ID to disambiguate multi-tactic techniques.
    """
    return _agent_for_technique(tid, tactic=tactic)
