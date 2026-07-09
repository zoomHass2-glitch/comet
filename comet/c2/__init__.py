"""Comet C2 subsystem.

Phase-5: Sliver-based C2 wrappers used by lateral-movement, exfiltration,
and persistence agents. All operations are gated by:

- SliverConfig validation (cert presence, engagement-id shape, CIDR whitelist)
- RoE.allowed_targets containment (via comet.c2.rbac.check_c2_action)
- Impact gate (comet.safety.impact_gate) for destructive techniques
- Explicit APPROVED flag in <state_dir>/APPROVED for implant generation

Every call appends an HMAC-chained entry to the engagement transcript.
"""
from __future__ import annotations

from comet.c2.sliver_config import SliverConfig  # noqa: F401
