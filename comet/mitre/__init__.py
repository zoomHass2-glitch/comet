"""MITRE ATT&CK Enterprise technique -> Comet agent mapping."""
from comet.mitre.attack_map import ATTACK_MAP, TACTIC_AGENT
from comet.mitre.validate import agent_for_technique, validate_technique_id

__all__ = [
    "ATTACK_MAP",
    "TACTIC_AGENT",
    "validate_technique_id",
    "agent_for_technique",
]
