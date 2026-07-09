"""Encrypted per-engagement state I/O."""
from comet.state.store import (
    current_engagement,
    list_engagements,
    read_state,
    state_dir,
    write_state,
)
from comet.state.transcript import append_transcript, verify_transcript

__all__ = [
    "read_state",
    "write_state",
    "list_engagements",
    "current_engagement",
    "state_dir",
    "append_transcript",
    "verify_transcript",
]
