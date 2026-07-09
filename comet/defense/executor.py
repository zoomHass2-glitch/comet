"""Defender executor — dispatches DefenseActions to the sandbox runner.

The executor drives the ``execute_cmd`` then ``verify_cmd`` sequence for a
single DefenseAction, capturing evidence and transitioning the action's
``status`` field. All output is atomically persisted to
``<state_dir>/defense/DA-NNNN.json`` and every step appends an event to the
engagement transcript.

The actual shell invocation routes through ``comet/sandbox/run.sh`` which
enforces the RoE/impact gates. In tests, a fake ``run.sh`` on ``$PATH`` (or
``COMET_SANDBOX_RUNNER`` override) replaces the real container path.
"""
from __future__ import annotations

import os
import shlex
import subprocess
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from comet.schemas.defense import DefenseAction
from comet.schemas.finding import build_evidence
from comet.state.store import state_dir
from comet.state.transcript import append_transcript

RunnerFn = Callable[[str, str, str], tuple[int, bytes]]


def _default_runner(cmd: str, target: str, engagement_dir: str) -> tuple[int, bytes]:
    """Invoke the sandbox runner. Returns (exit_code, combined stdout+stderr)."""
    runner = os.environ.get("COMET_SANDBOX_RUNNER", "bash")
    script = os.environ.get(
        "COMET_SANDBOX_SCRIPT", "comet/sandbox/run.sh"
    )
    env = {
        **os.environ,
        "TARGET": target,
        "ENGAGEMENT_DIR": engagement_dir,
    }
    # Split the user command via shell lexing so argv doesn't nest extra quoting.
    argv = [runner, script] + shlex.split(cmd, posix=True)
    try:
        proc = subprocess.run(
            argv,
            env=env,
            capture_output=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired as e:
        return 124, (e.stdout or b"") + (e.stderr or b"") + b"\n[timeout]"
    except FileNotFoundError as e:
        return 127, str(e).encode("utf-8")
    return proc.returncode, (proc.stdout or b"") + (proc.stderr or b"")


def _defense_dir(engagement_id: str) -> Path:
    p = state_dir(engagement_id) / "defense"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _write_action(engagement_id: str, action: DefenseAction) -> Path:
    """Atomically write the DefenseAction JSON to <state_dir>/defense/<id>.json."""
    out = _defense_dir(engagement_id) / f"{action.id}.json"
    blob = action.model_dump_json(indent=2).encode("utf-8")
    tmp = out.with_suffix(".tmp")
    tmp.write_bytes(blob)
    os.replace(tmp, out)
    return out


def execute_action(
    action: DefenseAction,
    engagement_id: str,
    target: str,
    runner: RunnerFn | None = None,
) -> DefenseAction:
    """Execute then verify a DefenseAction. Returns the (mutated) action.

    Status transitions:
        pending --execute_cmd exit 0--> executed
                                |--execute_cmd !=0--> failed
        executed --verify_cmd exit 0--> verified
                 --verify_cmd !=0--> failed
    """
    run = runner or _default_runner
    engagement_dir = str(state_dir(engagement_id))

    append_transcript(engagement_id, {
        "kind": "defense.action.start",
        "action_id": action.id,
        "action_type": action.action_type,
        "finding_ref": action.finding_ref,
    })

    # 1. execute
    code, out = run(action.execute_cmd, target, engagement_dir)
    action.executed_at = datetime.now(timezone.utc)
    action.evidence = build_evidence(cmd=action.execute_cmd, output=out)
    if code != 0:
        action.status = "failed"
        _write_action(engagement_id, action)
        append_transcript(engagement_id, {
            "kind": "defense.action.failed",
            "action_id": action.id,
            "phase": "execute",
            "exit_code": code,
        })
        return action

    action.status = "executed"
    _write_action(engagement_id, action)
    append_transcript(engagement_id, {
        "kind": "defense.action.executed",
        "action_id": action.id,
        "exit_code": 0,
    })

    # 2. verify
    vcode, vout = run(action.verify_cmd, target, engagement_dir)
    if vcode != 0:
        action.status = "failed"
        _write_action(engagement_id, action)
        append_transcript(engagement_id, {
            "kind": "defense.action.failed",
            "action_id": action.id,
            "phase": "verify",
            "exit_code": vcode,
        })
        return action

    action.status = "verified"
    action.verified_at = datetime.now(timezone.utc)
    # Replace evidence with the verify command + output (more useful for audits)
    action.evidence = build_evidence(cmd=action.verify_cmd, output=vout)
    _write_action(engagement_id, action)
    append_transcript(engagement_id, {
        "kind": "defense.action.verified",
        "action_id": action.id,
    })
    return action


def rollback_action(
    action: DefenseAction,
    engagement_id: str,
    target: str,
    runner: RunnerFn | None = None,
) -> DefenseAction:
    """Run the rollback command for an already-executed action."""
    run = runner or _default_runner
    engagement_dir = str(state_dir(engagement_id))
    code, _ = run(action.rollback_cmd, target, engagement_dir)
    if code == 0:
        action.status = "rolled_back"
    else:
        action.status = "failed"
    _write_action(engagement_id, action)
    append_transcript(engagement_id, {
        "kind": "defense.action.rollback",
        "action_id": action.id,
        "exit_code": code,
    })
    return action
