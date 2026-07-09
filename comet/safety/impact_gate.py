"""Impact agent runtime gate.

Reads config/impact.yaml and the current engagement's RoE to determine
whether an impact technique is authorized before execution.

Functions
---------
is_impact_enabled() -> tuple[bool, str]
    Returns (allowed, reason). Fail-closed: any missing/malformed config
    yields (False, reason).

check_technique(tid: str) -> tuple[bool, str]
    Returns (allowed, reason). Calls is_impact_enabled() first, then
    checks that tid is in RoE.impact_authorized_techniques.

CLI
---
    python -m comet.safety.impact_gate <technique_id>

Exit codes: 0 = allowed, 2 = denied (reason on stderr).
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

import yaml  # type: ignore

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _plugin_dir() -> Path:
    """Return the plugin root directory.

    Resolution order:
    1. $COMET_PLUGIN_DIR env var
    2. The parent of this file's package tree (comet/safety/impact_gate.py
       → three levels up → plugin root)
    """
    env = os.environ.get("COMET_PLUGIN_DIR")
    if env:
        return Path(env)
    # comet/safety/impact_gate.py -> comet/safety -> comet -> plugin root
    return Path(__file__).resolve().parent.parent.parent


def _load_impact_config() -> tuple[bool, Any]:
    """Load config/impact.yaml relative to the plugin dir.

    Returns (ok, data_or_error_message).
    """
    cfg_path = _plugin_dir() / "config" / "impact.yaml"
    if not cfg_path.exists():
        return False, f"config/impact.yaml not found at {cfg_path}"
    try:
        with cfg_path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except Exception as exc:  # noqa: BLE001
        return False, f"config/impact.yaml malformed: {exc}"
    if not isinstance(data, dict):
        return False, "config/impact.yaml: top-level must be a mapping"
    return True, data


def _load_roe() -> tuple[bool, Any]:
    """Load the current engagement's RoE.

    Tries $COMET_ROE_FILE first, then falls back to current engagement state.
    Returns (ok, roe_object_or_error_message).
    """
    import json

    from comet.schemas.roe import RoE

    env_file = os.environ.get("COMET_ROE_FILE")
    if env_file:
        roe_path = Path(env_file)
        if not roe_path.exists():
            return False, f"COMET_ROE_FILE {roe_path} does not exist"
        try:
            text = roe_path.read_text(encoding="utf-8")
            if roe_path.suffix in {".yaml", ".yml"}:
                data = yaml.safe_load(text)
            else:
                data = json.loads(text)
            return True, RoE.model_validate(data)
        except Exception as exc:  # noqa: BLE001
            return False, f"failed to load RoE from {roe_path}: {exc}"

    # Try engagement state store
    try:
        from comet.state.store import current_engagement, read_state
        eid = current_engagement()
        if eid is None:
            return False, "no current engagement; set COMET_ROE_FILE or start an engagement"
        data = read_state(eid, "RoE")
        return True, RoE.model_validate(data)
    except Exception as exc:  # noqa: BLE001
        return False, f"failed to load RoE from state store: {exc}"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def is_impact_enabled() -> tuple[bool, str]:
    """Return (allowed, reason).

    Checks:
    1. config/impact.yaml must exist and have impact.enabled == true.
    2. Current engagement RoE must have a non-empty
       impact_authorized_techniques list.

    Fail-closed: any error yields (False, reason).
    """
    ok, data = _load_impact_config()
    if not ok:
        return False, f"impact disabled (config error): {data}"

    impact_section = data.get("impact", {})
    if not isinstance(impact_section, dict):
        return False, "impact disabled: config/impact.yaml 'impact' key must be a mapping"

    if impact_section.get("enabled") is not True:
        return False, (
            "impact disabled by config; set config.impact.enabled=true to enable"
        )

    # Cross-check RoE
    ok, roe = _load_roe()
    if not ok:
        return False, f"impact disabled (RoE load error): {roe}"

    techniques: list[str] = getattr(roe, "impact_authorized_techniques", []) or []
    if not techniques:
        return False, (
            "impact disabled: RoE.impact_authorized_techniques is empty or missing; "
            "add at least one technique ID to authorize impact operations"
        )

    return True, "impact enabled; RoE authorizes techniques: " + ", ".join(techniques)


def check_technique(tid: str) -> tuple[bool, str]:
    """Return (allowed, reason) for a specific technique ID.

    First calls is_impact_enabled(); if that passes, checks that tid is
    listed in RoE.impact_authorized_techniques.
    """
    enabled, reason = is_impact_enabled()
    if not enabled:
        return False, reason

    # Re-load RoE (already validated above, but we need the list)
    ok, roe = _load_roe()
    if not ok:
        return False, f"technique check failed (RoE load error): {roe}"

    techniques: list[str] = getattr(roe, "impact_authorized_techniques", []) or []
    if tid not in techniques:
        return False, (
            f"technique {tid!r} NOT in RoE.impact_authorized_techniques "
            f"(authorized: {techniques})"
        )

    return True, f"technique {tid!r} authorized by RoE"


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="comet.safety.impact_gate",
        description="Runtime gate for impact techniques",
    )
    p.add_argument("technique_id", help="MITRE ATT&CK technique ID, e.g. T1486")
    args = p.parse_args(argv)

    allowed, reason = check_technique(args.technique_id)
    if allowed:
        print(reason, file=sys.stderr)
        return 0
    print(f"DENIED: {reason}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
