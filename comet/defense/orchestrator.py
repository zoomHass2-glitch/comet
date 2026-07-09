"""Vaccine loop orchestrator — offensive -> defensive -> re-test.

Entry point: ``run_vaccine(finding, config, engagement_id, target)``.
CLI: ``python -m comet.defense.orchestrator <finding_id>``.

The orchestrator:
  1. refuses any finding whose zfp_status != confirmed
  2. pulls a DefenseBrief
  3. materializes each recommendation into a DefenseAction
  4. executes + verifies each action
  5. re-runs the original exploit via reattack.reattack_finding
  6. if blocked -> vaccinated=True, writes vaccines/V-<finding>.md
  7. otherwise retries up to config.vaccine.retry_budget
  8. persists VaccineResult + appends transcript events throughout.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from comet.defense import action_templates
from comet.defense import brief as brief_mod
from comet.defense.executor import execute_action
from comet.defense.reattack import reattack_finding
from comet.schemas.defense import DefenseAction, ReAttackOutcome, VaccineResult
from comet.schemas.finding import Finding, ZFPStatus
from comet.state.store import current_engagement, state_dir
from comet.state.transcript import append_transcript

RunnerFn = Callable[[str, str, str], tuple[int, bytes]]


# ---------- config ----------

def load_config() -> dict[str, Any]:
    """Merge ``config/default.yaml`` with optional ``./comet.yaml`` override."""
    plugin_dir = Path(__file__).resolve().parent.parent.parent
    default_path = plugin_dir / "config" / "default.yaml"
    with default_path.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    local = Path.cwd() / "comet.yaml"
    if local.exists():
        with local.open("r", encoding="utf-8") as fh:
            overrides = yaml.safe_load(fh) or {}
        _deep_merge(cfg, overrides)
    return cfg


def _deep_merge(dst: dict, src: dict) -> None:
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge(dst[k], v)
        else:
            dst[k] = v


# ---------- IO helpers ----------

def _load_finding(engagement_id: str, finding_id: str) -> Finding:
    fpath = state_dir(engagement_id) / "findings" / f"{finding_id}.json"
    if not fpath.exists():
        raise FileNotFoundError(f"finding not found: {fpath}")
    raw = json.loads(fpath.read_text(encoding="utf-8"))
    return Finding.model_validate(raw)


def _next_action_id(engagement_id: str) -> str:
    ddir = state_dir(engagement_id) / "defense"
    ddir.mkdir(parents=True, exist_ok=True)
    n = 1
    for p in ddir.glob("DA-*.json"):
        try:
            val = int(p.stem.split("-", 1)[1])
            if val >= n:
                n = val + 1
        except (ValueError, IndexError):
            continue
    return f"DA-{n:04d}"


def _vaccines_dir(engagement_id: str) -> Path:
    p = state_dir(engagement_id) / "vaccines"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _write_vaccine_artifact(
    engagement_id: str,
    finding: Finding,
    actions: list[DefenseAction],
    result: VaccineResult,
) -> Path:
    vdir = _vaccines_dir(engagement_id)
    md = vdir / f"V-{finding.id}.md"
    lines = [
        f"# Vaccine {finding.id}",
        "",
        f"- technique: `{finding.technique_id}`",
        f"- vaccinated: **{result.vaccinated}**",
        f"- reattack outcome: `{result.reattack_outcome.value}`",
        f"- retries: {result.retries}",
        f"- completed_at: {result.completed_at.isoformat()}",
        "",
        "## Defense actions",
        "",
    ]
    for a in actions:
        lines.append(
            f"- `{a.id}` {a.action_type} target=`{a.target}` status={a.status}"
        )
    lines.append("")
    lines.append("## Reattack evidence")
    lines.append("")
    if result.reattack_evidence is not None:
        lines.append(f"- cmd: `{result.reattack_evidence.cmd}`")
        lines.append(f"- sha256: `{result.reattack_evidence.output_sha256}`")
        ex = result.reattack_evidence.stdout_excerpt or ""
        if ex:
            lines.append("")
            lines.append("```")
            lines.append(ex[:512])
            lines.append("```")
    md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return md


def _write_result(engagement_id: str, finding_id: str,
                  result: VaccineResult) -> Path:
    vdir = _vaccines_dir(engagement_id)
    out = vdir / f"{finding_id}.json"
    blob = result.model_dump_json(indent=2).encode("utf-8")
    tmp = out.with_suffix(".tmp")
    tmp.write_bytes(blob)
    os.replace(tmp, out)
    return out


# ---------- main loop ----------

def run_vaccine(
    finding: Finding,
    config: dict[str, Any],
    engagement_id: str,
    target: str,
    runner: RunnerFn | None = None,
) -> VaccineResult:
    """Run the vaccine loop for a single confirmed finding."""
    if finding.zfp_status != ZFPStatus.confirmed:
        raise ValueError(
            f"vaccine refuses finding {finding.id}: "
            f"zfp_status={finding.zfp_status.value} (need 'confirmed')"
        )

    vaccine_cfg = (config.get("vaccine") or {})
    retry_budget = int(vaccine_cfg.get("retry_budget", 3))

    append_transcript(engagement_id, {
        "kind": "vaccine.start",
        "finding_ref": finding.id,
        "technique_id": finding.technique_id,
        "retry_budget": retry_budget,
    })

    recs_source = brief_mod.from_finding(finding).recommended_actions
    # Duplicate recs for retries (we cycle through them)
    all_actions: list[DefenseAction] = []
    actions_taken: list[str] = []
    outcome = ReAttackOutcome.error
    reattack_ev = None
    vaccinated = False
    retries = 0          # counts successful execute+reattack cycles (retry budget)
    build_failures = 0   # M3: build failures do NOT consume retry budget

    # M3: attempts = successful build+execute cycles; retry budget guards attempts only.
    attempts = 0
    loop_iter = 0
    while attempts < max(retry_budget, 1) and recs_source:
        rec = recs_source[loop_iter % len(recs_source)]
        loop_iter += 1
        # Materialize — build failures don't consume retry budget (M3)
        try:
            tmpl = action_templates.build(
                rec["action_type"], rec.get("parameters", {}),
            )
        except (ValueError, NotImplementedError) as e:
            build_failures += 1
            append_transcript(engagement_id, {
                "kind": "vaccine.skip",
                "reason": f"template build failed: {e}",
                "loop_iter": loop_iter,
                "build_failures": build_failures,
            })
            continue

        action = DefenseAction(
            id=_next_action_id(engagement_id),
            finding_ref=finding.id,
            action_type=rec["action_type"],
            target=rec["target"],
            parameters=rec.get("parameters", {}),
            execute_cmd=tmpl["execute_cmd"],
            verify_cmd=tmpl["verify_cmd"],
            rollback_cmd=tmpl["rollback_cmd"],
        )
        all_actions.append(action)
        action = execute_action(
            action, engagement_id=engagement_id,
            target=target, runner=runner,
        )
        # attempts increments only on successful build (M3)
        attempts += 1
        if action.status == "verified":
            actions_taken.append(action.id)
            # Reattack
            outcome, reattack_ev = reattack_finding(
                finding, engagement_id=engagement_id,
                target=target, runner=runner,
            )
            if outcome == ReAttackOutcome.uncertain:
                # uncertain: human-in-the-loop gate — do NOT set vaccinated,
                # do NOT consume retry budget, emit warn and event.
                append_transcript(engagement_id, {
                    "kind": "reattack.uncertain",
                    "finding_ref": finding.id,
                    "outcome": outcome.value,
                    "attempt": attempts,
                })
                print(
                    f"WARN: reattack outcome=uncertain for {finding.id} — "
                    "manual review recommended before marking vaccinated",
                    file=sys.stderr,
                )
                # Do not increment retries (human gate); break out of loop.
                break
            append_transcript(engagement_id, {
                "kind": "reattack.outcome",
                "finding_ref": finding.id,
                "outcome": outcome.value,
                "attempt": attempts,
            })
            if outcome == ReAttackOutcome.blocked:
                vaccinated = True
                break
        retries = attempts

    result = VaccineResult(
        finding_ref=finding.id,
        actions_taken=actions_taken,
        reattack_outcome=outcome,
        reattack_evidence=reattack_ev,
        vaccinated=vaccinated,
        retries=retries,
        completed_at=datetime.now(timezone.utc),
    )
    _write_result(engagement_id, finding.id, result)
    if vaccinated:
        _write_vaccine_artifact(engagement_id, finding, all_actions, result)

    append_transcript(engagement_id, {
        "kind": "vaccine.complete",
        "finding_ref": finding.id,
        "vaccinated": vaccinated,
        "outcome": outcome.value,
        "retries": retries,
    })
    return result


# ---------- CLI ----------

def _default_target_for(engagement_id: str) -> str:
    """Read RoE for the first allowed target; callers can override via --target."""
    try:
        from comet.state.store import read_state
        roe = read_state(engagement_id, "RoE")
        targets = roe.get("allowed_targets") or []
        if targets:
            return str(targets[0]).split("/")[0]
    except Exception:
        pass
    return os.environ.get("TARGET", "127.0.0.1")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="comet-vaccine", description="Run the Comet vaccine loop",
    )
    p.add_argument("finding_id", help="Finding id e.g. F-0001")
    p.add_argument("--engagement", default=None,
                   help="Engagement id (default: current)")
    p.add_argument("--target", default=None,
                   help="Target host/CIDR (default: from RoE)")
    args = p.parse_args(argv)

    eid = args.engagement or current_engagement()
    if not eid:
        print("no current engagement", file=sys.stderr)
        return 2
    finding = _load_finding(eid, args.finding_id)
    cfg = load_config()
    target = args.target or _default_target_for(eid)

    try:
        result = run_vaccine(finding, cfg, eid, target)
    except ValueError as e:
        # M4: emit VACCINE COMPLETE sentinel on refusal path so callers can parse it.
        print(
            f"VACCINE COMPLETE: vaccinated=False outcome=error refusal={e}",
            file=sys.stderr,
        )
        print(f"refused: {e}", file=sys.stderr)
        return 3

    json.dump(result.model_dump(mode="json"), sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")
    print(
        f"VACCINE COMPLETE: vaccinated={result.vaccinated} "
        f"outcome={result.reattack_outcome.value}",
        file=sys.stderr,
    )
    return 0 if result.vaccinated else 1


if __name__ == "__main__":
    raise SystemExit(main())
