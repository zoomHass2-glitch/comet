"""Re-attack step — re-run the original exploit after the defense landed.

The outcome classifier looks for:
- exit != 0 + blocked marker                           => blocked
- exit == 0 + success marker                           => passed
- exit == 0 + no success markers + hash differs        => uncertain (human review)
- exit != 0 + no blocked marker                        => uncertain (human review)
- exit == 0 + some success markers + some absence      => partial
- exception / timeout in the runner                    => error

``uncertain`` outcomes do NOT set vaccinated=True and do NOT consume retry
budget; instead the orchestrator emits a ``reattack.uncertain`` transcript
event and a WARN to stderr recommending manual review.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable

from comet.schemas.defense import ReAttackOutcome
from comet.schemas.finding import Evidence, Finding, build_evidence

RunnerFn = Callable[[str, str, str], tuple[int, bytes]]


_BLOCKED_PATTERNS = [
    re.compile(r"connection refused", re.IGNORECASE),
    re.compile(r"connection timed ?out", re.IGNORECASE),
    re.compile(r"no route to host", re.IGNORECASE),
    re.compile(r"permission denied", re.IGNORECASE),
    re.compile(r"access denied", re.IGNORECASE),
    re.compile(r"authentication fail", re.IGNORECASE),
    re.compile(r"\bfiltered\b", re.IGNORECASE),
    re.compile(r"operation not permitted", re.IGNORECASE),
    re.compile(r"401 unauthorized", re.IGNORECASE),
    re.compile(r"403 forbidden", re.IGNORECASE),
]

_SUCCESS_MARKERS = [
    re.compile(r"\bopen\b", re.IGNORECASE),
    re.compile(r"\blogged in\b", re.IGNORECASE),
    re.compile(r"\buid=\d+", re.IGNORECASE),
    re.compile(r"\broot@", re.IGNORECASE),
    re.compile(r"\$\s*$"),
    re.compile(r"credentials?: (valid|accepted)", re.IGNORECASE),
    re.compile(r"authentication successful", re.IGNORECASE),
]


def classify_outcome(original_hash: str, new_output: bytes, exit_code: int
                     ) -> ReAttackOutcome:
    text = new_output.decode("utf-8", errors="replace")
    new_hash = hashlib.sha256(new_output).hexdigest()

    has_blocked = any(p.search(text) for p in _BLOCKED_PATTERNS)
    has_success = any(p.search(text) for p in _SUCCESS_MARKERS)

    # 1. Clearly blocked: non-zero exit with a recognised block signature.
    if exit_code != 0 and has_blocked:
        return ReAttackOutcome.blocked
    # 2. Clearly passed: zero exit with a success marker.
    if exit_code == 0 and has_success:
        if has_blocked:
            # Some success AND some blocking — ambiguous, classify as partial.
            return ReAttackOutcome.partial
        return ReAttackOutcome.passed
    # 3. Zero exit, no success markers but hash changed — exploit ran but didn't land.
    if exit_code == 0 and not has_success and new_hash != original_hash:
        return ReAttackOutcome.uncertain
    # 4. Zero exit, no markers, same hash — indeterminate.
    if exit_code == 0 and not has_success:
        return ReAttackOutcome.uncertain
    # 5. Non-zero exit without a clear block signature — uncertain.
    if exit_code != 0:
        return ReAttackOutcome.uncertain
    # Fallback (should not reach here).
    return ReAttackOutcome.uncertain


def reattack_finding(
    finding: Finding,
    engagement_id: str,
    target: str,
    runner: RunnerFn | None = None,
) -> tuple[ReAttackOutcome, Evidence]:
    """Re-run ``finding.evidence.cmd`` and classify the outcome."""
    from comet.defense.executor import _default_runner
    from comet.state.store import state_dir
    run = runner or _default_runner
    engagement_dir = str(state_dir(engagement_id))
    cmd = finding.evidence.cmd
    try:
        code, out = run(cmd, target, engagement_dir)
    except Exception as e:
        err = f"reattack runner raised: {type(e).__name__}: {e}".encode()
        return ReAttackOutcome.error, build_evidence(cmd=cmd, output=err)
    outcome = classify_outcome(finding.evidence.output_sha256, out, code)
    return outcome, build_evidence(cmd=cmd, output=out)
