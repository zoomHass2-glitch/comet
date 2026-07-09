"""Headless Claude outbound: spawn `claude -p <prompt>` for Python-side LLM calls.

This is the OUTBOUND channel (Python code -> Claude), inverse to the plugin
(inbound: Claude -> Python). Used for tasks the core wants to offload:
finding triage, evidence summarization, etc.

Security:
    - `prompt` is run through `comet.sanitize.prompt_injection.sanitize()` AND
      `comet.c2.audit._redact_secrets()` before ever touching the subprocess.
    - `subprocess.run` is called with an argv list — never `shell=True`.
    - Output is capped at `max_chars` and truncated with a marker.
    - If `claude` CLI is not on PATH, raise `ClaudeCLINotFound`.
    - If `COMET_HEADLESS_DISABLE=1`, raise `HeadlessDisabled` before any spawn —
      this is the operator's fast kill switch for the outbound LLM channel.

Transcript:
    One line per call, shape:
        {"action": "claude.ask",
         "prompt_hash": "<sha256>",
         "duration_ms": <int>,
         "chars_out": <int>}
    The prompt text is NEVER written to the transcript (may contain PII /
    secrets even after redaction). Only its SHA-256 hash is recorded.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import time

from comet.c2.audit import _redact_secrets
from comet.sanitize.prompt_injection import sanitize
from comet.state.store import current_engagement
from comet.state.transcript import append_transcript


class ClaudeCLINotFound(RuntimeError):
    """Raised when the `claude` CLI is not on PATH."""


class HeadlessDisabled(RuntimeError):
    """Raised when COMET_HEADLESS_DISABLE=1."""


_TRUNCATION_MARKER = "... [truncated]"


def _truncate(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    keep = max(0, max_chars - len(_TRUNCATION_MARKER))
    return text[:keep] + _TRUNCATION_MARKER


def ask(
    prompt: str,
    *,
    system: str | None = None,
    timeout: int = 60,
    max_chars: int = 8192,
) -> str:
    """Ask Claude via `claude -p`. Returns stdout (capped at max_chars).

    Raises:
        HeadlessDisabled: COMET_HEADLESS_DISABLE=1
        ClaudeCLINotFound: `claude` not on PATH
        TimeoutError: subprocess exceeded `timeout` seconds
        RuntimeError: claude exited non-zero
    """
    if os.environ.get("COMET_HEADLESS_DISABLE") == "1":
        raise HeadlessDisabled(
            "COMET_HEADLESS_DISABLE=1 — headless Claude outbound is disabled"
        )
    claude = shutil.which("claude")
    if not claude:
        raise ClaudeCLINotFound(
            "`claude` CLI not on PATH. Install via: "
            "https://docs.claude.com/en/docs/claude-code/quickstart"
        )

    # Sanitize and redact BEFORE spawning the subprocess.
    cleaned, _warnings = sanitize(prompt)
    cleaned = _redact_secrets(cleaned)
    # Belt-and-braces: also redact the system prompt if provided.
    cleaned_system = _redact_secrets(sanitize(system)[0]) if system else None

    prompt_hash = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()

    argv = [claude, "-p", cleaned]
    if cleaned_system:
        argv.extend(["--system-prompt", cleaned_system])

    start = time.monotonic()
    try:
        proc = subprocess.run(
            argv,  # argv list — never shell=True
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise TimeoutError(f"claude -p timed out after {timeout}s") from e
    duration_ms = int((time.monotonic() - start) * 1000)

    if proc.returncode != 0:
        err = _redact_secrets((proc.stderr or "")[:500])
        raise RuntimeError(
            f"claude -p exited {proc.returncode}: {err}"
        )

    out = _truncate(proc.stdout or "", max_chars)

    # Best-effort transcript: NEVER write the prompt itself.
    try:
        eid = os.environ.get("COMET_ENGAGEMENT") or current_engagement()
        if eid:
            append_transcript(eid, {
                "action": "claude.ask",
                "prompt_hash": prompt_hash,
                "duration_ms": duration_ms,
                "chars_out": len(out),
            })
    except Exception:
        # Transcript must never break the call path.
        pass

    return out
