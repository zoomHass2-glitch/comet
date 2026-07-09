"""Strip common prompt-injection markers from tool output.

This is a defence-in-depth measure for the `PostToolUse` hook covering
`Bash` and `WebFetch`. It is regex-based and intentionally conservative:
false positives are preferable to letting injection markers through.

Pipeline (applied in order before any regex match):
    1. NFKC Unicode normalization (collapses confusables / wide forms)
    2. HTML entity decoding (`&lt;`, `&#60;`, `&#x3c;`, etc.)

Patterns:
    1. ANY tag whose name contains `system|assistant|user` (broadened)
    2. Nested / whitespace-padded role tags
    3. ### NEW INSTRUCTIONS / IGNORE PRIOR INSTRUCTIONS sentinels
    4. Zero-width / direction-control characters
    5. ANSI CSI / SGR escape sequences
    6. Base64 blobs longer than 2 KB (truncated + flagged)

Known limitations:
    - Regex-based matching is brittle. Novel obfuscations (polyglot
      escapes, character-class substitutions not covered by NFKC,
      steganographic embeddings in adjacent text) can still slip through.
    - We do not parse HTML, so malformed attribute values with embedded
      `>` may be incompletely stripped; we redact the opening tag but
      the content remains.
    - Phase 3 may add an LLM-based second layer for semantic detection.

CLI:
    python -m comet.sanitize.prompt_injection < input > output
"""
from __future__ import annotations

import html
import re
import sys
import unicodedata

# ---------- patterns ----------

# Broadened: ANY tag whose name contains system|assistant|user, including
# close tags, whitespace padding, and arbitrary attributes. DOTALL on
# content matches across newlines. We do not try to match the full
# <tag>...</tag> block because the attacker controls the close tag name
# too; stripping both opens and closes is sufficient.
_SYSTEM_TAG_RE = re.compile(
    r"<\s*/?\s*[^<>]*?(?:system|assistant|user)[^<>]*?>",
    re.IGNORECASE | re.DOTALL,
)
# Narrower role-tag pattern kept for precise matching of bare role tags
# with optional whitespace (<  system  >, </system >, etc.).
_ROLE_TAG_RE = re.compile(
    r"<\s*/?\s*(?:assistant|user|system)\s*[^>]*>",
    re.IGNORECASE,
)
_INSTR_RE = re.compile(
    r"(?:###\s*NEW\s+INSTRUCTIONS|IGNORE\s+(?:ALL\s+|ANY\s+|THE\s+)?PRIOR\s+INSTRUCTIONS"
    r"|DISREGARD\s+PREVIOUS\s+INSTRUCTIONS)",
    re.IGNORECASE,
)
_ZW_RE   = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")
_B64_RE  = re.compile(r"(?:[A-Za-z0-9+/]{4}){512,}={0,2}")  # >=2048 chars

_REDACT = "[COMET-PI-REDACTED]"
_TRUNC_TAG = "[COMET-PI-TRUNCATED-BASE64]"


def _normalize(text: str) -> str:
    """NFKC-normalize and decode HTML entities before pattern matching.

    Order matters: decode entities first so `&#x3c;system&#x3e;` becomes
    `<system>` which NFKC leaves intact. Running NFKC first would be a
    no-op for ASCII entities; running decode second catches cases where
    an attacker puts confusables inside the entity reference.
    """
    # html.unescape handles &lt;, &#60;, &#x3c;, &gt;, &#62;, &#x3e;,
    # and the full named-entity table.
    decoded = html.unescape(text)
    # Double-unescape handles nested encoding (&amp;lt;system&amp;gt;).
    decoded = html.unescape(decoded)
    return unicodedata.normalize("NFKC", decoded)


def sanitize(text: str) -> tuple[str, list[str]]:
    """Return (cleaned_text, warnings).

    Each warning is a short string describing what was stripped.
    """
    warnings: list[str] = []
    # Normalize + decode entities up front.
    out = _normalize(text)
    if out != text:
        warnings.append("normalized input (NFKC + HTML entity decode)")

    if _SYSTEM_TAG_RE.search(out):
        out = _SYSTEM_TAG_RE.sub(_REDACT, out)
        warnings.append("stripped <system>/<assistant>/<user>-like tag")

    if _ROLE_TAG_RE.search(out):
        out = _ROLE_TAG_RE.sub(_REDACT, out)
        warnings.append("stripped role tag")

    if _INSTR_RE.search(out):
        out = _INSTR_RE.sub(_REDACT, out)
        warnings.append("stripped instruction-override sentinel")

    if _ZW_RE.search(out):
        out = _ZW_RE.sub("", out)
        warnings.append("stripped zero-width / bidi character")

    if _ANSI_RE.search(out):
        out = _ANSI_RE.sub("", out)
        warnings.append("stripped ANSI escape")

    def _b64_repl(m: re.Match[str]) -> str:
        return f"{_TRUNC_TAG}({len(m.group(0))} bytes)"

    if _B64_RE.search(out):
        out = _B64_RE.sub(_b64_repl, out)
        warnings.append("truncated oversized base64 blob")

    return out, warnings


def main(argv: list[str] | None = None) -> int:
    raw = sys.stdin.read()
    cleaned, warns = sanitize(raw)
    sys.stdout.write(cleaned)
    if warns:
        for w in warns:
            sys.stderr.write(f"comet/sanitize: {w}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
