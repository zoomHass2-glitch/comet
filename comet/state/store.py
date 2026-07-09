"""Encrypted per-engagement state I/O.

Storage layout:

    <cwd>/.omc/state/comet/<engagement_id>/<name>.json[.enc]

Encryption: prefer `age` (with `age-keygen`) if available, else
`openssl enc -aes-256-cbc`. Falls back to plaintext only when neither binary
is present, or when COMET_PLAINTEXT=1 is set explicitly.

Keys (both auto-generated, chmod 600, kept out of the repo):
    ~/.claude/.comet.key       32-byte secret — openssl passphrase + HMAC key
    ~/.claude/.comet-age.key   age X25519 identity (recipient/identity mode)

CLI:
    python -m comet.state.store list
    python -m comet.state.store read   <engagement_id> <name>
    python -m comet.state.store write  <engagement_id> <name>   # data on stdin
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import warnings
from pathlib import Path
from typing import Any

# ---------- paths ----------

_KEY_PATH = Path.home() / ".claude" / ".comet.key"
_AGE_IDENTITY_PATH = Path.home() / ".claude" / ".comet-age.key"
_STATE_ROOT_NAME = ".omc/state/comet"


def _state_root(cwd: Path | None = None) -> Path:
    cwd = cwd or Path.cwd()
    return cwd / _STATE_ROOT_NAME


def _windows_restrict_acl(path: Path) -> None:
    """Best-effort ACL restriction on Windows: remove inheritance, grant current
    user full control. Suppresses all errors — this is advisory hardening only.
    """
    if sys.platform != "win32":
        return
    user = os.environ.get("USERNAME")
    if not user:
        return
    try:
        subprocess.run(
            ["icacls", str(path), "/inheritance:r",
             "/grant:r", f"{user}:(F)"],
            check=False,
            capture_output=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def state_dir(engagement_id: str, cwd: Path | None = None, create: bool = True) -> Path:
    """Return (and optionally create) the state dir for an engagement."""
    if not engagement_id or "/" in engagement_id or ".." in engagement_id:
        raise ValueError(f"invalid engagement_id: {engagement_id!r}")
    p = _state_root(cwd) / engagement_id
    if create:
        p.mkdir(parents=True, exist_ok=True)
        # 0o700 if the platform supports it (no-op on Windows)
        try:
            os.chmod(p, 0o700)
        except (OSError, NotImplementedError):
            pass
        # Best-effort Windows ACL hardening.
        _windows_restrict_acl(p)
    return p


# ---------- key management ----------

def _ensure_key() -> Path:
    """Make sure ~/.claude/.comet.key exists; create with 256 random bits."""
    _KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not _KEY_PATH.exists():
        _KEY_PATH.write_bytes(secrets.token_bytes(32))
        try:
            os.chmod(_KEY_PATH, 0o600)
        except (OSError, NotImplementedError):
            pass
    return _KEY_PATH


# ---------- encryption backends ----------

def _have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def _backend() -> tuple[str, bool]:
    """Return (backend_name, user_opted_in_to_plaintext).

    backend_name is 'age', 'openssl', or 'plaintext'.
    user_opted_in_to_plaintext is True only when COMET_PLAINTEXT=1 was explicitly set.
    """
    if os.environ.get("COMET_PLAINTEXT") == "1":
        return "plaintext", True
    # age needs both the `age` binary and `age-keygen` (identity generation).
    if _have("age") and _have("age-keygen"):
        return "age", False
    if _have("openssl"):
        return "openssl", False
    return "plaintext", False


def _ensure_age_identity() -> tuple[Path, str]:
    """Ensure an age X25519 identity exists; return (identity_path, recipient).

    age passphrase mode (`age -p`) reads from the controlling terminal and
    cannot be driven non-interactively, so Comet uses recipient/identity mode
    instead: a keypair is generated once with `age-keygen` and reused. Raises
    RuntimeError if `age-keygen` is unavailable so callers can fall back.
    """
    if not _have("age-keygen"):
        raise RuntimeError("age-keygen not found; cannot use the age backend")
    if not _AGE_IDENTITY_PATH.exists():
        _AGE_IDENTITY_PATH.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["age-keygen", "-o", str(_AGE_IDENTITY_PATH)],
            capture_output=True, check=True,
        )
        try:
            os.chmod(_AGE_IDENTITY_PATH, 0o600)
        except (OSError, NotImplementedError):
            pass
    proc = subprocess.run(
        ["age-keygen", "-y", str(_AGE_IDENTITY_PATH)],
        capture_output=True, check=True, text=True,
    )
    recipient = proc.stdout.strip()
    if not recipient.startswith("age1"):
        raise RuntimeError(f"age-keygen produced an unexpected recipient: {recipient!r}")
    return _AGE_IDENTITY_PATH, recipient


def _warn_plaintext_fallback() -> None:
    """Emit a loud warning when falling back to plaintext without user consent."""
    msg = (
        "COMET SECURITY WARNING: no encryption binary found — state is stored in PLAINTEXT. "
        "Install 'age' (https://age-encryption.org) or OpenSSL to enable encryption. "
        "Set COMET_PLAINTEXT=1 to silence this warning (acknowledges plaintext storage)."
    )
    print(f"WARNING: {msg}", file=sys.stderr)
    warnings.warn(msg, stacklevel=3)


def _encrypt(data: bytes) -> tuple[bytes, str]:
    """Return (ciphertext, backend_used)."""
    backend, user_opted_in = _backend()
    if backend == "plaintext":
        if not user_opted_in:
            _warn_plaintext_fallback()
        return data, "plaintext"
    if backend == "age":
        # Recipient/identity mode — works non-interactively (unlike `age -p`).
        _identity, recipient = _ensure_age_identity()
        proc = subprocess.run(
            ["age", "-e", "-r", recipient, "-a"],
            input=data,
            capture_output=True,
            check=True,
        )
        return proc.stdout, "age"
    key = _ensure_key()
    # openssl — pass key via environment, never via argv, to avoid leaking in ps/proc
    passphrase = key.read_bytes().hex()
    proc = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-salt", "-base64",
         "-pass", "env:COMET_PASS"],
        input=data,
        capture_output=True,
        check=True,
        env={**os.environ, "COMET_PASS": passphrase},
    )
    return proc.stdout, "openssl"


def _decrypt(blob: bytes, backend: str) -> bytes:
    if backend == "plaintext":
        if os.environ.get("COMET_PLAINTEXT") != "1":
            _warn_plaintext_fallback()
        return blob
    if backend == "age":
        identity, _recipient = _ensure_age_identity()
        proc = subprocess.run(
            ["age", "-d", "-i", str(identity)],
            input=blob,
            capture_output=True,
            check=True,
        )
        return proc.stdout
    key = _ensure_key()
    passphrase = key.read_bytes().hex()
    # openssl — pass key via environment, never via argv, to avoid leaking in ps/proc
    proc = subprocess.run(
        ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-salt", "-base64",
         "-pass", "env:COMET_PASS"],
        input=blob,
        capture_output=True,
        check=True,
        env={**os.environ, "COMET_PASS": passphrase},
    )
    return proc.stdout


# ---------- atomic file ops ----------

def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# ---------- public API ----------

def write_state(engagement_id: str, name: str, data: dict[str, Any]) -> Path:
    """Atomically write `data` as <name>.json[.enc] for the engagement."""
    sd = state_dir(engagement_id)
    raw = json.dumps(data, sort_keys=True, indent=2, default=str).encode("utf-8")
    blob, backend = _encrypt(raw)
    suffix = ".json" if backend == "plaintext" else f".json.{backend}"
    out = sd / f"{name}{suffix}"
    _atomic_write(out, blob)
    # Drop a sibling marker so reads know the backend without sniffing.
    _atomic_write(sd / f".{name}.backend", backend.encode("utf-8"))
    return out


def read_state(engagement_id: str, name: str) -> dict[str, Any]:
    """Read and decrypt <name>.json[.enc] for the engagement."""
    sd = state_dir(engagement_id, create=False)
    if not sd.exists():
        raise FileNotFoundError(f"engagement {engagement_id!r} has no state dir")
    backend_marker = sd / f".{name}.backend"
    if backend_marker.exists():
        backend = backend_marker.read_text(encoding="utf-8").strip()
    else:
        # Sniff
        if (sd / f"{name}.json.age").exists():
            backend = "age"
        elif (sd / f"{name}.json.openssl").exists():
            backend = "openssl"
        elif (sd / f"{name}.json").exists():
            backend = "plaintext"
        else:
            raise FileNotFoundError(f"no state {name!r} for engagement {engagement_id!r}")
    suffix = ".json" if backend == "plaintext" else f".json.{backend}"
    blob = (sd / f"{name}{suffix}").read_bytes()
    raw = _decrypt(blob, backend)
    return json.loads(raw.decode("utf-8"))


def list_engagements(cwd: Path | None = None) -> list[str]:
    root = _state_root(cwd)
    if not root.exists():
        return []
    return sorted(p.name for p in root.iterdir() if p.is_dir())


def current_engagement(cwd: Path | None = None) -> str | None:
    """Return the engagement marked as current, or the most recently modified one."""
    root = _state_root(cwd)
    marker = root / "CURRENT"
    if marker.exists():
        return marker.read_text(encoding="utf-8").strip()
    engagements = list_engagements(cwd)
    if not engagements:
        return None
    # Pick most recently modified
    return max(engagements, key=lambda e: (root / e).stat().st_mtime)


# ---------- CLI ----------

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="comet-state", description="Comet state store CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="List engagement IDs")
    sub.add_parser("current", help="Print current engagement ID")
    r = sub.add_parser("read", help="Read named state for engagement")
    r.add_argument("engagement_id")
    r.add_argument("name")
    w = sub.add_parser("write", help="Write named state (JSON on stdin)")
    w.add_argument("engagement_id")
    w.add_argument("name")
    args = p.parse_args(argv)

    if args.cmd == "list":
        for e in list_engagements():
            print(e)
        return 0
    if args.cmd == "current":
        cur = current_engagement()
        if cur is None:
            print("(no engagements)", file=sys.stderr)
            return 1
        print(cur)
        return 0
    if args.cmd == "read":
        data = read_state(args.engagement_id, args.name)
        json.dump(data, sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
        return 0
    if args.cmd == "write":
        data = json.load(sys.stdin)
        out = write_state(args.engagement_id, args.name, data)
        print(str(out), file=sys.stderr)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
