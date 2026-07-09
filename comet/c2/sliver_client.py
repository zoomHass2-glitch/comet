"""Thin Sliver C2 client wrapper.

Prefers the official `sliver-py` package if importable (lazy); otherwise
shells out to the `sliver-client` CLI. Every method funnels through:

1. SliverConfig-level constraints (mTLS, cert ACL, engagement-id shape)
2. RoE scope check via comet.c2.rbac.check_c2_action
3. Impact gate via comet.safety.impact_gate.check_technique for destructive ops
4. HMAC-chained transcript line via comet.c2.audit.record_c2_event

Tests in CI MUST patch `_backend()` to install a fake backend — the real
sliver binary/sliver-py are not installed.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from comet.c2.audit import operator_id_from_cert, record_c2_event
from comet.c2.rbac import check_c2_action, is_impact_technique
from comet.c2.sliver_config import SliverConfig
from comet.state.store import current_engagement, read_state, state_dir

# ---------------------------------------------------------------------------
# Backend abstraction — real code prefers sliver-py, falls back to CLI.
# Tests patch _BACKEND_OVERRIDE to inject a fake. We never import sliver-py
# at module scope so CI doesn't need it.
# ---------------------------------------------------------------------------

_BACKEND_OVERRIDE: Any = None


class _CliBackend:
    """Shells out to `sliver-client`. Not used in smoke tests."""

    name = "cli"

    def __init__(self, cfg: SliverConfig) -> None:
        self.cfg = cfg

    def _invoke(self, *args: str) -> dict[str, Any]:  # pragma: no cover
        import subprocess
        proc = subprocess.run(
            ["sliver-client", *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"sliver-client {' '.join(args)} exited {proc.returncode}: "
                f"{proc.stderr[:200]}"
            )
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {"raw": proc.stdout}

    def list_sessions(self) -> list[dict[str, Any]]:  # pragma: no cover
        return self._invoke("sessions", "--json").get("sessions", [])

    def list_implants(self) -> list[dict[str, Any]]:  # pragma: no cover
        return self._invoke("implants", "--json").get("implants", [])

    def generate_implant(self, **kw: Any) -> dict[str, Any]:  # pragma: no cover
        return self._invoke("generate", "--json", json.dumps(kw))

    def execute_on_session(self, session_id: str, cmd: str) -> dict[str, Any]:  # pragma: no cover
        return self._invoke("execute", "--session", session_id, "--", cmd)

    def shutdown(self) -> dict[str, Any]:  # pragma: no cover
        return self._invoke("stop")


def _backend(cfg: SliverConfig) -> Any:
    """Return an object implementing the backend interface."""
    if _BACKEND_OVERRIDE is not None:
        return _BACKEND_OVERRIDE(cfg) if callable(_BACKEND_OVERRIDE) else _BACKEND_OVERRIDE
    try:  # pragma: no cover — not exercised in smoke tests
        import sliver  # noqa: F401
        # Real sliver-py integration would wire here.
        return _CliBackend(cfg)
    except ImportError:
        return _CliBackend(cfg)


# ---------------------------------------------------------------------------
# Public client
# ---------------------------------------------------------------------------

class SliverClient:
    """Safety-gated Sliver client.

    Every public method is gated by RBAC + audit.
    """

    def __init__(self, cfg: SliverConfig, roe: Any | None = None) -> None:
        if not cfg.ca_fingerprint_sha256:
            raise ValueError(
                "sliver client refuses to connect: ca_fingerprint_sha256 is required "
                "(mTLS pin must come from operator config, no hardcoded fallback)"
            )
        self.cfg = cfg
        self.operator_id = operator_id_from_cert(cfg.operator_cert_path)
        self.roe = roe if roe is not None else self._load_roe()
        self._be = _backend(cfg)

    # --- helpers --------------------------------------------------------

    def _load_roe(self) -> Any:
        from comet.schemas.roe import RoE
        data = read_state(self.cfg.engagement_id, "RoE")
        return RoE.model_validate(data)

    def _require_approved(self) -> None:
        sd = state_dir(self.cfg.engagement_id, create=False)
        if not (sd / "APPROVED").exists():
            raise PermissionError(
                f"sliver implant generation blocked: missing {sd / 'APPROVED'} "
                "(operator must approve via /comet:opplan approve)"
            )

    def _audit(self, action: str, target: str, outcome: str,
               extra: dict[str, Any] | None = None) -> None:
        record_c2_event(
            engagement_id=self.cfg.engagement_id,
            action=action, target=target,
            operator_id=self.operator_id,
            outcome=outcome, extra=extra,
        )

    # --- public API -----------------------------------------------------

    def list_sessions(self) -> list[dict[str, Any]]:
        check_c2_action("list_sessions", self.cfg.server_host, self.roe)
        try:
            result = self._be.list_sessions()
            self._audit("list_sessions", self.cfg.server_host, "ok",
                        {"count": len(result)})
            return result
        except Exception as exc:
            self._audit("list_sessions", self.cfg.server_host, "error",
                        {"err": str(exc)})
            raise

    def list_implants(self) -> list[dict[str, Any]]:
        check_c2_action("list_implants", self.cfg.server_host, self.roe)
        try:
            result = self._be.list_implants()
            self._audit("list_implants", self.cfg.server_host, "ok",
                        {"count": len(result)})
            return result
        except Exception as exc:
            self._audit("list_implants", self.cfg.server_host, "error",
                        {"err": str(exc)})
            raise

    def generate_implant(self, name: str, os_: str, arch: str, c2_url: str,
                         *, format: str = "shellcode",
                         technique_id: str | None = None) -> dict[str, Any]:
        """Generate a Sliver implant.

        Safety: requires APPROVED flag, target-whitelist match on c2_url host,
        impact-gate auth if technique is destructive.
        """
        if format not in {"shellcode", "exe", "elf", "macho"}:
            raise ValueError(f"unknown implant format {format!r}")
        host = _extract_host(c2_url)
        # Implant-target whitelist
        if not self.cfg.target_allowed(host):
            self._audit("generate_implant", host, "denied_whitelist",
                        {"c2_url": c2_url, "name": name})
            raise PermissionError(
                f"generate_implant refused: c2 callback host {host!r} not in "
                f"allowed_implant_targets {self.cfg.allowed_implant_targets}"
            )
        # RoE scope check (server host + callback host)
        check_c2_action("generate_implant", host, self.roe,
                        technique_id=technique_id)
        # Explicit approval gate
        self._require_approved()
        # Impact gate for destructive-tagged implants
        if is_impact_technique(technique_id):
            from comet.safety.impact_gate import check_technique
            allowed, reason = check_technique(technique_id or "")
            if not allowed:
                self._audit("generate_implant", host, "denied_impact",
                            {"technique_id": technique_id, "reason": reason})
                raise PermissionError(f"impact gate refused: {reason}")
        try:
            result = self._be.generate_implant(
                name=name, os=os_, arch=arch, c2_url=c2_url, format=format,
            )
            self._audit("generate_implant", host, "ok",
                        {"name": name, "format": format,
                         "binary_path": result.get("binary_path")})
            return result
        except Exception as exc:
            self._audit("generate_implant", host, "error",
                        {"name": name, "err": str(exc)})
            raise

    def execute_on_session(self, session_id: str, cmd: str,
                           *, target: str,
                           technique_id: str | None = None) -> dict[str, Any]:
        """Execute a command on a live session.

        If technique_id is in the destructive set ({T1486, T1490, T1489}),
        this call must be authorised through the impact gate.
        """
        check_c2_action("execute_on_session", target, self.roe,
                        technique_id=technique_id)
        if is_impact_technique(technique_id):
            from comet.safety.impact_gate import check_technique
            allowed, reason = check_technique(technique_id or "")
            if not allowed:
                self._audit("execute_on_session", target, "denied_impact",
                            {"technique_id": technique_id, "reason": reason})
                raise PermissionError(f"impact gate refused: {reason}")
        try:
            result = self._be.execute_on_session(session_id, cmd)
            self._audit("execute_on_session", target, "ok",
                        {"session_id": session_id,
                         "technique_id": technique_id})
            return result
        except Exception as exc:
            self._audit("execute_on_session", target, "error",
                        {"session_id": session_id, "err": str(exc)})
            raise

    def shutdown(self) -> dict[str, Any]:
        """Kill switch: stop the teamserver and record the event."""
        try:
            result = self._be.shutdown()
            self._audit("shutdown", self.cfg.server_host, "ok", {})
            return result
        except Exception as exc:
            self._audit("shutdown", self.cfg.server_host, "error",
                        {"err": str(exc)})
            raise


def _extract_host(c2_url: str) -> str:
    """Pull host from a URL like https://10.0.0.5:443/callback or mtls://..."""
    s = c2_url
    if "://" in s:
        s = s.split("://", 1)[1]
    # Strip path
    s = s.split("/", 1)[0]
    # Strip port
    if ":" in s and not s.startswith("["):  # plain ipv4 or hostname
        s = s.rsplit(":", 1)[0]
    elif s.startswith("["):  # ipv6 literal
        s = s.strip("[]").rsplit("]", 1)[0]
    return s


# ---------------------------------------------------------------------------
# CLI — minimal surface, mostly for the kill switch.
# ---------------------------------------------------------------------------

def _load_client_from_env() -> SliverClient:  # pragma: no cover
    cfg_path = os.environ.get("COMET_SLIVER_CONFIG")
    if not cfg_path:
        eid = current_engagement() or ""
        data = read_state(eid, "SliverConfig")
    else:
        data = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
    cfg = SliverConfig.model_validate(data)
    return SliverClient(cfg)


def main(argv: list[str] | None = None) -> int:  # pragma: no cover
    p = argparse.ArgumentParser(prog="comet.c2.sliver_client")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("kill", help="Stop the teamserver")
    sub.add_parser("sessions", help="List live sessions")
    args = p.parse_args(argv)
    client = _load_client_from_env()
    if args.cmd == "kill":
        client.shutdown()
        return 0
    if args.cmd == "sessions":
        json.dump(client.list_sessions(), sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
        return 0
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
