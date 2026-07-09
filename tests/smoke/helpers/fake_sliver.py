"""Fake Sliver backend for smoke tests.

Install via `install_fake_backend()` before constructing a `SliverClient`.
Records all invocations in `.calls` for assertion in tests.
"""
from __future__ import annotations

from typing import Any

from comet.c2 import sliver_client as _sc


class FakeBackend:
    name = "fake"

    def __init__(self, cfg: Any) -> None:
        self.cfg = cfg
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def list_sessions(self) -> list[dict[str, Any]]:
        self.calls.append(("list_sessions", {}))
        return [{"id": "sess-1", "host": "10.0.0.5"}]

    def list_implants(self) -> list[dict[str, Any]]:
        self.calls.append(("list_implants", {}))
        return [{"name": "beacon-1"}]

    def generate_implant(self, **kw: Any) -> dict[str, Any]:
        self.calls.append(("generate_implant", dict(kw)))
        return {"name": kw.get("name"), "binary_path": "/tmp/implants/beacon.bin"}

    def execute_on_session(self, session_id: str, cmd: str) -> dict[str, Any]:
        self.calls.append(("execute_on_session",
                           {"session_id": session_id, "cmd": cmd}))
        return {"stdout": "ok", "exit_code": 0}

    def shutdown(self) -> dict[str, Any]:
        self.calls.append(("shutdown", {}))
        return {"stopped": True}


_INSTALLED: dict[str, Any] = {}


def install_fake_backend() -> type[FakeBackend]:
    """Patch comet.c2.sliver_client to use FakeBackend. Returns the class so
    callers can inspect `.calls` via the class-level singleton factory."""
    _INSTALLED["prev"] = _sc._BACKEND_OVERRIDE
    _sc._BACKEND_OVERRIDE = FakeBackend
    return FakeBackend


def uninstall_fake_backend() -> None:
    _sc._BACKEND_OVERRIDE = _INSTALLED.get("prev", None)
