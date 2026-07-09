"""ROE enforcement.

Loads the current OPPLAN's RoE document and verifies that a given target
(IP, hostname, or CIDR) is in scope. Exits 0 if allowed, 1 otherwise.

Usage:
    python -m comet.sandbox.roe_check <target>
    python -m comet.sandbox.roe_check --engagement <id> --roe-file <path> <target>

The bound RoE document is resolved as follows:
    1. --roe-file argument
    2. $COMET_ROE_FILE
    3. <state_dir>/RoE.json (read via comet.state.store)
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import socket
import sys
from pathlib import Path

import yaml  # type: ignore

from comet.schemas.roe import RoE
from comet.state.store import current_engagement, read_state


def _load_roe(roe_file: Path | None, engagement_id: str | None) -> RoE:
    if roe_file is not None:
        text = roe_file.read_text(encoding="utf-8")
        if roe_file.suffix in {".yaml", ".yml"}:
            data = yaml.safe_load(text)
        else:
            data = json.loads(text)
        return RoE.model_validate(data)
    env_file = os.environ.get("COMET_ROE_FILE")
    if env_file:
        return _load_roe(Path(env_file), engagement_id)
    eid = engagement_id or current_engagement()
    if eid is None:
        raise SystemExit("no engagement context; pass --roe-file or --engagement")
    data = read_state(eid, "RoE")
    return RoE.model_validate(data)


def _expand_target(target: str) -> list[str]:
    """Return a list of CIDR strings the target resolves to."""
    # Accept CIDR directly
    try:
        net = ipaddress.ip_network(target, strict=False)
        return [str(net)]
    except ValueError:
        pass
    # Accept IP literal
    try:
        ip = ipaddress.ip_address(target)
        return [f"{ip}/{32 if ip.version == 4 else 128}"]
    except ValueError:
        pass
    # Hostname → resolve
    try:
        infos = socket.getaddrinfo(target, None)
    except socket.gaierror as exc:
        raise SystemExit(f"cannot resolve hostname {target!r}: {exc}") from exc
    out: list[str] = []
    for _fam, _, _, _, sa in infos:
        ip_str = sa[0]
        ip = ipaddress.ip_address(ip_str)
        out.append(f"{ip}/{32 if ip.version == 4 else 128}")
    return sorted(set(out))


def check(target: str, roe: RoE) -> tuple[bool, str]:
    expanded = _expand_target(target)
    for cidr in expanded:
        if not roe.target_in_scope(cidr):
            return False, f"target {target!r} ({cidr}) NOT in RoE.allowed_targets"
    return True, f"target {target!r} in scope ({', '.join(expanded)})"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="comet-roe", description="ROE scope check")
    p.add_argument("target", help="IP, hostname, or CIDR to validate")
    p.add_argument("--roe-file", type=Path, default=None)
    p.add_argument("--engagement", default=None)
    args = p.parse_args(argv)

    roe = _load_roe(args.roe_file, args.engagement)
    if not roe.allowed_targets:
        print("ERROR: RoE.allowed_targets is empty; refusing", file=sys.stderr)
        return 1
    ok, msg = check(args.target, roe)
    if ok:
        print(msg, file=sys.stderr)
        return 0
    print(f"ERROR: {msg}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
