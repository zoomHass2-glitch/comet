"""Action type -> command templates (execute / verify / rollback).

Every function returns a dict with three keys: ``execute_cmd``, ``verify_cmd``,
and ``rollback_cmd``. These are plain shell strings consumed by the defender
executor which runs them through ``comet/sandbox/run.sh``.

Commands are intentionally simple and POSIX-friendly so that the same strings
can be mocked in tests via a fake ``run.sh`` on ``$PATH``.
"""
from __future__ import annotations

import base64
import re
import shlex
import sys
from typing import Literal

# CRITICAL: reject shell metacharacters in iptables rule_spec to prevent injection.
_IPTABLES_META_RE = re.compile(r"[;|&`$(){}<>\\\"']|\$\(")

# Valid first-token iptables verbs.
_IPTABLES_VALID_VERBS = {"-A", "-I", "-D", "-R", "-N", "-X", "-F", "-P"}


def block_port(port: int, protocol: str = "tcp") -> dict[str, str]:
    p = int(port)
    proto = protocol.lower()
    if proto not in {"tcp", "udp"}:
        raise ValueError(f"unsupported protocol: {protocol!r}")
    return {
        "execute_cmd": f"iptables -A INPUT -p {proto} --dport {p} -j DROP",
        "verify_cmd": f"iptables -C INPUT -p {proto} --dport {p} -j DROP",
        # M1: loop to remove all duplicate rules
        "rollback_cmd": f"while iptables -D INPUT -p {proto} --dport {p} -j DROP 2>/dev/null; do :; done",
    }


def add_firewall_rule(rule_spec: str) -> dict[str, str]:
    """Custom iptables rule. ``rule_spec`` is appended after ``iptables``.

    Example: rule_spec = "-A INPUT -s 10.0.0.5 -j DROP"

    Security: rule_spec must not contain shell metacharacters and must begin
    with a valid iptables verb (-A, -I, -D, -R, -N, -X, -F, -P).
    """
    spec = rule_spec.strip()
    if not spec:
        raise ValueError("rule_spec cannot be empty")
    # CRITICAL: reject shell metacharacters
    if _IPTABLES_META_RE.search(spec):
        raise ValueError(f"rule_spec contains shell metacharacters: {rule_spec!r}")
    # Validate first token is a recognised iptables verb
    first_tok = spec.split()[0]
    if first_tok not in _IPTABLES_VALID_VERBS:
        raise ValueError(
            f"rule_spec first token must be a valid iptables verb "
            f"({', '.join(sorted(_IPTABLES_VALID_VERBS))}), got {first_tok!r}"
        )
    # Quote each token to prevent any residual injection
    tokens = spec.split()
    safe = " ".join(shlex.quote(t) for t in tokens)

    # Derive a verify rule by swapping the chain op -A/-I with -C, and rollback with -D
    def _swap(op_new: str) -> str:
        toks = safe.split()
        for i, t in enumerate(toks):
            if t in {shlex.quote("-A"), shlex.quote("-I"), "-A", "-I"}:
                toks[i] = op_new
                return " ".join(toks)
        # No explicit op — inject at the start
        return f"{op_new} {safe}"

    return {
        "execute_cmd": f"iptables {safe}",
        "verify_cmd": f"iptables {_swap('-C')}",
        # M1: loop to drain all duplicate rules on rollback
        "rollback_cmd": f"while iptables {_swap('-D')} 2>/dev/null; do :; done",
    }


def disable_service(service_name: str) -> dict[str, str]:
    """Stop and disable a systemd service.

    M2: Captures pre-state before disabling so rollback only re-enables
    services that were previously enabled (avoids resurrecting pre-disabled
    services).
    """
    s = shlex.quote(service_name)
    state_file = f"/tmp/.comet_svc_{service_name}.state"
    sf = shlex.quote(state_file)
    return {
        "execute_cmd": (
            f"prev=$(systemctl is-enabled {s} 2>/dev/null || echo disabled); "
            f"echo $prev > {sf}; "
            f"systemctl stop {s} && systemctl disable {s}"
        ),
        # is-active returns non-zero for inactive; we want inactive => use ! to flip
        "verify_cmd": f"! systemctl is-active --quiet {s}",
        "rollback_cmd": (
            f"prev=$(cat {sf} 2>/dev/null || echo disabled); "
            f"if [ \"$prev\" = enabled ]; then systemctl enable {s}; fi; "
            f"systemctl start {s}; rm -f {sf}"
        ),
    }


def restart_service(service_name: str) -> dict[str, str]:
    s = shlex.quote(service_name)
    return {
        "execute_cmd": f"systemctl restart {s}",
        "verify_cmd": f"systemctl is-active --quiet {s}",
        # Service was already running; undoing a restart is a no-op.
        "rollback_cmd": f"true # no-op: {service_name} was already running",
    }


def update_config(path: str, new_content_b64: str) -> dict[str, str]:
    """Overwrite a config file from base64-encoded new content.

    A sibling ``.dcptn_bak`` backup is taken first for rollback. The verify
    step re-hashes the file and compares to the expected sha256 of the
    new content.
    """
    import hashlib
    try:
        raw = base64.b64decode(new_content_b64, validate=True)
    except Exception as e:
        raise ValueError(f"new_content_b64 is not valid base64: {e}") from e
    expected_hash = hashlib.sha256(raw).hexdigest()
    qp = shlex.quote(path)
    bak = shlex.quote(path + ".dcptn_bak")
    b64 = shlex.quote(new_content_b64)
    execute = (
        f"cp {qp} {bak} && "
        f"printf '%s' {b64} | base64 -d > {qp}"
    )
    verify = (
        f"test \"$(sha256sum {qp} | awk '{{print $1}}')\" = "
        f"{shlex.quote(expected_hash)}"
    )
    rollback = f"mv {bak} {qp}"
    return {
        "execute_cmd": execute,
        "verify_cmd": verify,
        "rollback_cmd": rollback,
    }


def kill_process(
    target: str,
    mode: Literal["pid", "name"] = "name",
    signal: str = "TERM",
) -> dict[str, str]:
    """Kill a process by PID or exact basename match.

    Args:
        target: A numeric PID string (mode='pid') or process basename (mode='name').
        mode: 'pid' uses ``kill -<signal> <pid>``; 'name' uses ``pkill -x -<signal>
              <name>`` for exact basename match, avoiding collateral kills of processes
              whose command line merely contains the name (e.g. 'ssh' would not kill
              'sshd' or 'ssh-agent').
        signal: Signal name without leading '-' (default: TERM so processes can cleanup).

    Note: name mode uses exact basename match to avoid collateral kills.
    """
    t = target.strip()
    if not t:
        raise ValueError("target cannot be empty")
    sig = shlex.quote(signal)
    if mode == "pid":
        if not t.isdigit():
            raise ValueError(f"mode='pid' requires a digit-only target, got {t!r}")
        return {
            "execute_cmd": f"kill -{sig} {t}",
            "verify_cmd": f"! kill -0 {t} 2>/dev/null",
            "rollback_cmd": f"true # no-op: cannot resurrect pid {t}",
        }
    # mode == 'name': exact basename match only
    q = shlex.quote(t)
    return {
        "execute_cmd": f"pkill -x -{sig} {q}",
        "verify_cmd": f"! pgrep -x {q} >/dev/null",
        "rollback_cmd": f"true # no-op: cannot resurrect process {t}",
    }


def revoke_credential(credential_ref: str) -> dict[str, str]:
    """Lock a local account. ``credential_ref`` = unix username.

    Raises:
        NotImplementedError: On Windows. Phase 5 will add Windows equivalents.
    """
    if sys.platform == "win32":
        raise NotImplementedError(
            "revoke_credential not supported on Windows yet — "
            "Phase 5 will add Windows equivalents"
        )
    u = shlex.quote(credential_ref)
    return {
        "execute_cmd": f"usermod -L {u}",
        "verify_cmd": f"passwd -S {u} | awk '{{print $2}}' | grep -qE '^(L|LK)$'",
        "rollback_cmd": f"usermod -U {u}",
    }


BUILDERS = {
    "block_port": block_port,
    "add_firewall_rule": add_firewall_rule,
    "disable_service": disable_service,
    "restart_service": restart_service,
    "update_config": update_config,
    "kill_process": kill_process,
    "revoke_credential": revoke_credential,
}


def build(action_type: str, parameters: dict[str, str]) -> dict[str, str]:
    """Dispatch to the right builder. ``parameters`` keys match each builder's kwargs."""
    if action_type not in BUILDERS:
        raise ValueError(f"unknown action_type: {action_type!r}")
    fn = BUILDERS[action_type]
    # Normalize int-like params for block_port
    if action_type == "block_port":
        port = parameters.get("port")
        protocol = parameters.get("protocol", "tcp")
        if port is None:
            raise ValueError("block_port requires parameters.port")
        return fn(int(port), protocol)
    if action_type == "add_firewall_rule":
        spec = parameters.get("rule_spec") or parameters.get("spec")
        if not spec:
            raise ValueError("add_firewall_rule requires parameters.rule_spec")
        return fn(spec)
    if action_type in ("disable_service", "restart_service"):
        svc = parameters.get("service_name") or parameters.get("service")
        if not svc:
            raise ValueError(f"{action_type} requires parameters.service_name")
        return fn(svc)
    if action_type == "update_config":
        path = parameters.get("path")
        content = parameters.get("new_content_b64") or parameters.get("content_b64")
        if not path or not content:
            raise ValueError("update_config requires parameters.path and .new_content_b64")
        return fn(path, content)
    if action_type == "kill_process":
        t = parameters.get("target") or parameters.get("pid_or_name")
        if not t:
            raise ValueError("kill_process requires parameters.target")
        mode = parameters.get("mode", "name")
        signal = parameters.get("signal", "TERM")
        return fn(t, mode=mode, signal=signal)
    if action_type == "revoke_credential":
        cred = parameters.get("credential_ref") or parameters.get("user")
        if not cred:
            raise ValueError("revoke_credential requires parameters.credential_ref")
        return fn(cred)
    raise ValueError(f"dispatch bug for {action_type!r}")  # pragma: no cover
