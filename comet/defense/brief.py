"""DefenseBrief generation from a confirmed Finding.

Keyword-based inference maps a Finding (technique_id + evidence) to a short
list of recommended defensive actions. The orchestrator materializes each
recommendation into a full DefenseAction via ``action_templates.build``.
"""
from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field

from comet.schemas.finding import Finding


class DefenseBrief(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_ref: str
    recommended_actions: list[dict] = Field(default_factory=list)


_PORT_RE = re.compile(r"port[:=\s]+(\d{1,5})", re.IGNORECASE)


def _extract_port(text: str) -> int | None:
    m = _PORT_RE.search(text or "")
    if not m:
        return None
    try:
        p = int(m.group(1))
    except ValueError:
        return None
    if 0 < p < 65536:
        return p
    return None


def _extract_service(text: str) -> str | None:
    t = (text or "").lower()
    for svc in ("ssh", "ftp", "telnet", "smb", "rdp", "mysql", "postgres"):
        if svc in t:
            return svc
    return None


def _extract_user(text: str) -> str | None:
    m = re.search(r"user[:=\s]+([A-Za-z_][A-Za-z0-9_-]{0,31})", text or "",
                  re.IGNORECASE)
    if m:
        return m.group(1)
    m = re.search(r"account[:=\s]+([A-Za-z_][A-Za-z0-9_-]{0,31})", text or "",
                  re.IGNORECASE)
    if m:
        return m.group(1)
    return None


# MITRE technique -> preferred action family
TECHNIQUE_HINTS: dict[str, list[str]] = {
    # Valid account / brute force families
    "T1021.002": ["revoke_credential", "block_port"],
    "T1021.001": ["revoke_credential", "block_port"],
    "T1021": ["revoke_credential"],
    "T1110": ["revoke_credential", "block_port"],
    "T1110.001": ["revoke_credential", "block_port"],
    "T1110.003": ["revoke_credential"],
    "T1078": ["revoke_credential"],
    # Remote service / exploit
    "T1190": ["block_port", "disable_service"],
    "T1210": ["block_port"],
    "T1133": ["block_port"],
    # Service-level
    "T1543.002": ["disable_service"],
    "T1569.002": ["kill_process"],
}


def from_finding(finding: Finding, kg_client=None) -> DefenseBrief:
    """Infer defensive recommendations for ``finding``.

    Returns a DefenseBrief with a list of ``{action_type, target, parameters}``
    dicts. The orchestrator turns each into a concrete DefenseAction.
    """
    recs: list[dict] = []
    seen: set[tuple[str, str]] = set()
    tid = finding.technique_id
    excerpt = finding.evidence.stdout_excerpt or ""
    cmd = finding.evidence.cmd or ""
    blob = f"{cmd}\n{excerpt}"

    port = _extract_port(blob)
    svc = _extract_service(blob)
    user = _extract_user(blob)

    def _add(action_type: str, target: str, parameters: dict[str, str]) -> None:
        key = (action_type, target)
        if key in seen:
            return
        seen.add(key)
        recs.append({
            "action_type": action_type,
            "target": target,
            "parameters": parameters,
        })

    # 1. Technique-driven hints
    for hint in TECHNIQUE_HINTS.get(tid, []):
        if hint == "block_port" and port is not None:
            _add("block_port", str(port),
                 {"port": str(port), "protocol": "tcp"})
        elif hint == "block_port" and svc:
            # default port for common services
            default_ports = {"ssh": 22, "ftp": 21, "telnet": 23,
                             "smb": 445, "rdp": 3389,
                             "mysql": 3306, "postgres": 5432}
            dp = default_ports.get(svc)
            if dp:
                _add("block_port", str(dp),
                     {"port": str(dp), "protocol": "tcp"})
        elif hint == "revoke_credential":
            u = user or "compromised"
            _add("revoke_credential", u, {"credential_ref": u})
        elif hint == "disable_service" and svc:
            _add("disable_service", svc, {"service_name": svc})
        elif hint == "kill_process":
            _add("kill_process", "malicious",
                 {"pid_or_name": "malicious"})

    # 2. Stdout-driven hints (orthogonal to technique family)
    low = blob.lower()
    if svc in {"ssh", "ftp", "telnet"} and not any(
            r["action_type"] == "disable_service" for r in recs):
        _add("disable_service", svc, {"service_name": svc})

    if any(tok in low for tok in ("credential", "password", "hash", "ntlm")):
        u = user or "compromised"
        _add("revoke_credential", u, {"credential_ref": u})

    if port is not None and not any(
            r["action_type"] == "block_port" for r in recs):
        _add("block_port", str(port),
             {"port": str(port), "protocol": "tcp"})

    # 3. Fallback
    if not recs:
        # Best-effort blanket DROP on the target referenced in evidence.cmd.
        host_match = re.search(
            r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", blob)
        host = host_match.group(1) if host_match else "0.0.0.0/0"
        _add("add_firewall_rule", host,
             {"rule_spec": f"-A INPUT -s {host} -j DROP"})

    return DefenseBrief(finding_ref=finding.id, recommended_actions=recs)
