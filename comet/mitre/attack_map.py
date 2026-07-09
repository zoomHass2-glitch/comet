"""MITRE ATT&CK Enterprise top-50 technique -> Comet agent mapping.

Each technique ID is the canonical `T####[.###]` form from
https://attack.mitre.org/techniques/enterprise/. The mapped value is a
list of (tactic_id, agent_name) tuples, allowing the same technique to
appear under multiple tactics (e.g. T1053.005 spans TA0002 and TA0003).

CLI:
    python -m comet.mitre.attack_map list
    python -m comet.mitre.attack_map lookup T1190
    python -m comet.mitre.attack_map agent-for T1190
    python -m comet.mitre.attack_map agent-for T1053.005 --tactic TA0003
"""
from __future__ import annotations

import argparse
import json
import sys
import warnings

# Tactic -> default agent (fallback when a specific technique isn't listed).
TACTIC_AGENT: dict[str, str] = {
    "TA0043": "recon",                 # Reconnaissance
    "TA0001": "initial-access",
    "TA0002": "execution",
    "TA0003": "persistence",
    "TA0004": "privilege-escalation",
    "TA0005": "defense-evasion",
    "TA0006": "credential-access",
    "TA0007": "discovery",
    "TA0008": "lateral-movement",
    "TA0009": "collection",
    "TA0010": "exfiltration",
    "TA0040": "impact",
}


# Technique -> list of (tactic_id, agent_name) tuples.
# Techniques that appear in multiple tactics have multiple entries.
ATTACK_MAP: dict[str, list[tuple[str, str]]] = {
    # ---------- TA0043 Reconnaissance (Phase-1 compatibility) ----------
    "T1595":     [("TA0043", "recon")],
    "T1595.001": [("TA0043", "recon")],
    "T1595.002": [("TA0043", "recon")],
    "T1590":     [("TA0043", "recon")],
    "T1589":     [("TA0043", "recon")],
    "T1596":     [("TA0043", "recon")],

    # ---------- TA0001 Initial Access ----------
    "T1190":     [("TA0001", "initial-access")],   # Exploit Public-Facing Application
    "T1133":     [("TA0001", "initial-access")],   # External Remote Services
    "T1078":     [("TA0001", "initial-access")],   # Valid Accounts
    "T1566.001": [("TA0001", "initial-access")],   # Spearphishing Attachment
    "T1566.002": [("TA0001", "initial-access")],   # Spearphishing Link
    "T1195":     [("TA0001", "initial-access")],   # Supply Chain Compromise
    "T1091":     [("TA0001", "initial-access")],   # Replication Through Removable Media
    "T1200":     [("TA0001", "initial-access")],   # Hardware Additions

    # ---------- TA0002 Execution ----------
    "T1059":     [("TA0002", "execution")],         # Command & Scripting Interpreter
    "T1059.001": [("TA0002", "execution")],         # PowerShell
    "T1059.002": [("TA0002", "execution")],         # AppleScript
    "T1059.003": [("TA0002", "execution")],         # Windows Command Shell
    "T1059.004": [("TA0002", "execution")],         # Unix Shell
    "T1059.005": [("TA0002", "execution")],         # Visual Basic
    "T1059.006": [("TA0002", "execution")],         # Python
    "T1059.007": [("TA0002", "execution")],         # JavaScript
    # T1053.005 appears in both Execution (TA0002) and Persistence (TA0003)
    "T1053.005": [("TA0002", "execution"), ("TA0003", "persistence")],
    "T1204.002": [("TA0002", "execution")],         # Malicious File
    "T1047":     [("TA0002", "execution")],         # WMI
    "T1569.002": [("TA0002", "execution")],         # Service Execution

    # ---------- TA0003 Persistence ----------
    "T1543.003": [("TA0003", "persistence")],      # Windows Service
    "T1547.001": [("TA0003", "persistence")],      # Registry Run Keys / Startup Folder
    "T1136.001": [("TA0003", "persistence")],      # Local Account
    "T1098":     [("TA0003", "persistence")],      # Account Manipulation

    # ---------- TA0004 Privilege Escalation ----------
    "T1068":     [("TA0004", "privilege-escalation")],  # Exploitation for PrivEsc
    "T1055":     [("TA0004", "privilege-escalation")],  # Process Injection
    "T1134":     [("TA0004", "privilege-escalation")],  # Access Token Manipulation
    "T1548.002": [("TA0004", "privilege-escalation")],  # Bypass UAC
    "T1484.001": [("TA0004", "privilege-escalation")],  # GPO Modification

    # ---------- TA0005 Defense Evasion ----------
    "T1070.004": [("TA0005", "defense-evasion")],  # File Deletion
    "T1027":     [("TA0005", "defense-evasion")],  # Obfuscated Files or Information
    "T1036.005": [("TA0005", "defense-evasion")],  # Match Legitimate Name or Location
    "T1218.011": [("TA0005", "defense-evasion")],  # Rundll32
    "T1112":     [("TA0005", "defense-evasion")],  # Modify Registry

    # ---------- TA0006 Credential Access ----------
    "T1003.001": [("TA0006", "credential-access")],  # LSASS Memory
    "T1003.008": [("TA0006", "credential-access")],  # /etc/passwd and /etc/shadow
    "T1110.001": [("TA0006", "credential-access")],  # Password Guessing
    "T1555.003": [("TA0006", "credential-access")],  # Credentials from Web Browsers
    "T1558.003": [("TA0006", "credential-access")],  # Kerberoasting

    # ---------- TA0007 Discovery ----------
    "T1082":     [("TA0007", "discovery")],  # System Information Discovery
    "T1083":     [("TA0007", "discovery")],  # File and Directory Discovery
    "T1046":     [("TA0007", "discovery")],  # Network Service Discovery
    "T1057":     [("TA0007", "discovery")],  # Process Discovery
    "T1087.002": [("TA0007", "discovery")],  # Domain Account Discovery

    # ---------- TA0008 Lateral Movement ----------
    "T1021.001": [("TA0008", "lateral-movement")],  # RDP
    "T1021.002": [("TA0008", "lateral-movement")],  # SMB/Windows Admin Shares
    "T1021.006": [("TA0008", "lateral-movement")],  # WinRM
    "T1210":     [("TA0008", "lateral-movement")],  # Exploitation of Remote Services
    "T1570":     [("TA0008", "lateral-movement")],  # Lateral Tool Transfer

    # ---------- TA0009 Collection ----------
    "T1005":     [("TA0009", "collection")],  # Data from Local System
    "T1056.001": [("TA0009", "collection")],  # Keylogging
    "T1113":     [("TA0009", "collection")],  # Screen Capture
    "T1560.001": [("TA0009", "collection")],  # Archive via Utility

    # ---------- TA0010 Exfiltration ----------
    "T1041":     [("TA0010", "exfiltration")],  # Exfil over C2
    "T1567.002": [("TA0010", "exfiltration")],  # Exfil to Cloud Storage
    "T1048.003": [("TA0010", "exfiltration")],  # Exfil over Unencrypted non-C2

    # ---------- TA0040 Impact ----------
    "T1486":     [("TA0040", "impact")],  # Data Encrypted for Impact
    "T1490":     [("TA0040", "impact")],  # Inhibit System Recovery
    "T1489":     [("TA0040", "impact")],  # Service Stop
}


def agent_for_technique(tid: str, tactic: str | None = None) -> str | None:
    """Return the Comet agent name responsible for this technique.

    Parameters
    ----------
    tid:    MITRE ATT&CK technique ID, e.g. 'T1053.005'.
    tactic: Optional tactic ID (e.g. 'TA0003') to disambiguate techniques
            that appear under multiple tactics.

    Returns
    -------
    Agent name string, or None if the technique is not in ATTACK_MAP.

    If `tactic` is given, returns the agent for the matching (tid, tactic)
    pair. If no match, returns None.

    If `tactic` is None and the technique maps to multiple agents, emits a
    UserWarning about ambiguity and returns the first match.
    """
    entries = ATTACK_MAP.get(tid)
    if not entries:
        return None

    if tactic is not None:
        for t_id, agent in entries:
            if t_id == tactic:
                return agent
        return None

    if len(entries) > 1:
        agents = [a for _, a in entries]
        warnings.warn(
            f"technique {tid!r} is ambiguous: maps to agents {agents} across "
            f"multiple tactics {[t for t, _ in entries]}; "
            "pass tactic= to disambiguate. Returning first match.",
            stacklevel=2,
        )
    return entries[0][1]


def list_techniques() -> list[dict]:
    """Return a flat list of all (technique_id, tactic_id, agent) triples."""
    out = []
    for tid, entries in sorted(ATTACK_MAP.items()):
        for tactic_id, agent in entries:
            out.append({"technique_id": tid, "tactic_id": tactic_id, "agent": agent})
    return out


def lookup(tid: str) -> list[dict] | None:
    """Return all (tactic_id, agent) pairs for a technique, or None."""
    entries = ATTACK_MAP.get(tid)
    if entries is None:
        return None
    return [{"technique_id": tid, "tactic_id": t, "agent": a} for t, a in entries]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="comet-mitre",
                                description="MITRE ATT&CK mapping for Comet")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="List all mapped techniques")
    lu = sub.add_parser("lookup", help="Lookup a technique by ID")
    lu.add_argument("technique_id")
    af = sub.add_parser("agent-for", help="Print the agent name for a technique ID")
    af.add_argument("technique_id")
    af.add_argument("--tactic", default=None, help="Tactic ID to disambiguate")
    args = p.parse_args(argv)

    if args.cmd == "list":
        json.dump(list_techniques(), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    if args.cmd == "lookup":
        rows = lookup(args.technique_id)
        if rows is None:
            print(f"not found: {args.technique_id}", file=sys.stderr)
            return 1
        json.dump(rows, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    if args.cmd == "agent-for":
        agent = agent_for_technique(args.technique_id, tactic=getattr(args, "tactic", None))
        if agent is None:
            print(f"not found: {args.technique_id}", file=sys.stderr)
            return 1
        print(agent)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
