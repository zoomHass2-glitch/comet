# Security Policy

Comet is a **dual-use offensive-security tool**. It is published for authorized
red-team, purple-team, and adversary-emulation work. This policy covers
vulnerabilities **in Comet itself** — not vulnerabilities you discover in target
systems while using it.

## Supported versions

Comet is pre-1.0. Security fixes land on `main` and the latest `0.x` tag. Older
tags are not patched.

| Version | Supported |
|---------|:---------:|
| `main` / latest `0.x` | ✅ |
| older | ❌ |

## Reporting a vulnerability

**Please do not open a public issue for security vulnerabilities.**

Use GitHub's [private vulnerability reporting](https://github.com/zoomHass2-glitch/comet/security/advisories/new)
("Report a vulnerability" on the Security tab), or email the maintainer at
**zoomHass2@icloud.com** with:

- a description of the issue and its impact,
- steps to reproduce (a minimal PoC is ideal),
- affected version / commit,
- any suggested remediation.

You'll get an acknowledgement within **72 hours**. Please allow up to **90 days**
for a fix before public disclosure; we'll coordinate a disclosure date with you
and credit you in the changelog unless you prefer to stay anonymous.

### In scope

- Sandbox escapes or missing isolation flags in `comet/sandbox/run.sh`.
- Bypasses of the RoE / impact / approval gates (`comet/sandbox/roe_check.py`,
  `comet/safety/impact_gate.py`, `comet/c2/rbac.py`).
- Prompt-injection sanitizer bypasses (`comet/sanitize/`).
- Secret/credential leakage in transcripts, logs, or MCP/CLI output
  (`comet/c2/audit.py::_redact_secrets`).
- Transcript HMAC-chain forgery (`comet/state/transcript.py`).
- Weaknesses in at-rest state encryption (`comet/state/store.py`).

### Out of scope

- Findings that require the operator to have already ignored the mandatory
  `authorization_block` or run against out-of-scope targets.
- Issues in third-party dependencies (report those upstream; tell us so we can
  pin/patch).
- The inherent capability of the tool used as designed against an authorized
  target.

## Responsible use

Do not use Comet against systems you do not own or lack **written** permission
to test. Misuse is your responsibility and may be a crime (CFAA, Computer Misuse
Act, LPI, etc.). See the [Security model](./README.md#security-model) in the README.
