# Comet

[![CI](https://github.com/zoomHass2-glitch/comet/actions/workflows/ci.yml/badge.svg)](https://github.com/zoomHass2-glitch/comet/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)

**Comet** is an autonomous red-team kill-chain plugin for [Claude Code](https://claude.com/claude-code) and oh-my-claudecode (OMC). It is a ground-up re-architecture of [PurpleAILAB/Decepticon](https://github.com/PurpleAILAB/Decepticon) (Apache-2.0) that removes the upstream's LangGraph orchestrator, LiteLLM proxy, PostgreSQL spend DB, and `/var/run/docker.sock` mount, and instead delegates orchestration to Claude Code subagents and OMC skills.

> ⚠️ **Comet is a dual-use offensive-security tool.** It exists for authorized red-team, purple-team, and adversary-emulation work. Running it against systems you do not own or have **written** permission to test is illegal in most jurisdictions. Read [SECURITY.md](./SECURITY.md) and the [Security model](#security-model) section before running anything.

---

## Status

Comet is feature-complete across its seven planned build phases and ships with a hermetic smoke-test suite (**118 checks**, run in CI on every push):

| Phase | Scope | Tests |
|------:|-------|:-----:|
| 1 | Schemas, sandbox runner, DuckDB KG, prompt-injection sanitizer, core agents & skills | 10 |
| 2 | Full 17-agent MITRE ATT&CK roster, HMAC-chained transcript, impact gate | 16 |
| 3 | Vaccine loop (offensive → defensive → re-test), defense action templates | 21 |
| 4 | CVE enrichment (NVD/EPSS/KEV/OSV), Neo4j backend, Dijkstra attack-path planner | 20 |
| 5 | Sliver C2 subsystem (mTLS-pinned, RBAC + approval + impact gated, **off by default**) | 17 |
| 6 | Read-only Next.js dashboard (loopback-bound, CSP-locked) | 14 |
| 7 | Standalone CLI, MCP server, headless Claude outbound channel | 21 |

The C2 subsystem (Phase 5) and the vaccine loop's destructive actions are opt-in and gated behind Rules-of-Engagement authorization — see [Security model](#security-model).

---

## Why Comet exists

| Decepticon (upstream) | Comet (this fork) |
|---|---|
| LangGraph + LangGraph dev :2024 (no auth) | Claude Code session = orchestrator |
| LiteLLM proxy + PostgreSQL spend DB | Claude Max subscription, `$0` marginal cost |
| Mounts `/var/run/docker.sock:ro` | Sandbox is plain `docker run` with `--cap-drop=ALL` |
| Default `neo4j/neo4j` creds, state files in plaintext | Encrypted state at rest (`age` / `openssl`), no default creds |
| Unauthenticated terminal server :3003 | Stateless sandbox runs + transcript files |
| No prompt-injection sanitizer on tool output | `PostToolUse` hook strips PI markers from `Bash` / `WebFetch` |
| No formal authorization gate | `RoE.authorization_block` is mandatory; setup refuses without it |

---

## Four ways to use Comet

Comet exposes four independent access layers over the same core Python package.
Pick the channel that matches how you're driving it:

| Channel                  | Entry point                        | Can do                                                                          | Cannot do                                                                 |
|--------------------------|------------------------------------|---------------------------------------------------------------------------------|---------------------------------------------------------------------------|
| **1. Claude Code plugin**| `/comet:*` skills + subagents      | Full kill-chain: engage, plan, approve, generate implants, execute, triage      | —                                                                         |
| **2. CLI (`comet ...`)** | `comet` on PATH (pip install -e .) | Read-only / safe-ops: list engagements, show RoE+OPPLAN, list findings, verify transcripts, KG stats + attack paths, CVE enrichment, UI launcher, `sliver kill` | Generate implants, create engagements, approve plans, run destructive C2 |
| **3. MCP server**        | `python -m comet.mcp.server` (stdio) | Same read + safe-compute surface as CLI, exposed as MCP tools to Claude Desktop / Cursor | Any write / destructive / approval action — enforced per-handler         |
| **4. Headless outbound** | `comet.llm.claude_headless.ask(...)` | Python code spawns `claude -p` for LLM tasks (finding triage, summarization)    | Bypass sanitizer; leak prompt text to transcripts; run with `COMET_HEADLESS_DISABLE=1` |

The CLI and MCP layers are **intentionally read-only or safe-compute**. Anything
that mutates engagement state, generates artefacts, or touches live C2 is only
reachable through the plugin (channel 1), which enforces RoE + approval gates
inside the agent loop.

### CLI — quickstart

```bash
pip install -e ~/.claude/plugins/local-plugins/comet

comet --version
comet engagements list
comet engagements show ENG-2026-04-22-abcdef01
comet findings  list    ENG-2026-04-22-abcdef01
comet transcript verify ENG-2026-04-22-abcdef01
comet kg stats          ENG-2026-04-22-abcdef01
comet kg path           ENG-2026-04-22-abcdef01 host-a host-z
comet cve enrich        CVE-2024-12345    # needs the `enrich` extra
comet ui                   # spawns `npm run dev` in ui/
comet sliver kill          # stop the Sliver teamserver (safe op)
```

Exit codes: `0` ok, `2` bad usage, `3` permission denied, `4` not found.

### MCP server — register with Claude Desktop / Cursor

Copy the snippet from `mcp.json` at the plugin root into your client config:

```json
{
  "mcpServers": {
    "comet": {
      "command": "python",
      "args": ["-m", "comet.mcp.server"],
      "env": { "COMET_STATE_ROOT": "${HOME}/.omc/state/comet" }
    }
  }
}
```

Tools exposed: `comet_list_engagements`, `comet_get_engagement`,
`comet_list_findings`, `comet_verify_transcript`, `comet_kg_stats`,
`comet_kg_attack_path`, `comet_cve_enrich`. Every tool validates the
engagement-id regex and passes output through `_redact_secrets()` before
return.

### Headless Claude outbound

```python
from comet.llm import ask

summary = ask("Summarise this finding: ...", timeout=30, max_chars=4096)
```

Kill switch: `export COMET_HEADLESS_DISABLE=1`.

---

## Architecture

```
plugin root
├── plugin.json         # OMC manifest (agents, skills, hooks)
├── comet/              # Python package (importable as `comet.*`)
│   ├── schemas/        # Pydantic v2 models (RoE, OPPLAN, PTT, Finding, CVE, Defense, ...)
│   ├── state/          # encrypted state I/O + HMAC-chained transcript + migrations
│   ├── sandbox/        # run.sh (docker, cap-drop ALL) + roe_check.py
│   ├── safety/         # impact technique gate (fail-closed)
│   ├── sanitize/       # regex prompt-injection sanitizer + optional LLM guard
│   ├── mitre/          # ATT&CK technique → agent map + validation
│   ├── kg/             # DuckDB (default) + Neo4j backends, attack-path planner, CVE enrichment
│   ├── defense/        # vaccine loop: brief → action templates → executor → reattack
│   ├── c2/             # Sliver client (mTLS-pinned, RBAC + audit) — off by default
│   ├── llm/            # headless `claude -p` outbound channel
│   ├── mcp/            # read-only MCP stdio server
│   └── cli/            # standalone `comet` CLI (read-only / safe-ops)
├── agents/             # 17 Claude Code subagents (Markdown + frontmatter)
├── skills/             # /comet:engage, /comet:opplan, /comet:sliver, /comet:vaccine
├── hooks/              # PostToolUse (sanitize) + UserPromptSubmit (keyword trigger)
├── config/             # default.yaml, impact.yaml, roe.example.yaml
├── ui/                 # read-only Next.js dashboard (loopback-only)
└── tests/smoke/        # hermetic smoke tests, phases 1–7
```

Per-engagement state lives at `<cwd>/.omc/state/comet/<engagement-id>/` and contains `OPPLAN.json`, `PTT.json`, `findings/`, `transcript/<day>.jsonl`, `vaccines/`, and `kg-snapshot.duckdb`.

---

## Install

```bash
# 1. Drop the plugin in place
git clone https://github.com/zoomHass2-glitch/comet ~/.claude/plugins/local-plugins/comet

# 2. Install the Python package (editable, so updates auto-pick up)
pip install -e ~/.claude/plugins/local-plugins/comet
#    Optional extras: enrich (CVE HTTP calls), neo4j, mcp
#    pip install -e "~/.claude/plugins/local-plugins/comet[enrich,mcp]"

# 3. (Optional) install `age` for at-rest encryption — falls back to openssl if missing
#    Windows:   scoop install age
#    macOS:     brew install age
#    Linux:     apt install age

# 4. Make sure Docker is up (sandbox runner uses it)
docker --version

# 5. Run the smoke tests
bash ~/.claude/plugins/local-plugins/comet/tests/smoke/test_phase1.sh
```

### Enabling the hooks (manual, NOT auto-installed)

Comet ships two hooks that you must opt into by editing `~/.claude/settings.json`. The hooks are **not** auto-registered:

```json
{
  "hooks": {
    "PostToolUse": [
      { "matcher": "Bash|WebFetch", "hooks": [
        { "type": "command", "command": "node ~/.claude/plugins/local-plugins/comet/hooks/post-tool-use-sanitize.mjs" }
      ]}
    ],
    "UserPromptSubmit": [
      { "hooks": [
        { "type": "command", "command": "node ~/.claude/plugins/local-plugins/comet/hooks/keyword-triggers.mjs" }
      ]}
    ]
  }
}
```

---

## Usage

```bash
# 1. Author a Rules of Engagement file (start from the example)
cp ~/.claude/plugins/local-plugins/comet/config/roe.example.yaml ./roe.yaml
$EDITOR ./roe.yaml   # fill in allowed_targets and the authorization_block

# 2. Kick off an engagement
/comet:engage 192.168.56.0/24

# 3. Review the OPPLAN that Comet produced
/comet:opplan show

# 4. Approve (writes an APPROVED flag in the state dir; nothing runs without this)
/comet:opplan approve

# 5. Comet now dispatches PTT-ready nodes via Task() in parallel
```

---

## Security model

> Comet is a **dual-use offensive security tool**. Read this before running anything.
> Vulnerability-disclosure process: [SECURITY.md](./SECURITY.md).

1. **Written authorization is mandatory.** The setup wizard and `/comet:engage` both refuse to start unless `roe.yaml` contains a fully-populated `authorization_block` (signer, signed_at, scope_hash, signature). Out-of-scope targets are rejected at the sandbox runner.
2. **You are responsible for legality.** Running Comet against systems you do not own or have written permission to test is illegal in most jurisdictions (CFAA, Computer Misuse Act, LPI in Spain, etc.).
3. **Sliver C2 introduces real post-exploitation capability** — implants, beaconing, lateral movement. It is intentionally gated behind an opt-in config flag (`sliver.enabled: true`) and is **off by default**. Every C2 action passes RBAC scope checks, an APPROVED-flag gate, the impact gate for destructive techniques, and an HMAC-chained audit line.
4. **Sandbox is not a vault.** The Docker sandbox uses `--cap-drop=ALL --security-opt=no-new-privileges --read-only` and an isolated network, but a determined attacker with kernel exploits can still escape. Never run Comet on production infrastructure.
5. **State is encrypted at rest** (`age` recipient/identity mode, or `openssl enc -aes-256-cbc -pbkdf2`) but decrypted in-memory while a turn runs. Treat the engagement directory as sensitive. No default credentials anywhere.
6. **The engagement transcript is tamper-evident.** Every action appends an HMAC-SHA256-chained JSONL line; `comet transcript verify` walks the chain across day boundaries and reports the first break.
7. **Prompt-injection sanitizer is regex-based.** It catches the obvious markers (`<system>`, `### NEW INSTRUCTIONS`, zero-width chars, ANSI escapes, oversized base64) but cannot guarantee against novel injection vectors in scan output. Review tool output before acting on it. An optional LLM-based second layer (`comet.sanitize.llm_guard`) fails closed.

---

## Testing

The smoke suite is hermetic — no Docker, no network, no live C2 (backends are
injected/faked). Run a single phase or the whole set:

```bash
# one phase
bash tests/smoke/test_phase1.sh

# all phases
for p in 1 2 3 4 5 6 7; do bash tests/smoke/test_phase$p.sh || break; done
```

Lint + compile:

```bash
pip install -e ".[dev]"
ruff check comet
python -m py_compile $(git ls-files 'comet/*.py')
```

CI runs all of the above on every push (see [`.github/workflows/ci.yml`](./.github/workflows/ci.yml)).

---

## Contributing

Contributions are welcome — bug reports, defensive-detection rules, new MITRE
technique mappings, additional defense action templates, and docs. Please read
[CONTRIBUTING.md](./CONTRIBUTING.md) and the [Code of Conduct](./CODE_OF_CONDUCT.md)
first, and note the [security disclosure policy](./SECURITY.md) for anything that
could be weaponized.

---

## Pricing

Comet uses your **Claude Max subscription** for every model call. There is no LiteLLM proxy, no per-token API billing, no PostgreSQL spend tracking. Marginal cost per engagement = **$0** within your subscription quota. The Sliver C2 subsystem runs in a local Docker container — no SaaS cost.

---

## Attribution

Comet is a fork of [PurpleAILAB/Decepticon](https://github.com/PurpleAILAB/Decepticon) (Apache License 2.0). See [`NOTICE`](./NOTICE) for the full attribution and [`LICENSE`](./LICENSE) for the Apache-2.0 text. The substantial architectural changes are listed in the table at the top of this file.

---

## License

Apache License 2.0 — see [`LICENSE`](./LICENSE).
