# Changelog

All notable changes to Comet are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0] - 2026-07-09

First public release. Feature-complete across the seven planned build phases,
with a hermetic 118-check smoke suite running in CI.

### Added
- **Phase 1** — Pydantic v2 schemas (RoE, OPPLAN, PTT, Finding, CVE, Defense),
  Docker sandbox runner (`--cap-drop=ALL`), DuckDB knowledge graph, regex
  prompt-injection sanitizer, core agents and skills.
- **Phase 2** — Full 17-agent MITRE ATT&CK roster, HMAC-chained tamper-evident
  transcript with cross-day verification, fail-closed impact-technique gate.
- **Phase 3** — Vaccine loop (offensive → defensive → re-test) with defense
  action templates, executor, and re-attack outcome classifier.
- **Phase 4** — CVE enrichment (NVD/EPSS/CISA KEV/OSV), optional Neo4j KG
  backend, Dijkstra attack-path planner.
- **Phase 5** — Sliver C2 subsystem: mTLS CA-fingerprint pinning, RBAC scope
  checks, APPROVED-flag gate, impact gate for destructive techniques, and an
  HMAC-chained audit line per call. Off by default (`sliver.enabled: false`).
- **Phase 6** — Read-only Next.js dashboard bound to loopback with a locked-down
  CSP and GET-only API routes.
- **Phase 7** — Standalone `comet` CLI (read-only / safe-ops), read-only MCP
  stdio server, and a headless `claude -p` outbound channel with a kill switch.
- Standard project docs: `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
  GitHub issue/PR templates, and a CI workflow (ruff + compile + smoke phases).

### Fixed
- **State encryption (`age` backend).** The `age` path used passphrase mode
  (`age -p`) driven by an `AGE_PASSPHRASE` environment variable, which `age`
  does not read — it prompts on the controlling terminal, so encryption failed
  non-interactively. Switched to recipient/identity mode using an `age-keygen`
  keypair; the `openssl` fallback is unchanged. The `age` backend now requires
  both `age` and `age-keygen`.
- **CVE cache on Python < 3.11.** `_load_cache` parsed the cached timestamp with
  `datetime.fromisoformat`, which rejects the trailing `Z` that pydantic emits
  until Python 3.11 — so every cache read raised and fell through to a network
  call. Parsing now goes through the pydantic model, which handles `Z` on all
  supported versions.

### Notes
- Comet is a fork of [PurpleAILAB/Decepticon](https://github.com/PurpleAILAB/Decepticon)
  (Apache-2.0); see `NOTICE` for attribution.

[Unreleased]: https://github.com/zoomHass2-glitch/comet/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/zoomHass2-glitch/comet/releases/tag/v0.7.0
