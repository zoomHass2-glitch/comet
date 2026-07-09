# Contributing to Comet

Thanks for your interest in improving Comet. This is a security tool, so a few
rules keep everyone safe — please read them before opening a PR.

## Ground rules

- **Never** commit real credentials, certificates, private keys, implant
  binaries, engagement state, or scan output. `.gitignore` blocks the common
  cases; double-check your diff.
- **Never** add capability whose only purpose is to make misuse easier —
  detection-evasion for its own sake, hard-coded live targets, or removal of the
  RoE / approval / impact gates. Changes that weaken a safety gate will be
  rejected.
- Report vulnerabilities in Comet privately — see [SECURITY.md](./SECURITY.md).
  Don't file them as public issues or PRs.

## Good first contributions

- New MITRE ATT&CK technique → agent mappings in `comet/mitre/attack_map.py`.
- Additional defensive action templates in `comet/defense/action_templates.py`
  (with a rollback command and a smoke test).
- Prompt-injection sanitizer test cases and hardening (`comet/sanitize/`).
- Docs, examples, and runbooks.
- Detection/blue-team content: Sigma/YARA rules that map to Comet's techniques.

## Dev setup

```bash
git clone https://github.com/zoomHass2-glitch/comet
cd comet
python -m venv .venv && . .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev,enrich]"
```

## Before you open a PR

1. **Lint:** `ruff check comet`
2. **Compile:** `python -m py_compile $(git ls-files 'comet/*.py')`
3. **Tests:** run the relevant phase(s) —
   `for p in 1 2 3 4 5 6 7; do bash tests/smoke/test_phase$p.sh || break; done`
4. Add or update a smoke-test check for any behavior you change. New safety-gate
   logic **must** come with a test that proves the gate fails closed.
5. Keep changes focused; one logical change per PR.

CI (`.github/workflows/ci.yml`) runs lint + compile + all smoke phases on Linux
for Python 3.10 and 3.13. PRs must be green.

## Style

- Python ≥ 3.10, type hints, `from __future__ import annotations`.
- Match the surrounding code: comments only for constraints the code can't show,
  fail-closed on any safety-relevant error path.
- No new runtime dependencies without discussion — the core stays lean
  (`pydantic`, `duckdb`, `pyyaml`); everything else is an optional extra.

## Licensing

By contributing you agree your contributions are licensed under the project's
[Apache-2.0](./LICENSE) license.
