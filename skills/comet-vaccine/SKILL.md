---
name: "comet:vaccine"
description: Run defensive vaccine loop against confirmed findings
---

# /comet:vaccine `<finding-id>` | `--all` | `--auto`

Close the offense/defense loop for one or more confirmed findings:
**offensive attack -> defensive action -> re-attack -> verdict**.

## Arguments

- `<finding-id>` — target a single finding (`F-NNNN`). Must have `zfp_status=confirmed`.
- `--all` — run over every confirmed finding in the current engagement.
- `--auto` — reserved; reads `config.vaccine.auto` and becomes an implicit
  hook called by `/comet:engage` after every confirmed finding.

## Procedure

1. **Resolve the current engagement.**
   ```bash
   EID=$(python -m comet.state.store current)
   ```
   Refuse with a loud error if no engagement is active.

2. **Load finding(s).** Read each `<state_dir>/findings/<id>.json` through
   `Finding.model_validate(...)`. Refuse any finding whose `zfp_status != confirmed`
   — the ZFP gate is mandatory.

3. **For every eligible finding:**
   1. Delegate policy review: `Task("oh-my-claudecode:security-reviewer", { finding })`.
      Block on high-risk actions (`update_config`, `revoke_credential`,
      `kill_process`) pending approval.
   2. Execute the orchestrator:
      ```bash
      python -m comet.defense.orchestrator "$FID" --engagement "$EID"
      ```
   3. Capture the `VaccineResult` JSON written to
      `<state_dir>/vaccines/<id>.json` and the `VACCINE COMPLETE:` sentinel
      line emitted on stderr.

4. **Summary table.** Print one row per finding with columns:
   `finding | technique | actions_taken | outcome | vaccinated | retries`.

5. **Transcript.** Every step (start, action.executed, action.verified,
   reattack.outcome, complete) is appended to the HMAC-chained transcript by
   the orchestrator itself — no duplication here.

## Modes

- `/comet:vaccine F-0001` — single finding.
- `/comet:vaccine --all` — iterate.
- `/comet:vaccine --auto` — if `config.vaccine.auto: true`, engage re-invokes
  this skill after every confirmed finding write. Idempotent: re-running on an
  already-vaccinated finding is a no-op.

## Safety gates

- `zfp_status != confirmed` -> refuse with exit non-zero; never vaccinate unverified findings.
- Out-of-scope target in RoE -> hard stop (sandbox runner handles it).
- `retry_budget` exhausted -> `vaccinated=false`, finding stays in the dashboard.
- The orchestrator prints the sentinel `VACCINE COMPLETE: vaccinated=<bool>
  outcome=<ReAttackOutcome>` — callers MUST parse it to confirm completion.
