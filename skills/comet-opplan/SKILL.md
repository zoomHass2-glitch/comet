---
name: "comet:opplan"
description: "Manage the current Comet OPPLAN. Subcommands: show, edit, approve, abort."
---

# /comet:opplan [show|edit|approve|abort]

Operate on the OPPLAN of the **current** engagement (as reported by `python -m comet.state.store current`).

## Subcommands

### `show` (default)

Pretty-print the current OPPLAN and PTT:

```bash
EID=$(python -m comet.state.store current)
python -m comet.state.store read "$EID" OPPLAN
python -m comet.state.store read "$EID" PTT
```

Show: target, scope, status, kill-chain phases, node count by status, top-level branches.

### `edit`

Open the PTT for manual edit. Phase 1 keeps this minimal: print the path of the decrypted copy and expect the operator to re-write it, then:

```bash
python -c "import json; from comet.schemas.ptt import PTT; \
  PTT.model_validate(json.load(open('PTT.edited.json')))"
```

On validation success, write back via `comet.state.store write`.

### `approve`

Approve the draft OPPLAN. Writes `<state_dir>/APPROVED` with:

```json
{"timestamp": "<UTC ISO8601>", "signer": "$USER"}
```

and flips `OPPLAN.status` from `draft` to `approved`. This is the gate that unblocks `/comet:engage`'s dispatch loop.

Refuses if:
- `OPPLAN.status != "draft"` (already approved, aborted, or active).
- The RoE's `authorization_block` is missing (double-check).
- No PTT exists for the engagement.

### `abort`

Set `OPPLAN.status = "aborted"`, remove `APPROVED` if present, and write an abort record to the transcript. Any in-flight PTT nodes are NOT killed — the orchestrator's next turn will stop dispatching.

## Pre-flight

All subcommands require a current engagement. If `python -m comet.state.store current` returns empty, print:

```
comet/opplan: no current engagement. Run /comet:engage <target> first.
```

and exit non-zero.
