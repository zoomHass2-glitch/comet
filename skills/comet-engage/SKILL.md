---
name: "comet:engage"
description: "Start a Comet red-team engagement against <target>. Loads RoE, builds OPPLAN + PTT, waits for operator approval, then dispatches PTT nodes via Task()."
---

# /comet:engage &lt;target&gt;

Kick off a full Comet engagement. Phase 1 covers recon + basic execution; later phases unlock the remaining 13 MITRE ATT&CK agents.

## Arguments

- `<target>` — CIDR or hostname. MUST be contained by `RoE.allowed_targets`.

## Preconditions

- `roe.yaml` exists in the current working directory (or the operator accepts the `config/roe.example.yaml` fallback with a loud warning).
- `roe.yaml` contains a fully-populated `authorization_block` (signer, signed_at, scope_hash, signature).
- Docker is running and the `comet_sandbox` network exists (or the operator passes `ALLOW_CREATE=1`).

## Procedure

1. **Load and validate RoE.** Read `./roe.yaml` (or the example) and validate via
   ```bash
   python -c "import yaml, json; from comet.schemas.roe import RoE; \
     RoE.model_validate(yaml.safe_load(open('roe.yaml')))"
   ```
   Refuse to proceed on any ValidationError. Surface the exact Pydantic message.

2. **Create the engagement.** Generate a UUID4 `engagement_id`. Create
   `<cwd>/.omc/state/comet/<engagement_id>/` via `comet.state.state_dir()` and write the RoE:
   ```bash
   python -m comet.state.store write <eid> RoE < <(python -c "import yaml,json,sys; \
     print(json.dumps(yaml.safe_load(open('roe.yaml'))))")
   ```
   Update the `CURRENT` pointer at `<cwd>/.omc/state/comet/CURRENT`.

3. **Delegate OPPLAN design.** Invoke the OPPLAN architect:
   ```
   Task("opplan-architect", {"target": "<target>", "engagement_id": "<eid>"})
   ```
   On return, read `OPPLAN` and `PTT` via `python -m comet.state.store read <eid> OPPLAN`.

4. **Print the OPPLAN summary.** Show objectives, kill-chain phases, top-level PTT branches, and the full path to the state dir. Then STOP.

5. **Wait for approval.** The operator must run `/comet:opplan approve` which writes `<state_dir>/APPROVED`. Do not proceed without this file. Re-invoking `/comet:engage` on the same target is a no-op if the engagement is already `active`.

6. **Dispatch loop.** Once `APPROVED` exists:
   - Read the PTT.
   - Call `ready_nodes()` to get pending nodes whose prereqs all succeeded.
   - For each ready node, dispatch in parallel (same turn) via `Task(<agent>, {...})`, choosing the agent by technique family (recon techniques → `recon`; execution techniques → `execution`).
   - On return, update each node's `status` and write PTT back.
   - Repeat until no pending nodes remain or all remaining are blocked.

7. **Transcript.** Append every dispatch + return to `<state_dir>/transcript/<iso8601>.jsonl`. Each line is an HMAC-chained record: `{"prev_hmac": ..., "event": {...}, "hmac": HMAC(key, prev_hmac || event_json)}`. The HMAC key lives at `~/.claude/.comet.key`.

## Safety gates (do not bypass)

- Any out-of-scope target at ANY sandbox call exits non-zero and aborts the current PTT node.
- Missing `APPROVED` file = halt. The operator must explicitly approve.
- A validation error on RoE load = hard stop; never fall back silently.

## Example

```
/comet:engage 192.168.56.0/24
```

After the OPPLAN prints, review it, then:

```
/comet:opplan show
/comet:opplan approve
/comet:engage 192.168.56.0/24     # resumes, now runs the PTT
```
