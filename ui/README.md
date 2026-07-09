# Comet Dashboard (Phase 6)

A **strictly read-only** Next.js 14 dashboard that visualises Comet engagement
state. It never mutates state, approves plans, launches agents, or talks to
C2. The only thing it does is read `.omc/state/comet/<engagement_id>/` and
render it.

## Read-only guarantee

- All API routes export only `GET`. Every other HTTP verb returns **405
  Method Not Allowed**.
- No Python write-CLIs are invoked. The only subprocesses spawned are:
  - `python -m comet.state.transcript verify <engagement_id>` — HMAC chain
    verification only (no mutation).
  - `python -m comet.kg.duckdb_fallback stats --db <path>` — read-only stats
    query.
- File handles are opened with `fs.readFile` / `fs.readdir` / `fs.stat`
  only. There is no code path that calls `writeFile`, `unlink`, `rename`,
  `mkdir`, or any other mutating fs API.
- `COMET_STATE_ROOT` is the sole filesystem jail. Every request resolves a
  candidate path with `path.resolve` and verifies the result starts with
  the resolved root — any traversal attempt returns 400.

## Run locally

```
cd ui
npm install          # once
npm run dev          # binds 127.0.0.1:3456
```

Point the dashboard at a state dir:

```
COMET_STATE_ROOT=/abs/path/to/.omc/state/comet npm run dev
```

Optional HTTP basic auth:

```
COMET_UI_USER=viewer COMET_UI_PASS=s3cret npm run dev
```

If `COMET_UI_USER` / `COMET_UI_PASS` are unset, the dashboard still refuses
to serve on any interface other than `127.0.0.1` (middleware-enforced) and
a stderr warning is emitted at startup.

## Security posture

- Server bound to `127.0.0.1` by `next dev -H 127.0.0.1` and enforced by
  `middleware.ts` (Host header must be `127.0.0.1` or `localhost`; any other
  Host returns 403).
- CSP: `default-src 'self'; script-src 'self'; style-src 'self'
  'unsafe-inline'; connect-src 'self'; img-src 'self' data:;
  frame-ancestors 'none'`.
- `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`.
- No `fetch()` to any external origin. No telemetry. No remote image
  domains.

## Routes

| path                                     | purpose                        |
| ---------------------------------------- | ------------------------------ |
| `/`                                      | list engagements               |
| `/<engagement>`                          | overview (RoE + OPPLAN + flag) |
| `/<engagement>/ptt`                      | PTT with topological indicator |
| `/<engagement>/findings`                 | findings table                 |
| `/<engagement>/transcript?page=N`        | paginated transcript + HMAC    |
| `/<engagement>/kg`                       | KG stats + attack-chain stub   |
| `/<engagement>/vaccine`                  | vaccine loop results           |
| `GET /api/engagements`                   | list engagements               |
| `GET /api/engagement/<id>`               | summary JSON                   |
| `GET /api/engagement/<id>/findings`      | findings JSON                  |
| `GET /api/engagement/<id>/transcript`    | transcript + hmac_valid        |
| `GET /api/engagement/<id>/kg`            | KG stats JSON                  |

## What is NOT here

- No "approve" button. Approval is a workflow in Python; the UI only
  surfaces whether the `APPROVED` flag file exists.
- No C2 controls. The dashboard does not import or call Sliver clients.
- No graph-rendering library. The KG page is a list/summary view; fancy
  graph visualisations were intentionally deferred to keep the dependency
  surface small.
