# SENTRA Architecture

This document describes the architecture, request lifecycle, scaling model, and
failure modes of SENTRA **as actually built** — not as originally envisioned. Where
this differs from an earlier draft of this doc (which described a Redis-backed,
horizontally-scaled design), that design was never implemented; this reflects what
runs today.

## Component Diagram

```mermaid
graph TD
    Client((Client)) -->|API Requests| Gateway[SENTRA Gateway :8080\nsingle process]
    Gateway <-->|score / observe, in-process call| Engine[Detection Engine\nin-memory state]
    Gateway -->|Proxy, ALLOW/MONITOR only| API[Target API :9000]
    Gateway -->|WebSocket: event/stats/incident frames\nbackground task, non-blocking| Dashboard[Dashboard :5173]
    Dashboard -->|REST: stats/events/incidents/graph| Gateway
```

There is no Redis, no message broker, and no second process. The gateway and the
detection engine are one Python process with one set of in-memory dicts/deques —
that's the entire state store. This is a deliberate hackathon-scope simplification,
not an oversight; see **Scaling Model** below for what it costs.

## Request Lifecycle Sequence

Measured timings from `docs/BENCHMARK_REPORT.md` (in-process engine, warmed up,
N=50,000), not estimates. `~` marks steps without an isolated measurement.

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant E as Detection Engine
    participant U as Target API
    participant D as Dashboard

    C->>G: 1. Request arrives
    G->>G: 2. JWT decode + identity extraction (~sub-ms)
    G->>G: 3. ApiEvent construction, route-template match (~sub-ms)
    G->>E: 4. engine.score() -- pre-flight, PRE-BLOCK decision
    Note over E: p50 1.29ms / p95 2.09ms / p99 2.57ms (measured, N=50,000)
    E-->>G: Verdict (risk_score, decision, reasons)
    G->>G: 5. PolicyEngine.decide() -- rule match or risk-band fallback

    alt Decision: BLOCK / CHALLENGE / THROTTLE
        G-->>C: 6a. 403 / 401 / 429, upstream never called
        G-)E: 7a. engine.observe() scheduled as background task (upstream={})
    else Decision: ALLOW / MONITOR
        G->>U: 6b. Proxy to target API
        U-->>G: Real response
        G-->>C: Forward response
        G-)E: 7b. engine.observe() scheduled as background task (real upstream data)
    end
    G-)D: 8. WebSocket broadcast (event/stats/incident), background task, never blocks the response
```

The critical property for the latency budget: **steps 6a/6b (the response to the
client) happen before step 7/8 (state update and dashboard broadcast)** — both are
scheduled as FastAPI background tasks, so a slow or failing observer/broadcast can
never add latency to the decision the client is waiting on.

## Data Flow

1. **Ingestion** — the gateway's catch-all route intercepts every request, builds an
   `ApiEvent` (method, path, route template, resource IDs, identity, no upstream data
   yet).
2. **Scoring** — `DetectionEngine.score()` runs the full detector stack (BOLA, BFLA,
   sequence, anomaly, rate, exposure, mass-assignment, credential-abuse) and the risk
   fusion in `engine/risk.py`, purely in-memory, no I/O.
3. **Enforcement** — `PolicyEngine.decide()` maps the verdict to a decision via
   explicit rules first, then the `RISK_BANDS` fallback from `contracts/schemas.py`.
4. **Proxy (conditional)** — only ALLOW/MONITOR requests reach the target API.
5. **Observation (background)** — `engine.observe()` updates ownership graphs,
   role/route history, sequence transitions, and exposure baselines. Scheduled via
   `BackgroundTasks`, runs after the response is already sent.
6. **Broadcast (background)** — the same background task pushes the event, refreshed
   stats, and any newly-correlated incident over the WebSocket to connected
   dashboards.

## Scaling Model — what this build can and cannot do

**Can:** run a single instance handling real traffic with sub-3ms p99 decision
latency (measured). The in-process engine alone sustains ~700 req/s single-threaded.

**Cannot (yet), and why that's a real limitation, not just an unmeasured one:**
- **No horizontal scaling.** All behavioral state (who owns what, role/route
  history, sequence transitions) lives in one process's memory. Running two gateway
  replicas today means two engines with two independent, unsynchronized views of the
  world — a user's session split across replicas would look like two different new
  users each time, degrading detection quality, not just losing some shared cache.
  Multi-replica support (a shared store all replicas write through) is explicitly
  cut from this build's scope — see the project's own priority-cut list.
- **No persistence.** Restart the gateway and all learned behavior is gone except
  what `warmup()` re-loads from `fixtures/benign_events.jsonl` at boot. Incidents,
  quarantined tokens, and graphs from the current session are lost.
- **End-to-end gateway throughput was not reliably measured** in this dev
  environment — see `docs/BENCHMARK_REPORT.md` Section 3 for the specific
  measurement confound (client-side load generator bottleneck on Windows, confirmed
  by testing 1 vs 4 gateway worker processes with no throughput difference). The
  in-process engine number above is the only throughput figure we're confident
  standing behind.

If this needs to scale beyond one instance, the state currently held in
`DetectionEngine`'s in-memory dicts (`owner_of`, `role_routes`, sequence transition
counts, exposure baselines, quarantined tokens) would need to move to a shared store
(Redis was the original plan, never implemented) that every replica reads and writes
through on every request/observe — which reintroduces a network hop into the hot
path and would need its own latency budget.

## Non-Functional Requirements — what's real, what's documented-not-built

Honest split, not a checklist claiming full coverage:

**Actually implemented:**
- **Durable audit logging** — every decision (not just blocked ones) is appended to
  `logs/audit.jsonl` as a background task, off the hot path. Survives restarts, unlike
  the in-memory `EVENT_BUFFER` (capped at 5,000, gone on restart).
- **Secrets externalized** — `SENTRA_JWT_SECRET` (gateway and mock_api both read the
  same env var; falls back to the demo default if unset, so nothing breaks by
  default).
- **Configurable CORS** — `SENTRA_ALLOWED_ORIGINS` (comma-separated); defaults to `*`
  for local dev, lockable per-deployment.
- **Basic security response headers** — `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy` on every response.

**Deliberately not built, and why bolting it on quickly would have been worse than
leaving it documented:**
- **Auth on the `/_sentra/policies` write endpoint** — adding a shared-secret check
  would either break the dashboard's Policy Console (which has no way to supply it)
  or require plumbing a secret into frontend JS, which isn't real security. Needs
  proper user auth, not a bolt-on.
- **TLS / end-to-end encryption** — `uvicorn` supports `--ssl-keyfile`/`--ssl-certfile`
  directly, but a self-signed cert makes every browser show a security warning —
  actively bad for a demo. In production this belongs at a TLS-terminating load
  balancer/CDN in front of the gateway, not hand-rolled here.
- **High availability (auto-restart on crash)** — no process supervisor is configured.
  In production: run under `systemd`/`supervisord`/a container orchestrator with a
  restart policy, not a custom watchdog script.
- **Horizontal scalability** — see above; needs the shared-state migration, not a
  quick fix.

## Failure Modes

Verified by deliberately triggering each of these against a running instance, not
assumed:

- **Engine raises an exception mid-score** — caught in two places
  (`DetectionEngine.score()`'s internal try/except, and the gateway's own wrapper
  around it). Verified: a deliberately malformed event (`identity: None`,
  non-list `resource_ids`) returns `{"decision": "ALLOW", "policy_matched":
  "POLICY_FAIL_OPEN", ...}` with the real exception message in `reasons`, not an
  unhandled 500. Fails open, per the "fail open on errors, fail closed on threats"
  rule this project was built under.
- **Target API is down** — verified: gateway returns a clean `502 {"error": "Bad
  Gateway", "detail": "..."}`, and the gateway process itself keeps serving other
  requests normally (health check still returns `200` throughout). Once the target
  API comes back, requests succeed again with no gateway restart needed.
- **Redis dies** — not applicable; Redis is not part of this build. (An earlier
  version of this document described a Redis fallback path. That path was never
  implemented because Redis itself was never wired in — correcting the record here
  rather than leaving a described behavior that doesn't exist.)
- **Dashboard is down or disconnects** — the gateway's WebSocket broadcast checks
  `if active_websockets:` before doing any work and iterates defensively (dead
  sockets are pruned, not retried). No impact on decision latency or enforcement;
  the dashboard is purely observability.
- **A single gateway worker process crashes** — no supervisor/restart policy is
  configured in this build (no systemd unit, no Docker healthcheck restart, no
  process manager). This is a real gap for a production deployment, not yet
  addressed here.
