# SENTRA Architecture

This document outlines the architecture, data flow, scaling model, and failure modes of SENTRA.

## Component Diagram

```mermaid
graph TD
    Client((Client)) -->|API Requests| Gateway[SENTRA Gateway :8080]
    Gateway <-->|Pre/Post Flight| Engine[Security Engine in-process]
    Gateway -->|Proxied Requests| MockAPI[Mock API :9000]
    Engine <-->|State Sync & Pub/Sub| Redis[(Redis :6379)]
    Redis -->|WebSocket Broadcast| Dashboard[SENTRA Dashboard :5173]
```

## Request Lifecycle Sequence

The following sequence details the lifecycle of a request flowing through the SENTRA Gateway, annotated with typical timings:

```mermaid
sequenceDiagram
    participant C as Client
    participant G as SENTRA Gateway
    participant E as Security Engine
    participant U as Upstream API
    participant D as Dashboard

    C->>G: 1. Request arrives (~0.1ms)
    G->>G: 2. JWT decode + Identity extraction (~0.3ms)
    G->>G: 3. ApiEvent construction (~0.2ms)
    G->>E: 4. Engine.score() pre-flight (~2-5ms)
    
    alt Decision: BLOCK/CHALLENGE
        E-->>G: Return Block
        G-->>C: 5a. Return 403 Forbidden (~0.1ms)
    else Decision: ALLOW/MONITOR
        E-->>G: Return Allow
        G->>U: 5b. Proxy to upstream
        U-->>G: 6. Upstream response (~5-50ms)
        G-->>C: Forward response
        G-x E: 7. Engine.observe() post-flight (~1-3ms async)
        E-x D: 8. WebSocket broadcast to dashboard (~0.1ms async)
    end
```

## Data Flow Diagram

1. **Ingestion:** API traffic enters the SENTRA Gateway. The gateway acts as a reverse proxy, intercepting every request.
2. **Analysis:** The Gateway extracts identity metadata (JWT claims, tokens, IP, User-Agent) and constructs an `ApiEvent`.
3. **Scoring:** The Engine processes the `ApiEvent` in real-time, executing behavioral models and heuristics to calculate a threat score.
4. **Enforcement:** Based on the score, the Gateway makes a synchronous allow/block routing decision.
5. **Observation:** Once the upstream API responds, a post-flight `observe()` phase updates state in Redis asynchronously.
6. **Visualization:** Relevant threat data and metrics are pushed via Redis Pub/Sub to the Dashboard via WebSockets.

## Scaling Model

SENTRA is designed to scale horizontally across high-throughput environments.
- **Stateless Gateway:** The gateway instances are largely stateless and can be scaled horizontally behind a load balancer.
- **Shared State via Redis:** The Security Engine maintains real-time behavior profiles (e.g., token usage, resource access graphs, rate limits) across distributed gateway instances via a shared Redis cluster.
- **In-process Engine:** The Engine runs in-process with the Gateway, avoiding extra network hops for scoring, leading to single-digit millisecond latency.

## HA & Failure Modes

SENTRA is engineered with resilience in mind:
- **Redis Dies:** The Engine falls back to an in-memory cache. It loses cross-instance synchronization but continues to protect traffic based on local state.
- **Engine Throws Exception:** SENTRA is configured to "fail open" to ensure business continuity. The request is allowed (ALLOW), and an alert is logged.
- **Upstream Slow:** Gateway times out at 30s. The Engine still successfully scores the pre-flight request and logs the timeout anomaly.
- **Dashboard Down:** The Dashboard is purely an observability tool. If it goes offline, there is zero impact on the security decisions and gateway performance.
