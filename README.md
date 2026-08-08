# SENTRA — Zero Trust API Security Platform

<p align="center">
  <img src="https://img.shields.io/badge/Status-Hackathon_MVP-success" alt="Status Badge"/>
  <img src="https://img.shields.io/badge/p99_latency-2.57ms-blue" alt="Latency Badge"/>
  <img src="https://img.shields.io/badge/False_Positives-0.25%25_on_hard_negatives-orange" alt="Accuracy Badge"/>
</p>

> Never trust a valid token. Continuously verify the behaviour behind it.

**Docs:** [Architecture](docs/ARCHITECTURE.md) · [Threat Model](docs/THREAT_MODEL.md) · [Benchmark Report](docs/BENCHMARK_REPORT.md)

## The Problem

Broken Object Level Authorization (BOLA) is the #1 OWASP API threat, responsible for massive data breaches worldwide. Traditional Web Application Firewalls (WAFs) are blind to BOLA. They look for malicious signatures like SQL injection strings, but a BOLA attack uses a perfectly valid token and a normal-looking API request. To a WAF, an attacker stealing millions of records looks exactly like a power user.

## The Solution

SENTRA is an API security gateway powered by **behavioral identity profiling**. Instead of matching static signatures, SENTRA sits in front of your API, maps every request to an identity, and builds a real-time behavioral graph — who owns what, who calls which endpoints, how fast, in what order. By analyzing resource ownership, sequence, and access patterns, SENTRA catches logical flaws like BOLA and BFLA that have valid syntax and a valid token, without a single regex.

## Quick Start

Requires Python 3.11+ and Node 18+.

```bash
# 1. Install Python dependencies (gateway + engine + mock API + benchmarks)
pip install -r requirements.txt

# 2. Generate fixture data (benign + attack traffic, deterministic seed=42)
python -m simulator.generate_fixtures

# 3. Start the mock target API (a deliberately vulnerable NeoBank API)
uvicorn mock_api.main:app --port 9000 &

# 4. Start the SENTRA gateway (trains on fixtures/benign_events.jsonl at boot)
uvicorn gateway.gateway:app --port 8080 &

# 5. Start the dashboard in live mode
cd dashboard && npm install && npm run dev

# 6. Try the hero attack — a legitimate customer enumerating other customers' accounts
python -m simulator.run --scenario bola --target http://localhost:8080 --rate 3 --duration 60
```

Open http://localhost:5173 and watch the Live Traffic / Incidents views while the attack runs.

## Architecture

```mermaid
graph TD
    Client -->|API Requests| Gateway[SENTRA Gateway :8080]
    Gateway -->|Pre-flight score| Engine[Detection Engine — in-process]
    Engine -->|Verdict| Gateway
    Gateway -->|Proxy if ALLOW/MONITOR| MockAPI[Target API :9000]
    Gateway -->|Post-flight observe, background task| Engine
    Gateway -->|WebSocket: event/stats/incident frames| Dashboard[Dashboard :5173]
    Dashboard -->|REST: stats/events/incidents/graph| Gateway
```

The engine and gateway are a single process with in-memory state — no external datastore
in this build. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full request
lifecycle, per-stage timings, and known scaling limits of this design.

## WAF vs SENTRA — measured, not estimated

Real 41-regex signature WAF vs the real SENTRA engine, same 1,500-attack / 8,550-benign
dataset. Full methodology in [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md).

| Attack Class | Signature WAF | SENTRA |
|---|---|---|
| BOLA (Broken Object Level Auth) | 0 / 400 (0%) | 400 / 400 (100%) |
| BFLA (Broken Function Level Auth) | 0 / 100 (0%) | 100 / 100 (100%) |
| Credential Abuse | 0 / 200 (0%) | 200 / 200 (100%) |
| Mass Assignment | 0 / 50 (0%) | 50 / 50 (100%) |
| Excessive Data Exposure | 0 / 150 (0%) | 150 / 150 (100%) |
| Scraping / Enumeration / Rate Abuse / Sequence Anomaly / Token Anomaly | 0 / 500 (0%) | 500 / 500 (100%) |
| **TOTAL** | **0 / 1500 (0%)** | **1500 / 1500 (100%)** |
| False positives (benign flagged) | 0 / 8550 | 21 / 8550 (0.25%) |

The signature WAF can't see any of this — every attack above uses a syntactically valid
request and a valid token. There's nothing for a regex to match.

**The 100% detection number is real, but we're not the ones who'd lead with it** — we
wrote both the attack generator and the detectors, so a detector built to catch the
exact pattern its own paired generator produces isn't a hard test. The number we'd
defend under questioning is the **0.25% false-positive rate**: it was measured against
deliberately-planted hard negatives (a support agent legitimately crossing tenant
boundaries to service customers — exactly the traffic that should *not* be blocked),
it's not the number our own generator was optimized to produce, and getting it there
cost two real bug fixes (see `docs/BENCHMARK_REPORT.md` Section 7). Low false positives
on adversarially-realistic benign traffic is the harder, more meaningful claim.

## Benchmark Highlights — all measured (see [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md))

- **False-positive rate: 0.25%** on deliberately-planted hard negatives (N=8,550
  benign) — the number worth defending, not the recall figure below
- **p99 decision latency:** 2.57 ms (in-process, warmed up, N=50,000)
- **Detection:** 100% recall on our own generated attack fixtures (N=1,500) — real,
  but self-generated attacks/detectors sharing a design (e.g. both look for
  consecutive-ID walks) make this a softer claim than the FPR above
- **Throughput:** ~700 req/s single-threaded, in-process. *(End-to-end gateway
  throughput was also measured but has a confirmed measurement confound in this dev
  environment — see the report before quoting a gateway-level number.)*

## Project Structure

```
.
├── benchmarks/      # Latency, accuracy, and WAF-baseline benchmark suites
├── contracts/       # Frozen shared schemas (ApiEvent, Verdict, Incident)
├── dashboard/        # React/Vite real-time UI (mock / live / replay modes)
├── docs/             # Architecture, threat model, benchmark report
├── engine/           # Detection engine: BOLA, BFLA, sequence, anomaly, exposure,
│                      #   mass-assignment, credential-abuse detectors + risk fusion
├── fixtures/         # Deterministic synthetic benign + attack event data (seed=42)
├── gateway/          # FastAPI reverse-proxy gateway (auth, policy, proxy, WS)
├── mock_api/         # Deliberately vulnerable target API (NeoBank)
└── simulator/        # Attack simulators + benign traffic / fixture generator
```

## Demo

See [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) for a step-by-step guide.

The deployed dashboard talks to a real deployed backend — the gateway, the detection
engine, and the vulnerable target API all running live — so every verdict, risk
score, and incident on the page was computed on the spot, not replayed from a
recording. See [docs/GO_LIVE_GUIDE.md](docs/GO_LIVE_GUIDE.md) for how it's deployed
(backend on Railway, dashboard on Vercel).

The dashboard also has `mock` and `replay` modes behind the same interface, used for
offline development and as a fallback if the backend is unreachable.

## Team

Built by a team of four at NeuroHack.
