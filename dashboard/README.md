# SENTRA Dashboard — Role C

**React 18 + TypeScript + Vite 5 + TailwindCSS 3 + Recharts**

SOC console aesthetic, dark theme, mock-first architecture.

## Quick Start

```bash
cd dashboard

# Mock mode (no backend needed):
npm run dev

# Live mode (requires gateway on :8080):
VITE_MODE=live npm run dev
```

Runs on `http://localhost:5173`

## Mode Toggle

The app reads `VITE_MODE` env var:
- `mock` (default) — serves from generated fixture data, replays events on a 500ms timer
- `live` — connects to `http://localhost:8080/_sentra/*` and WebSocket at `/_sentra/ws/live`

Edit `.env` to switch permanently, or pass inline: `VITE_MODE=live npm run dev`

## What's Built (P0 ✅ P1 ✅ P2 partial)

### P0 — Live Traffic (complete)
- **CommandHeader** — RPS, total, blocked, challenged, incidents, **p50/p95/p99 decision latency** (scoring metric, prominently displayed)
- **LiveTrafficTable** — streaming table, colour-coded by decision, row-click event drawer, 200-row DOM cap, pause-on-hover
- **RiskTimeline** — Recharts area chart, risk over time, attack window detection
- **IncidentList + IncidentDetail** — severity-sorted cards + evidence table with contribution bars, OWASP/MITRE badges, narrative, recommended action

### P1 — Advanced Views (complete)
- **AttackGraph** — `react-force-graph-2d`, node colour by type, size by type, red risk halos, click-to-highlight fan-out
- **CoveragePanel** — OWASP API Top 10 grid (10 cells) + MITRE ATT&CK technique strip (8 techniques), cells light up with detection counts
- **PolicyConsole** — YAML editor, hot-reload via `PUT /_sentra/policies`, save/reload buttons, dirty state tracking, success/error toasts
- **ExecutiveReport** — rendered summary + `jsPDF` export button

### P2 — Extras (complete)
- **ThreatHunt** — AI chat panel over `POST /_sentra/hunt`, suggested queries, inline event cards

## Architecture

```
src/
├── lib/
│   ├── api.ts       — mock/live toggle, all data fetching
│   ├── mock.ts      — seeded PRNG data generator, replay engine
│   ├── types.ts     — TypeScript mirrors of contracts/schemas.py
│   └── utils.ts     — formatters, color maps
├── components/
│   ├── layout/      — Shell, Sidebar
│   ├── header/      — CommandHeader (latency meters)
│   ├── traffic/     — LiveTrafficTable, EventDrawer
│   ├── incidents/   — IncidentList, IncidentDetail
│   ├── graph/       — AttackGraph
│   ├── timeline/    — RiskTimeline
│   ├── coverage/    — CoveragePanel
│   ├── policy/      — PolicyConsole
│   ├── report/      — ExecutiveReport
│   └── hunt/        — ThreatHunt
└── pages/           — one file per nav item
```

## Design System

| Token | Value |
|---|---|
| Background | `#0B0F14` |
| Surface | `#121821` |
| Border | `#1E2733` |
| Text | `#E6EDF3` |
| Muted | `#7D8A9A` |
| ALLOW | `#3FB950` |
| MONITOR | `#388BFD` |
| THROTTLE | `#D29922` |
| CHALLENGE | `#F0883E` |
| BLOCK | `#F85149` |
| Accent | `#39C5CF` |

Monospace: `JetBrains Mono` (numbers, IDs, paths)
Sans: `Inter` (prose)

## Known Issues / Notes

- `react-force-graph-2d` types are loose — cast via `as object` pattern
- Mock replay fires every 500ms; adjust `createReplayStream` interval for demo speed
- In live mode: ensure gateway has CORS header `Access-Control-Allow-Origin: http://localhost:5173`

## Interface Contracts Consumed

All types mirror `contracts/schemas.py` exactly. No local modifications.

Endpoints consumed:
- `GET /_sentra/health`
- `GET /_sentra/stats`  
- `GET /_sentra/events?limit=200`
- `GET /_sentra/incidents`
- `GET /_sentra/incidents/{id}`
- `GET /_sentra/graph`
- `GET /_sentra/policies`
- `PUT /_sentra/policies`
- `POST /_sentra/hunt`
- `GET /_sentra/report/executive`
- `POST /_sentra/replay`
- `WS /_sentra/ws/live`
