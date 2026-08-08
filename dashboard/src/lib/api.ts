/**
 * API abstraction layer.
 * VITE_MODE=mock   → serves from mock.ts (seeded random generator, no backend needed)
 * VITE_MODE=live   → hits http://localhost:8080/_sentra/* (needs the real gateway running)
 * VITE_MODE=replay → replays a real recorded attack session from /session/*.json,
 *                    captured from an actual gateway run. Every fetch/stream function
 *                    below returns exactly the same shape replay or live -- no
 *                    view/component ever needs to know which one it's talking to.
 *
 * Default: 'replay' in a production build (no backend to talk to once deployed),
 * 'live' in dev (a real gateway is expected to be running locally).
 */
import type {
  ApiEvent, Stats, Incident, GraphSnapshot,
  ExecutiveReport, HuntResult, Verdict
} from './types'
import {
  generateIncidents, generateGraph,
  generateStats, generateEvent, createReplayStream,
  computeExecutiveReport, computeHuntResult,
} from './mock'

const DEFAULT_MODE = import.meta.env.PROD ? 'replay' : 'live'
const MODE = import.meta.env.VITE_MODE ?? DEFAULT_MODE
const API_BASE = import.meta.env.VITE_API_BASE ?? 'http://localhost:8080'
const WS_URL = import.meta.env.VITE_WS_URL ?? 'ws://localhost:8080/_sentra/ws/live'

export const IS_MOCK = MODE === 'mock'
export const IS_REPLAY = MODE === 'replay'
export const IS_LIVE = MODE === 'live'

// ── In-memory event store (used in both modes) ───────────────────────────────
let _events: ApiEvent[] = []
let _stats: Stats = generateStats([])

export function getEvents(): ApiEvent[] { return _events }
export function getStats(): Stats { return _stats }

// ── HTTP helpers ─────────────────────────────────────────────────────────────
async function apiFetch<T>(path: string, opts?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}/_sentra${path}`, {
    ...opts,
    headers: { 'Content-Type': 'application/json', ...(opts?.headers ?? {}) },
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${path}`)
  return res.json()
}

// ── Recorded session (replay mode) ────────────────────────────────────────────
// Captured verbatim from a real gateway run -- see dashboard/public/session/*.json
// and docs/BENCHMARK_REPORT.md for how. Loaded once, cached, and replayed on a timer.
interface SessionData {
  events: ApiEvent[]      // chronological order (oldest first)
  incidents: Incident[]
  graph: GraphSnapshot
  stats: Stats
}

let _sessionPromise: Promise<SessionData> | null = null

async function loadSession(): Promise<SessionData> {
  if (!_sessionPromise) {
    _sessionPromise = (async () => {
      const [eventsRes, incidentsRes, graph, stats] = await Promise.all([
        fetch('/session/events.json').then(r => r.json()) as Promise<{ events: ApiEvent[] }>,
        fetch('/session/incidents.json').then(r => r.json()) as Promise<{ incidents: Incident[] }>,
        fetch('/session/graph.json').then(r => r.json()) as Promise<GraphSnapshot>,
        fetch('/session/stats.json').then(r => r.json()) as Promise<Stats>,
      ])
      // The gateway serves /_sentra/events most-recent-first; replay wants
      // chronological order so the risk escalation plays out correctly.
      const events = [...eventsRes.events].reverse()
      return { events, incidents: incidentsRes.incidents, graph, stats }
    })()
  }
  return _sessionPromise
}

// ── Stats ────────────────────────────────────────────────────────────────────
export async function fetchStats(): Promise<Stats> {
  if (IS_MOCK) return _stats
  if (IS_REPLAY) return (await loadSession()).stats
  return apiFetch<Stats>('/stats')
}

// ── Events ───────────────────────────────────────────────────────────────────
export async function fetchEvents(limit = 200, since?: number): Promise<ApiEvent[]> {
  if (IS_MOCK) {
    return [..._events].reverse().slice(0, limit)
  }
  if (IS_REPLAY) {
    return [...(await loadSession()).events].reverse().slice(0, limit)
  }
  const qs = new URLSearchParams({ limit: String(limit) })
  if (since !== undefined) qs.set('since', String(since))
  const data = await apiFetch<{ events: ApiEvent[] }>(`/events?${qs}`)
  return data.events
}

// ── Incidents ────────────────────────────────────────────────────────────────
export async function fetchIncidents(): Promise<Incident[]> {
  if (IS_MOCK) return generateIncidents()
  if (IS_REPLAY) return (await loadSession()).incidents
  const data = await apiFetch<{ incidents: Incident[] }>('/incidents')
  return data.incidents
}

export async function fetchIncident(id: string): Promise<{ incident: Incident; events: ApiEvent[] }> {
  if (IS_MOCK) {
    const incidents = generateIncidents()
    const incident = incidents.find(i => i.incident_id === id) ?? incidents[0]
    return { incident, events: _events.slice(0, 10) }
  }
  if (IS_REPLAY) {
    const session = await loadSession()
    const incident = session.incidents.find(i => i.incident_id === id) ?? session.incidents[0]
    const eventIds = new Set(incident?.event_ids ?? [])
    return { incident, events: session.events.filter(e => eventIds.has(e.event_id)) }
  }
  return apiFetch(`/incidents/${id}`)
}

// ── Graph ────────────────────────────────────────────────────────────────────
export async function fetchGraph(): Promise<GraphSnapshot> {
  if (IS_MOCK) return generateGraph()
  if (IS_REPLAY) return (await loadSession()).graph
  return apiFetch<GraphSnapshot>('/graph')
}

// ── Policies ─────────────────────────────────────────────────────────────────
const DEFAULT_POLICY_YAML = `# SENTRA Policy Configuration
version: "1.0"

rules:
  - id: default_block_high_risk
    description: Block requests with risk score >= 0.85
    condition: risk_score >= 0.85
    action: BLOCK

  - id: challenge_elevated_risk
    description: Step-up auth for risk >= 0.70
    condition: risk_score >= 0.70
    action: CHALLENGE

  - id: throttle_moderate_risk
    description: Rate-limit moderate risk requests
    condition: risk_score >= 0.55
    action: THROTTLE

  - id: sensitive_endpoint_lower_threshold
    description: Lower thresholds for payment endpoints
    condition: endpoint_sensitivity >= 4 AND risk_score >= 0.65
    action: BLOCK

  - id: unauthenticated_recon
    description: Block unauthenticated admin probing
    condition: label == RECON AND identity.token_valid == false
    action: BLOCK
`

export async function fetchPolicies(): Promise<{ policies: unknown[]; yaml: string }> {
  if (IS_MOCK || IS_REPLAY) return { policies: [], yaml: DEFAULT_POLICY_YAML }
  return apiFetch('/policies')
}

export async function updatePolicies(yaml: string): Promise<{ ok: boolean; reloaded: number }> {
  if (IS_MOCK || IS_REPLAY) {
    await new Promise(r => setTimeout(r, 400))
    return { ok: true, reloaded: 5 }
  }
  return apiFetch('/policies', { method: 'PUT', body: JSON.stringify({ yaml }) })
}

// ── Threat hunt ───────────────────────────────────────────────────────────────
// Real filtering over real events in every mode -- no fixed canned answer regardless
// of query. Live mode hits a real backend endpoint if one exists; if not (it isn't
// built yet), it falls through to the same real local filter as mock/replay rather
// than a 404.
export async function hunt(query: string): Promise<HuntResult> {
  const events = IS_REPLAY ? (await loadSession()).events : _events
  if (IS_MOCK || IS_REPLAY) {
    await new Promise(r => setTimeout(r, 300))
    return computeHuntResult(query, events)
  }
  try {
    return await apiFetch<HuntResult>('/hunt', { method: 'POST', body: JSON.stringify({ query }) })
  } catch {
    return computeHuntResult(query, events)
  }
}

// ── Executive report ──────────────────────────────────────────────────────────
// Computed from real data in every mode -- never a fixed narrative with numbers that
// can't match what the rest of the dashboard is showing.
export async function fetchExecutiveReport(): Promise<ExecutiveReport> {
  if (IS_MOCK) return computeExecutiveReport(_events, _stats, generateIncidents())
  if (IS_REPLAY) {
    const session = await loadSession()
    return computeExecutiveReport(session.events, session.stats, session.incidents)
  }
  try {
    return await apiFetch<ExecutiveReport>('/report/executive')
  } catch {
    const [events, stats, incidents] = await Promise.all([fetchEvents(500), fetchStats(), fetchIncidents()])
    return computeExecutiveReport(events, stats, incidents)
  }
}

// ── Replay trigger (live mode only -- asks a real gateway to replay a fixture) ──
export async function triggerReplay(fixture = 'attack_events.jsonl', speed = 10): Promise<void> {
  if (IS_MOCK) return
  if (IS_REPLAY) { restartSessionReplay(); return }
  await apiFetch('/replay', { method: 'POST', body: JSON.stringify({ fixture, speed }) })
}

// ── WebSocket / mock stream ───────────────────────────────────────────────────
export interface LiveCallbacks {
  onEvent: (e: ApiEvent) => void
  onStats: (s: Stats) => void
  onIncident: (i: Incident) => void
}

let _ws: WebSocket | null = null
let _mockStop: (() => void) | null = null

// ── Session replay stream (replay mode) ───────────────────────────────────────
const REPLAY_SPEED = 8       // ~8x faster than the real recorded session
const REPLAY_MAX_GAP_MS = 1500  // cap so a long real gap doesn't stall the demo
let _replayTimeout: ReturnType<typeof setTimeout> | null = null
let _replayCallbacks: LiveCallbacks | null = null
let _replayGeneration = 0  // bumped on restart/stop so stale timers no-op

function decisionCounts(events: ApiEvent[]) {
  const decisions: Record<string, number> = { ALLOW: 0, MONITOR: 0, THROTTLE: 0, CHALLENGE: 0, BLOCK: 0 }
  const labels: Record<string, number> = {}
  for (const e of events) {
    const d = e.verdict?.decision ?? 'ALLOW'
    decisions[d] = (decisions[d] ?? 0) + 1
    for (const l of e.verdict?.labels ?? []) labels[l] = (labels[l] ?? 0) + 1
  }
  return { decisions, labels }
}

async function runSessionReplay(callbacks: LiveCallbacks, generation: number): Promise<void> {
  const session = await loadSession()
  if (generation !== _replayGeneration) return  // stopped/restarted while loading

  const played: ApiEvent[] = []
  let i = 0

  const step = () => {
    if (generation !== _replayGeneration) return
    if (i >= session.events.length) {
      // Loop: reset and start again from the top.
      played.length = 0
      i = 0
    }
    const evt = session.events[i]
    played.push(evt)
    callbacks.onEvent(evt)

    const { decisions, labels } = decisionCounts(played)
    callbacks.onStats({
      ...session.stats,
      total_requests: played.length,
      blocked: decisions.BLOCK,
      challenged: decisions.CHALLENGE,
      throttled: decisions.THROTTLE,
      decisions: decisions as Stats['decisions'],
      labels,
    })

    const incident = session.incidents.find(inc => inc.event_ids[inc.event_ids.length - 1] === evt.event_id)
    if (incident) callbacks.onIncident(incident)

    const next = session.events[(i + 1) % session.events.length]
    const gapMs = next ? Math.max(0, (next.ts - evt.ts) * 1000) / REPLAY_SPEED : 300
    i += 1
    _replayTimeout = setTimeout(step, Math.min(gapMs, REPLAY_MAX_GAP_MS))
  }

  step()
}

function stopSessionReplay(): void {
  _replayGeneration += 1
  if (_replayTimeout) { clearTimeout(_replayTimeout); _replayTimeout = null }
}

function restartSessionReplay(): void {
  stopSessionReplay()
  if (_replayCallbacks) {
    _replayGeneration += 1
    runSessionReplay(_replayCallbacks, _replayGeneration)
  }
}

export function startLiveStream(callbacks: LiveCallbacks): () => void {
  if (IS_REPLAY) {
    _replayCallbacks = callbacks
    _replayGeneration += 1
    runSessionReplay(callbacks, _replayGeneration)
    return () => { stopSessionReplay(); _replayCallbacks = null }
  }

  if (IS_MOCK) {
    // seed with initial burst
    const startTs = Date.now() / 1000 - 60
    for (let i = 0; i < 40; i++) {
      const evt = generateEvent(startTs + i * 1.5, false)
      _events.push(evt)
    }
    _stats = generateStats(_events)
    callbacks.onStats(_stats)
    _events.slice().reverse().slice(0, 200).forEach(callbacks.onEvent)

    _mockStop = createReplayStream(
      (evt) => {
        _events.push(evt)
        if (_events.length > 500) _events.shift()
        callbacks.onEvent(evt)
      },
      (stats) => {
        _stats = stats
        callbacks.onStats(stats)
      },
    )
    return () => { _mockStop?.(); _mockStop = null }
  }

  // Live WebSocket
  if (_ws) _ws.close()
  _ws = new WebSocket(WS_URL)

  _ws.onmessage = (msg) => {
    try {
      const frame = JSON.parse(msg.data)
      if (frame.type === 'event') callbacks.onEvent(frame.payload)
      else if (frame.type === 'stats') callbacks.onStats(frame.payload)
      else if (frame.type === 'incident') callbacks.onIncident(frame.payload)
    } catch { /* ignore */ }
  }

  return () => { _ws?.close(); _ws = null }
}

// ── Verdict for a single event (mock) ────────────────────────────────────────
export function getVerdict(_event: ApiEvent): Verdict | undefined {
  return _event.verdict
}
