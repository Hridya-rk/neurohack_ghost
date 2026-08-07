/**
 * API abstraction layer.
 * VITE_MODE=mock → serves from mock.ts
 * VITE_MODE=live → hits http://localhost:8080/_sentra/*
 */
import type {
  ApiEvent, Stats, Incident, GraphSnapshot,
  ExecutiveReport, HuntResult, Verdict
} from './types'
import {
  generateIncidents, generateGraph, generateExecutiveReport,
  generateStats, generateEvent, createReplayStream,
} from './mock'

const MODE = import.meta.env.VITE_MODE ?? 'mock'
const API_BASE = import.meta.env.VITE_API_BASE ?? 'http://localhost:8080'
const WS_URL = import.meta.env.VITE_WS_URL ?? 'ws://localhost:8080/_sentra/ws/live'

export const IS_MOCK = MODE === 'mock'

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

// ── Stats ────────────────────────────────────────────────────────────────────
export async function fetchStats(): Promise<Stats> {
  if (IS_MOCK) return _stats
  return apiFetch<Stats>('/stats')
}

// ── Events ───────────────────────────────────────────────────────────────────
export async function fetchEvents(limit = 200, since?: number): Promise<ApiEvent[]> {
  if (IS_MOCK) {
    return [..._events].reverse().slice(0, limit)
  }
  const qs = new URLSearchParams({ limit: String(limit) })
  if (since !== undefined) qs.set('since', String(since))
  const data = await apiFetch<{ events: ApiEvent[] }>(`/events?${qs}`)
  return data.events
}

// ── Incidents ────────────────────────────────────────────────────────────────
export async function fetchIncidents(): Promise<Incident[]> {
  if (IS_MOCK) return generateIncidents()
  const data = await apiFetch<{ incidents: Incident[] }>('/incidents')
  return data.incidents
}

export async function fetchIncident(id: string): Promise<{ incident: Incident; events: ApiEvent[] }> {
  if (IS_MOCK) {
    const incidents = generateIncidents()
    const incident = incidents.find(i => i.incident_id === id) ?? incidents[0]
    return { incident, events: _events.slice(0, 10) }
  }
  return apiFetch(`/incidents/${id}`)
}

// ── Graph ────────────────────────────────────────────────────────────────────
export async function fetchGraph(): Promise<GraphSnapshot> {
  if (IS_MOCK) return generateGraph()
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
  if (IS_MOCK) return { policies: [], yaml: DEFAULT_POLICY_YAML }
  return apiFetch('/policies')
}

export async function updatePolicies(yaml: string): Promise<{ ok: boolean; reloaded: number }> {
  if (IS_MOCK) {
    await new Promise(r => setTimeout(r, 400))
    return { ok: true, reloaded: 5 }
  }
  return apiFetch('/policies', { method: 'PUT', body: JSON.stringify({ yaml }) })
}

// ── Threat hunt ───────────────────────────────────────────────────────────────
export async function hunt(query: string): Promise<HuntResult> {
  if (IS_MOCK) {
    await new Promise(r => setTimeout(r, 800))
    return {
      answer: `Threat hunt analysis for: "${query}"\n\nFound 3 suspicious patterns matching your query. The primary actor (attacker_0) accessed 47 accounts not in their ownership set. IP 185.220.101.34 is associated with the Tor exit node network. Recommend immediate token revocation and IP block.`,
      events: _events.filter(e => e.verdict && e.verdict.risk_score > 0.5).slice(0, 5),
    }
  }
  return apiFetch('/hunt', { method: 'POST', body: JSON.stringify({ query }) })
}

// ── Executive report ──────────────────────────────────────────────────────────
export async function fetchExecutiveReport(): Promise<ExecutiveReport> {
  if (IS_MOCK) return generateExecutiveReport()
  return apiFetch('/report/executive')
}

// ── Replay ────────────────────────────────────────────────────────────────────
export async function triggerReplay(fixture = 'attack_events.jsonl', speed = 10): Promise<void> {
  if (IS_MOCK) return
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

export function startLiveStream(callbacks: LiveCallbacks): () => void {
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
