/**
 * Mock data generator for SENTRA dashboard.
 * Produces realistic ApiEvent + Verdict payloads without any backend.
 * Uses deterministic seeding for reproducible demos.
 */
import type { ApiEvent, Verdict, Incident, Stats, GraphSnapshot, ExecutiveReport } from './types'
import { THREAT_LABELS } from './types'

// ── Seeded PRNG ──────────────────────────────────────────────────────────────
let seed = 0xDEADBEEF
function rand(): number {
  seed = (seed ^ (seed << 13)) >>> 0
  seed = (seed ^ (seed >> 17)) >>> 0
  seed = (seed ^ (seed << 5)) >>> 0
  return seed / 0x100000000
}
function randInt(min: number, max: number): number {
  return Math.floor(rand() * (max - min + 1)) + min
}
function pick<T>(arr: T[]): T {
  return arr[Math.floor(rand() * arr.length)]
}

// ── Persona definitions ──────────────────────────────────────────────────────
const PERSONAS = [
  { sub: 'user_1042', ip: '10.0.1.42', accounts: ['1042'] },
  { sub: 'user_2201', ip: '10.0.1.91', accounts: ['2201', '2202'] },
  { sub: 'user_3317', ip: '172.16.0.55', accounts: ['3317'] },
  { sub: 'attacker_0', ip: '185.220.101.34', accounts: ['1042', '1043', '1044', '1050', '1099'] },
]

const ENDPOINTS = [
  { template: '/api/v1/accounts/{account_id}', method: 'GET' },
  { template: '/api/v1/accounts/{account_id}/transactions', method: 'GET' },
  { template: '/api/v1/cards/{card_id}', method: 'GET' },
  { template: '/api/v1/users/{user_id}/profile', method: 'GET' },
  { template: '/api/v1/accounts', method: 'GET' },
  { template: '/api/v1/payments', method: 'POST' },
  { template: '/api/v1/auth/login', method: 'POST' },
]

const USER_AGENTS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)',
  'python-httpx/0.25.0',
  'curl/7.88.1',
]

// ── Event generation ─────────────────────────────────────────────────────────
let eventCounter = 0

function makeId(): string {
  return Array.from({ length: 32 }, () => Math.floor(rand() * 16).toString(16)).join('')
}

function makeVerdict(riskScore: number, label?: string): Verdict {
  const decision = riskScore >= 0.85 ? 'BLOCK'
    : riskScore >= 0.70 ? 'CHALLENGE'
    : riskScore >= 0.55 ? 'THROTTLE'
    : riskScore >= 0.30 ? 'MONITOR'
    : 'ALLOW'

  const trust_tier = riskScore >= 0.70 ? 'UNTRUSTED'
    : riskScore >= 0.55 ? 'SUSPECT'
    : riskScore >= 0.30 ? 'NORMAL'
    : 'TRUSTED'

  const labels = label ? [label] : []
  const owasp = label === 'BOLA' ? ['API1'] : label === 'BFLA' ? ['API5'] : label === 'RATE_ABUSE' ? ['API4'] : []
  const mitre = label === 'BOLA' ? ['T1078'] : label === 'SCRAPING' ? ['T1119'] : []

  const reasons = riskScore > 0.3 ? [
    {
      detector: label === 'BOLA' ? 'bola_ownership' : 'rate_limiter',
      score: riskScore,
      weight: 0.6,
      contribution: riskScore * 0.6,
      detail: label === 'BOLA'
        ? `User accessed account ${randInt(1000, 9999)} which is not in their ownership set (owns: [${randInt(1000, 9999)}]).`
        : `Request rate ${randInt(50, 200)}/min exceeds baseline of ${randInt(5, 20)}/min for this identity.`,
    },
    {
      detector: 'sequence_anomaly',
      score: riskScore * 0.7,
      weight: 0.4,
      contribution: riskScore * 0.28,
      detail: `Endpoint sequence diverges from learned persona pattern by ${(rand() * 40 + 20).toFixed(0)}%.`,
    },
  ] : []

  const explanation = riskScore >= 0.85
    ? `BLOCKED: ${label || 'THREAT'} detected — user accessed objects outside ownership scope at elevated rate.`
    : riskScore >= 0.55
    ? `THROTTLED: Anomalous access pattern detected. ${(riskScore * 100).toFixed(0)}% risk score.`
    : riskScore >= 0.30
    ? `MONITOR: Slight deviation from baseline behaviour. Watching.`
    : `Normal request — matches learned identity baseline.`

  return {
    event_id: makeId(),
    risk_score: riskScore,
    decision,
    labels,
    reasons,
    owasp,
    mitre,
    explanation,
    trust_tier,
    inference_ms: rand() * 3 + 0.5,
    policy_matched: riskScore >= 0.85 ? 'default_block_high_risk' : null,
  }
}

export function generateEvent(ts: number, isAttack = false): ApiEvent {
  eventCounter++
  const persona = isAttack ? PERSONAS[3] : pick(PERSONAS.slice(0, 3))
  const ep = pick(ENDPOINTS)
  const accountId = isAttack
    ? String(randInt(1042, 1099))
    : pick(persona.accounts)
  const path = ep.template
    .replace('{account_id}', accountId)
    .replace('{card_id}', `card_${randInt(100, 999)}`)
    .replace('{user_id}', persona.sub)

  const riskScore = isAttack ? (0.55 + rand() * 0.45) : (rand() * 0.28)
  const label = isAttack ? 'BOLA' : null

  const event: ApiEvent = {
    event_id: makeId(),
    ts,
    method: ep.method,
    path,
    route_template: ep.template,
    path_params: { account_id: accountId },
    query: {},
    resource_ids: [accountId],
    client_ip: persona.ip,
    user_agent: pick(USER_AGENTS),
    session_id: `sess_${persona.sub}_${String(Math.floor(ts / 3600))}`,
    body_size: ep.method === 'POST' ? randInt(50, 500) : 0,
    body_keys: ep.method === 'POST' ? ['amount', 'currency'] : [],
    identity: {
      sub: persona.sub,
      roles: ['customer'],
      scopes: ['read:accounts', 'read:transactions'],
      tenant: 'acme_bank',
      token_id: `tok_${persona.sub}`,
      token_valid: true,
      auth_method: 'jwt',
    },
    upstream: {
      status: riskScore >= 0.85 ? 403 : 200,
      latency_ms: rand() * 20 + 2,
      resp_size: randInt(200, 8000),
      resp_record_count: isAttack ? randInt(10, 50) : randInt(1, 5),
      resp_field_count: randInt(5, 20),
    },
    label,
    verdict: makeVerdict(riskScore, label || undefined),
  }
  return event
}

// ── Stats generation ─────────────────────────────────────────────────────────
export function generateStats(events: ApiEvent[]): Stats {
  const decisions = { ALLOW: 0, MONITOR: 0, THROTTLE: 0, CHALLENGE: 0, BLOCK: 0 }
  const labels: Record<string, number> = {}
  let blocked = 0, challenged = 0, throttled = 0

  for (const e of events) {
    const v = e.verdict
    if (!v) continue
    decisions[v.decision] = (decisions[v.decision] || 0) + 1
    if (v.decision === 'BLOCK') blocked++
    if (v.decision === 'CHALLENGE') challenged++
    if (v.decision === 'THROTTLE') throttled++
    for (const l of v.labels) {
      labels[l] = (labels[l] || 0) + 1
    }
  }

  const inferenceTimes = events
    .map(e => e.verdict?.inference_ms ?? 0)
    .filter(v => v > 0)
    .sort((a, b) => a - b)

  const p50 = inferenceTimes[Math.floor(inferenceTimes.length * 0.5)] ?? 1.2
  const p95 = inferenceTimes[Math.floor(inferenceTimes.length * 0.95)] ?? 3.8
  const p99 = inferenceTimes[Math.floor(inferenceTimes.length * 0.99)] ?? 6.1

  const span = events.length > 1
    ? (events[events.length - 1].ts - events[0].ts) || 1
    : 1
  const rps = events.length / span

  return {
    rps: Math.round(rps * 10) / 10,
    total_requests: events.length,
    blocked,
    challenged,
    throttled,
    incidents_open: 2,
    p50_ms: Math.round(p50 * 100) / 100,
    p95_ms: Math.round(p95 * 100) / 100,
    p99_ms: Math.round(p99 * 100) / 100,
    decisions,
    labels,
  }
}

// ── Incidents ────────────────────────────────────────────────────────────────
export function generateIncidents(): Incident[] {
  const now = Date.now() / 1000
  return [
    {
      incident_id: 'inc_bola_001',
      first_seen: now - 3600,
      last_seen: now - 60,
      actor: { sub: 'attacker_0', ip: '185.220.101.34', token_id: 'tok_attacker_0' },
      category: 'BOLA',
      severity: 'CRITICAL',
      risk_score: 0.94,
      event_count: 47,
      event_ids: Array.from({ length: 47 }, () => makeId()),
      owasp: ['API1'],
      mitre: ['T1078', 'T1530'],
      narrative: 'Authenticated user attacker_0 (IP 185.220.101.34) accessed 47 distinct account objects across the /api/v1/accounts/{account_id}/transactions endpoint in under 4 minutes. The access pattern is consistent with BOLA (Broken Object Level Authorization) exploitation — a sequential enumeration of account IDs not belonging to this identity. Token was quarantined after the 6th anomalous request.',
      evidence: [
        { detector: 'bola_ownership', score: 0.97, weight: 0.6, contribution: 0.582, detail: 'User accessed 47 accounts outside their known ownership set [1042]. Sequential IDs 1043–1089 accessed in order.' },
        { detector: 'rate_anomaly', score: 0.88, weight: 0.3, contribution: 0.264, detail: 'Request rate 12.3/s vs baseline 0.08/s — 154× above normal for this identity.' },
        { detector: 'sequence_anomaly', score: 0.75, weight: 0.1, contribution: 0.075, detail: 'Endpoint repetition pattern diverges from benign persona by 94%.' },
      ],
      recommended_action: 'Revoke token tok_attacker_0 immediately. Block IP 185.220.101.34 at perimeter. Escalate to fraud team — data exposure of up to 47 accounts.',
      status: 'OPEN',
    },
    {
      incident_id: 'inc_scraping_002',
      first_seen: now - 7200,
      last_seen: now - 1800,
      actor: { sub: 'user_2201', ip: '172.16.0.55', token_id: 'tok_user_2201' },
      category: 'SCRAPING',
      severity: 'HIGH',
      risk_score: 0.78,
      event_count: 312,
      event_ids: Array.from({ length: 20 }, () => makeId()),
      owasp: ['API4', 'API6'],
      mitre: ['T1119'],
      narrative: 'User user_2201 made 312 requests to the /api/v1/accounts listing endpoint over 90 minutes — a rate 38× above their established baseline. Response sizes suggest bulk data extraction. Pattern is consistent with automated scraping of account metadata.',
      evidence: [
        { detector: 'rate_limiter', score: 0.88, weight: 0.5, contribution: 0.44, detail: 'Sustained 3.4 req/s over 90 min. Baseline for this user is 0.09 req/s.' },
        { detector: 'data_volume', score: 0.72, weight: 0.35, contribution: 0.252, detail: 'Total response body 8.4MB in session. 95th percentile for this role is 0.3MB.' },
        { detector: 'ua_anomaly', score: 0.61, weight: 0.15, contribution: 0.0915, detail: 'User-Agent switched from browser to python-httpx/0.25.0 mid-session.' },
      ],
      recommended_action: 'Apply stricter rate limits to this user. Require step-up authentication. Review data accessed in this session.',
      status: 'OPEN',
    },
    {
      incident_id: 'inc_token_003',
      first_seen: now - 14400,
      last_seen: now - 10800,
      actor: { sub: 'user_3317', ip: '203.0.113.77', token_id: 'tok_user_3317_old' },
      category: 'TOKEN_ANOMALY',
      severity: 'MEDIUM',
      risk_score: 0.62,
      event_count: 8,
      event_ids: Array.from({ length: 8 }, () => makeId()),
      owasp: ['API2'],
      mitre: ['T1539'],
      narrative: 'A token belonging to user_3317 was used from an IP address (203.0.113.77) 6,000km from their registered location. Token was originally issued to IP 10.0.1.55. The token has since expired naturally, but the geographic anomaly warrants review.',
      evidence: [
        { detector: 'geo_anomaly', score: 0.81, weight: 0.7, contribution: 0.567, detail: 'Token issued from 10.0.1.55 (London, GB), used from 203.0.113.77 (Bucharest, RO) 3h later. Impossible travel.' },
        { detector: 'token_age', score: 0.42, weight: 0.3, contribution: 0.126, detail: 'Token used 23.8h after issuance. Session expiry configured at 24h.' },
      ],
      recommended_action: 'Force re-authentication for user_3317. Invalidate all active sessions. Review login history.',
      status: 'ACKNOWLEDGED',
    },
  ]
}

// ── Graph ────────────────────────────────────────────────────────────────────
export function generateGraph(): GraphSnapshot {
  const nodes = [
    { id: 'u_attacker_0', type: 'user' as const, label: 'attacker_0', risk: 0.94 },
    { id: 'u_user_1042', type: 'user' as const, label: 'user_1042', risk: 0.12 },
    { id: 'u_user_2201', type: 'user' as const, label: 'user_2201', risk: 0.61 },
    { id: 'u_user_3317', type: 'user' as const, label: 'user_3317', risk: 0.38 },
    { id: 'ip_185_220', type: 'ip' as const, label: '185.220.101.34', risk: 0.94 },
    { id: 'ip_10_0_1_42', type: 'ip' as const, label: '10.0.1.42', risk: 0.05 },
    { id: 'ip_172_16', type: 'ip' as const, label: '172.16.0.55', risk: 0.58 },
    { id: 'ip_10_0_1_91', type: 'ip' as const, label: '10.0.1.91', risk: 0.55 },
    { id: 'tok_attacker', type: 'token' as const, label: 'tok_attacker_0', risk: 0.94 },
    { id: 'tok_1042', type: 'token' as const, label: 'tok_user_1042', risk: 0.05 },
    { id: 'tok_2201', type: 'token' as const, label: 'tok_user_2201', risk: 0.61 },
    ...Array.from({ length: 12 }, (_, i) => ({
      id: `res_acct_${1042 + i}`,
      type: 'resource' as const,
      label: `account/${1042 + i}`,
      risk: i === 0 ? 0.12 : 0.85 + Math.random() * 0.1,
    })),
    { id: 'ep_transactions', type: 'endpoint' as const, label: '/api/v1/accounts/{id}/transactions', risk: 0.78 },
    { id: 'ep_accounts', type: 'endpoint' as const, label: '/api/v1/accounts', risk: 0.55 },
    { id: 'ep_profile', type: 'endpoint' as const, label: '/api/v1/users/{id}/profile', risk: 0.12 },
  ]

  const links = [
    { source: 'u_attacker_0', target: 'ip_185_220', type: 'from_ip', weight: 1.0 },
    { source: 'u_attacker_0', target: 'tok_attacker', type: 'holds_token', weight: 1.0 },
    { source: 'u_user_1042', target: 'ip_10_0_1_42', type: 'from_ip', weight: 0.3 },
    { source: 'u_user_1042', target: 'tok_1042', type: 'holds_token', weight: 0.3 },
    { source: 'u_user_2201', target: 'ip_172_16', type: 'from_ip', weight: 0.6 },
    { source: 'u_user_2201', target: 'tok_2201', type: 'holds_token', weight: 0.6 },
    { source: 'tok_attacker', target: 'ep_transactions', type: 'accessed', weight: 1.0 },
    { source: 'tok_1042', target: 'ep_transactions', type: 'accessed', weight: 0.2 },
    { source: 'tok_2201', target: 'ep_accounts', type: 'accessed', weight: 0.7 },
    ...Array.from({ length: 12 }, (_, i) => ({
      source: 'tok_attacker',
      target: `res_acct_${1042 + i}`,
      type: 'accessed_resource',
      weight: i === 0 ? 0.3 : 0.9,
    })),
    { source: 'tok_1042', target: 'res_acct_1042', type: 'owns', weight: 0.2 },
  ]

  return { nodes, links }
}

// ── Threat hunt ──────────────────────────────────────────────────────────────
// Real filtering over whatever events are actually available -- mirrors the same
// heuristic engine/llm_hunter.py's _local_hunt() uses server-side, so the answer
// changes with the query and is grounded in real data, instead of one fixed
// paragraph regardless of what's asked (including questions unrelated to security).
export function computeHuntResult(query: string, events: ApiEvent[]): { answer: string; events: ApiEvent[] } {
  const q = query.toLowerCase()
  const reasons: string[] = []

  const knownLabels = ['bola', 'bfla', 'enumeration', 'scraping', 'rate_abuse', 'token_anomaly', 'credential_abuse', 'mass_assignment', 'sequence_anomaly']
  const targetLabel = knownLabels.find(l => q.includes(l.replace('_', ' ')) || q.includes(l))
  if (targetLabel) reasons.push(`tagged as ${targetLabel.toUpperCase()}`)

  const methods = ['get', 'post', 'put', 'delete', 'patch']
  const targetMethod = methods.find(m => q.includes(`method ${m}`) || q.includes(`${m} requests`) || q.startsWith(m))
  if (targetMethod) reasons.push(`HTTP method ${targetMethod.toUpperCase()}`)

  const highRiskOnly = /threat|attack|anomaly|suspicious|block/.test(q)
  if (highRiskOnly) reasons.push('risk score >= 0.50')

  const ipMatch = q.match(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/)
  const targetIp = ipMatch?.[0]
  if (targetIp) reasons.push(`origin IP ${targetIp}`)

  const userMatch = q.match(/\bu_\d+\b|\buser_\d+\b/)
  const targetUser = userMatch?.[0]
  if (targetUser) reasons.push(`user ID ${targetUser}`)

  const matched = events.filter(e => {
    const v = e.verdict
    if (targetLabel && !(v?.labels || []).some(l => l.toLowerCase() === targetLabel)) return false
    if (targetMethod && e.method?.toLowerCase() !== targetMethod) return false
    if (highRiskOnly && (v?.risk_score ?? 0) < 0.5) return false
    if (targetIp && e.client_ip !== targetIp) return false
    if (targetUser && (e.identity?.sub || '').toLowerCase() !== targetUser.toLowerCase()) return false
    return true
  })

  const criteria = reasons.length > 0 ? reasons.join(', ') : 'no recognized security terms in the query'
  const answer = reasons.length > 0
    ? `Searched ${events.length} event(s) for: ${criteria}. Found ${matched.length} match(es).`
    : `I couldn't find security-relevant terms in that query (looking for things like an attack label, IP, user ID, or HTTP method). Try something like "show me BOLA attacks" or "requests from user_005". Showing 0 of ${events.length} events.`

  return { answer, events: matched.slice(0, 10) }
}

// ── Executive report ─────────────────────────────────────────────────────────
// Computed from whatever real events/stats/incidents are actually in front of it --
// never a fixed narrative. Whether that data came from a live gateway, a replayed
// recorded session, or the mock generator above, this reports what's really there
// instead of a canned story with numbers that can't match anything else on screen.
export function computeExecutiveReport(
  events: ApiEvent[],
  stats: Stats,
  incidents: Incident[],
): ExecutiveReport {
  const now = Date.now() / 1000
  const openIncidents = incidents.filter(i => i.status === 'OPEN')
  const critical = incidents.filter(i => i.severity === 'CRITICAL' || i.severity === 'HIGH')

  const labelCounts = Object.entries(stats.labels || {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([label, count]) => ({
      label,
      count,
      severity: count > stats.total_requests * 0.3 ? 'HIGH' : count > stats.total_requests * 0.1 ? 'MEDIUM' : 'LOW',
    }))

  const uniqueActors = new Set(events.map(e => e.identity?.sub).filter(Boolean)).size
  const blockRate = stats.total_requests > 0 ? (stats.blocked / stats.total_requests) * 100 : 0

  const summary = stats.total_requests > 0
    ? `This session processed ${stats.total_requests} API requests from ${uniqueActors} distinct identities. ` +
      `${stats.blocked} requests (${blockRate.toFixed(1)}%) were blocked, ${stats.challenged} were step-up ` +
      `challenged, and ${openIncidents.length} incident(s) are currently open` +
      (critical.length > 0 ? `, ${critical.length} of them HIGH/CRITICAL severity.` : '.') +
      ` Median decision latency was ${stats.p50_ms.toFixed(2)}ms.`
    : 'No traffic has been recorded in this session yet.'

  return {
    generated_at: now,
    summary,
    top_threats: labelCounts,
    metrics: {
      total_requests: stats.total_requests,
      blocked: stats.blocked,
      challenged: stats.challenged,
      throttled: stats.throttled,
      p50_ms: stats.p50_ms,
      p95_ms: stats.p95_ms,
      p99_ms: stats.p99_ms,
      incidents_open: openIncidents.length,
      distinct_identities_seen: uniqueActors,
      // False-positive rate requires ground-truth labels this session doesn't carry --
      // that figure only comes from the offline benchmark suite (see BENCHMARK_REPORT.md),
      // reported here as-is rather than computed from unlabeled live/replay traffic.
      measured_fpr_from_benchmark: '0.25% (docs/BENCHMARK_REPORT.md, N=8,550 benign)',
    },
    recommendations: openIncidents.length > 0
      ? [
          `Review the ${openIncidents.length} open incident(s) in the Incidents tab for evidence and recommended action per incident.`,
          critical.length > 0
            ? `${critical.length} incident(s) are HIGH/CRITICAL severity -- prioritize those first.`
            : 'No CRITICAL-severity incidents in this session.',
          'See docs/THREAT_MODEL.md for what this build does not yet cover (SSRF, security misconfiguration, supply chain).',
        ]
      : ['No open incidents in this session.', 'See docs/THREAT_MODEL.md for current detection coverage and known gaps.'],
  }
}

// ── Replay engine ────────────────────────────────────────────────────────────
export function createReplayStream(
  onEvent: (event: ApiEvent) => void,
  onStats: (stats: Stats) => void,
  attackPhaseAt = 30,
): () => void {
  const events: ApiEvent[] = []
  let tick = 0
  const startTs = Date.now() / 1000 - 120

  const interval = setInterval(() => {
    tick++
    const ts = startTs + tick * 0.5
    const isAttack = tick >= attackPhaseAt

    const batchSize = isAttack ? randInt(3, 6) : randInt(1, 3)
    for (let i = 0; i < batchSize; i++) {
      const evt = generateEvent(ts + i * 0.1, isAttack)
      events.push(evt)
      if (events.length > 500) events.shift()
      onEvent(evt)
    }

    onStats(generateStats(events))
  }, 500)

  return () => clearInterval(interval)
}

// ── Timeline data ────────────────────────────────────────────────────────────
export function generateTimelineData(events: ApiEvent[]): Array<{
  time: string; ts: number; avgRisk: number; blocked: number; total: number; isAttack: boolean; blockRate: number
}> {
  // bucket events into 10-second windows
  if (events.length === 0) return []
  const minTs = events[0].ts
  const buckets: Map<number, { risks: number[]; blocked: number; total: number }> = new Map()

  for (const e of events) {
    const bucket = Math.floor((e.ts - minTs) / 10)
    if (!buckets.has(bucket)) buckets.set(bucket, { risks: [], blocked: 0, total: 0 })
    const b = buckets.get(bucket)!
    b.total++
    b.risks.push(e.verdict?.risk_score ?? 0)
    if (e.verdict?.decision === 'BLOCK') b.blocked++
  }

  return Array.from(buckets.entries()).sort((a, b) => a[0] - b[0]).map(([bucket, b]) => {
    const ts = minTs + bucket * 10
    const avgRisk = b.risks.reduce((a, v) => a + v, 0) / b.risks.length
    return {
      time: new Date(ts * 1000).toLocaleTimeString(),
      ts,
      avgRisk: Math.round(avgRisk * 100) / 100,
      blocked: b.blocked,
      total: b.total,
      isAttack: avgRisk > 0.5,
      blockRate: b.total > 0 ? Math.round((b.blocked / b.total) * 100) / 100 : 0,
    }
  })
}
