// TypeScript types mirroring contracts/schemas.py — do not modify schema fields

export type Decision = 'ALLOW' | 'MONITOR' | 'THROTTLE' | 'CHALLENGE' | 'BLOCK'

export const THREAT_LABELS = [
  'BOLA', 'BFLA', 'EXCESSIVE_DATA_EXPOSURE', 'TOKEN_ANOMALY',
  'CREDENTIAL_ABUSE', 'RATE_ABUSE', 'SCRAPING', 'ENUMERATION',
  'MASS_ASSIGNMENT', 'SEQUENCE_ANOMALY', 'UNAUTHENTICATED', 'RECON',
] as const
export type ThreatLabel = typeof THREAT_LABELS[number]

export const OWASP: Record<string, string> = {
  API1: 'Broken Object Level Authorization',
  API2: 'Broken Authentication',
  API3: 'Broken Object Property Level Authorization',
  API4: 'Unrestricted Resource Consumption',
  API5: 'Broken Function Level Authorization',
  API6: 'Unrestricted Access to Sensitive Business Flows',
  API7: 'Server Side Request Forgery',
  API8: 'Security Misconfiguration',
  API9: 'Improper Inventory Management',
  API10: 'Unsafe Consumption of APIs',
}

export interface Identity {
  sub?: string | null
  roles?: string[]
  scopes?: string[]
  tenant?: string | null
  token_id?: string | null
  token_valid?: boolean
  token_error?: string | null
  auth_method?: string
}

export interface Upstream {
  status?: number
  latency_ms?: number
  resp_size?: number
  resp_record_count?: number
  resp_field_count?: number
}

export interface ApiEvent {
  event_id: string
  ts: number
  method: string
  path: string
  route_template?: string
  path_params?: Record<string, string>
  query?: Record<string, string>
  resource_ids?: string[]
  client_ip: string
  user_agent?: string
  session_id?: string | null
  body_size?: number
  body_keys?: string[]
  identity: Identity
  upstream?: Upstream
  label?: string | null
  verdict?: Verdict
}

export interface Reason {
  detector: string
  score: number
  weight: number
  contribution: number
  detail: string
}

export interface Verdict {
  event_id: string
  risk_score: number
  decision: Decision
  labels: string[]
  reasons: Reason[]
  owasp: string[]
  mitre: string[]
  explanation: string
  trust_tier: string
  inference_ms: number
  policy_matched?: string | null
}

export interface Incident {
  incident_id: string
  first_seen: number
  last_seen: number
  actor: Record<string, unknown>
  category: string
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
  risk_score: number
  event_count: number
  event_ids: string[]
  owasp: string[]
  mitre: string[]
  narrative: string
  evidence: Reason[]
  recommended_action: string
  status: 'OPEN' | 'MITIGATED' | 'ACKNOWLEDGED'
}

export interface Stats {
  rps: number
  total_requests: number
  blocked: number
  challenged: number
  throttled: number
  incidents_open: number
  p50_ms: number
  p95_ms: number
  p99_ms: number
  decisions: Record<Decision, number>
  labels: Record<string, number>
}

export interface GraphNode {
  id: string
  type: 'user' | 'token' | 'ip' | 'resource' | 'endpoint'
  label: string
  risk: number
}

export interface GraphLink {
  source: string
  target: string
  type: string
  weight: number
}

export interface GraphSnapshot {
  nodes: GraphNode[]
  links: GraphLink[]
}

export interface ExecutiveReport {
  generated_at: number
  summary: string
  top_threats: Array<{ label: string; count: number; severity: string }>
  metrics: Record<string, number | string>
  recommendations: string[]
}

export interface HuntResult {
  answer: string
  events: ApiEvent[]
}
