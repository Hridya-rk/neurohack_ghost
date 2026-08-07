import type { ApiEvent } from '../../lib/types'
import { formatTs, DECISION_BADGE, riskColor, SEVERITY_BADGE, DECISION_COLORS } from '../../lib/utils'
import { X, ExternalLink } from 'lucide-react'

interface Props {
  event: ApiEvent
  onClose: () => void
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return <div className="text-[10px] text-muted uppercase tracking-wider mb-2 font-semibold">{children}</div>
}

export function EventDrawer({ event, onClose }: Props) {
  const v = event.verdict
  const risk = v?.risk_score ?? 0

  return (
    <div
      className="fixed inset-y-0 right-0 w-96 bg-surface border-l border-border shadow-2xl z-50 flex flex-col animate-slide-in-right"
      id="event-drawer"
    >
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-3 border-b border-border flex-shrink-0">
        <div className="flex items-center gap-2">
          {v && (
            <span className={`badge ${DECISION_BADGE[v.decision]}`}>{v.decision}</span>
          )}
          <span className="num text-[10px] text-muted">{formatTs(event.ts)}</span>
        </div>
        <button
          id="event-drawer-close"
          onClick={onClose}
          className="text-muted hover:text-text transition-colors"
        >
          <X size={14} />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {/* Request */}
        <div>
          <SectionTitle>Request</SectionTitle>
          <div className="space-y-1">
            <div className="flex gap-2">
              <span className="num text-[10px] font-semibold text-accent-green">{event.method}</span>
              <span className="num text-[11px] text-text break-all">{event.path}</span>
            </div>
            <div className="num text-[10px] text-muted">IP: {event.client_ip}</div>
            {event.identity?.sub && (
              <div className="num text-[10px] text-muted">Subject: {event.identity.sub}</div>
            )}
            {event.upstream?.status && (
              <div className="num text-[10px] text-muted">Status: {event.upstream.status}</div>
            )}
          </div>
        </div>

        {/* Risk */}
        {v && (
          <div>
            <SectionTitle>Risk Assessment</SectionTitle>
            <div className="flex items-center gap-3 mb-3">
              <div className="relative w-14 h-14">
                <svg className="w-full h-full -rotate-90" viewBox="0 0 36 36">
                  <circle cx="18" cy="18" r="14" fill="none" stroke="#1E2733" strokeWidth="4" />
                  <circle
                    cx="18" cy="18" r="14" fill="none"
                    stroke={riskColor(risk)}
                    strokeWidth="4"
                    strokeDasharray={`${risk * 87.96} 87.96`}
                    strokeLinecap="round"
                  />
                </svg>
                <div className="absolute inset-0 flex items-center justify-center">
                  <span className="num text-xs font-bold" style={{ color: riskColor(risk) }}>
                    {(risk * 100).toFixed(0)}
                  </span>
                </div>
              </div>
              <div>
                <div className="text-xs font-semibold text-text">{v.trust_tier}</div>
                <div className="num text-[10px] text-muted">{v.inference_ms.toFixed(2)}ms inference</div>
              </div>
            </div>

            {/* Explanation */}
            <div className="bg-bg rounded p-2 border border-border">
              <p className="text-xs text-text leading-relaxed">{v.explanation}</p>
            </div>
          </div>
        )}

        {/* Evidence */}
        {v && v.reasons.length > 0 && (
          <div>
            <SectionTitle>Evidence ({v.reasons.length} detectors)</SectionTitle>
            <div className="space-y-2">
              {v.reasons.map((r, i) => (
                <div key={i} className="bg-bg rounded p-2 border border-border/60">
                  <div className="flex items-center justify-between mb-1">
                    <span className="num text-[10px] font-semibold text-accent-cyan">{r.detector}</span>
                    <span className="num text-[10px] text-muted">{(r.score * 100).toFixed(0)}% conf.</span>
                  </div>
                  <div className="flex items-center gap-2 mb-1.5">
                    <div className="flex-1 h-1.5 bg-border rounded-full overflow-hidden">
                      <div
                        className="h-full rounded-full"
                        style={{ width: `${r.contribution * 100}%`, background: riskColor(r.score) }}
                      />
                    </div>
                    <span className="num text-[10px] text-muted">{(r.contribution * 100).toFixed(0)}%</span>
                  </div>
                  <p className="text-[11px] text-muted leading-relaxed">{r.detail}</p>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Labels / OWASP / MITRE */}
        {v && (
          <div>
            <SectionTitle>Classification</SectionTitle>
            <div className="space-y-2">
              {v.labels.length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {v.labels.map(l => (
                    <span key={l} className="badge bg-accent-red/10 text-accent-red border-accent-red/20">{l}</span>
                  ))}
                </div>
              )}
              {v.owasp.length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {v.owasp.map(o => (
                    <span key={o} className="badge bg-accent-orange/10 text-accent-orange border-accent-orange/20">{o}</span>
                  ))}
                </div>
              )}
              {v.mitre.length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {v.mitre.map(m => (
                    <span key={m} className="badge bg-accent-blue/10 text-accent-blue border-accent-blue/20">{m}</span>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {/* Identity */}
        <div>
          <SectionTitle>Identity</SectionTitle>
          <div className="space-y-0.5">
            {Object.entries(event.identity ?? {}).map(([k, val]) => (
              <div key={k} className="flex gap-2">
                <span className="num text-[10px] text-muted w-20 flex-shrink-0">{k}:</span>
                <span className="num text-[10px] text-text break-all">{String(val)}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
