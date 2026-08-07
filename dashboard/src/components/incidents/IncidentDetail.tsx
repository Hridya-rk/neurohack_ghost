import type { Incident } from '../../lib/types'
import { SEVERITY_BADGE, SEVERITY_COLORS, riskColor } from '../../lib/utils'
import { OWASP } from '../../lib/types'
import { X, AlertTriangle, Shield, Activity } from 'lucide-react'

interface Props {
  incident: Incident
  onClose: () => void
}

function EvidenceRow({ r }: { r: { detector: string; score: number; contribution: number; detail: string; weight: number } }) {
  return (
    <div className="bg-bg rounded p-2.5 border border-border/60">
      <div className="flex items-center justify-between mb-1.5">
        <span className="num text-[11px] font-semibold text-accent-cyan">{r.detector}</span>
        <div className="flex items-center gap-2">
          <span className="num text-[10px] text-muted">score {(r.score * 100).toFixed(0)}%</span>
          <span className="num text-[10px] text-muted">weight {(r.weight * 100).toFixed(0)}%</span>
        </div>
      </div>
      {/* Contribution bar */}
      <div className="flex items-center gap-2 mb-1.5">
        <span className="num text-[10px] text-muted w-16">contribution</span>
        <div className="flex-1 h-2 bg-border rounded-full overflow-hidden">
          <div
            className="h-full rounded-full transition-all duration-500"
            style={{
              width: `${r.contribution * 100}%`,
              background: riskColor(r.score),
            }}
          />
        </div>
        <span
          className="num text-[11px] font-bold w-8 text-right"
          style={{ color: riskColor(r.score) }}
        >
          {(r.contribution * 100).toFixed(0)}%
        </span>
      </div>
      <p className="text-[11px] text-muted leading-relaxed">{r.detail}</p>
    </div>
  )
}

export function IncidentDetail({ incident, onClose }: Props) {
  const severityColor = SEVERITY_COLORS[incident.severity] ?? '#7D8A9A'

  return (
    <div className="card h-full flex flex-col overflow-hidden" id="incident-detail">
      {/* Header */}
      <div className="flex items-start justify-between p-4 border-b border-border flex-shrink-0">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className={`badge ${SEVERITY_BADGE[incident.severity]}`}>{incident.severity}</span>
            <span className="badge bg-accent-cyan/10 text-accent-cyan border-accent-cyan/20">{incident.category}</span>
            <span className={`badge ${
              incident.status === 'OPEN'
                ? 'bg-accent-red/10 text-accent-red border-accent-red/20'
                : 'bg-border/30 text-muted border-border/50'
            }`}>{incident.status}</span>
          </div>
          <div className="num text-[10px] text-muted">{incident.incident_id}</div>
        </div>
        <button onClick={onClose} className="text-muted hover:text-text transition-colors mt-0.5">
          <X size={14} />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {/* Risk score — big and obvious */}
        <div className="flex items-center gap-4 p-3 bg-bg rounded-lg border border-border">
          <div className="text-4xl font-bold num" style={{ color: riskColor(incident.risk_score) }}>
            {(incident.risk_score * 100).toFixed(0)}
            <span className="text-base text-muted font-normal">%</span>
          </div>
          <div className="flex-1">
            <div className="h-2 bg-border rounded-full overflow-hidden mb-1">
              <div
                className="h-full rounded-full"
                style={{ width: `${incident.risk_score * 100}%`, background: riskColor(incident.risk_score) }}
              />
            </div>
            <div className="num text-[10px] text-muted">{incident.event_count} events · {String(incident.actor?.ip ?? '')}</div>
          </div>
        </div>

        {/* Narrative — most important for judges */}
        <div>
          <div className="text-[10px] text-muted uppercase tracking-wider mb-2 font-semibold">
            Narrative
          </div>
          <div className="bg-bg rounded-lg border border-border p-3">
            <p className="text-xs text-text leading-relaxed">{incident.narrative}</p>
          </div>
        </div>

        {/* Evidence table — explainability score winner */}
        <div>
          <div className="text-[10px] text-muted uppercase tracking-wider mb-2 font-semibold flex items-center gap-1">
            <Activity size={10} />
            Evidence — Detector Contributions
          </div>
          <div className="space-y-2">
            {incident.evidence.map((r, i) => (
              <EvidenceRow key={i} r={r} />
            ))}
          </div>
        </div>

        {/* OWASP + MITRE badges */}
        <div>
          <div className="text-[10px] text-muted uppercase tracking-wider mb-2 font-semibold flex items-center gap-1">
            <Shield size={10} />
            Classification
          </div>
          <div className="space-y-2">
            {incident.owasp.length > 0 && (
              <div>
                <div className="text-[10px] text-muted mb-1">OWASP API Security Top 10</div>
                <div className="flex flex-wrap gap-1.5">
                  {incident.owasp.map(o => (
                    <div key={o} className="flex items-center gap-1.5 px-2 py-1 rounded border border-accent-orange/30 bg-accent-orange/5">
                      <span className="num text-[11px] font-bold text-accent-orange">{o}</span>
                      <span className="text-[10px] text-muted">{OWASP[o] ?? ''}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
            {incident.mitre.length > 0 && (
              <div>
                <div className="text-[10px] text-muted mb-1">MITRE ATT&CK</div>
                <div className="flex flex-wrap gap-1.5">
                  {incident.mitre.map(m => (
                    <span key={m} className="badge bg-accent-blue/10 text-accent-blue border-accent-blue/20">{m}</span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Recommended action */}
        <div>
          <div className="text-[10px] text-muted uppercase tracking-wider mb-2 font-semibold">
            Recommended Action
          </div>
          <div className="bg-accent-red/5 border border-accent-red/20 rounded-lg p-3">
            <div className="flex gap-2">
              <AlertTriangle size={12} className="text-accent-red flex-shrink-0 mt-0.5" />
              <p className="text-xs text-text leading-relaxed">{incident.recommended_action}</p>
            </div>
          </div>
        </div>

        {/* Actor info */}
        <div>
          <div className="text-[10px] text-muted uppercase tracking-wider mb-2 font-semibold">Actor</div>
          <div className="bg-bg rounded-lg border border-border p-3">
            {Object.entries(incident.actor ?? {}).map(([k, v]) => (
              <div key={k} className="flex gap-2">
                <span className="num text-[10px] text-muted w-16">{k}:</span>
                <span className="num text-[10px] text-text">{String(v)}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
