import { useState } from 'react'
import type { Incident } from '../../lib/types'
import { SEVERITY_BADGE, SEVERITY_COLORS, riskColor } from '../../lib/utils'
import { AlertTriangle, Clock, User, ChevronRight, Shield } from 'lucide-react'
import { IncidentDetail } from './IncidentDetail'

interface Props {
  incidents: Incident[]
}

function SeverityIcon({ severity }: { severity: string }) {
  const color = SEVERITY_COLORS[severity] ?? '#7D8A9A'
  return (
    <div
      className="w-8 h-8 rounded-lg flex items-center justify-center flex-shrink-0"
      style={{ background: `${color}15`, border: `1px solid ${color}30` }}
    >
      <AlertTriangle size={14} style={{ color }} />
    </div>
  )
}

function IncidentCard({ incident, onClick }: { incident: Incident; onClick: () => void }) {
  const age = Date.now() / 1000 - incident.first_seen
  const ageStr = age < 3600 ? `${Math.floor(age / 60)}m ago` : `${Math.floor(age / 3600)}h ago`

  return (
    <div
      id={`incident-${incident.incident_id}`}
      className={`card p-3 cursor-pointer hover:border-muted/30 transition-all duration-150 group ${
        incident.severity === 'CRITICAL' ? 'critical-ring' : ''
      }`}
      onClick={onClick}
    >
      <div className="flex items-start gap-3">
        <SeverityIcon severity={incident.severity} />

        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 mb-1">
            <span className={`badge ${SEVERITY_BADGE[incident.severity]}`}>
              {incident.severity}
            </span>
            <span className="badge bg-accent-cyan/10 text-accent-cyan border-accent-cyan/20">
              {incident.category}
            </span>
            <span className={`badge ml-auto ${
              incident.status === 'OPEN'
                ? 'bg-accent-red/10 text-accent-red border-accent-red/20'
                : 'bg-border/30 text-muted border-border/50'
            }`}>
              {incident.status}
            </span>
          </div>

          {/* Risk score bar */}
          <div className="flex items-center gap-2 mb-2">
            <div className="flex-1 h-1 bg-border rounded-full overflow-hidden">
              <div
                className="h-full rounded-full transition-all"
                style={{
                  width: `${incident.risk_score * 100}%`,
                  background: riskColor(incident.risk_score),
                }}
              />
            </div>
            <span className="num text-[10px] font-semibold" style={{ color: riskColor(incident.risk_score) }}>
              {(incident.risk_score * 100).toFixed(0)}% risk
            </span>
          </div>

          {/* Narrative preview */}
          <p className="text-xs text-muted line-clamp-2 leading-relaxed mb-2">
            {incident.narrative}
          </p>

          <div className="flex items-center gap-3 text-[10px] text-muted">
            <div className="flex items-center gap-1">
              <User size={9} />
              <span className="num">{String(incident.actor?.sub ?? 'unknown')}</span>
            </div>
            <div className="flex items-center gap-1">
              <Clock size={9} />
              <span className="num">{ageStr}</span>
            </div>
            <div className="flex items-center gap-1">
              <Shield size={9} />
              <span className="num">{incident.event_count} events</span>
            </div>
            <ChevronRight size={10} className="ml-auto opacity-0 group-hover:opacity-100 transition-opacity" />
          </div>
        </div>
      </div>
    </div>
  )
}

export function IncidentList({ incidents }: Props) {
  const [selected, setSelected] = useState<Incident | null>(null)

  const sorted = [...incidents].sort((a, b) => {
    const sev: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }
    return (sev[b.severity] ?? 0) - (sev[a.severity] ?? 0) || b.risk_score - a.risk_score
  })

  return (
    <div className="flex gap-4" style={{ height: 'calc(100vh - 340px)', minHeight: 300 }}>
      {/* List */}
      <div className="flex flex-col w-96 flex-shrink-0">
        <div className="flex items-center justify-between mb-2">
          <span className="text-xs font-semibold">Active Incidents</span>
          <span className="num text-[10px] text-muted">{sorted.length} total</span>
        </div>
        <div className="flex-1 overflow-y-auto space-y-2 pr-1">
          {sorted.map(inc => (
            <IncidentCard
              key={inc.incident_id}
              incident={inc}
              onClick={() => setSelected(inc)}
            />
          ))}
          {sorted.length === 0 && (
            <div className="flex items-center justify-center h-32 text-muted text-xs">
              No incidents detected
            </div>
          )}
        </div>
      </div>

      {/* Detail panel */}
      <div className="flex-1 overflow-hidden">
        {selected ? (
          <IncidentDetail incident={selected} onClose={() => setSelected(null)} />
        ) : (
          <div className="card h-full flex items-center justify-center">
            <div className="text-center">
              <AlertTriangle size={32} className="text-border mx-auto mb-3" />
              <p className="text-xs text-muted">Select an incident to view details</p>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
