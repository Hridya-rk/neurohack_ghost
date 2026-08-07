import { useState, useEffect, useRef, useCallback } from 'react'
import type { ApiEvent } from '../../lib/types'
import { formatTs, DECISION_BADGE, riskColor, truncatePath } from '../../lib/utils'
import { EventDrawer } from './EventDrawer'
import { Pause, Play, ChevronDown } from 'lucide-react'

const METHOD_COLORS: Record<string, string> = {
  GET: 'text-accent-green',
  POST: 'text-accent-blue',
  PUT: 'text-accent-amber',
  PATCH: 'text-accent-orange',
  DELETE: 'text-accent-red',
}

const DOM_CAP = 200

interface Props {
  events: ApiEvent[]
}

export function LiveTrafficTable({ events }: Props) {
  const [selected, setSelected] = useState<ApiEvent | null>(null)
  const [paused, setPaused] = useState(false)
  const [displayed, setDisplayed] = useState<ApiEvent[]>([])
  const tableRef = useRef<HTMLDivElement>(null)
  const isHovered = useRef(false)
  const bufferRef = useRef<ApiEvent[]>([])

  // Update displayed when events change, unless paused
  useEffect(() => {
    if (paused) {
      // buffer incoming
      bufferRef.current = events.slice(0, DOM_CAP)
    } else {
      setDisplayed(events.slice(0, DOM_CAP))
    }
  }, [events, paused])

  const handleMouseEnter = useCallback(() => {
    isHovered.current = true
    setPaused(true)
  }, [])

  const handleMouseLeave = useCallback(() => {
    isHovered.current = false
    setPaused(false)
    setDisplayed(bufferRef.current.length > 0 ? bufferRef.current : displayed)
    bufferRef.current = []
  }, [displayed])

  const handleResume = () => {
    setPaused(false)
    setDisplayed(bufferRef.current.length > 0 ? bufferRef.current : displayed)
    bufferRef.current = []
  }

  return (
    <div className="card flex flex-col" style={{ height: 'calc(100vh - 260px)', minHeight: 300 }}>
      {/* Table header */}
      <div className="flex items-center justify-between px-3 py-2 border-b border-border flex-shrink-0">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold">Live Traffic</span>
          <span className="num text-[10px] text-muted">{displayed.length} rows</span>
        </div>
        <div className="flex items-center gap-2">
          {paused && (
            <span className="text-[10px] text-accent-amber num animate-pulse">⏸ PAUSED</span>
          )}
          <button
            id="traffic-pause-btn"
            onClick={() => paused ? handleResume() : setPaused(true)}
            className="flex items-center gap-1 px-2 py-1 rounded border border-border text-muted hover:text-text hover:border-muted/50 transition-all text-[10px]"
          >
            {paused ? <Play size={10} /> : <Pause size={10} />}
            <span>{paused ? 'Resume' : 'Pause'}</span>
          </button>
        </div>
      </div>

      {/* Column headers */}
      <div className="grid text-[10px] text-muted uppercase tracking-wider px-3 py-1.5 border-b border-border/40 flex-shrink-0"
        style={{ gridTemplateColumns: '80px 40px 1fr 100px 70px 70px 60px' }}>
        <span>Time</span>
        <span>M</span>
        <span>Path</span>
        <span>Subject</span>
        <span>Risk</span>
        <span>Decision</span>
        <span className="text-right">Inf.</span>
      </div>

      {/* Rows */}
      <div
        ref={tableRef}
        className="flex-1 overflow-y-auto"
        onMouseEnter={handleMouseEnter}
        onMouseLeave={handleMouseLeave}
      >
        {displayed.map((event) => {
          const v = event.verdict
          const risk = v?.risk_score ?? 0
          const decision = v?.decision ?? 'ALLOW'
          return (
            <div
              key={event.event_id}
              id={`event-${event.event_id}`}
              className={`tr-base grid items-center px-3 py-1.5 animate-fade-in ${
                decision === 'BLOCK' ? 'bg-accent-red/5' :
                decision === 'CHALLENGE' ? 'bg-accent-orange/5' : ''
              }`}
              style={{ gridTemplateColumns: '80px 40px 1fr 100px 70px 70px 60px' }}
              onClick={() => setSelected(event)}
            >
              {/* Time */}
              <span className="num text-[10px] text-muted">{formatTs(event.ts)}</span>

              {/* Method */}
              <span className={`num text-[10px] font-semibold ${METHOD_COLORS[event.method] ?? 'text-muted'}`}>
                {event.method}
              </span>

              {/* Path */}
              <span className="num text-[11px] text-text truncate pr-2" title={event.path}>
                {truncatePath(event.path, 45)}
              </span>

              {/* Subject */}
              <span className="num text-[10px] text-muted truncate">
                {event.identity?.sub ?? '(anon)'}
              </span>

              {/* Risk */}
              <div className="flex items-center gap-1.5">
                <div className="w-16 h-1 bg-border rounded-full overflow-hidden">
                  <div
                    className="h-full rounded-full transition-all"
                    style={{ width: `${risk * 100}%`, background: riskColor(risk) }}
                  />
                </div>
                <span className="num text-[10px] font-mono" style={{ color: riskColor(risk) }}>
                  {(risk * 100).toFixed(0)}
                </span>
              </div>

              {/* Decision */}
              <span className={`badge ${DECISION_BADGE[decision]}`}>
                {decision === 'MONITOR' ? 'MON' : decision === 'THROTTLE' ? 'THR' : decision === 'CHALLENGE' ? 'CHL' : decision}
              </span>

              {/* Inference ms */}
              <span className="num text-[10px] text-muted text-right">
                {v?.inference_ms ? `${v.inference_ms.toFixed(1)}ms` : '—'}
              </span>
            </div>
          )
        })}

        {displayed.length === 0 && (
          <div className="flex items-center justify-center h-32 text-muted text-xs">
            Waiting for traffic...
          </div>
        )}
      </div>

      {/* Event Drawer */}
      {selected && (
        <EventDrawer event={selected} onClose={() => setSelected(null)} />
      )}
    </div>
  )
}
