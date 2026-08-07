import { useMemo } from 'react'
import type { ApiEvent } from '../../lib/types'
import { generateTimelineData } from '../../lib/mock'
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid,
  Tooltip, ReferenceLine, ResponsiveContainer, Legend
} from 'recharts'

interface Props {
  events: ApiEvent[]
}

// Custom tooltip
function CustomTooltip({ active, payload, label }: Record<string, unknown>) {
  if (!active || !payload || !(payload as unknown[]).length) return null
  const p = payload as Array<{ value: number; name: string }>
  return (
    <div className="card p-2 text-xs shadow-xl" style={{ minWidth: 120 }}>
      <div className="num text-muted mb-1">{label as string}</div>
      {p.map((item, i) => (
        <div key={i} className="flex items-center justify-between gap-3">
          <span className="text-muted">{item.name}</span>
          <span className="num font-semibold text-text">{typeof item.value === 'number' ? item.value.toFixed(2) : item.value}</span>
        </div>
      ))}
    </div>
  )
}

export function RiskTimeline({ events }: Props) {
  const data = useMemo(() => generateTimelineData(events), [events])

  // Find attack windows (contiguous runs of isAttack=true)
  const attackWindows = useMemo(() => {
    const windows: Array<{ start: string; end: string }> = []
    let inWindow = false
    let windowStart = ''
    for (const d of data) {
      if (d.isAttack && !inWindow) {
        inWindow = true
        windowStart = d.time
      } else if (!d.isAttack && inWindow) {
        inWindow = false
        windows.push({ start: windowStart, end: d.time })
      }
    }
    if (inWindow && data.length > 0) {
      windows.push({ start: windowStart, end: data[data.length - 1].time })
    }
    return windows
  }, [data])

  if (data.length < 2) {
    return (
      <div className="card p-3" style={{ height: 160 }}>
        <div className="text-xs font-semibold mb-2">Risk Timeline</div>
        <div className="flex items-center justify-center h-28 text-muted text-xs">
          Collecting data...
        </div>
      </div>
    )
  }

  return (
    <div className="card p-3" style={{ height: 180 }}>
      <div className="flex items-center justify-between mb-2">
        <span className="text-xs font-semibold">Risk Timeline</span>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1">
            <div className="w-3 h-0.5 bg-accent-cyan rounded" />
            <span className="text-[10px] text-muted">Avg Risk</span>
          </div>
          <div className="flex items-center gap-1">
            <div className="w-3 h-0.5 bg-accent-red rounded" />
            <span className="text-[10px] text-muted">Blocked</span>
          </div>
          {attackWindows.length > 0 && (
            <div className="flex items-center gap-1">
              <div className="w-3 h-2 rounded" style={{ background: 'rgba(248,81,73,0.15)' }} />
              <span className="text-[10px] text-muted">Attack window</span>
            </div>
          )}
        </div>
      </div>
      <ResponsiveContainer width="100%" height={120}>
        <AreaChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: 0 }}>
          <defs>
            <linearGradient id="riskGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#39C5CF" stopOpacity={0.3} />
              <stop offset="95%" stopColor="#39C5CF" stopOpacity={0} />
            </linearGradient>
            <linearGradient id="blockGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#F85149" stopOpacity={0.4} />
              <stop offset="95%" stopColor="#F85149" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="#1E2733" vertical={false} />
          <XAxis dataKey="time" tick={{ fontSize: 9, fill: '#7D8A9A', fontFamily: 'JetBrains Mono' }} tickLine={false} axisLine={false} interval="preserveStartEnd" />
          <YAxis tick={{ fontSize: 9, fill: '#7D8A9A', fontFamily: 'JetBrains Mono' }} tickLine={false} axisLine={false} domain={[0, 1]} tickCount={3} tickFormatter={v => `${(v * 100).toFixed(0)}%`} width={32} />
          <Tooltip content={<CustomTooltip />} />
          {/* Attack window shading via reference areas */}
          {attackWindows.map((w, i) => (
            <ReferenceLine key={i} x={w.start} stroke="rgba(248,81,73,0.4)" strokeWidth={1} />
          ))}
          <Area type="monotone" dataKey="avgRisk" name="Avg Risk" stroke="#39C5CF" fill="url(#riskGrad)" strokeWidth={1.5} dot={false} />
          <Area type="monotone" dataKey="blockRate" name="Block Rate" stroke="#F85149" fill="url(#blockGrad)" strokeWidth={1.5} dot={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}
