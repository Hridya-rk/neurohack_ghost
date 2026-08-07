import type { Stats } from '../../lib/types'
import { DECISION_COLORS } from '../../lib/utils'
import { Activity, ShieldOff, AlertTriangle, Timer, Cpu } from 'lucide-react'

interface CommandHeaderProps {
  stats: Stats
}

function Metric({ label, value, unit, color, icon: Icon }: {
  label: string
  value: string | number
  unit?: string
  color?: string
  icon?: React.ElementType
}) {
  return (
    <div className="flex flex-col">
      <div className="flex items-center gap-1 mb-0.5">
        {Icon && <Icon size={10} className="text-muted" />}
        <span className="text-[10px] text-muted uppercase tracking-wider">{label}</span>
      </div>
      <div className="flex items-baseline gap-1">
        <span
          className="text-xl font-bold num leading-none"
          style={{ color: color || '#E6EDF3' }}
        >
          {value}
        </span>
        {unit && <span className="text-[10px] text-muted num">{unit}</span>}
      </div>
    </div>
  )
}

function LatencyBar({ label, value, max = 15 }: { label: string; value: number; max?: number }) {
  const pct = Math.min((value / max) * 100, 100)
  const color = value < 5 ? '#3FB950' : value < 10 ? '#D29922' : '#F85149'
  return (
    <div className="flex items-center gap-2">
      <span className="text-[10px] text-muted num w-6">{label}</span>
      <div className="flex-1 h-1 bg-border rounded-full overflow-hidden">
        <div
          className="h-full rounded-full transition-all duration-500"
          style={{ width: `${pct}%`, background: color }}
        />
      </div>
      <span className="num text-xs font-semibold" style={{ color }}>
        {value.toFixed(1)}<span className="text-muted text-[10px]">ms</span>
      </span>
    </div>
  )
}

export function CommandHeader({ stats }: CommandHeaderProps) {
  const blockedRate = stats.total_requests > 0
    ? ((stats.blocked / stats.total_requests) * 100).toFixed(1)
    : '0.0'

  return (
    <div className="card p-3 mb-4">
      <div className="flex items-center gap-6 flex-wrap">
        {/* RPS */}
        <Metric
          label="Requests/s"
          value={stats.rps.toFixed(1)}
          icon={Activity}
          color="#39C5CF"
        />

        <div className="w-px h-8 bg-border" />

        {/* Total */}
        <Metric label="Total Requests" value={stats.total_requests.toLocaleString()} />

        {/* Blocked */}
        <div className="flex flex-col">
          <div className="flex items-center gap-1 mb-0.5">
            <ShieldOff size={10} className="text-muted" />
            <span className="text-[10px] text-muted uppercase tracking-wider">Blocked</span>
          </div>
          <div className="flex items-baseline gap-1">
            <span className="text-xl font-bold num leading-none text-accent-red">
              {stats.blocked.toLocaleString()}
            </span>
            <span className="text-[10px] text-muted num">{blockedRate}%</span>
          </div>
        </div>

        {/* Challenged */}
        <Metric
          label="Challenged"
          value={stats.challenged.toLocaleString()}
          color={DECISION_COLORS.CHALLENGE}
          icon={AlertTriangle}
        />

        {/* Throttled */}
        <Metric
          label="Throttled"
          value={stats.throttled.toLocaleString()}
          color={DECISION_COLORS.THROTTLE}
        />

        {/* Open incidents */}
        <Metric
          label="Open Incidents"
          value={stats.incidents_open}
          color={stats.incidents_open > 0 ? '#F85149' : '#3FB950'}
        />

        <div className="w-px h-8 bg-border" />

        {/* Latency panel — this is the scoring metric */}
        <div className="flex flex-col gap-1.5 min-w-[160px]">
          <div className="flex items-center gap-1">
            <Cpu size={10} className="text-muted" />
            <span className="text-[10px] text-muted uppercase tracking-wider">Decision Latency</span>
          </div>
          <LatencyBar label="p50" value={stats.p50_ms} />
          <LatencyBar label="p95" value={stats.p95_ms} />
          <LatencyBar label="p99" value={stats.p99_ms} />
        </div>

        <div className="w-px h-8 bg-border" />

        {/* Decision donut summary */}
        <div className="flex flex-col gap-1">
          <span className="text-[10px] text-muted uppercase tracking-wider">Decisions</span>
          <div className="flex items-center gap-2 flex-wrap">
            {(['ALLOW', 'MONITOR', 'THROTTLE', 'CHALLENGE', 'BLOCK'] as const).map(d => (
              <div key={d} className="flex items-center gap-1">
                <div
                  className="w-2 h-2 rounded-full"
                  style={{ background: DECISION_COLORS[d] }}
                />
                <span className="num text-[10px] text-muted">
                  {(stats.decisions[d] ?? 0).toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
