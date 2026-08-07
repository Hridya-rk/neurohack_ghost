import { useState, useEffect } from 'react'
import { fetchStats } from '../lib/api'
import type { Stats } from '../lib/types'
import { CoveragePanel } from '../components/coverage/CoveragePanel'

const EMPTY_STATS: Stats = {
  rps: 0, total_requests: 0, blocked: 0, challenged: 0, throttled: 0,
  incidents_open: 0, p50_ms: 0, p95_ms: 0, p99_ms: 0,
  decisions: { ALLOW: 0, MONITOR: 0, THROTTLE: 0, CHALLENGE: 0, BLOCK: 0 },
  labels: {},
}

export function CoveragePage() {
  const [stats, setStats] = useState<Stats>(EMPTY_STATS)

  useEffect(() => {
    fetchStats().then(setStats).catch(console.error)
    const id = setInterval(() => fetchStats().then(setStats).catch(console.error), 5000)
    return () => clearInterval(id)
  }, [])

  return (
    <div>
      <div className="mb-4">
        <h1 className="text-base font-semibold">OWASP &amp; MITRE Coverage</h1>
        <p className="text-[11px] text-muted">
          Live detection coverage across OWASP API Security Top 10 and MITRE ATT&CK techniques.
        </p>
      </div>
      <CoveragePanel stats={stats} />
    </div>
  )
}
