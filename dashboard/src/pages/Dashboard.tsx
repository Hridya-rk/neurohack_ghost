import { useState, useEffect, useCallback } from 'react'
import type { ApiEvent, Stats, Incident } from '../lib/types'
import { startLiveStream, fetchIncidents, triggerReplay, IS_MOCK } from '../lib/api'
import { CommandHeader } from '../components/header/CommandHeader'
import { LiveTrafficTable } from '../components/traffic/LiveTrafficTable'
import { RiskTimeline } from '../components/timeline/RiskTimeline'
import { IncidentList } from '../components/incidents/IncidentList'
import { Play, RefreshCw } from 'lucide-react'

const EMPTY_STATS: Stats = {
  rps: 0,
  total_requests: 0,
  blocked: 0,
  challenged: 0,
  throttled: 0,
  incidents_open: 0,
  p50_ms: 0,
  p95_ms: 0,
  p99_ms: 0,
  decisions: { ALLOW: 0, MONITOR: 0, THROTTLE: 0, CHALLENGE: 0, BLOCK: 0 },
  labels: {},
}

export function Dashboard() {
  const [events, setEvents] = useState<ApiEvent[]>([])
  const [stats, setStats] = useState<Stats>(EMPTY_STATS)
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [replayLoading, setReplayLoading] = useState(false)

  const addEvent = useCallback((evt: ApiEvent) => {
    setEvents(prev => {
      const next = [evt, ...prev]
      return next.slice(0, 200)
    })
  }, [])

  const updateStats = useCallback((s: Stats) => setStats(s), [])

  useEffect(() => {
    const stop = startLiveStream({
      onEvent: addEvent,
      onStats: updateStats,
      onIncident: (inc) => setIncidents(prev => [inc, ...prev.filter(i => i.incident_id !== inc.incident_id)]),
    })
    return stop
  }, [addEvent, updateStats])

  useEffect(() => {
    fetchIncidents().then(setIncidents).catch(console.error)
  }, [])

  const handleReplay = async () => {
    setReplayLoading(true)
    try {
      await triggerReplay('attack_events.jsonl', 10)
    } finally {
      setTimeout(() => setReplayLoading(false), 1000)
    }
  }

  return (
    <div className="space-y-3">
      {/* Command header — the latency scoring panel */}
      <div className="flex items-start gap-3">
        <div className="flex-1">
          <CommandHeader stats={stats} />
        </div>
        {!IS_MOCK && (
          <button
            id="replay-btn"
            onClick={handleReplay}
            disabled={replayLoading}
            className="flex items-center gap-1.5 px-3 py-2 rounded border border-accent-cyan/30 bg-accent-cyan/10 text-accent-cyan hover:bg-accent-cyan/20 transition-all text-xs font-medium flex-shrink-0 mt-0"
          >
            {replayLoading ? <RefreshCw size={11} className="animate-spin" /> : <Play size={11} />}
            Replay Attack
          </button>
        )}
      </div>

      {/* Risk timeline */}
      <RiskTimeline events={events} />

      {/* Live traffic */}
      <LiveTrafficTable events={events} />

      {/* Incidents below (collapsed view) */}
      <div>
        <div className="text-xs font-semibold mb-2">Active Incidents</div>
        <IncidentList incidents={incidents} />
      </div>
    </div>
  )
}
