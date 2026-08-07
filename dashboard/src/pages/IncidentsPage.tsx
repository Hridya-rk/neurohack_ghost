import { useState, useEffect } from 'react'
import type { Incident } from '../lib/types'
import { fetchIncidents } from '../lib/api'
import { IncidentList } from '../components/incidents/IncidentList'
import { RefreshCw } from 'lucide-react'

export function IncidentsPage() {
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [loading, setLoading] = useState(true)

  const load = async () => {
    setLoading(true)
    try {
      const data = await fetchIncidents()
      setIncidents(data)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  return (
    <div>
      <div className="flex items-center justify-between mb-4">
        <div>
          <h1 className="text-base font-semibold">Incidents</h1>
          <p className="text-[11px] text-muted">Active threats and security events requiring attention</p>
        </div>
        <button
          id="incidents-refresh-btn"
          onClick={load}
          className="flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-border text-muted hover:text-text transition-all text-xs"
        >
          <RefreshCw size={11} className={loading ? 'animate-spin' : ''} />
          Refresh
        </button>
      </div>

      {loading ? (
        <div className="space-y-2">
          {[...Array(3)].map((_, i) => (
            <div key={i} className="skeleton h-24 rounded-lg" />
          ))}
        </div>
      ) : (
        <IncidentList incidents={incidents} />
      )}
    </div>
  )
}
