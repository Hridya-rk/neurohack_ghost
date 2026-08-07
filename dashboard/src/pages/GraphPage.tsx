import { useState, useEffect } from 'react'
import { fetchGraph } from '../lib/api'
import type { GraphSnapshot } from '../lib/types'
import { AttackGraph } from '../components/graph/AttackGraph'
import { RefreshCw } from 'lucide-react'

export function GraphPage() {
  const [data, setData] = useState<GraphSnapshot | null>(null)
  const [loading, setLoading] = useState(true)

  const load = async () => {
    setLoading(true)
    try {
      const d = await fetchGraph()
      setData(d)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  return (
    <div>
      <div className="flex items-center justify-between mb-3">
        <div>
          <h1 className="text-base font-semibold">Attack Graph</h1>
          <p className="text-[11px] text-muted">Relationships between users, tokens, IPs, and resources. Click a node to highlight connections.</p>
        </div>
        <button
          id="graph-refresh-btn"
          onClick={load}
          className="flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-border text-muted hover:text-text transition-all text-xs"
        >
          <RefreshCw size={11} className={loading ? 'animate-spin' : ''} />
          Refresh
        </button>
      </div>

      {loading || !data ? (
        <div className="skeleton" style={{ height: 'calc(100vh - 160px)', borderRadius: 8 }} />
      ) : (
        <AttackGraph data={data} />
      )}
    </div>
  )
}
