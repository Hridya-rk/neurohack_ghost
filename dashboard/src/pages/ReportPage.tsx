import { useState, useEffect } from 'react'
import { fetchExecutiveReport } from '../lib/api'
import type { ExecutiveReport } from '../lib/types'
import { ExecutiveReportView } from '../components/report/ExecutiveReport'

export function ReportPage() {
  const [report, setReport] = useState<ExecutiveReport | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    fetchExecutiveReport().then(r => {
      setReport(r)
      setLoading(false)
    }).catch(console.error)
  }, [])

  if (loading) {
    return (
      <div className="space-y-3">
        {[...Array(4)].map((_, i) => (
          <div key={i} className="skeleton" style={{ height: i === 0 ? 80 : 150, borderRadius: 8 }} />
        ))}
      </div>
    )
  }

  if (!report) return null

  return (
    <div>
      <div className="mb-4">
        <h1 className="text-base font-semibold">Executive Report</h1>
        <p className="text-[11px] text-muted">Summary suitable for CISO and board-level review. Export to PDF.</p>
      </div>
      <ExecutiveReportView report={report} />
    </div>
  )
}
