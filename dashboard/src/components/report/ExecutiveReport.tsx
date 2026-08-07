import { useState } from 'react'
import type { ExecutiveReport } from '../../lib/types'
import { FileText, Download, TrendingUp, AlertTriangle, Shield, CheckCircle } from 'lucide-react'
import { riskColor, SEVERITY_COLORS } from '../../lib/utils'
import jsPDF from 'jspdf'

interface Props {
  report: ExecutiveReport
}

function MetricCard({ label, value, unit }: { label: string; value: string | number; unit?: string }) {
  return (
    <div className="bg-bg rounded-lg border border-border p-3">
      <div className="text-[10px] text-muted uppercase tracking-wider mb-1">{label}</div>
      <div className="flex items-baseline gap-1">
        <span className="num text-lg font-bold text-text">{String(value)}</span>
        {unit && <span className="num text-[10px] text-muted">{unit}</span>}
      </div>
    </div>
  )
}

export function ExecutiveReportView({ report }: Props) {
  const [exporting, setExporting] = useState(false)

  const handleExport = async () => {
    setExporting(true)
    try {
      const doc = new jsPDF()
      const date = new Date(report.generated_at * 1000).toLocaleDateString()

      doc.setFontSize(20)
      doc.setTextColor(15, 15, 20)
      doc.text('SENTRA Executive Security Report', 20, 25)

      doc.setFontSize(10)
      doc.setTextColor(120, 120, 140)
      doc.text(`Generated: ${date}`, 20, 35)

      doc.setFontSize(12)
      doc.setTextColor(30, 30, 50)
      doc.text('Executive Summary', 20, 50)

      doc.setFontSize(9)
      doc.setTextColor(60, 60, 80)
      const splitSummary = doc.splitTextToSize(report.summary, 170)
      doc.text(splitSummary, 20, 60)

      let y = 60 + splitSummary.length * 6 + 10

      doc.setFontSize(12)
      doc.setTextColor(30, 30, 50)
      doc.text('Top Threats', 20, y)
      y += 10

      for (const threat of report.top_threats) {
        doc.setFontSize(9)
        doc.setTextColor(60, 60, 80)
        doc.text(`• ${threat.label} (${threat.severity}): ${threat.count} detections`, 25, y)
        y += 7
      }

      y += 5
      doc.setFontSize(12)
      doc.setTextColor(30, 30, 50)
      doc.text('Key Metrics', 20, y)
      y += 10

      for (const [key, val] of Object.entries(report.metrics)) {
        doc.setFontSize(9)
        doc.setTextColor(60, 60, 80)
        doc.text(`${key.replace(/_/g, ' ')}: ${String(val)}`, 25, y)
        y += 7
      }

      y += 5
      doc.setFontSize(12)
      doc.setTextColor(30, 30, 50)
      doc.text('Recommendations', 20, y)
      y += 10

      for (let i = 0; i < report.recommendations.length; i++) {
        doc.setFontSize(9)
        doc.setTextColor(60, 60, 80)
        const split = doc.splitTextToSize(`${i + 1}. ${report.recommendations[i]}`, 165)
        if (y + split.length * 6 > 270) {
          doc.addPage()
          y = 20
        }
        doc.text(split, 25, y)
        y += split.length * 6 + 3
      }

      doc.save(`SENTRA-Executive-Report-${date.replace(/\//g, '-')}.pdf`)
    } finally {
      setExporting(false)
    }
  }

  return (
    <div className="space-y-4" id="executive-report">
      {/* Header */}
      <div className="card p-4">
        <div className="flex items-start justify-between">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <FileText size={14} className="text-accent-cyan" />
              <span className="text-sm font-semibold">Executive Security Report</span>
            </div>
            <div className="num text-[10px] text-muted">
              Generated {new Date(report.generated_at * 1000).toLocaleString()}
            </div>
          </div>
          <button
            id="report-export-btn"
            onClick={handleExport}
            disabled={exporting}
            className="flex items-center gap-2 px-3 py-1.5 rounded border border-accent-cyan/30 bg-accent-cyan/10 text-accent-cyan hover:bg-accent-cyan/20 transition-all text-xs font-medium"
          >
            <Download size={12} />
            {exporting ? 'Exporting...' : 'Export PDF'}
          </button>
        </div>
      </div>

      {/* Summary */}
      <div className="card p-4">
        <div className="flex items-center gap-2 mb-3">
          <TrendingUp size={13} className="text-muted" />
          <span className="text-xs font-semibold">Executive Summary</span>
        </div>
        <p className="text-sm text-text leading-relaxed">{report.summary}</p>
      </div>

      {/* Key metrics grid */}
      <div>
        <div className="text-xs font-semibold mb-2 px-0.5">Key Metrics</div>
        <div className="grid grid-cols-4 gap-2">
          {Object.entries(report.metrics).slice(0, 8).map(([key, val]) => (
            <MetricCard
              key={key}
              label={key.replace(/_/g, ' ')}
              value={String(val)}
            />
          ))}
        </div>
      </div>

      {/* Top threats */}
      <div className="card p-4">
        <div className="flex items-center gap-2 mb-3">
          <AlertTriangle size={13} className="text-accent-red" />
          <span className="text-xs font-semibold">Top Threats</span>
        </div>
        <div className="space-y-2">
          {report.top_threats.map((threat, i) => {
            const max = report.top_threats[0].count
            const pct = (threat.count / max) * 100
            return (
              <div key={i} className="flex items-center gap-3">
                <div
                  className="badge w-16 justify-center"
                  style={{
                    background: `${SEVERITY_COLORS[threat.severity]}15`,
                    color: SEVERITY_COLORS[threat.severity],
                    border: `1px solid ${SEVERITY_COLORS[threat.severity]}30`,
                  }}
                >
                  {threat.severity}
                </div>
                <span className="num text-xs text-text w-28">{threat.label}</span>
                <div className="flex-1 h-2 bg-border rounded-full overflow-hidden">
                  <div
                    className="h-full rounded-full transition-all duration-500"
                    style={{ width: `${pct}%`, background: SEVERITY_COLORS[threat.severity] }}
                  />
                </div>
                <span className="num text-xs text-muted w-8 text-right">{threat.count}</span>
              </div>
            )
          })}
        </div>
      </div>

      {/* Recommendations */}
      <div className="card p-4">
        <div className="flex items-center gap-2 mb-3">
          <Shield size={13} className="text-accent-green" />
          <span className="text-xs font-semibold">Recommendations</span>
        </div>
        <div className="space-y-2">
          {report.recommendations.map((rec, i) => (
            <div key={i} className="flex gap-3 p-3 bg-bg rounded-lg border border-border">
              <div className="w-5 h-5 rounded-full bg-accent-cyan/20 border border-accent-cyan/30 flex items-center justify-center flex-shrink-0 mt-0.5">
                <span className="num text-[9px] font-bold text-accent-cyan">{i + 1}</span>
              </div>
              <p className="text-xs text-text leading-relaxed">{rec}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
