import type { Stats } from '../../lib/types'
import { OWASP } from '../../lib/types'
import { Shield, Cpu } from 'lucide-react'

// OWASP -> threat label mapping
const OWASP_THREATS: Record<string, string[]> = {
  API1: ['BOLA'],
  API2: ['TOKEN_ANOMALY', 'CREDENTIAL_ABUSE', 'UNAUTHENTICATED'],
  API3: ['MASS_ASSIGNMENT', 'EXCESSIVE_DATA_EXPOSURE'],
  API4: ['RATE_ABUSE', 'SCRAPING'],
  API5: ['BFLA'],
  API6: ['SCRAPING', 'ENUMERATION'],
  API7: ['RECON'],
  API8: ['RECON'],
  API9: ['ENUMERATION'],
  API10: ['SEQUENCE_ANOMALY'],
}

// MITRE techniques we detect
const MITRE_TECHNIQUES = [
  { id: 'T1078', name: 'Valid Accounts', related: ['BOLA', 'BFLA'] },
  { id: 'T1530', name: 'Data from Cloud Storage', related: ['SCRAPING', 'BOLA'] },
  { id: 'T1119', name: 'Automated Collection', related: ['SCRAPING', 'ENUMERATION'] },
  { id: 'T1110', name: 'Brute Force', related: ['CREDENTIAL_ABUSE'] },
  { id: 'T1539', name: 'Steal Session Cookie', related: ['TOKEN_ANOMALY'] },
  { id: 'T1190', name: 'Exploit Public App', related: ['RECON', 'ENUMERATION'] },
  { id: 'T1595', name: 'Active Scanning', related: ['RECON'] },
  { id: 'T1589', name: 'Gather Victim Info', related: ['ENUMERATION', 'RECON'] },
]

interface Props {
  stats: Stats
}

function OWASPCell({ apiKey, description, count, active }: {
  apiKey: string
  description: string
  count: number
  active: boolean
}) {
  return (
    <div
      id={`owasp-${apiKey.toLowerCase()}`}
      className={`owasp-cell p-2.5 transition-all duration-300 ${
        active ? 'active' : 'opacity-50'
      }`}
    >
      <div className="flex items-start justify-between mb-1">
        <span className={`num text-xs font-bold ${
          active ? 'text-accent-red' : 'text-muted'
        }`}>{apiKey}</span>
        {count > 0 && (
          <span className="badge bg-accent-red/10 text-accent-red border-accent-red/20 text-[9px]">
            {count}
          </span>
        )}
      </div>
      <p className={`text-[10px] leading-snug ${
        active ? 'text-text' : 'text-muted'
      }`}>{description}</p>
    </div>
  )
}

function MITREChip({ id, name, count, active }: {
  id: string
  name: string
  count: number
  active: boolean
}) {
  return (
    <div
      id={`mitre-${id.toLowerCase()}`}
      className={`flex items-center gap-2 px-2.5 py-1.5 rounded border transition-all duration-300 ${
        active
          ? 'border-accent-blue/30 bg-accent-blue/5 text-text'
          : 'border-border text-muted opacity-40'
      }`}
    >
      <div>
        <div className={`num text-[10px] font-bold ${
          active ? 'text-accent-blue' : 'text-muted'
        }`}>{id}</div>
        <div className="text-[9px] text-muted">{name}</div>
      </div>
      {count > 0 && (
        <span className="ml-auto num text-[10px] font-bold text-accent-blue">{count}</span>
      )}
    </div>
  )
}

export function CoveragePanel({ stats }: Props) {
  // Compute detection counts per OWASP key
  const owaspCounts: Record<string, number> = {}
  for (const [apiKey, threatLabels] of Object.entries(OWASP_THREATS)) {
    owaspCounts[apiKey] = threatLabels.reduce((sum, label) => sum + (stats.labels[label] ?? 0), 0)
  }

  // Compute detection counts per MITRE technique
  const mitreCounts: Record<string, number> = {}
  for (const tech of MITRE_TECHNIQUES) {
    mitreCounts[tech.id] = tech.related.reduce((sum, label) => sum + (stats.labels[label] ?? 0), 0)
  }

  return (
    <div className="space-y-4">
      {/* OWASP Grid */}
      <div className="card p-3">
        <div className="flex items-center gap-2 mb-3">
          <Shield size={13} className="text-accent-orange" />
          <span className="text-xs font-semibold">OWASP API Security Top 10 (2023)</span>
          <span className="num text-[10px] text-muted ml-auto">
            {Object.values(owaspCounts).filter(c => c > 0).length}/10 active
          </span>
        </div>
        <div className="grid grid-cols-5 gap-1.5">
          {Object.entries(OWASP).map(([key, desc]) => (
            <OWASPCell
              key={key}
              apiKey={key}
              description={desc}
              count={owaspCounts[key] ?? 0}
              active={(owaspCounts[key] ?? 0) > 0}
            />
          ))}
        </div>
      </div>

      {/* MITRE Strip */}
      <div className="card p-3">
        <div className="flex items-center gap-2 mb-3">
          <Cpu size={13} className="text-accent-blue" />
          <span className="text-xs font-semibold">MITRE ATT&CK Techniques</span>
          <span className="num text-[10px] text-muted ml-auto">
            {Object.values(mitreCounts).filter(c => c > 0).length}/{MITRE_TECHNIQUES.length} detected
          </span>
        </div>
        <div className="grid grid-cols-4 gap-1.5">
          {MITRE_TECHNIQUES.map(tech => (
            <MITREChip
              key={tech.id}
              id={tech.id}
              name={tech.name}
              count={mitreCounts[tech.id] ?? 0}
              active={(mitreCounts[tech.id] ?? 0) > 0}
            />
          ))}
        </div>
      </div>
    </div>
  )
}
