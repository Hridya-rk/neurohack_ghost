import { useState } from 'react'
import { Shell } from './components/layout/Shell'

import { Dashboard } from './pages/Dashboard'
import { IncidentsPage } from './pages/IncidentsPage'
import { GraphPage } from './pages/GraphPage'
import { CoveragePage } from './pages/CoveragePage'
import { PoliciesPage } from './pages/PoliciesPage'
import { ReportPage } from './pages/ReportPage'
import { HuntPage } from './pages/HuntPage'

const PAGE_TITLES: Record<string, string> = {
  dashboard: 'Live Traffic',
  incidents: 'Incidents',
  graph: 'Attack Graph',
  coverage: 'OWASP / MITRE Coverage',
  policies: 'Policy Configuration',
  report: 'Executive Report',
  hunt: 'Threat Hunt',
}

function PageContent({ page }: { page: string }) {
  switch (page) {
    case 'dashboard': return <Dashboard />
    case 'incidents': return <IncidentsPage />
    case 'graph': return <GraphPage />
    case 'coverage': return <CoveragePage />
    case 'policies': return <PoliciesPage />
    case 'report': return <ReportPage />
    case 'hunt': return <HuntPage />
    default: return <Dashboard />
  }
}

export default function App() {
  const [currentPage, setCurrentPage] = useState('dashboard')

  return (
    <Shell
      currentPage={PAGE_TITLES[currentPage] ?? currentPage}
      pageId={currentPage}
      onNavigate={setCurrentPage}
    >
      <PageContent page={currentPage} />
    </Shell>
  )
}
