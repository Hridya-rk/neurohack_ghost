import {
  Activity, AlertTriangle, Network, Shield, FileText,
  BarChart2, Settings, MessageSquare, ChevronLeft, ChevronRight, Zap
} from 'lucide-react'

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Live Traffic', icon: Activity },
  { id: 'incidents', label: 'Incidents', icon: AlertTriangle },
  { id: 'graph', label: 'Attack Graph', icon: Network },
  { id: 'coverage', label: 'OWASP/MITRE', icon: Shield },
  { id: 'policies', label: 'Policies', icon: Settings },
  { id: 'report', label: 'Exec Report', icon: FileText },
  { id: 'hunt', label: 'Threat Hunt', icon: MessageSquare },
]

interface SidebarProps {
  currentPage: string
  onNavigate: (page: string) => void
  collapsed: boolean
  onToggle: () => void
}

export function Sidebar({ currentPage, onNavigate, collapsed, onToggle }: SidebarProps) {
  return (
    <div
      className={`flex flex-col border-r border-border bg-surface transition-all duration-200 flex-shrink-0 ${
        collapsed ? 'w-12' : 'w-48'
      }`}
    >
      {/* Logo */}
      <div className="h-10 flex items-center px-3 border-b border-border">
        <div className="flex items-center gap-2 overflow-hidden">
          <div className="w-6 h-6 rounded bg-accent-cyan/20 border border-accent-cyan/30 flex items-center justify-center flex-shrink-0">
            <Zap size={12} className="text-accent-cyan" />
          </div>
          {!collapsed && (
            <span className="text-sm font-bold text-text tracking-tight">SENTRA</span>
          )}
        </div>
      </div>

      {/* Nav */}
      <nav className="flex-1 p-2 space-y-0.5">
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            id={`nav-${id}`}
            onClick={() => onNavigate(id)}
            className={`nav-item w-full ${
              currentPage === id ? 'active' : ''
            } ${collapsed ? 'justify-center px-2' : ''}`}
            title={collapsed ? label : undefined}
          >
            <Icon size={14} className="flex-shrink-0" />
            {!collapsed && <span>{label}</span>}
          </button>
        ))}
      </nav>

      {/* Collapse toggle */}
      <button
        onClick={onToggle}
        className="h-8 flex items-center justify-center border-t border-border text-muted hover:text-text transition-colors"
      >
        {collapsed ? <ChevronRight size={14} /> : <ChevronLeft size={14} />}
      </button>
    </div>
  )
}
