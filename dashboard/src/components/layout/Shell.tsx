import { useState } from 'react'
import { Sidebar } from './Sidebar'
import { Shield, RotateCcw } from 'lucide-react'
import { IS_MOCK, IS_REPLAY, triggerReplay } from '../../lib/api'

interface ShellProps {
  children: React.ReactNode
  currentPage: string
  pageId: string
  onNavigate: (page: string) => void
}

export function Shell({ children, currentPage, pageId, onNavigate }: ShellProps) {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)

  return (
    <div className="flex h-screen bg-bg text-text overflow-hidden">
      {/* Sidebar */}
      <Sidebar
        currentPage={pageId}
        onNavigate={onNavigate}
        collapsed={sidebarCollapsed}
        onToggle={() => setSidebarCollapsed(c => !c)}
      />

      {/* Main content */}
      <div className="flex-1 flex flex-col overflow-hidden">
        {/* Top bar */}
        <div className="h-10 border-b border-border flex items-center px-4 gap-3 flex-shrink-0 bg-surface/50">
          <div className="flex items-center gap-2">
            <Shield size={14} className="text-accent-cyan" />
            <span className="text-xs font-semibold text-muted tracking-widest uppercase">Sentra</span>
            <span className="text-border mx-1">|</span>
            <span className="text-xs text-muted">{currentPage}</span>
          </div>
          <div className="ml-auto flex items-center gap-3">
            {IS_MOCK && (
              <div className="flex items-center gap-1.5 px-2 py-0.5 rounded border border-accent-amber/20 bg-accent-amber/5">
                <div className="w-1.5 h-1.5 rounded-full bg-accent-amber" />
                <span className="text-[10px] text-accent-amber font-mono tracking-wider">MOCK MODE</span>
              </div>
            )}
            {IS_REPLAY && (
              <div className="flex items-center gap-1.5 px-2 py-0.5 rounded border border-accent-cyan/20 bg-accent-cyan/5">
                <div className="w-1.5 h-1.5 rounded-full bg-accent-cyan" />
                <span className="text-[10px] text-accent-cyan font-mono tracking-wider">REPLAY</span>
              </div>
            )}
            {!IS_MOCK && !IS_REPLAY && (
              <div className="flex items-center gap-1.5 px-2 py-0.5 rounded border border-accent-green/20 bg-accent-green/5">
                <div className="live-dot" />
                <span className="text-[10px] text-accent-green font-mono tracking-wider">LIVE</span>
              </div>
            )}
          </div>
        </div>

        {/* Replay-mode banner */}
        {IS_REPLAY && (
          <div className="flex-shrink-0 bg-accent-cyan/10 border-b border-accent-cyan/20 px-4 py-1.5 flex items-center gap-3">
            <span className="text-[11px] text-text/80">
              Replay of a recorded attack session — clone the repo to run against live traffic.
            </span>
            <button
              onClick={() => triggerReplay()}
              className="ml-auto flex items-center gap-1 text-[10px] font-mono tracking-wider text-accent-cyan hover:text-text px-2 py-0.5 rounded border border-accent-cyan/30 hover:border-accent-cyan/60 transition-colors"
            >
              <RotateCcw size={10} />
              RESTART
            </button>
          </div>
        )}

        {/* Page content */}
        <main className="flex-1 overflow-auto p-4">
          {children}
        </main>
      </div>
    </div>
  )
}
