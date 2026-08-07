import { useState, useEffect } from 'react'
import { fetchPolicies, updatePolicies } from '../../lib/api'
import { Settings, Save, CheckCircle, AlertCircle, RefreshCw } from 'lucide-react'

type ToastType = 'success' | 'error'

function Toast({ type, message, onDismiss }: { type: ToastType; message: string; onDismiss: () => void }) {
  useEffect(() => {
    const t = setTimeout(onDismiss, 3000)
    return () => clearTimeout(t)
  }, [onDismiss])

  return (
    <div className={`fixed bottom-4 right-4 z-50 flex items-center gap-2 px-3 py-2 rounded-lg border shadow-xl animate-fade-in ${
      type === 'success'
        ? 'bg-accent-green/10 border-accent-green/30 text-accent-green'
        : 'bg-accent-red/10 border-accent-red/30 text-accent-red'
    }`}>
      {type === 'success'
        ? <CheckCircle size={13} />
        : <AlertCircle size={13} />}
      <span className="text-xs font-medium">{message}</span>
    </div>
  )
}

export function PolicyConsole() {
  const [yaml, setYaml] = useState('')
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [toast, setToast] = useState<{ type: ToastType; message: string } | null>(null)
  const [dirty, setDirty] = useState(false)

  const load = async () => {
    setLoading(true)
    try {
      const data = await fetchPolicies()
      setYaml(data.yaml)
      setDirty(false)
    } catch (e) {
      setToast({ type: 'error', message: 'Failed to load policies' })
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const handleSave = async () => {
    setSaving(true)
    try {
      const result = await updatePolicies(yaml)
      if (result.ok) {
        setToast({ type: 'success', message: `Policies reloaded — ${result.reloaded} rules active` })
        setDirty(false)
      } else {
        setToast({ type: 'error', message: 'Policy reload failed' })
      }
    } catch (e) {
      setToast({ type: 'error', message: 'Network error saving policies' })
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="card flex flex-col" style={{ height: 'calc(100vh - 130px)', minHeight: 400 }}>
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-3 border-b border-border flex-shrink-0">
        <div className="flex items-center gap-2">
          <Settings size={13} className="text-muted" />
          <span className="text-xs font-semibold">Policy Configuration</span>
          {dirty && (
            <span className="badge bg-accent-amber/10 text-accent-amber border-accent-amber/20">unsaved</span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <button
            id="policy-reload-btn"
            onClick={load}
            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-border text-muted hover:text-text hover:border-muted/50 transition-all text-xs"
          >
            <RefreshCw size={11} />
            Reload
          </button>
          <button
            id="policy-save-btn"
            onClick={handleSave}
            disabled={saving || !dirty}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded border text-xs font-medium transition-all ${
              dirty
                ? 'border-accent-cyan/30 bg-accent-cyan/10 text-accent-cyan hover:bg-accent-cyan/20'
                : 'border-border text-muted opacity-50 cursor-not-allowed'
            }`}
          >
            <Save size={11} />
            {saving ? 'Saving...' : 'Apply'}
          </button>
        </div>
      </div>

      {/* Editor */}
      <div className="flex-1 p-3 overflow-hidden">
        {loading ? (
          <div className="skeleton h-full rounded" />
        ) : (
          <textarea
            id="policy-yaml-editor"
            value={yaml}
            onChange={e => { setYaml(e.target.value); setDirty(true) }}
            className="policy-editor w-full h-full"
            spellCheck={false}
            placeholder="# SENTRA Policy YAML..."
          />
        )}
      </div>

      {/* Info bar */}
      <div className="px-4 py-2 border-t border-border flex-shrink-0 flex items-center gap-3">
        <span className="num text-[10px] text-muted">{yaml.split('\n').length} lines</span>
        <span className="text-border">·</span>
        <span className="text-[10px] text-muted">YAML syntax · Changes apply hot without restart</span>
        <span className="text-border ml-auto">·</span>
        <span className="text-[10px] text-muted num">{new Date().toLocaleTimeString()}</span>
      </div>

      {toast && (
        <Toast
          type={toast.type}
          message={toast.message}
          onDismiss={() => setToast(null)}
        />
      )}
    </div>
  )
}
