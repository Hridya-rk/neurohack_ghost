import { useState, useRef, useEffect } from 'react'
import { hunt } from '../../lib/api'
import type { ApiEvent } from '../../lib/types'
import { riskColor, DECISION_BADGE, truncatePath } from '../../lib/utils'
import { Send, MessageSquare, Bot, User as UserIcon, Loader } from 'lucide-react'

interface Message {
  role: 'user' | 'assistant'
  content: string
  events?: ApiEvent[]
}

const SUGGESTED_QUERIES = [
  'Show me all BOLA attacks in the last hour',
  'Which IPs have accessed more than 10 different accounts?',
  'Find requests with risk score above 0.8',
  'What is the attack pattern of attacker_0?',
]

export function ThreatHunt() {
  const [messages, setMessages] = useState<Message[]>([
    {
      role: 'assistant',
      content: 'SENTRA Threat Hunt is ready. Ask me about suspicious patterns, specific actors, attack timelines, or anything in the event stream.',
    },
  ])
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)
  const bottomRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [messages])

  const submit = async (query: string) => {
    if (!query.trim() || loading) return
    const userMsg: Message = { role: 'user', content: query }
    setMessages(prev => [...prev, userMsg])
    setInput('')
    setLoading(true)
    try {
      const result = await hunt(query)
      setMessages(prev => [...prev, {
        role: 'assistant',
        content: result.answer,
        events: result.events,
      }])
    } catch {
      setMessages(prev => [...prev, {
        role: 'assistant',
        content: 'Error querying threat intelligence. Please try again.',
      }])
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="card flex flex-col" style={{ height: 'calc(100vh - 130px)', minHeight: 400 }}>
      {/* Header */}
      <div className="flex items-center gap-2 px-4 py-3 border-b border-border flex-shrink-0">
        <MessageSquare size={13} className="text-accent-cyan" />
        <span className="text-xs font-semibold">Threat Hunt</span>
        <span className="badge bg-accent-cyan/10 text-accent-cyan border-accent-cyan/20 ml-1">AI-Powered</span>
      </div>

      {/* Messages */}
      <div className="flex-1 overflow-y-auto p-4 space-y-3">
        {messages.map((msg, i) => (
          <div key={i} className={`flex gap-2 ${
            msg.role === 'user' ? 'justify-end' : 'justify-start'
          }`}>
            {msg.role === 'assistant' && (
              <div className="w-6 h-6 rounded-full bg-accent-cyan/20 border border-accent-cyan/30 flex items-center justify-center flex-shrink-0 mt-0.5">
                <Bot size={10} className="text-accent-cyan" />
              </div>
            )}
            <div className={`max-w-[80%] ${
              msg.role === 'user'
                ? 'bg-accent-cyan/10 border border-accent-cyan/20 rounded-lg rounded-tr-sm'
                : 'bg-bg border border-border rounded-lg rounded-tl-sm'
            } p-3`}>
              <p className="text-xs text-text leading-relaxed whitespace-pre-wrap">{msg.content}</p>
              {msg.events && msg.events.length > 0 && (
                <div className="mt-2 space-y-1">
                  <div className="text-[10px] text-muted">Related events:</div>
                  {msg.events.slice(0, 5).map(e => (
                    <div key={e.event_id} className="flex items-center gap-2 bg-surface rounded p-1.5">
                      <span className="num text-[9px] font-semibold text-accent-green">{e.method}</span>
                      <span className="num text-[9px] text-text flex-1 truncate">{truncatePath(e.path, 30)}</span>
                      {e.verdict && (
                        <span className="num text-[9px] font-bold" style={{ color: riskColor(e.verdict.risk_score) }}>
                          {(e.verdict.risk_score * 100).toFixed(0)}%
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
            {msg.role === 'user' && (
              <div className="w-6 h-6 rounded-full bg-border flex items-center justify-center flex-shrink-0 mt-0.5">
                <UserIcon size={10} className="text-muted" />
              </div>
            )}
          </div>
        ))}
        {loading && (
          <div className="flex gap-2">
            <div className="w-6 h-6 rounded-full bg-accent-cyan/20 border border-accent-cyan/30 flex items-center justify-center">
              <Bot size={10} className="text-accent-cyan" />
            </div>
            <div className="bg-bg border border-border rounded-lg p-3">
              <Loader size={12} className="text-muted animate-spin" />
            </div>
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {/* Suggested queries */}
      {messages.length === 1 && (
        <div className="px-4 pb-2 flex flex-wrap gap-1.5">
          {SUGGESTED_QUERIES.map((q, i) => (
            <button
              key={i}
              onClick={() => submit(q)}
              className="px-2.5 py-1 rounded border border-border text-[10px] text-muted hover:text-text hover:border-muted/50 transition-all"
            >
              {q}
            </button>
          ))}
        </div>
      )}

      {/* Input */}
      <div className="flex items-center gap-2 px-4 py-3 border-t border-border flex-shrink-0">
        <input
          id="hunt-input"
          type="text"
          value={input}
          onChange={e => setInput(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && submit(input)}
          placeholder="Ask about threats, actors, patterns..."
          className="flex-1 bg-bg border border-border rounded px-3 py-1.5 text-xs text-text placeholder:text-muted outline-none focus:border-accent-cyan/40 transition-colors num"
          disabled={loading}
        />
        <button
          id="hunt-submit-btn"
          onClick={() => submit(input)}
          disabled={loading || !input.trim()}
          className="w-8 h-8 rounded border border-accent-cyan/30 bg-accent-cyan/10 text-accent-cyan flex items-center justify-center hover:bg-accent-cyan/20 transition-all disabled:opacity-40"
        >
          <Send size={12} />
        </button>
      </div>
    </div>
  )
}
