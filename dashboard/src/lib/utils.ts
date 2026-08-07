import type { Decision } from './types'

export function formatTs(ts: number): string {
  const d = new Date(ts * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${String(d.getMilliseconds()).padStart(3, '0')}`
}

export function formatTsRelative(ts: number): string {
  const diff = Date.now() / 1000 - ts
  if (diff < 60) return `${Math.floor(diff)}s ago`
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  return `${Math.floor(diff / 3600)}h ago`
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes}B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)}KB`
  return `${(bytes / 1024 / 1024).toFixed(1)}MB`
}

export function formatMs(ms: number): string {
  if (ms < 1) return `${(ms * 1000).toFixed(0)}µs`
  if (ms < 1000) return `${ms.toFixed(1)}ms`
  return `${(ms / 1000).toFixed(2)}s`
}

export const DECISION_COLORS: Record<Decision, string> = {
  ALLOW: '#3FB950',
  MONITOR: '#388BFD',
  THROTTLE: '#D29922',
  CHALLENGE: '#F0883E',
  BLOCK: '#F85149',
}

export const DECISION_BG: Record<Decision, string> = {
  ALLOW: 'rgba(63,185,80,0.08)',
  MONITOR: 'rgba(56,139,253,0.08)',
  THROTTLE: 'rgba(210,153,34,0.08)',
  CHALLENGE: 'rgba(240,136,62,0.08)',
  BLOCK: 'rgba(248,81,73,0.12)',
}

export const DECISION_BADGE: Record<Decision, string> = {
  ALLOW: 'bg-accent-green/10 text-accent-green border-accent-green/20',
  MONITOR: 'bg-accent-blue/10 text-accent-blue border-accent-blue/20',
  THROTTLE: 'bg-accent-amber/10 text-accent-amber border-accent-amber/20',
  CHALLENGE: 'bg-accent-orange/10 text-accent-orange border-accent-orange/20',
  BLOCK: 'bg-accent-red/10 text-accent-red border-accent-red/20',
}

export const SEVERITY_COLORS: Record<string, string> = {
  LOW: '#388BFD',
  MEDIUM: '#D29922',
  HIGH: '#F0883E',
  CRITICAL: '#F85149',
}

export const SEVERITY_BADGE: Record<string, string> = {
  LOW: 'bg-accent-blue/10 text-accent-blue border-accent-blue/20',
  MEDIUM: 'bg-accent-amber/10 text-accent-amber border-accent-amber/20',
  HIGH: 'bg-accent-orange/10 text-accent-orange border-accent-orange/20',
  CRITICAL: 'bg-accent-red/10 text-accent-red border-accent-red/20 animate-pulse-slow',
}

export function riskColor(score: number): string {
  if (score >= 0.85) return '#F85149'
  if (score >= 0.70) return '#F0883E'
  if (score >= 0.55) return '#D29922'
  if (score >= 0.30) return '#388BFD'
  return '#3FB950'
}

export function riskToDecision(score: number): Decision {
  if (score >= 0.85) return 'BLOCK'
  if (score >= 0.70) return 'CHALLENGE'
  if (score >= 0.55) return 'THROTTLE'
  if (score >= 0.30) return 'MONITOR'
  return 'ALLOW'
}

export function truncatePath(path: string, maxLen = 40): string {
  if (path.length <= maxLen) return path
  return '...' + path.slice(-(maxLen - 3))
}

export function clamp(v: number, min: number, max: number): number {
  return Math.min(Math.max(v, min), max)
}

export const NODE_COLORS: Record<string, string> = {
  user: '#39C5CF',
  token: '#388BFD',
  ip: '#D29922',
  resource: '#3FB950',
  endpoint: '#7D8A9A',
}
