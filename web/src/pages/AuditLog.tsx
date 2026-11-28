import { useState, useEffect, useCallback, useRef } from 'react'
import { api } from '../lib/api'
import type { AuditEvent } from '../types/api'
import { LoadingSpinner, ErrorMessage, EmptyState } from '../components/States'

const EVENT_ICONS: Record<string, string> = {
  scan_started: '📡',
  scan_completed: '✅',
  finding_detected: '🔍',
  agent_step: '🤖',
  verdict: '⚖',
  state_transition: '🔄',
  pr_opened: '🔧',
  pr_reverted: '↩️',
  notification_sent: '🔔',
  policy_decision: '📋',
  settings_updated: '⚙',
}

const EVENT_COLORS: Record<string, string> = {
  scan_started: 'text-blue-700 bg-blue-50 border-blue-200',
  scan_completed: 'text-green-700 bg-green-50 border-green-200',
  finding_detected: 'text-orange-700 bg-orange-50 border-orange-200',
  agent_step: 'text-purple-700 bg-purple-50 border-purple-200',
  verdict: 'text-indigo-700 bg-indigo-50 border-indigo-200',
  state_transition: 'text-gray-700 bg-gray-50 border-gray-200',
  pr_opened: 'text-teal-700 bg-teal-50 border-teal-200',
  pr_reverted: 'text-red-700 bg-red-50 border-red-200',
  notification_sent: 'text-yellow-700 bg-yellow-50 border-yellow-200',
  policy_decision: 'text-slate-700 bg-slate-50 border-slate-200',
  settings_updated: 'text-gray-700 bg-gray-50 border-gray-200',
}

function formatPayload(payloadJSON: string): string {
  try {
    const obj = JSON.parse(payloadJSON)
    return JSON.stringify(obj, null, 2)
  } catch {
    return payloadJSON
  }
}

function AuditEventRow({ event }: { event: AuditEvent }) {
  const [expanded, setExpanded] = useState(false)
  const icon = EVENT_ICONS[event.type] || '📌'
  const colorClass = EVENT_COLORS[event.type] || 'text-gray-700 bg-gray-50 border-gray-200'

  const payload = (() => {
    try { return JSON.parse(event.payload_json) } catch { return null }
  })()

  const summary = (() => {
    if (!payload) return ''
    if (event.type === 'finding_detected') return `${payload.package}@${payload.version} — ${payload.advisory_id}`
    if (event.type === 'agent_step') return `Step ${payload.step}: ${payload.tool}`
    if (event.type === 'verdict') return `Reachable: ${payload.reachable} | Priority: ${payload.priority} | ${payload.confidence} confidence`
    if (event.type === 'state_transition') return `${payload.from} → ${payload.to}`
    if (event.type === 'pr_opened') return `PR #${payload.pr_number}`
    if (event.type === 'policy_decision') return `${payload.action}: ${payload.reason}`
    if (event.type === 'scan_completed') return `${payload.advisories_found} advisories found`
    return ''
  })()

  return (
    <div className={`rounded-lg border px-4 py-3 ${colorClass}`}>
      <div
        className="flex items-start gap-3 cursor-pointer"
        onClick={() => setExpanded(!expanded)}
      >
        <span className="text-base flex-shrink-0">{icon}</span>
        <div className="flex-1 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wide">
              {event.type.replace(/_/g, ' ')}
            </span>
            <span className="text-xs opacity-60 flex-shrink-0 font-mono">
              {new Date(event.created_at).toLocaleTimeString()}
            </span>
          </div>
          {summary && <p className="text-xs opacity-80 mt-0.5 truncate">{summary}</p>}
          {event.finding_id && (
            <span className="text-xs opacity-50">finding #{event.finding_id}</span>
          )}
        </div>
        <svg
          className={`w-3.5 h-3.5 opacity-50 flex-shrink-0 mt-0.5 transition-transform ${expanded ? 'rotate-180' : ''}`}
          fill="none" viewBox="0 0 24 24" stroke="currentColor"
        >
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
        </svg>
      </div>

      {expanded && (
        <div className="mt-3 pt-3 border-t border-current border-opacity-20">
          <pre className="text-xs font-mono opacity-70 whitespace-pre-wrap overflow-x-auto">
            {formatPayload(event.payload_json)}
          </pre>
        </div>
      )}
    </div>
  )
}

export default function AuditLog() {
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [autoRefresh, setAutoRefresh] = useState(true)
  const bottomRef = useRef<HTMLDivElement>(null)

  const fetchEvents = useCallback(async () => {
    try {
      const data = await api.getAuditLog()
      setEvents(data)
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchEvents()
  }, [fetchEvents])

  useEffect(() => {
    if (!autoRefresh) return
    const interval = setInterval(fetchEvents, 5000)
    return () => clearInterval(interval)
  }, [autoRefresh, fetchEvents])

  if (loading) return <LoadingSpinner text="Loading audit log..." />
  if (error) return <ErrorMessage message={error} onRetry={fetchEvents} />

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Audit Log</h1>
          <p className="text-sm text-gray-500 mt-1">Every agent action, decision, and tool call</p>
        </div>
        <div className="flex items-center gap-4">
          <label className="flex items-center gap-2 text-sm text-gray-600 cursor-pointer">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={e => setAutoRefresh(e.target.checked)}
              className="rounded"
            />
            Live updates
          </label>
          <button
            onClick={fetchEvents}
            className="text-sm text-gray-600 hover:text-gray-900 flex items-center gap-1"
          >
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
            </svg>
            Refresh
          </button>
        </div>
      </div>

      {events.length === 0 ? (
        <EmptyState
          title="No audit events yet"
          description="Trigger a scan to start generating audit events."
          icon={
            <svg className="w-12 h-12" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2" />
            </svg>
          }
        />
      ) : (
        <div className="space-y-2">
          {events.map(event => (
            <AuditEventRow key={event.id} event={event} />
          ))}
          <div ref={bottomRef} />
        </div>
      )}
    </div>
  )
}
