import { useState, useEffect, useCallback, useRef } from 'react'
import { api } from '../lib/api'
import type { AuditEvent } from '../types/api'
import { LoadingSpinner, ErrorMessage, EmptyState } from '../components/States'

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

  const getIndicatorColor = (type: string) => {
    if (type === 'scan_completed' || type === 'pr_opened') return 'bg-emerald-500'
    if (type === 'pr_reverted' || (type === 'verdict' && payload?.reachable)) return 'bg-rose-500'
    return 'bg-gray-400'
  }

  return (
    <div className="rounded-lg border border-gray-200 bg-white hover:bg-gray-50/50 transition-colors">
      <div
        className="flex items-center gap-3 px-4 py-3 cursor-pointer"
        onClick={() => setExpanded(!expanded)}
      >
        <div className="flex items-center gap-2 flex-shrink-0">
          <span className={`w-2 h-2 rounded-full ${getIndicatorColor(event.type)}`} />
          <span className="text-xs font-mono font-medium text-gray-700 uppercase tracking-wide">
            {event.type.replace(/_/g, ' ')}
          </span>
        </div>

        <div className="flex-1 min-w-0">
          {summary && <p className="text-xs text-gray-600 truncate">{summary}</p>}
          {event.finding_id && (
            <span className="text-xs text-gray-400 font-mono">finding #{event.finding_id}</span>
          )}
        </div>

        <div className="flex items-center gap-2 flex-shrink-0">
          <span className="text-xs text-gray-400 font-mono">
            {new Date(event.created_at).toLocaleTimeString()}
          </span>
          <svg
            className={`w-3.5 h-3.5 text-gray-400 transition-transform ${expanded ? 'rotate-180' : ''}`}
            fill="none" viewBox="0 0 24 24" stroke="currentColor"
          >
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
          </svg>
        </div>
      </div>

      {expanded && (
        <div className="px-4 pb-3 pt-2 border-t border-gray-100 bg-gray-50/50">
          <pre className="text-xs font-mono text-gray-700 whitespace-pre-wrap overflow-x-auto">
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
