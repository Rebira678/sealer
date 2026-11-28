import { useState, useEffect, useCallback } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../lib/api'
import type { Finding } from '../types/api'
import { PriorityBadge, StateBadge, SeverityBadge } from '../components/Badge'
import { Button } from '../components/Button'
import { Card } from '../components/Card'
import { LoadingSpinner, ErrorMessage, EmptyState } from '../components/States'

type FilterState = 'all' | 'actionable' | 'reachable' | 'pr_opened'

export default function FindingsQueue() {
  const [findings, setFindings] = useState<Finding[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [filter, setFilter] = useState<FilterState>('all')
  const [actionLoading, setActionLoading] = useState<Record<number, string>>({})

  const fetchFindings = useCallback(async () => {
    try {
      const data = await api.getFindings()
      setFindings(data)
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchFindings()
    const interval = setInterval(fetchFindings, 10000)
    return () => clearInterval(interval)
  }, [fetchFindings])

  const handleApprove = async (id: number) => {
    setActionLoading(prev => ({ ...prev, [id]: 'approve' }))
    try {
      await api.approveFinding(id)
      await fetchFindings()
    } catch (e) {
      alert('Approve failed: ' + (e as Error).message)
    } finally {
      setActionLoading(prev => { const n = { ...prev }; delete n[id]; return n })
    }
  }

  const handleDismiss = async (id: number) => {
    if (!confirm('Dismiss this finding?')) return
    setActionLoading(prev => ({ ...prev, [id]: 'dismiss' }))
    try {
      await api.dismissFinding(id)
      await fetchFindings()
    } catch (e) {
      alert('Dismiss failed: ' + (e as Error).message)
    } finally {
      setActionLoading(prev => { const n = { ...prev }; delete n[id]; return n })
    }
  }

  const filtered = findings.filter(f => {
    if (filter === 'all') return f.state !== 'DISMISSED' && f.state !== 'REVERTED'
    if (filter === 'actionable') return f.state === 'PROPOSED'
    if (filter === 'reachable') return f.reachable === true
    if (filter === 'pr_opened') return f.state === 'PR_OPENED' || f.state === 'VERIFIED'
    return true
  })

  if (loading) return <LoadingSpinner text="Loading findings..." />
  if (error) return <ErrorMessage message={error} onRetry={fetchFindings} />

  const filterCounts = {
    all: findings.filter(f => f.state !== 'DISMISSED' && f.state !== 'REVERTED').length,
    actionable: findings.filter(f => f.state === 'PROPOSED').length,
    reachable: findings.filter(f => f.reachable === true).length,
    pr_opened: findings.filter(f => f.state === 'PR_OPENED' || f.state === 'VERIFIED').length,
  }

  const filters: { key: FilterState; label: string }[] = [
    { key: 'all', label: `All (${filterCounts.all})` },
    { key: 'actionable', label: `Needs Approval (${filterCounts.actionable})` },
    { key: 'reachable', label: `Reachable (${filterCounts.reachable})` },
    { key: 'pr_opened', label: `PRs Opened (${filterCounts.pr_opened})` },
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Findings Queue</h1>
          <p className="text-sm text-gray-500 mt-1">Prioritized vulnerability findings</p>
        </div>
      </div>

      {/* Filters */}
      <div className="flex gap-2 flex-wrap">
        {filters.map(f => (
          <button
            key={f.key}
            onClick={() => setFilter(f.key)}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
              filter === f.key
                ? 'bg-gray-900 text-white'
                : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
            }`}
          >
            {f.label}
          </button>
        ))}
      </div>

      {/* Findings list */}
      {filtered.length === 0 ? (
        <EmptyState
          title="No findings"
          description="Run a scan from the Command Center to discover vulnerabilities."
          icon={
            <svg className="w-12 h-12" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
            </svg>
          }
        />
      ) : (
        <div className="space-y-3">
          {filtered.map(finding => (
            <FindingRow
              key={finding.id}
              finding={finding}
              onApprove={handleApprove}
              onDismiss={handleDismiss}
              actionLoading={actionLoading[finding.id]}
            />
          ))}
        </div>
      )}
    </div>
  )
}

function FindingRow({
  finding,
  onApprove,
  onDismiss,
  actionLoading,
}: {
  finding: Finding
  onApprove: (id: number) => void
  onDismiss: (id: number) => void
  actionLoading?: string
}) {
  const canApprove = finding.state === 'PROPOSED'
  const canDismiss = ['DETECTED', 'INVESTIGATED', 'PROPOSED', 'NEEDS_REVIEW'].includes(finding.state)

  return (
    <Card className="hover:shadow-md transition-shadow">
      <div className="p-4">
        <div className="flex items-start gap-4">
          {/* Priority indicator */}
          <div className="flex-shrink-0 mt-0.5">
            <PriorityBadge priority={finding.priority} />
          </div>

          {/* Main content */}
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <Link
                to={`/findings/${finding.id}`}
                className="text-sm font-semibold text-gray-900 hover:text-blue-700 hover:underline"
              >
                {finding.package}
              </Link>
              <span className="text-xs text-gray-400 font-mono">{finding.advisory_id}</span>
              <SeverityBadge severity={finding.severity} />
            </div>
            <p className="text-xs text-gray-600 mt-1 line-clamp-1">{finding.summary || 'No summary available'}</p>
            <div className="flex items-center gap-3 mt-2 flex-wrap">
              <span className="text-xs text-gray-500 font-mono">
                {finding.current_version} → <span className="text-gray-900 font-semibold">{finding.fix_version || '?'}</span>
              </span>
              <StateBadge state={finding.state} />
              {finding.reachable !== null && (
                <span className={`text-xs font-medium ${finding.reachable ? 'text-rose-700' : 'text-gray-500'}`}>
                  {finding.reachable ? 'Reachable' : 'Not reachable'}
                </span>
              )}
              {finding.ci_status && (
                <span className={`text-xs font-medium ${finding.ci_status === 'passed' ? 'text-emerald-700' : finding.ci_status === 'failed' ? 'text-rose-700' : 'text-gray-500'}`}>
                  CI: {finding.ci_status}
                </span>
              )}
              {finding.pr_url && (
                <a href={finding.pr_url} target="_blank" rel="noopener noreferrer" className="text-xs text-gray-900 underline hover:text-gray-600">
                  View PR
                </a>
              )}
            </div>
          </div>

          {/* Actions */}
          <div className="flex items-center gap-2 flex-shrink-0">
            {canApprove && (
              <Button
                size="sm"
                variant="primary"
                onClick={() => onApprove(finding.id)}
                loading={actionLoading === 'approve'}
              >
                Approve
              </Button>
            )}
            {canDismiss && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => onDismiss(finding.id)}
                loading={actionLoading === 'dismiss'}
              >
                Dismiss
              </Button>
            )}
            <Link to={`/findings/${finding.id}`}>
              <Button size="sm" variant="outline">
                Details
              </Button>
            </Link>
          </div>
        </div>
      </div>
    </Card>
  )
}
