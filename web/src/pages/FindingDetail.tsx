import { useState, useEffect, useCallback } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { api } from '../lib/api'
import type { Finding, Verdict, Evidence } from '../types/api'
import { PriorityBadge, StateBadge, SeverityBadge } from '../components/Badge'
import { Button } from '../components/Button'
import { Card, CardHeader, CardTitle, CardContent } from '../components/Card'
import { LoadingSpinner, ErrorMessage } from '../components/States'

function EvidenceSnippet({ evidence }: { evidence: Evidence }) {
  return (
    <div className="rounded-lg bg-gray-900 overflow-hidden">
      <div className="flex items-center gap-2 px-3 py-2 bg-gray-800 border-b border-gray-700">
        <svg className="w-3.5 h-3.5 text-gray-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
        </svg>
        <span className="text-xs text-gray-300 font-mono">{evidence.file}</span>
        <span className="ml-auto text-xs text-gray-500">line {evidence.line}</span>
      </div>
      <pre className="px-4 py-3 text-xs text-green-400 font-mono overflow-x-auto whitespace-pre-wrap">
        <span className="text-gray-500 select-none mr-3">{evidence.line}</span>
        {evidence.snippet}
      </pre>
    </div>
  )
}

function UpgradeTypeBadge({ type }: { type: string }) {
  const styles: Record<string, string> = {
    patch: 'bg-emerald-50 text-emerald-800 border border-emerald-200',
    minor: 'bg-amber-50 text-amber-800 border border-amber-200',
    major: 'bg-rose-50 text-rose-800 border border-rose-200',
  }
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-medium ${styles[type] || 'bg-gray-100 text-gray-700 border border-gray-200'}`}>
      {type}
    </span>
  )
}

function BreakingRiskBadge({ risk }: { risk: string }) {
  const styles: Record<string, string> = {
    low: 'bg-emerald-50 text-emerald-800 border border-emerald-200',
    medium: 'bg-amber-50 text-amber-800 border border-amber-200',
    high: 'bg-rose-50 text-rose-800 border border-rose-200',
  }
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-medium ${styles[risk] || 'bg-gray-100 text-gray-700 border border-gray-200'}`}>
      {risk} risk
    </span>
  )
}

export default function FindingDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [finding, setFinding] = useState<Finding | null>(null)
  const [verdict, setVerdict] = useState<Verdict | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [actionLoading, setActionLoading] = useState<string | null>(null)
  const [actionMessage, setActionMessage] = useState<string | null>(null)

  const fetchFinding = useCallback(async () => {
    if (!id) return
    try {
      const data = await api.getFinding(Number(id))
      setFinding(data)
      if (data.verdict_json) {
        try { setVerdict(JSON.parse(data.verdict_json)) } catch { setVerdict(null) }
      }
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [id])

  useEffect(() => { fetchFinding() }, [fetchFinding])

  const handleApprove = async () => {
    if (!finding) return
    setActionLoading('approve')
    setActionMessage(null)
    try {
      await api.approveFinding(finding.id)
      setActionMessage('Approved — PR will be opened shortly.')
      await fetchFinding()
    } catch (e) {
      setActionMessage('Failed: ' + (e as Error).message)
    } finally {
      setActionLoading(null)
    }
  }

  const handleDismiss = async () => {
    if (!finding || !confirm('Dismiss this finding?')) return
    setActionLoading('dismiss')
    try {
      await api.dismissFinding(finding.id)
      navigate('/findings')
    } catch (e) {
      setActionMessage('Failed: ' + (e as Error).message)
      setActionLoading(null)
    }
  }

  const handleRevert = async () => {
    if (!finding || !confirm('Close the PR and revert this fix?')) return
    setActionLoading('revert')
    try {
      await api.revertFinding(finding.id)
      setActionMessage('Reverted — PR closed and branch deleted.')
      await fetchFinding()
    } catch (e) {
      setActionMessage('Failed: ' + (e as Error).message)
      setActionLoading(null)
    }
  }

  if (loading) return <LoadingSpinner text="Loading finding details..." />
  if (error) return <ErrorMessage message={error} onRetry={fetchFinding} />
  if (!finding) return <ErrorMessage message="Finding not found" />

  const canApprove = finding.state === 'PROPOSED'
  const canDismiss = ['DETECTED', 'INVESTIGATED', 'PROPOSED', 'NEEDS_REVIEW'].includes(finding.state)
  const canRevert = ['PR_OPENED', 'VERIFIED'].includes(finding.state)

  return (
    <div className="space-y-6 max-w-4xl">
      {/* Back link */}
      <button
        onClick={() => navigate('/findings')}
        className="flex items-center gap-1 text-sm text-gray-500 hover:text-gray-900"
      >
        <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 19l-7-7 7-7" />
        </svg>
        Back to Findings
      </button>

      {/* Header */}
      <div className="flex items-start justify-between gap-4">
        <div className="space-y-2">
          <div className="flex items-center gap-3 flex-wrap">
            <PriorityBadge priority={finding.priority} />
            <StateBadge state={finding.state} />
            <SeverityBadge severity={finding.severity} />
            {finding.reachable !== null && (
              <span className={`text-xs font-semibold px-2 py-0.5 rounded ${finding.reachable ? 'bg-rose-50 text-rose-700 border border-rose-200' : 'bg-gray-100 text-gray-600 border border-gray-200'}`}>
                {finding.reachable ? 'REACHABLE' : 'NOT REACHABLE'}
              </span>
            )}
          </div>
          <h1 className="text-xl font-bold text-gray-900">{finding.package}</h1>
          <p className="text-sm text-gray-500 font-mono">{finding.advisory_id}</p>
          {finding.summary && <p className="text-sm text-gray-700">{finding.summary}</p>}
        </div>

        {/* Actions */}
        <div className="flex gap-2 flex-shrink-0">
          {canApprove && (
            <Button onClick={handleApprove} loading={actionLoading === 'approve'}>
              Approve Fix
            </Button>
          )}
          {canRevert && (
            <Button variant="danger" onClick={handleRevert} loading={actionLoading === 'revert'}>
              Revert PR
            </Button>
          )}
          {canDismiss && (
            <Button variant="ghost" onClick={handleDismiss} loading={actionLoading === 'dismiss'}>
              Dismiss
            </Button>
          )}
        </div>
      </div>

      {actionMessage && (
        <div className="rounded-lg bg-blue-50 border border-blue-200 px-4 py-3 text-sm text-blue-800">
          {actionMessage}
        </div>
      )}

      {/* Two-column layout */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {/* Left: vulnerability details + evidence */}
        <div className="md:col-span-2 space-y-6">
          {/* Evidence */}
          {verdict && verdict.evidence && verdict.evidence.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>Code Evidence — Where It's Exposed</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {verdict.evidence.map((e, i) => (
                    <EvidenceSnippet key={i} evidence={e} />
                  ))}
                </div>
              </CardContent>
            </Card>
          )}

          {/* Agent Reasoning */}
          {verdict && (
            <Card>
              <CardHeader>
                <CardTitle>Agent Reasoning</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-gray-700 leading-relaxed">{verdict.reasoning}</p>
                {verdict.confidence && (
                  <p className="text-xs text-gray-500 mt-3">
                    Confidence: <span className="font-medium capitalize">{verdict.confidence}</span>
                  </p>
                )}
              </CardContent>
            </Card>
          )}

          {/* No verdict yet */}
          {!verdict && (
            <Card>
              <CardContent className="py-10 flex flex-col items-center gap-2">
                <svg className="w-8 h-8 text-gray-200" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9.75 9.75l4.5 4.5m0-4.5l-4.5 4.5M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                <p className="text-sm text-gray-500">Not yet investigated</p>
                <p className="text-xs text-gray-400">Trigger a scan to run the agent investigation.</p>
              </CardContent>
            </Card>
          )}
        </div>

        {/* Right: metadata */}
        <div className="space-y-4">
          {/* Fix details */}
          <Card>
            <CardHeader><CardTitle>Proposed Fix</CardTitle></CardHeader>
            <CardContent>
              <div className="space-y-3 text-sm">
                <div className="flex justify-between">
                  <span className="text-gray-500">Current</span>
                  <span className="font-mono text-gray-900">{finding.current_version}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-500">Fix version</span>
                  <span className="font-mono font-semibold text-gray-900">{finding.fix_version || '—'}</span>
                </div>
                {verdict && (
                  <>
                    <div className="flex justify-between items-center">
                      <span className="text-gray-500">Upgrade type</span>
                      <UpgradeTypeBadge type={verdict.upgrade_type} />
                    </div>
                    <div className="flex justify-between items-center">
                      <span className="text-gray-500">Breaking risk</span>
                      <BreakingRiskBadge risk={verdict.breaking_risk} />
                    </div>
                  </>
                )}
              </div>
            </CardContent>
          </Card>

          {/* PR details */}
          {finding.pr_url && (
            <Card>
              <CardHeader><CardTitle>Pull Request</CardTitle></CardHeader>
              <CardContent>
                <div className="space-y-2 text-sm">
                  <a
                    href={finding.pr_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-gray-900 underline hover:text-gray-600 font-medium flex items-center gap-1"
                  >
                    View PR
                  </a>
                  {finding.ci_status && (
                    <div className="flex items-center gap-2 mt-2">
                      <span className="text-gray-500">CI Status</span>
                      <span className={`font-medium ${finding.ci_status === 'passed' ? 'text-emerald-700' : finding.ci_status === 'failed' ? 'text-rose-700' : 'text-gray-600'}`}>
                        {finding.ci_status}
                      </span>
                    </div>
                  )}
                </div>
              </CardContent>
            </Card>
          )}

          {/* Advisory info */}
          <Card>
            <CardHeader><CardTitle>Advisory</CardTitle></CardHeader>
            <CardContent>
              <div className="space-y-2 text-sm">
                <div>
                  <span className="text-gray-500 text-xs">ID</span>
                  <p className="font-mono text-xs text-gray-900 break-all">{finding.advisory_id}</p>
                </div>
                <div>
                  <span className="text-gray-500 text-xs">Package</span>
                  <p className="font-semibold text-gray-900">{finding.package}</p>
                </div>
                <div>
                  <span className="text-gray-500 text-xs">Detected</span>
                  <p className="text-gray-700">{new Date(finding.created_at).toLocaleString()}</p>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  )
}
