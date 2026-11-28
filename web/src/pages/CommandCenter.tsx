import { useState, useEffect, useCallback } from 'react'
import { api } from '../lib/api'
import type { Overview } from '../types/api'
import { Card, CardContent } from '../components/Card'
import { Button } from '../components/Button'
import { LoadingSpinner, ErrorMessage } from '../components/States'

function RepoHealth({ overview }: { overview: Overview }) {
  const repo = overview.repository
  const scan = overview.last_scan

  const formatDate = (d: string | null) => {
    if (!d) return 'Never'
    return new Date(d).toLocaleString()
  }

  return (
    <Card>
      <CardContent className="pt-4">
        <div className="flex items-start justify-between">
          <div>
            <h3 className="text-sm font-semibold text-gray-900 flex items-center gap-2">
              <span className="inline-block w-2 h-2 rounded-full bg-emerald-500" />
              {repo?.owner}/{repo?.name}
            </h3>
            <p className="text-xs text-gray-500 mt-1">
              Autonomy: <span className="font-medium capitalize">{repo?.autonomy_level}</span>
            </p>
          </div>
          <div className="text-right text-xs text-gray-400">
            <p>Last scan</p>
            <p className="font-medium text-gray-600">{formatDate(repo?.last_scan_at ?? null)}</p>
            {scan && (
              <p className={`mt-1 font-medium ${scan.status === 'completed' ? 'text-emerald-600' : scan.status === 'running' ? 'text-gray-900' : 'text-rose-600'}`}>
                {scan.status}
              </p>
            )}
          </div>
        </div>
      </CardContent>
    </Card>
  )
}

export default function CommandCenter() {
  const [overview, setOverview] = useState<Overview | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [scanning, setScanning] = useState(false)
  const [scanMessage, setScanMessage] = useState<string | null>(null)

  const fetchOverview = useCallback(async () => {
    try {
      const data = await api.getOverview()
      setOverview(data)
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchOverview()
    // Auto-refresh every 15 seconds
    const interval = setInterval(fetchOverview, 15000)
    return () => clearInterval(interval)
  }, [fetchOverview])

  const handleScan = async () => {
    setScanning(true)
    setScanMessage(null)
    try {
      await api.triggerScan()
      setScanMessage('Scan started — results will appear as the agent investigates findings.')
      setTimeout(fetchOverview, 3000)
    } catch (e) {
      setScanMessage('Scan failed: ' + (e as Error).message)
    } finally {
      setScanning(false)
    }
  }

  if (loading) return <LoadingSpinner text="Loading Command Center..." />
  if (error) return <ErrorMessage message={error} onRetry={fetchOverview} />
  if (!overview) return null

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Command Center</h1>
          <p className="text-sm text-gray-500 mt-1">
            Live security status for your repository
          </p>
        </div>
        <Button onClick={handleScan} loading={scanning} size="md">
          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
          </svg>
          Scan Now
        </Button>
      </div>

      {scanMessage && (
        <div className="rounded-md bg-gray-50 border border-gray-200 px-4 py-3 text-xs text-gray-800">
          {scanMessage}
        </div>
      )}

      {/* The Funnel — hero element */}
      <Card>
        <CardContent className="p-6">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-xs font-semibold text-gray-500 uppercase tracking-wider">
              Security Funnel
            </h2>
            <span className="text-xs text-gray-400">Automated triage pipeline</span>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-gray-200 rounded-lg border border-gray-200 bg-gray-50/50 overflow-hidden">
            <div className="p-5 bg-white">
              <span className="text-xs font-medium text-gray-500 block mb-1">Advisories Detected</span>
              <div className="flex items-baseline gap-2">
                <span className="text-3xl font-bold text-gray-900 tabular-nums">{overview.advisories_detected}</span>
                <span className="text-xs text-gray-400">in scan</span>
              </div>
            </div>

            <div className="p-5 bg-white">
              <span className="text-xs font-medium text-gray-500 block mb-1">Actually Reachable</span>
              <div className="flex items-baseline gap-2">
                <span className={`text-3xl font-bold tabular-nums ${overview.reachable > 0 ? 'text-rose-600' : 'text-gray-900'}`}>
                  {overview.reachable}
                </span>
                <span className="text-xs text-gray-400">code exposed</span>
              </div>
            </div>

            <div className="p-5 bg-white">
              <span className="text-xs font-medium text-gray-500 block mb-1">PRs Opened</span>
              <div className="flex items-baseline gap-2">
                <span className="text-3xl font-bold text-gray-900 tabular-nums">{overview.prs_opened}</span>
                <span className="text-xs text-gray-400">fixes proposed</span>
              </div>
            </div>

            <div className="p-5 bg-white">
              <span className="text-xs font-medium text-gray-500 block mb-1">CI Passing</span>
              <div className="flex items-baseline gap-2">
                <span className={`text-3xl font-bold tabular-nums ${overview.ci_passing > 0 ? 'text-emerald-600' : 'text-gray-900'}`}>
                  {overview.ci_passing}
                </span>
                <span className="text-xs text-gray-400">verified clean</span>
              </div>
            </div>
          </div>

          {/* Reduction callout */}
          {overview.advisories_detected > 0 && (
            <div className="mt-4 rounded-md bg-gray-50 border border-gray-200 px-4 py-3 flex items-center justify-between text-xs text-gray-700">
              {(overview.pending ?? 0) > 0 ? (
                <div className="flex items-center gap-2">
                  <svg className="animate-spin h-3.5 w-3.5 text-gray-500" fill="none" viewBox="0 0 24 24">
                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                  </svg>
                  <p>
                    Investigating{' '}
                    <span className="font-semibold text-gray-900">
                      {overview.investigated ?? (overview.advisories_detected - (overview.pending ?? 0))}
                    </span>{' '}
                    of <span className="font-semibold text-gray-900">{overview.advisories_detected}</span> advisories...
                  </p>
                </div>
              ) : (
                <>
                  <p>
                    <span className="font-semibold text-gray-900">
                      {overview.advisories_detected - overview.reachable} of {overview.advisories_detected}
                    </span>{' '}
                    advisories are unreachable in your code — Sealer filtered the noise.
                  </p>
                  {overview.reachable > 0 && (
                    <span className="font-medium text-rose-700 bg-rose-50 border border-rose-200 px-2 py-0.5 rounded">
                      {overview.reachable} need attention
                    </span>
                  )}
                </>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Repo Health */}
      <div>
        <h2 className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-3">
          Repository
        </h2>
        <RepoHealth overview={overview} />
      </div>

      {/* Empty state if no data */}
      {overview.advisories_detected === 0 && (
        <Card>
          <CardContent className="py-12 flex flex-col items-center gap-3">
            <svg className="w-12 h-12 text-gray-200" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
            </svg>
            <p className="text-sm font-semibold text-gray-700">No findings yet</p>
            <p className="text-xs text-gray-500">Click Scan Now to analyze your repository.</p>
          </CardContent>
        </Card>
      )}
    </div>
  )
}
