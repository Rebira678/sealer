import { useState, useEffect, useCallback } from 'react'
import { api } from '../lib/api'
import type { Overview } from '../types/api'
import { Card, CardContent } from '../components/Card'
import { Button } from '../components/Button'
import { LoadingSpinner, ErrorMessage } from '../components/States'

function FunnelStep({
  label,
  value,
  color,
  borderColor,
  arrowColor,
  showArrow = true,
}: {
  number: number
  label: string
  value: number
  color: string
  borderColor: string
  arrowColor: string
  showArrow?: boolean
}) {
  return (
    <div className="flex items-center gap-2">
      <div className={`flex flex-col items-center rounded-xl border-2 ${borderColor} ${color} px-8 py-6 min-w-[140px] shadow-sm`}>
        <span className="text-4xl font-bold tabular-nums">{value}</span>
        <span className="text-xs font-medium mt-1 opacity-80 text-center">{label}</span>
      </div>
      {showArrow && (
        <svg className={`w-6 h-6 ${arrowColor} flex-shrink-0`} fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5l7 7-7 7" />
        </svg>
      )}
    </div>
  )
}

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
              <span className="inline-block w-2 h-2 rounded-full bg-green-400" />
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
              <p className={`mt-1 font-medium ${scan.status === 'completed' ? 'text-green-600' : scan.status === 'running' ? 'text-blue-600' : 'text-red-600'}`}>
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
      // Refresh after a moment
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
        <div className="rounded-lg bg-blue-50 border border-blue-200 px-4 py-3 text-sm text-blue-800">
          {scanMessage}
        </div>
      )}

      {/* The Funnel — hero element */}
      <Card>
        <CardContent className="pt-6 pb-6">
          <h2 className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-6">
            Security Funnel
          </h2>
          <div className="flex items-center gap-1 flex-wrap">
            <FunnelStep
              number={1}
              label="Advisories Detected"
              value={overview.advisories_detected}
              color="bg-blue-50 text-blue-900"
              borderColor="border-blue-200"
              arrowColor="text-blue-300"
            />
            <FunnelStep
              number={2}
              label="Actually Reachable"
              value={overview.reachable}
              color="bg-orange-50 text-orange-900"
              borderColor="border-orange-200"
              arrowColor="text-orange-300"
            />
            <FunnelStep
              number={3}
              label="PRs Opened"
              value={overview.prs_opened}
              color="bg-teal-50 text-teal-900"
              borderColor="border-teal-200"
              arrowColor="text-teal-300"
            />
            <FunnelStep
              number={4}
              label="CI Passing"
              value={overview.ci_passing}
              color="bg-green-50 text-green-900"
              borderColor="border-green-200"
              arrowColor="text-green-300"
              showArrow={false}
            />
          </div>

          {/* Reduction callout */}
          {overview.advisories_detected > 0 && (
            <div className="mt-6 rounded-lg bg-gray-50 border border-gray-200 px-4 py-3">
              <p className="text-sm text-gray-700">
                <span className="font-semibold">
                  {overview.advisories_detected - overview.reachable} of {overview.advisories_detected}
                </span>{' '}
                advisories are unreachable in your code — Sealer filtered the noise.
                {overview.reachable > 0 && (
                  <> <span className="font-semibold text-orange-700">{overview.reachable} need attention.</span></>
                )}
              </p>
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
