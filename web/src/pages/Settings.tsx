import { useState, useEffect, useCallback, type ReactNode } from 'react'
import { api } from '../lib/api'
import type { Repository, AutonomyLevel } from '../types/api'
import { Button } from '../components/Button'
import { Card, CardContent } from '../components/Card'
import { LoadingSpinner, ErrorMessage } from '../components/States'

interface ModeOption {
  level: AutonomyLevel
  title: string
  description: string
  icon: ReactNode
  badge: string
  badgeColor: string
}

const MODES: ModeOption[] = [
  {
    level: 'observe',
    title: 'Observe',
    description: 'Sealer scans your repository and reports all findings with reachability analysis. No code changes are made — it is completely read-only.',
    icon: (
      <svg className="w-4 h-4 text-gray-600" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
      </svg>
    ),
    badge: 'Read only',
    badgeColor: 'bg-gray-100 text-gray-700 border border-gray-200',
  },
  {
    level: 'propose',
    title: 'Propose',
    description: 'Sealer investigates vulnerabilities and proposes fixes, but waits for your approval before opening a PR. You stay in control of every change.',
    icon: (
      <svg className="w-4 h-4 text-gray-600" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M8 12h.01M12 12h.01M16 12h.01M21 12c0 4.418-4.03 8-9 8a9.863 9.863 0 01-4.255-.949L3 20l1.395-3.72C3.512 15.042 3 13.574 3 12c0-4.418 4.03-8 9-8s9 3.582 9 8z" />
      </svg>
    ),
    badge: 'Human approval required',
    badgeColor: 'bg-gray-100 text-gray-700 border border-gray-200',
  },
  {
    level: 'auto-act',
    title: 'Auto-act',
    description: 'Sealer automatically opens PRs for high-priority, low-risk patch-level upgrades (P0/P1, patch, low breaking risk). Major-version upgrades always need your approval.',
    icon: (
      <svg className="w-4 h-4 text-gray-600" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 10V3L4 14h7v7l9-11h-7z" />
      </svg>
    ),
    badge: 'Auto PR for safe fixes',
    badgeColor: 'bg-emerald-50 text-emerald-800 border border-emerald-200',
  },
]

export default function Settings() {
  const [repo, setRepo] = useState<Repository | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [saveMessage, setSaveMessage] = useState<string | null>(null)
  const [pendingLevel, setPendingLevel] = useState<AutonomyLevel | null>(null)

  const fetchSettings = useCallback(async () => {
    try {
      const data = await api.getSettings()
      setRepo(data)
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { fetchSettings() }, [fetchSettings])

  const handleSave = async () => {
    if (!pendingLevel || pendingLevel === repo?.autonomy_level) return
    setSaving(true)
    setSaveMessage(null)
    try {
      await api.updateSettings({ autonomy_level: pendingLevel })
      setSaveMessage(`Saved — Sealer is now in ${pendingLevel} mode.`)
      await fetchSettings()
      setPendingLevel(null)
    } catch (e) {
      setSaveMessage('Failed to save: ' + (e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  if (loading) return <LoadingSpinner text="Loading settings..." />
  if (error) return <ErrorMessage message={error} onRetry={fetchSettings} />

  const currentLevel = pendingLevel ?? repo?.autonomy_level ?? 'observe'
  const hasChanges = pendingLevel !== null && pendingLevel !== repo?.autonomy_level

  return (
    <div className="space-y-6 max-w-2xl">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Autonomy Settings</h1>
        <p className="text-sm text-gray-500 mt-1">Control how much Sealer can do on its own</p>
      </div>

      {/* Repository info */}
      {repo && (
        <Card>
          <CardContent className="py-3.5">
            <p className="text-sm text-gray-600">
              Tracking <span className="font-semibold text-gray-900">{repo.owner}/{repo.name}</span>
            </p>
          </CardContent>
        </Card>
      )}

      {/* Mode selection */}
      <div className="space-y-2.5">
        {MODES.map(mode => {
          const isSelected = currentLevel === mode.level
          return (
            <button
              key={mode.level}
              type="button"
              onClick={() => setPendingLevel(mode.level)}
              className={`w-full text-left rounded-lg border p-4 transition-all focus:outline-none ${
                isSelected
                  ? 'border-gray-900 bg-gray-50/50 ring-1 ring-gray-900 shadow-sm'
                  : 'border-gray-200 bg-white hover:border-gray-300 hover:bg-gray-50/50'
              }`}
            >
              <div className="flex items-start gap-3.5">
                {/* Radio dot */}
                <div className={`mt-0.5 flex-shrink-0 h-4 w-4 rounded-full border flex items-center justify-center ${
                  isSelected ? 'border-gray-900 bg-gray-900' : 'border-gray-300'
                }`}>
                  {isSelected && <div className="h-1.5 w-1.5 rounded-full bg-white" />}
                </div>
                <div className="flex-1">
                  <div className="flex items-center gap-2.5 mb-1">
                    <span className="flex-shrink-0">{mode.icon}</span>
                    <span className="text-sm font-semibold text-gray-900">{mode.title}</span>
                    <span className={`text-xs font-medium px-2 py-0.5 rounded ${mode.badgeColor}`}>
                      {mode.badge}
                    </span>
                  </div>
                  <p className="text-xs text-gray-600 leading-relaxed">{mode.description}</p>
                </div>
              </div>
            </button>
          )
        })}
      </div>

      {/* Safeguard notice */}
      <Card>
        <CardContent className="py-4">
          <div className="flex gap-3">
            <svg className="w-5 h-5 text-gray-500 flex-shrink-0 mt-0.5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
            </svg>
            <div className="text-sm text-gray-700 space-y-1">
              <p className="font-semibold text-xs uppercase tracking-wider text-gray-500">Safeguards in every mode</p>
              <ul className="text-gray-600 space-y-1 list-disc list-inside text-xs pt-1">
                <li>Sealer <strong>never merges</strong> code — it only opens PRs</li>
                <li>Major-version upgrades always require human approval</li>
                <li>Every PR can be reverted from this dashboard</li>
                <li>Every decision is logged in the Audit Log</li>
              </ul>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Save button */}
      {hasChanges && (
        <div className="flex items-center gap-3">
          <Button onClick={handleSave} loading={saving}>
            Save Changes
          </Button>
          <button
            type="button"
            onClick={() => setPendingLevel(null)}
            className="text-sm text-gray-500 hover:text-gray-900 px-3 py-2"
          >
            Cancel
          </button>
        </div>
      )}

      {saveMessage && (
        <div className="rounded-md bg-emerald-50 border border-emerald-200 px-4 py-3 text-xs text-emerald-800">
          {saveMessage}
        </div>
      )}
    </div>
  )
}
