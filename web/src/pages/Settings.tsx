import { useState, useEffect, useCallback } from 'react'
import { api } from '../lib/api'
import type { Repository, AutonomyLevel } from '../types/api'
import { Button } from '../components/Button'
import { Card, CardContent } from '../components/Card'
import { LoadingSpinner, ErrorMessage } from '../components/States'

interface ModeOption {
  level: AutonomyLevel
  title: string
  description: string
  icon: string
  badge: string
  badgeColor: string
}

const MODES: ModeOption[] = [
  {
    level: 'observe',
    title: 'Observe',
    description: 'Sealer scans your repository and reports all findings with reachability analysis. No code changes are made — it is completely read-only.',
    icon: '👁',
    badge: 'Read only',
    badgeColor: 'bg-blue-100 text-blue-800',
  },
  {
    level: 'propose',
    title: 'Propose',
    description: 'Sealer investigates vulnerabilities and proposes fixes, but waits for your approval before opening a PR. You stay in control of every change.',
    icon: '💬',
    badge: 'Human approval required',
    badgeColor: 'bg-yellow-100 text-yellow-800',
  },
  {
    level: 'auto-act',
    title: 'Auto-act',
    description: 'Sealer automatically opens PRs for high-priority, low-risk patch-level upgrades (P0/P1, patch, low breaking risk). Major-version upgrades always need your approval.',
    icon: '⚡',
    badge: 'Auto PR for safe fixes',
    badgeColor: 'bg-green-100 text-green-800',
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
          <CardContent className="pt-4">
            <p className="text-sm text-gray-600">
              Tracking <span className="font-semibold text-gray-900">{repo.owner}/{repo.name}</span>
            </p>
          </CardContent>
        </Card>
      )}

      {/* Mode selection */}
      <div className="space-y-3">
        {MODES.map(mode => {
          const isSelected = currentLevel === mode.level
          return (
            <button
              key={mode.level}
              onClick={() => setPendingLevel(mode.level)}
              className={`w-full text-left rounded-xl border-2 p-5 transition-all focus:outline-none focus:ring-2 focus:ring-gray-900 focus:ring-offset-2 ${
                isSelected
                  ? 'border-gray-900 bg-gray-50 shadow-sm'
                  : 'border-gray-200 bg-white hover:border-gray-300 hover:bg-gray-50'
              }`}
            >
              <div className="flex items-start gap-4">
                {/* Radio dot */}
                <div className={`mt-0.5 flex-shrink-0 h-5 w-5 rounded-full border-2 flex items-center justify-center ${
                  isSelected ? 'border-gray-900 bg-gray-900' : 'border-gray-300'
                }`}>
                  {isSelected && <div className="h-2 w-2 rounded-full bg-white" />}
                </div>
                <div className="flex-1">
                  <div className="flex items-center gap-3 mb-1">
                    <span className="text-lg">{mode.icon}</span>
                    <span className="font-semibold text-gray-900">{mode.title}</span>
                    <span className={`text-xs font-medium px-2 py-0.5 rounded-full ${mode.badgeColor}`}>
                      {mode.badge}
                    </span>
                  </div>
                  <p className="text-sm text-gray-600 leading-relaxed">{mode.description}</p>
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
            <span className="text-lg flex-shrink-0">🔒</span>
            <div className="text-sm text-gray-700 space-y-1">
              <p className="font-semibold">Safeguards in every mode</p>
              <ul className="text-gray-600 space-y-0.5 list-disc list-inside text-xs">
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
        <div className="flex items-center gap-4">
          <Button onClick={handleSave} loading={saving}>
            Save Changes
          </Button>
          <button
            onClick={() => setPendingLevel(null)}
            className="text-sm text-gray-500 hover:text-gray-900"
          >
            Cancel
          </button>
        </div>
      )}

      {saveMessage && (
        <div className="rounded-lg bg-green-50 border border-green-200 px-4 py-3 text-sm text-green-800">
          {saveMessage}
        </div>
      )}
    </div>
  )
}
