import { render, screen, waitFor } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import CommandCenter from '../CommandCenter'
import { api } from '../../lib/api'
import type { Overview } from '../../types/api'

vi.mock('../../lib/api', () => ({
  api: {
    getOverview: vi.fn(),
    triggerScan: vi.fn(),
  },
}))

describe('CommandCenter investigation status and unreachable callout', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('shows "Investigating N of M advisories..." and NO unreachable claim while findings are pending/DETECTED', async () => {
    const mockPendingOverview: Overview = {
      advisories_detected: 12,
      reachable: 0,
      prs_opened: 0,
      ci_passing: 0,
      pending: 12,
      investigated: 0,
      repository: {
        id: 1,
        owner: 'Rebira678',
        name: 'Smart-Learning-Habit-Coach',
        autonomy_level: 'observe',
        last_scan_at: '2026-11-28T10:00:00Z',
        created_at: '2026-11-28T10:00:00Z',
        updated_at: '2026-11-28T10:00:00Z',
      },
      last_scan: {
        id: 1,
        repo_id: 1,
        started_at: '2026-11-28T10:00:00Z',
        finished_at: null,
        advisories_found: 12,
        status: 'running',
      },
    }

    vi.mocked(api.getOverview).mockResolvedValue(mockPendingOverview)

    render(<CommandCenter />)

    // Wait for the overview to load
    await waitFor(() => {
      expect(screen.getByText(/Investigating/)).toBeInTheDocument()
    })

    // Assert exact message text contains "Investigating 0 of 12 advisories..."
    const callout = screen.getByText((_, element) => {
      return element?.tagName.toLowerCase() === 'p' && /Investigating\s+0\s+of\s+12\s+advisories/i.test(element.textContent || '')
    })
    expect(callout).toBeInTheDocument()

    // Assert NO "unreachable" claim is made while pending > 0
    expect(screen.queryByText(/unreachable in your code/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/Sealer filtered the noise/i)).not.toBeInTheDocument()
  })

  it('shows "X of Y are unreachable in your code" sentence ONLY when pending = 0', async () => {
    const mockCompletedOverview: Overview = {
      advisories_detected: 12,
      reachable: 2,
      prs_opened: 1,
      ci_passing: 1,
      pending: 0,
      investigated: 12,
      repository: {
        id: 1,
        owner: 'Rebira678',
        name: 'Smart-Learning-Habit-Coach',
        autonomy_level: 'auto-act',
        last_scan_at: '2026-11-28T10:05:00Z',
        created_at: '2026-11-28T10:00:00Z',
        updated_at: '2026-11-28T10:05:00Z',
      },
      last_scan: {
        id: 1,
        repo_id: 1,
        started_at: '2026-11-28T10:00:00Z',
        finished_at: '2026-11-28T10:05:00Z',
        advisories_found: 12,
        status: 'completed',
      },
    }

    vi.mocked(api.getOverview).mockResolvedValue(mockCompletedOverview)

    render(<CommandCenter />)

    // Wait for the overview to load
    await waitFor(() => {
      expect(screen.getByText(/unreachable in your code/i)).toBeInTheDocument()
    })

    // Assert the unreachable reduction claim is shown
    expect(screen.getByText(/10 of 12/i)).toBeInTheDocument()
    expect(screen.getByText(/advisories are unreachable in your code — Sealer filtered the noise\./i)).toBeInTheDocument()
    expect(screen.getByText(/2 need attention/i)).toBeInTheDocument()

    // Assert "Investigating" is NOT shown
    expect(screen.queryByText(/Investigating/i)).not.toBeInTheDocument()
  })
})
