import React from 'react'

interface BadgeProps {
  children: React.ReactNode
  variant?: 'default' | 'secondary' | 'destructive' | 'outline'
  className?: string
}

export function Badge({ children, variant = 'default', className = '' }: BadgeProps) {
  const variants = {
    default: 'bg-gray-900 text-white',
    secondary: 'bg-gray-100 text-gray-700',
    destructive: 'bg-rose-50 text-rose-700 border border-rose-200',
    outline: 'border border-gray-300 bg-transparent text-gray-700',
  }
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-medium ${variants[variant]} ${className}`}>
      {children}
    </span>
  )
}

type Priority = 'P0' | 'P1' | 'P2' | 'P3'

export function PriorityBadge({ priority }: { priority: Priority }) {
  const styles: Record<Priority, string> = {
    P0: 'bg-rose-50 text-rose-700 border border-rose-200',
    P1: 'bg-amber-50 text-amber-800 border border-amber-200',
    P2: 'bg-gray-100 text-gray-700 border border-gray-200',
    P3: 'bg-gray-50 text-gray-600 border border-gray-200',
  }
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-semibold ${styles[priority]}`}>
      {priority}
    </span>
  )
}

type State = string

export function StateBadge({ state }: { state: State }) {
  const styles: Record<string, string> = {
    DETECTED: 'bg-gray-100 text-gray-700 border border-gray-200',
    INVESTIGATED: 'bg-gray-100 text-gray-800 border border-gray-300 font-medium',
    PROPOSED: 'bg-amber-50 text-amber-800 border border-amber-200',
    APPROVED: 'bg-emerald-50 text-emerald-700 border border-emerald-200',
    PR_OPENED: 'bg-emerald-50 text-emerald-700 border border-emerald-200',
    VERIFIED: 'bg-emerald-50 text-emerald-800 border border-emerald-300 font-semibold',
    DISMISSED: 'bg-gray-50 text-gray-500 border border-gray-200',
    REVERTED: 'bg-gray-100 text-gray-600 border border-gray-200',
    NEEDS_REVIEW: 'bg-amber-50 text-amber-800 border border-amber-200',
    FAILED: 'bg-rose-50 text-rose-700 border border-rose-200',
  }
  const style = styles[state] || 'bg-gray-100 text-gray-700 border border-gray-200'
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs ${style}`}>
      {state.replace('_', ' ')}
    </span>
  )
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || '').toUpperCase()
  const styles: Record<string, string> = {
    CRITICAL: 'bg-rose-50 text-rose-700 border border-rose-200 font-semibold',
    HIGH: 'bg-rose-50/70 text-rose-700 border border-rose-200',
    MODERATE: 'bg-gray-100 text-gray-700 border border-gray-200',
    MEDIUM: 'bg-gray-100 text-gray-700 border border-gray-200',
    LOW: 'bg-gray-50 text-gray-600 border border-gray-200',
  }
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-medium uppercase tracking-wider ${styles[s] || 'bg-gray-100 text-gray-700 border border-gray-200'}`}>
      {severity || 'Unknown'}
    </span>
  )
}
