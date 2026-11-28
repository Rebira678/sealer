import React from 'react'

interface BadgeProps {
  children: React.ReactNode
  variant?: 'default' | 'secondary' | 'destructive' | 'outline'
  className?: string
}

export function Badge({ children, variant = 'default', className = '' }: BadgeProps) {
  const variants = {
    default: 'bg-primary text-primary-foreground',
    secondary: 'bg-secondary text-secondary-foreground',
    destructive: 'bg-red-100 text-red-800',
    outline: 'border border-current bg-transparent',
  }
  return (
    <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold ${variants[variant]} ${className}`}>
      {children}
    </span>
  )
}

type Priority = 'P0' | 'P1' | 'P2' | 'P3'

export function PriorityBadge({ priority }: { priority: Priority }) {
  const styles: Record<Priority, string> = {
    P0: 'bg-red-100 text-red-800 border border-red-200',
    P1: 'bg-orange-100 text-orange-800 border border-orange-200',
    P2: 'bg-amber-100 text-amber-800 border border-amber-200',
    P3: 'bg-gray-100 text-gray-700 border border-gray-200',
  }
  return (
    <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-bold ${styles[priority]}`}>
      {priority}
    </span>
  )
}

type State = string

export function StateBadge({ state }: { state: State }) {
  const styles: Record<string, string> = {
    DETECTED: 'bg-blue-100 text-blue-800',
    INVESTIGATED: 'bg-purple-100 text-purple-800',
    PROPOSED: 'bg-yellow-100 text-yellow-800',
    APPROVED: 'bg-green-100 text-green-800',
    PR_OPENED: 'bg-teal-100 text-teal-800',
    VERIFIED: 'bg-green-200 text-green-900',
    DISMISSED: 'bg-gray-100 text-gray-500',
    REVERTED: 'bg-gray-200 text-gray-600',
    NEEDS_REVIEW: 'bg-orange-100 text-orange-800',
    FAILED: 'bg-red-100 text-red-700',
  }
  const style = styles[state] || 'bg-gray-100 text-gray-700'
  return (
    <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ${style}`}>
      {state.replace('_', ' ')}
    </span>
  )
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || '').toUpperCase()
  const styles: Record<string, string> = {
    CRITICAL: 'bg-red-200 text-red-900 border border-red-300',
    HIGH: 'bg-orange-100 text-orange-800',
    MODERATE: 'bg-amber-100 text-amber-800',
    MEDIUM: 'bg-amber-100 text-amber-800',
    LOW: 'bg-gray-100 text-gray-700',
  }
  return (
    <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ${styles[s] || 'bg-gray-100 text-gray-700'}`}>
      {severity || 'Unknown'}
    </span>
  )
}
