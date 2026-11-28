export type FindingState = 'DETECTED' | 'INVESTIGATED' | 'PROPOSED' | 'APPROVED' | 'PR_OPENED' | 'VERIFIED' | 'DISMISSED' | 'REVERTED' | 'NEEDS_REVIEW' | 'FAILED'
export type Priority = 'P0' | 'P1' | 'P2' | 'P3'
export type AutonomyLevel = 'observe' | 'propose' | 'auto-act'
export type Confidence = 'high' | 'medium' | 'low'
export type UpgradeType = 'patch' | 'minor' | 'major'
export type BreakingRisk = 'low' | 'medium' | 'high'

export interface Repository {
  id: number
  owner: string
  name: string
  autonomy_level: AutonomyLevel
  last_scan_at: string | null
  created_at: string
  updated_at: string
}

export interface Finding {
  id: number
  repo_id: number
  scan_id: number
  advisory_id: string
  package: string
  current_version: string
  fix_version: string
  severity: string
  summary: string
  state: FindingState
  priority: Priority
  reachable: boolean | null
  confidence: Confidence | ''
  verdict_json: string | null
  pr_url: string | null
  pr_number: number | null
  branch_name: string | null
  ci_status: string | null
  created_at: string
  updated_at: string
}

export interface Evidence {
  file: string
  line: number
  snippet: string
}

export interface Verdict {
  reachable: boolean
  confidence: Confidence
  evidence: Evidence[]
  priority: Priority
  fix_version: string
  upgrade_type: UpgradeType
  breaking_risk: BreakingRisk
  reasoning: string
}

export interface AuditEvent {
  id: number
  finding_id: number | null
  scan_id: number | null
  type: string
  payload_json: string
  created_at: string
}

export interface Overview {
  advisories_detected: number
  reachable: number
  prs_opened: number
  ci_passing: number
  pending: number
  investigated: number
  repository: Repository | null
  last_scan: Scan | null
}

export interface Scan {
  id: number
  repo_id: number
  started_at: string
  finished_at: string | null
  advisories_found: number
  status: string
  error_message?: string
}
