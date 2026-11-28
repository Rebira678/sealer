// Package models defines the core domain types used throughout Sealer:
// Repository, Scan, Finding, AuditEvent, Notification, and related enums.
package models

import (
	"strings"
	"time"
)

// AutonomyLevel defines how much freedom the agent has.
type AutonomyLevel string

const (
	AutonomyObserve AutonomyLevel = "observe"
	AutonomyPropose AutonomyLevel = "propose"
	AutonomyAutoAct AutonomyLevel = "auto-act"
)

// Priority represents the urgency of a finding.
type Priority string

const (
	PriorityP0 Priority = "P0"
	PriorityP1 Priority = "P1"
	PriorityP2 Priority = "P2"
	PriorityP3 Priority = "P3"
)

// ComputePriority computes the deterministic priority based on OSV severity, reachability, and confidence:
// - Not reachable: always P3
// - Reachable:
//   - CRITICAL severity: P0
//   - HIGH severity with high or medium confidence: P0
//   - HIGH severity with low confidence: P1
//   - MODERATE / MEDIUM severity with high or medium confidence: P1
//   - MODERATE / MEDIUM severity with low confidence: P2
//   - LOW severity with high or medium confidence: P2
//   - LOW severity with low confidence: P3
//   - Unknown severity: P1 (high confidence) or P2
func ComputePriority(severity string, reachable bool, confidence Confidence) Priority {
	if !reachable {
		return PriorityP3
	}

	normSev := strings.ToUpper(strings.TrimSpace(severity))
	normConf := strings.ToLower(strings.TrimSpace(string(confidence)))

	switch normSev {
	case "CRITICAL":
		return PriorityP0
	case "HIGH":
		if normConf == "low" {
			return PriorityP1
		}
		return PriorityP0
	case "MODERATE", "MEDIUM":
		if normConf == "low" {
			return PriorityP2
		}
		return PriorityP1
	case "LOW":
		if normConf == "low" {
			return PriorityP3
		}
		return PriorityP2
	default:
		if normConf == "high" {
			return PriorityP1
		}
		return PriorityP2
	}
}

// Confidence represents how sure the agent is about a verdict.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// UpgradeType classifies a version bump.
type UpgradeType string

const (
	UpgradePatch UpgradeType = "patch"
	UpgradeMinor UpgradeType = "minor"
	UpgradeMajor UpgradeType = "major"
)

// BreakingRisk indicates how likely an upgrade is to break things.
type BreakingRisk string

const (
	BreakingRiskLow    BreakingRisk = "low"
	BreakingRiskMedium BreakingRisk = "medium"
	BreakingRiskHigh   BreakingRisk = "high"
)

// CIStatus represents the CI verification status of a PR.
type CIStatus string

const (
	CIStatusPending CIStatus = "pending"
	CIStatusPassed  CIStatus = "passed"
	CIStatusFailed  CIStatus = "failed"
)

// Repository represents a monitored GitHub repository.
type Repository struct {
	ID            int64         `json:"id"`
	Owner         string        `json:"owner"`
	Name          string        `json:"name"`
	AutonomyLevel AutonomyLevel `json:"autonomy_level"`
	LastScanAt    *time.Time    `json:"last_scan_at"`
	CreatedAt     time.Time     `json:"created_at"`
	UpdatedAt     time.Time     `json:"updated_at"`
}

// Scan represents a single vulnerability scan run against a repository.
type Scan struct {
	ID              int64      `json:"id"`
	RepoID          int64      `json:"repo_id"`
	StartedAt       time.Time  `json:"started_at"`
	FinishedAt      *time.Time `json:"finished_at"`
	AdvisoriesFound int        `json:"advisories_found"`
	Status          string     `json:"status"`
	ErrorMessage    string     `json:"error_message,omitempty"`
}

// Evidence represents a code location cited by the agent.
type Evidence struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Snippet string `json:"snippet"`
}

// Verdict is the structured output from the reachability investigation.
type Verdict struct {
	Model        string       `json:"model,omitempty"`
	Reachable    bool         `json:"reachable"`
	NeedsReview  bool         `json:"needs_review,omitempty"`
	Confidence   Confidence   `json:"confidence"`
	Evidence     []Evidence   `json:"evidence"`
	Priority     Priority     `json:"priority"`
	FixVersion   string       `json:"fix_version"`
	UpgradeType  UpgradeType  `json:"upgrade_type"`
	BreakingRisk BreakingRisk `json:"breaking_risk"`
	Reasoning    string       `json:"reasoning"`
}

// Finding represents a single vulnerability discovered during a scan.
type Finding struct {
	ID             int64      `json:"id"`
	RepoID         int64      `json:"repo_id"`
	ScanID         int64      `json:"scan_id"`
	AdvisoryID     string     `json:"advisory_id"`
	Package        string     `json:"package"`
	CurrentVersion string     `json:"current_version"`
	FixVersion     string     `json:"fix_version"`
	Severity       string     `json:"severity"`
	Summary        string     `json:"summary"`
	State          State      `json:"state"`
	Priority       Priority   `json:"priority"`
	Reachable      *bool      `json:"reachable"`
	Confidence     Confidence `json:"confidence"`
	VerdictJSON    *string    `json:"verdict_json"`
	Model          string     `json:"model,omitempty"`
	FailureReason  string     `json:"failure_reason,omitempty"`
	PRURL          *string    `json:"pr_url"`
	PRNumber       *int       `json:"pr_number"`
	BranchName     *string    `json:"branch_name"`
	CIStatus       *CIStatus  `json:"ci_status"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// AuditEvent records an auditable action taken by the system.
type AuditEvent struct {
	ID          int64     `json:"id"`
	FindingID   *int64    `json:"finding_id"`
	ScanID      *int64    `json:"scan_id"`
	EventType   string    `json:"type"`
	PayloadJSON string    `json:"payload_json"`
	CreatedAt   time.Time `json:"created_at"`
}

// Notification tracks outbound notifications sent via Discord or email.
type Notification struct {
	ID        int64      `json:"id"`
	FindingID *int64     `json:"finding_id"`
	Channel   string     `json:"channel"`
	Target    string     `json:"target"`
	Status    string     `json:"status"`
	SentAt    *time.Time `json:"sent_at"`
	CreatedAt time.Time  `json:"created_at"`
}

// Overview is the funnel data for the Command Center.
type Overview struct {
	AdvisoriesDetected int         `json:"advisories_detected"`
	Reachable          int         `json:"reachable"`
	PRsOpened          int         `json:"prs_opened"`
	CIPassing          int         `json:"ci_passing"`
	Pending            int         `json:"pending"`
	Investigated       int         `json:"investigated"`
	Repository         *Repository `json:"repository"`
	LastScan           *Scan       `json:"last_scan"`
}
