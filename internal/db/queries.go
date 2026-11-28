package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/rebira/sealer/internal/models"
)

// UpsertRepository creates or updates a repository record.
func (db *DB) UpsertRepository(ctx context.Context, owner, name string, autonomy models.AutonomyLevel) (*models.Repository, error) {
	_, err := db.ExecContext(ctx, `
		INSERT INTO repositories (owner, name, autonomy_level)
		VALUES (?, ?, ?)
		ON CONFLICT(owner, name) DO UPDATE SET
			updated_at = CURRENT_TIMESTAMP
	`, owner, name, autonomy)
	if err != nil {
		return nil, fmt.Errorf("upsert repository: %w", err)
	}
	return db.GetRepository(ctx, owner, name)
}

// GetRepository retrieves a repository by owner and name.
func (db *DB) GetRepository(ctx context.Context, owner, name string) (*models.Repository, error) {
	r := &models.Repository{}
	err := db.QueryRowContext(ctx, `
		SELECT id, owner, name, autonomy_level, last_scan_at, created_at, updated_at
		FROM repositories WHERE owner = ? AND name = ?
	`, owner, name).Scan(&r.ID, &r.Owner, &r.Name, &r.AutonomyLevel, &r.LastScanAt, &r.CreatedAt, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get repository: %w", err)
	}
	return r, nil
}

// GetRepositoryByID retrieves a repository by ID.
func (db *DB) GetRepositoryByID(ctx context.Context, id int64) (*models.Repository, error) {
	r := &models.Repository{}
	err := db.QueryRowContext(ctx, `
		SELECT id, owner, name, autonomy_level, last_scan_at, created_at, updated_at
		FROM repositories WHERE id = ?
	`, id).Scan(&r.ID, &r.Owner, &r.Name, &r.AutonomyLevel, &r.LastScanAt, &r.CreatedAt, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get repository by id: %w", err)
	}
	return r, nil
}

// UpdateAutonomyLevel sets the autonomy level for a repository.
func (db *DB) UpdateAutonomyLevel(ctx context.Context, repoID int64, level models.AutonomyLevel) error {
	_, err := db.ExecContext(ctx, `
		UPDATE repositories SET autonomy_level = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
	`, level, repoID)
	if err != nil {
		return fmt.Errorf("update autonomy level: %w", err)
	}
	return nil
}

// CreateScan creates a new scan record.
func (db *DB) CreateScan(ctx context.Context, repoID int64) (*models.Scan, error) {
	result, err := db.ExecContext(ctx, `
		INSERT INTO scans (repo_id, status) VALUES (?, 'running')
	`, repoID)
	if err != nil {
		return nil, fmt.Errorf("create scan: %w", err)
	}
	id, _ := result.LastInsertId()
	return db.GetScan(ctx, id)
}

// GetScan retrieves a scan by ID.
func (db *DB) GetScan(ctx context.Context, id int64) (*models.Scan, error) {
	s := &models.Scan{}
	err := db.QueryRowContext(ctx, `
		SELECT id, repo_id, started_at, finished_at, advisories_found, status, COALESCE(error_message, '')
		FROM scans WHERE id = ?
	`, id).Scan(&s.ID, &s.RepoID, &s.StartedAt, &s.FinishedAt, &s.AdvisoriesFound, &s.Status, &s.ErrorMessage)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get scan: %w", err)
	}
	return s, nil
}

// FinishScan marks a scan as completed.
func (db *DB) FinishScan(ctx context.Context, scanID int64, advisoriesFound int, status string, errMsg string) error {
	now := time.Now()
	_, err := db.ExecContext(ctx, `
		UPDATE scans SET finished_at = ?, advisories_found = ?, status = ?, error_message = ? WHERE id = ?
	`, now, advisoriesFound, status, errMsg, scanID)
	if err != nil {
		return fmt.Errorf("finish scan: %w", err)
	}
	return nil
}

// UpdateRepoLastScan updates the last_scan_at for a repository.
func (db *DB) UpdateRepoLastScan(ctx context.Context, repoID int64) error {
	now := time.Now()
	_, err := db.ExecContext(ctx, `
		UPDATE repositories SET last_scan_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
	`, now, repoID)
	return err
}

// UpsertFinding creates or updates a finding. Uses the unique key (repo_id, advisory_id, package, current_version)
// for idempotency. If a finding already exists, it updates only if the state hasn't progressed beyond DETECTED.
func (db *DB) UpsertFinding(ctx context.Context, f *models.Finding) (*models.Finding, error) {
	stored, _, err := db.UpsertFindingWithStatus(ctx, f)
	return stored, err
}

// UpsertFindingWithStatus creates or updates a finding and reports whether a new finding row was inserted.
func (db *DB) UpsertFindingWithStatus(ctx context.Context, f *models.Finding) (*models.Finding, bool, error) {
	// Check for existing finding
	var existingID int64
	var existingState models.State
	err := db.QueryRowContext(ctx, `
		SELECT id, state FROM findings
		WHERE repo_id = ? AND advisory_id = ? AND package = ? AND current_version = ?
	`, f.RepoID, f.AdvisoryID, f.Package, f.CurrentVersion).Scan(&existingID, &existingState)

	if err == nil {
		// Found existing — only update metadata if still in DETECTED state
		if existingState == models.StateDetected {
			_, err = db.ExecContext(ctx, `
				UPDATE findings SET
					scan_id = ?, fix_version = ?, severity = ?, summary = ?,
					updated_at = CURRENT_TIMESTAMP
				WHERE id = ?
			`, f.ScanID, f.FixVersion, f.Severity, f.Summary, existingID)
			if err != nil {
				return nil, false, fmt.Errorf("update existing finding: %w", err)
			}
		}
		stored, getErr := db.GetFinding(ctx, existingID)
		return stored, false, getErr
	}

	if err != sql.ErrNoRows {
		return nil, false, fmt.Errorf("check existing finding: %w", err)
	}

	// Insert new finding
	result, err := db.ExecContext(ctx, `
		INSERT INTO findings (repo_id, scan_id, advisory_id, package, current_version, fix_version, severity, summary, state, priority)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'DETECTED', 'P3')
	`, f.RepoID, f.ScanID, f.AdvisoryID, f.Package, f.CurrentVersion, f.FixVersion, f.Severity, f.Summary)
	if err != nil {
		return nil, false, fmt.Errorf("insert finding: %w", err)
	}
	id, _ := result.LastInsertId()
	stored, getErr := db.GetFinding(ctx, id)
	return stored, true, getErr
}

// GetFinding retrieves a single finding by ID.
func (db *DB) GetFinding(ctx context.Context, id int64) (*models.Finding, error) {
	f := &models.Finding{}
	err := db.QueryRowContext(ctx, `
		SELECT id, repo_id, scan_id, advisory_id, package, current_version, fix_version,
			severity, summary, state, priority, reachable, confidence, verdict_json,
			COALESCE(model, ''), COALESCE(failure_reason, ''),
			pr_url, pr_number, branch_name, ci_status, created_at, updated_at
		FROM findings WHERE id = ?
	`, id).Scan(
		&f.ID, &f.RepoID, &f.ScanID, &f.AdvisoryID, &f.Package, &f.CurrentVersion, &f.FixVersion,
		&f.Severity, &f.Summary, &f.State, &f.Priority, &f.Reachable, &f.Confidence, &f.VerdictJSON,
		&f.Model, &f.FailureReason,
		&f.PRURL, &f.PRNumber, &f.BranchName, &f.CIStatus, &f.CreatedAt, &f.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get finding: %w", err)
	}
	return f, nil
}

// ListFindings returns all findings for a repo, ordered by priority.
func (db *DB) ListFindings(ctx context.Context, repoID int64) ([]*models.Finding, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT id, repo_id, scan_id, advisory_id, package, current_version, fix_version,
			severity, summary, state, priority, reachable, confidence, verdict_json,
			COALESCE(model, ''), COALESCE(failure_reason, ''),
			pr_url, pr_number, branch_name, ci_status, created_at, updated_at
		FROM findings WHERE repo_id = ?
		ORDER BY
			CASE priority WHEN 'P0' THEN 0 WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 END,
			id ASC
	`, repoID)
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	defer rows.Close()

	var findings []*models.Finding
	for rows.Next() {
		f := &models.Finding{}
		if err := rows.Scan(
			&f.ID, &f.RepoID, &f.ScanID, &f.AdvisoryID, &f.Package, &f.CurrentVersion, &f.FixVersion,
			&f.Severity, &f.Summary, &f.State, &f.Priority, &f.Reachable, &f.Confidence, &f.VerdictJSON,
			&f.Model, &f.FailureReason,
			&f.PRURL, &f.PRNumber, &f.BranchName, &f.CIStatus, &f.CreatedAt, &f.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan finding row: %w", err)
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

// TransitionFinding moves a finding to a new state with legal-transition enforcement.
func (db *DB) TransitionFinding(ctx context.Context, findingID int64, newState models.State) error {
	return db.TransitionFindingWithReason(ctx, findingID, newState, "")
}

// TransitionFindingWithReason moves a finding to a new state and sets the failure reason.
func (db *DB) TransitionFindingWithReason(ctx context.Context, findingID int64, newState models.State, reason string) error {
	f, err := db.GetFinding(ctx, findingID)
	if err != nil {
		return fmt.Errorf("get finding for transition: %w", err)
	}
	if f == nil {
		return fmt.Errorf("finding %d not found", findingID)
	}

	if _, err := models.Transition(f.State, newState); err != nil {
		return err
	}

	_, err = db.ExecContext(ctx, `
		UPDATE findings SET state = ?, failure_reason = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
	`, newState, reason, findingID)
	if err != nil {
		return fmt.Errorf("update finding state: %w", err)
	}
	return nil
}

// UpdateFindingVerdict stores the investigation result with state validation.
func (db *DB) UpdateFindingVerdict(ctx context.Context, findingID int64, verdict *models.Verdict) error {
	f, err := db.GetFinding(ctx, findingID)
	if err != nil {
		return fmt.Errorf("get finding for verdict: %w", err)
	}
	if f == nil {
		return fmt.Errorf("finding %d not found", findingID)
	}
	// State machine safety: only DETECTED, INVESTIGATED, or retried NEEDS_REVIEW findings may receive verdicts
	if f.State != models.StateDetected && f.State != models.StateInvestigated && f.State != models.StateNeedsReview {
		return fmt.Errorf("cannot write verdict to finding in state %s: state machine violation", f.State)
	}

	verdictBytes, err := json.Marshal(verdict)
	if err != nil {
		return fmt.Errorf("marshal verdict: %w", err)
	}
	verdictJSON := string(verdictBytes)

	_, err = db.ExecContext(ctx, `
		UPDATE findings SET
			reachable = ?, confidence = ?, priority = ?, fix_version = ?,
			verdict_json = ?, model = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, verdict.Reachable, verdict.Confidence, verdict.Priority, verdict.FixVersion,
		verdictJSON, verdict.Model, findingID)
	if err != nil {
		return fmt.Errorf("update finding verdict: %w", err)
	}
	return nil
}

// UpdateFindingPR stores the PR details on a finding.
func (db *DB) UpdateFindingPR(ctx context.Context, findingID int64, prURL string, prNumber int, branchName string) error {
	_, err := db.ExecContext(ctx, `
		UPDATE findings SET pr_url = ?, pr_number = ?, branch_name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
	`, prURL, prNumber, branchName, findingID)
	if err != nil {
		return fmt.Errorf("update finding PR: %w", err)
	}
	return nil
}

// ClearFindingPR clears PR details from a finding on reset.
func (db *DB) ClearFindingPR(ctx context.Context, findingID int64) error {
	_, err := db.ExecContext(ctx, `
		UPDATE findings SET pr_url = NULL, pr_number = NULL, branch_name = NULL,
			ci_status = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?
	`, findingID)
	if err != nil {
		return fmt.Errorf("clear finding PR: %w", err)
	}
	return nil
}

// ResetFindingDetails clears verdict and PR fields when resetting a finding to DETECTED.
func (db *DB) ResetFindingDetails(ctx context.Context, findingID int64) error {
	_, err := db.ExecContext(ctx, `
		UPDATE findings SET 
			priority = 'P3', reachable = NULL, confidence = '',
			verdict_json = NULL, pr_url = NULL, pr_number = NULL,
			branch_name = NULL, ci_status = NULL, failure_reason = '',
			updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, findingID)
	if err != nil {
		return fmt.Errorf("reset finding details: %w", err)
	}
	return nil
}

// UpdateFindingCIStatus stores the CI status on a finding.
func (db *DB) UpdateFindingCIStatus(ctx context.Context, findingID int64, status models.CIStatus) error {
	_, err := db.ExecContext(ctx, `
		UPDATE findings SET ci_status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
	`, status, findingID)
	if err != nil {
		return fmt.Errorf("update finding CI status: %w", err)
	}
	return nil
}

// GetOverview returns funnel statistics for the Command Center.
func (db *DB) GetOverview(ctx context.Context, repoID int64) (*models.Overview, error) {
	o := &models.Overview{}

	// Total advisories detected (funnel integrity: does not change when PR is reverted)
	db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM findings WHERE repo_id = ? AND state != 'DISMISSED'
	`, repoID).Scan(&o.AdvisoriesDetected)

	// Reachable (funnel integrity: does not change when PR is reverted)
	db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM findings WHERE repo_id = ? AND reachable = 1 AND state != 'DISMISSED'
	`, repoID).Scan(&o.Reachable)

	// PRs opened (active PRs for reachable findings: excludes dismissed/reverted/staged)
	db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM findings WHERE repo_id = ? AND reachable = 1 AND pr_url IS NOT NULL AND pr_url != '' AND state IN ('PR_OPENED', 'VERIFIED')
	`, repoID).Scan(&o.PRsOpened)

	// CI passing (active verified fixes for reachable PRs: excludes dismissed/reverted/staged)
	db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM findings WHERE repo_id = ? AND reachable = 1 AND pr_url IS NOT NULL AND pr_url != '' AND ci_status = 'passed' AND state IN ('PR_OPENED', 'VERIFIED')
	`, repoID).Scan(&o.CIPassing)

	// Pending findings (state = 'DETECTED' or reachable IS NULL)
	db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM findings WHERE repo_id = ? AND (state = 'DETECTED' OR reachable IS NULL) AND state != 'DISMISSED'
	`, repoID).Scan(&o.Pending)

	// Investigated findings (state != 'DETECTED' and reachable IS NOT NULL and state != 'DISMISSED')
	db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM findings WHERE repo_id = ? AND state != 'DETECTED' AND reachable IS NOT NULL AND state != 'DISMISSED'
	`, repoID).Scan(&o.Investigated)

	repo, err := db.GetRepositoryByID(ctx, repoID)
	if err != nil {
		return nil, err
	}
	o.Repository = repo

	// Latest scan
	s := &models.Scan{}
	err = db.QueryRowContext(ctx, `
		SELECT id, repo_id, started_at, finished_at, advisories_found, status, COALESCE(error_message, '')
		FROM scans WHERE repo_id = ? ORDER BY started_at DESC LIMIT 1
	`, repoID).Scan(&s.ID, &s.RepoID, &s.StartedAt, &s.FinishedAt, &s.AdvisoriesFound, &s.Status, &s.ErrorMessage)
	if err == nil {
		o.LastScan = s
	}

	return o, nil
}

// InsertLLMCall records an LLM request in the llm_calls table.
func (db *DB) InsertLLMCall(ctx context.Context, scanID, findingID *int64, step int, model, status string) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO llm_calls (scan_id, finding_id, step, model, status)
		VALUES (?, ?, ?, ?, ?)
	`, scanID, findingID, step, model, status)
	if err != nil {
		return fmt.Errorf("insert llm call: %w", err)
	}
	return nil
}

// CountPendingFindings returns the count of findings in DETECTED state.
func (db *DB) CountPendingFindings(ctx context.Context, repoID int64) (int, error) {
	var count int
	err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM findings WHERE repo_id = ? AND state = 'DETECTED'
	`, repoID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count pending findings: %w", err)
	}
	return count, nil
}

// RecomputePriorities updates priority for all findings in the database using the deterministic rubric.
// This prevents stale priorities on old rows or across server restarts.
func (db *DB) RecomputePriorities(ctx context.Context) error {
	rows, err := db.QueryContext(ctx, "SELECT id, severity, reachable, confidence FROM findings WHERE reachable IS NOT NULL")
	if err != nil {
		return fmt.Errorf("query findings for priority recompute: %w", err)
	}
	defer rows.Close()

	type update struct {
		id       int64
		priority models.Priority
	}
	var updates []update

	for rows.Next() {
		var id int64
		var sev string
		var reachable bool
		var conf string
		if err := rows.Scan(&id, &sev, &reachable, &conf); err != nil {
			return fmt.Errorf("scan finding priority: %w", err)
		}
		prio := models.ComputePriority(sev, reachable, models.Confidence(conf))
		updates = append(updates, update{id, prio})
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate findings for priority recompute: %w", err)
	}

	for _, u := range updates {
		_, err := db.ExecContext(ctx, "UPDATE findings SET priority = ? WHERE id = ?", u.priority, u.id)
		if err != nil {
			return fmt.Errorf("update finding %d priority: %w", u.id, err)
		}
	}
	return nil
}
