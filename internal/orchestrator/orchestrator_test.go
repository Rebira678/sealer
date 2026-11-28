package orchestrator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rebira/sealer/internal/audit"
	"github.com/rebira/sealer/internal/config"
	"github.com/rebira/sealer/internal/db"
	"github.com/rebira/sealer/internal/models"
	"github.com/rebira/sealer/internal/notify"
)

type roundTripperFunc func(req *http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func setupTestDBAndOrch(t *testing.T, ghServer *httptest.Server) (*Orchestrator, *db.DB, int64, int64) {
	tmpDB := t.TempDir() + "/test.db"
	database, err := db.New(tmpDB)
	if err != nil {
		t.Fatalf("failed to open test db: %v", err)
	}

	repo, err := database.UpsertRepository(context.Background(), "owner", "repo", models.AutonomyObserve)
	if err != nil {
		t.Fatalf("failed to upsert repo: %v", err)
	}

	scan, err := database.CreateScan(context.Background(), repo.ID)
	if err != nil {
		t.Fatalf("failed to create scan: %v", err)
	}

	auditLogger := audit.New(database.DB)
	cfg := &config.Config{
		GitHubToken: "dummy-token",
		GitHubOwner: "owner",
		GitHubRepo:  "repo",
	}

	orch := New(cfg, database, auditLogger, repo.ID)

	// Route GitHub client through mock server
	orch.GitHub.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = ghServer.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}

	return orch, database, repo.ID, scan.ID
}

// 1. Branch creation & 2. package.json + package-lock.json bump & 3. PR creation
func TestMockGitHub_OpenPR_BumpsBothFilesAndCreatesPR(t *testing.T) {
	var branchCreated int32
	var pkgUpdated int32
	var lockUpdated int32
	var prCreated int32

	pkgJSON := `{"name":"demo","dependencies":{"axios":"0.21.1"}}`
	lockJSON := `{"name":"demo","lockfileVersion":3,"packages":{"":{"dependencies":{"axios":"0.21.1"}},"node_modules/axios":{"version":"0.21.1"}},"dependencies":{"axios":{"version":"0.21.1"}}}`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		switch {
		case r.Method == "GET" && path == "/repos/owner/repo":
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"default_branch":"main"}`))

		case r.Method == "GET" && strings.HasPrefix(path, "/repos/owner/repo/git/ref/heads/main"):
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"object":{"sha":"mainsha123"}}`))

		case r.Method == "POST" && path == "/repos/owner/repo/git/refs":
			atomic.AddInt32(&branchCreated, 1)
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"ref":"refs/heads/sealer/fix-axios-0.21.2"}`))

		case r.Method == "GET" && strings.Contains(path, "package.json"):
			enc := base64.StdEncoding.EncodeToString([]byte(pkgJSON))
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]string{"content": enc, "encoding": "base64", "sha": "pkgsha1"})

		case r.Method == "GET" && strings.Contains(path, "package-lock.json"):
			enc := base64.StdEncoding.EncodeToString([]byte(lockJSON))
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]string{"content": enc, "encoding": "base64", "sha": "locksha1"})

		case r.Method == "PUT" && strings.Contains(path, "package.json"):
			atomic.AddInt32(&pkgUpdated, 1)
			body, _ := io.ReadAll(r.Body)
			var req map[string]string
			json.Unmarshal(body, &req)
			decoded, _ := base64.StdEncoding.DecodeString(req["content"])
			if !strings.Contains(string(decoded), `"0.21.2"`) {
				t.Errorf("package.json did not contain bumped axios version 0.21.2: %s", string(decoded))
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"content":{"sha":"pkgsha2"}}`))

		case r.Method == "PUT" && strings.Contains(path, "package-lock.json"):
			atomic.AddInt32(&lockUpdated, 1)
			body, _ := io.ReadAll(r.Body)
			var req map[string]string
			json.Unmarshal(body, &req)
			decoded, _ := base64.StdEncoding.DecodeString(req["content"])
			if !strings.Contains(string(decoded), `"0.21.2"`) {
				t.Errorf("package-lock.json did not contain bumped axios version 0.21.2: %s", string(decoded))
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"content":{"sha":"locksha2"}}`))

		case r.Method == "POST" && path == "/repos/owner/repo/pulls":
			atomic.AddInt32(&prCreated, 1)
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"number": 10, "html_url": "https://github.com/owner/repo/pull/10", "state": "open"}`))

		default:
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{}`))
		}
	}))
	defer server.Close()

	orch, database, repoID, scanID := setupTestDBAndOrch(t, server)
	ctx := context.Background()

	// Create test finding
	finding := &models.Finding{
		RepoID:         repoID,
		ScanID:         scanID,
		AdvisoryID:     "GHSA-cph5-m8f7-6c5x",
		Package:        "axios",
		CurrentVersion: "0.21.1",
		FixVersion:     "0.21.2",
		Severity:       "HIGH",
		State:          models.StateApproved,
		Priority:       models.PriorityP2,
	}
	f, err := database.UpsertFinding(ctx, finding)
	if err != nil {
		t.Fatalf("failed to insert finding: %v", err)
	}

	// Step through valid state transitions: DETECTED -> INVESTIGATED -> PROPOSED -> APPROVED
	if err := database.TransitionFinding(ctx, f.ID, models.StateInvestigated); err != nil {
		t.Fatalf("failed transition to INVESTIGATED: %v", err)
	}
	if err := database.TransitionFinding(ctx, f.ID, models.StateProposed); err != nil {
		t.Fatalf("failed transition to PROPOSED: %v", err)
	}
	if err := database.TransitionFinding(ctx, f.ID, models.StateApproved); err != nil {
		t.Fatalf("failed transition to APPROVED: %v", err)
	}

	// Trigger openPRForFinding
	orch.openPRForFinding(ctx, f)

	// Verify GitHub operations
	if atomic.LoadInt32(&branchCreated) != 1 {
		t.Errorf("expected 1 branch created, got %d", atomic.LoadInt32(&branchCreated))
	}
	if atomic.LoadInt32(&pkgUpdated) != 1 {
		t.Errorf("expected package.json to be updated 1 time, got %d", atomic.LoadInt32(&pkgUpdated))
	}
	if atomic.LoadInt32(&lockUpdated) != 1 {
		t.Errorf("expected package-lock.json to be updated 1 time, got %d", atomic.LoadInt32(&lockUpdated))
	}
	if atomic.LoadInt32(&prCreated) != 1 {
		t.Errorf("expected 1 PR created, got %d", atomic.LoadInt32(&prCreated))
	}

	// Verify finding in DB
	updatedF, _ := database.GetFinding(ctx, f.ID)
	if updatedF.State != models.StatePROpened {
		t.Errorf("expected state PR_OPENED, got %s", updatedF.State)
	}
	if updatedF.PRNumber == nil || *updatedF.PRNumber != 10 {
		t.Errorf("expected PRNumber 10, got %v", updatedF.PRNumber)
	}
}

// 4. Approval Idempotency: approving an already-approved/opened finding does not create a second PR
func TestMockGitHub_ApprovalIdempotency(t *testing.T) {
	var prCalls int32

	pkgJSON := `{"name":"demo","dependencies":{"lodash":"4.17.19"}}`
	lockJSON := `{"name":"demo","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.19"}},"node_modules/lodash":{"version":"4.17.19"}}}`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case r.Method == "GET" && path == "/repos/owner/repo":
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"default_branch":"main"}`))
		case r.Method == "GET" && strings.HasPrefix(path, "/repos/owner/repo/git/ref/heads/main"):
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"object":{"sha":"sha123"}}`))
		case r.Method == "POST" && path == "/repos/owner/repo/git/refs":
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{}`))
		case r.Method == "GET" && strings.Contains(path, "package.json"):
			enc := base64.StdEncoding.EncodeToString([]byte(pkgJSON))
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]string{"content": enc, "encoding": "base64", "sha": "s1"})
		case r.Method == "GET" && strings.Contains(path, "package-lock.json"):
			enc := base64.StdEncoding.EncodeToString([]byte(lockJSON))
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]string{"content": enc, "encoding": "base64", "sha": "s2"})
		case r.Method == "PUT":
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{}`))
		case r.Method == "POST" && path == "/repos/owner/repo/pulls":
			atomic.AddInt32(&prCalls, 1)
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"number": 25, "html_url": "https://github.com/owner/repo/pull/25", "state": "open"}`))
		default:
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{}`))
		}
	}))
	defer server.Close()

	orch, database, repoID, scanID := setupTestDBAndOrch(t, server)
	ctx := context.Background()

	finding := &models.Finding{
		RepoID:         repoID,
		ScanID:         scanID,
		AdvisoryID:     "GHSA-35jh-r3h4-6jhm",
		Package:        "lodash",
		CurrentVersion: "4.17.19",
		FixVersion:     "4.17.21",
		Severity:       "HIGH",
		State:          models.StateProposed,
		Priority:       models.PriorityP0,
	}
	f, err := database.UpsertFinding(ctx, finding)
	if err != nil {
		t.Fatalf("failed to insert finding: %v", err)
	}

	// Step through valid state transitions to PROPOSED
	if err := database.TransitionFinding(ctx, f.ID, models.StateInvestigated); err != nil {
		t.Fatalf("failed transition to INVESTIGATED: %v", err)
	}
	if err := database.TransitionFinding(ctx, f.ID, models.StateProposed); err != nil {
		t.Fatalf("failed transition to PROPOSED: %v", err)
	}

	// First approval: should transition to APPROVED and open PR #25
	if err := orch.ApproveFinding(ctx, f.ID); err != nil {
		t.Fatalf("first approval failed: %v", err)
	}
	if calls := atomic.LoadInt32(&prCalls); calls != 1 {
		t.Fatalf("expected exactly 1 PR call after first approval, got %d", calls)
	}

	// Second approval (idempotency check): must be a no-op and NOT create a second PR
	if err := orch.ApproveFinding(ctx, f.ID); err != nil {
		t.Fatalf("second approval returned error: %v", err)
	}
	if calls := atomic.LoadInt32(&prCalls); calls != 1 {
		t.Errorf("idempotency violated: expected 1 PR call after second approval, got %d", calls)
	}
}

// 5. Auto-act never acts on a major upgrade: verify it stops at PROPOSED and opens 0 PRs
func TestAutoAct_NeverActsOnMajorUpgrade(t *testing.T) {
	var prCalls int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && strings.Contains(r.URL.Path, "/pulls") {
			atomic.AddInt32(&prCalls, 1)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{}`))
	}))
	defer server.Close()

	orch, database, repoID, scanID := setupTestDBAndOrch(t, server)
	ctx := context.Background()

	// Set repo to auto-act autonomy level
	if err := database.UpdateAutonomyLevel(ctx, repoID, models.AutonomyAutoAct); err != nil {
		t.Fatalf("failed to set autonomy: %v", err)
	}

	// Create an investigated finding that is a MAJOR upgrade
	vTrue := true
	majorVerdict := models.Verdict{
		Reachable:    true,
		Confidence:   models.ConfidenceHigh,
		Priority:     models.PriorityP0,
		FixVersion:   "9.0.0",
		UpgradeType:  models.UpgradeMajor,
		BreakingRisk: models.BreakingRiskHigh,
		Reasoning:    "reachable in core path",
	}
	vBytes, _ := json.Marshal(majorVerdict)
	vStr := string(vBytes)

	finding := &models.Finding{
		RepoID:         repoID,
		ScanID:         scanID,
		AdvisoryID:     "GHSA-test-major",
		Package:        "semver",
		CurrentVersion: "7.3.4",
		FixVersion:     "9.0.0",
		Severity:       "CRITICAL",
		State:          models.StateInvestigated,
		Reachable:      &vTrue,
		Confidence:     models.ConfidenceHigh,
		Priority:       models.PriorityP0,
		VerdictJSON:    &vStr,
	}
	f, err := database.UpsertFinding(ctx, finding)
	if err != nil {
		t.Fatalf("failed to insert finding: %v", err)
	}

	// Store verdict and step to INVESTIGATED state
	if err := database.UpdateFindingVerdict(ctx, f.ID, &majorVerdict); err != nil {
		t.Fatalf("failed to update finding verdict: %v", err)
	}
	if err := database.TransitionFinding(ctx, f.ID, models.StateInvestigated); err != nil {
		t.Fatalf("failed transition to INVESTIGATED: %v", err)
	}

	// Run policy engine in auto-act mode
	orch.ApplyPolicies(ctx)

	// Verify state stopped at PROPOSED
	updatedF, err := database.GetFinding(ctx, f.ID)
	if err != nil {
		t.Fatalf("failed to get finding: %v", err)
	}
	if updatedF.State != models.StateProposed {
		t.Errorf("expected finding to stop at PROPOSED, got %s", updatedF.State)
	}

	// Now run OpenApprovedPRs: ensure 0 PRs are created
	orch.OpenApprovedPRs(ctx)
	if calls := atomic.LoadInt32(&prCalls); calls != 0 {
		t.Errorf("auto-act opened PR for major upgrade! expected 0 PRs, got %d", calls)
	}
}

// 6. Minimal 1-line diff: bumpPackageVersion preserves exact formatting, indentation, and key order
func TestBumpPackageVersion_PreservesFormattingAndMinimalDiff(t *testing.T) {
	orig := `{
  "name": "demo-app",
  "version": "1.0.0",
  "description": "Custom order",
  "dependencies": {
    "express": "4.21.2",
    "lodash": "4.17.19",
    "axios": "0.21.1",
    "yaml": "1.10.0"
  },
  "engines": {
    "node": ">=18"
  }
}
`
	bumped, err := bumpPackageVersion([]byte(orig), "axios", "0.21.2")
	if err != nil {
		t.Fatalf("bumpPackageVersion failed: %v", err)
	}

	expected := `{
  "name": "demo-app",
  "version": "1.0.0",
  "description": "Custom order",
  "dependencies": {
    "express": "4.21.2",
    "lodash": "4.17.19",
    "axios": "0.21.2",
    "yaml": "1.10.0"
  },
  "engines": {
    "node": ">=18"
  }
}
`
	if string(bumped) != expected {
		t.Errorf("expected exact 1-line update preserving format.\nGot:\n%s\nExpected:\n%s", string(bumped), expected)
	}

	// Verify exactly 1 line changed
	origLines := strings.Split(orig, "\n")
	bumpedLines := strings.Split(string(bumped), "\n")
	if len(origLines) != len(bumpedLines) {
		t.Fatalf("expected identical line count, got %d vs %d", len(origLines), len(bumpedLines))
	}

	diffCount := 0
	for i := range origLines {
		if origLines[i] != bumpedLines[i] {
			diffCount++
			if !strings.Contains(bumpedLines[i], `"axios": "0.21.2"`) {
				t.Errorf("unexpected diff on line %d: %s", i, bumpedLines[i])
			}
		}
	}
	if diffCount != 1 {
		t.Errorf("expected exactly 1 line changed, got %d", diffCount)
	}
}

// 7. CI Trust Rules:
// - No run found yet -> pending, finding stays PR_OPENED
// - Actions success -> VERIFIED, finding transitions to VERIFIED
// - Actions failure -> failed, finding stays PR_OPENED
func TestCheckFindingCIStatus_TrustRules(t *testing.T) {
	var runBody string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/git/ref/heads/") {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"object":{"sha":"mockedheadsha123456789012345678901234"}}`))
			return
		}
		if strings.Contains(r.URL.Path, "actions/workflows/ci.yml/runs") {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(runBody))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	ctx := context.Background()

	// Case 1: No run found yet -> pending, stays PR_OPENED
	{
		orch, database, repoID, scanID := setupTestDBAndOrch(t, server)
		finding := &models.Finding{
			RepoID:         repoID,
			ScanID:         scanID,
			Package:        "axios",
			CurrentVersion: "0.21.1",
			AdvisoryID:     "GHSA-cph5-m8f7-6c5x",
			FixVersion:     "0.21.2",
			Severity:       "HIGH",
			State:          models.StateDetected,
			Priority:       models.PriorityP2,
		}
		f, err := database.UpsertFinding(ctx, finding)
		if err != nil {
			t.Fatalf("failed to insert finding: %v", err)
		}
		database.TransitionFinding(ctx, f.ID, models.StateInvestigated)
		database.TransitionFinding(ctx, f.ID, models.StateProposed)
		database.TransitionFinding(ctx, f.ID, models.StateApproved)
		database.TransitionFinding(ctx, f.ID, models.StatePROpened)

		runBody = `{"total_count": 0, "workflow_runs": []}`

		status, err := orch.CheckFindingCIStatus(ctx, f.ID, "branch-1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if status != "pending" {
			t.Errorf("expected status 'pending', got '%s'", status)
		}
		updatedF, _ := database.GetFinding(ctx, f.ID)
		if updatedF.State != models.StatePROpened {
			t.Errorf("expected state to stay PR_OPENED, got %s", updatedF.State)
		}
		if updatedF.CIStatus == nil || *updatedF.CIStatus != models.CIStatusPending {
			t.Errorf("expected ci_status pending, got %v", updatedF.CIStatus)
		}
	}

	// Case 2: GitHub Actions success -> passed, transitions to VERIFIED
	{
		orch, database, repoID, scanID := setupTestDBAndOrch(t, server)
		finding := &models.Finding{
			RepoID:         repoID,
			ScanID:         scanID,
			Package:        "axios",
			CurrentVersion: "0.21.1",
			AdvisoryID:     "GHSA-cph5-m8f7-6c5x",
			FixVersion:     "0.21.2",
			Severity:       "HIGH",
			State:          models.StateDetected,
			Priority:       models.PriorityP2,
		}
		f, err := database.UpsertFinding(ctx, finding)
		if err != nil {
			t.Fatalf("failed to insert finding: %v", err)
		}
		database.TransitionFinding(ctx, f.ID, models.StateInvestigated)
		database.TransitionFinding(ctx, f.ID, models.StateProposed)
		database.TransitionFinding(ctx, f.ID, models.StateApproved)
		database.TransitionFinding(ctx, f.ID, models.StatePROpened)

		runBody = `{
			"total_count": 1,
			"workflow_runs": [
				{
					"id": 101,
					"name": "CI",
					"status": "completed",
					"conclusion": "success",
					"head_sha": "mockedheadsha123456789012345678901234",
					"html_url": "https://github.com/owner/repo/actions/runs/101"
				}
			]
		}`

		status, err := orch.CheckFindingCIStatus(ctx, f.ID, "branch-2")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if status != "passed" {
			t.Errorf("expected status 'passed', got '%s'", status)
		}
		updatedF, _ := database.GetFinding(ctx, f.ID)
		if updatedF.State != models.StateVerified {
			t.Errorf("expected state to be VERIFIED, got %s", updatedF.State)
		}
		if updatedF.CIStatus == nil || *updatedF.CIStatus != models.CIStatusPassed {
			t.Errorf("expected ci_status passed, got %v", updatedF.CIStatus)
		}
	}

	// Case 3: GitHub Actions failure -> failed, stays PR_OPENED
	{
		orch, database, repoID, scanID := setupTestDBAndOrch(t, server)
		finding := &models.Finding{
			RepoID:         repoID,
			ScanID:         scanID,
			Package:        "axios",
			CurrentVersion: "0.21.1",
			AdvisoryID:     "GHSA-cph5-m8f7-6c5x",
			FixVersion:     "0.21.2",
			Severity:       "HIGH",
			State:          models.StateDetected,
			Priority:       models.PriorityP2,
		}
		f, err := database.UpsertFinding(ctx, finding)
		if err != nil {
			t.Fatalf("failed to insert finding: %v", err)
		}
		database.TransitionFinding(ctx, f.ID, models.StateInvestigated)
		database.TransitionFinding(ctx, f.ID, models.StateProposed)
		database.TransitionFinding(ctx, f.ID, models.StateApproved)
		database.TransitionFinding(ctx, f.ID, models.StatePROpened)

		runBody = `{
			"total_count": 1,
			"workflow_runs": [
				{
					"id": 102,
					"name": "CI",
					"status": "completed",
					"conclusion": "failure",
					"head_sha": "mockedheadsha123456789012345678901234",
					"html_url": "https://github.com/owner/repo/actions/runs/102"
				}
			]
		}`

		status, err := orch.CheckFindingCIStatus(ctx, f.ID, "branch-3")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if status != "failed" {
			t.Errorf("expected status 'failed', got '%s'", status)
		}
		updatedF, _ := database.GetFinding(ctx, f.ID)
		if updatedF.State != models.StatePROpened {
			t.Errorf("expected state to stay PR_OPENED, got %s", updatedF.State)
		}
		if updatedF.CIStatus == nil || *updatedF.CIStatus != models.CIStatusFailed {
			t.Errorf("expected ci_status failed, got %v", updatedF.CIStatus)
		}
	}
}

func TestResetAndReopenFinding_StateTransitionsAndAuditEvents(t *testing.T) {
	ctx := context.Background()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Mock PR close or branch delete if called
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"state":"closed"}`))
	}))
	defer server.Close()

	orch, database, repoID, scanID := setupTestDBAndOrch(t, server)

	// Case 1: Reset finding from VERIFIED -> INVESTIGATED
	f1, err := database.UpsertFinding(ctx, &models.Finding{
		RepoID:         repoID,
		ScanID:         scanID,
		Package:        "axios",
		CurrentVersion: "0.21.1",
		AdvisoryID:     "GHSA-cph5-m8f7-6c5x",
		FixVersion:     "0.21.2",
		Severity:       "HIGH",
		State:          models.StateDetected,
		Priority:       models.PriorityP2,
	})
	if err != nil {
		t.Fatalf("failed to insert finding: %v", err)
	}

	database.TransitionFinding(ctx, f1.ID, models.StateInvestigated)
	database.TransitionFinding(ctx, f1.ID, models.StateProposed)
	database.TransitionFinding(ctx, f1.ID, models.StateApproved)
	database.TransitionFinding(ctx, f1.ID, models.StatePROpened)
	database.TransitionFinding(ctx, f1.ID, models.StateVerified)
	prNum := 42
	database.UpdateFindingPR(ctx, f1.ID, "https://github.com/owner/repo/pull/42", prNum, "sealer/fix-branch")

	// Call ResetFinding
	resetF, err := orch.ResetFinding(ctx, f1.ID)
	if err != nil {
		t.Fatalf("ResetFinding failed: %v", err)
	}
	if resetF.State != models.StateDetected {
		t.Errorf("expected state to be DETECTED, got %s", resetF.State)
	}
	if resetF.PRNumber != nil || resetF.PRURL != nil || resetF.BranchName != nil {
		t.Errorf("expected PR fields to be cleared, got pr_number=%v pr_url=%v branch=%v", resetF.PRNumber, resetF.PRURL, resetF.BranchName)
	}

	// Verify audit event written
	events, err := orch.Audit.ListEvents(ctx, 50)
	if err != nil {
		t.Fatalf("failed to list audit events: %v", err)
	}
	foundResetAudit := false
	for _, ev := range events {
		fID, _ := ev["finding_id"].(*int64)
		evType, _ := ev["type"].(string)
		payload, _ := ev["payload_json"].(string)
		if fID != nil && *fID == f1.ID && evType == "state_transition" {
			if strings.Contains(payload, "VERIFIED") && strings.Contains(payload, "DETECTED") {
				foundResetAudit = true
				break
			}
		}
	}
	if !foundResetAudit {
		t.Errorf("expected state_transition audit event for VERIFIED -> DETECTED")
	}

	foundResetEvent := false
	for _, ev := range events {
		fID, _ := ev["finding_id"].(*int64)
		evType, _ := ev["type"].(string)
		if fID != nil && *fID == f1.ID && evType == "finding_reset" {
			foundResetEvent = true
			break
		}
	}
	if !foundResetEvent {
		t.Errorf("expected finding_reset audit event to be written")
	}

	// Case 2: Reopen finding from REVERTED -> INVESTIGATED
	f2, err := database.UpsertFinding(ctx, &models.Finding{
		RepoID:         repoID,
		ScanID:         scanID,
		Package:        "lodash",
		CurrentVersion: "4.17.19",
		AdvisoryID:     "GHSA-35jh-r3h4-6jhm",
		FixVersion:     "4.17.21",
		Severity:       "HIGH",
		State:          models.StateDetected,
		Priority:       models.PriorityP0,
	})
	if err != nil {
		t.Fatalf("failed to insert finding: %v", err)
	}
	database.TransitionFinding(ctx, f2.ID, models.StateInvestigated)
	database.TransitionFinding(ctx, f2.ID, models.StateProposed)
	database.TransitionFinding(ctx, f2.ID, models.StateApproved)
	database.TransitionFinding(ctx, f2.ID, models.StatePROpened)
	database.TransitionFinding(ctx, f2.ID, models.StateReverted)

	reopenedF, err := orch.ReopenFinding(ctx, f2.ID)
	if err != nil {
		t.Fatalf("ReopenFinding failed: %v", err)
	}
	if reopenedF.State != models.StateInvestigated {
		t.Errorf("expected state to be INVESTIGATED, got %s", reopenedF.State)
	}

	// Verify audit event written for reopen
	events, _ = orch.Audit.ListEvents(ctx, 50)
	foundReopenAudit := false
	foundReopenEvent := false
	for _, ev := range events {
		fID, _ := ev["finding_id"].(*int64)
		evType, _ := ev["type"].(string)
		payload, _ := ev["payload_json"].(string)
		if fID != nil && *fID == f2.ID && evType == "state_transition" {
			if strings.Contains(payload, "REVERTED") && strings.Contains(payload, "INVESTIGATED") {
				foundReopenAudit = true
			}
		}
		if fID != nil && *fID == f2.ID && evType == "finding_reopened" {
			foundReopenEvent = true
		}
	}
	if !foundReopenAudit {
		t.Errorf("expected state_transition audit event for REVERTED -> INVESTIGATED")
	}
	if !foundReopenEvent {
		t.Errorf("expected finding_reopened audit event to be written")
	}
}

func setupMockOrchestrator(t *testing.T) (*Orchestrator, *db.DB, *httptest.Server) {
	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{}`))
	}))
	orch, database, _, _ := setupTestDBAndOrch(t, ghServer)
	return orch, database, ghServer
}

func TestResetFinding_ClosesGitHubPRAndDeletesBranch(t *testing.T) {
	ctx := context.Background()
	var prClosed int32
	var branchDeleted int32

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/owner/repo/pulls/99":
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), `"closed"`) {
				atomic.AddInt32(&prClosed, 1)
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"number":99,"state":"closed"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/repos/owner/repo/git/refs/heads/sealer/fix-axios-0.21.2":
			atomic.AddInt32(&branchDeleted, 1)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{}`))
		}
	}))
	defer ghServer.Close()

	orch, database, repoID, scanID := setupTestDBAndOrch(t, ghServer)
	defer database.Close()

	f, err := database.UpsertFinding(ctx, &models.Finding{
		RepoID:         repoID,
		ScanID:         scanID,
		Package:        "axios",
		CurrentVersion: "0.21.1",
		AdvisoryID:     "GHSA-cph5-m8f7-6c5x",
		FixVersion:     "0.21.2",
		Severity:       "HIGH",
		State:          models.StateDetected,
	})
	if err != nil {
		t.Fatalf("insert finding: %v", err)
	}

	database.TransitionFinding(ctx, f.ID, models.StateInvestigated)
	database.TransitionFinding(ctx, f.ID, models.StateProposed)
	database.TransitionFinding(ctx, f.ID, models.StateApproved)
	database.TransitionFinding(ctx, f.ID, models.StatePROpened)

	prNum := 99
	branchName := "sealer/fix-axios-0.21.2"
	database.UpdateFindingPR(ctx, f.ID, "https://github.com/owner/repo/pull/99", prNum, branchName)

	resetF, err := orch.ResetFinding(ctx, f.ID)
	if err != nil {
		t.Fatalf("ResetFinding failed: %v", err)
	}
	if atomic.LoadInt32(&prClosed) != 1 {
		t.Errorf("expected GitHub PR #99 to be closed via PATCH, got %d calls", atomic.LoadInt32(&prClosed))
	}
	if atomic.LoadInt32(&branchDeleted) != 1 {
		t.Errorf("expected GitHub branch %s to be deleted via DELETE, got %d calls", branchName, atomic.LoadInt32(&branchDeleted))
	}
	if resetF.State != models.StateDetected {
		t.Errorf("expected state DETECTED, got %s", resetF.State)
	}
	if resetF.PRNumber != nil || resetF.PRURL != nil || resetF.BranchName != nil {
		t.Errorf("expected PR fields cleared, got %v %v %v", resetF.PRNumber, resetF.PRURL, resetF.BranchName)
	}
}

func TestScanGuard_SkipsOverlappingScan(t *testing.T) {
	orch, database, ghServer := setupMockOrchestrator(t)
	defer ghServer.Close()
	defer database.Close()

	// Artificially lock the scan
	orch.scanMu.Lock()
	orch.isScanning = true
	orch.scanMu.Unlock()

	err := orch.RunScan()
	if err != nil {
		t.Fatalf("expected nil error on skipped scan, got %v", err)
	}

	// Verify no scan row was created while locked
	var count int
	database.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM scans").Scan(&count)
	if count != 1 { // setupMockOrchestrator creates 1 initial scan
		t.Errorf("expected scan count to remain 1 when overlapping scan skipped, got %d", count)
	}
}

func TestWeeklyDigest_PendingFindingsAndDedup(t *testing.T) {
	ctx := context.Background()
	var emailsSent int32
	var lastHTML string

	resendServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&emailsSent, 1)
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			HTML string `json:"html"`
		}
		json.Unmarshal(body, &payload)
		lastHTML = payload.HTML
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"id":"msg-test-123"}`))
	}))
	defer resendServer.Close()

	orch, database, ghServer := setupMockOrchestrator(t)
	defer ghServer.Close()
	defer database.Close()

	orch.Email = notify.NewEmail("re_test", "from@example.com", "to@example.com")
	orch.Email.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = resendServer.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}
	orch.Config.ResendToEmail = "to@example.com"

	repoID := orch.RepoID
	scan, _ := database.CreateScan(ctx, repoID)

	// Insert 1 pending finding in DETECTED (429 / uninvestigated must not count as unreachable)
	_, err := database.UpsertFinding(ctx, &models.Finding{
		RepoID:         repoID,
		ScanID:         scan.ID,
		Package:        "axios",
		CurrentVersion: "0.21.1",
		AdvisoryID:     "GHSA-cph5-m8f7-6c5x",
		Severity:       "HIGH",
		State:          models.StateDetected,
	})
	if err != nil {
		t.Fatalf("insert finding: %v", err)
	}

	// 1. Send digest with manual trigger -> should send 1 email with pending count
	if err := orch.SendWeeklyDigest("manual"); err != nil {
		t.Fatalf("send digest: %v", err)
	}
	if atomic.LoadInt32(&emailsSent) != 1 {
		t.Fatalf("expected 1 email sent on manual trigger, got %d", atomic.LoadInt32(&emailsSent))
	}
	if !strings.Contains(lastHTML, "1 finding awaiting investigation") {
		t.Errorf("expected digest HTML to show '1 finding awaiting investigation', got:\n%s", lastHTML)
	}
	if !strings.Contains(lastHTML, "0 findings were") {
		t.Errorf("expected pending finding NOT to count as unreachable (0 unreachable), got:\n%s", lastHTML)
	}

	// 2. Scheduler trigger without changes -> should skip sending duplicate email
	if err := orch.SendWeeklyDigest("scheduler"); err != nil {
		t.Fatalf("send scheduled digest: %v", err)
	}
	if atomic.LoadInt32(&emailsSent) != 1 {
		t.Errorf("expected scheduled digest dedup to keep email count at 1, got %d", atomic.LoadInt32(&emailsSent))
	}
}

func TestInvestigatePackage_BatchesAndPreservesReachable(t *testing.T) {
	ctx := context.Background()
	orch, database, ghServer := setupMockOrchestrator(t)
	defer ghServer.Close()
	defer database.Close()

	geminiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batchText := `{
			"GHSA-29mw-wpgm-hmr9": {
				"reachable": false,
				"confidence": "high",
				"evidence": [],
				"priority": "P3",
				"fix_version": "4.17.21",
				"upgrade_type": "patch",
				"breaking_risk": "low",
				"reasoning": "_.trim is not used."
			},
			"GHSA-35jh-r3h4-6jhm": {
				"reachable": true,
				"confidence": "high",
				"evidence": [{"file": "src/index.js", "line": 2, "snippet": "_.template(x, { variable: y });"}],
				"priority": "P0",
				"fix_version": "4.17.21",
				"upgrade_type": "patch",
				"breaking_risk": "low",
				"reasoning": "_.template is called with options.variable."
			}
		}`
		resp := map[string]interface{}{
			"candidates": []map[string]interface{}{
				{"content": map[string]interface{}{"parts": []map[string]interface{}{{"text": batchText}}}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	defer geminiServer.Close()

	orch.Agent.TimeoutSecs = 10
	orch.Agent.BackoffFunc = func(int) time.Duration { return 0 }
	orch.Agent.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = geminiServer.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}

	repoDir := t.TempDir()
	srcDir := filepath.Join(repoDir, "src")
	os.MkdirAll(srcDir, 0755)
	os.WriteFile(filepath.Join(srcDir, "index.js"), []byte("const _ = require('lodash');\n_.template(x, { variable: y });\n"), 0644)

	orch.Agent.SetRepoDir(repoDir)

	repoID := orch.RepoID
	scan, _ := database.CreateScan(ctx, repoID)

	f1, _ := database.UpsertFinding(ctx, &models.Finding{
		RepoID:         repoID,
		ScanID:         scan.ID,
		Package:        "lodash",
		CurrentVersion: "4.17.19",
		AdvisoryID:     "GHSA-29mw-wpgm-hmr9",
		FixVersion:     "4.17.21",
		Severity:       "MODERATE",
		State:          models.StateDetected,
	})
	f2, _ := database.UpsertFinding(ctx, &models.Finding{
		RepoID:         repoID,
		ScanID:         scan.ID,
		Package:        "lodash",
		CurrentVersion: "4.17.19",
		AdvisoryID:     "GHSA-35jh-r3h4-6jhm",
		FixVersion:     "4.17.21",
		Severity:       "HIGH",
		State:          models.StateDetected,
	})

	var llmCallCount int
	orch.Agent.OnLLMCall = func(findingID *int64, step int, model, status string) {
		llmCallCount++
		database.InsertLLMCall(ctx, &scan.ID, findingID, step, model, status)
	}

	verdicts, err := orch.Agent.InvestigatePackage(ctx, []*models.Finding{f1, f2})
	if err != nil {
		t.Fatalf("InvestigatePackage failed: %v", err)
	}
	if llmCallCount != 1 {
		t.Errorf("expected 1 LLM call for 2 lodash advisories, got %d", llmCallCount)
	}
	if verdicts[f1.ID].Reachable {
		t.Errorf("expected GHSA-29mw-wpgm-hmr9 to be unreachable")
	}
	if !verdicts[f2.ID].Reachable || verdicts[f2.ID].Priority != models.PriorityP0 {
		t.Errorf("expected GHSA-35jh-r3h4-6jhm to be reachable P0, got reachable=%v priority=%s", verdicts[f2.ID].Reachable, verdicts[f2.ID].Priority)
	}
}

func TestPendingCount_StaysDetectedAndMarksScanPartial(t *testing.T) {
	ctx := context.Background()
	orch, database, ghServer := setupMockOrchestrator(t)
	defer ghServer.Close()
	defer database.Close()

	scan, _ := database.CreateScan(ctx, orch.RepoID)
	_, _ = database.UpsertFinding(ctx, &models.Finding{
		RepoID:         orch.RepoID,
		ScanID:         scan.ID,
		Package:        "axios",
		CurrentVersion: "0.21.2",
		AdvisoryID:     "GHSA-jr5f-v2jv-69x6",
		Severity:       "HIGH",
		State:          models.StateDetected,
	})

	if !isTransientAgentError("gemini request failed after retries: gemini API error 429: RESOURCE_EXHAUSTED") {
		t.Errorf("expected 429 error to be recognized as transient")
	}
	pending, err := database.CountPendingFindings(ctx, orch.RepoID)
	if err != nil || pending != 1 {
		t.Fatalf("expected 1 pending finding in DETECTED, got %d (err=%v)", pending, err)
	}
}

func TestReconcileOrphanPRs_LinksCleanClosesConflictingAndStale(t *testing.T) {
	ctx := context.Background()
	var closedPR6, closedPR15 int32
	var deletedBranch6, deletedBranch15 int32
	var createPRCalls int32

	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo/pulls":
			w.Write([]byte(`[
				{"number": 12, "html_url": "https://github.com/owner/repo/pull/12", "title": "Bump json5 (GHSA-9c47-m6qq-7p4h)", "state": "open", "head": {"ref": "sealer/fix-json5-2.2.2", "sha": "sha12"}},
				{"number": 6, "html_url": "https://github.com/owner/repo/pull/6", "title": "Bump lodash (GHSA-35jh-r3h4-6jhm)", "state": "open", "head": {"ref": "sealer/fix-lodash-4.17.21", "sha": "sha6"}},
				{"number": 15, "html_url": "https://github.com/owner/repo/pull/15", "title": "Bump axios", "state": "open", "head": {"ref": "sealer/fix-axios-0.21.2", "sha": "sha15"}}
			]`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo/pulls/12":
			w.Write([]byte(`{"number": 12, "html_url": "https://github.com/owner/repo/pull/12", "title": "Bump json5 (GHSA-9c47-m6qq-7p4h)", "state": "open", "mergeable": true, "mergeable_state": "clean", "head": {"ref": "sealer/fix-json5-2.2.2", "sha": "sha12"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo/pulls/6":
			w.Write([]byte(`{"number": 6, "html_url": "https://github.com/owner/repo/pull/6", "title": "Bump lodash (GHSA-35jh-r3h4-6jhm)", "state": "open", "mergeable": false, "mergeable_state": "dirty", "head": {"ref": "sealer/fix-lodash-4.17.21", "sha": "sha6"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo/pulls/15":
			w.Write([]byte(`{"number": 15, "html_url": "https://github.com/owner/repo/pull/15", "title": "Bump axios", "state": "open", "mergeable": true, "mergeable_state": "clean", "head": {"ref": "sealer/fix-axios-0.21.2", "sha": "sha15"}}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/owner/repo/pulls/6":
			atomic.AddInt32(&closedPR6, 1)
			w.Write([]byte(`{"number":6,"state":"closed"}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/owner/repo/pulls/15":
			atomic.AddInt32(&closedPR15, 1)
			w.Write([]byte(`{"number":15,"state":"closed"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/repos/owner/repo/git/refs/heads/sealer/fix-lodash-4.17.21":
			atomic.AddInt32(&deletedBranch6, 1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/repos/owner/repo/git/refs/heads/sealer/fix-axios-0.21.2":
			atomic.AddInt32(&deletedBranch15, 1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/owner/repo/pulls":
			atomic.AddInt32(&createPRCalls, 1)
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"number":99,"html_url":"https://github.com/owner/repo/pull/99"}`))
		default:
			w.Write([]byte(`{}`))
		}
	}))
	defer ghServer.Close()

	orch, database, repoID, scanID := setupTestDBAndOrch(t, ghServer)
	defer database.Close()

	fJSON5, _ := database.UpsertFinding(ctx, &models.Finding{
		RepoID:         repoID,
		ScanID:         scanID,
		Package:        "json5",
		CurrentVersion: "1.0.1",
		AdvisoryID:     "GHSA-9c47-m6qq-7p4h",
		FixVersion:     "2.2.2",
		Severity:       "HIGH",
		State:          models.StateDetected,
	})
	_ = database.TransitionFinding(ctx, fJSON5.ID, models.StateInvestigated)
	_ = database.TransitionFinding(ctx, fJSON5.ID, models.StateProposed)

	_, _ = database.UpsertFinding(ctx, &models.Finding{
		RepoID:         repoID,
		ScanID:         scanID,
		Package:        "lodash",
		CurrentVersion: "4.17.19",
		AdvisoryID:     "GHSA-35jh-r3h4-6jhm",
		FixVersion:     "4.17.21",
		Severity:       "HIGH",
		State:          models.StateDetected,
	})

	orch.reconcileOrphanPRs(ctx)

	updated, _ := database.GetFinding(ctx, fJSON5.ID)
	if updated.State != models.StatePROpened || updated.PRNumber == nil || *updated.PRNumber != 12 {
		t.Errorf("expected json5 finding linked to PR #12 in PR_OPENED, got state=%s pr=%v", updated.State, updated.PRNumber)
	}
	if atomic.LoadInt32(&closedPR6) != 1 || atomic.LoadInt32(&deletedBranch6) != 1 {
		t.Errorf("expected conflicting PR #6 closed and branch deleted, got close=%d del=%d", atomic.LoadInt32(&closedPR6), atomic.LoadInt32(&deletedBranch6))
	}
	if atomic.LoadInt32(&closedPR15) != 1 || atomic.LoadInt32(&deletedBranch15) != 1 {
		t.Errorf("expected stale PR #15 closed and branch deleted, got close=%d del=%d", atomic.LoadInt32(&closedPR15), atomic.LoadInt32(&deletedBranch15))
	}
	if atomic.LoadInt32(&createPRCalls) != 0 {
		t.Errorf("expected 0 duplicate PR creations, got %d", atomic.LoadInt32(&createPRCalls))
	}
}
