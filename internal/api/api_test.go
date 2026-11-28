package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/rebira/sealer/internal/api"
	"github.com/rebira/sealer/internal/audit"
	"github.com/rebira/sealer/internal/db"
	"github.com/rebira/sealer/internal/models"
)

func setupTestAPI(t *testing.T, token string) (*api.Handlers, *db.DB, *audit.Logger, int64, int64, http.Handler) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "api_test.db")

	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("failed to init db: %v", err)
	}

	logger := audit.New(database.DB)

	repo, err := database.UpsertRepository(ctx, "testowner", "testrepo", models.AutonomyObserve)
	if err != nil {
		t.Fatalf("failed to create repo: %v", err)
	}

	scan, err := database.CreateScan(ctx, repo.ID)
	if err != nil {
		t.Fatalf("failed to create scan: %v", err)
	}

	handlers := &api.Handlers{
		DB:     database,
		Audit:  logger,
		RepoID: repo.ID,
	}

	// Wire reset func adhering to state machine
	handlers.ResetFunc = func(findingID int64) error {
		f, err := database.GetFinding(ctx, findingID)
		if err != nil || f == nil {
			return fmt.Errorf("finding %d not found", findingID)
		}
		if f.State == models.StateDetected {
			return fmt.Errorf("illegal state transition: cannot reset finding already in DETECTED state")
		}
		if err := database.TransitionFinding(ctx, findingID, models.StateDetected); err != nil {
			return fmt.Errorf("transition finding %d to DETECTED: %w", findingID, err)
		}
		if err := database.ResetFindingDetails(ctx, findingID); err != nil {
			return fmt.Errorf("reset details: %w", err)
		}
		logger.LogFindingReset(ctx, findingID, "api", "finding reset via API", string(f.State))
		logger.LogStateTransition(ctx, findingID, string(f.State), string(models.StateDetected))
		return nil
	}

	// Wire reopen func adhering to state machine
	handlers.ReopenFunc = func(findingID int64) error {
		f, err := database.GetFinding(ctx, findingID)
		if err != nil || f == nil {
			return fmt.Errorf("finding %d not found", findingID)
		}
		if f.State != models.StateReverted {
			return fmt.Errorf("illegal state transition: cannot reopen finding in state %s, must be REVERTED", f.State)
		}
		if err := database.TransitionFinding(ctx, findingID, models.StateInvestigated); err != nil {
			return fmt.Errorf("transition finding %d to INVESTIGATED: %w", findingID, err)
		}
		if err := database.ClearFindingPR(ctx, findingID); err != nil {
			return fmt.Errorf("clear PR: %w", err)
		}
		logger.LogFindingReopened(ctx, findingID, "api", "finding reopened via API", string(models.StateReverted))
		logger.LogStateTransition(ctx, findingID, string(models.StateReverted), string(models.StateInvestigated))
		return nil
	}

	router := api.NewRouter(handlers, nil, token)
	return handlers, database, logger, repo.ID, scan.ID, router
}

func TestResetEndpoint_LegalAndIllegalTransitions(t *testing.T) {
	ctx := context.Background()
	_, database, logger, repoID, scanID, router := setupTestAPI(t, "test-token")

	finding, err := database.UpsertFinding(ctx, &models.Finding{
		RepoID:         repoID,
		ScanID:         scanID,
		AdvisoryID:     "GHSA-reset-test",
		Package:        "pkg-reset",
		CurrentVersion: "1.0.0",
		Severity:       "HIGH",
		State:          models.StateDetected,
	})
	if err != nil {
		t.Fatalf("failed to insert finding: %v", err)
	}

	// 1. Illegal transition: resetting finding in DETECTED state -> 400 Bad Request
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/findings/%d/reset", finding.ID), nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for resetting DETECTED finding, got %d: %s", rec.Code, rec.Body.String())
	}

	// Move finding to INVESTIGATED legally
	if err := database.TransitionFinding(ctx, finding.ID, models.StateInvestigated); err != nil {
		t.Fatalf("transition error: %v", err)
	}

	// 2. Legal transition: resetting finding in INVESTIGATED state -> 200 OK
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/findings/%d/reset", finding.ID), nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for resetting INVESTIGATED finding, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify state in DB
	updated, err := database.GetFinding(ctx, finding.ID)
	if err != nil || updated.State != models.StateDetected {
		t.Fatalf("expected state DETECTED, got %v", updated.State)
	}

	// Verify audit event written
	events, err := logger.ListEvents(ctx, 10)
	if err != nil || len(events) < 2 {
		t.Fatalf("expected at least 2 audit events to be written")
	}
	foundStateTransition := false
	foundResetEvent := false
	for _, ev := range events {
		if ev["type"] == "state_transition" {
			foundStateTransition = true
		}
		if ev["type"] == "finding_reset" {
			foundResetEvent = true
		}
	}
	if !foundStateTransition || !foundResetEvent {
		t.Errorf("expected both state_transition and finding_reset events, got: %v", events)
	}
}

func TestReopenEndpoint_LegalAndIllegalTransitions(t *testing.T) {
	ctx := context.Background()
	_, database, logger, repoID, scanID, router := setupTestAPI(t, "test-token")

	finding, err := database.UpsertFinding(ctx, &models.Finding{
		RepoID:         repoID,
		ScanID:         scanID,
		AdvisoryID:     "GHSA-reopen-test",
		Package:        "pkg-reopen",
		CurrentVersion: "1.0.0",
		Severity:       "HIGH",
		State:          models.StateDetected,
	})
	if err != nil {
		t.Fatalf("failed to insert finding: %v", err)
	}

	// 1. Illegal transition: reopen finding in DETECTED state -> 400 Bad Request
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/findings/%d/reopen", finding.ID), nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for reopening DETECTED finding, got %d: %s", rec.Code, rec.Body.String())
	}

	// Move finding to REVERTED through legal path:
	// DETECTED -> INVESTIGATED -> PROPOSED -> APPROVED -> PR_OPENED -> REVERTED
	database.TransitionFinding(ctx, finding.ID, models.StateInvestigated)
	database.TransitionFinding(ctx, finding.ID, models.StateProposed)
	database.TransitionFinding(ctx, finding.ID, models.StateApproved)
	database.TransitionFinding(ctx, finding.ID, models.StatePROpened)
	database.TransitionFinding(ctx, finding.ID, models.StateReverted)

	// 2. Legal transition: reopen finding in REVERTED state -> 200 OK
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/findings/%d/reopen", finding.ID), nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for reopening REVERTED finding, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify state in DB
	updated, err := database.GetFinding(ctx, finding.ID)
	if err != nil || updated.State != models.StateInvestigated {
		t.Fatalf("expected state INVESTIGATED, got %v", updated.State)
	}

	// Verify audit event written
	events, err := logger.ListEvents(ctx, 10)
	if err != nil || len(events) < 2 {
		t.Fatalf("expected at least 2 audit events to be written")
	}
	foundStateTransition := false
	foundReopenEvent := false
	for _, ev := range events {
		if ev["type"] == "state_transition" {
			foundStateTransition = true
		}
		if ev["type"] == "finding_reopened" {
			foundReopenEvent = true
		}
	}
	if !foundStateTransition || !foundReopenEvent {
		t.Errorf("expected both state_transition and finding_reopened events, got: %v", events)
	}
}

func TestWriteEndpointsAuth(t *testing.T) {
	_, _, _, _, _, router := setupTestAPI(t, "sealer-secret-token")

	// 1. No auth header -> 401 Unauthorized
	req := httptest.NewRequest(http.MethodPost, "/api/findings/1/reset", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	var errResp map[string]string
	json.NewDecoder(rec.Body).Decode(&errResp)
	if errResp["error"] == "" {
		t.Fatalf("expected error message in 401 response")
	}

	// 2. Invalid auth token -> 401 Unauthorized
	req = httptest.NewRequest(http.MethodPost, "/api/findings/1/reset", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rec.Code)
	}

	// 3. GET endpoint (read) is open -> 200 OK
	req = httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for GET /api/overview, got %d", rec.Code)
	}
}
