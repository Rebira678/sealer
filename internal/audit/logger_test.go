package audit_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/rebira/sealer/internal/audit"
	"github.com/rebira/sealer/internal/db"
	"github.com/rebira/sealer/internal/models"
)

func TestAuditLogStateTransition(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")

	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("failed to init db: %v", err)
	}
	defer database.Close()

	logger := audit.New(database.DB)

	repo, err := database.UpsertRepository(ctx, "testowner", "testrepo", models.AutonomyObserve)
	if err != nil {
		t.Fatalf("failed to create repo: %v", err)
	}

	scan, err := database.CreateScan(ctx, repo.ID)
	if err != nil {
		t.Fatalf("failed to create scan: %v", err)
	}

	finding, err := database.UpsertFinding(ctx, &models.Finding{
		RepoID:         repo.ID,
		ScanID:         scan.ID,
		AdvisoryID:     "GHSA-test-audit",
		Package:        "test-pkg",
		CurrentVersion: "1.0.0",
		Severity:       "HIGH",
		State:          models.StateDetected,
	})
	if err != nil {
		t.Fatalf("failed to insert finding: %v", err)
	}

	// 1. Log transition DETECTED -> INVESTIGATED
	if err := logger.LogStateTransition(ctx, finding.ID, string(models.StateDetected), string(models.StateInvestigated)); err != nil {
		t.Fatalf("failed to log state transition: %v", err)
	}

	// 2. Log transition REVERTED -> INVESTIGATED (reopen)
	if err := logger.LogStateTransition(ctx, finding.ID, string(models.StateReverted), string(models.StateInvestigated)); err != nil {
		t.Fatalf("failed to log reopen state transition: %v", err)
	}

	// 3. Log transition INVESTIGATED -> DETECTED (reset)
	if err := logger.LogStateTransition(ctx, finding.ID, string(models.StateInvestigated), string(models.StateDetected)); err != nil {
		t.Fatalf("failed to log reset state transition: %v", err)
	}

	events, err := logger.ListEvents(ctx, 100)
	if err != nil {
		t.Fatalf("failed to list audit events: %v", err)
	}

	if len(events) != 3 {
		t.Fatalf("expected 3 audit events, got %d", len(events))
	}

	// Verify the events
	lastEvent := events[0] // list is DESC
	if lastEvent["type"] != "state_transition" {
		t.Errorf("expected type state_transition, got %v", lastEvent["type"])
	}

	// 4. Dedicated finding_reset and finding_reopened events with actor & reason
	if err := logger.LogFindingReset(ctx, finding.ID, "api", "manual reset", string(models.StateInvestigated)); err != nil {
		t.Fatalf("LogFindingReset failed: %v", err)
	}
	if err := logger.LogFindingReopened(ctx, finding.ID, "api", "reopen after revert", string(models.StateReverted)); err != nil {
		t.Fatalf("LogFindingReopened failed: %v", err)
	}

	events, err = logger.ListEvents(ctx, 100)
	if err != nil {
		t.Fatalf("failed to list audit events: %v", err)
	}
	if len(events) != 5 {
		t.Fatalf("expected 5 audit events, got %d", len(events))
	}
	if events[0]["type"] != "finding_reopened" {
		t.Errorf("expected latest event type finding_reopened, got %v", events[0]["type"])
	}
	if payload, ok := events[0]["payload"].(map[string]interface{}); !ok || payload["actor"] != "api" || payload["reason"] != "reopen after revert" {
		t.Errorf("unexpected finding_reopened payload: %v", events[0]["payload"])
	}
	if events[1]["type"] != "finding_reset" {
		t.Errorf("expected second latest event type finding_reset, got %v", events[1]["type"])
	}
	if payload, ok := events[1]["payload"].(map[string]interface{}); !ok || payload["actor"] != "api" || payload["reason"] != "manual reset" {
		t.Errorf("unexpected finding_reset payload: %v", events[1]["payload"])
	}
}
