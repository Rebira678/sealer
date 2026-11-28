package db

import (
	"context"
	"os"
	"testing"

	"github.com/rebira/sealer/internal/models"
)

func setupTestDB(t *testing.T) *DB {
	t.Helper()
	f, err := os.CreateTemp("", "sealer-test-*.db")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	t.Cleanup(func() { os.Remove(f.Name()) })

	database, err := New(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return database
}

func TestUpsertFindingIdempotency(t *testing.T) {
	database := setupTestDB(t)
	ctx := context.Background()

	repo, err := database.UpsertRepository(ctx, "owner", "repo", models.AutonomyObserve)
	if err != nil {
		t.Fatal(err)
	}

	// Create a scan
	scan, err := database.CreateScan(ctx, repo.ID)
	if err != nil {
		t.Fatal(err)
	}

	finding := &models.Finding{
		RepoID:         repo.ID,
		ScanID:         scan.ID,
		AdvisoryID:     "GHSA-test-1234",
		Package:        "lodash",
		CurrentVersion: "4.17.19",
		FixVersion:     "4.17.21",
		Severity:       "HIGH",
		Summary:        "Prototype pollution in lodash",
	}

	// Insert first time
	f1, err := database.UpsertFinding(ctx, finding)
	if err != nil {
		t.Fatalf("first upsert failed: %v", err)
	}

	// Insert again — must return same ID, no error
	f2, err := database.UpsertFinding(ctx, finding)
	if err != nil {
		t.Fatalf("second upsert failed: %v", err)
	}

	if f1.ID != f2.ID {
		t.Errorf("idempotency violated: got different IDs %d vs %d", f1.ID, f2.ID)
	}

	// List findings — must have exactly one
	findings, err := database.ListFindings(ctx, repo.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Errorf("expected 1 finding, got %d", len(findings))
	}
}

func TestRescanCreatesNoDuplicates(t *testing.T) {
	database := setupTestDB(t)
	ctx := context.Background()

	repo, _ := database.UpsertRepository(ctx, "owner", "repo", models.AutonomyObserve)
	scan1, _ := database.CreateScan(ctx, repo.ID)
	scan2, _ := database.CreateScan(ctx, repo.ID)

	finding := &models.Finding{
		RepoID:         repo.ID,
		ScanID:         scan1.ID,
		AdvisoryID:     "CVE-2021-1234",
		Package:        "axios",
		CurrentVersion: "0.21.1",
		FixVersion:     "0.21.4",
	}

	// First scan finds it
	database.UpsertFinding(ctx, finding)

	// Second scan finds same advisory — should not duplicate
	finding.ScanID = scan2.ID
	database.UpsertFinding(ctx, finding)

	findings, err := database.ListFindings(ctx, repo.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Errorf("rescan created %d findings, expected 1 (no duplicates)", len(findings))
	}
}

func TestStateMachineTransitionEnforced(t *testing.T) {
	database := setupTestDB(t)
	ctx := context.Background()

	repo, _ := database.UpsertRepository(ctx, "owner", "repo", models.AutonomyObserve)
	scan, _ := database.CreateScan(ctx, repo.ID)

	finding := &models.Finding{
		RepoID:         repo.ID,
		ScanID:         scan.ID,
		AdvisoryID:     "GHSA-state-test",
		Package:        "express",
		CurrentVersion: "4.17.1",
	}

	f, err := database.UpsertFinding(ctx, finding)
	if err != nil {
		t.Fatal(err)
	}

	// Legal: DETECTED → INVESTIGATED
	if err := database.TransitionFinding(ctx, f.ID, models.StateInvestigated); err != nil {
		t.Errorf("expected legal transition DETECTED→INVESTIGATED, got: %v", err)
	}

	// Illegal: INVESTIGATED → PR_OPENED (skips PROPOSED, APPROVED)
	if err := database.TransitionFinding(ctx, f.ID, models.StatePROpened); err == nil {
		t.Error("expected illegal transition INVESTIGATED→PR_OPENED to fail")
	}
}

func TestDirectStateSkippingFails(t *testing.T) {
	database := setupTestDB(t)
	ctx := context.Background()

	repo, _ := database.UpsertRepository(ctx, "owner", "repo", models.AutonomyObserve)
	scan, _ := database.CreateScan(ctx, repo.ID)

	finding := &models.Finding{
		RepoID:         repo.ID,
		ScanID:         scan.ID,
		AdvisoryID:     "GHSA-skip-test",
		Package:        "lodash",
		CurrentVersion: "4.17.19",
		State:          models.StateDetected,
	}

	f, err := database.UpsertFinding(ctx, finding)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Direct state skipping from DETECTED to APPROVED must fail
	if err := database.TransitionFinding(ctx, f.ID, models.StateApproved); err == nil {
		t.Fatalf("expected direct state skip DETECTED -> APPROVED to fail, but succeeded")
	}

	// 2. Direct state skipping from DETECTED to PR_OPENED must fail
	if err := database.TransitionFinding(ctx, f.ID, models.StatePROpened); err == nil {
		t.Fatalf("expected direct state skip DETECTED -> PR_OPENED to fail, but succeeded")
	}

	// 3. Direct state skipping from DETECTED to VERIFIED must fail
	if err := database.TransitionFinding(ctx, f.ID, models.StateVerified); err == nil {
		t.Fatalf("expected direct state skip DETECTED -> VERIFIED to fail, but succeeded")
	}

	// Transition to APPROVED via legal path for further checks
	if err := database.TransitionFinding(ctx, f.ID, models.StateInvestigated); err != nil {
		t.Fatal(err)
	}
	if err := database.TransitionFinding(ctx, f.ID, models.StateProposed); err != nil {
		t.Fatal(err)
	}
	if err := database.TransitionFinding(ctx, f.ID, models.StateApproved); err != nil {
		t.Fatal(err)
	}

	// 4. UpdateFindingVerdict must reject writing verdicts to findings not in DETECTED or INVESTIGATED
	v := &models.Verdict{Reachable: true, Confidence: "high", Priority: "P0", Model: "test-model"}
	if err := database.UpdateFindingVerdict(ctx, f.ID, v); err == nil {
		t.Fatalf("expected UpdateFindingVerdict to fail when finding is in state APPROVED, but succeeded")
	}
}

func TestGetOverview(t *testing.T) {
	database := setupTestDB(t)
	ctx := context.Background()

	repo, _ := database.UpsertRepository(ctx, "owner", "repo", models.AutonomyObserve)
	scan, _ := database.CreateScan(ctx, repo.ID)

	for i, pkg := range []string{"lodash", "axios", "express"} {
		database.UpsertFinding(ctx, &models.Finding{
			RepoID: repo.ID, ScanID: scan.ID,
			AdvisoryID:     "GHSA-00" + string(rune('1'+i)),
			Package:        pkg,
			CurrentVersion: "1.0.0",
		})
	}

	overview, err := database.GetOverview(ctx, repo.ID)
	if err != nil {
		t.Fatal(err)
	}
	if overview.AdvisoriesDetected != 3 {
		t.Errorf("expected 3 advisories detected, got %d", overview.AdvisoriesDetected)
	}
	if overview.Reachable != 0 {
		t.Errorf("expected 0 reachable (no verdicts yet), got %d", overview.Reachable)
	}
	if overview.Pending != 3 {
		t.Errorf("expected 3 pending, got %d", overview.Pending)
	}
	if overview.Investigated != 0 {
		t.Errorf("expected 0 investigated, got %d", overview.Investigated)
	}
}
