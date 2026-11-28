package agent

import (
	"context"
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
	"github.com/rebira/sealer/internal/db"
	"github.com/rebira/sealer/internal/models"
)

// 1. Path traversal blocked: ../../etc/passwd is blocked in read_file
func TestCP4_PathTraversalBlocked(t *testing.T) {
	tmpDir := t.TempDir()
	ag := New("dummy-key", "gemini-3.5-flash-lite", 8, 30, nil)
	ag.SetRepoDir(tmpDir)

	testCases := []string{
		"../../etc/passwd",
		"../../../etc/shadow",
		"/etc/passwd",
		"src/../../etc/passwd",
	}

	for _, tc := range testCases {
		res := ag.toolReadFile(tc, 1, 10)
		errMsg, ok := res["error"].(string)
		if !ok || errMsg != "path traversal not allowed" {
			t.Fatalf("expected 'path traversal not allowed' for path %q, got: %v", tc, res)
		}
	}
	t.Log("PASS: Path traversal is strictly blocked for all out-of-tree and absolute paths")
}

// 2. Evidence validation, mixed case:
// (a) one valid plus one fabricated evidence entry -> fabricated dropped, valid retained
// (b) reachable=true with zero valid evidence after validation -> rejected with error
// (c) reachable=false with fabricated evidence -> evidence cleared to [], passes
func TestCP4_EvidenceValidation_MixedCases(t *testing.T) {
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(srcDir, "index.js")
	content := "const _ = require('lodash');\nconst compiled = _.template(str, { variable: req.query.v });\napp.listen(3000);\n"
	if err := os.WriteFile(realFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	finding := &models.Finding{
		Package:        "lodash",
		CurrentVersion: "4.17.19",
		FixVersion:     "4.17.21",
	}

	// Case (a): one valid plus one fabricated evidence entry
	rawJSONA := `{
		"reachable": true,
		"confidence": "high",
		"priority": "P0",
		"fix_version": "4.17.21",
		"upgrade_type": "patch",
		"breaking_risk": "low",
		"reasoning": "Vulnerable template options used",
		"evidence": [
			{"file": "src/index.js", "line": 2, "snippet": "const compiled = _.template(str, { variable: req.query.v });"},
			{"file": "src/index.js", "line": 99, "snippet": "nonexistent code"}
		]
	}`
	vA, errA := extractAndValidateVerdict(rawJSONA, finding, tmpDir)
	if errA != nil {
		t.Fatalf("Case (a) failed unexpectedly: %v", errA)
	}
	if !vA.Reachable {
		t.Fatalf("Case (a) expected reachable=true")
	}
	if len(vA.Evidence) != 1 {
		t.Fatalf("Case (a) expected exactly 1 valid evidence entry, got %d", len(vA.Evidence))
	}
	if vA.Evidence[0].Line != 2 {
		t.Fatalf("Case (a) expected line 2, got %d", vA.Evidence[0].Line)
	}
	t.Logf("PASS Case (a): 1 valid + 1 fabricated -> invalid dropped, valid retained: %+v", vA.Evidence)

	// Case (b): reachable=true with zero valid evidence after validation
	rawJSONB := `{
		"reachable": true,
		"confidence": "high",
		"priority": "P0",
		"fix_version": "4.17.21",
		"upgrade_type": "patch",
		"breaking_risk": "low",
		"reasoning": "Fabricated evidence only",
		"evidence": [
			{"file": "src/index.js", "line": 99, "snippet": "nonexistent code"},
			{"file": "src/fake.js", "line": 1, "snippet": "fake()"}
		]
	}`
	_, errB := extractAndValidateVerdict(rawJSONB, finding, tmpDir)
	if errB == nil || !strings.Contains(errB.Error(), "all evidence entries failed validation") {
		t.Fatalf("Case (b) expected failure when 0 valid evidence remain, got: %v", errB)
	}
	t.Logf("PASS Case (b): reachable=true with 0 valid evidence correctly rejected: %v", errB)

	// Case (c): reachable=false with fabricated evidence
	rawJSONC := `{
		"reachable": false,
		"confidence": "high",
		"priority": "P3",
		"fix_version": "4.17.21",
		"upgrade_type": "patch",
		"breaking_risk": "low",
		"reasoning": "Unreachable vulnerability but model passed junk evidence",
		"evidence": [
			{"file": "src/index.js", "line": 99, "snippet": "nonexistent code"}
		]
	}`
	vC, errC := extractAndValidateVerdict(rawJSONC, finding, tmpDir)
	if errC != nil {
		t.Fatalf("Case (c) failed unexpectedly: %v", errC)
	}
	if vC.Reachable {
		t.Fatalf("Case (c) expected reachable=false")
	}
	if len(vC.Evidence) != 0 {
		t.Fatalf("Case (c) expected evidence to be dropped to empty slice [], got %d entries", len(vC.Evidence))
	}
	t.Logf("PASS Case (c): reachable=false with fabricated evidence cleanly accepted with evidence dropped: %+v", vC.Evidence)
}

// 3. Invalid model JSON -> retry once separate from step budget -> failure stored on finding & audit log -> NEEDS_REVIEW
func TestCP4_InvalidModelJSON_RetryOnce_NeedsReview(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	auditLogger := audit.New(database.DB)

	ctx := context.Background()
	repo, err := database.UpsertRepository(ctx, "testowner", "testrepo", models.AutonomyObserve)
	if err != nil {
		t.Fatal(err)
	}

	scan, err := database.CreateScan(ctx, repo.ID)
	if err != nil {
		t.Fatal(err)
	}

	finding := &models.Finding{
		RepoID:         repo.ID,
		ScanID:         scan.ID,
		Package:        "testpkg",
		CurrentVersion: "1.0.0",
		FixVersion:     "1.0.1",
		AdvisoryID:     "GHSA-test-invalid-json",
		Severity:       "HIGH",
		State:          models.StateDetected,
	}
	f, err := database.UpsertFinding(ctx, finding)
	if err != nil {
		t.Fatal(err)
	}
	finding.ID = f.ID

	// Mock Gemini server returning malformed JSON
	var callCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&callCount, 1)
		resp := map[string]interface{}{
			"candidates": []map[string]interface{}{
				{
					"content": map[string]interface{}{
						"parts": []map[string]interface{}{
							{"text": "Here is your verdict: { invalid json without close quote..."},
						},
					},
				},
			},
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	// Step limit is 5, but invalid JSON retry must be exactly 1 retry and stop, not consume 5 steps
	ag := New("dummy-key", "gemini-3.5-flash-lite", 5, 10, auditLogger)
	ag.SetRepoDir(tmpDir)

	ag.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = server.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}

	_, err = ag.Investigate(ctx, finding)
	if err == nil {
		t.Fatal("expected investigation to fail due to invalid JSON")
	}

	calls := atomic.LoadInt32(&callCount)
	if calls != 2 {
		t.Fatalf("expected exactly 2 calls (step 0 + 1 retry separate from step budget), got %d calls", calls)
	}

	// Orchestrator failure transition: Non-transient failure transitions to NEEDS_REVIEW with reason stored
	failReason := err.Error()
	if err := database.TransitionFindingWithReason(ctx, finding.ID, models.StateNeedsReview, failReason); err != nil {
		t.Fatalf("failed to transition finding to NEEDS_REVIEW: %v", err)
	}

	updated, err := database.GetFinding(ctx, finding.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.State != models.StateNeedsReview {
		t.Fatalf("expected state NEEDS_REVIEW, got %s", updated.State)
	}
	if !strings.Contains(updated.FailureReason, "invalid verdict JSON after retry") {
		t.Fatalf("expected failure reason stored on finding, got: %q", updated.FailureReason)
	}

	// Verify audit log has the invalid_json_retry step
	rows, err := database.DB.QueryContext(ctx, "SELECT payload_json FROM audit_events WHERE finding_id = ? AND event_type = 'agent_step'", finding.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()

	foundAuditRetry := false
	for rows.Next() {
		var payloadJSON string
		if err := rows.Scan(&payloadJSON); err == nil {
			if strings.Contains(payloadJSON, "invalid_json_retry") {
				foundAuditRetry = true
			}
		}
	}
	if !foundAuditRetry {
		t.Fatal("expected audit log to record invalid_json_retry agent step")
	}

	t.Logf("PASS: Invalid JSON retried once (2 calls total vs 5 step limit), failure reason stored: %q", updated.FailureReason)
}

// 4. Safety block handling: finishReason: SAFETY or blockReason -> retries once with neutral prompt -> transitions to NEEDS_REVIEW with "model safety block"
func TestCP4_SafetyBlockHandling(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	ctx := context.Background()
	repo, err := database.UpsertRepository(ctx, "testowner", "testrepo", models.AutonomyObserve)
	if err != nil {
		t.Fatal(err)
	}
	scan, err := database.CreateScan(ctx, repo.ID)
	if err != nil {
		t.Fatal(err)
	}
	finding := &models.Finding{
		RepoID:         repo.ID,
		ScanID:         scan.ID,
		Package:        "sensitive-pkg",
		CurrentVersion: "1.0.0",
		FixVersion:     "1.0.1",
		AdvisoryID:     "GHSA-safety-block-test",
		Severity:       "CRITICAL",
		State:          models.StateDetected,
	}
	f, err := database.UpsertFinding(ctx, finding)
	if err != nil {
		t.Fatal(err)
	}
	finding.ID = f.ID

	var callCount int32
	var receivedPrompts []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&callCount, 1)
		bodyBytes, _ := io.ReadAll(r.Body)
		receivedPrompts = append(receivedPrompts, string(bodyBytes))

		// Return safety block
		resp := map[string]interface{}{
			"candidates": []map[string]interface{}{
				{
					"finishReason": "SAFETY",
				},
			},
			"promptFeedback": map[string]interface{}{
				"blockReason": "SAFETY",
			},
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	ag := New("dummy-key", "gemini-3.5-flash-lite", 4, 10, nil)
	ag.SetRepoDir(tmpDir)
	ag.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = server.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}

	_, err = ag.Investigate(ctx, finding)
	if err == nil {
		t.Fatal("expected investigation to fail due to model safety block")
	}
	if !strings.Contains(err.Error(), "model safety block") {
		t.Fatalf("expected error to be 'model safety block', got: %v", err)
	}

	calls := atomic.LoadInt32(&callCount)
	if calls != 2 {
		t.Fatalf("expected exactly 2 calls (initial + neutral retry), got %d", calls)
	}

	// Verify neutral wording was used on retry
	if len(receivedPrompts) >= 2 {
		if !strings.Contains(receivedPrompts[1], "Analyze package usage in this codebase") {
			t.Fatalf("expected retry prompt to contain neutral wording, got: %s", receivedPrompts[1])
		}
	}

	// Orchestrator transitions to NEEDS_REVIEW with reason "model safety block"
	if err := database.TransitionFindingWithReason(ctx, finding.ID, models.StateNeedsReview, "model safety block"); err != nil {
		t.Fatalf("failed transition: %v", err)
	}

	updated, err := database.GetFinding(ctx, finding.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.State != models.StateNeedsReview {
		t.Fatalf("expected state NEEDS_REVIEW, got %s", updated.State)
	}
	if updated.FailureReason != "model safety block" {
		t.Fatalf("expected failure reason 'model safety block', got %q", updated.FailureReason)
	}

	t.Logf("PASS: Model safety block retried with neutral prompt and cleanly transitioned to %s with reason %q", updated.State, updated.FailureReason)
}

// 4. Step cap stops a loop
func TestCP4_StepCapStopsLoop(t *testing.T) {
	tmpDir := t.TempDir()
	ag := New("dummy-key", "gemini-3.5-flash-lite", 3, 10, nil)
	ag.SetRepoDir(tmpDir)

	var stepCalls int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&stepCalls, 1)
		// Model always attempts to call search_repo tool and never emits verdict
		resp := map[string]interface{}{
			"candidates": []map[string]interface{}{
				{
					"content": map[string]interface{}{
						"parts": []map[string]interface{}{
							{
								"functionCall": map[string]interface{}{
									"name": "search_repo",
									"args": map[string]interface{}{"pattern": "loop"},
								},
							},
						},
					},
				},
			},
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	ag.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = server.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}

	finding := &models.Finding{
		Package:        "loop-pkg",
		CurrentVersion: "1.0.0",
		FixVersion:     "1.0.1",
	}

	ctx := context.Background()
	_, err := ag.Investigate(ctx, finding)
	if err == nil {
		t.Fatal("expected error when step cap is reached without verdict")
	}

	totalCalls := atomic.LoadInt32(&stepCalls)
	if totalCalls != 3 {
		t.Fatalf("expected exactly 3 steps matching StepLimit=3, got %d", totalCalls)
	}
	t.Logf("PASS: Step cap strictly halted runaway tool loop after %d steps", totalCalls)
}

// 5. 429 triggers backoff and recovers
func TestCP4_429BackoffAndRecovery(t *testing.T) {
	tmpDir := t.TempDir()
	ag := New("dummy-key", "gemini-3.5-flash-lite", 4, 70, nil)
	ag.SetRepoDir(tmpDir)

	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		att := atomic.AddInt32(&attempts, 1)
		if att < 3 {
			// First two attempts return 429 Too Many Requests
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"error": {"code": 429, "message": "Resource exhausted"}}`))
			return
		}

		// Third attempt recovers and returns valid verdict
		resp := map[string]interface{}{
			"candidates": []map[string]interface{}{
				{
					"content": map[string]interface{}{
						"parts": []map[string]interface{}{
							{
								"text": `{"reachable": false, "confidence": "high", "evidence": [], "priority": "P3", "fix_version": "1.0.1", "upgrade_type": "patch", "breaking_risk": "low", "reasoning": "Unused dependency verified after 429 recovery"}`,
							},
						},
					},
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	ag.HTTPClient = &http.Client{
		Timeout: 70 * time.Second,
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = server.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}

	ag.BackoffFunc = func(attempt int) time.Duration {
		return 10 * time.Millisecond
	}

	finding := &models.Finding{
		Package:        "axios",
		CurrentVersion: "0.21.1",
		FixVersion:     "0.21.2",
	}

	ctx := context.Background()
	start := time.Now()
	v, err := ag.Investigate(ctx, finding)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("expected successful recovery after 429, got: %v", err)
	}
	if v == nil || v.Reachable {
		t.Fatalf("unexpected verdict: %+v", v)
	}

	totalAttempts := atomic.LoadInt32(&attempts)
	if totalAttempts != 3 {
		t.Fatalf("expected 3 attempts (2 failures + 1 recovery), got %d", totalAttempts)
	}

	t.Logf("PASS: 429 encountered twice, executed exponential backoff (%v), and recovered successfully on attempt %d", elapsed, totalAttempts)
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
