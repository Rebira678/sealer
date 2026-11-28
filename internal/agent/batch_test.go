package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rebira/sealer/internal/models"
)

func TestInvestigatePackage_ParsesBatchAndValidatesEvidence(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	srcDir := filepath.Join(repoDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "index.js"), []byte("const axios = require('axios');\nconst res = await axios.get(req.query.url);\n"), 0644); err != nil {
		t.Fatal(err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batchText := `{
			"GHSA-reachable": {
				"reachable": true,
				"confidence": "high",
				"evidence": [{"file": "src/index.js", "line": 2, "snippet": "axios.get(req.query.url)"}],
				"priority": "P1",
				"fix_version": "1.8.2",
				"upgrade_type": "major",
				"breaking_risk": "medium",
				"reasoning": "Direct req.query.url passed to axios.get()."
			},
			"GHSA-unreachable": {
				"reachable": false,
				"confidence": "high",
				"evidence": [],
				"priority": "P3",
				"fix_version": "1.15.1",
				"upgrade_type": "major",
				"breaking_risk": "low",
				"reasoning": "toFormData is never called."
			},
			"GHSA-bad-evidence": {
				"reachable": true,
				"confidence": "high",
				"evidence": [{"file": "src/index.js", "line": 999, "snippet": "nonexistent()"}],
				"priority": "P1",
				"fix_version": "1.8.2",
				"upgrade_type": "major",
				"breaking_risk": "low",
				"reasoning": "Invalid line number."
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
	defer server.Close()

	ag := New("test-key", "gemini-test", 5, 30, nil)
	ag.BackoffFunc = func(int) time.Duration { return 0 }
	ag.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = server.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}
	ag.SetRepoDir(repoDir)

	findings := []*models.Finding{
		{ID: 1, Package: "axios", CurrentVersion: "0.21.2", AdvisoryID: "GHSA-reachable", FixVersion: "1.8.2", Severity: "HIGH"},
		{ID: 2, Package: "axios", CurrentVersion: "0.21.2", AdvisoryID: "GHSA-unreachable", FixVersion: "1.15.1", Severity: "MODERATE"},
		{ID: 3, Package: "axios", CurrentVersion: "0.21.2", AdvisoryID: "GHSA-bad-evidence", FixVersion: "1.8.2", Severity: "HIGH"},
		{ID: 4, Package: "axios", CurrentVersion: "0.21.2", AdvisoryID: "GHSA-missing", FixVersion: "1.8.2", Severity: "HIGH"},
	}

	verdicts, err := ag.InvestigatePackage(ctx, findings)
	if err != nil {
		t.Fatalf("InvestigatePackage failed: %v", err)
	}

	if v1, ok := verdicts[1]; !ok || !v1.Reachable || v1.Priority != models.PriorityP0 {
		t.Errorf("expected GHSA-reachable to be reachable P0 (severity HIGH + high confidence), got %+v (ok=%v)", v1, ok)
	}
	if v2, ok := verdicts[2]; !ok || v2.Reachable {
		t.Errorf("expected GHSA-unreachable to be unreachable, got %+v (ok=%v)", v2, ok)
	}
	if v3, ok := verdicts[3]; !ok || !v3.NeedsReview {
		t.Errorf("expected GHSA-bad-evidence with invalid line 999 to have NeedsReview=true, got %+v (ok=%v)", v3, ok)
	}
	if _, ok := verdicts[4]; ok {
		t.Errorf("expected GHSA-missing omitted from response to stay out of verdicts (remain DETECTED, never defaulted to unreachable)")
	}
}

func TestInvestigatePackage_InvalidJSONTriggersOneRetryThenFails(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	srcDir := filepath.Join(repoDir, "src")
	os.MkdirAll(srcDir, 0755)
	os.WriteFile(filepath.Join(srcDir, "index.js"), []byte("const _ = require('lodash');\n_.template(a, b);\n"), 0644)

	// Subcase 1: invalid JSON on call 1, valid JSON on retry call 2
	var calls int32
	serverRetrySuccess := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		text := "Here is my analysis without valid JSON"
		if n == 2 {
			text = `{"GHSA-1":{"reachable":false,"confidence":"high","evidence":[],"priority":"P3","fix_version":"4.17.21","upgrade_type":"patch","breaking_risk":"low","reasoning":"safe"}}`
		}
		resp := map[string]interface{}{
			"candidates": []map[string]interface{}{
				{"content": map[string]interface{}{"parts": []map[string]interface{}{{"text": text}}}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	defer serverRetrySuccess.Close()

	ag := New("test-key", "gemini-test", 5, 30, nil)
	ag.BackoffFunc = func(int) time.Duration { return 0 }
	ag.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = serverRetrySuccess.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}
	ag.SetRepoDir(repoDir)

	var llmCalls int
	ag.OnLLMCall = func(findingID *int64, step int, model, status string) {
		llmCalls++
	}

	findings := []*models.Finding{
		{ID: 10, Package: "lodash", CurrentVersion: "4.17.19", AdvisoryID: "GHSA-1", FixVersion: "4.17.21", Severity: "HIGH"},
	}

	verdicts, err := ag.InvestigatePackage(ctx, findings)
	if err != nil {
		t.Fatalf("expected retry to succeed, got error: %v", err)
	}
	if llmCalls != 2 || atomic.LoadInt32(&calls) != 2 {
		t.Errorf("expected exactly 2 calls (initial + 1 retry), got llmCalls=%d serverCalls=%d", llmCalls, atomic.LoadInt32(&calls))
	}
	if verdicts[10] == nil || verdicts[10].Reachable {
		t.Errorf("expected parsed unreachable verdict after retry, got %+v", verdicts[10])
	}

	// Subcase 2: invalid JSON on both initial and retry -> returns error (triggers NEEDS_REVIEW in orchestrator)
	var failCalls int32
	serverAlwaysInvalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&failCalls, 1)
		resp := map[string]interface{}{
			"candidates": []map[string]interface{}{
				{"content": map[string]interface{}{"parts": []map[string]interface{}{{"text": "{not: valid json"}}}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	defer serverAlwaysInvalid.Close()

	ag2 := New("test-key", "gemini-test", 5, 30, nil)
	ag2.BackoffFunc = func(int) time.Duration { return 0 }
	ag2.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = serverAlwaysInvalid.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}
	ag2.SetRepoDir(repoDir)

	_, err = ag2.InvestigatePackage(ctx, findings)
	if err == nil {
		t.Fatalf("expected error after invalid JSON on retry, got nil")
	}
	if atomic.LoadInt32(&failCalls) != 2 {
		t.Errorf("expected exactly 2 calls before failing, got %d", atomic.LoadInt32(&failCalls))
	}
}
