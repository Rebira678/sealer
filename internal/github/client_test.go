package ghclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type roundTripperFunc func(req *http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// 1. No run found yet -> pending
func TestGetWorkflowRunStatus_NoRunFound_ReturnsPending(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"total_count":0,"workflow_runs":[]}`))
	}))
	defer server.Close()

	client := New("token", "owner", "repo")
	client.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = server.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}

	status, run, err := client.GetWorkflowRunStatus(context.Background(), "commitsha12345678901234567890123456789012")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != "pending" {
		t.Errorf("expected 'pending' when no runs exist, got '%s'", status)
	}
	if run != nil {
		t.Errorf("expected nil run, got %+v", run)
	}
}

// 2. Run status queued or in_progress -> pending
func TestGetWorkflowRunStatus_InProgress_ReturnsPending(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"total_count":1,"workflow_runs":[{"id":123,"name":"CI","status":"in_progress","conclusion":null,"head_sha":"abc"}]}`))
	}))
	defer server.Close()

	client := New("token", "owner", "repo")
	client.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = server.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}

	status, run, err := client.GetWorkflowRunStatus(context.Background(), "commitsha12345678901234567890123456789012")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != "pending" {
		t.Errorf("expected 'pending' when in_progress, got '%s'", status)
	}
	if run == nil || run.ID != 123 {
		t.Errorf("expected run ID 123, got %+v", run)
	}
}

// 3. Run status completed with conclusion success -> passed
func TestGetWorkflowRunStatus_Success_ReturnsPassed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"total_count":1,"workflow_runs":[{"id":456,"name":"CI","status":"completed","conclusion":"success","head_sha":"abc","html_url":"https://github.com/run/456"}]}`))
	}))
	defer server.Close()

	client := New("token", "owner", "repo")
	client.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = server.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}

	status, run, err := client.GetWorkflowRunStatus(context.Background(), "commitsha12345678901234567890123456789012")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != "passed" {
		t.Errorf("expected 'passed' when completed with success, got '%s'", status)
	}
	if run == nil || run.Conclusion != "success" {
		t.Errorf("expected success conclusion, got %+v", run)
	}
}

// 4. Run status completed with conclusion failure / cancelled / timed_out -> failed
func TestGetWorkflowRunStatus_FailureConclusions_ReturnsFailed(t *testing.T) {
	conclusions := []string{"failure", "cancelled", "timed_out", "action_required"}

	for _, concl := range conclusions {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"total_count":1,"workflow_runs":[{"id":789,"name":"CI","status":"completed","conclusion":"` + concl + `","head_sha":"abc"}]}`))
		}))

		client := New("token", "owner", "repo")
		client.HTTPClient = &http.Client{
			Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				req.URL.Scheme = "http"
				req.URL.Host = server.Listener.Addr().String()
				return http.DefaultTransport.RoundTrip(req)
			}),
		}

		status, run, err := client.GetWorkflowRunStatus(context.Background(), "commitsha12345678901234567890123456789012")
		server.Close()

		if err != nil {
			t.Fatalf("unexpected error for %s: %v", concl, err)
		}
		if status != "failed" {
			t.Errorf("expected 'failed' for conclusion %s, got '%s'", concl, status)
		}
		if run == nil || run.Conclusion != concl {
			t.Errorf("expected run conclusion %s, got %+v", concl, run)
		}
	}
}

// 5. Fallback from event=pull_request to event=push
func TestGetWorkflowRunStatus_FallbackToPushEvent(t *testing.T) {
	var pullRequestQueried bool
	var pushQueried bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)

		if strings.Contains(r.URL.RawQuery, "event=pull_request") {
			pullRequestQueried = true
			w.Write([]byte(`{"total_count":0,"workflow_runs":[]}`))
			return
		}
		if strings.Contains(r.URL.RawQuery, "event=push") {
			pushQueried = true
			w.Write([]byte(`{"total_count":1,"workflow_runs":[{"id":999,"name":"CI","status":"completed","conclusion":"success","head_sha":"abc"}]}`))
			return
		}
		w.Write([]byte(`{"total_count":0,"workflow_runs":[]}`))
	}))
	defer server.Close()

	client := New("token", "owner", "repo")
	client.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = server.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(req)
		}),
	}

	status, run, err := client.GetWorkflowRunStatus(context.Background(), "commitsha12345678901234567890123456789012")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !pullRequestQueried {
		t.Error("expected pull_request event to be queried first")
	}
	if !pushQueried {
		t.Error("expected push event to be queried when pull_request returned 0 runs")
	}
	if status != "passed" {
		t.Errorf("expected 'passed', got '%s'", status)
	}
	if run == nil || run.ID != 999 {
		t.Errorf("expected run ID 999, got %+v", run)
	}
}
