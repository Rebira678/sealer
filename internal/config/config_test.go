package config

import (
	"os"
	"testing"
)

// TestLoad_RejectsZeroAgentTimeout proves that production config rejects
// AGENT_TIMEOUT_SECONDS=0 (or any non-positive value).
// "Zero means no timeout" is test-only behaviour; production must always
// have a positive deadline.
func TestLoad_RejectsZeroAgentTimeout(t *testing.T) {
	// Set required env vars so only the timeout is the failing condition.
	t.Setenv("GITHUB_TOKEN", "tok")
	t.Setenv("GITHUB_OWNER", "owner")
	t.Setenv("GITHUB_REPO", "repo")
	t.Setenv("GEMINI_API_KEY", "key")
	t.Setenv("AGENT_TIMEOUT_SECONDS", "0")
	// Prevent loading real .env
	os.Remove(".env") // no-op if absent

	_, err := Load()
	if err == nil {
		t.Fatal("expected Load() to return an error when AGENT_TIMEOUT_SECONDS=0, got nil")
	}
	t.Logf("Got expected error: %v", err)
}

// TestLoad_DefaultTimeoutIsPositive proves that Load() with no
// AGENT_TIMEOUT_SECONDS set returns the 120s default.
func TestLoad_DefaultTimeoutIsPositive(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "tok")
	t.Setenv("GITHUB_OWNER", "owner")
	t.Setenv("GITHUB_REPO", "repo")
	t.Setenv("GEMINI_API_KEY", "key")
	t.Setenv("AGENT_TIMEOUT_SECONDS", "") // unset → default

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed unexpectedly: %v", err)
	}
	if cfg.AgentTimeoutSecs <= 0 {
		t.Errorf("expected positive AgentTimeoutSecs, got %d", cfg.AgentTimeoutSecs)
	}
	if cfg.AgentTimeoutSecs != 120 {
		t.Errorf("expected default 120, got %d", cfg.AgentTimeoutSecs)
	}
	if cfg.ScanTimeoutMinutes != 15 {
		t.Errorf("expected default 15 minutes scan timeout, got %d", cfg.ScanTimeoutMinutes)
	}
}

// TestLoad_RejectsZeroScanTimeoutMinutes proves that production config rejects
// SCAN_TIMEOUT_MINUTES=0 or negative.
func TestLoad_RejectsZeroScanTimeoutMinutes(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "tok")
	t.Setenv("GITHUB_OWNER", "owner")
	t.Setenv("GITHUB_REPO", "repo")
	t.Setenv("GEMINI_API_KEY", "key")
	t.Setenv("SCAN_TIMEOUT_MINUTES", "0")

	_, err := Load()
	if err == nil {
		t.Fatal("expected Load() to return an error when SCAN_TIMEOUT_MINUTES=0, got nil")
	}
	t.Logf("Got expected error: %v", err)
}

// TestLoad_RejectsTemplatePlaceholders proves that unedited placeholders
// from .env.example are rejected with a clear missing variables error.
func TestLoad_RejectsTemplatePlaceholders(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "github_pat_YOUR_TOKEN_HERE")
	t.Setenv("GITHUB_OWNER", "your-github-username")
	t.Setenv("GITHUB_REPO", "your-demo-repo-name")
	t.Setenv("GEMINI_API_KEY", "your-gemini-api-key-here")

	_, err := Load()
	if err == nil {
		t.Fatal("expected Load() to reject placeholders, got nil")
	}
	t.Logf("Got expected error: %v", err)
}

// TestLoad_CustomScanTimeoutMinutes proves SCAN_TIMEOUT_MINUTES is respected.
func TestLoad_CustomScanTimeoutMinutes(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "tok")
	t.Setenv("GITHUB_OWNER", "owner")
	t.Setenv("GITHUB_REPO", "repo")
	t.Setenv("GEMINI_API_KEY", "key")
	t.Setenv("SCAN_TIMEOUT_MINUTES", "20")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if cfg.ScanTimeoutMinutes != 20 {
		t.Errorf("expected 20 minutes scan timeout, got %d", cfg.ScanTimeoutMinutes)
	}
}
