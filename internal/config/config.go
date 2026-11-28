// Package config loads and validates environment-based configuration.
// It automatically reads a .env file from the working directory if present.
package config

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
)

// Config holds all application configuration loaded from environment variables.
type Config struct {
	// Server
	Port         string
	DatabasePath string
	APIToken     string

	// GitHub
	GitHubToken string
	GitHubOwner string
	GitHubRepo  string

	// Gemini
	GeminiAPIKey string
	GeminiModel  string

	// Discord (optional)
	DiscordWebhookURL string

	// Resend (optional)
	ResendAPIKey    string
	ResendFromEmail string
	ResendToEmail   string

	// Agent
	AgentStepLimit   int
	AgentTimeoutSecs int

	// Scheduler
	ScanTimeoutMinutes    int
	ScanIntervalHours     int
	ScanIntervalSeconds   int
	DigestIntervalHours   int
	DigestIntervalSeconds int
}

// Load reads configuration from environment variables.
// It first loads a .env file from the working directory if one exists.
// Required: GITHUB_TOKEN, GITHUB_OWNER, GITHUB_REPO, GEMINI_API_KEY.
func Load() (*Config, error) {
	// Load .env file if present (does not override existing env vars)
	if err := loadDotEnv(".env"); err != nil {
		log.Printf("Note: could not load .env file: %v", err)
	}

	cfg := &Config{}

	// Required
	var missing []string
	cfg.GitHubToken = os.Getenv("GITHUB_TOKEN")
	if isUnset(cfg.GitHubToken) {
		missing = append(missing, "GITHUB_TOKEN")
	}
	cfg.GitHubOwner = os.Getenv("GITHUB_OWNER")
	if isUnset(cfg.GitHubOwner) {
		missing = append(missing, "GITHUB_OWNER")
	}
	cfg.GitHubRepo = os.Getenv("GITHUB_REPO")
	if isUnset(cfg.GitHubRepo) {
		missing = append(missing, "GITHUB_REPO")
	}
	cfg.GeminiAPIKey = os.Getenv("GEMINI_API_KEY")
	if isUnset(cfg.GeminiAPIKey) {
		missing = append(missing, "GEMINI_API_KEY")
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("missing required environment variables: %v\n\nHint: copy .env.example to .env and fill in real values", missing)
	}

	// Optional with defaults
	cfg.Port = getEnvDefault("PORT", "8080")
	cfg.DatabasePath = getEnvDefault("DATABASE_PATH", "./sealer.db")
	cfg.APIToken = os.Getenv("API_TOKEN")
	cfg.GeminiModel = getEnvDefault("GEMINI_MODEL", "gemini-3.5-flash-lite")
	cfg.DiscordWebhookURL = os.Getenv("DISCORD_WEBHOOK_URL")
	cfg.ResendAPIKey = os.Getenv("RESEND_API_KEY")
	cfg.ResendFromEmail = os.Getenv("RESEND_FROM_EMAIL")
	cfg.ResendToEmail = os.Getenv("RESEND_TO_EMAIL")

	cfg.AgentStepLimit = getEnvInt("AGENT_STEP_LIMIT", 8)
	cfg.AgentTimeoutSecs = getEnvInt("AGENT_TIMEOUT_SECONDS", 120)
	if cfg.AgentTimeoutSecs <= 0 {
		return nil, fmt.Errorf("AGENT_TIMEOUT_SECONDS must be a positive integer (got %d); set it in .env or unset it to use the default of 120s", cfg.AgentTimeoutSecs)
	}
	cfg.ScanTimeoutMinutes = getEnvInt("SCAN_TIMEOUT_MINUTES", 15)
	if cfg.ScanTimeoutMinutes <= 0 {
		return nil, fmt.Errorf("SCAN_TIMEOUT_MINUTES must be a positive integer (got %d); set it in .env or unset it to use the default of 15m", cfg.ScanTimeoutMinutes)
	}
	cfg.ScanIntervalHours = getEnvInt("SCAN_INTERVAL_HOURS", 24)
	cfg.ScanIntervalSeconds = getEnvInt("SCAN_INTERVAL_SECONDS", 0)
	cfg.DigestIntervalHours = getEnvInt("DIGEST_INTERVAL_HOURS", 168)
	cfg.DigestIntervalSeconds = getEnvInt("DIGEST_INTERVAL_SECONDS", 0)

	return cfg, nil
}

// loadDotEnv reads key=value pairs from a .env file and sets them as
// environment variables. It does NOT override variables that are already set.
func loadDotEnv(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // .env is optional
		}
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Skip blank lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Split on first '='
		idx := strings.IndexByte(line, '=')
		if idx < 0 {
			continue
		}

		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])

		// Strip surrounding quotes
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') ||
				(val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}

		// Set from .env only if not already set in environment
		if key != "" && os.Getenv(key) == "" {
			os.Setenv(key, val)
		}
	}

	return scanner.Err()
}

// isUnset reports true if a required environment variable is empty or contains
// an unconfigured template placeholder (e.g. from .env.example).
func isUnset(v string) bool {
	s := strings.TrimSpace(v)
	if s == "" {
		return true
	}
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "your-") || strings.HasSuffix(lower, "_here") || strings.Contains(lower, "your_")
}

func getEnvDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
