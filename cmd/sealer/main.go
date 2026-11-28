// Package main is the entry point for Sealer.
package main

import (
	"context"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rebira/sealer/internal/api"
	"github.com/rebira/sealer/internal/audit"
	"github.com/rebira/sealer/internal/config"
	"github.com/rebira/sealer/internal/db"
	"github.com/rebira/sealer/internal/orchestrator"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("🔒 Sealer starting...")

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	database, err := db.New(cfg.DatabasePath)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer database.Close()

	if err := database.RecomputePriorities(context.Background()); err != nil {
		log.Printf("Warning: failed to recompute priorities on startup: %v", err)
	}

	repo, err := database.UpsertRepository(context.Background(), cfg.GitHubOwner, cfg.GitHubRepo, "observe")
	if err != nil {
		log.Fatalf("Failed to ensure repository: %v", err)
	}
	log.Printf("Tracking repository: %s/%s (id=%d, autonomy=%s)", repo.Owner, repo.Name, repo.ID, repo.AutonomyLevel)

	auditLogger := audit.New(database.DB)

	orch := orchestrator.New(cfg, database, auditLogger, repo.ID)

	handlers := &api.Handlers{
		DB:     database,
		Audit:  auditLogger,
		RepoID: repo.ID,
		ScanFunc: func() error {
			return orch.RunScan()
		},
		ApproveFunc: func(findingID int64) error {
			return orch.ApproveFinding(context.Background(), findingID)
		},
		RevertFunc: func(findingID int64) error {
			return orch.RevertFinding(findingID)
		},
		ResetFunc: func(findingID int64) error {
			_, err := orch.ResetFinding(context.Background(), findingID)
			return err
		},
		ReopenFunc: func(findingID int64) error {
			_, err := orch.ReopenFinding(context.Background(), findingID)
			return err
		},
		PolicyFunc: func() error {
			orch.ApplyPolicies(context.Background())
			orch.OpenApprovedPRs(context.Background())
			return nil
		},
		DigestFunc: func() error {
			return orch.SendWeeklyDigest()
		},
	}

	// Serve frontend from web/dist if built
	var frontendFS fs.FS
	if info, err := os.Stat("web/dist"); err == nil && info.IsDir() {
		frontendFS = os.DirFS("web/dist")
		log.Println("Serving frontend from web/dist")
	} else {
		log.Println("No frontend build found — API-only mode")
	}

	router := api.NewRouter(handlers, frontendFS, cfg.APIToken)

	// Bind strictly to 127.0.0.1 for local security isolation
	addr := fmt.Sprintf("127.0.0.1:%s", cfg.Port)
	srv := &http.Server{
		Addr:         addr,
		Handler:      router,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 120 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// Scheduler: periodic rescan
	go func() {
		interval := time.Duration(cfg.ScanIntervalHours) * time.Hour
		if cfg.ScanIntervalSeconds > 0 {
			interval = time.Duration(cfg.ScanIntervalSeconds) * time.Second
		}
		if interval <= 0 {
			return
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for range ticker.C {
			log.Printf("⏰ Scheduled rescan triggered (interval=%v)", interval)
			if err := orch.RunScan(); err != nil {
				log.Printf("Scheduled scan error: %v", err)
			}
		}
	}()

	// Scheduler: periodic digest email (default: 7 days, configurable via DIGEST_INTERVAL_SECONDS)
	go func() {
		digestInterval := time.Duration(cfg.DigestIntervalHours) * time.Hour
		if cfg.DigestIntervalSeconds > 0 {
			digestInterval = time.Duration(cfg.DigestIntervalSeconds) * time.Second
		}
		if digestInterval <= 0 {
			return
		}
		ticker := time.NewTicker(digestInterval)
		defer ticker.Stop()
		for range ticker.C {
			log.Printf("📧 Scheduled digest triggered (interval=%v)", digestInterval)
			if err := orch.SendWeeklyDigest("scheduler"); err != nil {
				log.Printf("Scheduled digest error: %v", err)
			}
		}
	}()

	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGTERM)

	go func() {
		log.Printf("🚀 Sealer listening on http://%s", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	<-done
	log.Println("Shutting down gracefully...")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Fatalf("Shutdown error: %v", err)
	}
	log.Println("Sealer stopped.")
}
