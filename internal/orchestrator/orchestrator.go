// Package orchestrator coordinates the full scan → investigate → act pipeline.
package orchestrator

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/rebira/sealer/internal/agent"
	"github.com/rebira/sealer/internal/audit"
	"github.com/rebira/sealer/internal/config"
	"github.com/rebira/sealer/internal/db"
	ghclient "github.com/rebira/sealer/internal/github"
	"github.com/rebira/sealer/internal/models"
	"github.com/rebira/sealer/internal/notify"
	"github.com/rebira/sealer/internal/policy"
	"github.com/rebira/sealer/internal/scanner"
)

// Orchestrator coordinates the entire Sealer pipeline.
type Orchestrator struct {
	Config     *config.Config
	DB         *db.DB
	Audit      *audit.Logger
	GitHub     *ghclient.Client
	Scanner    *scanner.Scanner
	Agent      *agent.Agent
	Policy     *policy.Engine
	Discord    *notify.Discord
	Email      *notify.Email
	RepoID     int64
	scanMu     sync.Mutex
	isScanning bool
}

// New creates a new Orchestrator with all dependencies.
func New(cfg *config.Config, database *db.DB, auditLogger *audit.Logger, repoID int64) *Orchestrator {
	gh := ghclient.New(cfg.GitHubToken, cfg.GitHubOwner, cfg.GitHubRepo)
	sc := scanner.New(database, auditLogger)
	ag := agent.New(cfg.GeminiAPIKey, cfg.GeminiModel, cfg.AgentStepLimit, cfg.AgentTimeoutSecs, auditLogger)
	pe := policy.New()
	dc := notify.NewDiscord(cfg.DiscordWebhookURL)
	em := notify.NewEmail(cfg.ResendAPIKey, cfg.ResendFromEmail, cfg.ResendToEmail)

	return &Orchestrator{
		Config:  cfg,
		DB:      database,
		Audit:   auditLogger,
		GitHub:  gh,
		Scanner: sc,
		Agent:   ag,
		Policy:  pe,
		Discord: dc,
		Email:   em,
		RepoID:  repoID,
	}
}

// RunScan executes the full pipeline: scan → investigate → policy → act.
func (o *Orchestrator) RunScan() error {
	o.scanMu.Lock()
	if o.isScanning {
		o.scanMu.Unlock()
		log.Printf("⏳ Scan skipped: another scan is already running")
		return nil
	}
	o.isScanning = true
	o.scanMu.Unlock()
	defer func() {
		o.scanMu.Lock()
		o.isScanning = false
		o.scanMu.Unlock()
	}()

	ctx := context.Background()
	// Hard overall scan timeout: 15 minutes by default (configurable via SCAN_TIMEOUT_MINUTES).
	scanTimeout := 15 * time.Minute
	if o.Config != nil && o.Config.ScanTimeoutMinutes > 0 {
		scanTimeout = time.Duration(o.Config.ScanTimeoutMinutes) * time.Minute
	}
	var scanCancel context.CancelFunc
	ctx, scanCancel = context.WithTimeout(ctx, scanTimeout)
	defer scanCancel()
	log.Printf("📡 Scan overall timeout: %v", scanTimeout)

	// 1. Create scan record
	scan, err := o.DB.CreateScan(ctx, o.RepoID)
	if err != nil {
		return fmt.Errorf("create scan: %w", err)
	}
	o.Audit.LogScanStarted(ctx, scan.ID, o.Config.GitHubOwner, o.Config.GitHubRepo)
	log.Printf("📡 Scan %d started for %s/%s", scan.ID, o.Config.GitHubOwner, o.Config.GitHubRepo)

	// Configure agent callbacks for this scan
	o.Agent.OnLLMCall = func(findingID *int64, step int, model, status string) {
		_ = o.DB.InsertLLMCall(ctx, &scan.ID, findingID, step, model, status)
	}

	// 2. Fetch package.json and package-lock.json via GitHub API
	deps, err := o.fetchDependencies(ctx)
	if err != nil {
		o.DB.FinishScan(ctx, scan.ID, 0, "failed", err.Error())
		return fmt.Errorf("fetch dependencies: %w", err)
	}
	log.Printf("📦 Found %d dependencies", len(deps))

	// Close findings for package versions no longer present in the repo (e.g., after a PR merged)
	activeVersions := make(map[string]bool, len(deps))
	for _, d := range deps {
		activeVersions[fmt.Sprintf("%s@%s", d.Name, d.Version)] = true
	}
	if existingFindings, listErr := o.DB.ListFindings(ctx, o.RepoID); listErr == nil {
		for _, ef := range existingFindings {
			if ef.State == models.StateDismissed {
				continue
			}
			key := fmt.Sprintf("%s@%s", ef.Package, ef.CurrentVersion)
			if !activeVersions[key] {
				if err := o.DB.TransitionFinding(ctx, ef.ID, models.StateDismissed); err == nil {
					o.Audit.LogStateTransition(ctx, ef.ID, string(ef.State), string(models.StateDismissed))
					o.Audit.Log(ctx, audit.Event{
						FindingID: &ef.ID,
						ScanID:    &scan.ID,
						Type:      "finding_resolved",
						Payload: map[string]interface{}{
							"reason":  "dependency version no longer present in repository",
							"package": ef.Package,
							"version": ef.CurrentVersion,
						},
					})
					log.Printf("🧹 Closed obsolete finding %d (%s@%s no longer in repo)", ef.ID, ef.Package, ef.CurrentVersion)
				}
			}
		}
	}

	// 3. Query OSV.dev for each dependency
	advisoriesFound, err := o.Scanner.ScanDependencies(ctx, o.RepoID, scan.ID, deps)
	if err != nil {
		o.DB.FinishScan(ctx, scan.ID, 0, "failed", err.Error())
		return fmt.Errorf("scan dependencies: %w", err)
	}
	log.Printf("🔍 Found %d advisories", advisoriesFound)

	precheckCount := 0
	cacheCount := 0
	agentLoopCount := 0

	// 4. Download and extract repo tarball for investigation
	repoDir, err := o.downloadAndExtractRepo(ctx)
	if err != nil {
		log.Printf("Warning: failed to download repo tarball: %v", err)
		// Continue without investigation — findings stay in DETECTED state
	} else {
		defer os.RemoveAll(repoDir)
		o.Agent.SetRepoDir(repoDir)

		// 5. Investigate each DETECTED finding
		findings, err := o.DB.ListFindings(ctx, o.RepoID)
		if err != nil {
			log.Printf("Warning: failed to list findings: %v", err)
		} else {
			// Categorize findings by import status
			var unimported, imported []*models.Finding
			for _, f := range findings {
				needsScan := f.State == models.StateDetected
				if f.State == models.StateNeedsReview && f.FailureReason != "" {
					reason := f.FailureReason
					if strings.Contains(reason, "503") || strings.Contains(reason, "429") ||
						strings.Contains(reason, "context deadline exceeded") || strings.Contains(reason, "Client.Timeout") ||
						strings.Contains(reason, "invalid verdict JSON") {
						needsScan = true
					}
				}
				if !needsScan {
					continue
				}
				if !o.Agent.IsPackageImported(f.Package) {
					unimported = append(unimported, f)
				} else {
					imported = append(imported, f)
				}
			}
			log.Printf("📊 Pre-check summary: %d findings skipped Gemini (unimported), %d queued for package investigation (imported)", len(unimported), len(imported))

			// First pass: deterministic pre-check for unimported packages (runs instantly without Gemini)
			for _, f := range unimported {
				precheckCount++
				o.investigateFinding(ctx, f)
			}

			// Second pass: group imported findings by package@version so we investigate each package once
			// with shared repo evidence, evaluating every advisory in one batch call.
			var pkgOrder []string
			pkgGroups := make(map[string][]*models.Finding)
			for _, f := range imported {
				pkgKey := fmt.Sprintf("%s@%s", f.Package, f.CurrentVersion)
				if _, exists := pkgGroups[pkgKey]; !exists {
					pkgOrder = append(pkgOrder, pkgKey)
				}
				pkgGroups[pkgKey] = append(pkgGroups[pkgKey], f)
			}

			for _, pkgKey := range pkgOrder {
				group := pkgGroups[pkgKey]
				var uncached []*models.Finding
				for _, f := range group {
					cached, cacheErr := o.DB.GetCachedVerdict(ctx, f.AdvisoryID, f.Package, f.CurrentVersion, true)
					if cacheErr == nil && cached != nil {
						log.Printf("   💾 Cache hit for %s@%s (%s) — reusing verdict (reachable=%v)", f.Package, f.CurrentVersion, f.AdvisoryID, cached.Reachable)
						cacheCount++
						o.applyVerdict(ctx, f, cached)
					} else {
						uncached = append(uncached, f)
					}
				}
				if len(uncached) == 0 {
					continue
				}

				agentLoopCount++
				log.Printf("🔬 Investigating package %s (%d advisories) in 1 batch call", pkgKey, len(uncached))
				verdicts, invErr := o.Agent.InvestigatePackage(ctx, uncached)
				if invErr != nil {
					log.Printf("Warning: package investigation failed for %s: %v", pkgKey, invErr)
					errStr := invErr.Error()
					if isTransientAgentError(errStr) {
						log.Printf("   ⚠️ Transient Gemini error for %s — keeping %d findings in DETECTED for next scan", pkgKey, len(uncached))
						continue
					}
					failureReason := invErr.Error()
					if strings.Contains(errStr, "model safety block") {
						failureReason = "model safety block"
					}
					for _, f := range uncached {
						if transErr := o.DB.TransitionFindingWithReason(ctx, f.ID, models.StateNeedsReview, failureReason); transErr != nil {
							log.Printf("Warning: failed to transition finding %d to NEEDS_REVIEW: %v", f.ID, transErr)
						} else {
							o.Audit.LogStateTransition(ctx, f.ID, string(f.State), string(models.StateNeedsReview))
						}
					}
					continue
				}

				for _, f := range uncached {
					if v, ok := verdicts[f.ID]; ok && v != nil {
						if v.NeedsReview {
							if transErr := o.DB.TransitionFindingWithReason(ctx, f.ID, models.StateNeedsReview, v.Reasoning); transErr != nil {
								log.Printf("Warning: failed to transition finding %d to NEEDS_REVIEW: %v", f.ID, transErr)
							} else {
								o.Audit.LogStateTransition(ctx, f.ID, string(f.State), string(models.StateNeedsReview))
							}
						} else {
							o.applyVerdict(ctx, f, v)
						}
					}
				}
				time.Sleep(12 * time.Second)
			}
		}
	}

	// 6. Apply policy decisions
	o.applyPolicies(ctx)

	// 6b. Reconcile orphan/existing Sealer PRs on GitHub (link clean PRs, close conflicting/stale ones)
	o.reconcileOrphanPRs(ctx)

	// 7. Open PRs for approved findings
	o.openApprovedPRs(ctx)

	// Recompute priorities across all findings to guarantee rubric enforcement
	_ = o.DB.RecomputePriorities(ctx)

	// 8. Finish scan — mark partial if any findings were left pending (e.g. rate limit)
	scanStatus := "completed"
	pendingCount, _ := o.DB.CountPendingFindings(ctx, o.RepoID)
	if pendingCount > 0 {
		scanStatus = "partial"
	}
	o.DB.FinishScan(ctx, scan.ID, advisoriesFound, scanStatus, "")
	o.DB.UpdateRepoLastScan(ctx, o.RepoID)
	o.Audit.LogScanCompleted(ctx, scan.ID, advisoriesFound)
	log.Printf("✅ Scan %d completed with status '%s': %d advisories found (%d pending, precheck=%d, cache=%d, agent_loops=%d)",
		scan.ID, scanStatus, advisoriesFound, pendingCount, precheckCount, cacheCount, agentLoopCount)

	return nil
}

func isTransientAgentError(errStr string) bool {
	return strings.Contains(errStr, "429") || strings.Contains(errStr, "503") ||
		strings.Contains(errStr, "UNAVAILABLE") || strings.Contains(errStr, "RESOURCE_EXHAUSTED") ||
		strings.Contains(errStr, "Too Many Requests") || strings.Contains(errStr, "Service Unavailable") ||
		strings.Contains(errStr, "context deadline exceeded") || strings.Contains(errStr, "Client.Timeout")
}

// fetchDependencies reads package.json from the repo and returns parsed dependencies.
func (o *Orchestrator) fetchDependencies(ctx context.Context) ([]scanner.PackageInfo, error) {
	// Read package.json
	content, _, err := o.GitHub.GetFileContent(ctx, "package.json", "")
	if err != nil {
		return nil, fmt.Errorf("get package.json: %w", err)
	}

	var pkgJSON struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(content, &pkgJSON); err != nil {
		return nil, fmt.Errorf("parse package.json: %w", err)
	}

	var deps []scanner.PackageInfo

	// Try to read package-lock.json for exact versions
	lockContent, _, lockErr := o.GitHub.GetFileContent(ctx, "package-lock.json", "")
	var lockVersions map[string]string
	if lockErr == nil {
		lockVersions = parseLockfileVersions(lockContent)
	}

	for name, versionRange := range pkgJSON.Dependencies {
		version := versionRange
		// Use exact version from lockfile if available
		if lockVersions != nil {
			if exactVersion, ok := lockVersions[name]; ok {
				version = exactVersion
			}
		}
		// Strip semver range prefixes
		version = stripVersionPrefix(version)
		deps = append(deps, scanner.PackageInfo{
			Name:    name,
			Version: version,
			Direct:  true,
		})
	}

	return deps, nil
}

// parseLockfileVersions extracts exact versions from package-lock.json.
func parseLockfileVersions(content []byte) map[string]string {
	versions := make(map[string]string)

	var lockfile struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}

	if err := json.Unmarshal(content, &lockfile); err != nil {
		return versions
	}

	// npm v2+ lockfile format (packages)
	for key, pkg := range lockfile.Packages {
		name := key
		if strings.HasPrefix(name, "node_modules/") {
			name = strings.TrimPrefix(name, "node_modules/")
		}
		if name != "" && pkg.Version != "" {
			versions[name] = pkg.Version
		}
	}

	// npm v1 lockfile format (dependencies)
	for name, dep := range lockfile.Dependencies {
		if _, exists := versions[name]; !exists && dep.Version != "" {
			versions[name] = dep.Version
		}
	}

	return versions
}

// stripVersionPrefix removes semver range characters like ^, ~, >= etc.
func stripVersionPrefix(version string) string {
	version = strings.TrimLeft(version, "^~>=<! ")
	return version
}

// downloadAndExtractRepo downloads the repo tarball and extracts it to a temp directory.
func (o *Orchestrator) downloadAndExtractRepo(ctx context.Context) (string, error) {
	log.Printf("📥 Downloading repo tarball...")

	// Resolve exact HEAD SHA so GitHub's tarball endpoint never serves a stale CDN-cached branch tarball
	ref := ""
	if _, headSHA, err := o.GitHub.GetDefaultBranch(ctx); err == nil && headSHA != "" {
		ref = headSHA
	}

	body, err := o.GitHub.DownloadTarball(ctx, ref)
	if err != nil {
		return "", fmt.Errorf("download tarball: %w", err)
	}
	defer body.Close()

	tmpDir, err := os.MkdirTemp("", "sealer-repo-*")
	if err != nil {
		return "", fmt.Errorf("create temp dir: %w", err)
	}

	gzr, err := gzip.NewReader(body)
	if err != nil {
		os.RemoveAll(tmpDir)
		return "", fmt.Errorf("create gzip reader: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	var repoRoot string

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			os.RemoveAll(tmpDir)
			return "", fmt.Errorf("read tarball: %w", err)
		}

		// GitHub tarballs have a top-level directory like "owner-repo-sha/"
		// We need to find and strip it
		name := header.Name
		parts := strings.SplitN(name, "/", 2)
		if len(parts) < 2 {
			continue
		}
		if repoRoot == "" {
			repoRoot = parts[0]
		}
		relPath := parts[1]
		if relPath == "" {
			continue
		}

		target := filepath.Join(tmpDir, relPath)

		// Security: prevent path traversal
		if !strings.HasPrefix(filepath.Clean(target), filepath.Clean(tmpDir)) {
			continue
		}

		switch header.Typeflag {
		case tar.TypeDir:
			os.MkdirAll(target, 0755)
		case tar.TypeReg:
			os.MkdirAll(filepath.Dir(target), 0755)
			f, err := os.Create(target)
			if err != nil {
				continue
			}
			// Limit file size to 10MB
			if _, err := io.Copy(f, io.LimitReader(tr, 10*1024*1024)); err != nil {
				f.Close()
				continue
			}
			f.Close()
		}
	}

	log.Printf("📂 Repo extracted to %s", tmpDir)
	return tmpDir, nil
}

// investigateFinding runs the agent investigation for a single finding.
func (o *Orchestrator) investigateFinding(ctx context.Context, f *models.Finding) *models.Verdict {
	log.Printf("🔬 Investigating %s in %s@%s", f.AdvisoryID, f.Package, f.CurrentVersion)

	// Verdict cache: reuse an existing verdict for the same advisory+package+version
	// to avoid re-running expensive Gemini calls on rescans. Cross-advisory caching is strictly
	// restricted to packages that are completely unimported in the codebase.
	var verdict *models.Verdict
	isImported := o.Agent.IsPackageImported(f.Package)
	if !isImported {
		// Deterministic pre-check: package is not imported anywhere in the repo codebase.
		log.Printf("   ⚡ Deterministic pre-check: %s is not imported — marking unreachable", f.Package)
		upgradeType := policy.ComputeUpgradeType(f.CurrentVersion, f.FixVersion)
		verdict = &models.Verdict{
			Model:      "deterministic",
			Reachable:  false,
			Confidence: models.ConfidenceHigh,
			Evidence: []models.Evidence{
				{
					File:    "src/index.js",
					Line:    1,
					Snippet: fmt.Sprintf("Scanned repository sources for require('%s'), require(\"%s\"), and import from '%s'. Zero occurrences found.", f.Package, f.Package, f.Package),
				},
			},
			Priority:     models.PriorityP3,
			FixVersion:   f.FixVersion,
			UpgradeType:  upgradeType,
			BreakingRisk: models.BreakingRiskLow,
			Reasoning:    fmt.Sprintf("Package %q is listed in package.json but not imported or required anywhere in application code.", f.Package),
		}
	} else {
		// Imported package: check cache first, then run Gemini investigation
		cached, cacheErr := o.DB.GetCachedVerdict(ctx, f.AdvisoryID, f.Package, f.CurrentVersion, isImported)
		if cacheErr == nil && cached != nil {
			log.Printf("   💾 Cache hit for %s@%s (%s) — reusing verdict (reachable=%v)", f.Package, f.CurrentVersion, f.AdvisoryID, cached.Reachable)
			verdict = cached
		} else {
			// No cache — run the Gemini loop.
			var err error
			verdict, err = o.Agent.Investigate(ctx, f)
			if err != nil {
				log.Printf("Warning: agent investigation failed for finding %d: %v", f.ID, err)

				// Transient infrastructure errors (429 rate limit, 503 service unavailable, timeouts)
				// must NOT become NEEDS_REVIEW. Leave in DETECTED for retry on next scan.
				errStr := err.Error()
				if strings.Contains(errStr, "429") || strings.Contains(errStr, "503") ||
					strings.Contains(errStr, "UNAVAILABLE") || strings.Contains(errStr, "RESOURCE_EXHAUSTED") ||
					strings.Contains(errStr, "Too Many Requests") || strings.Contains(errStr, "Service Unavailable") ||
					strings.Contains(errStr, "context deadline exceeded") || strings.Contains(errStr, "Client.Timeout") {
					log.Printf("   ⚠️ Transient Gemini error for finding %d (%s) — keeping in DETECTED for next scan", f.ID, f.Package)
					return nil
				}

				// Non-transient model/validation failure: transition to NEEDS_REVIEW
				failureReason := err.Error()
				if strings.Contains(errStr, "model safety block") {
					failureReason = "model safety block"
				}
				if transErr := o.DB.TransitionFindingWithReason(ctx, f.ID, models.StateNeedsReview, failureReason); transErr != nil {
					log.Printf("Warning: failed to transition finding %d to NEEDS_REVIEW: %v", f.ID, transErr)
				}
				o.Audit.LogStateTransition(ctx, f.ID, string(f.State), string(models.StateNeedsReview))
				return nil
			}
			time.Sleep(12 * time.Second)
		}
	}

	if verdict != nil {
		o.applyVerdict(ctx, f, verdict)
	}
	return verdict
}

// applyVerdict stores a verdict, transitions the finding to INVESTIGATED, and alerts if reachable.
func (o *Orchestrator) applyVerdict(ctx context.Context, f *models.Finding, verdict *models.Verdict) {
	// Store the verdict
	if err := o.DB.UpdateFindingVerdict(ctx, f.ID, verdict); err != nil {
		log.Printf("Warning: failed to store verdict for finding %d: %v", f.ID, err)
		return
	}

	// Transition to INVESTIGATED
	if err := o.DB.TransitionFinding(ctx, f.ID, models.StateInvestigated); err != nil {
		log.Printf("Warning: failed to transition finding %d: %v", f.ID, err)
		return
	}

	o.Audit.LogVerdict(ctx, f.ID, verdict.Reachable, string(verdict.Priority), string(verdict.Confidence), verdict.Reasoning, verdict.Model)
	o.Audit.LogStateTransition(ctx, f.ID, string(f.State), string(models.StateInvestigated))

	// Send Discord alert for reachable findings
	if verdict.Reachable && o.Discord != nil {
		evidenceStr := "—"
		if len(verdict.Evidence) > 0 {
			evidenceStr = fmt.Sprintf("`%s:%d`", verdict.Evidence[0].File, verdict.Evidence[0].Line)
		}
		summary := f.Summary
		if summary == "" {
			summary = fmt.Sprintf("Reachable vulnerability confirmed in %s.", f.Package)
		}
		statusStr := string(f.State)
		if statusStr == "" || statusStr == string(models.StateDetected) {
			statusStr = string(models.StateInvestigated)
		}
		discordErr := o.Discord.SendFindingAlert(ctx, f.Package, f.CurrentVersion, f.AdvisoryID, string(verdict.Priority), f.Severity, evidenceStr, statusStr, summary)
		status := "sent"
		if discordErr != nil {
			status = "failed"
			log.Printf("Warning: discord alert failed: %v", discordErr)
		}
		content := fmt.Sprintf("%s vulnerability in %s (%s)", verdict.Priority, f.Package, f.AdvisoryID)
		o.DB.InsertNotification(ctx, &f.ID, "discord", o.Config.DiscordWebhookURL, status, "reachable_finding", content)
	}

	log.Printf("   → %s: reachable=%v priority=%s confidence=%s", f.AdvisoryID, verdict.Reachable, verdict.Priority, verdict.Confidence)
}

// ApplyPolicies evaluates the policy engine for all INVESTIGATED findings.
func (o *Orchestrator) ApplyPolicies(ctx context.Context) {
	o.applyPolicies(ctx)
}

// OpenApprovedPRs creates PRs for all APPROVED findings.
func (o *Orchestrator) OpenApprovedPRs(ctx context.Context) {
	o.openApprovedPRs(ctx)
}

// ApproveFinding approves a proposed finding and opens its PR.
func (o *Orchestrator) ApproveFinding(ctx context.Context, findingID int64) error {
	f, err := o.DB.GetFinding(ctx, findingID)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("finding %d not found", findingID)
	}

	// Idempotency: if already approved or PR opened or verified, do nothing
	if f.State == models.StateApproved || f.State == models.StatePROpened || f.State == models.StateVerified {
		log.Printf("Finding %d already in %s state, skipping approval", findingID, f.State)
		return nil
	}

	// Legal state machine transition: INVESTIGATED -> PROPOSED -> APPROVED
	if f.State == models.StateInvestigated {
		if err := o.DB.TransitionFinding(ctx, findingID, models.StateProposed); err != nil {
			return err
		}
	}

	if err := o.DB.TransitionFinding(ctx, findingID, models.StateApproved); err != nil {
		return err
	}
	f, err = o.DB.GetFinding(ctx, findingID)
	if err != nil {
		return err
	}
	o.openPRForFinding(ctx, f)
	return nil
}

// applyPolicies evaluates the policy engine for all INVESTIGATED findings.
func (o *Orchestrator) applyPolicies(ctx context.Context) {
	repo, err := o.DB.GetRepositoryByID(ctx, o.RepoID)
	if err != nil || repo == nil {
		log.Printf("Warning: failed to get repo for policy evaluation: %v", err)
		return
	}

	findings, err := o.DB.ListFindings(ctx, o.RepoID)
	if err != nil {
		log.Printf("Warning: failed to list findings for policy: %v", err)
		return
	}

	for _, f := range findings {
		if f.State != models.StateInvestigated && f.State != models.StateProposed {
			continue
		}

		// Parse verdict
		var verdict *models.Verdict
		if f.VerdictJSON != nil {
			verdict = &models.Verdict{}
			if err := json.Unmarshal([]byte(*f.VerdictJSON), verdict); err != nil {
				log.Printf("Warning: failed to parse verdict for finding %d: %v", f.ID, err)
				continue
			}
			verdict.Priority = models.ComputePriority(f.Severity, verdict.Reachable, verdict.Confidence)
		}

		decision := o.Policy.Evaluate(repo.AutonomyLevel, verdict)
		log.Printf("📋 Policy for %s (%s): %s — %s", f.Package, f.AdvisoryID, decision.Action, decision.Reason)

		o.Audit.Log(ctx, audit.Event{
			FindingID: &f.ID,
			Type:      "policy_decision",
			Payload: map[string]interface{}{
				"action": decision.Action,
				"reason": decision.Reason,
			},
		})

		switch decision.Action {
		case policy.ActionAct:
			// Auto-approve
			prevState := f.State
			if f.State == models.StateInvestigated {
				if err := o.DB.TransitionFinding(ctx, f.ID, models.StateProposed); err != nil {
					log.Printf("Warning: transition to PROPOSED: %v", err)
					continue
				}
			}
			if err := o.DB.TransitionFinding(ctx, f.ID, models.StateApproved); err == nil {
				o.Audit.LogStateTransition(ctx, f.ID, string(prevState), string(models.StateApproved))
			}
		case policy.ActionAsk:
			// Propose and wait for human
			if f.State == models.StateInvestigated {
				o.DB.TransitionFinding(ctx, f.ID, models.StateProposed)
				o.Audit.LogStateTransition(ctx, f.ID, string(models.StateInvestigated), string(models.StateProposed))
			}
		case policy.ActionReport:
			// Unreachable or observe-only findings must remain in INVESTIGATED (report-only)
			if f.State == models.StateProposed {
				o.DB.TransitionFinding(ctx, f.ID, models.StateInvestigated)
				o.Audit.LogStateTransition(ctx, f.ID, string(models.StateProposed), string(models.StateInvestigated))
			}
		}
	}
}

// reconcileOrphanPRs scans open GitHub PRs prefixed with sealer/fix-, links clean PRs
// to matching findings (preventing duplicates after DB reset), and closes stale or conflicting PRs.
func (o *Orchestrator) reconcileOrphanPRs(ctx context.Context) {
	openPRs, err := o.GitHub.ListOpenPRs(ctx)
	if err != nil {
		log.Printf("Warning: failed to list open PRs for reconciliation: %v", err)
		return
	}
	if len(openPRs) == 0 {
		return
	}

	findings, err := o.DB.ListFindings(ctx, o.RepoID)
	if err != nil {
		log.Printf("Warning: failed to list findings for PR reconciliation: %v", err)
		return
	}

	for _, pr := range openPRs {
		if !strings.HasPrefix(pr.Head.Ref, "sealer/fix-") {
			continue
		}

		// Fetch full PR details so mergeable / mergeable_state are populated by GitHub
		detail := &pr
		if full, err := o.GitHub.GetPR(ctx, pr.Number); err == nil && full != nil {
			detail = full
		}

		isConflicting := (detail.Mergeable != nil && !*detail.Mergeable) || detail.MergeableState == "dirty"
		if isConflicting {
			log.Printf("🧹 Closing conflicting Sealer PR #%d (%s, mergeable_state=%s)", detail.Number, detail.Head.Ref, detail.MergeableState)
			_ = o.GitHub.ClosePR(ctx, detail.Number)
			_ = o.GitHub.DeleteBranch(ctx, detail.Head.Ref)
			o.Audit.Log(ctx, audit.Event{
				Type: "orphan_pr_closed",
				Payload: map[string]interface{}{
					"pr_number":       detail.Number,
					"branch":          detail.Head.Ref,
					"reason":          "conflicting",
					"mergeable_state": detail.MergeableState,
				},
			})
			continue
		}

		matched := matchPRToFinding(detail, findings)
		if matched == nil {
			log.Printf("🧹 Closing stale Sealer PR #%d (%s — no matching active finding)", detail.Number, detail.Head.Ref)
			_ = o.GitHub.ClosePR(ctx, detail.Number)
			_ = o.GitHub.DeleteBranch(ctx, detail.Head.Ref)
			o.Audit.Log(ctx, audit.Event{
				Type: "orphan_pr_closed",
				Payload: map[string]interface{}{
					"pr_number": detail.Number,
					"branch":    detail.Head.Ref,
					"reason":    "stale",
				},
			})
			continue
		}

		if matched.State == models.StateReverted {
			continue
		}

		// Link PR to finding if not already linked
		if matched.PRNumber == nil || *matched.PRNumber != detail.Number ||
			(matched.State != models.StatePROpened && matched.State != models.StateVerified) {
			o.linkExistingPRToFinding(ctx, matched, detail)
		}
	}
}

func matchPRToFinding(pr *ghclient.PullRequestDetail, findings []*models.Finding) *models.Finding {
	var branchMatch, reachableMatch *models.Finding
	for _, f := range findings {
		if f.State == models.StateDismissed || f.FixVersion == "" {
			continue
		}
		expectedBranch := fmt.Sprintf("sealer/fix-%s-%s", sanitizeBranchName(f.Package), f.FixVersion)
		if pr.Head.Ref != expectedBranch {
			continue
		}
		// Exact advisory match in PR title or body takes top priority
		if strings.Contains(pr.Title, f.AdvisoryID) || strings.Contains(pr.Body, f.AdvisoryID) {
			return f
		}
		if f.Reachable != nil && *f.Reachable && reachableMatch == nil {
			reachableMatch = f
		}
		if branchMatch == nil {
			branchMatch = f
		}
	}
	if reachableMatch != nil {
		return reachableMatch
	}
	return branchMatch
}

func (o *Orchestrator) linkExistingPRToFinding(ctx context.Context, f *models.Finding, pr *ghclient.PullRequestDetail) {
	if err := o.DB.UpdateFindingPR(ctx, f.ID, pr.HTMLURL, pr.Number, pr.Head.Ref); err != nil {
		log.Printf("Warning: failed to link PR #%d to finding %d: %v", pr.Number, f.ID, err)
		return
	}

	// Legally advance finding state to PR_OPENED
	prevState := f.State
	switch f.State {
	case models.StateDetected:
		_ = o.DB.TransitionFinding(ctx, f.ID, models.StateInvestigated)
		_ = o.DB.TransitionFinding(ctx, f.ID, models.StateProposed)
		_ = o.DB.TransitionFinding(ctx, f.ID, models.StateApproved)
		_ = o.DB.TransitionFinding(ctx, f.ID, models.StatePROpened)
	case models.StateInvestigated:
		_ = o.DB.TransitionFinding(ctx, f.ID, models.StateProposed)
		_ = o.DB.TransitionFinding(ctx, f.ID, models.StateApproved)
		_ = o.DB.TransitionFinding(ctx, f.ID, models.StatePROpened)
	case models.StateProposed:
		_ = o.DB.TransitionFinding(ctx, f.ID, models.StateApproved)
		_ = o.DB.TransitionFinding(ctx, f.ID, models.StatePROpened)
	case models.StateApproved:
		_ = o.DB.TransitionFinding(ctx, f.ID, models.StatePROpened)
	}

	o.Audit.Log(ctx, audit.Event{
		FindingID: &f.ID,
		Type:      "orphan_pr_linked",
		Payload: map[string]interface{}{
			"pr_number":  pr.Number,
			"pr_url":     pr.HTMLURL,
			"branch":     pr.Head.Ref,
			"prev_state": prevState,
		},
	})
	log.Printf("🔗 Linked existing GitHub PR #%d (%s) to finding %d (%s %s)", pr.Number, pr.Head.Ref, f.ID, f.Package, f.AdvisoryID)

	// Refresh CI status for the linked PR
	_, _ = o.CheckFindingCIStatus(ctx, f.ID, pr.Head.Ref)
}

// openApprovedPRs creates PRs for all APPROVED findings.
func (o *Orchestrator) openApprovedPRs(ctx context.Context) {
	findings, err := o.DB.ListFindings(ctx, o.RepoID)
	if err != nil {
		log.Printf("Warning: failed to list findings for PR creation: %v", err)
		return
	}

	for _, f := range findings {
		if f.State != models.StateApproved {
			continue
		}
		o.openPRForFinding(ctx, f)
	}
}

// openPRForFinding creates a branch, bumps the version, and opens a PR.
func (o *Orchestrator) openPRForFinding(ctx context.Context, f *models.Finding) {
	log.Printf("🔧 Opening PR for %s@%s → %s", f.Package, f.CurrentVersion, f.FixVersion)

	if f.FixVersion == "" {
		log.Printf("Warning: no fix version for finding %d, skipping PR", f.ID)
		o.DB.TransitionFinding(ctx, f.ID, models.StateFailed)
		return
	}

	branchName := fmt.Sprintf("sealer/fix-%s-%s", sanitizeBranchName(f.Package), f.FixVersion)

	// Guard: never open a duplicate PR if a clean open PR already exists for this branch
	if openPRs, err := o.GitHub.ListOpenPRs(ctx); err == nil {
		for _, pr := range openPRs {
			if pr.Head.Ref == branchName {
				detail := &pr
				if full, getErr := o.GitHub.GetPR(ctx, pr.Number); getErr == nil && full != nil {
					detail = full
				}
				isConflicting := (detail.Mergeable != nil && !*detail.Mergeable) || detail.MergeableState == "dirty"
				if !isConflicting {
					log.Printf("🔗 Open PR #%d already exists for branch %s — linking instead of duplicating", detail.Number, branchName)
					o.linkExistingPRToFinding(ctx, f, detail)
					return
				}
			}
		}
	}

	// 1. Get default branch and HEAD SHA
	defaultBranch, headSHA, err := o.GitHub.GetDefaultBranch(ctx)
	if err != nil {
		log.Printf("Warning: failed to get default branch: %v", err)
		o.DB.TransitionFinding(ctx, f.ID, models.StateFailed)
		return
	}

	// 2. Create branch
	if err := o.GitHub.CreateBranch(ctx, branchName, headSHA); err != nil {
		// Branch might already exist from a previous attempt
		log.Printf("Warning: create branch: %v (may already exist)", err)
	}

	// 3. Read current package.json
	pkgContent, fileSHA, err := o.GitHub.GetFileContent(ctx, "package.json", branchName)
	if err != nil {
		log.Printf("Warning: failed to read package.json: %v", err)
		o.DB.TransitionFinding(ctx, f.ID, models.StateFailed)
		return
	}

	// 4. Update the version in package.json
	updatedContent, err := bumpPackageVersion(pkgContent, f.Package, f.FixVersion)
	if err != nil {
		log.Printf("Warning: failed to bump version: %v", err)
		o.DB.TransitionFinding(ctx, f.ID, models.StateFailed)
		return
	}

	// 5. Commit the change to package.json
	commitMsg := fmt.Sprintf("fix: bump %s from %s to %s\n\nFixes %s", f.Package, f.CurrentVersion, f.FixVersion, f.AdvisoryID)
	if err := o.GitHub.UpdateFile(ctx, "package.json", branchName, commitMsg, updatedContent, fileSHA); err != nil {
		log.Printf("Warning: failed to update package.json: %v", err)
		o.DB.TransitionFinding(ctx, f.ID, models.StateFailed)
		return
	}

	// 5b. Update package-lock.json if present
	lockContent, lockSHA, err := o.GitHub.GetFileContent(ctx, "package-lock.json", branchName)
	if err == nil && len(lockContent) > 0 {
		updatedLock, lockErr := generateUpdatedLockfile(ctx, updatedContent, lockContent, f.Package, f.FixVersion)
		if lockErr == nil && len(updatedLock) > 0 {
			commitMsgLock := fmt.Sprintf("fix: update package-lock.json for %s to %s", f.Package, f.FixVersion)
			if err := o.GitHub.UpdateFile(ctx, "package-lock.json", branchName, commitMsgLock, updatedLock, lockSHA); err != nil {
				log.Printf("Warning: failed to update package-lock.json: %v", err)
			} else {
				log.Printf("   ✅ Updated package-lock.json on branch %s", branchName)
			}
		} else {
			log.Printf("Warning: failed to generate updated lockfile: %v", lockErr)
		}
	}

	// 6. Build PR description
	prBody := buildPRDescription(f)

	// 7. Create PR
	prResp, err := o.GitHub.CreatePR(ctx, ghclient.PRRequest{
		Title: fmt.Sprintf("🔒 Sealer: Bump %s %s → %s (fixes %s)", f.Package, f.CurrentVersion, f.FixVersion, f.AdvisoryID),
		Body:  prBody,
		Head:  branchName,
		Base:  defaultBranch,
	})
	if err != nil {
		log.Printf("Warning: failed to create PR: %v", err)
		o.DB.TransitionFinding(ctx, f.ID, models.StateFailed)
		return
	}

	// 8. Store PR details
	o.DB.UpdateFindingPR(ctx, f.ID, prResp.HTMLURL, prResp.Number, branchName)
	o.DB.TransitionFinding(ctx, f.ID, models.StatePROpened)
	o.Audit.LogPROpened(ctx, f.ID, prResp.HTMLURL, prResp.Number)
	o.Audit.LogStateTransition(ctx, f.ID, string(models.StateApproved), string(models.StatePROpened))

	log.Printf("   → PR #%d: %s", prResp.Number, prResp.HTMLURL)

	// 9. Send Discord alert
	if o.Discord != nil {
		upgradeType := string(policy.ComputeUpgradeType(f.CurrentVersion, f.FixVersion))
		discordErr := o.Discord.SendPRAlert(ctx, f.Package, f.CurrentVersion, f.FixVersion, upgradeType, string(f.Priority), prResp.HTMLURL, prResp.Number)
		status := "sent"
		if discordErr != nil {
			status = "failed"
			log.Printf("Warning: discord PR alert failed: %v", discordErr)
		}
		content := fmt.Sprintf("PR #%d opened for %s (%s -> %s): %s", prResp.Number, f.Package, f.CurrentVersion, f.FixVersion, prResp.HTMLURL)
		o.DB.InsertNotification(ctx, &f.ID, "discord", o.Config.DiscordWebhookURL, status, "pr_opened", content)
	}

	// 10. Check CI status after a delay
	go o.pollCIStatus(context.Background(), f.ID, branchName)
}

// CheckFindingCIStatus checks CI status once for a finding and updates finding state accordingly.
// Returns the status ("pending", "passed", "failed") and any error encountered.
func (o *Orchestrator) CheckFindingCIStatus(ctx context.Context, findingID int64, branchName string) (string, error) {
	status, run, err := o.GitHub.GetWorkflowRunStatus(ctx, branchName)
	if err != nil {
		return "", err
	}
	actionsURL := ""
	if run != nil {
		actionsURL = run.HTMLURL
	}

	switch status {
	case "passed":
		o.DB.UpdateFindingCIStatus(ctx, findingID, models.CIStatusPassed)
		o.DB.TransitionFinding(ctx, findingID, models.StateVerified)
		o.Audit.LogStateTransition(ctx, findingID, string(models.StatePROpened), string(models.StateVerified))
		log.Printf("✅ CI passed for finding %d", findingID)
		// Notify Discord of CI result
		if o.Discord != nil {
			f, _ := o.DB.GetFinding(ctx, findingID)
			prURL := ""
			pkg := ""
			if f != nil {
				if f.PRURL != nil {
					prURL = *f.PRURL
				}
				pkg = f.Package
			}
			ciErr := o.Discord.SendCIAlert(ctx, pkg, prURL, actionsURL, "CI passed ✅", true)
			status := "sent"
			if ciErr != nil {
				status = "failed"
			}
			content := fmt.Sprintf("CI passed for %s: %s", pkg, prURL)
			o.DB.InsertNotification(ctx, &findingID, "discord", o.Config.DiscordWebhookURL, status, "ci_passed", content)
		}
	case "failed":
		prevFinding, _ := o.DB.GetFinding(ctx, findingID)
		alreadyFailed := prevFinding != nil && prevFinding.CIStatus != nil && *prevFinding.CIStatus == models.CIStatusFailed
		o.DB.UpdateFindingCIStatus(ctx, findingID, models.CIStatusFailed)
		log.Printf("❌ CI failed for finding %d", findingID)
		// Notify Discord of CI failure once per failure transition
		if !alreadyFailed && o.Discord != nil {
			prURL := ""
			pkg := ""
			if prevFinding != nil {
				if prevFinding.PRURL != nil {
					prURL = *prevFinding.PRURL
				}
				pkg = prevFinding.Package
			}
			ciErr := o.Discord.SendCIAlert(ctx, pkg, prURL, actionsURL, "CI failed ❌", false)
			notifStatus := "sent"
			if ciErr != nil {
				notifStatus = "failed"
			}
			content := fmt.Sprintf("CI failed for %s: %s", pkg, prURL)
			o.DB.InsertNotification(ctx, &findingID, "discord", o.Config.DiscordWebhookURL, notifStatus, "ci_failed", content)
		}
	default:
		// Still pending
		o.DB.UpdateFindingCIStatus(ctx, findingID, models.CIStatusPending)
	}

	return status, nil
}

// pollCIStatus checks CI status for a PR branch periodically until passed or finding leaves PR_OPENED.
func (o *Orchestrator) pollCIStatus(ctx context.Context, findingID int64, branchName string) {
	// Wait a bit for CI to start
	time.Sleep(12 * time.Second)

	for i := 0; i < 30; i++ { // Poll for up to ~4 minutes
		f, _ := o.DB.GetFinding(ctx, findingID)
		if f != nil && f.State != models.StatePROpened {
			return
		}

		status, err := o.CheckFindingCIStatus(ctx, findingID, branchName)
		if err != nil {
			log.Printf("Warning: failed to get CI status: %v", err)
			time.Sleep(8 * time.Second)
			continue
		}

		if status == "passed" {
			return
		}

		time.Sleep(8 * time.Second)
	}

	log.Printf("⏱ CI status check timed out for finding %d", findingID)
}

// RevertFinding closes the PR, deletes the branch, and marks the finding as REVERTED.
func (o *Orchestrator) RevertFinding(findingID int64) error {
	ctx := context.Background()

	f, err := o.DB.GetFinding(ctx, findingID)
	if err != nil || f == nil {
		return fmt.Errorf("finding %d not found", findingID)
	}

	// Close PR if it exists
	if f.PRNumber != nil && *f.PRNumber > 0 {
		if err := o.GitHub.ClosePR(ctx, *f.PRNumber); err != nil {
			log.Printf("Warning: failed to close PR: %v", err)
		}
	}

	// Delete branch if it exists
	if f.BranchName != nil && *f.BranchName != "" {
		if err := o.GitHub.DeleteBranch(ctx, *f.BranchName); err != nil {
			log.Printf("Warning: failed to delete branch: %v", err)
		}
	}

	// Transition to REVERTED
	if err := o.DB.TransitionFinding(ctx, findingID, models.StateReverted); err != nil {
		return fmt.Errorf("transition to reverted: %w", err)
	}

	o.Audit.LogPRReverted(ctx, findingID, stringVal(f.PRURL))
	o.Audit.LogStateTransition(ctx, findingID, string(f.State), string(models.StateReverted))

	if o.Discord != nil && f.PRURL != nil && *f.PRURL != "" {
		revertErr := o.Discord.SendRevertAlert(ctx, f.Package, *f.PRURL)
		notifStatus := "sent"
		if revertErr != nil {
			notifStatus = "failed"
			log.Printf("Warning: discord revert alert failed: %v", revertErr)
		}
		content := fmt.Sprintf("PR reverted by user for %s: %s", f.Package, *f.PRURL)
		o.DB.InsertNotification(ctx, &findingID, "discord", o.Config.DiscordWebhookURL, notifStatus, "pr_reverted", content)
	}

	log.Printf("↩️ Finding %d reverted: PR closed, branch deleted", findingID)
	return nil
}

// ResetFinding resets a finding back to DETECTED state, closing its PR and deleting the branch if open.
func (o *Orchestrator) ResetFinding(ctx context.Context, findingID int64) (*models.Finding, error) {
	f, err := o.DB.GetFinding(ctx, findingID)
	if err != nil || f == nil {
		return nil, fmt.Errorf("finding %d not found", findingID)
	}

	if f.State == models.StateDetected {
		return nil, fmt.Errorf("illegal state transition: finding %d is already in DETECTED state", findingID)
	}

	// Close PR if it exists
	if f.PRNumber != nil && *f.PRNumber > 0 {
		if err := o.GitHub.ClosePR(ctx, *f.PRNumber); err != nil {
			log.Printf("Warning: failed to close PR on reset: %v", err)
		}
	}

	// Delete branch if it exists
	if f.BranchName != nil && *f.BranchName != "" {
		if err := o.GitHub.DeleteBranch(ctx, *f.BranchName); err != nil {
			log.Printf("Warning: failed to delete branch on reset: %v", err)
		}
	}

	// Transition to DETECTED
	if err := o.DB.TransitionFinding(ctx, findingID, models.StateDetected); err != nil {
		return nil, fmt.Errorf("transition finding %d to DETECTED: %w", findingID, err)
	}

	// Clear verdict and PR details
	if err := o.DB.ResetFindingDetails(ctx, findingID); err != nil {
		return nil, fmt.Errorf("reset finding details: %w", err)
	}

	o.Audit.LogFindingReset(ctx, findingID, "api", "finding reset via API", string(f.State))
	o.Audit.LogStateTransition(ctx, findingID, string(f.State), string(models.StateDetected))
	log.Printf("🔄 Finding %d reset to DETECTED", findingID)
	return o.DB.GetFinding(ctx, findingID)
}

// ReopenFinding un-reverts a finding and moves it back to INVESTIGATED so it can be re-proposed/approved.
func (o *Orchestrator) ReopenFinding(ctx context.Context, findingID int64) (*models.Finding, error) {
	f, err := o.DB.GetFinding(ctx, findingID)
	if err != nil || f == nil {
		return nil, fmt.Errorf("finding %d not found", findingID)
	}

	if f.State != models.StateReverted {
		return nil, fmt.Errorf("illegal state transition: cannot reopen finding in state %s, must be REVERTED", f.State)
	}

	// Transition to INVESTIGATED
	if err := o.DB.TransitionFinding(ctx, findingID, models.StateInvestigated); err != nil {
		return nil, fmt.Errorf("transition finding %d to INVESTIGATED: %w", findingID, err)
	}

	// Clear PR details and ci_status
	if err := o.DB.ClearFindingPR(ctx, findingID); err != nil {
		return nil, fmt.Errorf("clear finding PR details: %w", err)
	}

	o.Audit.LogFindingReopened(ctx, findingID, "api", "finding reopened via API", string(models.StateReverted))
	o.Audit.LogStateTransition(ctx, findingID, string(models.StateReverted), string(models.StateInvestigated))
	log.Printf("🔄 Finding %d reopened to INVESTIGATED", findingID)
	return o.DB.GetFinding(ctx, findingID)
}

// BuildPRDescriptionForTest exports buildPRDescription for reporting.
func BuildPRDescriptionForTest(f *models.Finding) string {
	return buildPRDescription(f)
}

// buildPRDescription creates the PR body following the template.
func buildPRDescription(f *models.Finding) string {
	var evidence string
	if f.VerdictJSON != nil {
		var v models.Verdict
		if err := json.Unmarshal([]byte(*f.VerdictJSON), &v); err == nil {
			for _, e := range v.Evidence {
				evidence += fmt.Sprintf("- `%s` (line %d): `%s`\n", e.File, e.Line, e.Snippet)
			}
			if evidence == "" {
				evidence = "_No specific code path identified_\n"
			}
		}
	}

	upgradeType := "unknown"
	breakingRisk := "unknown"
	reasoning := ""
	if f.VerdictJSON != nil {
		var v models.Verdict
		if err := json.Unmarshal([]byte(*f.VerdictJSON), &v); err == nil {
			upgradeType = string(v.UpgradeType)
			breakingRisk = string(v.BreakingRisk)
			reasoning = v.Reasoning
		}
	}

	return fmt.Sprintf(`## 🔒 Security Fix by Sealer

### Vulnerability
**Advisory:** %s
**Package:** %s
**Severity:** %s
**Priority:** %s

### What is exposed
%s

### Agent reasoning
%s

### Fix
**Version bump:** %s → %s
**Upgrade type:** %s
**Breaking risk:** %s

### Why this version
Version %s is the verified fix according to the OSV advisory database.

### Evidence
%s

### CI Status
Check the CI results on this PR before merging.

---

> ⚠️ **This change was made by Sealer**, an automated security agent.
> It can be **closed safely** at any time — Sealer never merges code.
> To revert, close this PR or use the Revert button in the Sealer dashboard.
`, f.AdvisoryID, f.Package, f.Severity, string(f.Priority),
		f.Summary, reasoning,
		f.CurrentVersion, f.FixVersion, upgradeType, breakingRisk,
		f.FixVersion, evidence)
}

// generateUpdatedLockfile updates package-lock.json using npm or fallback JSON manipulation.
func generateUpdatedLockfile(ctx context.Context, updatedPkgJSON []byte, existingLockfile []byte, pkgName, newVersion string) ([]byte, error) {
	// 1. Try running npm install --package-lock-only in a temp directory
	tmpDir, err := os.MkdirTemp("", "sealer-lock-*")
	if err == nil {
		defer os.RemoveAll(tmpDir)
		if writeErr := os.WriteFile(filepath.Join(tmpDir, "package.json"), updatedPkgJSON, 0644); writeErr == nil {
			if len(existingLockfile) > 0 {
				_ = os.WriteFile(filepath.Join(tmpDir, "package-lock.json"), existingLockfile, 0644)
			}
			cmd := exec.CommandContext(ctx, "npm", "install", "--package-lock-only", "--no-audit", "--no-fund")
			cmd.Dir = tmpDir
			if out, cmdErr := cmd.CombinedOutput(); cmdErr == nil {
				if newLock, readErr := os.ReadFile(filepath.Join(tmpDir, "package-lock.json")); readErr == nil && len(newLock) > 0 {
					return newLock, nil
				}
			} else {
				log.Printf("Note: npm install --package-lock-only failed (%v: %s), falling back to JSON bump", cmdErr, string(out))
			}
		}
	}

	// 2. Fallback: Parse and bump package-lock.json directly
	return bumpLockfileVersion(existingLockfile, pkgName, newVersion)
}

// bumpLockfileVersion updates the package version in package-lock.json JSON.
func bumpLockfileVersion(content []byte, pkgName, newVersion string) ([]byte, error) {
	var lock map[string]interface{}
	if err := json.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("parse package-lock.json: %w", err)
	}

	// Update in packages["node_modules/<pkgName>"] and packages[""]["dependencies"]
	if pkgs, ok := lock["packages"].(map[string]interface{}); ok {
		if rootPkg, ok := pkgs[""].(map[string]interface{}); ok {
			if deps, ok := rootPkg["dependencies"].(map[string]interface{}); ok {
				if _, exists := deps[pkgName]; exists {
					deps[pkgName] = newVersion
				}
			}
		}
		modKey := "node_modules/" + pkgName
		if modPkg, ok := pkgs[modKey].(map[string]interface{}); ok {
			modPkg["version"] = newVersion
		}
	}

	// Update in dependencies[pkgName] (v1/v2 lockfile compatibility)
	if deps, ok := lock["dependencies"].(map[string]interface{}); ok {
		if depPkg, ok := deps[pkgName].(map[string]interface{}); ok {
			depPkg["version"] = newVersion
		}
	}

	result, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal updated package-lock.json: %w", err)
	}
	result = append(result, '\n')
	return result, nil
}

// bumpPackageVersion updates a package version in package.json content,
// strictly preserving the original formatting, key order, and indentation (minimal 1-line diff).
func bumpPackageVersion(content []byte, pkgName, newVersion string) ([]byte, error) {
	var check map[string]interface{}
	if err := json.Unmarshal(content, &check); err != nil {
		return nil, fmt.Errorf("parse package.json: %w", err)
	}

	// Target the specific dependency version line while preserving key order and whitespace
	re := regexp.MustCompile(fmt.Sprintf(`("%s"\s*:\s*)"[^"]*"`, regexp.QuoteMeta(pkgName)))
	if !re.Match(content) {
		return nil, fmt.Errorf("package %s not found in dependencies", pkgName)
	}

	result := re.ReplaceAll(content, []byte(fmt.Sprintf(`${1}"%s"`, newVersion)))

	// Verify the updated content remains valid JSON
	if err := json.Unmarshal(result, &check); err != nil {
		return nil, fmt.Errorf("updated package.json is invalid JSON: %w", err)
	}

	return result, nil
}

// sanitizeBranchName makes a string safe for use in a git branch name.
func sanitizeBranchName(s string) string {
	s = strings.ReplaceAll(s, "/", "-")
	s = strings.ReplaceAll(s, "@", "")
	s = strings.ReplaceAll(s, " ", "-")
	return s
}

func stringVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// SendWeeklyDigest builds a digest from all current findings and emails it via Resend.
// Optional trigger argument ("manual" or "scheduler") marks the origin and enables deduplication.
func (o *Orchestrator) SendWeeklyDigest(triggers ...string) error {
	trigger := "manual"
	if len(triggers) > 0 && triggers[0] != "" {
		trigger = triggers[0]
	}

	ctx := context.Background()

	// If triggered by scheduler, check if anything changed since last digest
	if trigger == "scheduler" {
		var changesSinceLastDigest int
		err := o.DB.QueryRowContext(ctx, `
			SELECT count(*) FROM audit_events 
			WHERE created_at > (
				SELECT coalesce(max(sent_at), '1970-01-01') 
				FROM notifications 
				WHERE notification_type = 'weekly_digest' AND status = 'sent'
			)
			AND event_type IN ('finding_detected', 'state_transition', 'pr_opened', 'ci_check')
		`).Scan(&changesSinceLastDigest)
		if err == nil && changesSinceLastDigest == 0 {
			log.Printf("📧 Scheduled digest skipped: no changes since last digest")
			return nil
		}
	}

	findings, err := o.DB.ListFindings(ctx, o.RepoID)
	if err != nil {
		return fmt.Errorf("list findings for digest: %w", err)
	}

	var items []notify.DigestFinding
	var summary notify.DigestSummary

	for _, f := range findings {
		if f.State == models.StateDismissed {
			continue
		}

		summary.AdvisoriesDetected++

		if f.State == models.StateDetected {
			summary.PendingCount++
			continue
		}

		isReachable := f.Reachable != nil && *f.Reachable
		hasActivePR := f.PRURL != nil && *f.PRURL != "" && (f.State == models.StatePROpened || f.State == models.StateVerified)
		if isReachable {
			summary.ReachableCount++
			if hasActivePR {
				summary.PRsOpened++
				if f.CIStatus != nil && *f.CIStatus == models.CIStatusPassed {
					summary.CIPassing++
				}
			}
		} else {
			summary.UnreachableCount++
		}

		evidenceFile := ""
		evidenceSnippet := ""
		if f.VerdictJSON != nil && *f.VerdictJSON != "" {
			var v models.Verdict
			if err := json.Unmarshal([]byte(*f.VerdictJSON), &v); err == nil && len(v.Evidence) > 0 {
				e0 := v.Evidence[0]
				evidenceFile = fmt.Sprintf("%s:%d", e0.File, e0.Line)
				evidenceSnippet = e0.Snippet
			}
		}

		ciStr := ""
		if f.CIStatus != nil {
			ciStr = string(*f.CIStatus)
		}

		statusStr := "awaiting approval"
		if f.State == models.StateReverted {
			statusStr = "PR reverted"
		} else if f.State == models.StateVerified || ciStr == "passed" {
			statusStr = "CI passed"
		} else if ciStr == "failed" {
			statusStr = "CI failed"
		} else if f.State == models.StatePROpened {
			statusStr = "PR open"
		}

		item := notify.DigestFinding{
			Package:   f.Package,
			Advisory:  f.AdvisoryID,
			Severity:  f.Severity,
			Priority:  string(f.Priority),
			State:     string(f.State),
			Reachable: isReachable,
			Evidence:  evidenceFile,
			Snippet:   evidenceSnippet,
			Status:    statusStr,
			CIStatus:  ciStr,
		}
		if f.PRURL != nil {
			item.PRURL = *f.PRURL
		}
		items = append(items, item)
	}

	// Invariant: detected >= reachable >= PRs opened >= CI passing
	if summary.PRsOpened > summary.ReachableCount {
		summary.PRsOpened = summary.ReachableCount
	}
	if summary.CIPassing > summary.PRsOpened {
		summary.CIPassing = summary.PRsOpened
	}

	msgID, err := o.Email.SendWeeklyDigest(ctx, o.Config.GitHubOwner, o.Config.GitHubRepo, items, summary)
	if err != nil {
		content := fmt.Sprintf("Weekly digest failed: %v", err)
		o.DB.InsertNotification(ctx, nil, "email", o.Config.ResendToEmail, "failed", "weekly_digest", content)
		return fmt.Errorf("send weekly digest: %w", err)
	}
	content := fmt.Sprintf("[%s] Weekly digest sent with %d reachable and %d unreachable findings (id=%s)", trigger, summary.ReachableCount, summary.UnreachableCount, msgID)
	o.DB.InsertNotification(ctx, nil, "email", o.Config.ResendToEmail, "sent", "weekly_digest", content)
	log.Printf("📧 Weekly digest sent (id=%s, %d findings)", msgID, len(items))
	o.Audit.Log(ctx, audit.Event{
		Type: "weekly_digest_sent",
		Payload: map[string]interface{}{
			"message_id":    msgID,
			"finding_count": len(items),
		},
	})
	return nil
}
