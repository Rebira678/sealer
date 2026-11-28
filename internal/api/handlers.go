// Package api defines HTTP handlers for the Sealer REST API.
package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/rebira/sealer/internal/audit"
	"github.com/rebira/sealer/internal/db"
	"github.com/rebira/sealer/internal/models"
)

// Handlers holds dependencies for HTTP handlers.
type Handlers struct {
	DB     *db.DB
	Audit  *audit.Logger
	RepoID int64 // Single-repo v1: the tracked repository ID

	// ScanFunc is set by the orchestrator to trigger a scan.
	ScanFunc func() error
	// ApproveFunc is set by the orchestrator to approve a finding and open its PR.
	ApproveFunc func(findingID int64) error
	// RevertFunc is set by the orchestrator to close a PR and revert.
	RevertFunc func(findingID int64) error
	// ResetFunc is set by the orchestrator to reset a finding.
	ResetFunc func(findingID int64) error
	// ReopenFunc is set by the orchestrator to un-revert a finding.
	ReopenFunc func(findingID int64) error
	// PolicyFunc is set by the orchestrator to apply policies and open approved PRs.
	PolicyFunc func() error
	// DigestFunc is set by the orchestrator to send the weekly digest email.
	DigestFunc func() error
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("Error encoding JSON response: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// GetOverview returns the funnel numbers for the Command Center.
func (h *Handlers) GetOverview(w http.ResponseWriter, r *http.Request) {
	overview, err := h.DB.GetOverview(r.Context(), h.RepoID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get overview: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, overview)
}

// ListFindings returns all findings for the tracked repo.
func (h *Handlers) ListFindings(w http.ResponseWriter, r *http.Request) {
	findings, err := h.DB.ListFindings(r.Context(), h.RepoID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list findings: "+err.Error())
		return
	}
	if findings == nil {
		findings = []*models.Finding{}
	}
	writeJSON(w, http.StatusOK, findings)
}

// GetFinding returns a single finding with its verdict details.
func (h *Handlers) GetFinding(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid finding ID")
		return
	}

	finding, err := h.DB.GetFinding(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get finding: "+err.Error())
		return
	}
	if finding == nil {
		writeError(w, http.StatusNotFound, "finding not found")
		return
	}
	writeJSON(w, http.StatusOK, finding)
}

// TriggerScan starts a new vulnerability scan.
func (h *Handlers) TriggerScan(w http.ResponseWriter, r *http.Request) {
	if h.ScanFunc == nil {
		writeError(w, http.StatusServiceUnavailable, "scan not configured")
		return
	}

	go func() {
		if err := h.ScanFunc(); err != nil {
			log.Printf("Scan error: %v", err)
		}
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{"status": "scan started"})
}

// ApproveFinding approves a finding for PR creation.
func (h *Handlers) ApproveFinding(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid finding ID")
		return
	}

	finding, err := h.DB.GetFinding(r.Context(), id)
	if err != nil || finding == nil {
		writeError(w, http.StatusNotFound, "finding not found")
		return
	}

	if h.ApproveFunc != nil {
		if err := h.ApproveFunc(id); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		if err := h.DB.TransitionFinding(r.Context(), id, models.StateApproved); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		h.Audit.LogStateTransition(r.Context(), id, string(finding.State), string(models.StateApproved))
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

// CIStatusRequest holds the CI status update payload.
type CIStatusRequest struct {
	Status string `json:"status"` // "passed" or "failed"
}

// UpdateFindingCIStatus handles direct/mock CI status updates for a finding.
func (h *Handlers) UpdateFindingCIStatus(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid finding ID")
		return
	}

	var req CIStatusRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	finding, err := h.DB.GetFinding(r.Context(), id)
	if err != nil || finding == nil {
		writeError(w, http.StatusNotFound, "finding not found")
		return
	}

	ciStatus := models.CIStatusPending
	switch strings.ToLower(req.Status) {
	case "passed", "success":
		ciStatus = models.CIStatusPassed
		if err := h.DB.UpdateFindingCIStatus(r.Context(), id, ciStatus); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if finding.State == models.StatePROpened {
			_ = h.DB.TransitionFinding(r.Context(), id, models.StateVerified)
			h.Audit.LogStateTransition(r.Context(), id, string(models.StatePROpened), string(models.StateVerified))
		}
	case "failed", "failure":
		ciStatus = models.CIStatusFailed
		if err := h.DB.UpdateFindingCIStatus(r.Context(), id, ciStatus); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid CI status, must be 'passed' or 'failed'")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"finding_id": id,
		"ci_status":  ciStatus,
		"state":      models.StateVerified,
	})
}

// GitHubWebhook handles GitHub webhook events (check_run, workflow_run).
func (h *Handlers) GitHubWebhook(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		CheckRun *struct {
			Conclusion string `json:"conclusion"`
			CheckSuite struct {
				HeadBranch string `json:"head_branch"`
			} `json:"check_suite"`
		} `json:"check_run"`
		WorkflowRun *struct {
			Conclusion string `json:"conclusion"`
			HeadBranch string `json:"head_branch"`
		} `json:"workflow_run"`
	}

	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid webhook payload")
		return
	}

	branch := ""
	conclusion := ""
	if payload.CheckRun != nil {
		branch = payload.CheckRun.CheckSuite.HeadBranch
		conclusion = payload.CheckRun.Conclusion
	} else if payload.WorkflowRun != nil {
		branch = payload.WorkflowRun.HeadBranch
		conclusion = payload.WorkflowRun.Conclusion
	}

	if branch != "" && conclusion != "" {
		findings, err := h.DB.ListFindings(r.Context(), h.RepoID)
		if err == nil {
			for _, f := range findings {
				if f.BranchName != nil && *f.BranchName == branch {
					if conclusion == "success" {
						h.DB.UpdateFindingCIStatus(r.Context(), f.ID, models.CIStatusPassed)
						if f.State == models.StatePROpened {
							_ = h.DB.TransitionFinding(r.Context(), f.ID, models.StateVerified)
							h.Audit.LogStateTransition(r.Context(), f.ID, string(models.StatePROpened), string(models.StateVerified))
						}
					} else if conclusion == "failure" {
						h.DB.UpdateFindingCIStatus(r.Context(), f.ID, models.CIStatusFailed)
					}
					break
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "received"})
}

// DismissFinding dismisses a finding.
func (h *Handlers) DismissFinding(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid finding ID")
		return
	}

	finding, err := h.DB.GetFinding(r.Context(), id)
	if err != nil || finding == nil {
		writeError(w, http.StatusNotFound, "finding not found")
		return
	}

	if err := h.DB.TransitionFinding(r.Context(), id, models.StateDismissed); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}

	h.Audit.LogStateTransition(r.Context(), id, string(finding.State), string(models.StateDismissed))
	writeJSON(w, http.StatusOK, map[string]string{"status": "dismissed"})
}

// RevertFinding closes the PR and reverts the finding.
func (h *Handlers) RevertFinding(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid finding ID")
		return
	}

	if h.RevertFunc == nil {
		writeError(w, http.StatusServiceUnavailable, "revert not configured")
		return
	}

	if err := h.RevertFunc(id); err != nil {
		writeError(w, http.StatusInternalServerError, "revert failed: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "reverted"})
}

// ResetFinding resets a finding back to DETECTED.
func (h *Handlers) ResetFinding(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid finding ID")
		return
	}

	if h.ResetFunc == nil {
		writeError(w, http.StatusServiceUnavailable, "reset not configured")
		return
	}

	if err := h.ResetFunc(id); err != nil {
		if strings.Contains(err.Error(), "illegal state transition") {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "reset failed: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "reset"})
}

// ReopenFinding un-reverts a finding back to INVESTIGATED.
func (h *Handlers) ReopenFinding(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid finding ID")
		return
	}

	if h.ReopenFunc == nil {
		writeError(w, http.StatusServiceUnavailable, "reopen not configured")
		return
	}

	if err := h.ReopenFunc(id); err != nil {
		if strings.Contains(err.Error(), "illegal state transition") {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "reopen failed: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "reopened"})
}

// SendDigest triggers the weekly digest email.
func (h *Handlers) SendDigest(w http.ResponseWriter, r *http.Request) {
	if h.DigestFunc == nil {
		writeError(w, http.StatusNotImplemented, "digest not configured")
		return
	}

	if err := h.DigestFunc(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to send digest: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "digest sent"})
}

// GetSettings returns the repository settings.
func (h *Handlers) GetSettings(w http.ResponseWriter, r *http.Request) {
	repo, err := h.DB.GetRepositoryByID(r.Context(), h.RepoID)
	if err != nil || repo == nil {
		writeError(w, http.StatusNotFound, "repository not found")
		return
	}
	writeJSON(w, http.StatusOK, repo)
}

// UpdateSettings updates the repository autonomy level.
func (h *Handlers) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AutonomyLevel models.AutonomyLevel `json:"autonomy_level"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	switch body.AutonomyLevel {
	case models.AutonomyObserve, models.AutonomyPropose, models.AutonomyAutoAct:
		// valid
	default:
		writeError(w, http.StatusBadRequest, "invalid autonomy level")
		return
	}

	if err := h.DB.UpdateAutonomyLevel(r.Context(), h.RepoID, body.AutonomyLevel); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update settings: "+err.Error())
		return
	}

	h.Audit.Log(r.Context(), audit.Event{
		Type: "settings_updated",
		Payload: map[string]interface{}{
			"autonomy_level": body.AutonomyLevel,
		},
	})

	if h.PolicyFunc != nil {
		go func() {
			if err := h.PolicyFunc(); err != nil {
				log.Printf("Error applying policies after settings update: %v", err)
			}
		}()
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

// GetAuditLog returns recent audit events.
func (h *Handlers) GetAuditLog(w http.ResponseWriter, r *http.Request) {
	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if limitStr != "" {
		if n, err := strconv.Atoi(limitStr); err == nil && n > 0 {
			limit = n
		}
	}

	events, err := h.Audit.ListEvents(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list audit events: "+err.Error())
		return
	}
	if events == nil {
		events = []map[string]interface{}{}
	}
	writeJSON(w, http.StatusOK, events)
}

// Health returns health status including DB connectivity and version.
func (h *Handlers) Health(w http.ResponseWriter, r *http.Request) {
	dbStatus := "ok"
	if err := h.DB.PingContext(r.Context()); err != nil {
		dbStatus = "error"
	}
	status := "ok"
	statusCode := http.StatusOK
	if dbStatus != "ok" {
		status = "degraded"
		statusCode = http.StatusServiceUnavailable
	}
	writeJSON(w, statusCode, map[string]interface{}{
		"status":  status,
		"version": "1.0.0",
		"db":      dbStatus,
	})
}
