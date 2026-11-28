// Package audit provides an append-only audit event logger backed by SQLite.
// Every agent decision, tool call, and external action is recorded with evidence.
package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"time"
)

// Logger writes append-only audit events.
type Logger struct {
	db *sql.DB
}

// New creates a new audit Logger.
func New(db *sql.DB) *Logger {
	return &Logger{db: db}
}

// Event represents an audit event to be logged.
type Event struct {
	FindingID *int64
	ScanID    *int64
	Type      string
	Payload   map[string]interface{}
}

// Log writes an audit event to the database.
func (l *Logger) Log(ctx context.Context, evt Event) error {
	payloadBytes, err := json.Marshal(evt.Payload)
	if err != nil {
		return fmt.Errorf("marshal audit payload: %w", err)
	}

	_, err = l.db.ExecContext(ctx, `
		INSERT INTO audit_events (finding_id, scan_id, event_type, payload_json, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, evt.FindingID, evt.ScanID, evt.Type, string(payloadBytes), time.Now())
	if err != nil {
		return fmt.Errorf("insert audit event: %w", err)
	}

	log.Printf("[AUDIT] type=%s finding_id=%v scan_id=%v", evt.Type, evt.FindingID, evt.ScanID)
	return nil
}

// LogScanStarted records a scan start.
func (l *Logger) LogScanStarted(ctx context.Context, scanID int64, repoOwner, repoName string) error {
	return l.Log(ctx, Event{
		ScanID: &scanID,
		Type:   "scan_started",
		Payload: map[string]interface{}{
			"repo": repoOwner + "/" + repoName,
		},
	})
}

// LogScanCompleted records a scan completion.
func (l *Logger) LogScanCompleted(ctx context.Context, scanID int64, advisoriesFound int) error {
	return l.Log(ctx, Event{
		ScanID: &scanID,
		Type:   "scan_completed",
		Payload: map[string]interface{}{
			"advisories_found": advisoriesFound,
		},
	})
}

// LogFindingDetected records a new finding.
func (l *Logger) LogFindingDetected(ctx context.Context, findingID int64, advisoryID, pkg, version string) error {
	return l.Log(ctx, Event{
		FindingID: &findingID,
		Type:      "finding_detected",
		Payload: map[string]interface{}{
			"advisory_id": advisoryID,
			"package":     pkg,
			"version":     version,
		},
	})
}

// LogAgentStep records an individual agent tool call or decision.
func (l *Logger) LogAgentStep(ctx context.Context, findingID int64, step int, toolName string, input, output interface{}, model string) error {
	return l.Log(ctx, Event{
		FindingID: &findingID,
		Type:      "agent_step",
		Payload: map[string]interface{}{
			"step":   step,
			"tool":   toolName,
			"input":  input,
			"output": output,
			"model":  model,
		},
	})
}

// LogVerdict records the agent's final verdict on a finding.
func (l *Logger) LogVerdict(ctx context.Context, findingID int64, reachable bool, priority, confidence, reasoning, model string) error {
	return l.Log(ctx, Event{
		FindingID: &findingID,
		Type:      "verdict",
		Payload: map[string]interface{}{
			"reachable":  reachable,
			"priority":   priority,
			"confidence": confidence,
			"reasoning":  reasoning,
			"model":      model,
		},
	})
}

// LogStateTransition records a finding state change.
func (l *Logger) LogStateTransition(ctx context.Context, findingID int64, from, to string) error {
	return l.Log(ctx, Event{
		FindingID: &findingID,
		Type:      "state_transition",
		Payload: map[string]interface{}{
			"from": from,
			"to":   to,
		},
	})
}

// LogFindingReset records a dedicated finding_reset audit event with actor and reason.
func (l *Logger) LogFindingReset(ctx context.Context, findingID int64, actor, reason, previousState string) error {
	return l.Log(ctx, Event{
		FindingID: &findingID,
		Type:      "finding_reset",
		Payload: map[string]interface{}{
			"actor":          actor,
			"reason":         reason,
			"previous_state": previousState,
		},
	})
}

// LogFindingReopened records a dedicated finding_reopened audit event with actor and reason.
func (l *Logger) LogFindingReopened(ctx context.Context, findingID int64, actor, reason, previousState string) error {
	return l.Log(ctx, Event{
		FindingID: &findingID,
		Type:      "finding_reopened",
		Payload: map[string]interface{}{
			"actor":          actor,
			"reason":         reason,
			"previous_state": previousState,
		},
	})
}

// LogPROpened records a PR being opened.
func (l *Logger) LogPROpened(ctx context.Context, findingID int64, prURL string, prNumber int) error {
	return l.Log(ctx, Event{
		FindingID: &findingID,
		Type:      "pr_opened",
		Payload: map[string]interface{}{
			"pr_url":    prURL,
			"pr_number": prNumber,
		},
	})
}

// LogPRReverted records a PR being closed/reverted.
func (l *Logger) LogPRReverted(ctx context.Context, findingID int64, prURL string) error {
	return l.Log(ctx, Event{
		FindingID: &findingID,
		Type:      "pr_reverted",
		Payload: map[string]interface{}{
			"pr_url": prURL,
		},
	})
}

// LogNotification records a notification being sent.
func (l *Logger) LogNotification(ctx context.Context, findingID *int64, channel, status string) error {
	return l.Log(ctx, Event{
		FindingID: findingID,
		Type:      "notification_sent",
		Payload: map[string]interface{}{
			"channel": channel,
			"status":  status,
		},
	})
}

// ListEvents returns audit events, most recent first, with optional limit.
func (l *Logger) ListEvents(ctx context.Context, limit int) ([]map[string]interface{}, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := l.db.QueryContext(ctx, `
		SELECT id, finding_id, scan_id, event_type, payload_json, created_at
		FROM audit_events ORDER BY created_at DESC LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()

	var events []map[string]interface{}
	for rows.Next() {
		var id int64
		var findingID, scanID *int64
		var eventType, payloadJSON string
		var createdAt time.Time
		if err := rows.Scan(&id, &findingID, &scanID, &eventType, &payloadJSON, &createdAt); err != nil {
			return nil, fmt.Errorf("scan audit event row: %w", err)
		}

		var payload map[string]interface{}
		json.Unmarshal([]byte(payloadJSON), &payload)

		events = append(events, map[string]interface{}{
			"id":           id,
			"finding_id":   findingID,
			"scan_id":      scanID,
			"type":         eventType,
			"payload_json": payloadJSON,
			"payload":      payload,
			"created_at":   createdAt,
		})
	}
	return events, rows.Err()
}
