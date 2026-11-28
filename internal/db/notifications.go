package db

import (
	"context"
	"strings"
	"time"
)

// InsertNotification records a notification delivery attempt in the notifications table.
// channel is e.g. "discord" or "email". status is "sent" or "failed".
func (db *DB) InsertNotification(ctx context.Context, findingID *int64, channel, target, status, notificationType, content string) error {
	now := time.Now()
	var sentAt *time.Time
	if status == "sent" {
		sentAt = &now
	}
	// Sanitize target so secret webhook tokens are never persisted in plaintext
	if channel == "discord" && strings.Contains(target, "webhooks") {
		target = "https://discord.com/api/webhooks/REDACTED"
	}
	_, err := db.ExecContext(ctx, `
		INSERT INTO notifications (finding_id, channel, target, status, notification_type, content, sent_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, findingID, channel, target, status, notificationType, content, sentAt)
	return err
}
