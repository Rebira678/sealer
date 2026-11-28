package db

import (
	"context"
	"fmt"
	"log"
)

// migration represents a versioned database migration.
type migration struct {
	version int
	name    string
	sql     string
}

// migrations is the ordered list of schema migrations.
var migrations = []migration{
	{
		version: 1,
		name:    "initial_schema",
		sql: `
CREATE TABLE IF NOT EXISTS repositories (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	owner TEXT NOT NULL,
	name TEXT NOT NULL,
	autonomy_level TEXT NOT NULL DEFAULT 'observe',
	last_scan_at DATETIME,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(owner, name)
);

CREATE TABLE IF NOT EXISTS scans (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	repo_id INTEGER NOT NULL REFERENCES repositories(id),
	started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	finished_at DATETIME,
	advisories_found INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'running',
	error_message TEXT
);

CREATE TABLE IF NOT EXISTS findings (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	repo_id INTEGER NOT NULL REFERENCES repositories(id),
	scan_id INTEGER NOT NULL REFERENCES scans(id),
	advisory_id TEXT NOT NULL,
	package TEXT NOT NULL,
	current_version TEXT NOT NULL,
	fix_version TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT '',
	summary TEXT NOT NULL DEFAULT '',
	state TEXT NOT NULL DEFAULT 'DETECTED',
	priority TEXT NOT NULL DEFAULT 'P3',
	reachable BOOLEAN,
	confidence TEXT NOT NULL DEFAULT '',
	verdict_json TEXT,
	pr_url TEXT,
	pr_number INTEGER,
	branch_name TEXT,
	ci_status TEXT,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(repo_id, advisory_id, package, current_version)
);

CREATE TABLE IF NOT EXISTS audit_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	finding_id INTEGER REFERENCES findings(id),
	scan_id INTEGER REFERENCES scans(id),
	event_type TEXT NOT NULL,
	payload_json TEXT NOT NULL DEFAULT '{}',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS notifications (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	finding_id INTEGER REFERENCES findings(id),
	channel TEXT NOT NULL,
	target TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'pending',
	sent_at DATETIME,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_findings_repo_state ON findings(repo_id, state);
CREATE INDEX IF NOT EXISTS idx_findings_unique ON findings(repo_id, advisory_id, package, current_version);
CREATE INDEX IF NOT EXISTS idx_audit_events_finding ON audit_events(finding_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events(created_at);
CREATE INDEX IF NOT EXISTS idx_scans_repo ON scans(repo_id);
`,
	},
	{
		version: 2,
		name:    "add_model_and_failure_reason",
		sql: `
ALTER TABLE findings ADD COLUMN model TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN failure_reason TEXT NOT NULL DEFAULT '';
`,
	},
	{
		version: 3,
		name:    "add_notification_type_and_content",
		sql: `
ALTER TABLE notifications ADD COLUMN notification_type TEXT NOT NULL DEFAULT '';
ALTER TABLE notifications ADD COLUMN content TEXT NOT NULL DEFAULT '';
`,
	},
	{
		version: 4,
		name:    "add_llm_calls_table",
		sql: `
CREATE TABLE IF NOT EXISTS llm_calls (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	scan_id INTEGER,
	finding_id INTEGER,
	step INTEGER NOT NULL DEFAULT 0,
	model TEXT NOT NULL,
	status TEXT NOT NULL,
	started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	FOREIGN KEY (scan_id) REFERENCES scans(id),
	FOREIGN KEY (finding_id) REFERENCES findings(id)
);
CREATE INDEX IF NOT EXISTS idx_llm_calls_scan ON llm_calls(scan_id);
`,
	},
}

// RunMigrations applies any pending schema migrations.
func (db *DB) RunMigrations(ctx context.Context) error {
	// Create migration tracking table
	_, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		)
	`)
	if err != nil {
		return fmt.Errorf("create schema_migrations table: %w", err)
	}

	for _, m := range migrations {
		var count int
		err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", m.version).Scan(&count)
		if err != nil {
			return fmt.Errorf("check migration %d: %w", m.version, err)
		}
		if count > 0 {
			continue
		}

		log.Printf("Applying migration %d: %s", m.version, m.name)
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin transaction for migration %d: %w", m.version, err)
		}

		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			tx.Rollback()
			return fmt.Errorf("apply migration %d (%s): %w", m.version, m.name, err)
		}

		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version, name) VALUES (?, ?)", m.version, m.name); err != nil {
			tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.version, err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", m.version, err)
		}
		log.Printf("Migration %d applied successfully", m.version)
	}

	return nil
}
