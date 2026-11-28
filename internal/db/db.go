// Package db manages the SQLite database connection and migrations.
package db

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	_ "github.com/mattn/go-sqlite3"
)

// DB wraps a sql.DB with Sealer-specific query methods.
type DB struct {
	*sql.DB
}

// New opens a SQLite database at the given path with WAL mode and foreign keys.
func New(dbPath string) (*DB, error) {
	sqlDB, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_foreign_keys=on&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	// Verify connection
	if err := sqlDB.Ping(); err != nil {
		return nil, fmt.Errorf("ping database: %w", err)
	}

	db := &DB{sqlDB}

	if err := db.RunMigrations(context.Background()); err != nil {
		return nil, fmt.Errorf("run migrations: %w", err)
	}

	log.Printf("Database initialized at %s", dbPath)
	return db, nil
}
