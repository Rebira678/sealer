package db

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/rebira/sealer/internal/models"
)

// GetCachedVerdict looks for an existing INVESTIGATED verdict in the DB.
//
// Strict caching rules:
//  1. Exact match on (advisory_id, package, current_version): always valid (for rescans).
//  2. Cross-advisory match for the same (package, current_version): ONLY valid if
//     isPackageImported is FALSE (the package has 0 imports in the repository).
//     If a package IS imported (e.g. axios, jsonwebtoken, lodash, express), cross-advisory
//     verdict reuse is STRICTLY FORBIDDEN because different advisories target distinct functions.
//
// Returns nil, nil when no cached verdict applies.
func (db *DB) GetCachedVerdict(ctx context.Context, advisoryID, pkg, version string, isPackageImported bool) (*models.Verdict, error) {
	// 1. Exact match on advisory + package + version (always valid)
	var verdictJSON string
	err := db.QueryRowContext(ctx, `
		SELECT verdict_json
		FROM findings
		WHERE advisory_id = ? AND package = ? AND current_version = ?
		  AND state NOT IN ('DETECTED', 'NEEDS_REVIEW', 'FAILED')
		  AND verdict_json IS NOT NULL
		ORDER BY updated_at DESC
		LIMIT 1
	`, advisoryID, pkg, version).Scan(&verdictJSON)

	if err == nil {
		var v models.Verdict
		if err := json.Unmarshal([]byte(verdictJSON), &v); err == nil {
			return &v, nil
		}
	} else if err != sql.ErrNoRows {
		return nil, err
	}

	// 2. Cross-advisory cache: STRICTLY FORBIDDEN if the package is imported in the repo!
	if isPackageImported {
		return nil, nil
	}

	// For completely unimported packages (e.g. tar, qs, semver, yaml, minimist),
	// if another finding for the same package@version was already confirmed unreachable,
	// reuse that unreachable verdict.
	err = db.QueryRowContext(ctx, `
		SELECT verdict_json
		FROM findings
		WHERE package = ? AND current_version = ?
		  AND reachable = 0
		  AND state NOT IN ('DETECTED', 'NEEDS_REVIEW', 'FAILED')
		  AND verdict_json IS NOT NULL
		ORDER BY updated_at DESC
		LIMIT 1
	`, pkg, version).Scan(&verdictJSON)

	if err == nil {
		var v models.Verdict
		if err := json.Unmarshal([]byte(verdictJSON), &v); err == nil {
			return &v, nil
		}
	} else if err != sql.ErrNoRows {
		return nil, err
	}

	return nil, nil
}
