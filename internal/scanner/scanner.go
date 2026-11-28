// Package scanner handles vulnerability scanning via OSV.dev.
package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/rebira/sealer/internal/audit"
	"github.com/rebira/sealer/internal/db"
	"github.com/rebira/sealer/internal/models"
)

// Scanner queries OSV.dev for vulnerabilities in npm packages.
type Scanner struct {
	DB         *db.DB
	Audit      *audit.Logger
	HTTPClient *http.Client
}

// New creates a new Scanner.
func New(database *db.DB, auditLogger *audit.Logger) *Scanner {
	return &Scanner{
		DB:    database,
		Audit: auditLogger,
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// PackageInfo represents a parsed dependency from package.json.
type PackageInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Direct  bool   `json:"direct"`
}

// OSVQuery is the request body for the OSV.dev API.
type OSVQuery struct {
	Package OSVPackage `json:"package"`
	Version string     `json:"version"`
}

// OSVPackage identifies a package for OSV.dev.
type OSVPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

// OSVResponse is the response from OSV.dev.
type OSVResponse struct {
	Vulns []OSVVulnerability `json:"vulns"`
}

// OSVVulnerability represents a single vulnerability from OSV.dev.
type OSVVulnerability struct {
	ID       string `json:"id"`
	Summary  string `json:"summary"`
	Details  string `json:"details"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced string `json:"introduced,omitempty"`
				Fixed      string `json:"fixed,omitempty"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	DatabaseSpecific map[string]interface{} `json:"database_specific"`
	Aliases          []string               `json:"aliases"`
}

// QueryOSV queries OSV.dev for vulnerabilities affecting a specific package version.
func (s *Scanner) QueryOSV(ctx context.Context, pkgName, version string) ([]OSVVulnerability, error) {
	query := OSVQuery{
		Package: OSVPackage{
			Name:      pkgName,
			Ecosystem: "npm",
		},
		Version: version,
	}

	body, err := json.Marshal(query)
	if err != nil {
		return nil, fmt.Errorf("marshal OSV query: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", "https://api.osv.dev/v1/query", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create OSV request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("OSV API request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("OSV API error %d: %s", resp.StatusCode, string(respBody))
	}

	var osvResp OSVResponse
	if err := json.NewDecoder(resp.Body).Decode(&osvResp); err != nil {
		return nil, fmt.Errorf("decode OSV response: %w", err)
	}

	return osvResp.Vulns, nil
}

// ScanDependencies scans all dependencies and stores findings.
func (s *Scanner) ScanDependencies(ctx context.Context, repoID, scanID int64, deps []PackageInfo) (int, error) {
	totalFindings := 0

	for _, dep := range deps {
		log.Printf("Querying OSV for %s@%s", dep.Name, dep.Version)

		vulns, err := s.QueryOSV(ctx, dep.Name, dep.Version)
		if err != nil {
			log.Printf("Warning: OSV query failed for %s@%s: %v", dep.Name, dep.Version, err)
			continue
		}

		for _, vuln := range vulns {
			advisoryID := vuln.ID
			// Use first alias (CVE) if available
			for _, alias := range vuln.Aliases {
				if len(alias) > 4 && alias[:4] == "CVE-" {
					advisoryID = alias
					break
				}
			}

			// Extract fix version
			fixVersion := extractFixVersion(vuln)

			// Extract severity
			severity := extractSeverity(vuln)

			finding := &models.Finding{
				RepoID:         repoID,
				ScanID:         scanID,
				AdvisoryID:     vuln.ID,
				Package:        dep.Name,
				CurrentVersion: dep.Version,
				FixVersion:     fixVersion,
				Severity:       severity,
				Summary:        vuln.Summary,
			}

			stored, isNew, err := s.DB.UpsertFindingWithStatus(ctx, finding)
			if err != nil {
				log.Printf("Warning: failed to store finding %s for %s: %v", advisoryID, dep.Name, err)
				continue
			}

			if isNew {
				s.Audit.LogFindingDetected(ctx, stored.ID, vuln.ID, dep.Name, dep.Version)
			}
			totalFindings++
		}
	}

	return totalFindings, nil
}

// extractFixVersion finds the fixed version from an OSV vulnerability.
func extractFixVersion(vuln OSVVulnerability) string {
	for _, affected := range vuln.Affected {
		for _, r := range affected.Ranges {
			for _, event := range r.Events {
				if event.Fixed != "" {
					return event.Fixed
				}
			}
		}
	}
	return ""
}

// extractSeverity extracts the severity level from an OSV vulnerability.
func extractSeverity(vuln OSVVulnerability) string {
	// Check database_specific for severity
	if vuln.DatabaseSpecific != nil {
		if sev, ok := vuln.DatabaseSpecific["severity"].(string); ok {
			return sev
		}
	}
	// Check severity scores
	for _, sev := range vuln.Severity {
		if sev.Type == "CVSS_V3" {
			return classifyCVSS(sev.Score)
		}
	}
	return "MODERATE"
}

// classifyCVSS converts a CVSS score string to a severity label.
func classifyCVSS(score string) string {
	// CVSS v3 vector strings start with "CVSS:3." — we look for the base score
	// For simplicity, treat presence as "HIGH" since we have the vector, not numeric score
	return "HIGH"
}
