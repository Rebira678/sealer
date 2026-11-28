package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/rebira/sealer/internal/models"
)

// VerdictSchema is the JSON schema definition for validating agent verdicts.
var VerdictSchema = map[string]interface{}{
	"type": "object",
	"required": []string{
		"reachable", "confidence", "evidence", "priority",
		"fix_version", "upgrade_type", "breaking_risk", "reasoning",
	},
	"properties": map[string]interface{}{
		"reachable":     map[string]string{"type": "boolean"},
		"confidence":    map[string]interface{}{"type": "string", "enum": []string{"high", "medium", "low"}},
		"priority":      map[string]interface{}{"type": "string", "enum": []string{"P0", "P1", "P2", "P3"}},
		"fix_version":   map[string]string{"type": "string"},
		"upgrade_type":  map[string]interface{}{"type": "string", "enum": []string{"patch", "minor", "major"}},
		"breaking_risk": map[string]interface{}{"type": "string", "enum": []string{"low", "medium", "high"}},
		"reasoning":     map[string]string{"type": "string"},
		"evidence": map[string]interface{}{
			"type": "array",
			"items": map[string]interface{}{
				"type":     "object",
				"required": []string{"file", "line", "snippet"},
				"properties": map[string]interface{}{
					"file":    map[string]string{"type": "string"},
					"line":    map[string]string{"type": "integer"},
					"snippet": map[string]string{"type": "string"},
				},
			},
		},
	},
}

// ValidateVerdict checks that a JSON response conforms to the verdict schema.
// Returns the parsed Verdict or an error describing what's wrong.
func ValidateVerdict(data []byte) (*models.Verdict, error) {
	var verdict models.Verdict
	if err := json.Unmarshal(data, &verdict); err != nil {
		return nil, fmt.Errorf("invalid verdict JSON: %w", err)
	}

	verdict.Confidence = models.Confidence(strings.TrimSpace(string(verdict.Confidence)))
	verdict.Priority = models.Priority(strings.TrimSpace(string(verdict.Priority)))
	verdict.UpgradeType = models.UpgradeType(strings.TrimSpace(string(verdict.UpgradeType)))
	verdict.BreakingRisk = models.BreakingRisk(strings.TrimSpace(string(verdict.BreakingRisk)))
	verdict.FixVersion = strings.TrimSpace(verdict.FixVersion)
	verdict.Reasoning = strings.TrimSpace(verdict.Reasoning)

	// Validate required fields
	if verdict.Confidence == "" {
		return nil, fmt.Errorf("missing required field: confidence")
	}
	if verdict.Priority == "" {
		return nil, fmt.Errorf("missing required field: priority")
	}
	if verdict.Reasoning == "" {
		return nil, fmt.Errorf("missing required field: reasoning")
	}

	// Validate enum values
	switch verdict.Confidence {
	case models.ConfidenceHigh, models.ConfidenceMedium, models.ConfidenceLow:
	default:
		return nil, fmt.Errorf("invalid confidence value: %s", verdict.Confidence)
	}

	switch verdict.Priority {
	case models.PriorityP0, models.PriorityP1, models.PriorityP2, models.PriorityP3:
	default:
		return nil, fmt.Errorf("invalid priority value: %s", verdict.Priority)
	}

	switch verdict.UpgradeType {
	case models.UpgradePatch, models.UpgradeMinor, models.UpgradeMajor, "":
	default:
		return nil, fmt.Errorf("invalid upgrade_type value: %s", verdict.UpgradeType)
	}

	switch verdict.BreakingRisk {
	case models.BreakingRiskLow, models.BreakingRiskMedium, models.BreakingRiskHigh, "":
	default:
		return nil, fmt.Errorf("invalid breaking_risk value: %s", verdict.BreakingRisk)
	}

	// If reachable, evidence is required
	if verdict.Reachable && len(verdict.Evidence) == 0 {
		return nil, fmt.Errorf("reachable verdict requires at least one evidence entry")
	}

	// Validate evidence entries
	for i, e := range verdict.Evidence {
		if e.File == "" {
			return nil, fmt.Errorf("evidence[%d]: missing file", i)
		}
		if e.Line <= 0 {
			return nil, fmt.Errorf("evidence[%d]: line must be positive", i)
		}
	}

	return &verdict, nil
}
