package agent

import (
	"encoding/json"
	"testing"
)

func TestValidateVerdict_ValidReachable(t *testing.T) {
	v := map[string]interface{}{
		"reachable":     true,
		"confidence":    "high",
		"evidence":      []interface{}{map[string]interface{}{"file": "src/index.js", "line": 42, "snippet": "require('lodash')"}},
		"priority":      "P0",
		"fix_version":   "4.17.21",
		"upgrade_type":  "patch",
		"breaking_risk": "low",
		"reasoning":     "lodash.template is called with user input",
	}
	data, _ := json.Marshal(v)
	verdict, err := ValidateVerdict(data)
	if err != nil {
		t.Fatalf("expected valid verdict, got error: %v", err)
	}
	if !verdict.Reachable {
		t.Error("expected reachable to be true")
	}
	if verdict.Priority != "P0" {
		t.Errorf("expected P0, got %s", verdict.Priority)
	}
}

func TestValidateVerdict_ValidUnreachable(t *testing.T) {
	v := map[string]interface{}{
		"reachable":     false,
		"confidence":    "high",
		"evidence":      []interface{}{},
		"priority":      "P3",
		"fix_version":   "1.2.6",
		"upgrade_type":  "patch",
		"breaking_risk": "low",
		"reasoning":     "minimist is not imported anywhere in the codebase",
	}
	data, _ := json.Marshal(v)
	_, err := ValidateVerdict(data)
	if err != nil {
		t.Fatalf("expected valid verdict, got error: %v", err)
	}
}

func TestValidateVerdict_ReachableWithoutEvidence(t *testing.T) {
	v := map[string]interface{}{
		"reachable":     true,
		"confidence":    "high",
		"evidence":      []interface{}{},
		"priority":      "P1",
		"fix_version":   "1.0.0",
		"upgrade_type":  "patch",
		"breaking_risk": "low",
		"reasoning":     "it's used",
	}
	data, _ := json.Marshal(v)
	_, err := ValidateVerdict(data)
	if err == nil {
		t.Error("expected error for reachable verdict without evidence")
	}
}

func TestValidateVerdict_InvalidPriority(t *testing.T) {
	v := map[string]interface{}{
		"reachable":     false,
		"confidence":    "high",
		"evidence":      []interface{}{},
		"priority":      "P5",
		"fix_version":   "1.0.0",
		"upgrade_type":  "patch",
		"breaking_risk": "low",
		"reasoning":     "test",
	}
	data, _ := json.Marshal(v)
	_, err := ValidateVerdict(data)
	if err == nil {
		t.Error("expected error for invalid priority P5")
	}
}

func TestValidateVerdict_InvalidJSON(t *testing.T) {
	_, err := ValidateVerdict([]byte("not json"))
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestValidateVerdict_MissingReasoning(t *testing.T) {
	v := map[string]interface{}{
		"reachable":     false,
		"confidence":    "low",
		"evidence":      []interface{}{},
		"priority":      "P3",
		"fix_version":   "1.0.0",
		"upgrade_type":  "patch",
		"breaking_risk": "low",
	}
	data, _ := json.Marshal(v)
	_, err := ValidateVerdict(data)
	if err == nil {
		t.Error("expected error for missing reasoning")
	}
}

func TestValidateVerdict_EvidenceWithoutFile(t *testing.T) {
	v := map[string]interface{}{
		"reachable":     true,
		"confidence":    "medium",
		"evidence":      []interface{}{map[string]interface{}{"file": "", "line": 1, "snippet": "code"}},
		"priority":      "P1",
		"fix_version":   "1.0.0",
		"upgrade_type":  "patch",
		"breaking_risk": "low",
		"reasoning":     "test",
	}
	data, _ := json.Marshal(v)
	_, err := ValidateVerdict(data)
	if err == nil {
		t.Error("expected error for evidence with empty file")
	}
}
