package models

import "testing"

func TestComputePriority_TableDriven(t *testing.T) {
	tests := []struct {
		name       string
		severity   string
		reachable  bool
		confidence Confidence
		expected   Priority
	}{
		// Not reachable -> always P3
		{"unreachable critical", "CRITICAL", false, ConfidenceHigh, PriorityP3},
		{"unreachable high", "HIGH", false, ConfidenceHigh, PriorityP3},
		{"unreachable medium", "MODERATE", false, ConfidenceHigh, PriorityP3},
		{"unreachable low", "LOW", false, ConfidenceLow, PriorityP3},

		// Reachable + CRITICAL -> P0
		{"reachable critical high conf", "CRITICAL", true, ConfidenceHigh, PriorityP0},
		{"reachable critical med conf", "CRITICAL", true, ConfidenceMedium, PriorityP0},
		{"reachable critical low conf", "CRITICAL", true, ConfidenceLow, PriorityP0},

		// Reachable + HIGH -> P0 (high/med conf), P1 (low conf)
		{"lodash command injection (HIGH + high conf)", "HIGH", true, ConfidenceHigh, PriorityP0},
		{"reachable high med conf", "HIGH", true, ConfidenceMedium, PriorityP0},
		{"reachable high low conf", "HIGH", true, ConfidenceLow, PriorityP1},

		// Reachable + MODERATE/MEDIUM -> P1 (high/med conf), P2 (low conf)
		{"reachable moderate high conf", "MODERATE", true, ConfidenceHigh, PriorityP1},
		{"reachable medium med conf", "MEDIUM", true, ConfidenceMedium, PriorityP1},
		{"reachable moderate low conf", "MODERATE", true, ConfidenceLow, PriorityP2},

		// Reachable + LOW -> P2 (high/med conf), P3 (low conf)
		{"reachable low high conf", "LOW", true, ConfidenceHigh, PriorityP2},
		{"reachable low med conf", "LOW", true, ConfidenceMedium, PriorityP2},
		{"reachable low low conf", "LOW", true, ConfidenceLow, PriorityP3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ComputePriority(tt.severity, tt.reachable, tt.confidence)
			if got != tt.expected {
				t.Errorf("ComputePriority(%q, %v, %q) = %q; want %q",
					tt.severity, tt.reachable, tt.confidence, got, tt.expected)
			}
		})
	}
}
