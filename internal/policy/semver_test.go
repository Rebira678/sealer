package policy_test

import (
	"testing"

	"github.com/rebira/sealer/internal/models"
	"github.com/rebira/sealer/internal/policy"
)

func TestComputeUpgradeType(t *testing.T) {
	tests := []struct {
		name     string
		current  string
		fix      string
		expected models.UpgradeType
	}{
		// Patch cases (1.x+)
		{"standard patch bump", "1.2.3", "1.2.4", models.UpgradePatch},
		{"lodash patch bump", "4.17.19", "4.17.21", models.UpgradePatch},
		{"v-prefixed patch bump", "v1.0.0", "v1.0.1", models.UpgradePatch},
		{"same version returns patch", "1.0.0", "1.0.0", models.UpgradePatch},

		// Patch cases (0.x - patch bump preserves compatibility)
		{"0.x patch bump", "0.21.1", "0.21.2", models.UpgradePatch},
		{"0.x v-prefixed patch bump", "v0.14.2", "v0.14.3", models.UpgradePatch},

		// Minor cases (1.x+)
		{"standard minor bump", "1.2.0", "1.3.0", models.UpgradeMinor},
		{"lodash 4.17 to 4.18 (finding 5)", "4.17.19", "4.18.0", models.UpgradeMinor},
		{"minor bump with patch reset", "2.14.3", "2.15.0", models.UpgradeMinor},

		// SemVer §4: 0.x minor bumps MUST be treated as major (breaking)
		{"0.x minor bump treated as major", "0.5.1", "0.6.0", models.UpgradeMajor},
		{"0.x axios 0.21 to 0.22 treated as major", "0.21.1", "0.22.0", models.UpgradeMajor},

		// Major cases
		{"standard major bump", "1.0.0", "2.0.0", models.UpgradeMajor},
		{"axios 0.x to 1.x", "0.21.1", "1.15.0", models.UpgradeMajor},
		{"jsonwebtoken 8.x to 9.x", "8.5.1", "9.0.0", models.UpgradeMajor},
		{"major with lower minor", "1.9.9", "2.0.0", models.UpgradeMajor},

		// Prerelease cases
		{"prerelease to release (same numbers)", "1.0.0-beta.1", "1.0.0", models.UpgradePatch},
		{"prerelease bump", "1.0.0-rc.1", "1.0.0-rc.2", models.UpgradePatch},
		{"prerelease with minor bump", "1.0.0-beta", "1.1.0", models.UpgradeMinor},
		{"prerelease with major bump", "1.0.0-rc.1", "2.0.0-rc.1", models.UpgradeMajor},

		// Fail safe tests: empty, non-semver, unparseable MUST return major
		{"empty current returns major", "", "1.0.0", models.UpgradeMajor},
		{"empty fix returns major", "1.0.0", "", models.UpgradeMajor},
		{"both empty returns major", "", "", models.UpgradeMajor},
		{"non-semver string current", "unknown", "1.0.0", models.UpgradeMajor},
		{"non-semver string fix", "1.0.0", "latest", models.UpgradeMajor},
		{"malformed semver with letters", "1.2.x", "1.3.0", models.UpgradeMajor},
		{"whitespace only", "   ", "1.0.0", models.UpgradeMajor},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := policy.ComputeUpgradeType(tt.current, tt.fix)
			if got != tt.expected {
				t.Errorf("ComputeUpgradeType(%q, %q) = %q, expected %q", tt.current, tt.fix, got, tt.expected)
			}
		})
	}
}
