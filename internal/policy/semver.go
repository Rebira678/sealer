package policy

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/rebira/sealer/internal/models"
)

// Semver represents a parsed semantic version.
type Semver struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
	Raw        string
}

var semverRegex = regexp.MustCompile(`^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$`)

// ParseSemver parses a semver string into its constituent parts.
func ParseSemver(v string) (*Semver, bool) {
	v = strings.TrimSpace(v)
	v = strings.TrimLeft(v, "^~>=<")
	v = strings.TrimSpace(v)

	if v == "" {
		return nil, false
	}

	matches := semverRegex.FindStringSubmatch(v)
	if matches == nil {
		return nil, false
	}

	major, err := strconv.Atoi(matches[1])
	if err != nil {
		return nil, false
	}

	minor := 0
	if matches[2] != "" {
		minor, err = strconv.Atoi(matches[2])
		if err != nil {
			return nil, false
		}
	}

	patch := 0
	if matches[3] != "" {
		patch, err = strconv.Atoi(matches[3])
		if err != nil {
			return nil, false
		}
	}

	prerelease := matches[4]

	return &Semver{
		Major:      major,
		Minor:      minor,
		Patch:      patch,
		Prerelease: prerelease,
		Raw:        v,
	}, true
}

// ComputeUpgradeType determines whether an upgrade is patch, minor, or major
// by deterministically parsing and comparing current and fix versions.
//
// Safety rules:
//   - Empty, non-semver, or unparseable versions return "major" (fails safe to human review).
//   - SemVer §4: in 0.x (major == 0), minor bumps (0.21 -> 0.22) can contain breaking changes
//     and are treated as "major" (requiring human approval).
//   - 1.x+: major bump -> "major", minor bump -> "minor", patch bump -> "patch".
//   - Prerelease changes with identical major.minor.patch return "patch".
func ComputeUpgradeType(currentStr, fixStr string) models.UpgradeType {
	cur, okCur := ParseSemver(currentStr)
	fix, okFix := ParseSemver(fixStr)

	// Fail safe: any unparseable or empty version returns major (never patch/minor)
	if !okCur || !okFix {
		return models.UpgradeMajor
	}

	// Any major version difference is major
	if fix.Major != cur.Major {
		return models.UpgradeMajor
	}

	// SemVer §4: for 0.x.y, minor bumps break backward compatibility -> treat as major
	if cur.Major == 0 && fix.Minor != cur.Minor {
		return models.UpgradeMajor
	}

	// Standard minor bump for 1.x+
	if fix.Minor != cur.Minor {
		return models.UpgradeMinor
	}

	if fix.Patch != cur.Patch {
		return models.UpgradePatch
	}

	// Same major, minor, patch — changes in prerelease (e.g. 1.0.0-rc.1 -> 1.0.0) are patch-level
	if fix.Prerelease != cur.Prerelease {
		return models.UpgradePatch
	}

	return models.UpgradePatch
}
