// Package policy implements the autonomy mode decision engine.
// It determines whether the agent should act, ask, or report based on
// the repository's autonomy level and the finding's risk profile.
package policy

import (
	"github.com/rebira/sealer/internal/models"
)

// Action represents what the policy engine decides.
type Action string

const (
	ActionReport Action = "report" // Log only, do not propose or act
	ActionAsk    Action = "ask"    // Propose and wait for human approval
	ActionAct    Action = "act"    // Open PR automatically
)

// Decision contains the policy engine's output for a finding.
type Decision struct {
	Action Action `json:"action"`
	Reason string `json:"reason"`
}

// Engine evaluates findings against autonomy rules.
type Engine struct{}

// New creates a new policy Engine.
func New() *Engine {
	return &Engine{}
}

// Evaluate determines the action for a finding given the autonomy level.
//
// Rules from the spec:
//   - Observe: investigate and report only
//   - Propose: investigate, then wait for human approval before opening a PR
//   - Auto-act: open a PR automatically only if: reachable, P0 or P1, patch-level, low breaking risk
//   - Major-version upgrades ALWAYS require a human, in EVERY mode
//   - The agent NEVER merges
func (e *Engine) Evaluate(autonomy models.AutonomyLevel, verdict *models.Verdict) Decision {
	// If no verdict yet, always just report
	if verdict == nil {
		return Decision{Action: ActionReport, Reason: "no verdict available yet"}
	}

	// Unreachable findings are strictly report-only in every mode
	if !verdict.Reachable {
		return Decision{Action: ActionReport, Reason: "unreachable — report only"}
	}

	// Rule: major-version upgrades always require human approval
	if verdict.UpgradeType == models.UpgradeMajor {
		if autonomy == models.AutonomyObserve {
			return Decision{Action: ActionReport, Reason: "observe mode — major upgrade requires human review"}
		}
		return Decision{Action: ActionAsk, Reason: "major-version upgrade always requires human approval"}
	}

	switch autonomy {
	case models.AutonomyObserve:
		return Decision{Action: ActionReport, Reason: "observe mode — report only"}

	case models.AutonomyPropose:
		if verdict.Reachable {
			return Decision{Action: ActionAsk, Reason: "propose mode — reachable finding, awaiting human approval"}
		}
		return Decision{Action: ActionReport, Reason: "propose mode — unreachable, report only"}

	case models.AutonomyAutoAct:
		// Auto-act only when ALL conditions are met:
		// 1. Reachable
		// 2. P0 or P1 priority
		// 3. Patch-level upgrade
		// 4. Low breaking risk
		if !verdict.Reachable {
			return Decision{Action: ActionReport, Reason: "auto-act — not reachable, report only"}
		}
		if verdict.Priority != models.PriorityP0 && verdict.Priority != models.PriorityP1 {
			return Decision{Action: ActionAsk, Reason: "auto-act — priority not P0/P1, needs human approval"}
		}
		if verdict.UpgradeType != models.UpgradePatch {
			return Decision{Action: ActionAsk, Reason: "auto-act — not a patch upgrade, needs human approval"}
		}
		if verdict.BreakingRisk != models.BreakingRiskLow {
			return Decision{Action: ActionAsk, Reason: "auto-act — breaking risk not low, needs human approval"}
		}
		return Decision{Action: ActionAct, Reason: "auto-act — reachable P0/P1 patch with low breaking risk"}
	}

	return Decision{Action: ActionReport, Reason: "unknown autonomy level — defaulting to report"}
}
