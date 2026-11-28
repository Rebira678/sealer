package policy

import (
	"testing"

	"github.com/rebira/sealer/internal/models"
)

func TestObserveModeAlwaysReports(t *testing.T) {
	e := New()
	verdicts := []*models.Verdict{
		{Reachable: true, Priority: models.PriorityP0, UpgradeType: models.UpgradePatch, BreakingRisk: models.BreakingRiskLow},
		{Reachable: true, Priority: models.PriorityP1, UpgradeType: models.UpgradeMinor, BreakingRisk: models.BreakingRiskMedium},
		{Reachable: false, Priority: models.PriorityP3},
	}
	for _, v := range verdicts {
		d := e.Evaluate(models.AutonomyObserve, v)
		if d.Action != ActionReport {
			t.Errorf("observe mode should always report, got %s for %+v", d.Action, v)
		}
	}
}

func TestMajorUpgradeAlwaysRequiresHuman(t *testing.T) {
	e := New()
	v := &models.Verdict{
		Reachable:    true,
		Priority:     models.PriorityP0,
		UpgradeType:  models.UpgradeMajor,
		BreakingRisk: models.BreakingRiskLow,
	}

	// Even in auto-act, major = ask
	d := e.Evaluate(models.AutonomyAutoAct, v)
	if d.Action != ActionAsk {
		t.Errorf("major upgrade in auto-act should ask, got %s", d.Action)
	}

	// In propose, major = ask
	d = e.Evaluate(models.AutonomyPropose, v)
	if d.Action != ActionAsk {
		t.Errorf("major upgrade in propose should ask, got %s", d.Action)
	}

	// In observe, major = report (observe always reports)
	d = e.Evaluate(models.AutonomyObserve, v)
	if d.Action != ActionReport {
		t.Errorf("major upgrade in observe should report, got %s", d.Action)
	}
}

func TestAutoActOnlyWhenAllConditionsMet(t *testing.T) {
	e := New()

	// All conditions met → act
	v := &models.Verdict{
		Reachable:    true,
		Priority:     models.PriorityP0,
		UpgradeType:  models.UpgradePatch,
		BreakingRisk: models.BreakingRiskLow,
	}
	d := e.Evaluate(models.AutonomyAutoAct, v)
	if d.Action != ActionAct {
		t.Errorf("expected act, got %s: %s", d.Action, d.Reason)
	}

	// Not reachable → report
	v2 := &models.Verdict{
		Reachable:    false,
		Priority:     models.PriorityP0,
		UpgradeType:  models.UpgradePatch,
		BreakingRisk: models.BreakingRiskLow,
	}
	d = e.Evaluate(models.AutonomyAutoAct, v2)
	if d.Action != ActionReport {
		t.Errorf("unreachable in auto-act should report, got %s", d.Action)
	}

	// P2 priority → ask
	v3 := &models.Verdict{
		Reachable:    true,
		Priority:     models.PriorityP2,
		UpgradeType:  models.UpgradePatch,
		BreakingRisk: models.BreakingRiskLow,
	}
	d = e.Evaluate(models.AutonomyAutoAct, v3)
	if d.Action != ActionAsk {
		t.Errorf("P2 in auto-act should ask, got %s", d.Action)
	}

	// Minor upgrade → ask
	v4 := &models.Verdict{
		Reachable:    true,
		Priority:     models.PriorityP0,
		UpgradeType:  models.UpgradeMinor,
		BreakingRisk: models.BreakingRiskLow,
	}
	d = e.Evaluate(models.AutonomyAutoAct, v4)
	if d.Action != ActionAsk {
		t.Errorf("minor upgrade in auto-act should ask, got %s", d.Action)
	}

	// High breaking risk → ask
	v5 := &models.Verdict{
		Reachable:    true,
		Priority:     models.PriorityP0,
		UpgradeType:  models.UpgradePatch,
		BreakingRisk: models.BreakingRiskHigh,
	}
	d = e.Evaluate(models.AutonomyAutoAct, v5)
	if d.Action != ActionAsk {
		t.Errorf("high breaking risk in auto-act should ask, got %s", d.Action)
	}
}

func TestProposeMode(t *testing.T) {
	e := New()

	// Reachable → ask
	v := &models.Verdict{
		Reachable:    true,
		Priority:     models.PriorityP1,
		UpgradeType:  models.UpgradePatch,
		BreakingRisk: models.BreakingRiskLow,
	}
	d := e.Evaluate(models.AutonomyPropose, v)
	if d.Action != ActionAsk {
		t.Errorf("reachable in propose should ask, got %s", d.Action)
	}

	// Unreachable → report
	v2 := &models.Verdict{Reachable: false, Priority: models.PriorityP3}
	d = e.Evaluate(models.AutonomyPropose, v2)
	if d.Action != ActionReport {
		t.Errorf("unreachable in propose should report, got %s", d.Action)
	}
}

func TestNilVerdict(t *testing.T) {
	e := New()
	d := e.Evaluate(models.AutonomyAutoAct, nil)
	if d.Action != ActionReport {
		t.Errorf("nil verdict should report, got %s", d.Action)
	}
}

func TestUnreachableFindingsAreNeverProposed(t *testing.T) {
	e := New()

	modes := []models.AutonomyLevel{models.AutonomyObserve, models.AutonomyPropose, models.AutonomyAutoAct}
	upgradeTypes := []models.UpgradeType{models.UpgradePatch, models.UpgradeMinor, models.UpgradeMajor}

	for _, mode := range modes {
		for _, ut := range upgradeTypes {
			v := &models.Verdict{
				Reachable:   false,
				Priority:    models.PriorityP3,
				UpgradeType: ut,
				FixVersion:  "2.0.0",
			}
			d := e.Evaluate(mode, v)
			if d.Action != ActionReport {
				t.Errorf("unreachable finding with upgrade_type=%s in mode=%s must be report-only, got action=%s", ut, mode, d.Action)
			}
		}
	}
}
