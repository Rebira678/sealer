package models

import "testing"

func TestHappyPathTransitions(t *testing.T) {
	happyPath := []State{
		StateDetected,
		StateInvestigated,
		StateProposed,
		StateApproved,
		StatePROpened,
		StateVerified,
	}

	for i := 0; i < len(happyPath)-1; i++ {
		from := happyPath[i]
		to := happyPath[i+1]
		if !CanTransition(from, to) {
			t.Errorf("expected valid transition %s → %s", from, to)
		}
		result, err := Transition(from, to)
		if err != nil {
			t.Errorf("Transition(%s, %s) returned error: %v", from, to, err)
		}
		if result != to {
			t.Errorf("Transition(%s, %s) = %s, want %s", from, to, result, to)
		}
	}
}

func TestIllegalTransitions(t *testing.T) {
	illegal := [][2]State{
		{StateDetected, StateApproved},
		{StateDetected, StatePROpened},
		{StateDetected, StateVerified},
		{StateInvestigated, StatePROpened},
		{StateInvestigated, StateVerified},
		{StateProposed, StatePROpened},
		{StatePROpened, StateApproved},
		{StateVerified, StateApproved},
		{StateReverted, StateApproved},
	}

	for _, pair := range illegal {
		if CanTransition(pair[0], pair[1]) {
			t.Errorf("expected illegal transition %s → %s to be rejected", pair[0], pair[1])
		}
		_, err := Transition(pair[0], pair[1])
		if err == nil {
			t.Errorf("Transition(%s, %s) should return error", pair[0], pair[1])
		}
	}
}

func TestSideStateTransitions(t *testing.T) {
	// Every main state should be able to reach DISMISSED
	mainStates := []State{StateDetected, StateInvestigated, StateProposed, StateApproved}
	for _, s := range mainStates {
		if !CanTransition(s, StateDismissed) {
			t.Errorf("expected %s → DISMISSED to be valid", s)
		}
	}

	// DETECTED and INVESTIGATED should be able to reach NEEDS_REVIEW
	for _, s := range []State{StateDetected, StateInvestigated} {
		if !CanTransition(s, StateNeedsReview) {
			t.Errorf("expected %s → NEEDS_REVIEW to be valid", s)
		}
	}

	// PR_OPENED should be able to reach REVERTED
	if !CanTransition(StatePROpened, StateReverted) {
		t.Error("expected PR_OPENED → REVERTED to be valid")
	}

	// VERIFIED should be able to reach REVERTED
	if !CanTransition(StateVerified, StateReverted) {
		t.Error("expected VERIFIED → REVERTED to be valid")
	}
}

func TestIsValidState(t *testing.T) {
	for _, s := range AllStates {
		if !IsValidState(s) {
			t.Errorf("expected %s to be a valid state", s)
		}
	}

	if IsValidState("BOGUS") {
		t.Error("expected BOGUS to be an invalid state")
	}
}

func TestRevertedIsTerminal(t *testing.T) {
	if !StateReverted.IsTerminal() {
		t.Error("expected REVERTED to be terminal")
	}
}
