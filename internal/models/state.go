package models

import "fmt"

// State represents the lifecycle state of a finding.
type State string

const (
	StateDetected     State = "DETECTED"
	StateInvestigated State = "INVESTIGATED"
	StateProposed     State = "PROPOSED"
	StateApproved     State = "APPROVED"
	StatePROpened     State = "PR_OPENED"
	StateVerified     State = "VERIFIED"
	StateDismissed    State = "DISMISSED"
	StateReverted     State = "REVERTED"
	StateNeedsReview  State = "NEEDS_REVIEW"
	StateFailed       State = "FAILED"
)

// AllStates lists every valid state for validation.
var AllStates = []State{
	StateDetected, StateInvestigated, StateProposed, StateApproved,
	StatePROpened, StateVerified, StateDismissed, StateReverted,
	StateNeedsReview, StateFailed,
}

// transitions defines which state transitions are legal.
// The happy path: DETECTED → INVESTIGATED → PROPOSED → APPROVED → PR_OPENED → VERIFIED
// Side transitions allow moving to DISMISSED, NEEDS_REVIEW, FAILED, or REVERTED.
var transitions = map[State][]State{
	StateDetected:     {StateInvestigated, StateNeedsReview, StateFailed, StateDismissed},
	StateInvestigated: {StateProposed, StateDismissed, StateNeedsReview, StateFailed, StateDetected},
	StateProposed:     {StateApproved, StateDismissed, StateNeedsReview, StateInvestigated, StateDetected},
	StateApproved:     {StatePROpened, StateFailed, StateDismissed, StateDetected},
	StatePROpened:     {StateVerified, StateFailed, StateReverted, StateDismissed, StateInvestigated, StateDetected},
	StateVerified:     {StateReverted, StateDismissed, StatePROpened, StateInvestigated, StateDetected},
	StateDismissed:    {StateDetected},
	StateNeedsReview:  {StateInvestigated, StateDismissed, StateDetected},
	StateFailed:       {StateDetected, StateDismissed},
	StateReverted:     {StateInvestigated, StateDetected}, // Allow re-opening to INVESTIGATED, and reset to DETECTED
}

// IsValidState checks whether a string is a known state.
func IsValidState(s State) bool {
	for _, st := range AllStates {
		if st == s {
			return true
		}
	}
	return false
}

// IsTerminal returns true if the state cannot transition further in the normal forward flow.
func (s State) IsTerminal() bool {
	return s == StateReverted
}

// CanTransition checks whether moving from `from` to `to` is a valid transition.
func CanTransition(from, to State) bool {
	for _, allowed := range transitions[from] {
		if allowed == to {
			return true
		}
	}
	return false
}

// Transition validates and returns the new state, or an error if the transition is invalid.
func Transition(from, to State) (State, error) {
	if !CanTransition(from, to) {
		return from, fmt.Errorf("illegal state transition: %s → %s", from, to)
	}
	return to, nil
}
