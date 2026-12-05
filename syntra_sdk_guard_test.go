//go:build cgo && ((linux && (amd64 || arm64)) || (darwin && arm64))

package syntra

import (
	"errors"
	"testing"
)

type malformedPolicyCallbacks struct {
	outcome TerminalEvidenceOwnedOutcome
}

func (*malformedPolicyCallbacks) RequestCap(*WorkContext, BoundPeer, string, []byte) (*uint32, error) {
	panic("private callback panic")
}

func (*malformedPolicyCallbacks) PrepareTerminal(*WorkContext, BoundPeer, string, []byte) (TerminalDecision, error) {
	return &TerminalDecisionReject{}, nil
}

func (c *malformedPolicyCallbacks) ObserveTerminal(*WorkContext, VerifiedChannel, *TerminalClaim) (TerminalEvidence, error) {
	return c.outcome, nil
}

func (*malformedPolicyCallbacks) CommitTerminal(*WorkContext, VerifiedChannel, TerminalClaim) error {
	return errors.New("private callback error")
}

func TestSDKGuardedRequestPolicyCallbacks(t *testing.T) {
	guard := guardedRequestPolicyCallbacks{&malformedPolicyCallbacks{}}
	_, capErr := guard.RequestCap(nil, BoundPeer{}, "", nil)
	_, prepareErr := guard.PrepareTerminal(nil, BoundPeer{}, "", nil)
	_, observeErr := guard.ObserveTerminal(nil, VerifiedChannel{}, nil)
	commitErr := guard.CommitTerminal(nil, VerifiedChannel{}, TerminalClaim{})
	for name, err := range map[string]error{
		"cap": capErr, "prepare": prepareErr, "observe": observeErr, "commit": commitErr,
	} {
		if !errors.Is(err, ErrCallbackErrorFailed) {
			t.Errorf("%s: expected a generic callback failure, got %v", name, err)
		}
	}

	var callbacks *malformedPolicyCallbacks
	if !nilCallback(callbacks) {
		t.Fatal("typed nil policy callbacks must be rejected")
	}
	if validPolicyEncoding(TcpRequestPolicy{BudgetMethods: []string{"/fixture/\xff"}}) ||
		validPolicyEncoding(TcpRequestPolicy{TerminalMethods: []TerminalMethod{{Method: "/fixture/Test", Payloads: [][]byte{make([]byte, 1025)}}}}) {
		t.Fatal("invalid method encoding or oversized receipt passed the guard")
	}
}

func TestSDKGuardedRequestPolicyCallbacksOwnedOutcomeID(t *testing.T) {
	callbacks := &malformedPolicyCallbacks{outcome: TerminalEvidenceOwnedOutcome{
		Reservation:      make([]byte, 32),
		ExpectedRevision: 1,
		Revision:         2,
	}}
	guard := guardedRequestPolicyCallbacks{callbacks}
	if got, err := guard.ObserveTerminal(nil, VerifiedChannel{}, nil); got != nil || !errors.Is(err, ErrCallbackErrorFailed) {
		t.Errorf("outcome ID 0: got (%v, %v), want (nil, callback failure)", got, err)
	}

	callbacks.outcome.OutcomeId = 1
	got, err := guard.ObserveTerminal(nil, VerifiedChannel{}, nil)
	outcome, ok := got.(TerminalEvidenceOwnedOutcome)
	if err != nil || !ok || outcome.OutcomeId != 1 {
		t.Errorf("outcome ID 1: got (%v, %v), want owned outcome with ID 1 and no error", got, err)
	}
}
