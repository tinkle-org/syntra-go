//go:build cgo && ((linux && (amd64 || arm64)) || (darwin && arm64))

package syntra

import (
	"errors"
	"testing"
)

type malformedPolicyCallbacks struct{}

func (*malformedPolicyCallbacks) RequestCap(*WorkContext, BoundPeer, string, []byte) (*uint32, error) {
	panic("private callback panic")
}

func (*malformedPolicyCallbacks) PrepareTerminal(*WorkContext, BoundPeer, string, []byte) (TerminalDecision, error) {
	return &TerminalDecisionReject{}, nil
}

func (*malformedPolicyCallbacks) ObserveTerminal(*WorkContext, VerifiedChannel, *TerminalClaim) (TerminalEvidence, error) {
	return TerminalEvidenceOwnedOutcome{}, nil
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
