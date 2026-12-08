//go:build cgo && ((linux && (amd64 || arm64)) || (darwin && arm64))

package syntra

import (
	"errors"
	"math"
	"testing"
)

var _ WorkContextInterface = (*WorkContext)(nil)

type malformedPolicyCallbacks struct {
	prepare DecisionOrOutcome
	outcome TerminalEvidenceOwnedOutcome
}

type DecisionOrOutcome struct {
	hasDecision bool
	decision    TerminalDecision
}

func (*malformedPolicyCallbacks) RequestCap(*WorkContext, BoundPeer, string, []byte) (*uint32, error) {
	panic("private callback panic")
}

func (c *malformedPolicyCallbacks) PrepareTerminal(*WorkContext, BoundPeer, string, []byte) (TerminalDecision, error) {
	if c.prepare.hasDecision {
		return c.prepare.decision, nil
	}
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

func TestSDKGuardedPrepareTerminalError(t *testing.T) {
	callbacks := &malformedPolicyCallbacks{}
	guard := guardedRequestPolicyCallbacks{callbacks}

	for name, decision := range map[string]TerminalDecision{
		"pointer_variant": &TerminalDecisionError{Code: 3, Message: "bad"},
		"invalid_utf8":    TerminalDecisionError{Code: 3, Message: "bad\xff"},
	} {
		callbacks.prepare = DecisionOrOutcome{hasDecision: true, decision: decision}
		if got, err := guard.PrepareTerminal(nil, BoundPeer{}, "", nil); got != nil || !errors.Is(err, ErrCallbackErrorFailed) {
			t.Errorf("%s: got (%v, %v), want (nil, callback failure)", name, got, err)
		}
	}

	want := TerminalDecisionError{Code: 3, Message: "invalid input"}
	callbacks.prepare = DecisionOrOutcome{hasDecision: true, decision: want}
	got, err := guard.PrepareTerminal(nil, BoundPeer{}, "", nil)
	termErr, ok := got.(TerminalDecisionError)
	if err != nil || !ok || termErr != want {
		t.Errorf("valid error decision: got (%v, %v), want (%+v, nil)", got, err, want)
	}
}

type malformedHostPolicyCallbacks struct {
	acceptPanic bool
	lookupErr   bool
	authorize   func() (Admission, error)
	closedPanic bool
	closedErr   bool
}

func (c *malformedHostPolicyCallbacks) AcceptPeer(*WorkContext, *TcpPeer) (bool, error) {
	if c.acceptPanic {
		panic("private accept panic")
	}
	return true, nil
}

func (c *malformedHostPolicyCallbacks) LookupPeerKey(*WorkContext, *TcpPeer, KeyLookup) (*[]byte, error) {
	if c.lookupErr {
		return nil, errors.New("private lookup error")
	}
	return nil, nil
}

func (c *malformedHostPolicyCallbacks) Authorize(*WorkContext, BoundPeer, string) (Admission, error) {
	if c.authorize != nil {
		return c.authorize()
	}
	panic("private authorize panic")
}

func (c *malformedHostPolicyCallbacks) OnPeerClosed(uint64) error {
	if c.closedPanic {
		panic("private on_peer_closed panic")
	}
	if c.closedErr {
		return errors.New("private on_peer_closed error")
	}
	return nil
}

func TestSDKGuardedHostPolicyCallbacks(t *testing.T) {
	cb := &malformedHostPolicyCallbacks{acceptPanic: true, lookupErr: true, closedPanic: true}
	guard := guardedHostPolicyCallbacks{cb}

	_, acceptErr := guard.AcceptPeer(nil, nil)
	_, lookupErr := guard.LookupPeerKey(nil, nil, KeyLookup{})
	_, authPanicErr := guard.Authorize(nil, BoundPeer{}, "")
	closedPanicErr := guard.OnPeerClosed(1)
	cb.closedPanic = false
	cb.closedErr = true
	closedErr := guard.OnPeerClosed(1)

	for name, err := range map[string]error{
		"accept_panic":    acceptErr,
		"lookup_error":    lookupErr,
		"authorize_panic": authPanicErr,
		"closed_panic":    closedPanicErr,
		"closed_error":    closedErr,
	} {
		if !errors.Is(err, ErrCallbackErrorFailed) {
			t.Errorf("%s: expected generic callback failure, got %v", name, err)
		}
	}

	invalidAdmissions := []Admission{0, 99}
	if ^uint(0) > math.MaxUint32 {
		invalidAdmissions = append(invalidAdmissions, Admission(uint(1)<<32|uint(AdmissionAllow)))
	}
	for _, invalid := range invalidAdmissions {
		cb.authorize = func() (Admission, error) { return invalid, nil }
		if _, err := guard.Authorize(nil, BoundPeer{}, ""); !errors.Is(err, ErrCallbackErrorFailed) {
			t.Errorf("invalid admission %d: expected generic callback failure, got %v", invalid, err)
		}
	}

	for _, valid := range []Admission{AdmissionAllow, AdmissionDeny, AdmissionWithdraw} {
		cb.authorize = func() (Admission, error) { return valid, nil }
		got, err := guard.Authorize(nil, BoundPeer{}, "")
		if err != nil || got != valid {
			t.Errorf("valid admission %d: got (%d, %v), want (%d, nil)", valid, got, err, valid)
		}
	}

	var typedNil *malformedHostPolicyCallbacks
	if !nilCallback(typedNil) {
		t.Fatal("typed nil host policy callbacks must be rejected")
	}
	if _, err := ListenTcpWithHostPolicy(TcpHostConfig{}, TcpHostLimits{}, &malformedHostCallbacksStub{}, TcpRequestPolicy{}, &malformedPolicyCallbacks{}, typedNil); !errors.Is(err, ErrTransportErrorInvalidArgument) {
		t.Fatalf("ListenTcpWithHostPolicy with typed nil host policy: want InvalidArgument, got %v", err)
	}
}

type malformedHostCallbacksStub struct{}

func (*malformedHostCallbacksStub) LookupKey(*WorkContext, KeyLookup) (*[]byte, error) {
	return nil, nil
}
func (*malformedHostCallbacksStub) Admit(*WorkContext, VerifiedChannel, []byte) (*string, error) {
	return nil, nil
}
func (*malformedHostCallbacksStub) BindingActive(VerifiedChannel) (bool, error) { return false, nil }
func (*malformedHostCallbacksStub) Handle(*WorkContext, BoundPeer, string, []byte) (RpcReply, error) {
	return RpcReplyPayload{}, nil
}

type stubCancelObserver struct {
	fn func() error
}

func (s *stubCancelObserver) OnCancel() error {
	return s.fn()
}

func TestSDKGuardedCancelObserver(t *testing.T) {
	panicGuard := guardedCancelObserver{observer: &stubCancelObserver{fn: func() error {
		panic("private cancel observer panic")
	}}}
	if err := panicGuard.OnCancel(); !errors.Is(err, ErrCallbackErrorFailed) {
		t.Errorf("panic observer: want generic callback failure, got %v", err)
	}

	errGuard := guardedCancelObserver{observer: &stubCancelObserver{fn: func() error {
		return errors.New("private cancel observer error")
	}}}
	if err := errGuard.OnCancel(); !errors.Is(err, ErrCallbackErrorFailed) {
		t.Errorf("error observer: want generic callback failure, got %v", err)
	}

	okGuard := guardedCancelObserver{observer: &stubCancelObserver{fn: func() error { return nil }}}
	if err := okGuard.OnCancel(); err != nil {
		t.Errorf("ok observer: want nil, got %v", err)
	}

	var nilCtx *WorkContext
	if reg := nilCtx.ObserveCancel(&stubCancelObserver{fn: func() error { return nil }}); reg != nil {
		t.Fatalf("nil WorkContext.ObserveCancel: got %v, want nil", reg)
	}
	var typedNilObserver *stubCancelObserver
	if !nilCallback(typedNilObserver) {
		t.Fatal("typed nil CancelObserver must be rejected")
	}
	if reg := nilCtx.ObserveCancel(typedNilObserver); reg != nil {
		t.Fatalf("nil WorkContext.ObserveCancel(typed nil): got %v, want nil", reg)
	}
}
