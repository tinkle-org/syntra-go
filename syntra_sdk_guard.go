//go:build cgo && ((linux && (amd64 || arm64)) || (darwin && arm64))

// This file guards inputs before generated UniFFI conversion.

package syntra

import (
	"math"
	"reflect"
	"unicode/utf8"
)

// ListenTcp binds a numeric IP and port with an immutable, default-deny method policy.
// It rejects nil callbacks, unknown config discriminants, and non-UTF-8 config
// strings before UniFFI registers the callback handle. Callback errors and panics
// are reported without their details. Handle must return a RpcReplyPayload or
// RpcReplyError value, not a pointer, on success.
func ListenTcp(config TcpHostConfig, callbacks HostCallbacks) (*TcpHost, error) {
	if nilCallback(callbacks) || !validHostConfig(config) {
		return nil, NewTransportErrorInvalidArgument()
	}
	return listenTcp(config, guardedHostCallbacks{callbacks: callbacks})
}

// ListenTcpWithRequestPolicy starts a listener with opt-in request caps and terminal receipts.
// Like ListenTcp, it requires explicit method rules. Both callback interfaces must be non-nil.
// Return value variants, not pointers, from the policy callbacks.
func ListenTcpWithRequestPolicy(config TcpHostConfig, callbacks HostCallbacks, policy TcpRequestPolicy, policyCallbacks RequestPolicyCallbacks) (*TcpHost, error) {
	if nilCallback(callbacks) || nilCallback(policyCallbacks) || !validHostConfig(config) || !validPolicyEncoding(policy) {
		return nil, NewTransportErrorInvalidArgument()
	}
	return listenTcpWithRequestPolicy(config, guardedHostCallbacks{callbacks}, policy, guardedRequestPolicyCallbacks{policyCallbacks})
}

// ListenTcpWithHostPolicy starts a listener with pre-handshake peer control,
// explicit capacity and timeout limits, and live per-RPC authorization.
// It ignores TcpHostConfig.MethodRules, keeps request caps and terminal receipts
// opt-in, and requires all three callback interfaces to be non-nil.
func ListenTcpWithHostPolicy(config TcpHostConfig, limits TcpHostLimits, callbacks HostCallbacks, policy TcpRequestPolicy, policyCallbacks RequestPolicyCallbacks, hostPolicy HostPolicyCallbacks) (*TcpHost, error) {
	if nilCallback(callbacks) || nilCallback(policyCallbacks) || nilCallback(hostPolicy) ||
		!validHostConfig(config) || !validPolicyEncoding(policy) {
		return nil, NewTransportErrorInvalidArgument()
	}
	return listenTcpWithHostPolicy(config, limits, guardedHostCallbacks{callbacks}, policy,
		guardedRequestPolicyCallbacks{policyCallbacks}, guardedHostPolicyCallbacks{hostPolicy})
}

// ObserveCancel registers a guarded cancellation observer invoked at most once
// when the context cancels or expires. It returns nil if the receiver or observer
// is nil or if the context is already cancelled. Observer errors and panics are
// contained without propagating across cgo.
func (ctx *WorkContext) ObserveCancel(observer CancelObserver) **CancelRegistration {
	if ctx == nil || nilCallback(observer) {
		return nil
	}
	return ctx.observeCancel(guardedCancelObserver{observer: observer})
}

func validHostConfig(config TcpHostConfig) bool {
	if !utf8.ValidString(config.Address) || !utf8.ValidString(config.Scope) {
		return false
	}
	for _, mode := range config.Modes {
		if !validChannelMode(mode) {
			return false
		}
	}
	for _, rule := range config.MethodRules {
		if !validChannelMode(rule.Mode) || !utf8.ValidString(rule.Principal) || !utf8.ValidString(rule.Method) || !validAdmission(rule.Admission) {
			return false
		}
	}
	return true
}

// Apply the Rust policy's outer size limits before the generated converter allocates a buffer.
func validPolicyEncoding(policy TcpRequestPolicy) bool {
	validMethod := func(name string) bool { return len(name) <= 512 && utf8.ValidString(name) }
	if len(policy.BudgetMethods) > 256 || len(policy.TerminalMethods) > 256 {
		return false
	}
	for _, method := range policy.BudgetMethods {
		if !validMethod(method) {
			return false
		}
	}
	for _, entry := range policy.TerminalMethods {
		if !validMethod(entry.Method) || len(entry.Payloads) > 8 {
			return false
		}
		for _, payload := range entry.Payloads {
			if len(payload) > 1024 {
				return false
			}
		}
	}
	return true
}

// ConnectTcp dials a numeric IP and port and waits for readiness within the
// configured attempt budget. Pass a live cancellation handle from NewCancellation.
func ConnectTcp(config TcpClientConfig, cancel *Cancellation) (*TcpClient, error) {
	if cancel == nil || !validChannelMode(config.Mode) ||
		!utf8.ValidString(config.Address) || !utf8.ValidString(config.Scope) {
		return nil, NewTransportErrorInvalidArgument()
	}
	return connectTcp(config, cancel)
}

// validChannelMode checks the full Go value before UniFFI narrows it to int32.
func validChannelMode(mode ChannelMode) bool {
	return mode == ChannelModeBootstrap || mode == ChannelModeReturning
}

// validAdmission checks the full Go value before UniFFI narrows it to int32.
func validAdmission(admission Admission) bool {
	switch admission {
	case AdmissionAllow, AdmissionDeny, AdmissionWithdraw:
		return true
	default:
		return false
	}
}

// nilCallback also rejects typed nil implementations hidden in an interface.
func nilCallback(callbacks any) bool {
	v := reflect.ValueOf(callbacks)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// guardedHostCallbacks keeps application failures out of generated cgo dispatch.
type guardedHostCallbacks struct {
	callbacks HostCallbacks
}

// callHostCallback discards panic values and errors without invoking user formatting
// or unwrapping methods. Checking for normal return also covers legacy panic(nil).
func callHostCallback[T any](call func() (T, error)) (zero T, err error) {
	returned := false
	defer func() {
		if !returned {
			_ = recover()
			err = NewCallbackErrorFailed()
		}
	}()
	value, callbackErr := call()
	returned = true
	if callbackErr != nil {
		return zero, NewCallbackErrorFailed()
	}
	return value, nil
}

// LookupKey forwards a key or a nil rejection after checking the FFI buffer size.
func (g guardedHostCallbacks) LookupKey(ctx *WorkContext, lookup KeyLookup) (*[]byte, error) {
	key, err := callHostCallback(func() (*[]byte, error) { return g.callbacks.LookupKey(ctx, lookup) })
	if key != nil && len(*key) > math.MaxInt32-5 { // option tag and length prefix
		return nil, NewCallbackErrorFailed()
	}
	return key, err
}

// Admit forwards a UTF-8 principal or a nil rejection.
func (g guardedHostCallbacks) Admit(ctx *WorkContext, channel VerifiedChannel, credential []byte) (*string, error) {
	principal, err := callHostCallback(func() (*string, error) { return g.callbacks.Admit(ctx, channel, credential) })
	if principal != nil && (len(*principal) > math.MaxInt32-5 || !utf8.ValidString(*principal)) {
		return nil, NewCallbackErrorFailed()
	}
	return principal, err
}

// BindingActive forwards a binding validity check, failing closed on error.
func (g guardedHostCallbacks) BindingActive(channel VerifiedChannel) (bool, error) {
	return callHostCallback(func() (bool, error) { return g.callbacks.BindingActive(channel) })
}

// Handle accepts only the value variants the generated converter can serialize.
func (g guardedHostCallbacks) Handle(ctx *WorkContext, peer BoundPeer, method string, payload []byte) (RpcReply, error) {
	reply, err := callHostCallback(func() (RpcReply, error) { return g.callbacks.Handle(ctx, peer, method, payload) })
	if err != nil {
		return nil, err
	}
	switch v := reply.(type) {
	case RpcReplyPayload:
		if len(v.Bytes) <= math.MaxInt32-8 { // variant tag and length prefix
			return v, nil
		}
	case RpcReplyError:
		if len(v.Message) <= math.MaxInt32-12 && utf8.ValidString(v.Message) { // tag, code and length prefix
			return v, nil
		}
	}
	return nil, NewCallbackErrorFailed()
}

type guardedRequestPolicyCallbacks struct {
	callbacks RequestPolicyCallbacks
}

func (g guardedRequestPolicyCallbacks) RequestCap(ctx *WorkContext, peer BoundPeer, method string, payload []byte) (*uint32, error) {
	return callHostCallback(func() (*uint32, error) { return g.callbacks.RequestCap(ctx, peer, method, payload) })
}

func (g guardedRequestPolicyCallbacks) PrepareTerminal(ctx *WorkContext, peer BoundPeer, method string, payload []byte) (TerminalDecision, error) {
	decision, err := callHostCallback(func() (TerminalDecision, error) {
		return g.callbacks.PrepareTerminal(ctx, peer, method, payload)
	})
	if err != nil {
		return nil, err
	}
	switch v := decision.(type) {
	case TerminalDecisionPassThrough, TerminalDecisionReject:
		return v, nil
	case TerminalDecisionError:
		if len(v.Message) <= math.MaxInt32-12 && utf8.ValidString(v.Message) { // tag, code and length prefix
			return v, nil
		}
	case TerminalDecisionRetire:
		if len(v.Operation) <= 4096 {
			return v, nil
		}
	}
	return nil, NewCallbackErrorFailed()
}

func (g guardedRequestPolicyCallbacks) ObserveTerminal(ctx *WorkContext, channel VerifiedChannel, claim *TerminalClaim) (TerminalEvidence, error) {
	evidence, err := callHostCallback(func() (TerminalEvidence, error) {
		return g.callbacks.ObserveTerminal(ctx, channel, claim)
	})
	if err != nil {
		return nil, err
	}
	switch v := evidence.(type) {
	case TerminalEvidenceActive, TerminalEvidenceHardDenied, TerminalEvidenceUnknown:
		return v, nil
	case TerminalEvidenceOwnedPending:
		if len(v.Reservation) == 32 {
			return v, nil
		}
	case TerminalEvidenceOwnedOutcome:
		if len(v.Reservation) == 32 && v.OutcomeId != 0 {
			return v, nil
		}
	}
	return nil, NewCallbackErrorFailed()
}

func (g guardedRequestPolicyCallbacks) CommitTerminal(ctx *WorkContext, channel VerifiedChannel, claim TerminalClaim) error {
	_, err := callHostCallback(func() (struct{}, error) {
		return struct{}{}, g.callbacks.CommitTerminal(ctx, channel, claim)
	})
	return err
}

type guardedHostPolicyCallbacks struct {
	callbacks HostPolicyCallbacks
}

func (g guardedHostPolicyCallbacks) AcceptPeer(ctx *WorkContext, peer *TcpPeer) (bool, error) {
	return callHostCallback(func() (bool, error) { return g.callbacks.AcceptPeer(ctx, peer) })
}

func (g guardedHostPolicyCallbacks) LookupPeerKey(ctx *WorkContext, peer *TcpPeer, lookup KeyLookup) (*[]byte, error) {
	key, err := callHostCallback(func() (*[]byte, error) { return g.callbacks.LookupPeerKey(ctx, peer, lookup) })
	if key != nil && len(*key) > math.MaxInt32-5 { // option tag and length prefix
		return nil, NewCallbackErrorFailed()
	}
	return key, err
}

func (g guardedHostPolicyCallbacks) Authorize(ctx *WorkContext, peer BoundPeer, method string) (Admission, error) {
	decision, err := callHostCallback(func() (Admission, error) { return g.callbacks.Authorize(ctx, peer, method) })
	if err != nil {
		return AdmissionDeny, err
	}
	if !validAdmission(decision) {
		return AdmissionDeny, NewCallbackErrorFailed()
	}
	return decision, nil
}

func (g guardedHostPolicyCallbacks) OnPeerClosed(peerId uint64) error {
	_, err := callHostCallback(func() (struct{}, error) {
		return struct{}{}, g.callbacks.OnPeerClosed(peerId)
	})
	return err
}

type guardedCancelObserver struct {
	observer CancelObserver
}

func (g guardedCancelObserver) OnCancel() error {
	_, err := callHostCallback(func() (struct{}, error) {
		return struct{}{}, g.observer.OnCancel()
	})
	return err
}
