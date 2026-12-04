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
	if nilHostCallbacks(callbacks) || !utf8.ValidString(config.Address) || !utf8.ValidString(config.Scope) {
		return nil, NewTransportErrorInvalidArgument()
	}
	for _, mode := range config.Modes {
		if !validChannelMode(mode) {
			return nil, NewTransportErrorInvalidArgument()
		}
	}
	for _, rule := range config.MethodRules {
		if !validChannelMode(rule.Mode) || !utf8.ValidString(rule.Principal) || !utf8.ValidString(rule.Method) {
			return nil, NewTransportErrorInvalidArgument()
		}
		switch rule.Admission {
		case AdmissionAllow, AdmissionDeny, AdmissionWithdraw:
		default:
			return nil, NewTransportErrorInvalidArgument()
		}
	}
	return listenTcp(config, guardedHostCallbacks{callbacks: callbacks})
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

// nilHostCallbacks also rejects typed nil implementations hidden in the interface.
func nilHostCallbacks(callbacks HostCallbacks) bool {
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
