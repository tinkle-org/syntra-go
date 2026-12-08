//go:build cgo && ((linux && (amd64 || arm64)) || (darwin && arm64))

package syntra_test

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go"
)

const (
	sdkEnrollMethod = "/fixture.Transport/Public"
	sdkWaitMethod   = "/fixture.Transport/Wait"
)

type sdkCancelObserverFunc func() error

func (f sdkCancelObserverFunc) OnCancel() error { return f() }

type sdkAcceptedPeer struct {
	id     uint64
	remote string
}

type sdkHostPolicyCallbacks struct {
	rejectAccept      bool
	requireCredential bool
	authorizeDelay    time.Duration
	terminalErr       bool
	holdMethod        string
	panicCancel       bool
	retainPeer        bool

	entered        chan struct{}
	cancelObserved chan struct{}
	revoked        atomic.Bool

	mu           sync.Mutex
	accepted     map[uint64]sdkAcceptedPeer
	lastAccepted uint64
	retainedPeer *syntra.TcpPeer
	closedPeers  []uint64

	emptyHellos atomic.Int32
	authorized  atomic.Int32
	classified  atomic.Int32
	handled     atomic.Int32
}

func (cb *sdkHostPolicyCallbacks) recordAccepted(id uint64, remote string) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.accepted == nil {
		cb.accepted = make(map[uint64]sdkAcceptedPeer)
	}
	cb.accepted[id] = sdkAcceptedPeer{id: id, remote: remote}
	cb.lastAccepted = id
}

func (cb *sdkHostPolicyCallbacks) lookupAccepted(id uint64) (sdkAcceptedPeer, bool) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	peer, ok := cb.accepted[id]
	return peer, ok
}

func (cb *sdkHostPolicyCallbacks) latestAccepted() (sdkAcceptedPeer, bool) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	peer, ok := cb.accepted[cb.lastAccepted]
	return peer, ok
}

func (cb *sdkHostPolicyCallbacks) closedSnapshot() []uint64 {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return append([]uint64(nil), cb.closedPeers...)
}

func (cb *sdkHostPolicyCallbacks) takeRetainedPeer() *syntra.TcpPeer {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	peer := cb.retainedPeer
	cb.retainedPeer = nil
	return peer
}

func (*sdkHostPolicyCallbacks) LookupKey(ctx *syntra.WorkContext, _ syntra.KeyLookup) (*[]byte, error) {
	defer ctx.Destroy()
	return nil, nil
}

func (cb *sdkHostPolicyCallbacks) BindingActive(syntra.VerifiedChannel) (bool, error) {
	return !cb.revoked.Load(), nil
}

func (cb *sdkHostPolicyCallbacks) Admit(ctx *syntra.WorkContext, ch syntra.VerifiedChannel, credential []byte) (*string, error) {
	defer ctx.Destroy()
	if _, ok := cb.lookupAccepted(ch.PeerId); ctx.IsCancelled() || !ok || len(credential) != 0 {
		return nil, nil
	}
	cb.emptyHellos.Add(1)
	if cb.requireCredential {
		return nil, nil
	}
	switch ch.Mode {
	case syntra.ChannelModeBootstrap:
		p := "anonymous"
		return &p, nil
	case syntra.ChannelModeReturning:
		p := sdkPrincipal
		return &p, nil
	default:
		return nil, nil
	}
}

func (cb *sdkHostPolicyCallbacks) Handle(ctx *syntra.WorkContext, _ syntra.BoundPeer, method string, payload []byte) (syntra.RpcReply, error) {
	defer ctx.Destroy()
	if cb.holdMethod != "" && method == cb.holdMethod {
		if reg := ctx.ObserveCancel(nil); reg != nil {
			return nil, syntra.NewCallbackErrorFailed()
		}
		cancelled := make(chan struct{})
		var once sync.Once
		reg := ctx.ObserveCancel(sdkCancelObserverFunc(func() error {
			once.Do(func() { close(cancelled) })
			if cb.panicCancel {
				panic("fixture cancel observer panic")
			}
			return nil
		}))
		if reg == nil || *reg == nil {
			return nil, syntra.NewCallbackErrorFailed()
		}
		cancelReg := *reg
		defer func() {
			cancelReg.Cancel()
			cancelReg.Destroy()
		}()
		close(cb.entered)
		select {
		case <-cancelled:
			close(cb.cancelObserved)
			return syntra.RpcReplyError{Code: 1, Message: "cancelled"}, nil
		case <-time.After(3 * time.Second):
			return nil, syntra.NewCallbackErrorFailed()
		}
	}
	cb.handled.Add(1)
	return syntra.RpcReplyPayload{Bytes: payload}, nil
}

func (cb *sdkHostPolicyCallbacks) RequestCap(ctx *syntra.WorkContext, _ syntra.BoundPeer, _ string, _ []byte) (*uint32, error) {
	defer ctx.Destroy()
	cb.classified.Add(1)
	return nil, nil
}

func (cb *sdkHostPolicyCallbacks) PrepareTerminal(ctx *syntra.WorkContext, _ syntra.BoundPeer, _ string, payload []byte) (syntra.TerminalDecision, error) {
	defer ctx.Destroy()
	if cb.terminalErr && string(payload) == "bad-input" {
		return syntra.TerminalDecisionError{Code: 3, Message: "invalid input"}, nil
	}
	return syntra.TerminalDecisionPassThrough{}, nil
}

func (cb *sdkHostPolicyCallbacks) ObserveTerminal(ctx *syntra.WorkContext, _ syntra.VerifiedChannel, _ *syntra.TerminalClaim) (syntra.TerminalEvidence, error) {
	defer ctx.Destroy()
	if cb.revoked.Load() {
		return syntra.TerminalEvidenceHardDenied{}, nil
	}
	return syntra.TerminalEvidenceActive{Revision: 7}, nil
}

func (*sdkHostPolicyCallbacks) CommitTerminal(ctx *syntra.WorkContext, _ syntra.VerifiedChannel, _ syntra.TerminalClaim) error {
	defer ctx.Destroy()
	return syntra.NewCallbackErrorFailed()
}

func (cb *sdkHostPolicyCallbacks) AcceptPeer(ctx *syntra.WorkContext, peer *syntra.TcpPeer) (bool, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() || cb.rejectAccept {
		peer.Destroy()
		return false, nil
	}
	cb.recordAccepted(peer.PeerId(), peer.RemoteAddress())
	if cb.retainPeer {
		cb.mu.Lock()
		prev := cb.retainedPeer
		cb.retainedPeer = peer
		cb.mu.Unlock()
		if prev != nil {
			prev.Destroy()
		}
	} else {
		peer.Destroy()
	}
	return true, nil
}

func (*sdkHostPolicyCallbacks) LookupPeerKey(ctx *syntra.WorkContext, peer *syntra.TcpPeer, lookup syntra.KeyLookup) (*[]byte, error) {
	defer ctx.Destroy()
	defer peer.Destroy()
	if ctx.IsCancelled() || !sdkValidLookup(lookup, true) {
		return nil, nil
	}
	key := bytes.Repeat([]byte{7}, 32)
	return &key, nil
}

func (cb *sdkHostPolicyCallbacks) Authorize(ctx *syntra.WorkContext, peer syntra.BoundPeer, method string) (syntra.Admission, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() {
		return syntra.AdmissionDeny, syntra.NewCallbackErrorFailed()
	}
	if cb.authorizeDelay > 0 {
		time.Sleep(cb.authorizeDelay)
	}
	cb.authorized.Add(1)
	if peer.Channel.Mode == syntra.ChannelModeBootstrap && peer.Principal == "anonymous" && method == sdkEnrollMethod {
		return syntra.AdmissionAllow, nil
	}
	if peer.Channel.Mode == syntra.ChannelModeReturning && peer.Principal == sdkPrincipal {
		switch method {
		case sdkEcho, cb.holdMethod:
			return syntra.AdmissionAllow, nil
		case sdkWithdraw:
			return syntra.AdmissionWithdraw, nil
		}
	}
	return syntra.AdmissionDeny, nil
}

func (cb *sdkHostPolicyCallbacks) OnPeerClosed(peerID uint64) error {
	cb.mu.Lock()
	delete(cb.accepted, peerID)
	cb.closedPeers = append(cb.closedPeers, peerID)
	cb.mu.Unlock()
	return nil
}

func sdkStartHostPolicy(t *testing.T, key *ecdh.PrivateKey, cb *sdkHostPolicyCallbacks, reqPolicy syntra.TcpRequestPolicy) (*syntra.TcpHost, *syntra.Cancellation) {
	t.Helper()
	host, err := syntra.ListenTcpWithHostPolicy(syntra.TcpHostConfig{
		Address: "127.0.0.1:0", Scope: "fixture", ServerKeyId: 5, ServerPrivateKey: key.Bytes(),
		Modes:          []syntra.ChannelMode{syntra.ChannelModeBootstrap, syntra.ChannelModeReturning},
		MaxConnections: 4, AttemptTimeoutMs: sdkTimeoutMs,
	}, syntra.TcpHostLimits{
		MaxCallbacks:          32,
		AuthorizeTimeoutMs:    500,
		TerminalReadTimeoutMs: 500,
		IdleFreshnessMs:       1200,
	}, cb, reqPolicy, cb, cb)
	if err != nil {
		t.Fatalf("ListenTcpWithHostPolicy: %v", err)
	}
	t.Cleanup(func() {
		if peer := cb.takeRetainedPeer(); peer != nil {
			peer.Destroy()
		}
		defer host.Destroy()
		if err := host.Close(sdkTimeoutMs); err != nil {
			t.Errorf("host.Close: %v", err)
		}
	})
	cancel := syntra.NewCancellation()
	t.Cleanup(cancel.Destroy)
	return host, cancel
}

func sdkConnectEmptyHello(t *testing.T, address string, pub []byte, mode syntra.ChannelMode, cancel *syntra.Cancellation) (*syntra.TcpClient, error) {
	t.Helper()
	cfg := syntra.TcpClientConfig{
		Address: address, Scope: "fixture", ServerKeyId: 5, ServerPublicKey: pub,
		Mode: mode, Handle: make([]byte, 8), Credential: []byte{}, AttemptTimeoutMs: sdkTimeoutMs,
	}
	if mode == syntra.ChannelModeReturning {
		authKey := bytes.Repeat([]byte{7}, 32)
		cfg.Handle = bytes.Repeat([]byte{1}, 8)
		cfg.Epoch = 1
		cfg.AuthorizationKey = &authKey
	}
	client, err := syntra.ConnectTcp(cfg, cancel)
	if client != nil {
		t.Cleanup(func() {
			defer client.Destroy()
			if err := client.Close(); err != nil {
				t.Errorf("client.Close: %v", err)
			}
		})
	}
	return client, err
}

func TestSDKHostPolicyLifecycleAndEmptyHello(t *testing.T) {
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()

	t.Run("reject-accept-peer", func(t *testing.T) {
		cb := &sdkHostPolicyCallbacks{rejectAccept: true}
		host, cancel := sdkStartHostPolicy(t, key, cb, syntra.TcpRequestPolicy{})
		if _, err := sdkConnectEmptyHello(t, host.LocalAddress(), pub, syntra.ChannelModeBootstrap, cancel); err == nil {
			t.Fatal("ConnectTcp succeeded despite AcceptPeer returning false")
		}
		if err := host.Close(sdkTimeoutMs); err != nil {
			t.Fatalf("host.Close: %v", err)
		}
		if closed := cb.closedSnapshot(); len(closed) != 0 || cb.emptyHellos.Load() != 0 || cb.handled.Load() != 0 {
			t.Fatalf("rejected peer invoked closed=%v admit=%d handle=%d", closed, cb.emptyHellos.Load(), cb.handled.Load())
		}
	})

	t.Run("bootstrap-peer-cancel-and-wait-closed", func(t *testing.T) {
		cb := &sdkHostPolicyCallbacks{retainPeer: true}
		host, cancel := sdkStartHostPolicy(t, key, cb, syntra.TcpRequestPolicy{BudgetMethods: []string{sdkEcho}})
		address := host.LocalAddress()
		client, err := sdkConnectEmptyHello(t, address, pub, syntra.ChannelModeBootstrap, cancel)
		if err != nil {
			t.Fatalf("ConnectTcp empty Bootstrap hello: %v", err)
		}
		socket, ok := cb.latestAccepted()
		if !ok || socket.id == 0 {
			t.Fatal("AcceptPeer did not record peer generation")
		}
		remote, parseErr := netip.ParseAddrPort(socket.remote)
		if parseErr != nil || remote.Addr().String() != "127.0.0.1" || remote.Port() == 0 || socket.remote == address {
			t.Fatalf("AcceptPeer remote address %q, want loopback client distinct from %q", socket.remote, address)
		}
		_, err = client.Call(sdkEcho, nil, sdkTimeoutMs, cancel)
		sdkRemoteCode(t, err, 7) // PERMISSION_DENIED
		payload := []byte{0, 0xff, 42}
		if got, err := client.Call(sdkEnrollMethod, payload, sdkTimeoutMs, cancel); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("Bootstrap enroll RPC: match=%t err=%v", bytes.Equal(got, payload), err)
		}
		if cb.classified.Load() != 0 || cb.handled.Load() != 1 {
			t.Fatalf("unexpected Bootstrap counts: classify=%d handle=%d", cb.classified.Load(), cb.handled.Load())
		}

		peer := cb.takeRetainedPeer()
		if peer == nil {
			t.Fatal("missing retained TcpPeer")
		}
		defer peer.Destroy()
		peer.Cancel()
		if err := peer.WaitClosed(sdkTimeoutMs); err != nil {
			t.Fatalf("peer.WaitClosed: %v", err)
		}
		if closed := cb.closedSnapshot(); !slices.Equal(closed, []uint64{socket.id}) {
			t.Fatalf("OnPeerClosed = %v, want [%d]", closed, socket.id)
		}
	})

	t.Run("returning-active-and-withdraw", func(t *testing.T) {
		cb := &sdkHostPolicyCallbacks{}
		host, cancel := sdkStartHostPolicy(t, key, cb, syntra.TcpRequestPolicy{BudgetMethods: []string{sdkEcho}})
		client, err := sdkConnectEmptyHello(t, host.LocalAddress(), pub, syntra.ChannelModeReturning, cancel)
		if err != nil {
			t.Fatalf("ConnectTcp active Returning empty hello: %v", err)
		}
		socket, ok := cb.latestAccepted()
		if !ok || socket.id == 0 {
			t.Fatal("AcceptPeer did not record Returning peer")
		}
		if got, err := client.Call(sdkEcho, []byte("ok"), sdkTimeoutMs, cancel); err != nil || string(got) != "ok" {
			t.Fatalf("Returning echo: got %q err=%v", got, err)
		}
		_, err = client.Call(sdkEnrollMethod, nil, sdkTimeoutMs, cancel)
		sdkRemoteCode(t, err, 7) // PERMISSION_DENIED
		_, err = client.Call(sdkWithdraw, nil, sdkTimeoutMs, cancel)
		if !errors.Is(err, syntra.ErrTransportErrorClosed) && !errors.Is(err, syntra.ErrTransportErrorUnavailable) {
			sdkRemoteCode(t, err, 16) // UNAUTHENTICATED
		}
		sdkWait(t, "withdrawn peer to close and report OnPeerClosed", func() bool {
			return client.IsClosed() && len(host.PeerIds()) == 0 && slices.Equal(cb.closedSnapshot(), []uint64{socket.id})
		})
	})

	t.Run("returning-revoked", func(t *testing.T) {
		cb := &sdkHostPolicyCallbacks{}
		cb.revoked.Store(true)
		host, cancel := sdkStartHostPolicy(t, key, cb, syntra.TcpRequestPolicy{BudgetMethods: []string{sdkEcho}})
		if _, err := sdkConnectEmptyHello(t, host.LocalAddress(), pub, syntra.ChannelModeReturning, cancel); err == nil {
			t.Fatal("ConnectTcp succeeded despite revoked Returning binding")
		}
		if err := host.Close(sdkTimeoutMs); err != nil {
			t.Fatalf("host.Close: %v", err)
		}
		if cb.emptyHellos.Load() != 0 || cb.handled.Load() != 0 {
			t.Fatalf("revoked peer reached admit=%d handle=%d", cb.emptyHellos.Load(), cb.handled.Load())
		}
		if closed := cb.closedSnapshot(); len(closed) != 1 {
			t.Fatalf("accepted then revoked peer OnPeerClosed = %v, want 1 entry", closed)
		}
	})

	t.Run("credential-required", func(t *testing.T) {
		cb := &sdkHostPolicyCallbacks{requireCredential: true}
		host, cancel := sdkStartHostPolicy(t, key, cb, syntra.TcpRequestPolicy{})
		for _, mode := range []syntra.ChannelMode{syntra.ChannelModeBootstrap, syntra.ChannelModeReturning} {
			if _, err := sdkConnectEmptyHello(t, host.LocalAddress(), pub, mode, cancel); err == nil {
				t.Fatalf("ConnectTcp succeeded in mode %d despite Admit rejecting empty hello", mode)
			}
		}
		if cb.emptyHellos.Load() != 2 || cb.handled.Load() != 0 {
			t.Fatalf("credential-required counts: emptyHellos=%d handle=%d", cb.emptyHellos.Load(), cb.handled.Load())
		}
	})
}

func TestSDKHostPolicyTryNotifyTerminalErrorAndObserveCancel(t *testing.T) {
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cb := &sdkHostPolicyCallbacks{
		authorizeDelay: 50 * time.Millisecond,
		terminalErr:    true,
		holdMethod:     sdkWaitMethod,
		panicCancel:    true,
		entered:        make(chan struct{}),
		cancelObserved: make(chan struct{}),
	}

	if _, err := syntra.ListenTcpWithHostPolicy(syntra.TcpHostConfig{
		Address: "127.0.0.1:0", Scope: "fixture", ServerKeyId: 5, ServerPrivateKey: key.Bytes(),
		Modes: []syntra.ChannelMode{syntra.ChannelModeReturning}, MaxConnections: 4, AttemptTimeoutMs: sdkTimeoutMs,
	}, syntra.TcpHostLimits{MaxCallbacks: 1}, cb, syntra.TcpRequestPolicy{}, cb, cb); !errors.Is(err, syntra.ErrTransportErrorInvalidArgument) {
		t.Fatalf("invalid TcpHostLimits: want InvalidArgument, got %v", err)
	}
	if _, err := syntra.ListenTcpWithHostPolicy(syntra.TcpHostConfig{
		Address: "127.0.0.1:0", Scope: "fixture", ServerKeyId: 5, ServerPrivateKey: key.Bytes(),
		Modes: []syntra.ChannelMode{syntra.ChannelModeReturning}, MaxConnections: 4, AttemptTimeoutMs: sdkTimeoutMs,
	}, syntra.TcpHostLimits{}, cb, syntra.TcpRequestPolicy{}, cb, nil); !errors.Is(err, syntra.ErrTransportErrorInvalidArgument) {
		t.Fatalf("nil HostPolicyCallbacks: want InvalidArgument, got %v", err)
	}

	reqPolicy := syntra.TcpRequestPolicy{
		BudgetMethods: []string{sdkEcho},
		TerminalMethods: []syntra.TerminalMethod{{
			Method:   sdkEcho,
			Payloads: [][]byte{[]byte("retired")},
		}},
	}
	host, cancel := sdkStartHostPolicy(t, key, cb, reqPolicy)
	client, err := sdkConnectEmptyHello(t, host.LocalAddress(), key.PublicKey().Bytes(), syntra.ChannelModeReturning, cancel)
	if err != nil {
		t.Fatalf("ConnectTcp: %v", err)
	}
	socket, ok := cb.latestAccepted()
	if !ok || socket.id == 0 {
		t.Fatal("AcceptPeer did not record peer generation")
	}

	// 1. Live Authorize delay (50ms) succeeds under AuthorizeTimeoutMs=500.
	if got, err := client.Call(sdkEcho, []byte("ok"), sdkTimeoutMs, cancel); err != nil || string(got) != "ok" {
		t.Fatalf("Call with 50ms Authorize: got %q err=%v", got, err)
	}

	// 2. TerminalDecisionError returns INVALID_ARGUMENT (code 3) without invoking Handle.
	beforeHandle := cb.handled.Load()
	_, err = client.Call(sdkEcho, []byte("bad-input"), sdkTimeoutMs, cancel)
	var remoteErr *syntra.TransportErrorRemoteRpc
	if !errors.As(err, &remoteErr) || remoteErr.Code != 3 || remoteErr.Message != "invalid input" {
		t.Fatalf("TerminalDecisionError: got %v, want INVALID_ARGUMENT", err)
	}
	if cb.handled.Load() != beforeHandle {
		t.Fatal("TerminalDecisionError unexpectedly invoked Handle")
	}

	// 3. Non-blocking TryNotify delivers payload and returns Closed for unknown peer.
	if err := host.TryNotify(socket.id+999, []byte("missing")); !errors.Is(err, syntra.ErrTransportErrorClosed) {
		t.Fatalf("TryNotify unknown peer: want Closed, got %v", err)
	}
	if err := host.TryNotify(socket.id, []byte("notify-payload")); err != nil {
		t.Fatalf("TryNotify: %v", err)
	}
	note, err := client.NextNotification(sdkTimeoutMs, cancel)
	if err != nil || note.Payload == nil || string(*note.Payload) != "notify-payload" {
		t.Fatalf("NextNotification: note=%+v err=%v", note, err)
	}

	// 4. WorkContext.ObserveCancel fires on client cancel and contains observer panics.
	rpcCancel := syntra.NewCancellation()
	defer rpcCancel.Destroy()
	callDone := make(chan error, 1)
	go func() {
		_, err := client.Call(sdkWaitMethod, nil, sdkTimeoutMs, rpcCancel)
		callDone <- err
	}()
	sdkReceive(t, cb.entered)
	rpcCancel.Cancel()
	sdkReceive(t, cb.cancelObserved)
	if err := sdkReceive(t, callDone); !errors.Is(err, syntra.ErrTransportErrorCancelled) {
		sdkRemoteCode(t, err, 1) // CANCELLED
	}

	// 5. OnPeerClosed runs once for the accepted peer before host.Close returns.
	if err := host.Close(sdkTimeoutMs); err != nil {
		t.Fatalf("host.Close: %v", err)
	}
	if closed := cb.closedSnapshot(); !slices.Equal(closed, []uint64{socket.id}) {
		t.Fatalf("OnPeerClosed = %v, want [%d]", closed, socket.id)
	}
}
