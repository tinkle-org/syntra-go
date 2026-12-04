//go:build cgo && ((linux && (amd64 || arm64)) || (darwin && arm64))

package syntra_test

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinkle-org/syntra-go"
)

const (
	sdkEcho      = "/fixture.Transport/Echo"
	sdkDenied    = "/fixture.Transport/Denied"
	sdkWithdraw  = "/fixture.Transport/Withdraw"
	sdkPanic     = "/fixture.Transport/Panic"
	sdkNilReply  = "/fixture.Transport/NilReply"
	sdkLate      = "/fixture.Transport/Late"
	sdkPrincipal = "fixture-principal"
	sdkTimeoutMs = 2000
)

type sdkCallbacks struct {
	admitted   chan syntra.VerifiedChannel
	late       func(*syntra.WorkContext)
	handled    atomic.Uint32
	unexpected atomic.Uint32
}

func sdkValidLookup(lookup syntra.KeyLookup, returning bool) bool {
	handle, epoch := byte(0), uint64(0)
	if returning {
		handle, epoch = 1, 1
	}
	return lookup.Scope == "fixture" && lookup.ServerKeyId == 5 && lookup.Epoch == epoch &&
		bytes.Equal(lookup.Handle, bytes.Repeat([]byte{handle}, 8))
}

func sdkValidChannel(channel syntra.VerifiedChannel) bool {
	return (channel.Mode == syntra.ChannelModeBootstrap || channel.Mode == syntra.ChannelModeReturning) &&
		channel.PeerId != 0 && len(channel.HandshakeHash) == 32 &&
		sdkValidLookup(channel.Lookup, channel.Mode == syntra.ChannelModeReturning)
}

func (*sdkCallbacks) LookupKey(ctx *syntra.WorkContext, lookup syntra.KeyLookup) (*[]byte, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() || !sdkValidLookup(lookup, true) {
		return nil, nil
	}
	key := bytes.Repeat([]byte{7}, 32) // Matches the Rust loopback fixture.
	return &key, nil
}

func (cb *sdkCallbacks) Admit(ctx *syntra.WorkContext, channel syntra.VerifiedChannel, credential []byte) (*string, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() || !sdkValidChannel(channel) || !bytes.Equal(credential, []byte("loopback")) {
		return nil, nil
	}
	select {
	case cb.admitted <- channel:
		principal := sdkPrincipal
		return &principal, nil
	default:
		return nil, syntra.NewCallbackErrorFailed()
	}
}

func (*sdkCallbacks) BindingActive(channel syntra.VerifiedChannel) (bool, error) {
	return channel.Mode == syntra.ChannelModeReturning && sdkValidChannel(channel), nil
}

func (cb *sdkCallbacks) Handle(ctx *syntra.WorkContext, peer syntra.BoundPeer, method string, payload []byte) (syntra.RpcReply, error) {
	defer ctx.Destroy()
	cb.handled.Add(1)
	if peer.Principal == sdkPrincipal && sdkValidChannel(peer.Channel) {
		switch method {
		case sdkEcho:
			return syntra.RpcReplyPayload{Bytes: payload}, nil
		case sdkPanic:
			panic("fixture callback panic")
		case sdkNilReply:
			return nil, nil
		case sdkLate:
			if cb.late != nil {
				cb.late(ctx)
				return syntra.RpcReplyPayload{Bytes: payload}, nil
			}
		}
	}
	cb.unexpected.Add(1)
	return nil, syntra.NewCallbackErrorFailed()
}

func sdkRule(mode syntra.ChannelMode, method string, admission syntra.Admission) syntra.MethodRule {
	return syntra.MethodRule{Principal: sdkPrincipal, Mode: mode, Method: method, Admission: admission}
}

func sdkListen(t *testing.T, cb *sdkCallbacks, rules ...syntra.MethodRule) (*syntra.TcpHost, syntra.TcpClientConfig) {
	t.Helper()
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cb.admitted = make(chan syntra.VerifiedChannel, 4)
	host, err := syntra.ListenTcp(syntra.TcpHostConfig{
		Address: "127.0.0.1:0", Scope: "fixture", ServerKeyId: 5,
		Modes:            []syntra.ChannelMode{syntra.ChannelModeBootstrap, syntra.ChannelModeReturning},
		ServerPrivateKey: key.Bytes(), MaxConnections: 4,
		AttemptTimeoutMs: sdkTimeoutMs, MethodRules: rules,
	}, cb)
	if err != nil {
		t.Fatalf("ListenTcp: %v", err)
	}
	t.Cleanup(func() {
		defer host.Destroy()
		if err := host.Close(sdkTimeoutMs); err != nil {
			t.Errorf("host.Close: %v", err)
		}
		if n := cb.unexpected.Load(); n != 0 {
			t.Errorf("unexpected handler invocations: %d", n)
		}
	})
	return host, syntra.TcpClientConfig{
		Address: host.LocalAddress(), Scope: "fixture", ServerKeyId: 5,
		ServerPublicKey: key.PublicKey().Bytes(), Credential: []byte("loopback"),
		Mode: syntra.ChannelModeBootstrap, Handle: make([]byte, 8), AttemptTimeoutMs: sdkTimeoutMs,
	}
}

func sdkReturning(config syntra.TcpClientConfig) syntra.TcpClientConfig {
	key := bytes.Repeat([]byte{7}, 32)
	config.Mode = syntra.ChannelModeReturning
	config.Handle = bytes.Repeat([]byte{1}, 8)
	config.Epoch = 1
	config.AuthorizationKey = &key
	return config
}

func sdkConnect(t *testing.T, cb *sdkCallbacks, config syntra.TcpClientConfig) (*syntra.TcpClient, syntra.VerifiedChannel) {
	t.Helper()
	cancel := syntra.NewCancellation()
	defer cancel.Destroy()
	client, err := syntra.ConnectTcp(config, cancel)
	if err != nil {
		t.Fatalf("ConnectTcp(mode %d): %v", config.Mode, err)
	}
	t.Cleanup(func() {
		defer client.Destroy()
		if err := client.Close(); err != nil {
			t.Errorf("client.Close: %v", err)
		}
	})
	peer := sdkReceive(t, cb.admitted)
	if peer.Mode != config.Mode || client.ConnectionId() == "" || client.IsClosed() {
		t.Fatalf("mode %d did not open the expected generation", config.Mode)
	}
	return client, peer
}

func sdkReceive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for callback or operation")
		var zero T
		return zero
	}
}

func sdkWait(t *testing.T, reason string, ready func() bool) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !ready() {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", reason)
		}
	}
}

func sdkCall(client *syntra.TcpClient, method string, payload []byte) ([]byte, error) {
	cancel := syntra.NewCancellation()
	defer cancel.Destroy()
	return client.Call(method, payload, sdkTimeoutMs, cancel)
}

func sdkRemoteCode(t *testing.T, err error, code int32) {
	t.Helper()
	var remote *syntra.TransportErrorRemoteRpc
	if !errors.As(err, &remote) || remote.Code != code {
		t.Fatalf("want remote RPC code %d, got %v", code, err)
	}
}

func sdkCheckEcho(t *testing.T, client *syntra.TcpClient) {
	t.Helper()
	payload := []byte{0, 0xff, 42}
	if got, err := sdkCall(client, sdkEcho, payload); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("echo: payload match=%t, err=%v", bytes.Equal(got, payload), err)
	}
}

func TestSDKDualModeLoopback(t *testing.T) {
	cb := &sdkCallbacks{}
	host, config := sdkListen(t, cb,
		sdkRule(syntra.ChannelModeBootstrap, sdkEcho, syntra.AdmissionAllow),
		sdkRule(syntra.ChannelModeReturning, sdkEcho, syntra.AdmissionAllow),
		sdkRule(syntra.ChannelModeReturning, sdkWithdraw, syntra.AdmissionWithdraw),
	)
	cancel := syntra.NewCancellation()
	defer cancel.Destroy()
	bad := config
	bad.Credential = []byte("not-admitted")
	if client, err := syntra.ConnectTcp(bad, cancel); err == nil || client != nil {
		if client != nil {
			defer client.Destroy()
			_ = client.Close()
		}
		t.Fatalf("wrong credential: want denial without a client, got client=%t, err=%v", client != nil, err)
	}
	if len(host.PeerIds()) != 0 || len(cb.admitted) != 0 || cb.handled.Load() != 0 {
		t.Fatal("wrong credential admitted a peer or dispatched a handler")
	}
	bootstrap, bootPeer := sdkConnect(t, cb, config)
	returning, retPeer := sdkConnect(t, cb, sdkReturning(config))
	if bootPeer.PeerId == retPeer.PeerId || bytes.Equal(bootPeer.HandshakeHash, retPeer.HandshakeHash) {
		t.Fatal("two peers shared a generation ID or handshake hash")
	}
	sdkWait(t, "both ready peer IDs", func() bool {
		ids := host.PeerIds()
		return len(ids) == 2 && slices.Contains(ids, bootPeer.PeerId) && slices.Contains(ids, retPeer.PeerId)
	})
	_, err := sdkCall(bootstrap, sdkDenied, nil)
	sdkRemoteCode(t, err, 7) // PERMISSION_DENIED
	_, err = sdkCall(bootstrap, sdkWithdraw, nil)
	sdkRemoteCode(t, err, 7) // The Returning rule does not match Bootstrap.
	sdkCheckEcho(t, bootstrap)
	cancelled := syntra.NewCancellation()
	defer cancelled.Destroy()
	cancelled.Cancel()
	if _, err := returning.Call(sdkEcho, nil, sdkTimeoutMs, cancelled); !errors.Is(err, syntra.ErrTransportErrorCancelled) {
		t.Fatalf("pre-cancelled call: want Cancelled, got %v", err)
	}
	sdkCheckEcho(t, returning)

	payload := []byte{42, 0, 0xff}
	if err := host.Notify(retPeer.PeerId, payload, sdkTimeoutMs, cancel); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	note, err := returning.NextNotification(sdkTimeoutMs, cancel)
	if err != nil || note.Payload == nil || !bytes.Equal(*note.Payload, payload) || note.DroppedCount != 0 || note.DroppedBytes != 0 {
		t.Fatalf("target did not receive exact notification without loss: %v", err)
	}
	if _, err := bootstrap.NextNotification(50, cancel); !errors.Is(err, syntra.ErrTransportErrorDeadlineExceeded) {
		t.Fatalf("non-target notification wait: want DeadlineExceeded, got %v", err)
	}

	_, err = sdkCall(returning, sdkWithdraw, nil)
	// Withdrawal makes a best effort to deliver UNAUTHENTICATED before closing.
	if !errors.Is(err, syntra.ErrTransportErrorClosed) && !errors.Is(err, syntra.ErrTransportErrorUnavailable) {
		sdkRemoteCode(t, err, 16)
	}
	sdkWait(t, "only the withdrawn generation to close", func() bool {
		return returning.IsClosed() && slices.Equal(host.PeerIds(), []uint64{bootPeer.PeerId})
	})
	sdkCheckEcho(t, bootstrap)
}

func TestSDKDefaultDenyDoesNotDispatch(t *testing.T) {
	cb := &sdkCallbacks{}
	// Check after the listener has joined any dispatched work.
	t.Cleanup(func() {
		if n := cb.handled.Load(); n != 0 {
			t.Errorf("empty method policy dispatched %d handlers", n)
		}
	})
	_, config := sdkListen(t, cb)
	client, _ := sdkConnect(t, cb, config)
	_, err := sdkCall(client, sdkEcho, nil)
	sdkRemoteCode(t, err, 7) // PERMISSION_DENIED
}

func TestSDKHandlerPanicAndNilReply(t *testing.T) {
	cb := &sdkCallbacks{}
	_, config := sdkListen(t, cb,
		sdkRule(syntra.ChannelModeBootstrap, sdkEcho, syntra.AdmissionAllow),
		sdkRule(syntra.ChannelModeBootstrap, sdkPanic, syntra.AdmissionAllow),
		sdkRule(syntra.ChannelModeBootstrap, sdkNilReply, syntra.AdmissionAllow),
		sdkRule(syntra.ChannelModeReturning, sdkEcho, syntra.AdmissionAllow),
	)
	client, _ := sdkConnect(t, cb, config)
	sibling, _ := sdkConnect(t, cb, sdkReturning(config))
	for _, tc := range []struct{ name, method string }{
		{"panic", sdkPanic},
		{"nil_reply", sdkNilReply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := cb.handled.Load()
			_, err := sdkCall(client, tc.method, nil)
			sdkRemoteCode(t, err, 13) // INTERNAL
			if n := cb.handled.Load() - before; n != 1 {
				t.Fatalf("want one handler invocation, got %d", n)
			}
			sdkCheckEcho(t, client)
			sdkCheckEcho(t, sibling)
		})
	}
}

func TestSDKLateHandlerDeadlineAndRetainedClose(t *testing.T) {
	entered := make(chan *syntra.WorkContext, 1)
	release := make(chan struct{})
	returned := make(chan struct{})
	cb := &sdkCallbacks{late: func(ctx *syntra.WorkContext) {
		entered <- ctx
		// Intentionally stay in foreign work past the deadline and first Close.
		<-release
		close(returned)
	}}
	host, config := sdkListen(t, cb, sdkRule(syntra.ChannelModeBootstrap, sdkLate, syntra.AdmissionAllow))
	client, _ := sdkConnect(t, cb, config)
	cancel := syntra.NewCancellation()
	defer cancel.Destroy()
	const callTimeoutMs = 500
	result := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := client.Call(sdkLate, []byte("too late"), callTimeoutMs, cancel)
		result <- err
	}()
	unblock := sync.OnceFunc(func() { close(release) })
	defer func() {
		unblock()
		sdkReceive(t, done)
	}()
	ctx := sdkReceive(t, entered)
	if remaining := ctx.RemainingMillis(); remaining == 0 || remaining > callTimeoutMs || ctx.IsCancelled() {
		t.Fatalf("handler did not start with a live request budget: %d ms", remaining)
	}
	if err := sdkReceive(t, result); !errors.Is(err, syntra.ErrTransportErrorDeadlineExceeded) {
		// Either the local waiter or the host's receipt-origin deadline can win.
		sdkRemoteCode(t, err, 4) // DEADLINE_EXCEEDED
	}
	sdkWait(t, "callback budget to expire before shutdown", func() bool {
		return ctx.IsCancelled() && ctx.RemainingMillis() == 0
	})
	if err := host.Close(25); !errors.Is(err, syntra.ErrTransportErrorShutdownIncomplete) {
		t.Fatalf("Close while callback is blocked: want ShutdownIncomplete, got %v", err)
	}
	unblock()
	if err := host.Close(sdkTimeoutMs); err != nil {
		t.Fatalf("Close retry after releasing callback: %v", err)
	}
	select {
	case <-returned:
	default:
		t.Fatal("Close retry reported success before the handler returned")
	}
}
