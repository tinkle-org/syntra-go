//go:build cgo && ((linux && (amd64 || arm64)) || (darwin && arm64))

package consumer_test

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
	hpAccountMethod = "/fixture.Transport/Echo"
	hpWaitMethod    = "/fixture.Transport/Wait"
)

type hpCancelObserver struct {
	fn func()
}

func (o hpCancelObserver) OnCancel() error {
	o.fn()
	return nil
}

type hpCallbacks struct {
	entered        chan struct{}
	cancelObserved chan struct{}
	handled        atomic.Int32

	mu          sync.Mutex
	peerID      uint64
	remoteAddr  string
	closedPeers []uint64
}

func (*hpCallbacks) LookupKey(ctx *syntra.WorkContext, _ syntra.KeyLookup) (*[]byte, error) {
	defer ctx.Destroy()
	return nil, nil
}

func (*hpCallbacks) BindingActive(syntra.VerifiedChannel) (bool, error) { return true, nil }

func (cb *hpCallbacks) Admit(ctx *syntra.WorkContext, ch syntra.VerifiedChannel, credential []byte) (*string, error) {
	defer ctx.Destroy()
	cb.mu.Lock()
	peerID := cb.peerID
	cb.mu.Unlock()
	if ctx.IsCancelled() || ch.Mode != syntra.ChannelModeReturning || ch.PeerId != peerID || len(credential) != 0 {
		return nil, nil
	}
	p := principal
	return &p, nil
}

func (cb *hpCallbacks) Handle(ctx *syntra.WorkContext, _ syntra.BoundPeer, name string, payload []byte) (syntra.RpcReply, error) {
	defer ctx.Destroy()
	if name == hpWaitMethod {
		if ctx.ObserveCancel(nil) != nil {
			return nil, syntra.NewCallbackErrorFailed()
		}
		cancelled := make(chan struct{})
		var once sync.Once
		reg := ctx.ObserveCancel(hpCancelObserver{fn: func() {
			once.Do(func() { close(cancelled) })
		}})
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

func (*hpCallbacks) RequestCap(ctx *syntra.WorkContext, _ syntra.BoundPeer, _ string, _ []byte) (*uint32, error) {
	defer ctx.Destroy()
	return nil, nil
}

func (*hpCallbacks) PrepareTerminal(ctx *syntra.WorkContext, _ syntra.BoundPeer, _ string, payload []byte) (syntra.TerminalDecision, error) {
	defer ctx.Destroy()
	if string(payload) == "bad-input" {
		return syntra.TerminalDecisionError{Code: 3, Message: "invalid input"}, nil
	}
	return syntra.TerminalDecisionPassThrough{}, nil
}

func (*hpCallbacks) ObserveTerminal(ctx *syntra.WorkContext, _ syntra.VerifiedChannel, _ *syntra.TerminalClaim) (syntra.TerminalEvidence, error) {
	defer ctx.Destroy()
	return syntra.TerminalEvidenceActive{Revision: 7}, nil
}

func (*hpCallbacks) CommitTerminal(ctx *syntra.WorkContext, _ syntra.VerifiedChannel, _ syntra.TerminalClaim) error {
	defer ctx.Destroy()
	return syntra.NewCallbackErrorFailed()
}

func (cb *hpCallbacks) AcceptPeer(ctx *syntra.WorkContext, peer *syntra.TcpPeer) (bool, error) {
	defer ctx.Destroy()
	defer peer.Destroy()
	if ctx.IsCancelled() {
		return false, nil
	}
	cb.mu.Lock()
	cb.peerID = peer.PeerId()
	cb.remoteAddr = peer.RemoteAddress()
	cb.mu.Unlock()
	return true, nil
}

func (*hpCallbacks) LookupPeerKey(ctx *syntra.WorkContext, peer *syntra.TcpPeer, lookup syntra.KeyLookup) (*[]byte, error) {
	defer ctx.Destroy()
	defer peer.Destroy()
	if ctx.IsCancelled() || lookup.Scope != scope || lookup.ServerKeyId != 5 ||
		lookup.Epoch != 1 || !bytes.Equal(lookup.Handle, bytes.Repeat([]byte{1}, 8)) {
		return nil, nil
	}
	key := bytes.Repeat([]byte{7}, 32)
	return &key, nil
}

func (*hpCallbacks) Authorize(ctx *syntra.WorkContext, peer syntra.BoundPeer, name string) (syntra.Admission, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() {
		return syntra.AdmissionDeny, syntra.NewCallbackErrorFailed()
	}
	time.Sleep(50 * time.Millisecond)
	if peer.Channel.Mode == syntra.ChannelModeReturning && peer.Principal == principal &&
		(name == hpAccountMethod || name == hpWaitMethod) {
		return syntra.AdmissionAllow, nil
	}
	return syntra.AdmissionDeny, nil
}

func (cb *hpCallbacks) OnPeerClosed(peerID uint64) error {
	cb.mu.Lock()
	cb.closedPeers = append(cb.closedPeers, peerID)
	cb.mu.Unlock()
	return nil
}

func TestTCPHostPolicyLifecycleLimitsNotifyAndCancel(t *testing.T) {
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cb := &hpCallbacks{
		entered:        make(chan struct{}),
		cancelObserved: make(chan struct{}),
	}
	host, err := syntra.ListenTcpWithHostPolicy(syntra.TcpHostConfig{
		Address: "127.0.0.1:0", Scope: scope, ServerKeyId: 5, ServerPrivateKey: key.Bytes(),
		Modes:          []syntra.ChannelMode{syntra.ChannelModeBootstrap, syntra.ChannelModeReturning},
		MaxConnections: 4, AttemptTimeoutMs: timeoutMs,
	}, syntra.TcpHostLimits{
		MaxCallbacks:          32,
		AuthorizeTimeoutMs:    500,
		TerminalReadTimeoutMs: 500,
		IdleFreshnessMs:       1200,
	}, cb, syntra.TcpRequestPolicy{
		BudgetMethods: []string{hpAccountMethod},
		TerminalMethods: []syntra.TerminalMethod{{
			Method:   hpAccountMethod,
			Payloads: [][]byte{[]byte("retired")},
		}},
	}, cb, cb)
	if err != nil {
		t.Fatalf("ListenTcpWithHostPolicy: %v", err)
	}
	defer host.Destroy()

	cancel := syntra.NewCancellation()
	t.Cleanup(cancel.Destroy)
	authKey := bytes.Repeat([]byte{7}, 32)
	client, err := syntra.ConnectTcp(syntra.TcpClientConfig{
		Address: host.LocalAddress(), Scope: scope, ServerKeyId: 5, ServerPublicKey: key.PublicKey().Bytes(),
		Credential: []byte{}, Mode: syntra.ChannelModeReturning, Handle: bytes.Repeat([]byte{1}, 8), Epoch: 1,
		AuthorizationKey: &authKey, AttemptTimeoutMs: timeoutMs,
	}, cancel)
	if err != nil {
		t.Fatalf("ConnectTcp: %v", err)
	}
	t.Cleanup(func() {
		defer client.Destroy()
		if err := client.Close(); err != nil {
			t.Errorf("client.Close: %v", err)
		}
	})

	cb.mu.Lock()
	peerID, remoteAddr := cb.peerID, cb.remoteAddr
	cb.mu.Unlock()
	if peerID == 0 {
		t.Fatal("AcceptPeer did not record a peer ID")
	}
	if addr, parseErr := netip.ParseAddrPort(remoteAddr); parseErr != nil || addr.Addr().String() != "127.0.0.1" || addr.Port() == 0 {
		t.Fatalf("AcceptPeer remote address = %q, want loopback addr:port", remoteAddr)
	}

	if got, err := client.Call(hpAccountMethod, []byte("ok"), timeoutMs, cancel); err != nil || string(got) != "ok" {
		t.Fatalf("Call with 50ms Authorize: got %q err=%v", got, err)
	}

	beforeHandle := cb.handled.Load()
	var remoteErr *syntra.TransportErrorRemoteRpc
	if _, err := client.Call(hpAccountMethod, []byte("bad-input"), timeoutMs, cancel); !errors.As(err, &remoteErr) || remoteErr.Code != 3 || remoteErr.Message != "invalid input" {
		t.Fatalf("TerminalDecisionError: got %v, want INVALID_ARGUMENT", err)
	}
	if cb.handled.Load() != beforeHandle {
		t.Fatal("TerminalDecisionError invoked Handle")
	}

	if err := host.TryNotify(peerID, []byte("notify-payload")); err != nil {
		t.Fatalf("TryNotify: %v", err)
	}
	note, err := client.NextNotification(timeoutMs, cancel)
	if err != nil || note.Payload == nil || string(*note.Payload) != "notify-payload" {
		t.Fatalf("NextNotification: note=%+v err=%v", note, err)
	}

	rpcCancel := syntra.NewCancellation()
	defer rpcCancel.Destroy()
	callDone := make(chan error, 1)
	go func() {
		_, err := client.Call(hpWaitMethod, nil, timeoutMs, rpcCancel)
		callDone <- err
	}()
	select {
	case <-cb.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("wait RPC did not enter Handle")
	}
	rpcCancel.Cancel()
	select {
	case <-cb.cancelObserved:
	case <-time.After(3 * time.Second):
		t.Fatal("WorkContext.ObserveCancel did not fire on client cancel")
	}
	select {
	case err := <-callDone:
		var cancelErr *syntra.TransportErrorRemoteRpc
		if !errors.Is(err, syntra.ErrTransportErrorCancelled) && (!errors.As(err, &cancelErr) || cancelErr.Code != 1) {
			t.Fatalf("cancelled Wait call: want Cancelled or remote CANCELLED, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cancelled Wait call")
	}

	if err := host.Close(timeoutMs); err != nil {
		t.Fatalf("host.Close: %v", err)
	}
	cb.mu.Lock()
	closed := append([]uint64(nil), cb.closedPeers...)
	cb.mu.Unlock()
	if !slices.Equal(closed, []uint64{peerID}) {
		t.Fatalf("OnPeerClosed = %v, want [%d]", closed, peerID)
	}
}
