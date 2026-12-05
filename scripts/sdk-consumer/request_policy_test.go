//go:build cgo && ((linux && (amd64 || arm64)) || (darwin && arm64))

package consumer_test

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/tinkle-org/syntra-go"
)

const (
	scope     = "fixture"
	principal = "fixture-principal"
	method    = "/fixture.Transport/Retire"
	timeoutMs = 5000
)

// In-memory authority for one Returning peer, adapted from syntra-rs's UniFFI Go smoke test.
type terminalCallbacks struct {
	mu          sync.Mutex
	peerID      uint64
	committed   *syntra.TerminalClaim
	handled     atomic.Uint32
	prepared    atomic.Uint32
	commitCalls atomic.Uint32
	capPanicked atomic.Bool
}

func (*terminalCallbacks) LookupKey(ctx *syntra.WorkContext, lookup syntra.KeyLookup) (*[]byte, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() || lookup.Scope != scope || lookup.ServerKeyId != 5 ||
		lookup.Epoch != 1 || !bytes.Equal(lookup.Handle, bytes.Repeat([]byte{1}, 8)) {
		return nil, nil
	}
	key := bytes.Repeat([]byte{7}, 32)
	return &key, nil
}

// Returning admission must use typed evidence, not the legacy validity hook.
func (*terminalCallbacks) BindingActive(syntra.VerifiedChannel) (bool, error) { return false, nil }

func (*terminalCallbacks) Admit(ctx *syntra.WorkContext, ch syntra.VerifiedChannel, credential []byte) (*string, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() || ch.Mode != syntra.ChannelModeReturning || string(credential) != "loopback" {
		return nil, nil
	}
	p := principal
	return &p, nil
}

func (cb *terminalCallbacks) Handle(ctx *syntra.WorkContext, _ syntra.BoundPeer, _ string, _ []byte) (syntra.RpcReply, error) {
	defer ctx.Destroy()
	cb.handled.Add(1)
	return nil, syntra.NewCallbackErrorFailed()
}

func (cb *terminalCallbacks) RequestCap(ctx *syntra.WorkContext, _ syntra.BoundPeer, _ string, payload []byte) (*uint32, error) {
	defer ctx.Destroy()
	switch string(payload) {
	case "expire":
		var zero uint32
		return &zero, nil
	case "cap-panic":
		cb.capPanicked.Store(true)
		panic("fixture request cap panic")
	}
	return nil, nil
}

func (cb *terminalCallbacks) PrepareTerminal(ctx *syntra.WorkContext, peer syntra.BoundPeer, name string, payload []byte) (syntra.TerminalDecision, error) {
	defer ctx.Destroy()
	cb.prepared.Add(1)
	if ctx.IsCancelled() || peer.Principal != principal || name != method {
		return syntra.TerminalDecisionReject{}, nil
	}
	switch string(payload) {
	case "invalid-prepare":
		return &syntra.TerminalDecisionReject{}, nil // The generated converter accepts only value variants.
	case "retire":
		return syntra.TerminalDecisionRetire{ExpectedRevision: 7, Operation: []byte("recorded-op")}, nil
	default:
		return syntra.TerminalDecisionReject{}, nil
	}
}

func (cb *terminalCallbacks) ObserveTerminal(ctx *syntra.WorkContext, ch syntra.VerifiedChannel, claim *syntra.TerminalClaim) (syntra.TerminalEvidence, error) {
	defer ctx.Destroy()
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.committed == nil {
		return syntra.TerminalEvidenceActive{Revision: 7}, nil
	}
	if claim == nil || ch.PeerId != cb.peerID || claim.ExpectedRevision != cb.committed.ExpectedRevision ||
		!bytes.Equal(claim.Reservation, cb.committed.Reservation) {
		return syntra.TerminalEvidenceHardDenied{}, nil
	}
	return syntra.TerminalEvidenceOwnedOutcome{
		Reservation: cb.committed.Reservation, ExpectedRevision: cb.committed.ExpectedRevision, Revision: 8, OutcomeId: 2,
	}, nil
}

func (cb *terminalCallbacks) CommitTerminal(ctx *syntra.WorkContext, ch syntra.VerifiedChannel, claim syntra.TerminalClaim) error {
	defer ctx.Destroy()
	cb.commitCalls.Add(1)
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if ctx.IsCancelled() || cb.committed != nil || claim.ExpectedRevision != 7 || claim.Principal != principal ||
		claim.Method != method || len(claim.Reservation) != 32 || string(claim.Operation) != "recorded-op" {
		return syntra.NewCallbackErrorFailed()
	}
	cb.peerID, cb.committed = ch.PeerId, &claim
	return nil
}

func TestTCPRequestTimingAndTerminalReceipt(t *testing.T) {
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cb := &terminalCallbacks{}
	mode := syntra.ChannelModeReturning
	const receipt = "exact\x00\xff"
	host, err := syntra.ListenTcpWithRequestPolicy(syntra.TcpHostConfig{
		Address: "127.0.0.1:0", Scope: scope, ServerKeyId: 5, ServerPrivateKey: key.Bytes(),
		Modes: []syntra.ChannelMode{mode}, MaxConnections: 1, AttemptTimeoutMs: timeoutMs,
		MethodRules: []syntra.MethodRule{{Principal: principal, Mode: mode, Method: method, Admission: syntra.AdmissionAllow}},
	}, cb, syntra.TcpRequestPolicy{
		BudgetMethods: []string{method},
		TerminalMethods: []syntra.TerminalMethod{{
			Method: method, Payloads: [][]byte{[]byte("wrong"), []byte(receipt)},
		}},
	}, cb)
	if err != nil {
		t.Fatalf("ListenTcpWithRequestPolicy: %v", err)
	}
	t.Cleanup(func() {
		defer host.Destroy()
		if err := host.Close(timeoutMs); err != nil {
			t.Errorf("host.Close: %v", err)
		}
		if n := cb.handled.Load(); n != 0 {
			t.Errorf("unexpected ordinary handler invocations: %d", n)
		}
		// Check after joining the host so late callbacks cannot evade the counts.
		if prepared, commits := cb.prepared.Load(), cb.commitCalls.Load(); !t.Failed() && (prepared != 2 || commits != 1) {
			t.Errorf("want 2 terminal preparations and 1 commit, got %d and %d", prepared, commits)
		}
	})
	cancel := syntra.NewCancellation()
	t.Cleanup(cancel.Destroy)
	authorizationKey := bytes.Repeat([]byte{7}, 32)
	client, err := syntra.ConnectTcp(syntra.TcpClientConfig{
		Address: host.LocalAddress(), Scope: scope, ServerKeyId: 5, ServerPublicKey: key.PublicKey().Bytes(),
		Credential: []byte("loopback"), Mode: mode, Handle: bytes.Repeat([]byte{1}, 8), Epoch: 1,
		AuthorizationKey: &authorizationKey, AttemptTimeoutMs: timeoutMs,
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

	for _, tc := range []struct {
		request  string
		code     int32
		prepared uint32
	}{
		{"expire", 4, 0},           // DEADLINE_EXCEEDED from the zero cap, not the client timeout.
		{"cap-panic", 7, 0},        // PERMISSION_DENIED from the failed classifier.
		{"invalid-prepare", 13, 1}, // INTERNAL from the invalid terminal decision.
	} {
		_, err := client.Call(method, []byte(tc.request), timeoutMs, cancel)
		var remote *syntra.TransportErrorRemoteRpc
		if !errors.As(err, &remote) || remote.Code != tc.code {
			t.Fatalf("%s: want remote RPC code %d, got %v", tc.request, tc.code, err)
		}
		if prepared, commits := cb.prepared.Load(), cb.commitCalls.Load(); prepared != tc.prepared || commits != 0 {
			t.Fatalf("%s: want %d terminal preparations and no commits, got %d and %d", tc.request, tc.prepared, prepared, commits)
		}
	}
	if !cb.capPanicked.Load() {
		t.Fatal("cgo callback did not reach the request cap panic")
	}
	// Both callback failures must leave this connection usable for a real receipt.
	if payload, err := client.Call(method, []byte("retire"), timeoutMs, cancel); err != nil || string(payload) != receipt {
		t.Fatalf("want exact second receipt: payload match=%t, err=%v", string(payload) == receipt, err)
	}
	// Probe the retired connection without retrying the mutation.
	_, err = client.Call(method, nil, timeoutMs, cancel)
	if !errors.Is(err, syntra.ErrTransportErrorClosed) && !errors.Is(err, syntra.ErrTransportErrorUnavailable) {
		t.Fatalf("want closed initiating peer after receipt, got %v", err)
	}
}
