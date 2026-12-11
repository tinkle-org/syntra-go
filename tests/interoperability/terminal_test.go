//go:build syntra_interop

package interoperability_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/tcp"
)

const (
	retireMethod = "/interop.Fixture/Retire"
	operation    = "fixture-retirement"
	receipt      = "\x00\xff\x80\n"
	success      = "success"
	refused      = "preflight-refused"
	unknown      = "post-commit-unknown"
	lost         = "receipt-lost"
)

func TestTerminalTCPMatrix(t *testing.T) {
	peer := rustPeer(t)
	for _, scenario := range []string{success, refused, unknown, lost} {
		t.Run(scenario, func(t *testing.T) {
			for _, pair := range pairings {
				t.Run(pair.client+"-to-"+pair.server, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
					t.Cleanup(cancel)
					client, server := security(t, securechannel.Returning)
					var addr string
					var checkServer func()
					if pair.server == "rust" {
						addr = rustServer(t, ctx, peer, "terminal-serve", scenario)
					} else {
						addr, checkServer = goTerminalServer(t, ctx, client.Context, server, scenario)
					}
					var relay *receiptRelay
					if scenario == lost {
						relay = newReceiptRelay(t, ctx, addr)
						addr = relay.address
					}
					if pair.client == "rust" {
						args := []string{"terminal-probe", scenario, addr, pin(client)}
						if relay == nil {
							rustProbe(t, ctx, peer, args...)
						} else {
							rustLossProbe(t, ctx, relay, peer, args)
						}
					} else {
						goTerminalProbe(t, ctx, addr, client, scenario, relay)
					}
					if relay != nil {
						relay.check(t, ctx)
					}
					if checkServer != nil {
						checkServer()
					}
				})
			}
		})
	}
}

func goTerminalServer(t *testing.T, ctx context.Context, binding securechannel.Context, cfg tcp.HostConfig, scenario string) (string, func()) {
	t.Helper()
	var mu sync.Mutex
	var owner syntra.TerminalTransition
	var prepared, commits, reservedReads, unknownReads int
	peer := make(chan *tcp.Peer, 1)

	lookup := cfg.Policy.LookupKey
	cfg.Policy.LookupKey = func(ctx context.Context, p *tcp.Peer, c securechannel.Context) (securechannel.Key, error) {
		mu.Lock()
		withdrawn := owner != (syntra.TerminalTransition{})
		mu.Unlock()
		if withdrawn {
			return securechannel.Key{}, securechannel.ErrAuth
		}
		return lookup(ctx, p, c)
	}
	cfg.Policy.BindingActive = nil
	cfg.Policy.AcceptPeer = func(ctx context.Context, _ *tcp.Peer) (bool, error) {
		return ctx.Err() == nil, ctx.Err()
	}
	cfg.Policy.Admit = func(ctx context.Context, ch tcp.VerifiedChannel, supplied []byte) (string, error) {
		if ch.Context != binding || ch.HandshakeHash == ([32]byte{}) || string(supplied) != credential {
			return "", syntra.NewRpcError(syntra.ErrorCodeUnauthenticated, "terminal credential not accepted")
		}
		return principal, ctx.Err()
	}
	cfg.Policy.Authorize = func(ctx context.Context, ch tcp.BoundPeer, method string) (tcp.Admission, error) {
		if ch.Principal == principal && (method == echoMethod || method == retireMethod) {
			return tcp.Allow, ctx.Err()
		}
		return tcp.Deny, nil
	}
	cfg.Policy.Handle = func(ctx context.Context, _ tcp.BoundPeer, method string, payload []byte) ([]byte, error) {
		if method != echoMethod {
			return nil, syntra.NewRpcError(syntra.ErrorCodeInternal, "terminal operation entered ordinary dispatch")
		}
		return payload, ctx.Err()
	}
	cfg.Policy.Terminal = &tcp.TerminalPolicy{
		Methods: map[string][][]byte{retireMethod: {nil, []byte(receipt)}},
		Prepare: func(ctx context.Context, ch tcp.BoundPeer, _ string, _ []byte) (tcp.Retirement, error) {
			mu.Lock()
			defer mu.Unlock()
			prepared++
			if prepared == 1 {
				peer <- ch.Channel.Peer
			}
			revision := uint64(1)
			if scenario == refused {
				revision = 0 // Neither host may reserve or fence for an invalid revision.
			}
			return tcp.Retirement{ExpectedRevision: revision, Operation: operation}, ctx.Err()
		},
		Commit: func(ctx context.Context, ch tcp.VerifiedChannel, claim syntra.TerminalTransition) error {
			mu.Lock()
			defer mu.Unlock()
			commits++
			if ctx.Err() != nil || owner != (syntra.TerminalTransition{}) ||
				claim.Principal != principal || claim.Method != retireMethod || claim.Operation != operation ||
				claim.ExpectedRevision != 1 || claim.ReservationID == ([32]byte{}) ||
				claim.ServerKeyID != keyID || claim.HandshakeHash != ch.HandshakeHash ||
				claim.Channel.Mode != binding.Mode.String() || claim.Channel.Carrier != binding.Carrier.String() ||
				claim.Channel.Scope != binding.Scope || claim.Channel.Handle != binding.Handle || claim.Channel.Epoch != binding.Epoch {
				return errors.New("fixture conditional commit refused")
			}
			owner = claim
			return nil
		},
		Observe: func(ctx context.Context, _ tcp.VerifiedChannel, claim *syntra.TerminalTransition) (syntra.TerminalObservation, error) {
			mu.Lock()
			defer mu.Unlock()
			if err := ctx.Err(); err != nil {
				return syntra.TerminalObservation{}, err
			}
			if claim != nil {
				reservedReads++
			}
			if owner == (syntra.TerminalTransition{}) {
				active := syntra.TerminalObservation{State: syntra.TerminalActive, Revision: 1}
				if claim != nil {
					active.Transition = *claim
				}
				return active, nil
			}
			if claim == nil {
				return syntra.TerminalObservation{State: syntra.TerminalDenied}, nil
			}
			if scenario == unknown || *claim != owner {
				unknownReads++
				return syntra.TerminalObservation{State: syntra.TerminalUnknown}, nil
			}
			return syntra.TerminalObservation{State: syntra.TerminalOwnedOutcome, Transition: owner, Revision: 2, OutcomeID: 2}, nil
		},
	}
	host := listenTCP(t, ctx, cfg)
	return host.Addr().String(), func() {
		t.Helper()
		wait, stop := context.WithTimeout(ctx, lifecycleLimit)
		defer stop()
		select {
		case p := <-peer:
			if err := p.WaitClosed(wait); err != nil {
				t.Fatal("terminal Go responder did not join:", err)
			}
		case <-wait.Done():
			t.Fatal("Go responder did not prepare a terminal operation")
		}
		mu.Lock()
		defer mu.Unlock()
		wantCommits := 1
		if scenario == refused {
			wantCommits = 0
		}
		if prepared != 1 || commits != wantCommits || (owner != (syntra.TerminalTransition{})) != (wantCommits == 1) ||
			(reservedReads > 0) != (wantCommits == 1) || (unknownReads > 0) != (scenario == unknown) {
			t.Errorf("terminal evidence: prepares=%d, commits=%d, committed=%t, reservation reads=%d, unknown reads=%d",
				prepared, commits, owner != (syntra.TerminalTransition{}), reservedReads, unknownReads)
		}
	}
}

func goTerminalProbe(t *testing.T, ctx context.Context, addr string, cfg securechannel.ClientConfig, scenario string, relay *receiptRelay) {
	t.Helper()
	client, err := tcp.DialClient(ctx, tcp.ClientConfig{Address: addr, Security: cfg, Credential: []byte(credential)})
	if err != nil {
		t.Fatal("establish terminal fixture client:", err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			t.Error("join terminal Go client:", err)
		}
	}()
	call := func(method string, data []byte) ([]byte, error) {
		wait, stop := context.WithTimeout(ctx, callBudget)
		defer stop()
		return client.Call(wait, method, data)
	}
	echo := func(phase string) {
		t.Helper()
		if got, err := call(echoMethod, []byte(phase)); err != nil || string(got) != phase {
			t.Fatalf("%s: echo failed or mismatched: %v", phase, err)
		}
	}
	echo("ready")
	if relay != nil {
		close(relay.arm)
	}
	got, err := call(retireMethod, []byte("not the receipt"))
	switch scenario {
	case success:
		if err != nil || !bytes.Equal(got, []byte(receipt)) {
			t.Fatalf("terminal receipt failed or mismatched: %v", err)
		}
	case refused:
		if len(got) != 0 || !rpcCode(err, syntra.ErrorCodeFailedPrecondition) {
			t.Fatalf("terminal preflight: want FAILED_PRECONDITION with no receipt, got %v", err)
		}
		echo("still-ready")
		return
	case unknown, lost:
		if len(got) != 0 || !rpcCode(err, syntra.ErrorCodeUnavailable) {
			t.Fatalf("%s: want UNAVAILABLE with no receipt, got %v", scenario, err)
		}
	}
	watch, stop := context.WithTimeout(ctx, lifecycleLimit)
	defer stop()
	select {
	case <-client.Done():
	case <-watch.Done():
		t.Fatal("responder did not retire the terminal Go client")
	}
	if _, err := call(echoMethod, nil); !rpcCode(err, syntra.ErrorCodeFailedPrecondition) {
		t.Fatalf("retired Go client accepted new work or returned unexpected error: %v", err)
	}
}
