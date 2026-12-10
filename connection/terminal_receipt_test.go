// File terminal_receipt_test.go rejects uncoordinated custom record pumps.
package connection_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/connection"
	"github.com/tinkle-org/syntra-go/transport/ordered"
)

// unsupportedTerminalAuthority detects any work past unsupported-driver preflight.
type unsupportedTerminalAuthority struct{ commits, observes atomic.Int32 }

// Commit counts mutations that unsupported record pumps must never reach.
func (a *unsupportedTerminalAuthority) Commit(context.Context, syntra.TerminalTransition) error {
	a.commits.Add(1)
	return nil
}

type terminalWatchdogCarrier struct{ *recordCarrier }

func (*terminalWatchdogCarrier) SupportsTerminalReceipt() bool { return true }
func (*terminalWatchdogCarrier) SupportsRawIOGate() bool       { return true }

func (c *terminalWatchdogCarrier) WriteMessage(ctx context.Context, raw []byte) error {
	record := bytes.Clone(raw)
	return ordered.AttemptRawWrite(ctx, func() error {
		if err := c.check(ctx); err != nil {
			return err
		}
		select {
		case c.out <- record:
			return nil
		default:
			return ordered.ErrIO
		}
	})
}

const terminalPanicDiagnostic = "private terminal authority diagnostic"

type panickingTerminalAuthority struct {
	committing, commitCanceled, observerUnwound chan struct{}
}

func (a *panickingTerminalAuthority) Observe(_ context.Context, transition syntra.TerminalTransition) (syntra.TerminalObservation, error) {
	select {
	case <-a.committing:
		defer close(a.observerUnwound)
		panic(terminalPanicDiagnostic)
	default:
		return syntra.TerminalObservation{State: syntra.TerminalActive, Transition: transition, Revision: 1}, nil
	}
}

func (a *panickingTerminalAuthority) Commit(ctx context.Context, _ syntra.TerminalTransition) error {
	close(a.committing)
	<-ctx.Done()
	close(a.commitCanceled)
	return ctx.Err()
}

func TestTerminalWatchdogPanicFencesPermitAndJoinsPeer(t *testing.T) {
	authority := &panickingTerminalAuthority{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	cfg := hostConfig()
	cfg.TerminalMethods = map[string]syntra.TerminalMethodPolicy{
		echoMethod: {SuccessPayload: []byte("retired"), Authority: authority, ObservationTimeout: 500 * time.Millisecond},
	}
	cfg.Handler = func(ctx context.Context, _ *syntra.RpcRequest) (*syntra.RpcResult, error) {
		return nil, syntra.CompleteTerminalReceipt(ctx, "operation", 1)
	}
	cc, server := fixture(t, cfg, connection.ServerOptions{})
	a, b := recordPair()
	opts := testOptions()
	opts.EnableTerminalReceipts = true
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.Accept(ctx, &terminalWatchdogCarrier{b}, opts) }()
	client, err := connection.Connect(ctx, a, cc, syntra.ClientConfig{Credential: []byte("explicit")}, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	called := make(chan error, 1)
	go func() { _, err := client.Call(ctx, echoMethod, nil, 2000); called <- err }()
	await(t, authority.committing)
	await(t, authority.observerUnwound)
	await(t, authority.commitCanceled)
	var rpc *syntra.RpcError
	if err := join(t, called); !errors.As(err, &rpc) || rpc.Code != syntra.ErrorCodeUnavailable || strings.Contains(err.Error(), terminalPanicDiagnostic) {
		t.Fatalf("peer result = %v, want only UNAVAILABLE", err)
	}
	if err := join(t, done); !errors.As(err, &rpc) || rpc.Code != syntra.ErrorCodeInternal || strings.Contains(err.Error(), terminalPanicDiagnostic) {
		t.Fatalf("local failure = %v, want sanitized INTERNAL", err)
	}
	if n := b.closes.Load(); n != 1 {
		t.Fatalf("carrier Close called %d times, want 1", n)
	}
}

// Observe counts reads that unsupported record pumps must never reach.
func (a *unsupportedTerminalAuthority) Observe(_ context.Context, transition syntra.TerminalTransition) (syntra.TerminalObservation, error) {
	a.observes.Add(1)
	return syntra.TerminalObservation{State: syntra.TerminalActive, Transition: transition, Revision: 1}, nil
}

// TestTerminalCustomMessageIORejectsBeforeMutation checks that ordinary custom
// MessageIO cannot silently inherit terminal authority or coordinated I/O support.
func TestTerminalCustomMessageIORejectsBeforeMutation(t *testing.T) {
	authority := &unsupportedTerminalAuthority{}
	cfg := hostConfig()
	cfg.TerminalMethods = map[string]syntra.TerminalMethodPolicy{echoMethod: {SuccessPayload: []byte("retired"), Authority: authority, ObservationTimeout: 100 * time.Millisecond}}
	cfg.Handler = func(ctx context.Context, _ *syntra.RpcRequest) (*syntra.RpcResult, error) {
		return nil, syntra.CompleteTerminalReceipt(ctx, "operation", 1)
	}
	cc, server := fixture(t, cfg, connection.ServerOptions{})
	a, b := recordPair() // valid ordinary MessageIO, no terminal coordination declaration
	opts := testOptions()
	opts.EnableTerminalReceipts = true
	done := make(chan error, 1)
	go func() { done <- server.Accept(context.Background(), b, opts) }()
	client, err := connection.Connect(context.Background(), a, cc, syntra.ClientConfig{Credential: []byte("explicit")}, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Call(context.Background(), echoMethod, nil, 1000); err == nil {
		t.Fatal("custom record pump silently inherited terminal support")
	}
	if authority.commits.Load() != 0 || authority.observes.Load() != 0 {
		t.Fatal("unsupported preflight called authority")
	}
	_ = client.Close()
	join(t, done)
}
