package ordered

import (
	"context"
	"errors"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/securechannel"
)

type rawIOKey struct{}

type rawIOGate struct {
	check func() error
	write func(func() error) error
}

func (t *Transport) rawContext(ctx context.Context, until time.Duration) context.Context {
	return context.WithValue(ctx, rawIOKey{}, &rawIOGate{check: func() error {
		return t.checkOperation(ctx, until)
	}})
}

// CheckRawIO checks cached authority and lifecycle at a carrier's raw boundary.
// This check alone does not serialize an I/O attempt with a local denial.
func CheckRawIO(ctx context.Context, _ bool) error {
	gate, _ := ctx.Value(rawIOKey{}).(*rawIOGate)
	if gate == nil {
		return nil
	}
	return gate.check()
}

// AttemptRawWrite runs exactly one nonblocking carrier write attempt. The
// carrier must call it again on every retry, and wait for readiness outside it.
// attempt must not reenter the driver or call application code.
func AttemptRawWrite(ctx context.Context, attempt func() error) error {
	gate, _ := ctx.Value(rawIOKey{}).(*rawIOGate)
	if gate == nil {
		return attempt()
	}
	if gate.write != nil {
		return gate.write(attempt)
	}
	if err := gate.check(); err != nil {
		return err
	}
	return attempt()
}

func (t *Transport) rawWriteContext(ctx context.Context, until time.Duration, receipt *syntra.TerminalPermit, first *bool) context.Context {
	// Rust reference: Recheck the cutoff inside the nonblocking I/O gate and consume an exact receipt grant once; Go passes the write gate in context.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L993-L1016
	deadline, _ := ctx.Deadline()
	gate := &rawIOGate{check: func() error { return t.checkOperation(ctx, until) }}
	gate.write = func(attempt func() error) error {
		if err := gate.check(); err != nil {
			return err
		}
		// Resample after acquiring the local gate. Deadlines and context
		// cancellation can change while a write waits for that gate.
		check := func() error {
			if t.opts.Budget != nil {
				if err := t.opts.Budget.Check(); err != nil {
					return err
				}
			}
			switch err := t.channel.CheckLive(); err {
			case nil:
			case securechannel.ErrClosed:
				if cause := t.channel.TerminalError(); cause != nil && cause != securechannel.ErrLimit {
					return cause
				}
				return ErrClosed
			default:
				return context.DeadlineExceeded
			}
			if !deadline.IsZero() && !time.Now().Before(deadline) {
				return context.DeadlineExceeded
			}
			return elapsedError(ctx, t.channel.Clock(), until)
		}
		t.mu.Lock()
		if t.closed || t.suspended {
			t.mu.Unlock()
			return ErrClosed
		}
		p := t.terminalPermit
		if p == nil {
			defer t.mu.Unlock()
			if receipt != nil || t.bindingExpiredLocked() {
				return securechannel.ErrAuth
			}
			if t.grace != nil && !t.graceEnding {
				if err := t.grace.DrainErr(); err != nil {
					return err
				}
			}
			if err := check(); err != nil {
				return err
			}
			return attempt()
		}
		t.mu.Unlock()
		if receipt != nil && p != receipt {
			return securechannel.ErrAuth
		}
		// Reservation takes Host.mu before Transport.mu. Never enter the
		// permit's host gate while holding Transport.mu. Transport rejection
		// after reservation is published to the same permit.
		err := p.WithRawWrite(receipt != nil, first != nil && *first, check, func() error {
			if first != nil {
				*first = false
			}
			return attempt()
		})
		var denial *syntra.RpcError
		if errors.As(err, &denial) {
			return securechannel.ErrAuth
		}
		return err
	}
	return context.WithValue(ctx, rawIOKey{}, gate)
}
