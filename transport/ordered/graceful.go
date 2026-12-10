package ordered

import (
	"context"
	"time"

	"github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/internal/elapsedctx"
	"github.com/tinkle-org/syntra-go/internal/graceful"
	"github.com/tinkle-org/syntra-go/securechannel"
)

// FinishTerminal attempts shutdown after the terminal record was sent. A
// carrier's dedicated hook may only close its write side, without writing
// further records. Full retirement remains with the host.
func (t *Transport) FinishTerminal(ctx context.Context, p *syntra.TerminalPermit, until time.Duration) error {
	// Rust reference: After receipt output, the sole writer leaves the record loop and attempts bounded carrier shutdown; Go uses a separate no-record-writes hook.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1917-L1925
	hook, ok := t.io.(interface{ ShutdownTerminalWrite(context.Context) error })
	if !ok {
		return nil
	}
	if err := p.CheckTeardown(); err != nil {
		return err
	}
	until = min(until, t.opts.Lifetime, securechannel.MaxAge)
	ctx, cancel := elapsedContext(ctx, t.channel.Clock(), until)
	defer cancel()
	stopRetired := context.AfterFunc(t.ctx, cancel)
	defer stopRetired()
	release, err := t.acquire(ctx, t.sendAdmission, t.sendGate)
	if err != nil {
		return err
	}
	defer release()
	t.mu.Lock()
	if t.closed || t.terminalPermit != p {
		t.mu.Unlock()
		return ErrClosed
	}
	// EOF after our FIN is not itself a failure.
	t.localStop = true
	t.mu.Unlock()
	stop := context.AfterFunc(ctx, t.StopTerminal)
	defer stop()
	check := func() error { return t.checkOperation(ctx, until) }
	shutdown := context.WithValue(ctx, rawIOKey{}, &rawIOGate{
		check: check,
		write: func(func() error) error { return ErrClosed },
	})
	err = check()
	if err == nil {
		err = hook.ShutdownTerminalWrite(shutdown)
	}
	if err == nil {
		err = check()
	}
	if err != nil {
		err = publicError(ctx, err)
		t.abort(err)
	}
	return err
}

// GracefulClock exposes the live session's original elapsed origin to its owner.
func (t *Transport) GracefulClock() elapsedctx.Clock { return t.channel.Clock() }

// ArmGraceful bounds the active record sequence without interrupting it before
// the cutoff. A terminal receipt reservation is never an ordinary drain.
func (t *Transport) ArmGraceful(b *graceful.Budget) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if b == nil || t.closed || t.establishing || t.terminalPermit != nil || t.grace != nil {
		return false
	}
	t.grace = b
	return true
}

// Stopping closes when carrier retirement is signaled, before cleanup joins.
func (t *Transport) Stopping() <-chan struct{} { return t.done }

// FinishGraceful runs the optional carrier write-side shutdown under the
// reserved tail. This operation remains owned even if the caller times out.
// The carrier's Close must be safe concurrently and interrupt the hook.
func (t *Transport) FinishGraceful(b *graceful.Budget) (<-chan struct{}, bool) {
	// Rust reference: Shutdown retains separate drain and final cutoffs; Go joins the optional carrier hook as an owned operation.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1219-L1248
	hook, ok := t.io.(interface{ CloseGracefully(context.Context) error })
	t.mu.Lock()
	if b == nil || t.closed || t.grace != b || t.graceEnding {
		t.mu.Unlock()
		return nil, false
	}
	t.graceEnding = true
	// EOF caused by our close frame or FIN is not a failure. Keep detected
	// security errors and the carrier hook's actual result independently.
	t.localStop = true
	if !ok {
		t.mu.Unlock()
		return nil, true
	}
	t.ops.Add(1)
	t.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer t.ops.Done()
		defer close(done)
		ctx, cancel := b.Context()
		stop := context.AfterFunc(t.ctx, cancel)
		defer stop()
		defer cancel()
		if err := t.finishCarrier(ctx, b, hook.CloseGracefully); err != nil {
			err = publicError(ctx, err)
			t.mu.Lock()
			if t.terminal == nil {
				t.terminal = err
			}
			t.mu.Unlock()
			t.abort(err)
		}
	}()
	return done, true
}

func (t *Transport) finishCarrier(ctx context.Context, b *graceful.Budget, finish func(context.Context) error) error {
	select {
	case t.sendGate <- struct{}{}:
		defer func() { <-t.sendGate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	until := t.operationDeadline(securechannel.MaxAge)
	if err := t.checkOperation(ctx, until); err != nil {
		return err
	}
	if err := finish(t.rawContext(ctx, until)); err != nil {
		return err
	}
	err := t.checkOperation(ctx, until)
	if localStopError(err) && !t.CarrierAvailable() && t.TerminalError() == nil {
		return b.Err()
	}
	return err
}
