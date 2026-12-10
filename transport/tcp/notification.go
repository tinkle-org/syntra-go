package tcp

import (
	"context"
	"errors"
	"time"

	"github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/internal/elapsedctx"
	"github.com/tinkle-org/syntra-go/securechannel"
)

// Rust reference: This is a native adapter wait limit, not a wire rule.
// Go clamps the caller's context instead of validating a separate timeout.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L1381-L1404
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/mod.rs#L208-L231
const maxNotifyWait = 120 * time.Second

var errNotifyPeerEnded = errors.New("tcp: notification peer ended")

type notificationWait struct {
	context.Context
	deadline time.Time
	check    func()
}

func (w notificationWait) Deadline() (time.Time, bool) { return w.deadline, true }

func (w notificationWait) Err() error {
	// Sample at admission too: a delayed timer cannot grant time after resume.
	w.check()
	err := w.Context.Err()
	if err == context.Canceled && context.Cause(w.Context) == context.DeadlineExceeded {
		return context.DeadlineExceeded
	}
	return err
}

func (p *Peer) notifyWait(parent context.Context) (context.Context, context.CancelFunc) {
	now := time.Now()
	age := p.clock.Age()
	timed, stopTimer := context.WithDeadline(parent, now.Add(maxNotifyWait))
	ctx, cancel := context.WithCancelCause(timed)
	deadline, _ := timed.Deadline()
	until := min(securechannel.MaxAge, age+max(0, deadline.Sub(now)))
	peerDeadline, peerTimed := p.ctx.Deadline()
	earliest := deadline
	peerFirst := peerTimed && peerDeadline.Before(deadline)
	var peerUntil time.Duration
	if peerFirst {
		earliest = peerDeadline
		peerUntil = age + max(0, peerDeadline.Sub(now))
	}
	callerElapsed, peerElapsed := elapsedctx.Capture(parent), elapsedctx.Capture(p.ctx)
	request, hasRequest := syntra.RequestBudgetFromContext(parent)
	check := func() {
		if ctx.Err() != nil {
			return
		}
		now, age := time.Now(), p.clock.Age()
		if !now.Before(deadline) || age >= until || callerElapsed.Remaining() == 0 || hasRequest && request.Err() != nil {
			cancel(context.DeadlineExceeded)
		} else if p.ctx.Err() != nil {
			cancel(errNotifyPeerEnded)
		} else if peerFirst && (!now.Before(peerDeadline) || age >= peerUntil) || peerElapsed.Remaining() == 0 {
			// Expiring a wait does not retire a peer whose stop is not published.
			cancel(context.DeadlineExceeded)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			check()
			select {
			case <-ctx.Done():
				return
			case <-p.ctx.Done():
			case <-tick.C:
			}
		}
	}()
	return notificationWait{Context: ctx, deadline: earliest, check: check}, func() {
		cancel(context.Canceled)
		stopTimer()
		<-done
	}
}
