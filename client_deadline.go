package syntra

import (
	"context"
	"math"
	"time"
)

// clientCallDeadline tracks the effective cutoff in both timing domains.
// It is immutable once the call is admitted.
//
// Rust reference: An elapsed cutoff is bound to its clock and cannot be extended by a sub-operation; Go also retains the scheduler cutoff across transport attachment.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/elapsed.rs#L25-L60
type clientCallDeadline struct {
	at      time.Time
	bound   bool
	clock   TerminalClock
	age     time.Duration
	until   time.Duration
	invalid bool
}

func (d *clientCallDeadline) bind(t Transport) {
	if t == nil {
		return
	}
	d.bound = true
	provider, ok := t.(interface{ TerminalClock() TerminalClock })
	if !ok {
		return
	}
	d.clock = provider.TerminalClock()
	if d.clock == nil {
		return
	}
	d.age = d.clock.Age()
	// Calls can start before Run supplies the clock; do not restart the
	// budget when binding it. Before attachment only Go time is available.
	left := max(0, time.Until(d.at))
	d.invalid = d.age < 0 || d.age > math.MaxInt64-left
	if !d.invalid {
		d.until = d.age + left
	}
}

func (d clientCallDeadline) remaining(now time.Time) (time.Duration, ErrorCode) {
	left := d.at.Sub(now)
	if left <= 0 {
		return 0, ErrorCodeDeadlineExceeded
	}
	if d.clock != nil {
		age := d.clock.Age()
		if d.invalid || age < d.age || d.clock.Check() != nil {
			return 0, ErrorCodeUnavailable
		}
		left = min(left, d.until-age)
		if left <= 0 {
			return 0, ErrorCodeDeadlineExceeded
		}
	}
	return left, ErrorCodeUnspecified
}

func clientDeadlineError(code ErrorCode) *RpcError {
	switch code {
	case ErrorCodeDeadlineExceeded:
		return NewRpcError(code, "syntra: deadline exceeded")
	case ErrorCodeUnavailable:
		return NewRpcError(code, "syntra: elapsed continuity lost")
	default:
		return nil
	}
}

func (d clientCallDeadline) err(ctx context.Context) *RpcError {
	if _, code := d.remaining(time.Now()); code != ErrorCodeUnspecified {
		return clientDeadlineError(code)
	}
	if err := ctx.Err(); err != nil {
		return mapContextErr(err)
	}
	return nil
}

func (c *Client) bindCallDeadline(d *clientCallDeadline) {
	if !d.bound {
		c.mu.Lock()
		t := c.transport
		c.mu.Unlock()
		d.bind(t)
	}
}

// waitCallGate waits for readiness or an admission slot while rechecking the
// elapsed clock. The active pump handles expiry after admission.
func (c *Client) waitCallGate(ctx context.Context, d *clientCallDeadline, recv <-chan struct{}, send chan<- struct{}) error {
	var tick *time.Ticker
	var ticks <-chan time.Time
	defer func() {
		if tick != nil {
			tick.Stop()
		}
	}()
	for {
		c.bindCallDeadline(d)
		if err := d.err(ctx); err != nil {
			return err
		}
		select {
		case <-recv:
			return nil
		case send <- struct{}{}:
			return nil
		default:
		}
		if tick == nil && (!d.bound || d.clock != nil) {
			tick = time.NewTicker(pumpTick)
			ticks = tick.C
		}
		select {
		case <-recv:
			return nil
		case send <- struct{}{}:
			return nil
		case <-ctx.Done():
			return d.err(ctx)
		case <-c.done:
			if err := d.err(ctx); err != nil {
				return err
			}
			return NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed")
		case <-c.callFence:
			if err := d.err(ctx); err != nil {
				return err
			}
			return NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed")
		case <-ticks:
		}
	}
}
