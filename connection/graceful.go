package connection

import (
	"context"
	"errors"

	"github.com/tinkle-org/syntra-go/internal/graceful"
	"github.com/tinkle-org/syntra-go/transport/ordered"
)

// CloseGracefully stops new calls and attempts to finish admitted calls and
// writes, then joins the owned session. It does not attest remote execution.
// The first call fixes the budget, including a reserved teardown tail: five
// seconds without a deadline, at most 30 seconds with one. Cancellation,
// drain expiry, or transport failure interrupts unfinished work. A return
// before Done closes does not release ownership; Wait can still join it.
func (c *Client) CloseGracefully(ctx context.Context) error {
	// Rust reference: One shutdown owner fixes the deadline and fences admission; Go derives its wait from context.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/shutdown.rs#L155-L170
	err := c.grace.Close(ctx, c.done, c.stop)
	if cause := c.TerminalError(); specificFailure(cause) || err == nil {
		return cause
	}
	if errors.Is(err, graceful.ErrInterrupted) {
		return ordered.ErrClosed
	}
	return publicError(err)
}
