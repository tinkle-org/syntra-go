package syntra

import "context"

// ConnectionID is the server-assigned diagnostic ID from validated Ready.
// It is empty before readiness and is not identity or authorization.
func (c *Client) ConnectionID() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connectionID
}

// WaitReady waits for the validated ServerReady exchange, session termination,
// or ctx cancellation. Run must be started separately. On a protected ordered
// carrier, readiness includes intake of all complete frames buffered with Ready
// in the same authenticated record; it does not wait for more carrier input.
// A terminated session returns FailedPrecondition even if it was previously
// ready; this method does not expose the handshake's potentially sensitive error.
// Cancellation returns ctx.Err(). Readiness is a snapshot, not a lease on the
// connection: a later Call can still observe a disconnect.
//
// Rust reference: Ready is not returned until the completing record's whole decoded batch is ingested; Go exposes readiness separately from Run.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2183-L2216
func (c *Client) WaitReady(ctx context.Context) error {
	if c == nil {
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: invalid client")
	}
	for {
		c.mu.Lock()
		if c.closed || c.activated == nil || c.done == nil {
			c.mu.Unlock()
			return NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed or invalid")
		}
		// Check terminal state before readiness under the same lock used by
		// handshake and Close. Selecting between two closed channels alone
		// would randomly report success for an already closed session.
		select {
		case <-c.done:
			c.mu.Unlock()
			return NewRpcError(ErrorCodeUnavailable, "syntra: client stopped")
		default:
		}
		if err := ctx.Err(); err != nil {
			c.mu.Unlock()
			return err
		}
		select {
		case <-c.activated:
			c.mu.Unlock()
			return nil
		default:
		}
		activated, done := c.activated, c.done
		c.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-done:
		case <-activated:
		}
	}
}
