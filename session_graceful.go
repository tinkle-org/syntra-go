package syntra

import (
	"context"

	"github.com/tinkle-org/syntra-go/internal/graceful"
)

func (h *Host) ownPeerWork(hc *hostConn) func() {
	h.owned.Add(1)
	if hc.grace == nil {
		return h.owned.Done
	}
	hc.grace.Own()
	return func() {
		h.owned.Done()
		hc.grace.Release()
	}
}

func (c *Client) bindGraceful(ctx context.Context) func() {
	return graceful.FromContext(ctx).BindRuntime(c.beginGraceful)
}

// Rust reference: Stop admitting RPCs while keeping pending results and writer drain alive until cutoff.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L1164-L1189
func (c *Client) beginGraceful() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.writerStopped {
		return nil
	}
	c.writerStopped = true
	c.gracefulDrain = make(chan struct{})
	close(c.callFence)
	close(c.writes) // queued sends and the active Send still belong to writeLoop
	return c.gracefulDrain
}

func (c *Client) signalGracefulLocked() {
	if c.gracefulDrain != nil && c.writesDrained && len(c.waiters) == 0 && !c.closed {
		close(c.gracefulDrain)
		c.gracefulDrain = nil
	}
}

// Rust reference: Fence host admission and drain both pending RPCs and owned output before closing; Go measures the writer's live sends explicitly.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L617-L635
func (h *Host) bindGracefulLocked(hc *hostConn) func() {
	return hc.grace.BindRuntime(func() <-chan struct{} {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.closed || hc.closing || hc.terminal != nil || !hc.core.fenceGraceful() {
			return nil
		}
		hc.closing = true // also excludes notifications and terminal reservation
		hc.gracefulDrain = make(chan struct{})
		select {
		case hc.wake <- struct{}{}:
		default:
		}
		return hc.gracefulDrain
	})
}

func (h *Host) checkGraceful(hc *hostConn) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if hc.gracefulDrain == nil {
		return nil
	}
	if hc.authorizationRevoked {
		return NewRpcError(ErrorCodeUnauthenticated, "syntra: credential revoked")
	}
	if !hc.gracefulComplete && hc.core.gracefulIdle() {
		w := hc.writer
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.count == 0 && w.failure == nil && w.ctx.Err() == nil {
			hc.gracefulComplete = true
			close(hc.gracefulDrain)
		}
	}
	return nil
}

func recordGracefulFailure(owner *graceful.Session, err error) {
	// Generic reader/writer errors cannot hide a cause known to the transport.
	if rpc, ok := err.(*RpcError); ok && rpc != nil {
		switch rpc.Code {
		case ErrorCodeUnavailable, ErrorCodeCancelled, ErrorCodeDeadlineExceeded:
		default:
			owner.RecordFailure(rpc)
		}
	}
}

func (g *goHostCore) fenceGraceful() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.terminalFenced {
		return false
	}
	g.gracefulFenced = true
	return true
}

func (g *goHostCore) gracefulIdle() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.outstanding) == 0 && len(g.outbound) == 0
}
