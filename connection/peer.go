package connection

import (
	"context"
	"errors"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/internal/graceful"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
)

// Peer owns one responder session and its carrier, but not the shared Host.
// Construct it with AcceptPeer; the zero value is invalid.
type Peer struct {
	grace  graceful.Session
	cancel context.CancelFunc
	ready  <-chan struct{}
	done   chan struct{}
	err    error // published by close(done)
}

// AcceptPeer takes ownership of carrier and starts Accept on the caller-owned
// host. It returns before establishment finishes. Ready signals successful
// activation; Wait reports an establishment or serving error. Canceling ctx
// or calling Stop aborts the session, including a pending handshake.
// The caller owns aggregate admission and must retain the peer until Done.
func AcceptPeer(ctx context.Context, carrier ordered.MessageIO, channelcfg securechannel.ServerConfig, host *syntra.Host, opts ordered.Options) *Peer {
	// Rust reference: Keep control of a peer before handshake bytes are read and retain admission through its lifetime; Go exposes a handle over caller-owned Host and I/O.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/tcp.rs#L398-L409
	o, configErr := establishmentOptions(opts)
	lifetime, cancel := context.WithCancel(ctx)
	p := &Peer{cancel: cancel, done: make(chan struct{})}
	p.ready = p.grace.Ready()
	go func() {
		defer close(p.done)
		defer cancel()
		if carrier == nil {
			p.err = ErrConfig
			return
		}
		owned := &ownedCarrier{MessageIO: carrier}
		if configErr != nil {
			_ = owned.Close()
			p.err = publicError(configErr)
			return
		}
		closed := make(chan struct{})
		stop := context.AfterFunc(lifetime, func() { defer close(closed); _ = owned.Close() })
		defer func() {
			if !stop() {
				<-closed
			}
		}()
		p.err = Accept(graceful.WithSession(lifetime, &p.grace), owned.withTerminalWriteShutdown(), channelcfg, host, o)
	}()
	return p
}

// Ready closes after the peer becomes ready. It does not close on failed setup;
// select on Done as well. Readiness is historical, not a lease on the session.
func (p *Peer) Ready() <-chan struct{} { return p.ready }

// Done closes when the session, carrier, and owned work have joined.
func (p *Peer) Done() <-chan struct{} { return p.done }

// Stop interrupts this session without joining it.
func (p *Peer) Stop() {
	p.grace.StopTransport()
	p.cancel()
}

// Wait joins this peer and reports its sanitized serving result. The context
// bounds only this wait and does not stop the peer.
func (p *Peer) Wait(ctx context.Context) error {
	select {
	case <-p.done:
		return p.err
	default:
	}
	select {
	case <-p.done:
		return p.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// CloseGracefully fences this peer and drains work within the first close
// request's budget, including a teardown tail. The bounds match Client's
// CloseGracefully. Before Ready it aborts instead.
// If this wait ends before cleanup, Wait can still join the same peer.
// A callback owned by the peer must not wait for that peer's shutdown.
func (p *Peer) CloseGracefully(ctx context.Context) error {
	// Rust reference: A ready responder uses bounded graceful drain; aborting before Ready is handled by the Go peer owner.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1137-L1146
	err := p.grace.Close(ctx, p.done, p.Stop)
	select {
	case <-p.done:
		if specificFailure(p.err) {
			return p.err
		}
	default:
	}
	if errors.Is(err, graceful.ErrInterrupted) {
		return ordered.ErrClosed
	}
	return publicError(err)
}
