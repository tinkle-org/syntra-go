// File terminal_receipt.go coordinates the optional terminal-only ordered path.
package ordered

import (
	"context"
	"encoding/binary"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/securechannel"
)

// TerminalReceiptDriver returns this exact owner only with explicit per-driver
// AND per-carrier opt-in. Merely implementing MessageIO does not confer support.
func (t *Transport) TerminalReceiptDriver() syntra.TerminalReceiptDriver {
	if !t.terminalSupported {
		return nil
	}
	return t
}

// TerminalClock preserves the channel's original trusted elapsed origin.
func (t *Transport) TerminalClock() syntra.TerminalClock { return t.channel.Clock() }

// TerminalBinding supplies the confirmed exact channel, including key selector
// and handshake binding. The diagnostic session connection ID is not involved.
func (t *Transport) TerminalBinding() (syntra.TerminalChannelBinding, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || !t.identitySet || !t.peerAuthorized || !t.responder {
		return syntra.TerminalChannelBinding{}, false
	}
	return syntra.TerminalChannelBinding{Identity: channelIdentity(t.peer), ServerKeyID: t.peer.Context.ServerKeyID, HandshakeHash: t.peer.HandshakeHash}, true
}

// StopTerminal fences and interrupts immediately, without self-joining I/O.
func (t *Transport) StopTerminal() { t.abort(ErrClosed) }

// ReserveTerminal replaces the active classifier and tightens freshness before
// the host waits for an already-started frame. It performs no I/O or callbacks.
func (t *Transport) ReserveTerminal(p *syntra.TerminalPermit) error {
	// Rust reference: Reservation fences new ordinary frames at the first nonce boundary; Go installs the exact channel-bound permit in its transport.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L523-L542
	if t.TerminalReceiptDriver() == nil || p == nil {
		return ErrOptions
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	peer := t.peer
	if t.closed || t.grace != nil || !t.responder || !t.identitySet || !t.peerAuthorized || t.terminalPermit != nil ||
		t.bindingExpiredLocked() ||
		peer.Context.Mode != securechannel.Returning || !p.MatchesChannel(syntra.TerminalChannelBinding{Identity: channelIdentity(peer), ServerKeyID: peer.Context.ServerKeyID, HandshakeHash: peer.HandshakeHash}) {
		return securechannel.ErrAuth
	}
	if err := p.ClampFreshness(t.bindingUntil); err != nil {
		return securechannel.ErrAuth
	}
	t.terminalPermit = p
	t.terminalWake <- p.ObservationInterval()
	return nil
}

// BeginTerminal joins the sole writer after its active whole frame. No second
// frame may start after reservation, and authority is checked at the boundary.
func (t *Transport) BeginTerminal(ctx context.Context, p *syntra.TerminalPermit) error {
	// Rust reference: Acknowledge the barrier only after the active whole frame completes and authority is refreshed.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1841-L1852
	release, err := t.acquire(ctx, t.sendAdmission, t.sendGate)
	if err != nil {
		return err
	}
	defer release()
	return t.ValidateTerminal(ctx, p, false)
}

// channelIdentity maps confirmed peer evidence without inferring an RPC principal.
func channelIdentity(p securechannel.Peer) syntra.ChannelIdentity {
	c := p.Context
	return syntra.ChannelIdentity{Mode: c.Mode.String(), Carrier: c.Carrier.String(), Scope: c.Scope, Handle: c.Handle, Epoch: c.Epoch, Principal: p.Principal}
}

// ValidateTerminal uses the same serialized fresh classifier as every other
// operation. A different connection/permit cannot use this driver's state.
func (t *Transport) ValidateTerminal(ctx context.Context, p *syntra.TerminalPermit, committed bool) error {
	if err := t.refreshTerminal(ctx, t.operationDeadline(securechannel.MaxAge), p, committed); err != nil {
		return err
	}
	select {
	case <-p.Written():
		return ErrClosed
	default:
		return nil
	}
}

func (t *Transport) refreshTerminal(parent context.Context, until time.Duration, p *syntra.TerminalPermit, committed bool) (err error) {
	// Rust reference: Bound the queue wait separately from the serialized observation, which rechecks current freshness before starting.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L689-L737
	t.mu.Lock()
	exact := p != nil && t.terminalPermit == p
	t.mu.Unlock()
	if !exact {
		return securechannel.ErrAuth
	}
	held, observing := false, false
	defer func() {
		if observing {
			// Rust reference: A terminal watchdog panic follows the same
			// peer-local failure and join path as an ordinary watchdog panic.
			// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1929-L2028
			_ = recover()
			err = policyPanicError()
		}
		if err != nil {
			// Publish denial before another reader can renew authority. An
			// obsolete wait or read cannot abort a completed receipt's tail;
			// an actual panic is a hard failure even if writing completed.
			if observing || p.FailWhileWriting(err) {
				t.abort(err)
			} else {
				err = nil
			}
		}
		if held {
			<-t.peerGate
		}
	}()
	waitUntil, err := p.ObservationWindow()
	if err != nil {
		return securechannel.ErrAuth
	}
	wait, stopWait := elapsedContext(parent, t.channel.Clock(), min(until, waitUntil))
	defer stopWait()
	select {
	case t.peerGate <- struct{}{}:
		held = true
	case <-p.Written():
		return nil
	case <-wait.Done():
		return securechannel.ErrAuth
	case <-t.done:
		return ErrClosed
	}
	if err := elapsedError(wait, t.channel.Clock(), min(until, waitUntil)); err != nil {
		return securechannel.ErrAuth
	}
	// Only the queue wait used its old freshness cutoff. The observation may
	// use the latest successful read's freshness, without renewing its parent.
	ctx, cancel := elapsedContext(parent, t.channel.Clock(), until)
	defer cancel()
	if err := t.checkOperation(ctx, until); err != nil {
		return err
	}
	observing = true
	_, observeErr := p.Observe(ctx, committed)
	observing = false
	if observeErr != nil {
		return securechannel.ErrAuth
	}
	return nil
}

// SendTerminal writes the predeclared frame once using the sole nonce/writer
// owner. The <=1024-byte envelope fits one record. TCP may fragment that record;
// its carrier must finish the exact ciphertext or abort, never re-encrypt/replay.
func (t *Transport) SendTerminal(ctx context.Context, p *syntra.TerminalPermit) error {
	// Rust reference: Encrypt one bounded receipt, refresh evidence after consuming its nonce, and retain that ciphertext across partial writes.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1854-L1869
	release, err := t.acquire(ctx, t.sendAdmission, t.sendGate)
	if err != nil {
		return err
	}
	defer release()
	t.mu.Lock()
	exact := p != nil && t.terminalPermit == p
	t.mu.Unlock()
	if !exact {
		return securechannel.ErrAuth
	}
	select {
	case <-p.Written():
		return ErrClosed
	default:
	}
	frame := p.Frame()
	if len(frame) == 0 || len(frame) > 1024 {
		t.abort(ErrProtocol)
		return ErrProtocol
	}
	until := t.operationDeadline(t.opts.WriteTimeout)
	ctx, cancel := elapsedContext(ctx, t.channel.Clock(), until)
	defer cancel()
	if err := t.refreshTerminal(ctx, until, p, true); err != nil {
		return err
	}
	binary.BigEndian.PutUint32(t.sendPlain[:4], uint32(len(frame)))
	copy(t.sendPlain[4:], frame)
	record, err := t.channel.Encrypt(t.sendCipher[:0], t.sendPlain[:4+len(frame)])
	clear(t.sendPlain[:4+len(frame)])
	if err != nil {
		return t.cipherFailure(err)
	}
	// Final fresh observation happens after nonce consumption, before carrier
	// handoff. Failure now retires the stream; that nonce is never skipped.
	if err := t.refreshTerminal(ctx, until, p, true); err != nil {
		return err
	}
	if err := t.checkOperation(ctx, until); err != nil {
		t.abort(err)
		return err
	}
	first := true
	if err := t.io.WriteMessage(t.rawWriteContext(ctx, until, p, &first), record); err != nil {
		err = publicError(ctx, err)
		t.abort(err)
		return err
	}
	if first {
		t.abort(ErrIO)
		return ErrIO
	}
	if err := t.checkOperation(ctx, until); err != nil {
		t.abort(err)
		return err
	}
	wall, _ := ctx.Deadline()
	if err := p.MarkWritten(func() error {
		if err := t.checkChannelLive(); err != nil {
			return err
		}
		if !wall.IsZero() && !time.Now().Before(wall) {
			return context.DeadlineExceeded
		}
		return elapsedError(ctx, t.channel.Clock(), until)
	}); err != nil {
		err = publicError(ctx, t.channelError(err))
		t.abort(err)
		return err
	}
	return nil
}
