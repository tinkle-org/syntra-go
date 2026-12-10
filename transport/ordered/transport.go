// Package ordered binds Syntra records to an ordered, message-oriented carrier.
package ordered

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/internal/elapsedctx"
	"github.com/tinkle-org/syntra-go/internal/graceful"
	"github.com/tinkle-org/syntra-go/internal/readybatch"
	"github.com/tinkle-org/syntra-go/securechannel"
)

const MaxFrame = securechannel.MaxFrame

var (
	ErrClosed   = errors.New("ordered: closed")
	ErrProtocol = errors.New("ordered: invalid envelope")
	ErrIO       = errors.New("ordered: carrier failed")
	ErrBusy     = errors.New("ordered: admission limit reached")
	ErrOptions  = errors.New("ordered: invalid options")
)

// MessageIO must preserve messages and honor cancellation. ReadMessage appends
// to dst[:0], never allocating or reading a message larger than cap(dst).
// Close must immediately interrupt both directions. Each direction has at most
// one caller; Close may run concurrently. Errors must not contain secrets.
// A carrier may implement CloseGracefully(context.Context) error for bounded
// write-side shutdown after an ordinary drain. Close still interrupts that
// hook concurrently on failure or timeout.
//
// A carrier claiming SupportsTerminalReceipt and SupportsRawIOGate must use
// AttemptRawWrite for each nonblocking send and repoll of every record, not
// wrap a blocking Write. A capability-preserving wrapper must retain that
// exact raw boundary.
type MessageIO interface {
	ReadMessage(context.Context, []byte) ([]byte, error)
	WriteMessage(context.Context, []byte) error
	Close() error
}

// Options are per-connection limits. Zero selects the documented defaults;
// attempt defaults to 15s, Noise and encrypted hello share 5s, writes default to
// 10s, records/frames default to 30s (maximum 24h), and lifetime defaults to 24h.
// MaxPending includes the active operation in each direction (default 32,
// maximum 1024). Admission beyond that limit fails immediately with ErrBusy.
type Options struct {
	// EnableTerminalReceipts opts this driver into request-owned retirement.
	// The host must also configure method policies and the carrier must explicitly
	// support coordinated terminal I/O. Zero/default remains disabled.
	EnableTerminalReceipts bool
	AttemptTimeout         time.Duration
	HandshakeTimeout       time.Duration
	WriteTimeout           time.Duration
	FrameTimeout           time.Duration
	RecordTimeout          time.Duration
	Lifetime               time.Duration
	BindingCheckInterval   time.Duration // idle checks: default 1s, maximum 15s
	BindingCheckTimeout    time.Duration // per check: default and maximum 1s
	BindingFreshness       time.Duration // maximum age from start of last positive check; zero disables, maximum 30s
	// BindingCloseTimeout reserves a nonterminal teardown tail (max 1s). When
	// set, cached freshness uses check interval + read timeout + tail.
	BindingCloseTimeout time.Duration
	MaxPending          int
	Budget              *EstablishmentBudget
}

func (o Options) Normalize() (Options, error) {
	// Rust reference: Distinct attempt, channel, record, frame, write, and lifetime budgets; Go also bounds pending API operations.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L446-L472
	for _, value := range []*time.Duration{&o.FrameTimeout, &o.RecordTimeout} {
		if *value == 0 {
			*value = 30 * time.Second
		}
	}
	for _, limit := range []struct {
		value   *time.Duration
		maximum time.Duration
	}{
		{&o.AttemptTimeout, 15 * time.Second}, {&o.HandshakeTimeout, 5 * time.Second},
		{&o.WriteTimeout, 10 * time.Second}, {&o.FrameTimeout, 24 * time.Hour}, {&o.RecordTimeout, 24 * time.Hour},
		{&o.BindingCheckTimeout, time.Second},
	} {
		if *limit.value == 0 {
			*limit.value = limit.maximum
		}
		if *limit.value < 0 || *limit.value > limit.maximum {
			return Options{}, ErrOptions
		}
	}
	if o.BindingCheckInterval == 0 {
		o.BindingCheckInterval = time.Second
	}
	if o.BindingCheckInterval < 0 || o.BindingCheckInterval > 15*time.Second {
		return Options{}, ErrOptions
	}
	if o.BindingFreshness < 0 || o.BindingFreshness > 30*time.Second {
		return Options{}, ErrOptions
	}
	if o.BindingCloseTimeout < 0 || o.BindingCloseTimeout > time.Second ||
		o.BindingCloseTimeout != 0 && (o.EnableTerminalReceipts || o.BindingCheckTimeout > o.BindingCheckInterval) {
		return Options{}, ErrOptions
	}
	if o.Lifetime == 0 {
		o.Lifetime = 24 * time.Hour
	}
	if o.Lifetime < 0 || o.Lifetime > 24*time.Hour {
		return Options{}, ErrOptions
	}
	if o.MaxPending == 0 {
		o.MaxPending = 32
	}
	if o.MaxPending < 1 || o.MaxPending > 1024 {
		return Options{}, ErrOptions
	}
	return o, nil
}

func setup(ctx context.Context, opts Options) (Options, *securechannel.Clock, time.Duration, time.Duration, error) {
	o, err := opts.Normalize()
	if err != nil {
		return Options{}, nil, 0, 0, err
	}
	b := o.Budget
	if b == nil {
		b, err = NewEstablishmentBudget(nil, o.AttemptTimeout)
	}
	if err != nil {
		return Options{}, nil, 0, 0, err
	}
	clock, attempt, phase, err := b.claim(o)
	if err == nil {
		err = elapsedError(ctx, clock, phase)
	}
	if err != nil {
		return Options{}, nil, 0, 0, err
	}
	o.Budget = b
	return o, clock, attempt, phase, nil
}

// Client performs M1/M2 and takes ownership of carrier, including on failure.
func Client(ctx context.Context, carrier MessageIO, cfg securechannel.ClientConfig, opts Options) (*Transport, error) {
	// Rust reference: Send M1 and read bounded M2 under the channel phase of the original attempt.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2129-L2146
	o, clock, attempt, phase, err := setup(ctx, opts)
	if err != nil {
		carrier.Close()
		return nil, err
	}
	ctx, cancel := elapsedContext(ctx, clock, phase)
	defer cancel()
	rawCtx := establishmentRawContext(ctx, clock, phase)
	i, first, err := securechannel.BeginWithClock(cfg, clock)
	if err != nil {
		carrier.Close()
		return nil, err
	}
	defer i.Close()
	defer clear(first)
	if err = elapsedError(ctx, clock, phase); err == nil {
		err = carrier.WriteMessage(rawCtx, first)
	}
	if err == nil {
		err = elapsedError(ctx, clock, phase)
	}
	if err != nil {
		carrier.Close()
		return nil, publicError(ctx, err)
	}
	var reply [securechannel.HandshakeSize]byte
	m, err := carrier.ReadMessage(rawCtx, reply[:0])
	if err == nil {
		err = elapsedError(ctx, clock, phase)
	}
	if err != nil {
		carrier.Close()
		return nil, publicError(ctx, err)
	}
	ch, err := i.Finish(m)
	clear(reply[:])
	if err != nil {
		carrier.Close()
		return nil, err
	}
	if err = elapsedError(ctx, clock, phase); err != nil {
		ch.Close()
		carrier.Close()
		return nil, err
	}
	t := newTransport(carrier, ch, nil, o)
	t.establish(attempt, phase, false)
	if err := t.checkTime(); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

// Server performs M1/M2. Identity remains unconfirmed until Decrypt succeeds.
func Server(ctx context.Context, carrier MessageIO, cfg securechannel.ServerConfig, opts Options) (*Transport, error) {
	// Rust reference: Completing M2 does not confirm the initiator; the responder still waits for protected Hello.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2471-L2505
	o, clock, attempt, phase, err := setup(ctx, opts)
	if err != nil {
		carrier.Close()
		return nil, err
	}
	if cfg.Validate() != nil {
		carrier.Close()
		return nil, securechannel.ErrConfig
	}
	ctx, cancel := elapsedContext(ctx, clock, phase)
	defer cancel()
	rawCtx := establishmentRawContext(ctx, clock, phase)
	// Rust reference: Bound the first carrier read by the maximum handshake wrapper, before key lookup.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2395-L2405
	var first [securechannel.MaxContext + securechannel.HandshakeSize]byte
	m, err := carrier.ReadMessage(rawCtx, first[:0])
	if err == nil {
		err = elapsedError(ctx, clock, phase)
	}
	if err != nil {
		carrier.Close()
		return nil, publicError(ctx, err)
	}
	ch, reply, err := securechannel.RespondWithClock(ctx, cfg, m, clock)
	clear(first[:])
	if err != nil {
		carrier.Close()
		if err == securechannel.ErrPolicyPanic {
			return nil, policyPanicError()
		}
		return nil, err
	}
	defer clear(reply)
	if err = elapsedError(ctx, clock, phase); err == nil {
		err = carrier.WriteMessage(rawCtx, reply)
	}
	if err == nil {
		err = elapsedError(ctx, clock, phase)
	}
	if err != nil {
		ch.Close()
		carrier.Close()
		return nil, publicError(ctx, err)
	}
	if err = elapsedError(ctx, clock, phase); err != nil {
		ch.Close()
		carrier.Close()
		return nil, err
	}
	// Lifecycle rechecks need public routing and Lookup, not the static secret.
	cfg.StaticKey = securechannel.StaticKey{}
	t := newTransport(carrier, ch, &cfg, o)
	t.establish(attempt, phase, true)
	if err := t.checkTime(); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

func establishmentRawContext(ctx context.Context, clock *securechannel.Clock, until time.Duration) context.Context {
	constraints := elapsedctx.Capture(ctx)
	return context.WithValue(ctx, rawIOKey{}, &rawIOGate{check: func() error {
		if constraints.Remaining() == 0 {
			return context.DeadlineExceeded
		}
		return elapsedError(ctx, clock, until)
	}})
}

// Transport owns its cipher and bounded reusable record scratch. Returned
// frames are owned by the caller. Do not copy a Transport after construction.
type Transport struct {
	io      MessageIO
	channel *securechannel.Channel
	server  *securechannel.ServerConfig
	opts    Options

	mu                                                sync.Mutex // permits one nonblocking attempt, never a readiness wait
	closed                                            bool
	localStop                                         bool
	suspended                                         bool
	terminal                                          error
	grace                                             *graceful.Budget
	graceEnding                                       bool
	attemptDeadline, helloDeadline, readinessDeadline time.Duration
	establishing, helloPending, responder             bool
	readinessStarted                                  bool
	lastRecordAt                                      time.Duration
	ops                                               sync.WaitGroup
	confirmed                                         sync.Once
	confirm                                           chan struct{}
	peerGate                                          chan struct{}
	peerRequired, peerAuthorized                      bool
	bindingUntil                                      time.Duration
	bindingStarted, bindingReadUntil                  time.Duration
	identity                                          securechannel.VerifiedIdentity
	peer                                              securechannel.Peer
	identitySet                                       bool
	terminalPermit                                    *syntra.TerminalPermit
	terminalWake                                      chan time.Duration
	terminalSupported                                 bool // immutable carrier capability

	ctx             context.Context
	cancel          context.CancelFunc
	cancelServe     context.CancelFunc // one responder lifetime, guarded by mu
	done            chan struct{}
	carrierStopped  chan struct{}
	stopped         chan struct{}
	lifetimeTimer   *time.Timer
	lifetimeStopped chan struct{}
	clockStopped    chan struct{}

	sendGate, recvGate              chan struct{}
	sendAdmission, recvAdmission    chan struct{}
	sendPlain, sendCipher           []byte
	recvPlain, recvCipher           []byte
	decoder                         frameDecoder
	frames                          []receivedFrame
	frameDeadline, deliveryDeadline time.Duration
}

// receivedFrame keeps one owned envelope and its immutable assembly-batch origin.
type receivedFrame struct {
	raw     []byte
	receipt syntra.FrameReceipt
}

// frameDecoder permits per-owner assembly instrumentation without shared hooks.
type frameDecoder interface {
	// Push completes zero or more owned frames from authenticated plaintext.
	Push([]byte) ([][]byte, error)
	// IsPartial reports a retained incomplete envelope.
	IsPartial() bool
	// Close erases retained assembly state after receive owners join.
	Close()
}

var _ syntra.Transport = (*Transport)(nil)
var _ syntra.ChannelIdentityProvider = (*Transport)(nil)

// newTransport creates the sole record/nonce owner and starts bounded supervision.
func newTransport(carrier MessageIO, ch *securechannel.Channel, cfg *securechannel.ServerConfig, o Options) *Transport {
	ctx, cancel := context.WithCancel(context.Background())
	t := &Transport{io: carrier, channel: ch, server: cfg, opts: o, ctx: ctx, cancel: cancel,
		decoder:      &securechannel.FrameDecoder{},
		terminalWake: make(chan time.Duration, 1),
		peerGate:     make(chan struct{}, 1), peerRequired: cfg != nil,
		done: make(chan struct{}), carrierStopped: make(chan struct{}), stopped: make(chan struct{}), lifetimeStopped: make(chan struct{}), clockStopped: make(chan struct{}), confirm: make(chan struct{}),
		sendGate: make(chan struct{}, 1), recvGate: make(chan struct{}, 1),
		sendAdmission: make(chan struct{}, o.MaxPending), recvAdmission: make(chan struct{}, o.MaxPending),
		sendPlain: make([]byte, securechannel.MaxPlaintext), sendCipher: make([]byte, securechannel.MaxCiphertext),
		recvCipher: make([]byte, securechannel.MaxCiphertext), recvPlain: make([]byte, securechannel.MaxPlaintext)}
	if cfg != nil && o.EnableTerminalReceipts {
		if supported, ok := carrier.(interface {
			SupportsTerminalReceipt() bool
			SupportsRawIOGate() bool
		}); ok {
			t.terminalSupported = supported.SupportsTerminalReceipt() && supported.SupportsRawIOGate()
		}
	}
	// Independent of Lookup: even a bounded but slow lifecycle check must not
	// postpone the absolute channel lifetime or leave an idle carrier open.
	t.lifetimeTimer = time.AfterFunc(max(0, o.Lifetime-ch.Age()), func() { t.abort(context.DeadlineExceeded); close(t.lifetimeStopped) })
	t.lastRecordAt = ch.Age()
	go t.monitorClock()
	go t.supervise()
	return t
}

func (t *Transport) monitorClock() {
	defer close(t.clockStopped)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-tick.C:
			if err := t.checkTime(); err != nil {
				t.abort(err)
				return
			}
		}
	}
}

func (t *Transport) abort(cause ...error) {
	var err error
	if len(cause) != 0 {
		err = cause[0]
	}
	t.retire(err, false)
}

// retire stops admission and carrier I/O, retiring terminal crypto before joining
// admitted operations; scratch remains owned until those operations exit.
func (t *Transport) retire(err error, local bool) {
	// Rust reference: One direction's failure retires the channel and stops both owned directions; Go uses carrier Close to interrupt blocking I/O.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2006-L2024
	if err != nil {
		err = publicError(context.Background(), err)
	}
	t.mu.Lock()
	t.localStop = t.localStop || local
	// A source failure can finish after the local fence closes admission. Keep
	// it even then; only errors induced by interrupting I/O are clean shutdown.
	localError := !specificFailure(err) && (localStopError(err) || t.suspended && errors.Is(err, context.DeadlineExceeded))
	if err != nil && (t.terminal == nil || !specificFailure(t.terminal) && specificFailure(err)) && (!t.localStop || !localError) {
		t.terminal = err
	}
	if t.closed {
		t.mu.Unlock()
		return
	}
	permit := t.terminalPermit
	if permit != nil {
		permit.Fail(err)
	}
	t.closed = true
	t.grace = nil
	close(t.done)
	t.cancel()
	cancelServe := t.cancelServe
	t.cancelServe = nil
	t.mu.Unlock()
	if cancelServe != nil {
		cancelServe()
	}
	// A terminal operation can outlive close. Retire cipher state now rather
	// than waiting for its authority callback; scratch remains owned until join.
	if permit != nil {
		t.channel.Close()
	}
	go func() {
		defer close(t.carrierStopped)
		_ = t.io.Close()
	}()
}

func localStopError(err error) bool {
	if specificFailure(err) {
		return false
	}
	var rpc *syntra.RpcError
	if errors.As(err, &rpc) {
		return rpc.Code == syntra.ErrorCodeCancelled || rpc.Code == syntra.ErrorCodeUnavailable
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, ErrClosed) ||
		errors.Is(err, ErrIO) || errors.Is(err, securechannel.ErrClosed)
}

// Specific failures outrank generic loss, but never replace one another. Check
// security sentinels before cancellation: a joined error may carry both.
func specificFailure(err error) bool {
	if err == nil {
		return false
	}
	for _, known := range []error{securechannel.ErrAuth, securechannel.ErrRecord, securechannel.ErrLimit, securechannel.ErrConfig, ErrProtocol, ErrOptions} {
		if errors.Is(err, known) {
			return true
		}
	}
	var rpc *syntra.RpcError
	if errors.As(err, &rpc) {
		return rpc.Code != syntra.ErrorCodeCancelled && rpc.Code != syntra.ErrorCodeUnavailable && rpc.Code != syntra.ErrorCodeDeadlineExceeded
	}
	return !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) &&
		!errors.Is(err, ErrClosed) && !errors.Is(err, ErrIO) && !errors.Is(err, securechannel.ErrClosed)
}

// LocalStopError identifies interruption errors after this owner's stop fence.
func (t *Transport) LocalStopError(err error) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.localStop && !specificFailure(err) && (localStopError(err) || t.suspended && errors.Is(err, context.DeadlineExceeded))
}

// Stop installs the local admission fence and interrupts I/O without joining.
func (t *Transport) Stop() {
	t.retire(nil, true)
}

// TerminalError exposes the failure before carrier cleanup has joined. The first
// specific failure supersedes generic loss and stays sticky. Local closure is clean.
func (t *Transport) TerminalError() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.terminal
}

// ServingContext binds one responder's serving lifetime to parent and transport
// retirement. Retirement cancels it before carrier cleanup, independently of
// the receive pump. Calling it on a retired or already bound transport returns
// a canceled context.
func (t *Transport) ServingContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || !t.responder || t.cancelServe != nil {
		cancel()
	} else {
		t.cancelServe = cancel
	}
	return ctx, cancel
}

// CarrierAvailable reports whether the transport has retired, regardless of
// terminal receipt reservation.
func (t *Transport) CarrierAvailable() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.closed
}

// OrdinaryWorkAllowed is the synchronous admission fence for ordinary
// callbacks. It does not authorize a method or permit terminal operations.
func (t *Transport) OrdinaryWorkAllowed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.closed && t.terminalPermit == nil && !t.bindingExpiredLocked()
}

func (t *Transport) bindingExpiredLocked() bool {
	if t.bindingUntil == 0 && t.bindingReadUntil == 0 {
		return false
	}
	return t.bindingExpiredAt(t.channel.Age())
}

func (t *Transport) bindingExpiredAt(now time.Duration) bool {
	return t.bindingUntil != 0 && now >= t.bindingUntil || t.bindingReadUntil != 0 && now >= t.bindingReadUntil
}

func (t *Transport) cachedPeerChecks() bool {
	return t.opts.BindingCloseTimeout != 0 || t.terminalSupported
}

func (t *Transport) bindingLifetime() time.Duration {
	if t.opts.BindingCloseTimeout != 0 {
		return t.opts.BindingCheckInterval + t.opts.BindingCheckTimeout + t.opts.BindingCloseTimeout
	}
	if t.opts.BindingFreshness == 0 && t.terminalSupported {
		return t.opts.BindingCheckTimeout
	}
	return t.opts.BindingFreshness
}

func (t *Transport) idleCheckInterval() time.Duration {
	if t.terminalSupported {
		return min(t.opts.BindingCheckInterval, t.bindingLifetime()/2)
	}
	return t.opts.BindingCheckInterval
}

func (t *Transport) refreshDue() bool {
	if !t.cachedPeerChecks() {
		return true
	}
	t.mu.Lock()
	p, started, establishing := t.terminalPermit, t.bindingStarted, t.establishing
	returning := t.peer.Context.Mode == securechannel.Returning
	t.mu.Unlock()
	if establishing || !returning {
		return false // explicit observations bracket application readiness
	}
	if p != nil {
		select {
		case <-p.Written():
			return false
		default:
		}
		return t.channel.Age() >= p.NextObservation()
	}
	return t.channel.Age()-started >= t.idleCheckInterval()
}

// Suspend fences I/O immediately when elapsed-clock continuity is lost.
func (t *Transport) Suspend() {
	// Rust reference: Suspension fences carrier I/O; Go invalidates its elapsed clock and retires the transport without joining here.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/connection.rs#L793-L827
	t.mu.Lock()
	if t.terminalPermit != nil {
		t.terminalPermit.Fail(context.DeadlineExceeded)
	}
	t.localStop, t.suspended = true, true
	t.mu.Unlock()
	t.channel.Clock().Invalidate()
	t.Stop()
}

// Close first shuts the carrier, then joins operations and the lifecycle task
// before erasing scratch and releasing cipher states. Carriers and host Lookup
// implementations must honor their cancellation contract.
func (t *Transport) Close() error { t.Stop(); <-t.stopped; return nil }

// Stopped closes after carrier cleanup, operations, and lifecycle tasks join.
func (t *Transport) Stopped() <-chan struct{} { return t.stopped }

// CloseContext stops admission and I/O, then waits within the caller's budget.
// A timeout retains the join owner; a later Close still waits for full cleanup.
func (t *Transport) CloseContext(ctx context.Context) error {
	t.Stop()
	select {
	case <-t.stopped:
		return nil
	default:
	}
	select {
	case <-t.stopped:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// supervise checks idle authority and joins all owners before clearing scratch.
func (t *Transport) supervise() {
	// Rust reference: Refresh binding independently of carrier traffic, measuring cadence from observation start.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1929-L1951
	defer close(t.stopped)
	defer func() {
		if !t.lifetimeTimer.Stop() {
			<-t.lifetimeStopped
		}
	}()
	interval := t.opts.BindingCheckInterval
	if t.cachedPeerChecks() {
		// Poll only the elapsed clock; never poll the policy store until due.
		interval = min(interval, 10*time.Millisecond)
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	confirm := t.confirm
	active := false
	for {
		select {
		case <-t.done:
			<-t.carrierStopped
			<-t.clockStopped
			t.ops.Wait()
			t.channel.Close()
			clear(t.sendPlain)
			clear(t.sendCipher)
			clear(t.recvPlain)
			clear(t.recvCipher)
			t.sendPlain, t.sendCipher, t.recvPlain, t.recvCipher = nil, nil, nil, nil
			t.decoder.Close()
			for _, frame := range t.frames {
				clear(frame.raw)
			}
			t.frames = nil
			t.server = nil
			t.mu.Lock()
			t.identity, t.peer, t.identitySet = securechannel.VerifiedIdentity{}, securechannel.Peer{}, false
			t.mu.Unlock()
			return
		case <-confirm:
			confirm = nil
			active = t.server != nil
		case terminalInterval := <-t.terminalWake:
			tick.Reset(max(time.Nanosecond, min(interval, terminalInterval)))
		case <-tick.C:
			if active && t.refreshDue() {
				if err := t.checkPeer(t.ctx, t.operationDeadline(securechannel.MaxAge), false); err != nil {
					t.abort(err)
				}
			}
		}
	}
}

// VerifiedIdentity includes the authenticated handshake hash for application
// channel binding. Only a confirmed, authorized responder below both record
// limits can issue it. Previously admitted frames use cached binding evidence.
func (t *Transport) VerifiedIdentity() (securechannel.VerifiedIdentity, bool) {
	if !t.peerReady() {
		return securechannel.VerifiedIdentity{}, false
	}
	if err := t.checkTime(); err != nil {
		t.abort(err)
		return securechannel.VerifiedIdentity{}, false
	}
	select {
	case <-t.done:
		return securechannel.VerifiedIdentity{}, false
	default:
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || !t.identitySet {
		return securechannel.VerifiedIdentity{}, false
	}
	return t.channel.VerifiedIdentity()
}

func (t *Transport) rememberIdentity() {
	t.mu.Lock()
	set := t.identitySet
	t.mu.Unlock()
	if set {
		return
	}
	id, ok := t.channel.VerifiedIdentity()
	if !ok {
		return
	}
	peer, ok := t.channel.Peer()
	if !ok {
		return
	}
	t.mu.Lock()
	t.identity, t.peer, t.identitySet = id, peer, true
	t.mu.Unlock()
}

func (t *Transport) peerReady() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.peerRequired || t.peerAuthorized
}

// Serialize callbacks across delivery, writes and idle supervision. The first
// check belongs to Recv, before it exposes the complete initial frame.
func (t *Transport) checkPeer(parent context.Context, until time.Duration, initial bool) (err error) {
	// Rust reference: Bound authority reads by existing freshness and never let a late success revive an expired binding.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L733-L771
	if !t.peerRequired {
		return nil
	}
	t.mu.Lock()
	permit := t.terminalPermit
	t.mu.Unlock()
	if permit != nil {
		return t.refreshTerminal(parent, until, permit, false)
	}
	until = min(until, t.operationDeadline(t.opts.BindingCheckTimeout))
	ctx, cancel := elapsedContext(parent, t.channel.Clock(), until)
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	defer cancel()
	select {
	case t.peerGate <- struct{}{}:
		defer func() {
			if err != nil {
				t.abort(err)
			}
			t.mu.Lock()
			t.bindingReadUntil = 0
			t.mu.Unlock()
			<-t.peerGate
		}()
	case <-ctx.Done():
		return publicError(ctx, ctx.Err())
	}
	if err := t.checkOperation(ctx, until); err != nil {
		return err
	}
	if !initial && !t.peerReady() {
		return securechannel.ErrAuth
	}
	t.mu.Lock()
	id, ok, permit, previousUntil := t.identity, t.identitySet, t.terminalPermit, t.bindingUntil
	t.mu.Unlock()
	if !ok {
		return securechannel.ErrAuth
	}
	if permit != nil {
		// Reservation won while this active-phase refresh was queued. Its
		// explicit typed read owns the new phase.
		return nil
	}
	var freshUntil time.Duration
	start := t.channel.Age()
	cached := t.cachedPeerChecks()
	if lifetime := t.bindingLifetime(); lifetime != 0 && (!cached || id.Context().Mode == securechannel.Returning) {
		freshUntil = start + lifetime
		readUntil := freshUntil
		if previousUntil != 0 {
			readUntil = min(readUntil, previousUntil-t.opts.BindingCloseTimeout)
		}
		if start >= readUntil {
			return securechannel.ErrAuth
		}
		if readUntil < until {
			var stopRead context.CancelFunc
			ctx, stopRead = elapsedContext(ctx, t.channel.Clock(), readUntil)
			defer stopRead()
			until = readUntil
		}
		if err := t.checkOperation(ctx, until); err != nil {
			return err
		}
	}
	if cached && id.Context().Mode == securechannel.Returning {
		t.mu.Lock()
		if t.closed || t.terminalPermit != nil {
			t.mu.Unlock()
			return nil
		}
		t.bindingReadUntil = until
		t.mu.Unlock()
	}
	err = t.server.CheckIdentity(ctx, id)
	if err == securechannel.ErrPolicyPanic {
		// Rust reference: Retain the local runtime cause before closing and
		// joining both carrier directions, even when the watchdog owns the check.
		// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1954-L2028
		return policyPanicError()
	}
	if freshUntil != 0 {
		now := t.channel.Age()
		if now < securechannel.MaxAge && (now >= freshUntil || previousUntil != 0 && now >= previousUntil) {
			return securechannel.ErrAuth
		}
	}
	if timeErr := t.checkOperation(ctx, until); timeErr != nil {
		return timeErr
	}
	if err != nil {
		return securechannel.ErrAuth
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return ErrClosed
	}
	if freshUntil != 0 && t.terminalPermit == nil {
		now := t.channel.Age()
		if now >= securechannel.MaxAge {
			t.mu.Unlock()
			return context.DeadlineExceeded
		}
		if now >= freshUntil || previousUntil != 0 && now >= previousUntil {
			t.mu.Unlock()
			return securechannel.ErrAuth
		}
		t.bindingUntil = freshUntil
		t.bindingStarted = start
	}
	t.peerAuthorized = true
	t.mu.Unlock()
	return nil
}

func policyPanicError() error {
	return syntra.NewRpcError(syntra.ErrorCodeInternal, "ordered: channel policy failed")
}

// checkPeerForIO initializes binding evidence once. Hot-path reads and writes
// consume cached evidence; only the watchdog and terminal phase gates renew it.
func (t *Transport) checkPeerForIO(ctx context.Context, until time.Duration, initial bool) error {
	// Rust reference: Cached hot-path checks cannot renew authority; establishment and watchdog reads can.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L692-L721
	if t.cachedPeerChecks() && t.peerReady() {
		return nil // the caller's local checkOperation enforces the cached cutoff
	}
	return t.checkPeer(ctx, until, initial)
}

func (t *Transport) ChannelIdentity() (syntra.ChannelIdentity, bool) {
	if !t.peerReady() {
		return syntra.ChannelIdentity{}, false
	}
	if err := t.checkTime(); err != nil {
		t.abort(err)
		return syntra.ChannelIdentity{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || !t.identitySet {
		return syntra.ChannelIdentity{}, false
	}
	p := t.peer
	c := p.Context
	return syntra.ChannelIdentity{Mode: c.Mode.String(), Carrier: c.Carrier.String(), Scope: c.Scope, Handle: c.Handle, Epoch: c.Epoch, Principal: p.Principal}, true
}

func (t *Transport) acquire(ctx context.Context, admission, gate chan struct{}) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, publicError(ctx, err)
	}
	select {
	case <-t.done:
		return nil, ErrClosed
	default:
	}
	// Reserve a bounded slot before the brief lifecycle mutex: even callers
	// racing admission cannot form an unbounded mutex wait queue.
	select {
	case admission <- struct{}{}:
	default:
		return nil, ErrBusy
	}
	t.mu.Lock()
	if t.closed || t.graceEnding && admission == t.sendAdmission {
		t.mu.Unlock()
		<-admission
		return nil, ErrClosed
	}
	t.ops.Add(1)
	t.mu.Unlock()
	releaseAdmission := func() { <-admission; t.ops.Done() }
	select {
	case gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-gate
			releaseAdmission()
			return nil, publicError(ctx, err)
		}
		select {
		case <-t.done:
			<-gate
			releaseAdmission()
			return nil, ErrClosed
		default:
		}
		return func() { <-gate; releaseAdmission() }, nil
	case <-ctx.Done():
		releaseAdmission()
		return nil, publicError(ctx, ctx.Err())
	case <-t.done:
		releaseAdmission()
		return nil, ErrClosed
	}
}

func publicError(ctx context.Context, err error) error {
	for _, known := range []error{securechannel.ErrAuth, securechannel.ErrRecord, securechannel.ErrLimit, securechannel.ErrConfig, ErrProtocol, ErrOptions, ErrClosed} {
		if errors.Is(err, known) {
			return known
		}
	}
	var rpc *syntra.RpcError
	if errors.As(err, &rpc) {
		return syntra.NewRpcError(rpc.Code, "ordered: carrier failed")
	}
	if err := ctx.Err(); err != nil {
		if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			return context.DeadlineExceeded
		}
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	return ErrIO
}

// Send holds the writer for the entire envelope, including all its records.
// Any error after encryption is terminal: that nonce can never be reused.
func (t *Transport) Send(ctx context.Context, frame []byte) error {
	return t.send(ctx, frame, nil)
}

// SendPrepared prepares one initiator frame under the sole send owner, after
// admission and before encryption. A nil result suppresses that frame. An
// embedding wrapper must still enforce its own Send policy.
func (t *Transport) SendPrepared(ctx context.Context, owner syntra.Transport, prepare func() []byte) (bool, error) {
	if owner != t {
		return false, nil
	}
	if prepare == nil {
		return true, ErrOptions
	}
	return true, t.send(ctx, nil, prepare)
}

func (t *Transport) send(ctx context.Context, frame []byte, prepare func() []byte) error {
	// Rust reference: Prepare at writer handoff, then keep the whole frame's ordered record sequence under one write cutoff.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1876-L1913
	if prepare == nil && (len(frame) == 0 || len(frame) > MaxFrame) {
		t.abort(ErrProtocol)
		return ErrProtocol
	}
	until := t.operationDeadline(t.opts.WriteTimeout)
	ctx, cancel := elapsedContext(ctx, t.channel.Clock(), until)
	defer cancel()
	release, err := t.acquire(ctx, t.sendAdmission, t.sendGate)
	if err != nil {
		return err
	}
	defer release()
	t.mu.Lock()
	terminal := t.terminalPermit != nil
	ending := t.graceEnding
	ready := t.establishing && t.responder && !t.helloPending
	binding := t.cachedPeerChecks() && t.peer.Context.Mode == securechannel.Returning
	t.mu.Unlock()
	if ending {
		return ErrClosed
	}
	if err := t.checkOperation(ctx, until); err != nil {
		t.abort(err)
		return err
	}
	if terminal {
		// This unit has not taken its first nonce; a valid reservation
		// discards it without poisoning the whole-frame barrier.
		return nil
	}
	if ready && binding {
		// Rust reference: Refresh authority just before writing Ready, inside the core deadline.
		// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2625-L2646
		if err := t.checkPeer(ctx, until, false); err != nil {
			t.abort(err)
			return err
		}
	}
	if binding {
		// rc.12 gives the whole frame one immutable authorization write
		// budget, even when the independent watchdog renews cached evidence.
		until = min(until, t.operationDeadline(t.idleCheckInterval()))
		var stopWrite context.CancelFunc
		ctx, stopWrite = elapsedContext(ctx, t.channel.Clock(), until)
		defer stopWrite()
	}
	rawCtx := t.rawWriteContext(ctx, until, nil, nil)
	// Rust reference: Place the u32 big-endian envelope length before the first plaintext chunk; Go fills reusable record scratch.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1704-L1716
	var prefix [4]byte
	for offset := 0; offset < 4+len(frame); {
		if err := t.checkPeerForIO(ctx, until, false); err != nil {
			t.abort(err)
			return err
		}
		if err := t.checkOperation(ctx, until); err != nil {
			t.abort(err)
			return err
		}
		if offset == 0 {
			if prepare != nil {
				frame = prepare()
				if frame == nil {
					return nil
				}
				if len(frame) == 0 || len(frame) > MaxFrame {
					t.abort(ErrProtocol)
					return ErrProtocol
				}
				if err := t.checkOperation(ctx, until); err != nil {
					t.abort(err)
					return err
				}
			}
			binary.BigEndian.PutUint32(prefix[:], uint32(len(frame)))
		}
		n := min(len(t.sendPlain), 4+len(frame)-offset)
		p := t.sendPlain[:n]
		copied := 0
		if offset < 4 {
			copied = copy(p, prefix[offset:])
		}
		copy(p[copied:], frame[max(0, offset-4):])
		var record []byte
		var encErr error
		if offset == 0 && t.terminalSupported {
			// First nonce consumption and terminal reservation have one
			// whole-frame boundary; subsequent fragments already belong to it.
			t.mu.Lock()
			if t.terminalPermit != nil || t.closed {
				closed := t.closed
				t.mu.Unlock()
				clear(p)
				if closed {
					return ErrClosed
				}
				if err := t.checkOperation(ctx, until); err != nil {
					t.abort(err)
					return err
				}
				return nil
			}
			if t.bindingExpiredLocked() {
				t.mu.Unlock()
				clear(p)
				t.abort(securechannel.ErrAuth)
				return securechannel.ErrAuth
			}
			record, encErr = t.channel.Encrypt(t.sendCipher[:0], p)
			t.mu.Unlock()
		} else {
			record, encErr = t.channel.Encrypt(t.sendCipher[:0], p)
		}
		clear(p)
		if encErr != nil {
			return t.cipherFailure(encErr)
		}
		if err := t.checkOperation(ctx, until); err != nil {
			t.abort(err)
			return err
		}
		if err = t.io.WriteMessage(rawCtx, record); err != nil {
			out := publicError(ctx, err)
			t.abort(out)
			return out
		}
		if err = t.checkOperation(ctx, until); err != nil {
			t.abort(err)
			return err
		}
		offset += n
	}
	t.helloComplete(true)
	return nil
}

// Ping invokes an optional carrier control ping. It shares bounded writer
// admission with Send, and requires a concurrent Recv to process pong replies.
func (t *Transport) Ping(ctx context.Context) error {
	t.mu.Lock()
	terminal := t.terminalPermit != nil || t.grace != nil
	t.mu.Unlock()
	if terminal {
		return ErrClosed
	}
	p, ok := t.io.(interface{ Ping(context.Context) error })
	if !ok {
		return ErrOptions
	}
	until := t.operationDeadline(t.opts.WriteTimeout)
	ctx, cancel := elapsedContext(ctx, t.channel.Clock(), until)
	defer cancel()
	release, err := t.acquire(ctx, t.sendAdmission, t.sendGate)
	if err != nil {
		return err
	}
	defer release()
	t.mu.Lock()
	terminal = t.terminalPermit != nil || t.grace != nil
	t.mu.Unlock()
	if terminal {
		return ErrClosed
	}
	if err := t.checkOperation(ctx, until); err != nil {
		t.abort(err)
		return err
	}
	if err = p.Ping(ctx); err != nil {
		out := publicError(ctx, err)
		t.abort(out)
		return out
	}
	if err := t.checkOperation(ctx, until); err != nil {
		t.abort(err)
		return err
	}
	return nil
}

// Recv reassembles the authenticated byte stream without parsing root Frames.
// The absolute frame clock begins with its first authenticated prefix byte,
// including when that byte was buffered alongside a preceding frame.
func (t *Transport) Recv(ctx context.Context) ([]byte, error) {
	frame, _, err := t.RecvWithReceipt(ctx)
	return frame, err
}

// RecvWithReceipt atomically removes an owned frame and the timing captured
// BEFORE its completing decoder push, including time spent in peer authorization.
// Concurrent receivers share the same bounded admission and serialized queue.
// It also publishes that exact pair to the current SDK receive context.
func (t *Transport) RecvWithReceipt(ctx context.Context) ([]byte, syntra.FrameReceipt, error) {
	release, err := t.acquire(ctx, t.recvAdmission, t.recvGate)
	if err != nil {
		return nil, syntra.FrameReceipt{}, err
	}
	defer release()
	for {
		// Rust reference: Deliver the complete Ready batch before publishing readiness; Go exposes it via its buffered-only receive path.
		// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2183-L2204
		if len(t.frames) == 0 && readybatch.BufferedOnly(ctx) {
			return nil, syntra.FrameReceipt{}, readybatch.Empty
		}
		until := t.operationDeadline(t.opts.RecordTimeout)
		if t.frameDeadline != 0 {
			until = min(until, t.frameDeadline)
		}
		if len(t.frames) != 0 {
			until = min(until, t.deliveryDeadline)
		}
		if err := t.checkOperation(ctx, until); err != nil {
			t.abort(err)
			return nil, syntra.FrameReceipt{}, err
		}
		if len(t.frames) != 0 {
			if readybatch.ClientHelloRequired(ctx) {
				first, err := syntra.UnmarshalFrame(t.frames[0].raw)
				hello := first.GetHello()
				if err != nil || hello == nil {
					// Let the session classify the first-envelope fault
					// without starting policy or idle authority checks.
					frame := t.frames[0]
					t.frames[0] = receivedFrame{}
					t.frames = t.frames[1:]
					frame.receipt.Publish(ctx, frame.raw)
					return frame.raw, frame.receipt, nil
				}
				clear(hello.GetCredential())
			}
			if err := t.checkPeerForIO(ctx, until, true); err != nil {
				t.abort(err)
				return nil, syntra.FrameReceipt{}, err
			}
			if err := t.checkOperation(ctx, until); err != nil {
				t.abort(err)
				return nil, syntra.FrameReceipt{}, err
			}
			frame := t.frames[0]
			t.frames[0] = receivedFrame{}
			t.frames = t.frames[1:]
			if !readybatch.Report(ctx, len(t.frames) != 0) {
				t.helloComplete(false)
			}
			t.confirmed.Do(func() { close(t.confirm) })
			frame.receipt.Publish(ctx, frame.raw)
			return frame.raw, frame.receipt, nil
		}
		readCtx, cancel := elapsedContext(ctx, t.channel.Clock(), until)
		ciphertext, err := t.io.ReadMessage(t.rawContext(readCtx, until), t.recvCipher[:0])
		if err == nil {
			err = t.checkOperation(readCtx, until)
		}
		if err != nil {
			out := publicError(readCtx, err)
			cancel()
			t.abort(out)
			return nil, syntra.FrameReceipt{}, out
		}
		cancel()
		plain, err := t.channel.Decrypt(t.recvPlain[:0], ciphertext)
		if err != nil {
			return nil, syntra.FrameReceipt{}, t.cipherFailure(err)
		}
		t.rememberIdentity()
		// Rust reference: Capture the completing-record time before decoder work and carry it with every envelope in that batch.
		// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1449-L1468
		receipt := syntra.CaptureFrameReceipt(t.channel.Clock())
		frames, err := t.decoder.Push(plain)
		clear(plain)
		if err != nil {
			t.abort(ErrProtocol)
			return nil, syntra.FrameReceipt{}, ErrProtocol
		}
		for _, raw := range frames {
			t.frames = append(t.frames, receivedFrame{raw: raw, receipt: receipt})
		}
		// Synchronous assembly may exhaust the OLD record/frame/Hello/Ready
		// bound. Check it before updating activity or erasing partial state.
		// Rust reference: Check the old cutoff after assembly, then start a new partial frame's clock before delivering the batch.
		// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1523-L1547
		if err := t.checkOperation(ctx, until); err != nil {
			t.abort(err)
			return nil, syntra.FrameReceipt{}, err
		}
		now := receipt.ElapsedAge()
		t.mu.Lock()
		t.lastRecordAt = now
		firstHello := t.responder && t.helloPending
		t.mu.Unlock()
		if firstHello && len(frames) != 0 && (len(frames) != 1 || t.decoder.IsPartial()) {
			// Rust reference: Classify trailing data in the Hello record as a local invalid shape; only close on the wire.
			// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2494-L2503
			err := syntra.NewRpcError(syntra.ErrorCodeInvalidArgument, "ordered: trailing data in hello record")
			t.abort(err)
			return nil, syntra.FrameReceipt{}, err
		}
		if !t.decoder.IsPartial() {
			t.frameDeadline = 0
		} else if t.frameDeadline == 0 || len(frames) != 0 {
			t.frameDeadline = now + t.opts.FrameTimeout
		}
		t.deliveryDeadline = now + t.opts.WriteTimeout
		if t.frameDeadline != 0 {
			until = min(until, t.frameDeadline)
		}
		until = min(until, t.deliveryDeadline)
		if err := t.checkOperation(ctx, until); err != nil {
			t.abort(err)
			return nil, syntra.FrameReceipt{}, err
		}
		if t.peerReady() {
			if err := t.checkPeerForIO(ctx, until, false); err != nil {
				t.abort(err)
				return nil, syntra.FrameReceipt{}, err
			}
		}
	}
}

func (t *Transport) cipherFailure(err error) error {
	err = t.channelError(err)
	t.abort(err)
	if err == ErrClosed {
		return ErrClosed
	}
	return ErrProtocol
}

// An SDK-owned cipher close is an ordinary interruption. Classify the actual
// operation result first: a genuine decrypt failure can be recorded after
// another direction has closed the owner.
func (t *Transport) channelError(err error) error {
	if err != securechannel.ErrClosed {
		return err
	}
	t.mu.Lock()
	retired := t.localStop || t.closed && t.terminalPermit != nil
	t.mu.Unlock()
	if retired {
		return ErrClosed
	}
	return ErrProtocol
}
