package tcp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/connection"
	"github.com/tinkle-org/syntra-go/internal/elapsedctx"
	"github.com/tinkle-org/syntra-go/internal/graceful"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
)

// HostConfig supplies one provisioned TCP scope and listener policy. Enable
// Bootstrap explicitly. Returning is enabled only when LookupKey is supplied.
// The host has no implicit RPC identity, admission, or authorization.
type HostConfig struct {
	Address        string
	Scope          string
	ServerKeyID    uint32
	StaticKey      securechannel.StaticKey
	AllowBootstrap bool

	MaxConnections    int                  // zero: 128; max: 100,000, including handshakes and teardown
	MaxCallbacks      int                  // zero: 64; 16..1024 per RPC-policy and independent binding-check pool
	MaxConcurrent     int                  // zero: runtime default; 16..1024 RPCs per peer
	WriterCapacity    int                  // zero: runtime default
	AttemptTimeout    time.Duration        // zero: 5s; max: 5s from accept through Ready
	AuthorizeTimeout  time.Duration        // zero: 250ms; max: 5s
	ReadTimeout       time.Duration        // zero: 250ms; 100ms..1s for binding/terminal observations
	IdleFreshness     time.Duration        // terminal idle window, also selects nonterminal refresh cadence; zero: ReadTimeout; ReadTimeout..30s
	DefaultRPCTimeout time.Duration        // zero: runtime default
	MaxRPCTimeout     time.Duration        // zero: runtime default
	OutputBudget      *syntra.OutputBudget // optional shared request/result byte reservations

	Policy HostPolicy
}

// HostPolicy is trusted application code. Callbacks can run concurrently and
// must honor their context, join their own workers before returning, and must
// not await SDK lifecycle joins. A panic fails the callback closed.
type HostPolicy struct {
	// AcceptPeer runs before reading any handshake bytes. Required.
	AcceptPeer func(context.Context, *Peer) (bool, error)
	// LookupKey resolves provisioned Returning proof material for this peer
	// before confirmation. It does not grant identity or run during live checks.
	LookupKey func(context.Context, *Peer, securechannel.Context) (securechannel.Key, error)
	// Admit verifies the explicit hello credential against confirmed channel
	// evidence and returns a nonempty principal. Required even for empty credentials.
	Admit func(context.Context, VerifiedChannel, []byte) (string, error)
	// BindingActive must establish current Returning authorization, including
	// expiry, revocation and key rotation, for this exact confirmed binding.
	// Required for Returning unless Terminal supplies the complete authority.
	BindingActive func(context.Context, VerifiedChannel) error
	// Authorize is live per-method policy. A missing callback/zero decision
	// denies. Withdraw immediately stops only this peer, even if late.
	Authorize func(context.Context, BoundPeer, string) (Admission, error)
	// Handle processes an opaque, authorized request. Return *syntra.RpcError
	// for a wire error with safe public text. Nil Handle means UNIMPLEMENTED.
	Handle func(context.Context, BoundPeer, string, []byte) ([]byte, error)
	// RequestCap optionally shortens the budget from receipt, not from the
	// time the callback runs. Selected zero expires. It is pure and runs
	// after Authorize, only for the listed exact methods. Do not mutate or
	// retain payloads passed to policy or handler callbacks.
	RequestCap    func(context.Context, BoundPeer, string, []byte) (time.Duration, bool, error)
	BudgetMethods []string
	Terminal      *TerminalPolicy
	// OnPeerClosed runs exactly once after an accepted peer's work has
	// joined, before WaitClosed/Host.Close completes. It must return promptly.
	OnPeerClosed func(*Peer)
}

// VerifiedChannel is fresh, confirmed peer evidence, not an RPC principal.
type VerifiedChannel struct {
	Peer          *Peer
	Context       securechannel.Context
	HandshakeHash [32]byte
}

// BoundPeer combines confirmed evidence with the identity selected by Admit.
type BoundPeer struct {
	Channel   VerifiedChannel
	Principal string
}

type Admission uint8

const (
	Deny Admission = iota
	Allow
	Withdraw
)

// Peer is one accepted socket generation. Its ID and numeric address are not
// identity. It can be retained by the application without manual destruction.
type Peer struct {
	id     uint64
	remote netip.AddrPort
	ctx    context.Context
	cancel context.CancelFunc
	conn   *net.TCPConn
	clock  *securechannel.Clock
	done   chan struct{}
	grace  graceful.Session

	accepted  atomic.Bool
	verified  atomic.Pointer[VerifiedChannel]
	bound     atomic.Pointer[BoundPeer]
	runtime   atomic.Pointer[syntra.Host]
	authority chan struct{}
	jobs      sync.WaitGroup
}

func (p *Peer) ID() uint64                 { return p.id }
func (p *Peer) RemoteAddr() netip.AddrPort { return p.remote }
func (p *Peer) Done() <-chan struct{}      { return p.done }

// Cancel aborts exactly this socket, including during a pending handshake. It
// does not wait for callbacks or attest whether an admitted operation committed.
func (p *Peer) Cancel() {
	p.cancel()
	_ = p.conn.Close()
}

// WaitClosed waits for joined cleanup and OnPeerClosed. A timeout is not a join.
func (p *Peer) WaitClosed(ctx context.Context) error { return waitDone(ctx, p.done) }

// Disconnect cancels this generation and waits for its joined cleanup.
// A timeout leaves the join available through WaitClosed or Disconnect.
func (p *Peer) Disconnect(ctx context.Context) error {
	p.Cancel()
	return p.WaitClosed(ctx)
}

// CloseGracefully fences new work for this generation, drains eligible output
// within the first close budget, and joins. Before Ready it aborts instead.
// WaitClosed can still join if this wait ends before cleanup.
func (p *Peer) CloseGracefully(ctx context.Context) error {
	err := p.grace.Close(ctx, p.done, p.Cancel)
	if errors.Is(err, graceful.ErrInterrupted) {
		return ErrPeerClosed
	}
	return err
}

var (
	ErrPeerClosed = ordered.ErrClosed // no usable generation, including during terminal retirement
	ErrNotifyBusy = ordered.ErrBusy   // notification admission or queue capacity unavailable
)

// TryNotify attempts to enqueue one notification for this exact active peer.
// It does not wait for I/O or retry. Success means queue admission, not receipt.
// ErrPeerClosed is permanent for a retired peer; ErrNotifyBusy is transient.
// An invalid payload returns a nonretryable validation error instead.
func (p *Peer) TryNotify(payload []byte) error {
	return p.notify(context.Background(), payload, true)
}

// Notify waits for queue admission for this exact active peer, for at most
// 120 seconds of elapsed time or until ctx or the peer ends, whichever comes
// first. Expiry returns context.DeadlineExceeded; a stopped peer returns
// ErrPeerClosed. Canceling ctx stops the wait without canceling the peer.
// Success is not receipt.
func (p *Peer) Notify(ctx context.Context, payload []byte) error {
	return p.notify(ctx, payload, false)
}

func (p *Peer) notify(ctx context.Context, payload []byte, try bool) error {
	// Rust reference: Notifications target one live generation and report queue admission, not peer receipt; Go uses the exact Peer handle.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L1381-L1429
	if err := syntra.ValidatePayloadSize(len(payload)); err != nil {
		return err
	}
	if err := syntra.ValidateFrame(syntra.NewNotificationFrame(syntra.MaxSupportedVersion, &syntra.Notification{Payload: payload})); err != nil {
		return err
	}
	runtime := p.runtime.Load()
	if runtime == nil || p.ctx.Err() != nil {
		return ErrPeerClosed
	}
	var err error
	if try {
		err = runtime.TryNotify(payload)
	} else {
		ctx, stop := p.notifyWait(ctx)
		defer stop()
		err = runtime.Notify(ctx, payload)
		if err == context.Canceled && context.Cause(ctx) == errNotifyPeerEnded {
			return ErrPeerClosed
		}
	}
	if rpc, ok := err.(*syntra.RpcError); ok && rpc != nil {
		switch rpc.Code {
		case syntra.ErrorCodeUnavailable, syntra.ErrorCodeFailedPrecondition:
			return ErrPeerClosed
		case syntra.ErrorCodeResourceExhausted:
			return ErrNotifyBusy
		}
	}
	return err
}

// Host owns a listener and all admitted work, including callbacks that ignore
// cancellation. Its Done is a joined lifecycle signal, not effect attestation.
type Host struct {
	listener      *net.TCPListener
	addr          netip.AddrPort
	cfg           HostConfig
	core          syntra.HostConfig
	security      securechannel.ServerConfig
	budgetMethods map[string]struct{}
	callbacks     chan struct{}
	bindingChecks chan struct{}
	ctx           context.Context
	cancel        context.CancelFunc
	done          chan struct{}
	err           error // written by run before closing done
	peersMu       sync.Mutex
	peers         map[*Peer]struct{}
}

// Listen validates configuration before binding. Cancel ctx (or use Stop) to
// stop admission and abort peers, then use Close to join. Never use a short-lived
// provisioning context as the listener lifetime.
func Listen(ctx context.Context, cfg HostConfig) (*Host, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h, err := prepareHost(cfg)
	if err != nil {
		return nil, err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Address)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ordered.ErrIO
	}
	if err := ctx.Err(); err != nil {
		_ = listener.Close()
		return nil, err
	}
	h.listener = listener.(*net.TCPListener)
	h.addr = h.listener.Addr().(*net.TCPAddr).AddrPort()
	h.ctx, h.cancel = context.WithCancel(ctx)
	go h.run()
	return h, nil
}

func (h *Host) Addr() netip.AddrPort  { return h.addr }
func (h *Host) Done() <-chan struct{} { return h.done }

// Peers snapshots ready, live socket generations in ID order. Each returned
// handle targets that generation only, even after the snapshot becomes stale.
func (h *Host) Peers() []*Peer {
	// Rust reference: Snapshots include only ready, live generations and are sorted by listener-local ID.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L1369-L1379
	h.peersMu.Lock()
	peers := make([]*Peer, 0, len(h.peers))
	for p := range h.peers {
		peers = append(peers, p)
	}
	h.peersMu.Unlock()
	live := peers[:0]
	for _, p := range peers {
		if runtime := p.runtime.Load(); runtime != nil && p.ctx.Err() == nil && runtime.HasReadyConnection() {
			live = append(live, p)
		}
	}
	clear(peers[len(live):])
	sort.Slice(live, func(i, j int) bool { return live[i].ID() < live[j].ID() })
	return live
}

// Stop aborts the listener and peers without waiting for application callbacks.
func (h *Host) Stop() {
	h.cancel()
	_ = h.listener.Close()
}

// Close stops then joins the listener, every peer and OnPeerClosed. A canceled
// wait retains ownership and may be retried; it never restarts admission.
func (h *Host) Close(ctx context.Context) error {
	h.Stop()
	return h.Wait(ctx)
}

// Wait joins the listener and returns its sanitized failure, if any. It does
// not stop a live listener.
func (h *Host) Wait(ctx context.Context) error {
	if err := waitDone(ctx, h.done); err != nil {
		return err
	}
	return h.err
}

func waitDone(ctx context.Context, done <-chan struct{}) error {
	select {
	case <-done:
		return nil
	default:
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Host) run() {
	// Rust reference: Take a connection slot before accepting the socket and carry it with the connection owner; Go retains its slot through callback cleanup.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/tcp.rs#L416-L435
	defer close(h.done)
	listenerClosed := make(chan struct{})
	stop := context.AfterFunc(h.ctx, func() { _ = h.listener.Close(); close(listenerClosed) })
	defer func() {
		if !stop() {
			<-listenerClosed
		}
	}()
	var peers sync.WaitGroup
	defer peers.Wait()
	defer h.Stop()
	slots := make(chan struct{}, h.cfg.MaxConnections)
	var id uint64
	for {
		// Take admission before Accept and do not release it for incomplete cleanup.
		select {
		case slots <- struct{}{}:
		case <-h.ctx.Done():
			return
		}
		conn, err := h.listener.AcceptTCP()
		if err != nil {
			if h.ctx.Err() == nil {
				h.err = ordered.ErrIO
			}
			return
		}
		clock := securechannel.NewClock()
		budget, err := ordered.NewEstablishmentBudget(clock, h.cfg.AttemptTimeout)
		id++
		if err != nil || id == 0 {
			_ = conn.Close()
			h.err = ordered.ErrIO
			return
		}
		ctx, cancel := context.WithCancel(h.ctx)
		p := &Peer{id: id, remote: conn.RemoteAddr().(*net.TCPAddr).AddrPort(), ctx: ctx, cancel: cancel,
			conn: conn, clock: clock, done: make(chan struct{}), authority: make(chan struct{}, 1)}
		h.peersMu.Lock()
		h.peers[p] = struct{}{}
		h.peersMu.Unlock()
		peers.Add(1)
		go func() {
			defer peers.Done()
			defer func() { <-slots }()
			h.serve(p, budget)
			h.peersMu.Lock()
			delete(h.peers, p)
			h.peersMu.Unlock()
		}()
	}
}

func (h *Host) serve(p *Peer, budget *ordered.EstablishmentBudget) {
	closed := make(chan struct{})
	stop := context.AfterFunc(p.ctx, func() { _ = p.conn.Close(); close(closed) })
	defer close(p.done)
	defer func() {
		p.Cancel()
		if !stop() {
			<-closed
		}
		if runtime := p.runtime.Swap(nil); runtime != nil {
			_ = runtime.Close()
			_ = runtime.Wait(context.Background())
		}
		p.jobs.Wait()
		p.bound.Store(nil)
		p.verified.Store(nil)
		// Rust reference: Notify accepted peers only after owned work has joined, before publishing completion.
		// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L1678-L1706
		if p.accepted.Load() && h.cfg.Policy.OnPeerClosed != nil {
			// Keep the admitted slot, even if notification panics or is slow.
			defer func() { _ = recover() }()
			h.cfg.Policy.OnPeerClosed(p)
		}
	}()
	attempt, cancel := budget.Context(p.ctx)
	// Rust reference: Explicit admission precedes the first record read and uses capacity separate from RPC callbacks.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L1537-L1568
	accept, err := callbackWithRelease(acceptSlots, p, attempt, func() {}, carrierWork, func(ctx context.Context) (bool, error) {
		ok, err := h.cfg.Policy.AcceptPeer(ctx, p)
		p.accepted.Store(ok && err == nil)
		return ok, err
	})
	cancel()
	if err != nil || !accept {
		return
	}
	h.serveAccepted(p, budget)
}

var (
	errCallback = errors.New("tcp: policy unavailable")
	errCapacity = syntra.NewRpcError(syntra.ErrorCodeResourceExhausted, "tcp: policy capacity unavailable")
	acceptSlots = make(chan struct{}, 64) // peer admission must not queue behind live RPC policy
	capSlots    = make(chan struct{}, 16) // pure classifiers have their own short budget
)

type callbackWork uint8

const (
	carrierWork callbackWork = iota
	ordinaryWork
	// These callbacks already have a runtime execution lease. Return only
	// after application code stops, even if delivery canceled earlier.
	handlerWork
	authorityWork
)

// callback lets a waiter retire at its cutoff without releasing the real
// callback's capacity or join ownership. Its result buffer owns late results.
func callback[T any](h *Host, p *Peer, parent context.Context, f func(context.Context) (T, error)) (zero T, err error) {
	return callbackWithRelease(h.callbacks, p, parent, func() {}, carrierWork, f)
}

func ordinaryCallback[T any](h *Host, p *Peer, parent context.Context, f func(context.Context) (T, error)) (zero T, err error) {
	return callbackWithRelease(h.callbacks, p, parent, func() {}, handlerWork, f)
}

func (p *Peer) policyTimeout(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if p.clock == nil {
		return context.WithTimeout(parent, timeout)
	}
	budget, err := ordered.NewEstablishmentBudget(p.clock, timeout)
	if err != nil {
		ctx, cancel := context.WithCancel(parent)
		cancel()
		return ctx, cancel
	}
	return budget.Context(parent)
}

func callbackWithRelease[T any](slots chan struct{}, p *Peer, parent context.Context, release func(), work callbackWork, f func(context.Context) (T, error)) (zero T, err error) {
	// Rust reference: Capacity and join ownership stay with the actual worker even if its waiter times out; Go tracks workers with a WaitGroup.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump/policy_jobs.rs#L101-L141
	if parent.Err() != nil || p.ctx.Err() != nil {
		release()
		return zero, errCallback
	}
	if slots != nil {
		select {
		case slots <- struct{}{}:
		default:
			release()
			return zero, errCapacity
		}
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	defer cancel()
	type outcome struct {
		value T
		err   error
	}
	result := make(chan outcome, 1)
	p.jobs.Add(1)
	go func() {
		defer p.jobs.Done()
		// Publish only after releasing capacity (and any per-peer policy gate)
		// so a consecutive callback cannot spuriously fail against this one.
		out := outcome{err: errCallback}
		returned := false
		defer func() {
			if !returned {
				_ = recover()
				out = outcome{err: errCallback}
			}
			if slots != nil {
				<-slots
			}
			release()
			result <- out
		}()
		if callbackAllowed(ctx, work) && p.ctx.Err() == nil {
			value, err := f(ctx)
			if err == nil {
				out.value, out.err = value, nil
			} else {
				out.err = controlledCallbackError(err)
			}
		}
		returned = true
	}()
	var out outcome
	if work == handlerWork || work == authorityWork {
		out = <-result
	} else {
		select {
		case out = <-result:
		case <-parent.Done():
			return zero, errCallback
		case <-p.ctx.Done():
			return zero, errCallback
		}
	}
	if parent.Err() == nil && p.ctx.Err() == nil && elapsedctx.Capture(parent).Remaining() > 0 {
		return out.value, out.err
	}
	return zero, errCallback
}

func callbackAllowed(ctx context.Context, work callbackWork) bool {
	if !connection.CarrierAvailable(ctx) || elapsedctx.Capture(ctx).Remaining() == 0 {
		return false
	}
	if work == ordinaryWork || work == handlerWork {
		if !connection.OrdinaryWorkAllowed(ctx) {
			return false
		}
		if budget, ok := syntra.RequestBudgetFromContext(ctx); ok && budget.Err() != nil {
			return false
		}
	}
	return ctx.Err() == nil
}

// Never let application Error/As/Unwrap methods run in the runtime's error
// path, and never turn unknown callback failures into public diagnostics.
func controlledCallbackError(err error) error {
	if rpc, ok := err.(*syntra.RpcError); ok && rpc != nil && syntra.IsValidFailure(rpc.Code) &&
		len(rpc.Message) <= syntra.MaxDiagnosticBytes && utf8.ValidString(rpc.Message) {
		return &syntra.RpcError{Code: rpc.Code, Message: rpc.Message}
	}
	return errCallback
}

func prepareHost(cfg HostConfig) (*Host, error) {
	if cfg.Address == "" || !utf8.ValidString(cfg.Address) || cfg.Policy.AcceptPeer == nil || cfg.Policy.Admit == nil {
		return nil, connectionConfig()
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = 128
	}
	if cfg.MaxCallbacks == 0 {
		cfg.MaxCallbacks = 64
	}
	if cfg.MaxConnections < 1 || cfg.MaxConnections > 100_000 || cfg.MaxCallbacks < 16 || cfg.MaxCallbacks > 1024 {
		return nil, connectionConfig()
	}
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = 250 * time.Millisecond
	}
	for _, bound := range []struct {
		set      *time.Duration
		fallback time.Duration
		min, max time.Duration
	}{
		{&cfg.AttemptTimeout, 5 * time.Second, time.Millisecond, 5 * time.Second},
		{&cfg.AuthorizeTimeout, 250 * time.Millisecond, time.Millisecond, 5 * time.Second},
		{&cfg.ReadTimeout, 250 * time.Millisecond, 100 * time.Millisecond, time.Second},
		{&cfg.IdleFreshness, cfg.ReadTimeout, 100 * time.Millisecond, 30 * time.Second},
	} {
		if *bound.set == 0 {
			*bound.set = bound.fallback
		}
		if *bound.set < bound.min || *bound.set > bound.max {
			return nil, connectionConfig()
		}
	}
	if cfg.IdleFreshness < cfg.ReadTimeout {
		return nil, connectionConfig()
	}
	if cfg.Policy.LookupKey != nil && cfg.Policy.BindingActive == nil && cfg.Policy.Terminal == nil {
		return nil, connectionConfig()
	}
	h := &Host{cfg: cfg, done: make(chan struct{}), callbacks: make(chan struct{}, cfg.MaxCallbacks),
		bindingChecks: make(chan struct{}, cfg.MaxCallbacks), peers: make(map[*Peer]struct{})}
	h.security = securechannel.ServerConfig{
		StaticKey: cfg.StaticKey, Scope: cfg.Scope, ServerKeyID: cfg.ServerKeyID,
		Carrier: securechannel.TCP, AllowBootstrap: cfg.AllowBootstrap,
	}
	h.cfg.StaticKey = securechannel.StaticKey{}
	if cfg.Policy.LookupKey != nil {
		// Used only for construction-time validation; each connection installs
		// the real callback bound to its own Peer.
		h.security.LookupKey = func(context.Context, securechannel.Context) (securechannel.Key, error) {
			return securechannel.Key{}, securechannel.ErrAuth
		}
	}
	if err := h.security.Validate(); err != nil {
		return nil, err
	}
	if len(cfg.Policy.BudgetMethods) > 256 || (len(cfg.Policy.BudgetMethods) != 0 && cfg.Policy.RequestCap == nil) {
		return nil, connectionConfig()
	}
	h.budgetMethods = make(map[string]struct{}, len(cfg.Policy.BudgetMethods))
	for _, method := range cfg.Policy.BudgetMethods {
		if _, exists := h.budgetMethods[method]; exists || !validPolicyMethod(method) {
			return nil, connectionConfig()
		}
		h.budgetMethods[method] = struct{}{}
	}
	maxRPC := cfg.MaxRPCTimeout
	if maxRPC == 0 {
		maxRPC = time.Duration(syntra.MaxRPCTimeoutMs) * time.Millisecond
	}
	if cfg.DefaultRPCTimeout == 0 {
		cfg.DefaultRPCTimeout = syntra.DefaultRPCTimeout
	}
	if maxRPC < time.Millisecond || maxRPC > 120*time.Second || cfg.DefaultRPCTimeout < time.Millisecond || cfg.DefaultRPCTimeout > maxRPC {
		return nil, connectionConfig()
	}
	h.core = syntra.HostConfig{MaxConcurrent: cfg.MaxConcurrent, WriterCapacity: cfg.WriterCapacity,
		DefaultTimeout: cfg.DefaultRPCTimeout, MaxTimeout: maxRPC, HandshakeTimeout: cfg.AttemptTimeout,
		OutputBudget: cfg.OutputBudget}
	if err := h.installTerminal(); err != nil {
		return nil, err
	}
	probe, err := syntra.OpenHost(h.core)
	if err != nil {
		return nil, err
	}
	_ = probe.Close()
	return h, nil
}

func connectionConfig() error {
	return syntra.NewRpcError(syntra.ErrorCodeInvalidArgument, "tcp: invalid host configuration")
}

func validPolicyMethod(method string) bool {
	return syntra.ValidateMethod(method) == nil
}
