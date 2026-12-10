// Session machines for Syntra v1 Go servers: transport-agnostic Client
// (initiator) and Host (responder) built on the validation and codec
// primitives in syntra.go.
//
// A Transport carries exactly one serialized Frame per Send/Recv call in
// each direction. Hosts supply transports obeying this complete-frame contract.
// LoopbackPair provides an in-memory Transport for tests and embedding.
//
// Both Client and Host delegate handshake, correlation, and timers to the core.
//
// Context deadlines and cancellation: every blocking call honors ctx.
// Call derives wire timeout_ms from the original elapsed budget and caller
// context. Explicit cancellation may send a best-effort Cancel; timeout and
// cancellation do not wait for a late result.
package syntra

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	syntrav1 "github.com/tinkle-org/syntra-go/gen/syntra/v1"
	"github.com/tinkle-org/syntra-go/internal/graceful"
	"github.com/tinkle-org/syntra-go/internal/readybatch"
)

// Transport carries serialized Syntra Frames. Each Send transmits exactly
// one Frame toward the peer; each Recv returns exactly one inbound Frame.
// Implementations MUST preserve frame boundaries and MUST NOT batch
// multiple Frames into one Send payload. The session layer validates
// sizes and contents; transports MUST still bound allocation on receive.
type Transport interface {
	// Send transmits one serialized Frame. It MUST copy frame if it
	// retains it and return promptly when ctx ends.
	Send(ctx context.Context, frame []byte) error
	// Recv returns the next inbound serialized Frame. It returns an
	// error when the transport is closed and drained or ctx ends.
	Recv(ctx context.Context) ([]byte, error)
	// Close releases the transport and interrupts pending I/O. It is idempotent.
	Close() error
}

// ownedTransport gives each running session exactly one terminal close.
type ownedTransport struct {
	Transport
	once sync.Once
	err  error
}

func (t *ownedTransport) Close() error {
	t.once.Do(func() { t.err = t.Transport.Close() })
	return t.err
}

func (t *ownedTransport) ChannelIdentity() (ChannelIdentity, bool) {
	if provider, ok := t.Transport.(ChannelIdentityProvider); ok {
		return provider.ChannelIdentity()
	}
	return ChannelIdentity{}, false
}

func (t *ownedTransport) OrdinaryWorkAllowed() bool {
	return ordinaryWorkAllowed(t.Transport)
}

func withOrdinaryWork(t Transport, try bool, admit func()) (bool, bool) {
	if owned, ok := t.(*ownedTransport); ok {
		t = owned.Transport
	}
	gate, ok := t.(interface {
		WithOrdinaryWork(bool, func()) (allowed, busy bool)
	})
	if ok {
		return gate.WithOrdinaryWork(try, admit)
	}
	if gate, ok := t.(interface{ OrdinaryWorkAllowed() bool }); ok {
		// A legacy hook makes no nonblocking or fencing guarantee.
		if try || !gate.OrdinaryWorkAllowed() {
			return false, false
		}
	}
	admit()
	return true, false
}

// Encrypted carriers can fence ordinary work before the receive pump reports
// retirement. Custom frame transports without this hook use their context.
func ordinaryWorkAllowed(t Transport) bool {
	gate, ok := t.(interface{ OrdinaryWorkAllowed() bool })
	return !ok || gate.OrdinaryWorkAllowed()
}

// loopback is an in-memory Transport. Frames cross by value (Send copies)
// so callers can reuse buffers.
type loopback struct {
	mu     *sync.Mutex // shared by both endpoints, including Send and Close
	inbox  chan []byte
	closed bool
	peer   *loopback
}

const loopbackBuffer = 64

// LoopbackPair returns two connected in-memory Transports: frames sent
// on a arrive on b and vice versa. It is the standard harness for
// lifecycle tests and for embedding a session without a socket.
func LoopbackPair() (a, b Transport) {
	mu := &sync.Mutex{}
	x := &loopback{mu: mu, inbox: make(chan []byte, loopbackBuffer)}
	y := &loopback{mu: mu, inbox: make(chan []byte, loopbackBuffer)}
	x.peer = y
	y.peer = x
	return x, y
}

// Send transmits one frame toward the peer. A closed transport reports
// Unavailable; an oversize frame is rejected before allocation.
func (l *loopback) Send(ctx context.Context, frame []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateFrameSize(len(frame)); err != nil {
		return err
	}
	cp := make([]byte, len(frame))
	copy(cp, frame)
	l.mu.Lock()
	defer l.mu.Unlock()
	peer := l.peer
	if l.closed || peer.closed {
		return NewRpcError(ErrorCodeUnavailable, "syntra: loopback peer closed")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case peer.inbox <- cp:
		return nil
	default:
		return NewRpcError(ErrorCodeResourceExhausted, "syntra: loopback peer inbox full")
	}
}

// Recv returns the next inbound frame, draining buffered frames after
// Close before reporting Unavailable.
func (l *loopback) Recv(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case f, ok := <-l.inbox:
		if !ok {
			return nil, NewRpcError(ErrorCodeUnavailable, "syntra: loopback closed")
		}
		if err := ValidateFrameSize(len(f)); err != nil {
			return nil, err
		}
		return f, nil
	default:
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case f, ok := <-l.inbox:
		if !ok {
			return nil, NewRpcError(ErrorCodeUnavailable, "syntra: loopback closed")
		}
		if err := ValidateFrameSize(len(f)); err != nil {
			return nil, err
		}
		return f, nil
	}
}

// Close drains and releases the transport. It is idempotent.
func (l *loopback) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	close(l.inbox)
	if l.peer != nil {
		if !l.peer.closed {
			l.peer.closed = true
			close(l.peer.inbox)
		}
	}
	return nil
}

// StaticPolicy returns a CredentialPolicy that accepts any credential and
// binds principal. It is intended for tests, examples, and
// anonymous-intent deployments; production hosts MUST verify credentials
// against their identity system. When allowEmpty is false, empty
// credentials are rejected as Unauthenticated.
func StaticPolicy(principal string, allowEmpty bool) CredentialPolicy {
	return func(ctx context.Context, credential []byte) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", NewRpcError(ErrorCodeUnavailable, "syntra: policy context ended")
		}
		if principal == "" {
			return "", NewRpcError(ErrorCodeInternal, "syntra: policy principal misconfigured")
		}
		if len(credential) == 0 && !allowEmpty {
			return "", NewRpcError(ErrorCodeUnauthenticated, "syntra: credential required")
		}
		return principal, nil
	}
}

// HandlerFunc implements one application method for a Host. It receives
// the validated RpcRequest with ctx bounded by the effective call budget
// (cancellation propagates client cancel frames and conn teardown). It
// returns either a valid *RpcResult or an error: a *RpcError becomes the
// wire error outcome; any other error becomes a generic INTERNAL outcome
// so handler internals never leak to the peer (SNTR-ERR-003). Returning
// (nil, nil) is a handler bug and is reported as INTERNAL.
// A panic retires the affected connection with a local INTERNAL error.
type HandlerFunc func(ctx context.Context, req *RpcRequest) (*RpcResult, error)

// AuthorizeFunc is the host-owned per-method policy, evaluated
// for every RPC using the connection's bound principal, before handler
// effects. Implementations must be nonblocking and may re-check
// expiry/revocation here. A nil Authorize selects DenyAllAuthorize.
// Policy diagnostics never reach the wire (SNTR-ERR-003). Return
// FailedPrecondition to reject a principal change without rebinding or
// closing the connection (SNTR-AUTH-010). Returning Unauthenticated signals
// an expired/revoked binding: the per-RPC UNAUTHENTICATED error is sent,
// then Serve closes the connection by default (SNTR-AUTH-008/SNTR-ASEC-006);
// other policy errors become PermissionDenied and keep the connection
// usable (SNTR-AUTH-009).
type AuthorizeFunc func(ctx context.Context, principal string, method string) error

// DenyAllAuthorize implements the fail-closed default:
// every RPC is denied with generic PermissionDenied. Wrap or replace with
// a principal-aware policy to allow selected methods.
func DenyAllAuthorize(ctx context.Context, principal string, method string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return NewRpcError(ErrorCodePermissionDenied, "syntra: access denied")
}

// AllowAllAuthorize documents an explicit opt-in to the permissive
// posture (every bound principal may invoke every method). It exists so
// call sites can state the allow-all choice instead of leaving
// HostConfig.Authorize nil by accident.
func AllowAllAuthorize(ctx context.Context, principal string, method string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

// clientCore owns initiator-side session state: handshake progress,
// correlation, timers, and notification queue. All methods except close are invalid
// after close reports, and report FailedPrecondition once closed.
type clientCore interface {
	// helloFrame returns the hello frame to transmit. It fails closed on
	// invalid config (empty version range, oversize credential). The session
	// calls it once and releases its Go credential references after emission.
	helloFrame() ([]byte, error)
	// activate validates the ServerReady frame, pins the negotiated
	// version, and moves the session to ACTIVE.
	activate(frame []byte) (*ServerReady, error)
	// version returns the negotiated version, or 0 before activate.
	version() uint32
	// onFrame validates one inbound frame and stores its terminal
	// effects. It returns the request IDs whose outcomes became terminal
	// (to deliver) and the number of queued notifications. A fatal
	// protocol violation is returned as *RpcError and the session MUST
	// be torn down by the caller.
	onFrame(frame []byte) (terminal []uint64, notifications int, fatal *RpcError)
	// beginCall validates and registers an outbound call and returns the
	// request frame to transmit.
	beginCall(requestID uint64, method string, payload []byte, timeoutMs uint32, deadline clientCallDeadline) (reqFrame []byte, err error)
	failCall(uint64, *RpcResult) *RpcResult
	// cancelCall marks an outstanding call cancelled and returns the
	// cancel frame to transmit, or nil when the id is unknown (ignored
	// per SNTR-RPC-005, no error, no frame).
	cancelCall(requestID uint64) (cancelFrame []byte)
	// takeOutcome consumes the terminal outcome for id. ok is false when
	// the call is not terminal yet (or unknown).
	takeOutcome(requestID uint64) (result *RpcResult, ok bool)
	// pollNotification consumes one queued notification, or ok == false.
	pollNotification() (*Notification, bool)
	// lossTotals reports cumulative notification-loss totals for the core:
	// (dropped_count, dropped_bytes) for notifications discarded when the
	// bounded core queue was full. Bounds are unchanged; the queue stays
	// non-blocking and drops the newest notification. Counters advance
	// exactly once per drop (no double-counting).
	lossTotals() (dropped uint64, droppedBytes uint64)
	// reapExpired removes calls whose deadlines passed or became unusable
	// and stores each outcome for delivery. Already-selected outcomes stay.
	reapExpired(now time.Time) (expired []uint64)
	// close deterministically releases the core. Second close reports
	// FailedPrecondition.
	close() error
}

// hostCore owns responder-side per-connection state: handshake progress,
// pending validated requests, outstanding call deadlines, cancellation
// marks, and the outbound queue. Handler dispatch itself lives in Go
// (Host.Serve); the core never interprets application payloads.
type hostCore interface {
	// acceptHello validates the ClientHello frame, negotiates the
	// highest overlap against the configured range, and returns the
	// selected version. State advances to NEGOTIATING.
	acceptHello(frame []byte) (version uint32, err error)
	// authComplete binds principal, advances to ACTIVE, and returns the
	// ServerReady frame to transmit.
	authComplete(principal string) (readyFrame []byte, connectionID string, err error)
	// onFrame validates one inbound frame. Immediate response frames
	// (ready is produced by authComplete; ACTIVE-phase validation
	// failures produce error results here) are returned for transmit.
	// Requests that pass validation are queued for takePending.
	// cancelIDs names outstanding calls the peer cancelled. A fatal
	// protocol violation is returned and the caller MUST close the connection.
	onFrame(frame []byte) (responses [][]byte, cancelIDs []uint64, fatal *RpcError)
	onFrameAt([]byte, time.Time) ([][]byte, []uint64, *RpcError)
	// onFrameReceipt retains trusted receipt timing from the receive pump.
	onFrameReceipt([]byte, requestReceipt) ([][]byte, []uint64, *RpcError)
	// callReceipt reads timing before policy executes outside core locks.
	callReceipt(uint64) (requestReceipt, time.Time, bool)
	// setRequestBudget clamps core expiry and result selection before Authorize.
	setRequestBudget(uint64, RequestBudget)
	reserveOutput(id uint64, payloadBytes int) (*outputReservation, *RpcError)
	callDeadline(uint64) (time.Time, bool)
	terminalPending(uint64) bool
	fenceTerminal()
	withdrawPrincipal(denialID uint64)
	queueWithdrawn()
	fenceGraceful() bool
	gracefulIdle() bool
	selectResult(uint64, *RpcResult)
	// takePending dequeues one validated request for dispatch.
	takePending() (requestID uint64, req *RpcRequest, ok bool)
	// isCancelled reports whether id was cancelled by the peer.
	isCancelled(requestID uint64) bool
	// answer validates and enqueues the terminal result frame, returning
	// it for transmit. When the call expired first, expired is true (a
	// DEADLINE_EXCEEDED result was auto-enqueued instead) and resp is nil.
	answer(requestID uint64, result *RpcResult) (resp []byte, expired bool, err error)
	answerOutput(requestID uint64, result *RpcResult) (resp hostOutput, expired bool, err error)
	// notify validates and enqueues a broadcast notification.
	notify(payload []byte) error
	// nextOutbound dequeues one queued frame (results, auto-deadline
	// results, notifications), or ok == false when empty.
	nextOutbound() (frame []byte, ok bool)
	nextOutput() (frame hostOutput, ok bool)
	// reapExpired removes calls whose deadlines passed, auto-enqueues a
	// DEADLINE_EXCEEDED result for each, and returns their ids so the
	// caller can abandon the handlers.
	reapExpired(now time.Time) (expired []uint64)
	// close deterministically releases the core. Second close reports
	// FailedPrecondition.
	close() error
}

// activatedReady is the validated outcome of a client handshake.
type activatedReady struct {
	ready        *ServerReady
	frameVersion uint32
}

// activateFrame validates one inbound ServerReady frame against the
// proposed range and returns the selected version.
func activateFrame(frame []byte, minVersion, maxVersion uint32) (*activatedReady, error) {
	f, err := unmarshalSessionFrame(frame)
	if err != nil {
		return nil, err
	}
	if BodyKindOf(f) != BodyKindReady {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: handshake expects ready")
	}
	if f.GetRequestId() != 0 {
		return nil, NewRpcError(ErrorCodeInvalidArgument, "syntra: ready frame must carry request_id 0")
	}
	v := f.GetVersion()
	// Rust reference: The native initiator's offer is limited to the binding's
	// actual support; Go also permits a wider offer but cannot activate it.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L114-L126
	if ValidateVersion(v) != nil {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: unsupported ready version")
	}
	if v < minVersion || v > maxVersion {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: server selected version outside proposed range")
	}
	if err := ValidateReady(f.GetReady()); err != nil {
		return nil, err
	}
	return &activatedReady{ready: f.GetReady(), frameVersion: v}, nil
}

// unmarshalSessionFrame gives unsupported runtime envelope versions the
// connection-state error code. Stateless codec validation retains its own
// OUT_OF_RANGE contract.
func unmarshalSessionFrame(raw []byte) (*Frame, error) {
	f, err := decodeFrame(raw)
	var rpcErr *RpcError
	if errors.As(err, &rpcErr) && rpcErr.Code == ErrorCodeOutOfRange {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: unsupported session version")
	}
	return f, err
}

func validateActiveSessionFrame(raw []byte, version uint32) error {
	scan, err := scanWireStructure(raw)
	if err != nil {
		return err
	}
	if err := scan.validate(false); err != nil {
		return err
	}
	if err := scan.validateActiveHeader(version); err != nil {
		return err
	}
	return nil
}

// resolvedClientConfig is a ClientConfig with defaults applied.
type resolvedClientConfig struct {
	minVersion       uint32
	maxVersion       uint32
	credential       []byte
	timeout          time.Duration
	maxPending       int
	notifyBuffer     int
	writerCapacity   int
	maxTimeout       time.Duration
	handshakeTimeout time.Duration
}

// ClientConfig configures a Client session.
type ClientConfig struct {
	// MinVersion/MaxVersion bound the proposed handshake range. Zero
	// selects the binding singleton (v1). Min must not exceed Max.
	MinVersion uint32
	// MaxVersion is the proposed maximum; the hello frame carries it.
	// An offer does not enable unsupported wire versions.
	MaxVersion uint32
	// Credential is the opaque hello credential. Empty is an attempt
	// subject to host policy, not a parse error; oversize fails fast.
	// OpenClient copies it; callers retain ownership of their input buffer.
	// Go credential references are released after hello emission or Close.
	Credential []byte
	// DefaultTimeout applies when a call passes timeoutMs zero. Zero
	// selects DefaultRPCTimeout. Values must be positive and at most 24h;
	// the effective call budget is clamped by MaxTimeout.
	DefaultTimeout time.Duration
	// MaxConcurrent caps outstanding calls. Zero selects
	// DefaultConcurrentRPCs; supported values are 16..1024. Excess calls fail fast
	// with ResourceExhausted.
	MaxConcurrent int
	// NotifyBuffer sizes the notification queue (1..1024). Zero selects 256.
	// Overflow drops the newest notification and counts it (see
	// DroppedNotifications).
	NotifyBuffer int
	// WriterCapacity bounds queued plus active output frames. Zero selects 256.
	WriterCapacity int
	// MaxTimeout clamps requested call budgets. Zero selects 120 seconds.
	MaxTimeout time.Duration
	// HandshakeTimeout bounds the complete hello/ready exchange. Zero selects 5s.
	HandshakeTimeout time.Duration
}

func resolveClientConfig(cfg ClientConfig) (resolvedClientConfig, error) {
	out := resolvedClientConfig{
		minVersion:       cfg.MinVersion,
		maxVersion:       cfg.MaxVersion,
		timeout:          cfg.DefaultTimeout,
		maxPending:       cfg.MaxConcurrent,
		notifyBuffer:     cfg.NotifyBuffer,
		writerCapacity:   cfg.WriterCapacity,
		maxTimeout:       cfg.MaxTimeout,
		handshakeTimeout: cfg.HandshakeTimeout,
	}
	if out.minVersion == 0 {
		out.minVersion = MinSupportedVersion
	}
	if out.maxVersion == 0 {
		out.maxVersion = MaxSupportedVersion
	}
	if out.minVersion > out.maxVersion {
		return resolvedClientConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: client min_version exceeds max_version")
	}
	if err := ValidateCredentialSize(cfg.Credential); err != nil {
		return resolvedClientConfig{}, err
	}
	if out.timeout == 0 {
		out.timeout = DefaultRPCTimeout
	}
	if out.timeout <= 0 {
		return resolvedClientConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: client default timeout must be positive")
	}
	if out.timeout > maxConfigTimeout {
		return resolvedClientConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: client default timeout exceeds max")
	}
	if err := resolveRuntimeLimits(&out.maxTimeout, &out.handshakeTimeout, &out.writerCapacity); err != nil {
		return resolvedClientConfig{}, err
	}
	if out.maxPending == 0 {
		out.maxPending = DefaultConcurrentRPCs
	}
	if out.maxPending < MaxConcurrentRPCs {
		return resolvedClientConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: client max concurrent must be at least 16")
	}
	if out.maxPending > MaxOutstandingRPCs {
		return resolvedClientConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: client max concurrent exceeds max")
	}
	if out.notifyBuffer == 0 {
		out.notifyBuffer = DefaultQueueCapacity
	}
	if out.notifyBuffer < 1 || out.notifyBuffer > MaxQueueCapacity {
		return resolvedClientConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: notify buffer must be 1..1024")
	}
	out.credential = append([]byte(nil), cfg.Credential...)
	return out, nil
}

// Client is an initiator-side Syntra session. The zero value is invalid;
// construct with OpenClient. A Client is safe for concurrent Call and
// notification subscription; one Run pump owns the Transport.
type Client struct {
	core       clientCore
	cfg        resolvedClientConfig
	nextID     atomic.Uint64
	admission  chan struct{}
	writes     chan clientWrite
	writeSlots chan struct{} // includes the active Send
	callFence  chan struct{} // graceful admission fence; immutable after OpenClient

	mu            sync.Mutex
	admitting     int           // live reservations not yet in waiters, guarded by mu
	activated     chan struct{} // closed after successful handshake
	connectionID  string        // immutable after validated readiness
	closed        bool
	pumpStarted   bool // once true, Run alone closes notifyCh after intake exits
	writerStopped bool // terminal admission fence, guarded by mu
	gracefulDrain chan struct{}
	writesDrained bool
	terminal      error // first run failure, recorded before joined cleanup
	done          chan struct{}
	waiters       map[uint64]chan *RpcResult
	emitting      map[uint64]bool // handoff has occurred; queued calls send no Cancel
	notifyCh      chan *Notification
	// The loss counters and their broadcast generation are guarded by lossMu.
	lossMu                        sync.Mutex
	lossCh                        chan struct{}
	dropped, droppedBytes         uint64
	coreDropped, coreDroppedBytes uint64
	transport                     Transport
	transportOwner                *ownedTransport
	// Serializes frame ingestion (the only core loss producer) with the
	// final loss snapshot and destruction. Never held while waiting for Run
	// or while publishing notifications; Close may interrupt delivery.
	coreLifecycleMu sync.Mutex
}

// OpenClient creates an initiator session. It validates the config and
// opens the core but performs no I/O; call
// Run to handshake and pump a Transport.
func OpenClient(cfg ClientConfig) (*Client, error) {
	rcfg, err := resolveClientConfig(cfg)
	if err != nil {
		return nil, err
	}
	core, err := newClientCore(rcfg)
	if err != nil {
		return nil, err
	}
	c := &Client{
		core:       core,
		cfg:        rcfg,
		activated:  make(chan struct{}),
		done:       make(chan struct{}),
		waiters:    make(map[uint64]chan *RpcResult),
		emitting:   make(map[uint64]bool),
		notifyCh:   make(chan *Notification, rcfg.notifyBuffer),
		lossCh:     make(chan struct{}),
		admission:  make(chan struct{}, 1),
		writes:     make(chan clientWrite, rcfg.writerCapacity),
		writeSlots: make(chan struct{}, rcfg.writerCapacity),
		callFence:  make(chan struct{}),
	}
	c.admission <- struct{}{}
	return c, nil
}

// Notifications returns the notification stream. The channel is closed
// when the session closes. Overflow drops the newest notification and
// counts it; see DroppedNotifications. Receive promptly or size
// NotifyBuffer for bursts.
func (c *Client) Notifications() <-chan *Notification {
	return c.notifyCh
}

// DroppedNotifications reports notifications discarded under overflow.
func (c *Client) DroppedNotifications() uint64 {
	if c == nil {
		return 0
	}
	c.lossMu.Lock()
	defer c.lossMu.Unlock()
	return c.dropped
}

// DroppedBytes reports cumulative notification payload bytes discarded
// under overflow. It pairs with DroppedNotifications: both advance exactly
// once per drop (no double-counting).
func (c *Client) DroppedBytes() uint64 {
	if c == nil {
		return 0
	}
	c.lossMu.Lock()
	defer c.lossMu.Unlock()
	return c.droppedBytes
}

// LossTotals reports cumulative notification-loss totals for the session:
// (dropped_count, dropped_bytes) summed over the public notifyCh queue and
// the linked core queue. Bounds are unchanged on both queues; both stay
// non-blocking and drop the newest notification. The two layers are
// disjoint (a notification dropped in the core never reaches the public
// queue), so the sum counts every drop exactly once. Totals are monotonic
// across Close: the final core totals remain available after destruction.
func (c *Client) LossTotals() (dropped uint64, droppedBytes uint64) {
	if c == nil {
		return 0, 0
	}
	dropped, droppedBytes, _ = c.lossSnapshot()
	return dropped, droppedBytes
}

func (c *Client) lossSnapshot() (count, size uint64, changed <-chan struct{}) {
	c.lossMu.Lock()
	defer c.lossMu.Unlock()
	return c.dropped + c.coreDropped, c.droppedBytes + c.coreDroppedBytes, c.lossCh
}

// snapshotCoreLoss publishes a coherent pair before the core can be closed.
// Caller holds coreLifecycleMu.
func (c *Client) snapshotCoreLoss() {
	d, b := c.core.lossTotals()
	c.lossMu.Lock()
	defer c.lossMu.Unlock()
	if d != c.coreDropped || b != c.coreDroppedBytes {
		c.coreDropped, c.coreDroppedBytes = d, b
		c.signalLossLocked()
	}
}

// closeCore fences onFrame before taking the final snapshot. Waiting for
// Run itself here would deadlock its deferred cleanup; only the in-flight
// core operation must finish. Callers have already set closed under mu,
// and must release mu before acquiring coreLifecycleMu.
func (c *Client) closeCore() error {
	c.coreLifecycleMu.Lock()
	defer c.coreLifecycleMu.Unlock()
	c.snapshotCoreLoss()
	return c.core.close()
}

// signalLossLocked publishes a new generation with its updated pair.
func (c *Client) signalLossLocked() {
	close(c.lossCh)
	c.lossCh = make(chan struct{})
}

// recordPublicLoss advances the public cumulative loss counters by one drop
// plus its payload bytes and wakes all loss waiters. It is the single
// place public drops are counted, so bursts cannot double-count.
func (c *Client) recordPublicLoss(payloadLen int) {
	c.lossMu.Lock()
	defer c.lossMu.Unlock()
	c.dropped++
	c.droppedBytes += uint64(payloadLen)
	c.signalLossLocked()
}

// WaitLossChange blocks until the cumulative loss totals differ from
// lastDropped/lastBytes, the session closes, or ctx ends. It returns the
// current totals. Every waiter observes the same carried totals (broadcast
// wakeup: all concurrent waiters fire, not just one); a waiter subscribed
// after the drop reads them as current state instead of missing the signal.
// A closed session returns current totals with no error; ctx expiry returns
// ctx.Err.
func (c *Client) WaitLossChange(ctx context.Context, lastDropped, lastBytes uint64) (uint64, uint64, error) {
	if c == nil {
		return 0, 0, NewRpcError(ErrorCodeInternal, "syntra: nil client")
	}
	for {
		d, b, changed := c.lossSnapshot()
		if d != lastDropped || b != lastBytes {
			return d, b, nil
		}
		select {
		case <-ctx.Done():
			d, b := c.LossTotals()
			return d, b, ctx.Err()
		case <-c.done:
			d, b := c.LossTotals()
			return d, b, nil
		case <-changed:
		}
	}
}

// failWaiters completes outstanding calls with err. Callers MUST hold c.mu.
func (c *Client) failWaitersLocked(code ErrorCode, msg string) {
	for id, w := range c.waiters {
		res := c.core.failCall(id, NewWireErrorResult(code, msg))
		delete(c.waiters, id)
		delete(c.emitting, id)
		select {
		case w <- res:
		default:
		}
	}
}

// handshake performs the hello/ready exchange on t.
//
// Rust reference: Honor the original handshake cutoff through Ready's whole decoded batch; a trailing partial retains its own assembly deadline.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2183-L2216
func (c *Client) handshake(ctx context.Context, t Transport) (*ServerReady, error) {
	ctx, stop := context.WithTimeout(ctx, c.cfg.handshakeTimeout)
	defer stop()
	hello, err := c.core.helloFrame()
	c.mu.Lock()
	c.cfg.credential = nil
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if err := t.Send(ctx, hello); err != nil {
		c.recordTerminal(err)
		return nil, err
	}
	hello = nil
	receiveCtx, batch := readybatch.Track(ctx)
	raw, err := t.Recv(receiveCtx)
	if err != nil {
		c.recordTerminal(err)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, NewRpcError(ErrorCodeUnavailable, fmt.Sprintf("syntra: handshake recv: %v", err))
	}
	ready, err := c.core.activate(raw)
	if err != nil {
		return nil, err
	}
	// Account for complete frames from Ready's authenticated record before
	// publishing readiness. A trailing partial frame belongs to the pump.
	batch.RequireBuffered()
	for batch.More() {
		raw, err := t.Recv(receiveCtx)
		if errors.Is(err, readybatch.Empty) {
			break
		}
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := c.ingest(raw); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed")
	}
	c.connectionID = ready.GetConnectionId()
	close(c.activated)
	return ready, nil
}

// Run handshakes on t, then pumps frames until ctx ends, the transport
// fails, a fatal protocol violation arrives, or Close is called. It
// returns nil only on a clean shutdown (Close or ctx end with no
// outstanding violation); transport and protocol failures are returned.
// Call Run once per Client in its own goroutine; concurrent Calls share
// the pump. Run owns t and closes it on every terminal path, including
// handshake failure. The handshake has a five-second deadline, shortened by ctx;
// that deadline does not limit the activated connection's lifetime.
func (c *Client) Run(ctx context.Context, t Transport) (runErr error) {
	if c == nil {
		return NewRpcError(ErrorCodeInternal, "syntra: nil client")
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed")
	}
	if c.transport != nil {
		c.mu.Unlock()
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: client already running")
	}
	if t == nil {
		c.mu.Unlock()
		return NewRpcError(ErrorCodeInvalidArgument, "syntra: nil transport")
	}
	c.transport = t
	c.transportOwner = &ownedTransport{Transport: t}
	t = c.transportOwner
	c.pumpStarted = true
	c.mu.Unlock()
	defer c.bindGraceful(ctx)()

	// Close also interrupts a handshake blocked in transport I/O.
	runCtx, stop := context.WithCancel(ctx)
	watchDone := make(chan struct{})
	defer func() { stop(); <-watchDone }()
	go func() {
		defer close(watchDone)
		select {
		case <-c.done:
			stop()
		case <-runCtx.Done():
		}
	}()
	defer func() {
		_ = t.Close()
		c.mu.Lock()
		c.cfg.credential = nil
		closeCore := !c.closed
		if closeCore {
			c.closed = true
			c.writerStopped = true
			c.failWaitersLocked(ErrorCodeUnavailable, "syntra: client closed")
			close(c.done)
		}
		c.clearWritesLocked()
		close(c.notifyCh)
		c.mu.Unlock()
		if closeCore {
			_ = c.closeCore()
		}
	}()
	defer func() {
		c.recordTerminal(runErr)
		if cause := c.TerminalError(); cause != nil {
			runErr = cause
		}
	}()
	if _, err := c.handshake(runCtx, t); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case <-c.done:
			return nil
		default:
			return err
		}
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil
	}
	err := c.pump(runCtx, t)
	if err == nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	}
	return err
}

// recvResult is one transport read: exactly one serialized frame or the
// terminal read error.
type recvResult struct {
	raw        []byte
	err        error
	receivedAt time.Time
	receipt    requestReceipt // host-only trusted origin captured before queueing
}

// pumpTick bounds deadline granularity for calls whose budget expires
// while no frames arrive. Reaping is idempotent and cheap on both cores.
const pumpTick = 10 * time.Millisecond

// The entire hello/policy/ready exchange shares one five-second budget
// (SNTR-HS-011), shortened by the caller's deadline or cancellation. It
// never becomes the lifetime context of an activated connection.
const sessionHandshakeTimeout = 5 * time.Second

// Go cannot forcibly interrupt host callbacks. Teardown signals all
// handlers and drains completions for this grace period before abandoning
// callbacks that ignore their contexts. No waiter goroutine is left behind.
const handlerShutdownGrace = time.Second

// pump routes inbound frames to call waiters and the notification
// stream, and reaps expired calls on a tick so budgets fire even when
// the peer goes silent.
func (c *Client) pump(ctx context.Context, t Transport) (pumpErr error) {
	pumpCtx, pumpStop := context.WithCancel(ctx)
	writerDone := make(chan struct{})
	go func() { defer close(writerDone); c.writeLoop(pumpCtx, t) }()
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-pumpCtx.Done():
		case <-c.done:
			pumpStop()
		}
	}()
	recvCh := make(chan recvResult, 1)
	recvDone := make(chan struct{})
	defer func() {
		pumpStop()
		_ = t.Close()
		<-recvDone
		<-writerDone
		<-watchDone
	}()
	go func() {
		defer close(recvDone)
		for {
			raw, receipt, err := recvWithReceipt(pumpCtx, t)
			select {
			case recvCh <- recvResult{raw: raw, err: err, receivedAt: receipt.ReceivedAt()}:
			case <-pumpCtx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() { c.recordTerminal(pumpErr) }()
	ticker := time.NewTicker(pumpTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-c.done:
			return nil
		case r := <-recvCh:
			if r.err != nil {
				if ctx.Err() != nil {
					return nil
				}
				select {
				case <-c.done:
					return nil
				default:
				}
				c.recordTerminal(r.err)
				c.mu.Lock()
				c.writerStopped = true
				c.failWaitersLocked(ErrorCodeUnavailable, clientOutcomeUnknown)
				c.mu.Unlock()
				if errors.Is(r.err, context.Canceled) || errors.Is(r.err, context.DeadlineExceeded) {
					return nil
				}
				var rerr *RpcError
				if errors.As(r.err, &rerr) {
					return r.err
				}
				if errors.Is(r.err, io.EOF) {
					return NewRpcError(ErrorCodeUnavailable, "syntra: transport closed")
				}
				return NewRpcError(ErrorCodeUnavailable, fmt.Sprintf("syntra: transport recv: %v", r.err))
			}
			if err := c.ingest(r.raw); err != nil {
				return err
			}
			c.reap(time.Now())
		case <-ticker.C:
			c.reap(time.Now())
		}
	}
}

func (c *Client) ingest(raw []byte) error {
	c.coreLifecycleMu.Lock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.coreLifecycleMu.Unlock()
		return nil
	}
	// Do not hold the admission mutex through decoding: Close must be
	// able to fence new work before waiting for the lifecycle operation.
	c.mu.Unlock()
	terminal, n, fatal := c.core.onFrame(raw)
	c.snapshotCoreLoss()
	c.mu.Lock()
	for _, id := range terminal {
		if res, ok := c.core.takeOutcome(id); ok {
			c.deliverLocked(id, res)
		}
	}
	if fatal != nil {
		c.writerStopped = true
		if c.terminal == nil && !c.closed {
			c.terminal = fatal
		}
		c.failWaitersLocked(ErrorCodeUnavailable, clientOutcomeUnknown)
	}
	c.mu.Unlock()
	c.coreLifecycleMu.Unlock()
	if fatal != nil {
		return fatal
	}
	if n != 0 {
		c.deliverNotifications(n)
	}
	return nil
}

// reap settles overdue calls and delivers the selected outcomes to waiters.
func (c *Client) reap(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, id := range c.core.reapExpired(now) {
		if res, ok := c.core.takeOutcome(id); ok {
			c.deliverLocked(id, res)
		}
	}
}

// failWaiters completes outstanding calls with a synthesized error.
func (c *Client) failWaiters(code ErrorCode, msg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failWaitersLocked(code, msg)
}

func (c *Client) deliverLocked(id uint64, res *RpcResult) {
	w, ok := c.waiters[id]
	if ok {
		delete(c.waiters, id)
		delete(c.emitting, id)
		c.signalGracefulLocked()
	}
	if !ok {
		return
	}
	select {
	case w <- res:
	default:
	}
}

// Call invokes method with payload and waits for exactly one terminal
// result. timeoutMs zero selects the configured default. The effective budget
// starts before readiness and queue admission, uses the transport's trusted
// elapsed clock when available, and is independently capped by ctx. Explicit
// cancellation may send a best-effort Cancel for a handed-off request; deadline
// expiry abandons the local waiter without sending Cancel. A successful outcome
// returns the opaque payload bytes; an error outcome is returned as
// *RpcError (branch on Code, never on message text).
//
// Rust reference: Recheck expiry and cancellation at FIFO admission, before the request can enter the writer queue.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L930-L973
func (c *Client) Call(ctx context.Context, method string, payload []byte, timeoutMs uint32) ([]byte, error) {
	if c == nil {
		return nil, NewRpcError(ErrorCodeInternal, "syntra: nil client")
	}
	budget := c.cfg.timeout
	if timeoutMs > 0 {
		budget = time.Duration(timeoutMs) * time.Millisecond
	}
	if budget > c.cfg.maxTimeout {
		budget = c.cfg.maxTimeout
	}
	deadline := clientCallDeadline{at: time.Now().Add(budget)}
	if d, ok := ctx.Deadline(); ok && d.Before(deadline.at) {
		deadline.at = d
	}
	callCtx, stop := context.WithDeadline(ctx, deadline.at)
	defer stop()
	if err := callCtx.Err(); err != nil {
		return nil, mapContextErr(err)
	}
	c.bindCallDeadline(&deadline)
	if err := ValidateMethod(method); err != nil {
		return nil, err
	}
	if err := ValidatePayloadSize(len(payload)); err != nil {
		return nil, err
	}
	if err := c.waitCallGate(callCtx, &deadline, c.activated, nil); err != nil {
		return nil, err
	}
	// Reserve before the FIFO gate: neither a full writer nor its admission
	// owner may make callers wait when no RPC capacity remains.
	c.mu.Lock()
	if err := deadline.err(callCtx); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	if c.closed || c.writerStopped {
		c.mu.Unlock()
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed")
	}
	if len(c.waiters)+c.admitting >= c.cfg.maxPending {
		c.mu.Unlock()
		return nil, NewRpcError(ErrorCodeResourceExhausted, "syntra: too many concurrent RPCs")
	}
	c.admitting++
	c.mu.Unlock()
	reserved := true
	defer func() {
		if reserved {
			c.mu.Lock()
			c.admitting--
			c.mu.Unlock()
		}
	}()
	// Allocation through FIFO insertion is one ordered, cancellable operation.
	if err := c.waitCallGate(callCtx, &deadline, c.admission, nil); err != nil {
		return nil, err
	}
	admit := func() (uint64, chan *RpcResult, error) {
		defer func() { c.admission <- struct{}{} }()
		c.mu.Lock()
		if err := deadline.err(callCtx); err != nil {
			c.mu.Unlock()
			return 0, nil, err
		}
		if c.closed || c.writerStopped {
			c.mu.Unlock()
			return 0, nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed")
		}
		if c.nextID.Load() == math.MaxUint64 {
			exhausted := NewRpcError(ErrorCodeResourceExhausted, "syntra: request_id space exhausted")
			t := c.closeLocked(exhausted)
			c.mu.Unlock()
			_ = c.finishClose(t)
			return 0, nil, exhausted
		}
		c.mu.Unlock()
		if err := c.waitCallGate(callCtx, &deadline, nil, c.writeSlots); err != nil {
			return 0, nil, err
		}
		queued := false
		defer func() {
			if !queued {
				<-c.writeSlots
			}
		}()
		c.mu.Lock()
		defer c.mu.Unlock()
		if err := deadline.err(callCtx); err != nil {
			return 0, nil, err
		}
		if c.closed || c.writerStopped {
			return 0, nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed")
		}
		id := c.nextID.Load() + 1
		c.nextID.Store(id)
		raw, err := c.core.beginCall(id, method, payload, roundUpToMs(budget), deadline)
		if err != nil {
			return 0, nil, err
		}
		w := make(chan *RpcResult, 1)
		c.waiters[id] = w
		c.admitting--
		reserved = false
		c.writes <- clientWrite{id: id, raw: raw, ctx: callCtx, deadline: deadline}
		queued = true
		return id, w, nil
	}
	id, w, err := admit()
	if err != nil {
		return nil, err
	}
	select {
	case res := <-w:
		return finishCall(res)
	case <-callCtx.Done():
		// Rust reference: Explicit cancellation is advisory after handoff; deadline expiry settles locally without sending Cancel.
		// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L1005-L1030
		c.mu.Lock()
		var cancelFrame []byte
		if _, pending := c.waiters[id]; pending {
			if c.emitting[id] && errors.Is(ctx.Err(), context.Canceled) {
				cancelFrame = c.core.cancelCall(id)
			}
			candidate := mapContextErr(callCtx.Err())
			result := c.core.failCall(id, NewWireErrorResult(candidate.Code, candidate.Message))
			if result.GetError().GetCode() != ErrorCodeCancelled {
				cancelFrame = nil
			}
			c.deliverLocked(id, result)
		}
		c.mu.Unlock()
		if len(cancelFrame) > 0 {
			c.enqueueControl(cancelFrame)
		}
		return finishCall(<-w)
	case <-c.done:
		// Teardown selected every outstanding outcome before closing done.
		return finishCall(<-w)
	}
}

type clientWrite struct {
	id       uint64
	raw      []byte
	ctx      context.Context
	deadline clientCallDeadline
}

// prepareCallWrite runs at the final frame handoff, after any ordered carrier
// admission wait. A skipped request never acquires a nonce or a Cancel.
//
// Rust reference: Drop stale work and mark emission only at handoff, after recomputing the wire timeout.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/emission.rs#L246-L298
func (c *Client) prepareCallWrite(ctx context.Context, job clientWrite) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.terminal != nil || ctx.Err() != nil || c.waiters[job.id] == nil {
		return nil
	}
	if result, selected := c.core.takeOutcome(job.id); selected {
		c.deliverLocked(job.id, result)
		return nil
	}
	failure := job.deadline.err(job.ctx)
	if failure == nil {
		f, err := UnmarshalFrame(job.raw)
		if err == nil {
			job.raw, err = prepareCallFrame(f, job.deadline)
		}
		switch {
		case err == nil:
			failure = job.deadline.err(job.ctx)
		case !errors.As(err, &failure):
			failure = NewRpcError(ErrorCodeInternal, "syntra: request encoding failed")
		}
	}
	if failure != nil {
		c.deliverLocked(job.id, c.core.failCall(job.id, NewWireErrorResult(failure.Code, failure.Message)))
		return nil
	}
	c.emitting[job.id] = true
	return job.raw
}

func sendPreparedFrame(ctx context.Context, t Transport, prepare func() []byte) error {
	owner := t
	if owned, ok := t.(*ownedTransport); ok {
		owner = owned.Transport
	}
	// An embedded driver may not bypass the outer transport's Send policy.
	// Only the exact ordered owner can handle deferred preparation.
	if driver, ok := owner.(interface {
		SendPrepared(context.Context, Transport, func() []byte) (handled bool, err error)
	}); ok {
		if handled, err := driver.SendPrepared(ctx, owner, prepare); handled {
			return err
		}
	}
	if raw := prepare(); raw != nil {
		return t.Send(ctx, raw)
	}
	return nil
}

func (c *Client) enqueueControl(raw []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.writerStopped {
		return
	}
	select {
	case c.writeSlots <- struct{}{}:
		c.writes <- clientWrite{raw: raw}
	default:
	}
}

// writeLoop is the sole sender after hello. Slots include the active Send;
// abandoned queue entries cannot emit, and no sub-millisecond budget becomes 0
// (the default-budget sentinel) or receives a fresh millisecond.
func (c *Client) writeLoop(ctx context.Context, t Transport) {
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.writerStopped = true
		c.clearWritesLocked()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case job, ok := <-c.writes:
			if !ok {
				c.mu.Lock()
				c.writesDrained = true
				c.signalGracefulLocked()
				c.mu.Unlock()
				return
			}
			func() {
				defer func() { <-c.writeSlots }()
				c.mu.Lock()
				if c.closed || c.terminal != nil || ctx.Err() != nil {
					c.mu.Unlock()
					return
				}
				c.mu.Unlock()
				// Once started, the complete carrier write has its own bound,
				// independent of the lifetime of the affected RPC.
				sendCtx, stop := context.WithTimeout(ctx, sessionWriteTimeout)
				var err error
				if job.id == 0 {
					err = t.Send(sendCtx, job.raw)
				} else {
					err = sendPreparedFrame(sendCtx, t, func() []byte { return c.prepareCallWrite(sendCtx, job) })
				}
				stop()
				if err != nil {
					if ctx.Err() == nil {
						c.recordTerminal(err)
					}
					// A partial frame cannot be retried or followed by another unit.
					_ = c.Close()
				}
			}()
		}
	}
}

func (c *Client) clearWritesLocked() {
	for len(c.writes) > 0 {
		<-c.writes
		<-c.writeSlots
	}
}

// TerminalError returns the first run failure as soon as it is observed, even
// while transport shutdown is still joining. A local Close is clean.
func (c *Client) TerminalError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.terminal
}

// IsClosed reports the session's admission fence without waiting for teardown.
func (c *Client) IsClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed || c.writerStopped
}

func (c *Client) recordTerminal(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	authoritative := false
	if provider, ok := c.transport.(interface{ TerminalError() error }); ok {
		if cause := provider.TerminalError(); cause != nil {
			authoritative = true
			var rpc *RpcError
			if !errors.As(err, &rpc) {
				err = cause
			}
		}
	}
	if !authoritative {
		if owner, ok := c.transport.(interface{ LocalStopError(error) bool }); ok && owner.LocalStopError(err) {
			return
		}
	}
	var rpc *RpcError
	if c.terminal == nil && (!c.closed || authoritative || errors.As(err, &rpc)) {
		c.terminal = err
	}
}

// finishCall converts a terminal wire outcome to the Call contract.
func finishCall(res *RpcResult) ([]byte, error) {
	if res == nil {
		return nil, NewRpcError(ErrorCodeInternal, "syntra: nil terminal outcome")
	}
	switch outcome := res.GetOutcome().(type) {
	case *syntrav1.RpcResult_Payload:
		out := make([]byte, len(outcome.Payload))
		copy(out, outcome.Payload)
		return out, nil
	case *syntrav1.RpcResult_Error:
		if outcome.Error == nil {
			return nil, NewRpcError(ErrorCodeInvalidArgument, "syntra: result missing outcome")
		}
		return nil, RpcErrorFromWire(outcome.Error)
	default:
		return nil, NewRpcError(ErrorCodeInvalidArgument, "syntra: result missing outcome")
	}
}

// mapContextErr converts a context error to the Syntra code that owns the
// outcome: cancellation is CANCELLED, expiry is DEADLINE_EXCEEDED.
func mapContextErr(err error) *RpcError {
	if errors.Is(err, context.DeadlineExceeded) {
		return NewRpcError(ErrorCodeDeadlineExceeded, "syntra: deadline exceeded")
	}
	return NewRpcError(ErrorCodeCancelled, "syntra: call cancelled")
}

// Close deterministically releases the session: in-flight calls complete
// with UNAVAILABLE, the notification stream closes, and the core is
// destroyed exactly once. A second Close reports FailedPrecondition so
// double-close bugs surface instead of passing. Close also closes the owned
// Transport, interrupting pending reads and writes.
func (c *Client) Close() error {
	if c == nil {
		return NewRpcError(ErrorCodeInternal, "syntra: nil client")
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: client already closed")
	}
	t := c.closeLocked(nil)
	c.mu.Unlock()
	return c.finishClose(t)
}

// closeLocked fences admission and resolves waiters before releasing I/O.
const clientOutcomeUnknown = "syntra: connection lost (outcome unknown)"

func (c *Client) closeLocked(cause error) *ownedTransport {
	if c.terminal == nil {
		c.terminal = cause
	}
	c.closed = true
	c.writerStopped = true
	c.cfg.credential = nil
	message := "syntra: client closed"
	if c.terminal != nil {
		message = clientOutcomeUnknown
	}
	c.failWaitersLocked(ErrorCodeUnavailable, message)
	close(c.done)
	if !c.pumpStarted {
		c.clearWritesLocked()
		close(c.notifyCh)
	}
	return c.transportOwner
}

func (c *Client) finishClose(t *ownedTransport) error {
	if t != nil {
		_ = t.Close()
	}
	return c.closeCore()
}

// resolvedHostConfig is a HostConfig with defaults applied.
type resolvedHostConfig struct {
	minVersion              uint32
	maxVersion              uint32
	policy                  CredentialPolicy
	channelPolicy           ChannelPolicy
	handler                 HandlerFunc
	authorize               AuthorizeFunc
	requestBudget           RequestBudgetFunc
	authorizedRequestBudget AuthorizedRequestBudgetFunc
	timeout                 time.Duration
	maxPending              int
	writeTimeout            time.Duration
	maxTimeout              time.Duration
	handshakeTimeout        time.Duration
	writerCapacity          int
	executions              *ExecutionBudget
	outputBudget            *OutputBudget
	terminalMethods         map[string]TerminalMethodPolicy
}

// ExecutionBudget bounds callbacks still executing, independently of protocol
// correlation. Share one budget across replacement Host instances when they
// share application resources. A cancelled or closed call retains its charge
// until its callback actually returns.
//
// Rust reference: Execution capacity follows live work rather than correlation lifetime; Go accounts for callbacks returning instead of using transferred execution leases.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_execution.rs#L251-L266
type ExecutionBudget struct {
	slots       chan struct{}
	policyProbe atomic.Bool
}

var processExecutionBudget = &ExecutionBudget{slots: make(chan struct{}, MaxOutstandingRPCs)}

// NewExecutionBudget creates a nonblocking callback budget of 1..1024 slots.
func NewExecutionBudget(capacity int) (*ExecutionBudget, error) {
	if capacity < 1 || capacity > MaxOutstandingRPCs {
		return nil, NewRpcError(ErrorCodeInvalidArgument, "syntra: execution capacity must be 1..1024")
	}
	return &ExecutionBudget{slots: make(chan struct{}, capacity)}, nil
}

func (b *ExecutionBudget) acquire() bool {
	select {
	case b.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (b *ExecutionBudget) release() { <-b.slots }

// Live reports callbacks which have not returned, including abandoned work.
func (b *ExecutionBudget) Live() int {
	if b == nil {
		return 0
	}
	live := len(b.slots)
	if b.policyProbe.Load() {
		live++
	}
	return live
}

const maxConfigTimeout = 24 * time.Hour
const sessionWriteTimeout = 10 * time.Second

func resolveRuntimeLimits(maxTimeout, handshakeTimeout *time.Duration, writerCapacity *int) error {
	if *maxTimeout == 0 {
		*maxTimeout = time.Duration(MaxRPCTimeoutMs) * time.Millisecond
	}
	if *handshakeTimeout == 0 {
		*handshakeTimeout = sessionHandshakeTimeout
	}
	if *writerCapacity == 0 {
		*writerCapacity = DefaultQueueCapacity
	}
	if *maxTimeout <= 0 || *maxTimeout > maxConfigTimeout || *handshakeTimeout <= 0 || *handshakeTimeout > maxConfigTimeout || *writerCapacity < 1 || *writerCapacity > MaxQueueCapacity {
		return NewRpcError(ErrorCodeInvalidArgument, "syntra: invalid runtime limits (positive timers at most 24h, queues 1..1024)")
	}
	return nil
}

// HostConfig configures a Host session factory. Each Serve call opens one
// independent per-connection core from this config.
type HostConfig struct {
	// TerminalMethods enables only explicitly listed request-owned retirement
	// operations. Nil is disabled. The transport must independently opt in.
	TerminalMethods map[string]TerminalMethodPolicy
	// MinVersion/MaxVersion bound the accepted handshake range. Zero
	// selects the binding singleton (v1). The range must include v1.
	MinVersion uint32
	// MaxVersion is a ceiling; it does not enable unsupported wire versions.
	MaxVersion uint32
	// Policy verifies hello credentials and returns the principal to
	// bind when ChannelPolicy is unset. Nil denies these handshakes as
	// Unauthenticated. Policy must never accept diagnostic connection IDs as
	// credentials; the SDK only recognizes live IDs on this Host.
	Policy CredentialPolicy
	// ChannelPolicy verifies a freshly confirmed transport channel identity and
	// hello credential. When set, it replaces Policy and requires a confirmed
	// ChannelIdentityProvider. It must return a nonempty principal and never
	// accept diagnostic connection IDs as credentials.
	ChannelPolicy ChannelPolicy
	// Handler dispatches authorized, validated requests. Nil answers authorized
	// requests UNIMPLEMENTED (no method is known).
	Handler HandlerFunc
	// Authorize is the per-method policy evaluated with the bound principal
	// before handler effects. Nil selects DenyAllAuthorize. It and
	// AuthorizedRequestBudget run in frame order and must honor cancellation.
	Authorize AuthorizeFunc
	// RequestBudget optionally caps live application requests before Authorize. Nil
	// preserves wire/default/MaxTimeout selection. See RequestBudgetFunc for the
	// pure, prompt selector contract and zero/negative duration semantics.
	RequestBudget RequestBudgetFunc
	// AuthorizedRequestBudget optionally applies a further cap after Authorize
	// succeeds, before Handler. It runs within the original execution charge.
	AuthorizedRequestBudget AuthorizedRequestBudgetFunc
	// Deprecated: Setting this field has no effect. Admission is always
	// ordered per connection; handlers remain concurrent.
	SerializeAdmission bool
	// DefaultTimeout applies when a request passes timeoutMs zero. Zero
	// selects DefaultRPCTimeout. Values must be positive and at most 24h;
	// the effective call budget is clamped by MaxTimeout.
	DefaultTimeout time.Duration
	// MaxConcurrent caps outstanding calls per connection. Zero selects
	// DefaultConcurrentRPCs. Supported values are 16..1024; larger values fail as
	// InvalidArgument. Excess calls fail with ResourceExhausted while
	// the connection stays usable.
	MaxConcurrent int
	// WriteTimeout bounds each post-handshake transport Send. Zero selects
	// ten seconds. A failed or timed-out write terminates the connection.
	// One writer sends FIFO snapshots independently of the session loop.
	// Queued plus active writes are capped at WriterCapacity and 8 MiB per
	// connection. Selected RPC results can wait for writer capacity (at most
	// MaxConcurrent results and 8 MiB); exhausting that bound terminates Serve
	// with RESOURCE_EXHAUSTED.
	// Transports must honor their contexts and interrupt I/O on Close.
	WriteTimeout time.Duration
	// MaxTimeout clamps requested call budgets. Zero selects 120 seconds.
	MaxTimeout time.Duration
	// HandshakeTimeout bounds hello, authentication, and ready. Zero selects 5s.
	HandshakeTimeout time.Duration
	// WriterCapacity bounds queued plus active writer frames. Zero selects 256.
	WriterCapacity int
	// ExecutionBudget bounds authentication and handler callbacks
	// across all connections served by this factory. Nil uses the process-wide
	// 1024-slot budget. External work spawned by a callback must be joined before return.
	// A shared budget also retains one policy-only slot to check withdrawal
	// when no execution slot is available. That slot cannot run a handler.
	ExecutionBudget *ExecutionBudget
	// OutputBudget optionally reserves logical request and output bytes after
	// authorization, before Handler. Exhaustion answers ResourceExhausted
	// without running Handler. Nil leaves ordinary result limits unchanged.
	OutputBudget *OutputBudget
}

// resolveHostConfig validates factory settings and owns fixed terminal policies
// before any per-connection core or application callback can start.
func resolveHostConfig(cfg HostConfig) (resolvedHostConfig, error) {
	out := resolvedHostConfig{
		minVersion:              cfg.MinVersion,
		maxVersion:              cfg.MaxVersion,
		policy:                  cfg.Policy,
		channelPolicy:           cfg.ChannelPolicy,
		handler:                 cfg.Handler,
		authorize:               cfg.Authorize,
		requestBudget:           cfg.RequestBudget,
		authorizedRequestBudget: cfg.AuthorizedRequestBudget,
		timeout:                 cfg.DefaultTimeout,
		maxPending:              cfg.MaxConcurrent,
		writeTimeout:            cfg.WriteTimeout,
		maxTimeout:              cfg.MaxTimeout,
		handshakeTimeout:        cfg.HandshakeTimeout,
		writerCapacity:          cfg.WriterCapacity,
		executions:              cfg.ExecutionBudget,
		outputBudget:            cfg.OutputBudget,
	}
	if out.authorize == nil {
		out.authorize = DenyAllAuthorize
	}
	if out.minVersion == 0 {
		out.minVersion = MinSupportedVersion
	}
	if out.maxVersion == 0 {
		out.maxVersion = MaxSupportedVersion
	}
	if out.minVersion > out.maxVersion {
		return resolvedHostConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: host min_version exceeds max_version")
	}
	if out.minVersion > MaxSupportedVersion || out.maxVersion < MinSupportedVersion {
		return resolvedHostConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: host range has no supported version")
	}
	if len(cfg.TerminalMethods) != 0 {
		out.terminalMethods = make(map[string]TerminalMethodPolicy, len(cfg.TerminalMethods))
		for method, policy := range cfg.TerminalMethods {
			// Rust reference: Validate the declared observation bound and size for the widest negotiable version and any RPC ID.
			// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L1023-L1046
			if ValidateMethod(method) != nil || reservedProfileMethod(method) || policy.Authority == nil ||
				policy.ObservationTimeout < 100*time.Millisecond || policy.ObservationTimeout > time.Second {
				return resolvedHostConfig{}, terminalFailure()
			}
			if _, err := policy.reserveFrames(min(out.maxVersion, MaxSupportedVersion), math.MaxUint64); err != nil {
				return resolvedHostConfig{}, err
			}
			policy.SuccessPayload = bytes.Clone(policy.SuccessPayload)
			if policy.OutcomePayloads != nil {
				payloads := make([][]byte, len(policy.OutcomePayloads))
				for i, payload := range policy.OutcomePayloads {
					payloads[i] = bytes.Clone(payload)
				}
				policy.OutcomePayloads = payloads
			}
			out.terminalMethods[method] = policy
		}
	}
	if out.writeTimeout == 0 {
		out.writeTimeout = sessionWriteTimeout
	}
	if out.writeTimeout < 0 || out.writeTimeout > maxConfigTimeout {
		return resolvedHostConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: host write timeout must be positive")
	}
	if out.timeout == 0 {
		out.timeout = DefaultRPCTimeout
	}
	if out.timeout <= 0 {
		return resolvedHostConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: host default timeout must be positive")
	}
	if out.timeout > maxConfigTimeout {
		return resolvedHostConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: host default timeout exceeds max")
	}
	if err := resolveRuntimeLimits(&out.maxTimeout, &out.handshakeTimeout, &out.writerCapacity); err != nil {
		return resolvedHostConfig{}, err
	}
	if out.maxPending == 0 {
		out.maxPending = DefaultConcurrentRPCs
	}
	if out.maxPending < MaxConcurrentRPCs {
		return resolvedHostConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: host max concurrent must be at least 16")
	}
	if out.maxPending > MaxHostConcurrentRPCs {
		return resolvedHostConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: host max concurrent exceeds max")
	}
	if out.executions == nil {
		out.executions = processExecutionBudget
	} else if out.executions.slots == nil {
		return resolvedHostConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: invalid execution budget")
	}
	if out.outputBudget != nil && out.outputBudget.capacity == 0 {
		return resolvedHostConfig{}, NewRpcError(ErrorCodeInvalidArgument, "syntra: invalid output budget")
	}
	return out, nil
}

// Host is a responder-side Syntra session factory. The zero value is
// invalid; construct with OpenHost. A Host is safe for concurrent Serve
// calls (one per connection) and NotifyAll broadcasts.
type Host struct {
	cfg resolvedHostConfig

	mu              sync.Mutex
	conns           map[*hostConn]struct{}
	liveDiagnostics map[string]struct{}
	closed          bool
	owned           sync.WaitGroup // Serve and every callback or I/O task it starts
	done            chan struct{}
}

// hostConn tracks one served connection for broadcast and teardown.
// wake lets a graceful fence wake the Serve pump without inbound traffic.
type hostConn struct {
	core                 hostCore
	cancels              map[uint64]*callCancel
	wake                 chan struct{}
	stop                 context.CancelFunc // registered before Close can observe this connection
	serveDone            <-chan struct{}    // cancelled serving context
	completed            chan *callCancel   // one completion per retained worker
	workers              int                // Serve-owned; released only when the callback actually returns
	running              int                // handler admission slots, guarded by Host.mu
	callbackFailure      *RpcError          // local fatal callback failure, guarded by Host.mu
	admissionTail        <-chan struct{}    // Serve-owned tail of admitted policy workers
	principal            string             // bound at handshake; used by Authorize before handler effects
	connectionID         string             // live diagnostic registry key, guarded by Host.mu
	version              uint32             // negotiated once during handshake
	transport            Transport          // owned by Serve; Close interrupts I/O
	grace                *graceful.Session  // optional native per-peer join owner
	writer               *hostWriter        // published under Host.mu after Ready
	closing              bool               // guarded by Host.mu; fences egress before cleanup
	gracefulDrain        chan struct{}      // guarded by Host.mu; nil until requested
	gracefulComplete     bool               // guarded by Host.mu
	terminalFenced       atomic.Bool        // one-way admission/ordinary-egress fence
	terminal             *TerminalPermit    // guarded by Host.mu
	authorizationRevoked bool               // sticky at observation, not deferred completion
	terminalCloseStarted bool               // guarded by Host.mu; at most one retained close join
}

const (
	hostWriterMaxFrames = 256
	hostWriterMaxBytes  = 8 << 20
	hostWriterDrainTime = 200 * time.Millisecond
	hostWriterJoinTime  = time.Second
)

// hostWriter is the sole post-handshake sender. Admission snapshots output
// without waiting for I/O. A selected result can wait for a slot without
// becoming an outbound frame. count/bytes include the active Send; neither
// a writer slot nor a selected result acknowledges delivery to the peer.
type hostWriter struct {
	transport Transport
	timeout   time.Duration
	capacity  int
	resultCap int
	ctx       context.Context
	stop      context.CancelFunc
	frames    chan hostOutput
	fatal     chan error
	done      chan struct{}

	mu                  sync.Mutex
	accepting           bool
	fenced              bool // suppress all unstarted ordinary output
	notificationsFenced bool
	count               int
	bytes               int
	pending             []hostOutput // selected results waiting for a writer slot, not encoded frames
	pendingBytes        int
	failure             error
	idle                chan struct{} // closed only when every admitted Send has finished
	space               chan struct{} // allocated only while admission is waiting
}

func newHostWriter(t Transport, timeout time.Duration) *hostWriter {
	return newBoundedHostWriter(t, timeout, DefaultQueueCapacity, DefaultConcurrentRPCs)
}

func newBoundedHostWriter(t Transport, timeout time.Duration, capacity, resultCap int) *hostWriter {
	ctx, stop := context.WithCancel(context.Background())
	idle := make(chan struct{})
	close(idle)
	w := &hostWriter{
		transport: t, timeout: timeout, capacity: capacity, resultCap: resultCap, ctx: ctx, stop: stop,
		frames: make(chan hostOutput, capacity), fatal: make(chan error, 1),
		done: make(chan struct{}), accepting: true, idle: idle,
	}
	go w.run()
	return w
}

// failLocked publishes at most one fatal error; callers hold mu.
func (w *hostWriter) failLocked(err error) {
	if w.failure == nil {
		w.failure = err
		w.accepting = false
		w.signalSpaceLocked()
		w.fatal <- err
	}
}

// enqueue admits an owned frame snapshot without blocking on carrier progress.
func (w *hostWriter) enqueue(frame []byte) error {
	return w.enqueueOutput(hostOutput{frame: frame})
}

// enqueueOutput takes the delivery reference even if admission fails.
func (w *hostWriter) enqueueOutput(out hostOutput) error {
	return w.enqueueOutputUntil(nil, out)
}

// An ordinary enqueue is nonblocking. A withdrawal may wait for already
// selected output to free space, but only under its single drain deadline.
//
// Rust reference: An already selected result stays immutable under writer backpressure; the bounded pending FIFO is a Go-specific queue.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1811-L1853
func (w *hostWriter) enqueueOutputUntil(ctx context.Context, out hostOutput) error {
	defer func() { out.reservation.release() }()
	w.mu.Lock()
	defer w.mu.Unlock()
	size := out.size()
	for {
		if w.fenced || w.notificationsFenced && out.notification {
			return nil
		}
		if w.failure != nil {
			return w.failure
		}
		if !w.accepting {
			return NewRpcError(ErrorCodeFailedPrecondition, "syntra: host writer admission closed")
		}
		if ctx != nil && ctx.Err() != nil {
			return NewRpcError(ErrorCodeUnavailable, "syntra: host write drain incomplete")
		}
		if len(w.pending) == 0 && !w.fullLocked(size) {
			if out.result == nil {
				out.frame = bytes.Clone(out.frame)
			} else if err := out.encodeResult(); err != nil {
				return err
			}
			w.admitLocked(out)
			break
		}
		if out.result == nil {
			err := NewRpcError(ErrorCodeResourceExhausted, "syntra: host write backlog full")
			w.failLocked(err)
			return err
		}
		if len(w.pending) < w.resultCap && size <= hostWriterMaxBytes-w.pendingBytes {
			out.snapshotResult()
			w.pending = append(w.pending, out)
			w.pendingBytes += size
			break
		}
		if ctx == nil {
			err := NewRpcError(ErrorCodeResourceExhausted, "syntra: host selected result backlog full")
			w.failLocked(err)
			return err
		}
		if w.space == nil {
			w.space = make(chan struct{})
		}
		wait := w.space
		w.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
		}
		w.mu.Lock()
	}
	out.reservation = nil
	return nil
}

func (w *hostWriter) signalSpaceLocked() {
	if w.space != nil {
		close(w.space)
		w.space = nil
	}
}

func (w *hostWriter) fullLocked(n int) bool {
	return w.count >= w.capacity || n > hostWriterMaxBytes-w.bytes
}

func (w *hostWriter) admitLocked(out hostOutput) {
	if w.count == 0 {
		w.idle = make(chan struct{})
	}
	w.queueLocked(out)
}

func (w *hostWriter) queueLocked(out hostOutput) {
	w.count++
	w.bytes += len(out.frame)
	w.frames <- out // count includes the active write, so this cannot block
}

func (w *hostWriter) finishLocked(out hostOutput) {
	out.reservation.release()
	w.count--
	w.bytes -= len(out.frame)
	for len(w.pending) != 0 && !w.fenced && w.ctx.Err() == nil && w.failure == nil {
		next := w.pending[0]
		size := next.size()
		if w.fullLocked(size) {
			break
		}
		if err := next.encodeResult(); err != nil {
			w.failLocked(err)
			break
		}
		w.pendingBytes -= size
		w.pending[0] = hostOutput{}
		w.pending = w.pending[1:]
		if len(w.pending) == 0 {
			w.pending = nil
		}
		w.queueLocked(next) // preserve the existing idle channel through promotion
	}
	w.signalSpaceLocked()
	if w.count == 0 {
		close(w.idle)
	}
}

func (w *hostWriter) discardPendingLocked() {
	for _, out := range w.pending {
		out.reservation.release()
	}
	w.pending, w.pendingBytes = nil, 0
}

func (w *hostWriter) err() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.failure
}

// run serializes complete sends and retains each charge through send completion.
//
// Rust reference: Writer ownership keeps the operation charge live through record I/O and backpressure, not just until dequeue.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_execution.rs#L212-L225
func (w *hostWriter) run() {
	defer close(w.done)
	defer func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.accepting = false
		w.signalSpaceLocked()
		w.discardPendingLocked()
		for len(w.frames) > 0 {
			w.finishLocked(<-w.frames)
		}
	}()
	for {
		select {
		case <-w.ctx.Done():
			return
		case out := <-w.frames:
			w.mu.Lock()
			stopping := w.ctx.Err() != nil || w.failure != nil
			if stopping || w.fenced || w.notificationsFenced && out.notification {
				w.finishLocked(out)
				w.mu.Unlock()
				if stopping {
					return
				}
				continue
			}
			w.mu.Unlock()
			ctx, stop := context.WithTimeout(w.ctx, w.timeout)
			var err error
			if out.notification {
				err = sendPreparedFrame(ctx, w.transport, func() []byte {
					w.mu.Lock()
					defer w.mu.Unlock()
					if w.notificationsFenced || w.fenced || w.failure != nil {
						return nil
					}
					// Beyond this handoff, the carrier may already have
					// used a nonce. Withdrawal cannot retract this frame.
					return out.frame
				})
			} else {
				err = w.transport.Send(ctx, out.frame)
			}
			stop()
			w.mu.Lock()
			if err != nil && w.ctx.Err() == nil {
				w.failLocked(NewRpcError(ErrorCodeUnavailable, fmt.Sprintf("syntra: send: %v", err)))
			}
			w.finishLocked(out)
			w.mu.Unlock()
			if err != nil {
				return
			}
		}
	}
}

// drain seals admission and waits for actual Send completions, including the
// active write. It is used only on terminal paths, after cancelling callbacks.
func (w *hostWriter) drain(ctx context.Context) error {
	w.mu.Lock()
	w.accepting = false
	w.signalSpaceLocked()
	idle := w.idle
	w.mu.Unlock()
	select {
	case <-idle:
		if err := w.err(); err != nil {
			return err
		}
		if w.ctx.Err() != nil {
			return NewRpcError(ErrorCodeUnavailable, "syntra: host writer stopped before drain")
		}
		return nil
	case <-w.fatal:
		return w.err()
	case <-ctx.Done():
		return NewRpcError(ErrorCodeUnavailable, "syntra: host write drain incomplete")
	}
}

// shutdown cancels Send, closes the owned transport, and joins the sole writer.
// The join has a hard bound for transports violating the cancellation/Close
// contract; conforming transports leave no writer goroutine behind.
func (w *hostWriter) shutdown() error {
	w.mu.Lock()
	w.accepting = false
	w.signalSpaceLocked()
	w.mu.Unlock()
	w.stop()
	_ = w.transport.Close()
	timer := time.NewTimer(hostWriterJoinTime)
	defer timer.Stop()
	select {
	case <-w.done:
		return nil
	case <-timer.C:
		return NewRpcError(ErrorCodeUnavailable, "syntra: host writer did not stop")
	}
}

// callCancel is the abandon handle for one in-flight handler. Pointer identity
// ensures stale completions cannot regain ownership after their entry is removed.
type callCancel struct {
	stop   context.CancelFunc
	id     uint64
	result chan *RpcResult // one completion; publish before notifying Serve
	// authRevoked marks an Authorize Unauthenticated denial (expired/revoked
	// bound principal). Serve cancels other callbacks and attempts a bounded
	// drain of the per-RPC UNAUTHENTICATED error, then terminates per
	// SNTR-AUTH-008/SNTR-ASEC-006. PermissionDenied denials keep the
	// connection usable per SNTR-AUTH-009.
	authRevoked atomic.Bool
}

// publishAuthorizationRevocation makes an observed host-policy withdrawal
// connection-wide immediately. Receipt reservation, selection and handoff share
// Host.mu with this publication; consuming a callback completion is not evidence
// that the denial first became visible. Ordinary denial draining remains owned
// by finishReadyHandler, preserving the default withdrawal path.
//
// Rust reference: Publish sticky withdrawal before releasing admission, even when an elapsed deadline wins the individual RPC.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1454-L1481
func (h *Host) publishAuthorizationRevocation(hc *hostConn, cc *callCancel) {
	h.mu.Lock()
	if h.closed || hc.authorizationRevoked || hc.closing && hc.gracefulDrain == nil {
		h.mu.Unlock()
		return
	}
	select {
	case <-hc.serveDone:
		h.mu.Unlock()
		return
	default:
	}
	hc.authorizationRevoked = true
	h.unbindDiagnosticLocked(hc)
	cc.authRevoked.Store(true)
	if w := hc.writer; w != nil {
		w.mu.Lock()
		w.notificationsFenced = true
		w.signalSpaceLocked()
		w.mu.Unlock()
	}
	hc.core.withdrawPrincipal(cc.id)
	for _, sibling := range hc.cancels {
		if sibling != cc {
			sibling.stop()
		}
	}
	p := hc.terminal
	if p != nil {
		p.Fail(terminalFailure())
	}
	h.mu.Unlock()
	if p != nil && p.stopIO != nil {
		p.stopIO()
	}
}

// OpenHost creates a responder session factory. It validates the config
// and opens nothing per connection yet; each Serve call opens and closes
// exactly one core.
func OpenHost(cfg HostConfig) (*Host, error) {
	rcfg, err := resolveHostConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Host{cfg: rcfg, conns: make(map[*hostConn]struct{}), liveDiagnostics: make(map[string]struct{}), done: make(chan struct{})}, nil
}

func (h *Host) unbindDiagnosticLocked(hc *hostConn) {
	delete(h.liveDiagnostics, hc.connectionID)
	hc.connectionID = ""
}

// Serve runs one connection on t: exactly one ClientHello first, exactly
// one terminal handshake outcome (ServerReady or handshake error +
// close), then validated dispatch until ctx ends, the transport fails, a
// fatal protocol violation arrives, or the Host closes. Unknown methods
// answer UNIMPLEMENTED; handler failures answer their mapped code; the
// connection stays usable. When HostConfig.Authorize is set it is checked
// with the bound principal before handler effects on every call; denials
// answer generic Unauthenticated/PermissionDenied. PermissionDenied keeps
// the connection usable; Unauthenticated (expired/revoked binding) cancels
// callbacks, attempts a bounded drain of the per-RPC error, then closes per
// SNTR-AUTH-008/SNTR-ASEC-006. A nil Authorize denies every method. ctx
// end cancels in-flight handlers and closes the connection. Serve returns
// nil on a clean handshake-completed close and the fatal error otherwise.
// The entire handshake, including Policy, has a five-second deadline
// shortened by ctx. Policy and Transport must honor their contexts.
// Serve owns t and closes it on every terminal path.
// Transport.Recv MUST return promptly when its context ends; teardown
// waits at most handlerShutdownGrace for a violating Recv before
// abandoning the pump (the leaked Recv goroutine exits when Recv finally
// returns). On teardown Serve cancels callbacks and drains completions
// for up to one second; callbacks that ignore cancellation cannot send a
// late result or access the closed connection core.
func (h *Host) Serve(ctx context.Context, t Transport) error {
	if h == nil {
		return NewRpcError(ErrorCodeInternal, "syntra: nil host")
	}
	if t == nil {
		return NewRpcError(ErrorCodeInvalidArgument, "syntra: nil transport")
	}
	t = &ownedTransport{Transport: t}
	defer t.Close()
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: host closed")
	}
	h.owned.Add(1)
	h.mu.Unlock()
	defer func() { _ = t.Close(); h.owned.Done() }()

	core, err := newHostCore(h.cfg)
	if err != nil {
		return err
	}
	serveCtx, stop := context.WithCancel(ctx)
	defer stop()
	hc := &hostConn{
		core: core, cancels: make(map[uint64]*callCancel), wake: make(chan struct{}, 1),
		stop: stop, serveDone: serveCtx.Done(), completed: make(chan *callCancel, h.cfg.maxPending+1),
		transport: t, grace: graceful.FromContext(ctx),
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = core.close()
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: host closed")
	}
	h.conns[hc] = struct{}{}
	h.mu.Unlock()
	defer func() {
		stop()
		h.mu.Lock()
		hc.closing = true
		h.unbindDiagnosticLocked(hc)
		delete(h.conns, hc)
		h.mu.Unlock()
		_ = t.Close()
		h.cancelHandlers(hc, nil, true)
		h.drainHandlers(hc)
		_ = core.close()
	}()

	if err := h.serveHandshake(serveCtx, t, hc); err != nil {
		return err
	}
	return h.serveLoop(serveCtx, t, hc)
}

// serveHandshake runs the hello/policy/ready exchange.
//
// Rust reference: Select the version before authenticating the explicit credential; Go's ChannelPolicy also receives confirmed binding evidence.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1104-L1166
func (h *Host) serveHandshake(ctx context.Context, t Transport, hc *hostConn) error {
	ctx, stop := context.WithTimeout(ctx, h.cfg.handshakeTimeout)
	defer stop()
	raw, err := t.Recv(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return NewRpcError(ErrorCodeUnavailable, fmt.Sprintf("syntra: handshake recv: %v", err))
	}
	hello, uerr := unmarshalSessionFrame(raw)
	if uerr != nil {
		return uerr
	}
	if BodyKindOf(hello) != BodyKindHello {
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: first frame must be hello")
	}
	version, herr := hc.core.acceptHello(raw)
	if herr != nil {
		return herr
	}
	hc.version = version
	credential := hello.GetHello().GetCredential()
	// Rust reference: Reject matching live diagnostics before credential policy.
	// The registry here is this Host only, never shared across Host instances.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1149-L1166
	if len(credential) != 0 && len(credential) <= MaxConnectionIDBytes {
		h.mu.Lock()
		_, matches := h.liveDiagnostics[string(credential)]
		h.mu.Unlock()
		if matches {
			return NewRpcError(ErrorCodeUnauthenticated, "syntra: credential not accepted")
		}
	}
	var verify func() (string, error)
	if h.cfg.channelPolicy != nil {
		provider, ok := t.(ChannelIdentityProvider)
		if !ok {
			return NewRpcError(ErrorCodeUnauthenticated, "syntra: confirmed channel required")
		}
		identity, confirmed := provider.ChannelIdentity()
		if !confirmed {
			return NewRpcError(ErrorCodeUnauthenticated, "syntra: confirmed channel required")
		}
		verify = func() (string, error) { return h.cfg.channelPolicy(ctx, identity, credential) }
	} else {
		if h.cfg.policy == nil {
			return NewRpcError(ErrorCodeUnauthenticated, "syntra: no credential policy configured")
		}
		verify = func() (string, error) { return h.cfg.policy(ctx, credential) }
	}
	if !h.cfg.executions.acquire() {
		return NewRpcError(ErrorCodeResourceExhausted, "syntra: too many live callbacks")
	}
	type authResult struct {
		principal string
		err       error
	}
	verified := make(chan authResult, 1)
	release := h.ownPeerWork(hc)
	go func() {
		defer release()
		var result authResult
		if !invokeHostCallback(func() { result.principal, result.err = verify() }) {
			result.err = NewRpcError(ErrorCodeInternal, "syntra: credential policy panicked")
		}
		h.cfg.executions.release()
		verified <- result
	}()
	var principal string
	var perr error
	select {
	case result := <-verified:
		principal, perr = result.principal, result.err
	case <-ctx.Done():
		return ctx.Err()
	}
	hello = nil
	raw = nil
	if err := ctx.Err(); err != nil {
		return err
	}
	if perr != nil {
		var rerr *RpcError
		if errors.As(perr, &rerr) {
			return rerr
		}
		return NewRpcError(ErrorCodeInternal, "syntra: credential policy failed")
	}
	if principal == "" {
		return NewRpcError(ErrorCodeUnauthenticated, "syntra: credential not accepted")
	}
	readyFrame, connectionID, aerr := hc.core.authComplete(principal)
	if aerr != nil {
		return aerr
	}
	h.mu.Lock()
	if h.closed || hc.closing || ctx.Err() != nil {
		h.mu.Unlock()
		return NewRpcError(ErrorCodeUnavailable, "syntra: connection closed during authentication")
	}
	if _, live := h.liveDiagnostics[connectionID]; live {
		h.mu.Unlock()
		return NewRpcError(ErrorCodeInternal, "syntra: connection ID unavailable")
	}
	// Rust reference: Bind a live diagnostic before making Ready visible.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1218-L1240
	h.liveDiagnostics[connectionID] = struct{}{}
	hc.connectionID = connectionID
	hc.principal = principal
	h.mu.Unlock()
	if serr := t.Send(ctx, readyFrame); serr != nil {
		if errors.Is(serr, context.Canceled) || errors.Is(serr, context.DeadlineExceeded) {
			return serr
		}
		return NewRpcError(ErrorCodeUnavailable, fmt.Sprintf("syntra: handshake send: %v", serr))
	}
	return nil
}

// serveLoop dispatches validated requests until the connection ends.
// The sole writer makes progress independently, and a reap tick selects
// deadline results even when the peer is silent.
func (h *Host) serveLoop(ctx context.Context, t Transport, hc *hostConn) (serveErr error) {
	writer := newBoundedHostWriter(t, h.cfg.writeTimeout, h.cfg.writerCapacity, h.cfg.maxPending)
	releaseWriter := h.ownPeerWork(hc)
	go func() { defer releaseWriter(); <-writer.done }()
	h.mu.Lock()
	hc.writer = writer
	// Move any broadcasts accepted during Ready before exposing this writer
	// to live notification admission. Both use the same frame capacity.
	initialFlush := h.flush(ctx, t, hc)
	if initialFlush == nil {
		defer h.bindGracefulLocked(hc)()
	}
	h.mu.Unlock()
	pumpCtx, pumpStop := context.WithCancel(ctx)
	var recvDone chan struct{}
	defer func() {
		h.mu.Lock()
		if serveErr == nil && hc.callbackFailure != nil {
			serveErr = hc.callbackFailure
		}
		hc.closing = true
		h.unbindDiagnosticLocked(hc)
		graceful := hc.gracefulDrain != nil
		h.mu.Unlock()
		recordGracefulFailure(hc.grace, serveErr)
		if ctx.Err() != nil && serveErr == nil && !graceful {
			h.gracefulDrain(ctx, t, hc)
		}
		hc.stop()
		h.cancelHandlers(hc, nil, true)
		pumpStop()
		if err := writer.shutdown(); serveErr == nil && err != nil {
			serveErr = err
		}
		if recvDone != nil {
			// Close and cancellation release conforming readers immediately.
			// Bound the join for readers that violate their context contract.
			select {
			case <-recvDone:
			case <-time.After(handlerShutdownGrace):
			}
		}
	}()
	if initialFlush != nil {
		return initialFlush
	}
	recvCh := make(chan recvResult, 1)
	recvDone = make(chan struct{})
	releaseReader := h.ownPeerWork(hc)
	go func() {
		defer releaseReader()
		defer close(recvDone)
		for {
			raw, receipt, err := recvWithReceipt(pumpCtx, t)
			select {
			case recvCh <- recvResult{raw: raw, err: err, receivedAt: receipt.ReceivedAt(), receipt: receipt.receipt}:
			case <-pumpCtx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	ticker := time.NewTicker(pumpTick)
	defer ticker.Stop()
	for {
		if ctx.Err() == nil {
			if err := writer.err(); err != nil {
				return err
			}
			if err := h.checkGraceful(hc); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-writer.fatal:
			if ctx.Err() != nil {
				return nil
			}
			return err
		case cc := <-hc.completed:
			hc.workers--
			if err := h.finishReadyHandler(ctx, t, hc, cc); err != nil {
				return err
			}
		case <-hc.wake:
			if err := h.flush(ctx, t, hc); err != nil {
				h.cancelHandlers(hc, nil, true)
				return err
			}
		case <-ticker.C:
			h.reapHandlers(ctx, hc)
			if err := h.flush(ctx, t, hc); err != nil {
				h.cancelHandlers(hc, nil, true)
				return err
			}
		case r := <-recvCh:
			if r.err != nil {
				h.cancelHandlers(hc, nil, true)
				if ctx.Err() != nil || errors.Is(r.err, context.Canceled) || errors.Is(r.err, context.DeadlineExceeded) {
					return nil
				}
				var rerr *RpcError
				if errors.As(r.err, &rerr) {
					return r.err
				}
				if errors.Is(r.err, io.EOF) {
					return nil
				}
				return NewRpcError(ErrorCodeUnavailable, fmt.Sprintf("syntra: recv: %v", r.err))
			}
			responses, cancelIDs, fatal := h.classifyInbound(hc, r)
			if fatal != nil {
				h.cancelHandlers(hc, nil, true)
				return fatal
			}
			for _, id := range cancelIDs {
				if err := h.cancelHandler(ctx, t, hc, id); err != nil {
					return err
				}
			}
			for _, resp := range responses {
				if serr := writer.enqueue(resp); serr != nil {
					h.cancelHandlers(hc, nil, true)
					if ctx.Err() != nil {
						return nil
					}
					return serr
				}
			}
			for {
				id, req, ok := hc.core.takePending()
				if !ok {
					break
				}
				if err := h.dispatch(ctx, t, hc, id, req); err != nil {
					return err
				}
			}
			h.reapHandlers(ctx, hc)
			if err := h.flush(ctx, t, hc); err != nil {
				h.cancelHandlers(hc, nil, true)
				return err
			}
		}
	}
}

// classifyInbound publishes a fatal decision before a competing first terminal
// handoff can take Host.mu. The driver interrupt may not run under that lock.
func (h *Host) classifyInbound(hc *hostConn, r recvResult) ([][]byte, []uint64, *RpcError) {
	h.mu.Lock()
	responses, cancelIDs, fatal := hc.core.onFrameReceipt(r.raw, r.receipt)
	var p *TerminalPermit
	if fatal != nil {
		hc.closing = true
		p = hc.terminal
		if p != nil {
			p.Fail(fatal)
		}
	}
	h.mu.Unlock()
	if p != nil && p.stopIO != nil {
		p.stopIO()
	}
	return responses, cancelIDs, fatal
}

// validHandlerResult accepts either validated terminal outcome.
func validHandlerResult(res *RpcResult) bool {
	return res != nil && ValidateResult(res) == nil
}

// validSuccess reports whether res carries a validated success payload.
func validSuccess(res *RpcResult) bool {
	if !validHandlerResult(res) {
		return false
	}
	_, ok := res.GetOutcome().(*syntrav1.RpcResult_Payload)
	return ok
}

// An absent optional profile must not be advertised by an application handler.
func reservedProfileMethod(method string) bool {
	return strings.HasPrefix(method, "/syntra.v1.UpdateRecovery/")
}

// invokeHostCallback reports whether a callback returned without panicking.
// Never inspect or report the panic value, which may contain credentials.
//
// Rust reference: Capture unwind at the policy worker boundary while retaining ownership through cleanup. Rust may resume the unwind in an owning task; Go surfaces a local, sanitized error.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump/policy_jobs.rs#L119-L141
func invokeHostCallback(call func()) (returned bool) {
	defer func() { _ = recover() }()
	call()
	return true
}

// failCallbackLocked fences output and records the first local callback failure.
// Callers hold Host.mu.
//
// Rust reference: A panic closes the affected connection and releases worker ownership, without selecting an application result.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1751-L1785
func (h *Host) failCallbackLocked(hc *hostConn, failure *RpcError) {
	if hc.callbackFailure != nil {
		return
	}
	hc.callbackFailure, hc.closing = failure, true
	if hc.terminal != nil {
		hc.terminal.Fail(failure)
	}
	hc.writer.mu.Lock()
	hc.writer.failLocked(failure)
	hc.writer.stop()
	hc.writer.mu.Unlock()
	hc.stop()
}

// dispatch retains one policy worker beyond the handler limit. A callback
// running after cancellation keeps its charge until return.
//
// Rust reference: One ordered gate holds FIFO through request authorization and the authorized budget selector, not through handler execution.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L879-L906
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1320-L1393
func (h *Host) dispatch(ctx context.Context, t Transport, hc *hostConn, id uint64, req *RpcRequest) error {
	h.mu.Lock()
	retiring := h.closed || hc.closing && hc.gracefulDrain == nil || hc.authorizationRevoked || hc.terminalFenced.Load()
	h.mu.Unlock()
	if retiring {
		return nil
	}
	// Consume available completions before applying the policy-worker bound.
drain:
	for {
		select {
		case cc := <-hc.completed:
			hc.workers--
			if err := h.finishReadyHandler(ctx, t, hc, cc); err != nil {
				return err
			}
		default:
			break drain
		}
	}
	receipt, deadline, pending := hc.core.callReceipt(id)
	if !pending {
		return nil
	}
	var budget RequestBudget
	if !invokeHostCallback(func() {
		budget = selectRequestBudget(receipt, deadline, ctx, h.cfg.requestBudget, hc.principal, req)
	}) {
		failure := NewRpcError(ErrorCodeInternal, "syntra: request budget policy panicked")
		h.mu.Lock()
		h.failCallbackLocked(hc, failure)
		h.mu.Unlock()
		return failure
	}
	hc.core.setRequestBudget(id, budget)
	deadline = budget.Deadline()
	if budget.Err() != nil || ctx.Err() != nil {
		return h.answer(ctx, t, hc, id, NewWireErrorResult(ErrorCodeDeadlineExceeded, "syntra: deadline exceeded"))
	}
	method := req.GetMethod()
	if reservedProfileMethod(method) {
		return h.answer(ctx, t, hc, id, NewWireErrorResult(ErrorCodeUnimplemented, "syntra: unsupported optional profile"))
	}
	hctx, stop := context.WithDeadline(ctx, deadline)
	hctx = context.WithValue(hctx, requestBudgetKey{}, budget)
	cc := &callCancel{stop: stop, id: id, result: make(chan *RpcResult, 1)}
	h.mu.Lock()
	if h.closed || hc.closing && hc.gracefulDrain == nil || hc.authorizationRevoked || hc.terminalFenced.Load() {
		h.mu.Unlock()
		stop()
		return nil
	}
	if hc.workers >= h.cfg.maxPending+1 {
		h.mu.Unlock()
		stop()
		return h.answer(ctx, t, hc, id, NewWireErrorResult(ErrorCodeResourceExhausted, "syntra: too many policy workers"))
	}
	executions := h.cfg.executions
	primary := executions.acquire()
	probe := !primary && executions.policyProbe.CompareAndSwap(false, true)
	if !primary && !probe {
		h.mu.Unlock()
		stop()
		return h.answer(ctx, t, hc, id, NewWireErrorResult(ErrorCodeResourceExhausted, "syntra: policy capacity exhausted"))
	}
	hc.cancels[id] = cc
	h.mu.Unlock()
	hc.workers++
	prior := hc.admissionTail
	turn := make(chan struct{})
	hc.admissionTail = turn
	authorize := h.cfg.authorize
	principal := hc.principal
	handler := h.cfg.handler
	releaseWork := h.ownPeerWork(hc)
	go func() {
		defer releaseWork()
		var out *RpcResult
		var running, terminalHandled bool
		var callbackPanic string
		finishAdmission := func() {
			if turn != nil {
				if probe {
					executions.policyProbe.Store(false)
				}
				close(turn)
				turn = nil
			}
		}
		defer func() {
			if callbackPanic != "" {
				_ = recover()
			}
			h.mu.Lock()
			if callbackPanic != "" && ctx.Err() == nil {
				h.failCallbackLocked(hc, NewRpcError(ErrorCodeInternal, callbackPanic))
			}
			if running {
				hc.running--
			}
			if primary {
				executions.release()
			}
			if callbackPanic == "" && !terminalHandled && hc.callbackFailure == nil && hc.cancels[id] == cc && (!hc.authorizationRevoked || cc.authRevoked.Load()) {
				hc.core.selectResult(id, out)
				cc.result <- out
			}
			h.mu.Unlock()
			finishAdmission()
			stop()
			// Capacity covers ALL admitted callbacks, even if Serve has
			// finished its bounded shutdown drain. This never blocks a late
			// worker or lets it access a destroyed core or closed transport.
			hc.completed <- cc
		}()
		if prior != nil {
			select {
			case <-prior:
			case <-ctx.Done():
			}
		}
		h.mu.Lock()
		out = h.callFailureLocked(hctx, hc, cc, budget)
		h.mu.Unlock()
		if out == nil && !ordinaryWorkAllowed(t) {
			out = NewWireErrorResult(ErrorCodeUnavailable, "syntra: connection retiring")
		}
		if out == nil && authorize != nil {
			callbackPanic = "syntra: authorization policy panicked"
			aerr := authorize(hctx, principal, method)
			callbackPanic = ""
			if aerr != nil {
				var rerr *RpcError
				typed := errors.As(aerr, &rerr) && rerr != nil
				revoked := typed && rerr.Code == ErrorCodeUnauthenticated
				if revoked {
					h.publishAuthorizationRevocation(hc, cc)
				}
				if hctx.Err() != nil {
					out = NewWireErrorResult(mapContextErr(hctx.Err()).Code, "syntra: handler context ended")
				} else {
					if revoked {
						out = NewWireErrorResult(ErrorCodeUnauthenticated, "syntra: credential not accepted")
						// Expired/revoked bound principal: binding is
						// withdrawn. Send the per-RPC UNAUTHENTICATED
						// first; finishReadyHandler closes afterwards.
					} else if typed && rerr.Code == ErrorCodeFailedPrecondition {
						out = NewWireErrorResult(ErrorCodeFailedPrecondition, "syntra: principal change not permitted")
					} else {
						// Generic deny without oracle: policy internals
						// never reach the wire (SNTR-ERR-003).
						out = NewWireErrorResult(ErrorCodePermissionDenied, "syntra: access denied")
					}
				}
			}
		}
		if out == nil {
			h.mu.Lock()
			out = h.callFailureLocked(hctx, hc, cc, budget)
			h.mu.Unlock()
		}
		if out == nil && !ordinaryWorkAllowed(t) {
			out = NewWireErrorResult(ErrorCodeUnavailable, "syntra: connection retiring")
		}
		if capBudget := h.cfg.authorizedRequestBudget; out == nil && capBudget != nil {
			callbackPanic = "syntra: authorized request budget policy panicked"
			cap, selected, err := capBudget(hctx, principal, method, req.GetPayload())
			callbackPanic = ""
			if err == nil && selected {
				budget = budget.withCap(cap)
				h.mu.Lock()
				if hc.cancels[id] == cc {
					hc.core.setRequestBudget(id, budget)
				}
				h.mu.Unlock()
				var stopCap context.CancelFunc
				hctx, stopCap = context.WithDeadline(hctx, budget.Deadline())
				defer stopCap()
				hctx = context.WithValue(hctx, requestBudgetKey{}, budget)
			}
			switch {
			case budget.Err() != nil:
				out = NewWireErrorResult(ErrorCodeDeadlineExceeded, "syntra: deadline exceeded")
			case hctx.Err() != nil:
				out = NewWireErrorResult(mapContextErr(hctx.Err()).Code, "syntra: handler context ended")
			case err != nil:
				out = NewWireErrorResult(ErrorCodePermissionDenied, "syntra: request budget policy unavailable")
			}
		}
		var reservation *outputReservation
		if out == nil && !ordinaryWorkAllowed(t) {
			out = NewWireErrorResult(ErrorCodeUnavailable, "syntra: connection retiring")
		}
		h.mu.Lock()
		if out == nil {
			// The final admission decision shares the withdrawal lock. A
			// later denial can cancel, but cannot undo already admitted effects.
			out = h.callFailureLocked(hctx, hc, cc, budget)
			if out == nil && hc.running >= h.cfg.maxPending {
				out = NewWireErrorResult(ErrorCodeResourceExhausted, "syntra: too many running handlers")
			}
			if out == nil && !primary {
				primary = executions.acquire()
				if !primary {
					out = NewWireErrorResult(ErrorCodeResourceExhausted, "syntra: too many live callbacks")
				}
			}
			if out == nil && handler != nil && h.cfg.outputBudget != nil {
				var refusal *RpcError
				reservation, refusal = hc.core.reserveOutput(id, len(req.GetPayload()))
				if refusal != nil {
					out = NewWireErrorResult(refusal.Code, refusal.Message)
				} else {
					defer reservation.release()
				}
			}
			if out == nil {
				hc.running++
				running = true
			}
		}
		h.mu.Unlock()
		finishAdmission()
		if out == nil {
			if handler == nil {
				out = NewWireErrorResult(ErrorCodeUnimplemented, "syntra: unknown method")
			} else {
				handlerCtx := hctx
				_, terminalEnabled := h.cfg.terminalMethods[method]
				if terminalEnabled {
					handlerCtx = context.WithValue(hctx, terminalRequestKey{}, &terminalRequest{host: h, conn: hc, call: cc, ctx: hctx, method: method})
				}
				callbackPanic = "syntra: host handler panicked"
				res, herr := handler(handlerCtx, req)
				callbackPanic = ""
				if terminalEnabled {
					callbackPanic = "syntra: terminal receipt writer panicked"
					terminalHandled = finishTerminalHandler(handlerCtx, res, herr)
					callbackPanic = ""
					if terminalHandled {
						return
					}
				}
				switch {
				case hctx.Err() != nil && !validHandlerResult(res):
					out = NewWireErrorResult(mapContextErr(hctx.Err()).Code, "syntra: handler context ended")
				case herr != nil:
					var rerr *RpcError
					if errors.As(herr, &rerr) {
						out = NewWireErrorResult(rerr.Code, rerr.Message)
					} else {
						out = NewWireErrorResult(ErrorCodeInternal, "syntra: internal error")
					}
				case validHandlerResult(res):
					out = res
				default:
					out = NewWireErrorResult(ErrorCodeInternal, "syntra: internal error")
				}
			}
		}
		if reservation != nil {
			out = reservation.boundResult(hc.version, id, out)
		}
	}()
	return nil
}

func (h *Host) callFailureLocked(ctx context.Context, hc *hostConn, cc *callCancel, budget RequestBudget) *RpcResult {
	if budget.Err() != nil {
		return NewWireErrorResult(ErrorCodeDeadlineExceeded, "syntra: deadline exceeded")
	}
	if err := ctx.Err(); err != nil {
		return NewWireErrorResult(mapContextErr(err).Code, "syntra: handler context ended")
	}
	if h.closed || hc.closing && hc.gracefulDrain == nil || hc.authorizationRevoked ||
		hc.terminalFenced.Load() || hc.cancels[cc.id] != cc || !hc.core.terminalPending(cc.id) {
		return NewWireErrorResult(ErrorCodeUnavailable, "syntra: connection retiring")
	}
	return nil
}

// finishReadyHandler commits a published completion only while this exact
// callback still owns its ID. Late callbacks cannot answer a reused ID.
// An Authorize Unauthenticated completion cancels other callbacks before a
// bounded drain of the queued denial. Successful drain returns Unauthenticated;
// incomplete/failed writes return their error. Serve closes either way.
func (h *Host) finishReadyHandler(ctx context.Context, t Transport, hc *hostConn, cc *callCancel) error {
	h.mu.Lock()
	current := hc.cancels[cc.id] == cc
	h.mu.Unlock()
	if !current {
		if cc.authRevoked.Load() {
			return h.finishRevocation(ctx, hc, cc.id, nil)
		}
		return nil
	}
	select {
	case out := <-cc.result:
		h.mu.Lock()
		delete(hc.cancels, cc.id)
		h.mu.Unlock()
		cc.stop()
		if cc.authRevoked.Load() {
			return h.finishRevocation(ctx, hc, cc.id, out)
		}
		return h.answer(ctx, t, hc, cc.id, out)
	default:
		return nil
	}
}

func (h *Host) finishRevocation(ctx context.Context, hc *hostConn, denialID uint64, denial *RpcResult) error {
	h.cancelHandlers(hc, nil, true)
	if err := h.checkGraceful(hc); err != nil {
		return err
	}
	cause := NewRpcError(ErrorCodeUnauthenticated, "syntra: credential revoked")
	if hc.terminalFenced.Load() {
		return cause
	}
	drainCtx, stop := context.WithTimeout(ctx, hostWriterDrainTime)
	defer stop()
	if denial != nil {
		if err := h.answerUntil(hc, denialID, denial, drainCtx); err != nil {
			return err
		}
	}
	hc.core.queueWithdrawn()
	if err := h.flushUntil(hc, drainCtx); err != nil {
		return err
	}
	if err := hc.writer.drain(drainCtx); err != nil {
		return err
	}
	return cause
}

// answer preserves FIFO ordering for ordinary results without bypassing a fence.
func (h *Host) answer(_ context.Context, _ Transport, hc *hostConn, id uint64, out *RpcResult) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if hc.authorizationRevoked {
		// The withdrawal drain owns delivery of all selected siblings, after
		// attempting its own correlated result.
		return nil
	}
	return h.answerUntil(hc, id, out, nil)
}

func (h *Host) answerUntil(hc *hostConn, id uint64, out *RpcResult, ctx context.Context) error {
	if hc.terminalFenced.Load() {
		return nil
	}
	// Earlier core output, including deadlines, must precede this answer.
	if err := h.flushUntil(hc, ctx); err != nil {
		return err
	}
	frame, expired, err := hc.core.answerOutput(id, out)
	if err != nil {
		return err
	}
	if !expired && (frame.result != nil || len(frame.frame) != 0) {
		if err := hc.writer.enqueueOutputUntil(ctx, frame); err != nil {
			return err
		}
	} else {
		frame.reservation.release()
	}
	return h.flushUntil(hc, ctx)
}

// flush moves core frames into the bounded FIFO writer without waiting for I/O.
func (h *Host) flush(_ context.Context, _ Transport, hc *hostConn) error {
	return h.flushUntil(hc, nil)
}

func (h *Host) flushUntil(hc *hostConn, ctx context.Context) error {
	for {
		frame, ok := hc.core.nextOutput()
		if !ok {
			return nil
		}
		if (frame.result == nil && len(frame.frame) == 0) || hc.terminalFenced.Load() {
			frame.reservation.release()
			continue
		}
		if err := hc.writer.enqueueOutputUntil(ctx, frame); err != nil {
			return err
		}
	}
}

// reapHandlers abandons expired handlers; previously selected outcomes persist.
func (h *Host) reapHandlers(_ context.Context, hc *hostConn) {
	// Publication and reaping share a lock, so a completion published before
	// this expiry decision cannot be discarded by a randomly selected tick.
	h.mu.Lock()
	expired := hc.core.reapExpired(time.Now())
	h.mu.Unlock()
	h.cancelHandlers(hc, expired, false)
}

// cancelHandler commits CANCELLED without waiting for host code to
// cooperate. A completion already published at this decision wins.
func (h *Host) cancelHandler(ctx context.Context, t Transport, hc *hostConn, id uint64) error {
	h.mu.Lock()
	cc, ok := hc.cancels[id]
	h.mu.Unlock()
	if !ok {
		return nil
	}
	if err := h.finishReadyHandler(ctx, t, hc, cc); err != nil {
		return err
	}
	h.mu.Lock()
	current := hc.cancels[id] == cc
	delete(hc.cancels, id)
	h.mu.Unlock()
	if !current {
		return nil
	}
	cc.stop()
	return h.answer(ctx, t, hc, id, NewWireErrorResult(ErrorCodeCancelled, "syntra: cancelled"))
}

// drainHandlers joins cooperative callbacks without an unbounded wait on
// non-cooperative application code. Late completions fit in completed and
// cannot call into the core after Serve closes it.
//
// Rust reference: A bounded worker wait must not release ownership of work still running.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L2205-L2237
func (h *Host) drainHandlers(hc *hostConn) {
	if hc.workers == 0 {
		return
	}
	timer := time.NewTimer(handlerShutdownGrace)
	defer timer.Stop()
	for hc.workers > 0 {
		select {
		case <-hc.completed:
			hc.workers--
		case <-timer.C:
			return
		}
	}
}

// TryNotify snapshots a notification for a Host serving exactly one ready
// connection. It returns ResourceExhausted if admission is busy or full and
// Unavailable if the connection is missing, ambiguous, or retiring. It never
// waits for the writer or retires a full writer. Success is not receipt.
// Transports that expose a work fence must also support nonblocking admission.
func (h *Host) TryNotify(payload []byte) error {
	return h.notifyPeer(context.Background(), payload, true)
}

// Notify waits for queue admission on a Host serving exactly one ready
// connection. Canceling ctx stops the wait, not a notification already queued.
func (h *Host) Notify(ctx context.Context, payload []byte) error {
	return h.notifyPeer(ctx, payload, false)
}

// HasReadyConnection reports whether this Host has exactly one ready
// connection that can admit ordinary work. The snapshot can change at once.
func (h *Host) HasReadyConnection() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	hc := h.notificationTargetLocked()
	if hc == nil {
		return false
	}
	hc.writer.mu.Lock()
	defer hc.writer.mu.Unlock()
	if !hc.writer.accepting || hc.writer.fenced || hc.writer.ctx.Err() != nil {
		return false
	}
	allowed, _ := withOrdinaryWork(hc.transport, false, func() {})
	return allowed
}

func (h *Host) notificationTargetLocked() *hostConn {
	if !h.closed && len(h.conns) == 1 {
		for hc := range h.conns {
			if hc.writer == nil || hc.closing || hc.authorizationRevoked || hc.terminalFenced.Load() {
				break
			}
			select {
			case <-hc.serveDone:
			default:
				return hc
			}
		}
	}
	return nil
}

func (h *Host) notifyPeer(ctx context.Context, payload []byte, try bool) error {
	if h == nil {
		return NewRpcError(ErrorCodeInternal, "syntra: nil host")
	}
	if err := ValidatePayloadSize(len(payload)); err != nil {
		return err
	}
	var target *hostConn
	var frame []byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if try {
			if !h.mu.TryLock() {
				return NewRpcError(ErrorCodeResourceExhausted, "syntra: host admission busy")
			}
		} else {
			h.mu.Lock()
		}
		hc := h.notificationTargetLocked()
		if hc == nil || target != nil && hc != target {
			h.mu.Unlock()
			return NewRpcError(ErrorCodeUnavailable, "syntra: no single active peer")
		}
		if target == nil {
			target = hc
			var err error
			frame, err = MarshalFrame(NewNotificationFrame(hc.version, &Notification{Payload: payload}))
			if err != nil {
				h.mu.Unlock()
				return err
			}
		}
		wait, err := hc.writer.admitNotification(ctx, hc.serveDone, frame, try)
		h.mu.Unlock()
		if wait == nil {
			return err
		}
		select {
		case <-wait:
		case <-hc.serveDone:
		case <-ctx.Done():
		}
	}
}

// Rust reference: Fence notification enqueue at the writer, where nonblocking admission reports contention or a full queue without evicting other work.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1981-L2007
func (w *hostWriter) admitNotification(ctx context.Context, closing <-chan struct{}, frame []byte, try bool) (wait <-chan struct{}, err error) {
	if try {
		if !w.mu.TryLock() {
			return nil, NewRpcError(ErrorCodeResourceExhausted, "syntra: host writer busy")
		}
	} else {
		w.mu.Lock()
	}
	defer w.mu.Unlock()
	if !w.accepting || w.fenced || w.notificationsFenced || w.ctx.Err() != nil {
		return nil, NewRpcError(ErrorCodeUnavailable, "syntra: host writer admission closed")
	}
	admit := func() {
		if err = ctx.Err(); err != nil {
			return
		}
		select {
		case <-closing:
			err = NewRpcError(ErrorCodeUnavailable, "syntra: connection closing")
			return
		default:
		}
		if len(w.pending) == 0 && !w.fullLocked(len(frame)) {
			w.admitLocked(hostOutput{frame: frame, notification: true})
		} else if try {
			err = NewRpcError(ErrorCodeResourceExhausted, "syntra: host write backlog full")
		} else {
			if w.space == nil {
				w.space = make(chan struct{})
			}
			wait = w.space
		}
	}
	allowed, busy := withOrdinaryWork(w.transport, try, admit)
	if busy {
		return nil, NewRpcError(ErrorCodeResourceExhausted, "syntra: carrier admission busy")
	}
	if !allowed {
		return nil, NewRpcError(ErrorCodeUnavailable, "syntra: carrier no longer admits work")
	}
	return wait, err
}

// cancelHandlers abandons handlers: exactly ids, or every in-flight
// handler when all is true. all exists because a nil ids slice is
// ambiguous (reapExpiry returns nil both when nothing expired and when
// the core is gone); callers MUST pass all=false for reap results.
func (h *Host) cancelHandlers(hc *hostConn, ids []uint64, all bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if all {
		for id, cc := range hc.cancels {
			cc.stop()
			delete(hc.cancels, id)
		}
		return
	}
	for _, id := range ids {
		if cc, ok := hc.cancels[id]; ok {
			cc.stop()
			delete(hc.cancels, id)
		}
	}
}

// NotifyDirected enqueues payload as a notification on exactly the served
// connections bound to principal. Connections bound to other principals
// never observe it. With no matching connections it is a documented
// no-op. Partial-delivery failures are combined and returned; RpcError
// values remain unwrappable via errors.As.
func (h *Host) NotifyDirected(principal string, payload []byte) error {
	if h == nil {
		return NewRpcError(ErrorCodeInternal, "syntra: nil host")
	}
	if err := ValidatePayloadSize(len(payload)); err != nil {
		return err
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: host closed")
	}
	var conns []*hostConn
	for hc := range h.conns {
		if hc.principal == principal {
			conns = append(conns, hc)
		}
	}
	h.mu.Unlock()
	var errs []error
	for _, hc := range conns {
		if err := h.notifyBroadcast(hc, payload); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// NotifyAll enqueues payload as a notification on every served
// connection. With no connections it is a documented no-op. Payloads
// MUST be opaque application bytes; empty is a valid empty event.
// Success acknowledges queue admission, not transport or peer delivery.
// Partial-delivery failures are combined and returned; RpcError values
// remain unwrappable via errors.As.
func (h *Host) NotifyAll(payload []byte) error {
	if h == nil {
		return NewRpcError(ErrorCodeInternal, "syntra: nil host")
	}
	if err := ValidatePayloadSize(len(payload)); err != nil {
		return err
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: host closed")
	}
	conns := make([]*hostConn, 0, len(h.conns))
	for hc := range h.conns {
		conns = append(conns, hc)
	}
	h.mu.Unlock()
	var errs []error
	for _, hc := range conns {
		if err := h.notifyBroadcast(hc, payload); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (h *Host) notifyBroadcast(hc *hostConn, payload []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if hc.terminalFenced.Load() {
		return nil
	}
	if hc.closing || hc.authorizationRevoked {
		return NewRpcError(ErrorCodeUnavailable, "syntra: connection retiring")
	}
	if hc.writer == nil {
		return hc.core.notify(payload)
	}
	frame, err := MarshalFrame(NewNotificationFrame(hc.version, &Notification{Payload: payload}))
	if err != nil {
		return err
	}
	wait, err := hc.writer.admitNotification(context.Background(), hc.serveDone, frame, false)
	if wait != nil {
		return NewRpcError(ErrorCodeResourceExhausted, "syntra: host write backlog full")
	}
	return err
}

// gracefulDrain cancels callbacks and makes a bounded best-effort attempt to
// send queued frames. A clean Serve shutdown does not acknowledge their delivery.
// Host.Close/DisconnectPrincipal may already have closed the transport.
func (h *Host) gracefulDrain(ctx context.Context, t Transport, hc *hostConn) {
	_ = ctx
	drainCtx, drainStop := context.WithTimeout(context.Background(), hostWriterDrainTime)
	defer drainStop()
	h.cancelHandlers(hc, nil, true)
	if h.flush(drainCtx, t, hc) == nil {
		_ = hc.writer.drain(drainCtx)
	}
}

// Close releases the factory: new Serve calls fail fast and served
// connections are closed and their handlers observe ctx cancellation. A second
// Close reports FailedPrecondition. Close signals shutdown without waiting;
// callers join Serve for its bounded drain, then Wait for retained work
// to actually exit. Terminal authority callbacks may call
// Close: terminal carriers are interrupted without joining the active observer,
// and their actual close join remains owned until Wait/Done completes.
func (h *Host) Close() error {
	if h == nil {
		return NewRpcError(ErrorCodeInternal, "syntra: nil host")
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: host already closed")
	}
	h.closed = true
	var closes []func()
	for hc := range h.conns {
		hc.closing = true
		hc.stop()
		closes = append(closes, h.prepareTransportCloseLocked(hc))
	}
	go func() { h.owned.Wait(); close(h.done) }()
	h.mu.Unlock()
	for _, closeTransport := range closes {
		closeTransport()
	}
	return nil
}

// Done closes after Close and all served connections and owned workers
// have actually exited, including work retained after Serve returns.
func (h *Host) Done() <-chan struct{} { return h.done }

// Wait joins shutdown ownership. Canceling ctx stops only this wait.
//
// Rust reference: Waiting for shutdown does not cancel the retained owner, and carrier cleanup requires actual joins.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L184-L206
func (h *Host) Wait(ctx context.Context) error {
	select {
	case <-h.done:
		return nil
	default:
	}
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// DisconnectPrincipal cancels and closes every current connection bound to
// principal, including idle connections that only receive pushes. It does not
// prevent future authentication; the authentication policy must reject revoked
// identities. An empty principal matches no connection. On a terminal connection
// this interrupts without joining a possibly reentrant authority callback; the
// retained join is included in Host.Wait/Done after Host.Close. It is still an
// immediate abort, never a receipt drain.
func (h *Host) DisconnectPrincipal(principal string) error {
	if h == nil {
		return NewRpcError(ErrorCodeInternal, "syntra: nil host")
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: host closed")
	}
	var closes []func()
	if principal != "" {
		for hc := range h.conns {
			if hc.principal == principal {
				hc.closing = true
				h.unbindDiagnosticLocked(hc)
				hc.stop()
				closes = append(closes, h.prepareTransportCloseLocked(hc))
			}
		}
	}
	h.mu.Unlock()
	for _, closeTransport := range closes {
		closeTransport()
	}
	return nil
}

// prepareTransportCloseLocked preserves ordinary synchronous transport close.
// A terminal connection must instead interrupt first and retain one asynchronous
// join: an authority callback can be inside t.ops or t.supervise itself. Joining
// that owner on the callback's stack would make cancellation unable to progress.
func (h *Host) prepareTransportCloseLocked(hc *hostConn) func() {
	t, p := hc.transport, hc.terminal
	if p == nil {
		return func() { _ = t.Close() }
	}
	join := !hc.terminalCloseStarted
	var release func()
	if join {
		hc.terminalCloseStarted = true
		release = h.ownPeerWork(hc)
	}
	return func() {
		p.Fail(terminalFailure())
		if p.stopIO != nil {
			p.stopIO()
		}
		if join {
			go func() { defer release(); _ = t.Close() }()
		}
	}
}
