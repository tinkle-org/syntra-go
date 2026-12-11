// File terminal_receipt.go implements opt-in, request-owned terminal retirement.
package syntra

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"math"
	"sync"
	"time"

	syntrav1 "github.com/tinkle-org/syntra-go/gen/syntra/v1"
	"github.com/tinkle-org/syntra-go/internal/elapsedctx"
)

// TerminalAuthorityState classifies a fresh operation-aware authority read.
type TerminalAuthorityState uint8

const (
	// TerminalUnknown includes unresolved causes, stale reads, and missing state.
	TerminalUnknown TerminalAuthorityState = iota
	// TerminalActive means the exact expected authorization revision is active.
	TerminalActive
	// TerminalOwnedCommitted means this reservation owns the conditional commit.
	TerminalOwnedCommitted
	// TerminalDenied means external withdrawal, expiry, or superseding hard denial.
	TerminalDenied
	// TerminalOwnedPending proves the withdrawal but no application result yet.
	TerminalOwnedPending
	// TerminalOwnedOutcome proves the withdrawal and its exact application result.
	TerminalOwnedOutcome
)

// TerminalTransition is private authority-adapter input, never wire data. The
// adapter must atomically compare ExpectedRevision and record the complete value
// with its application transition. ReservationID is fresh SDK randomness, not a
// diagnostic connection ID. Do not log, expose, or accept these fields from peers.
type TerminalTransition struct {
	ReservationID [32]byte
	Principal     string
	Channel       ChannelIdentity
	ServerKeyID   uint32
	HandshakeHash [32]byte
	Method        string
	// Operation is opaque application data: 0..4096 bytes, not UTF-8 text.
	Operation        string
	ExpectedRevision uint64
}

// TerminalObservation is authoritative evidence, not callback success. Active
// requires Revision == ExpectedRevision. OwnedCommitted requires a strictly newer
// revision and an exact Transition match, including reservation and operation.
// The adapter must report later external denial even after an owned commit.
type TerminalObservation struct {
	State      TerminalAuthorityState
	Transition TerminalTransition
	Revision   uint64
	// OutcomeID is the one-based OutcomePayloads index for OwnedOutcome only.
	// All other states require zero. The ID is private evidence, not wire data.
	OutcomeID uint8
}

// TerminalAuthority owns application persistence. Commit must atomically record
// ownership from the expected active revision and all fixed-receipt conditions.
// For outcome policies the adapter must also commit the effect and immutable
// result together, joined to this exact owned withdrawal (see TERMINAL_RECEIPT_DESIGN.md).
// Observe must be a fresh, authoritative read covering expiry, key/enrollment and
// application authority, including superseding denial; caches/replicas unable to
// establish that are unsupported. Both methods must honor cancellation and return
// within the configured ObservationTimeout (Commit within its context budget).
// Every callback receives RequestBudgetFromContext timing derived to its actual
// operation/read cutoff, including periodic driver observations. Commit excludes
// the reserved teardown tail; Observe is additionally bounded by its read limit.
// Returning nil from Commit is never commit evidence. The SDK cannot prove an
// adapter's durability or make its transaction atomic with carrier I/O.
// A terminal callback may request Host.Close or Host.DisconnectPrincipal; the
// terminal connection's close join is retained rather than awaited on that
// callback's stack. Do not await Host.Wait/Done or the serving result inside a
// callback: joined cleanup necessarily includes the callback's own return.
type TerminalAuthority interface {
	// Commit conditionally records the application transition and exact ownership.
	Commit(context.Context, TerminalTransition) error
	// Observe returns fresh authority state, including any superseding denial.
	Observe(context.Context, TerminalTransition) (TerminalObservation, error)
}

// TerminalMethodPolicy explicitly enables one authorized method. SuccessPayload
// must be fixed, non-sensitive bytes; OpenHost copies it. The complete correlated
// Frame has an immutable 1024-byte ceiling. ObservationTimeout is required and
// must be between 100 milliseconds and one second, inclusive. This read bound
// never renews the total budget.
// Each read is bounded independently in both trusted elapsed and context time;
// exceeding it retires I/O even if the observer has not returned.
type TerminalMethodPolicy struct {
	SuccessPayload     []byte
	Authority          TerminalAuthority
	ObservationTimeout time.Duration
	// OutcomePayloads opts into authority-selected results instead of SuccessPayload.
	// Supply 1..8 fixed, non-sensitive payloads (empty bytes are valid) and leave
	// SuccessPayload nil. OpenHost snapshots the list and each payload.
	OutcomePayloads [][]byte
}

// reserveFrames validates the complete policy at construction (largest supported
// version and request ID) and encodes it with the actual correlation before Commit.
//
// Rust reference: Bound the complete correlated receipt, not just its payload, before committing any transition.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L9-L26
func (policy TerminalMethodPolicy) reserveFrames(version uint32, requestID uint64) ([][]byte, error) {
	payloads := policy.OutcomePayloads
	if payloads == nil {
		payloads = [][]byte{policy.SuccessPayload}
	} else if policy.SuccessPayload != nil || len(payloads) == 0 || len(payloads) > 8 {
		return nil, terminalFailure()
	}
	frames := make([][]byte, len(payloads))
	for i, payload := range payloads {
		if len(payload) > 1024 {
			return nil, terminalFailure()
		}
		frame, err := MarshalFrame(NewResultFrame(version, requestID, NewSuccessResult(payload)))
		if err != nil || len(frame) > 1024 {
			return nil, terminalFailure()
		}
		frames[i] = frame
	}
	return frames, nil
}

// TerminalClock is a driver's trusted suspend-inclusive elapsed origin. Check
// must fail sticky on discontinuity; Age and Check must be prompt and safe
// concurrently. Unsupported drivers must not supply an untrusted wall clock.
type TerminalClock interface {
	// Age returns trusted elapsed time from the channel's original origin.
	Age() time.Duration
	// Check rejects an invalidated or discontinuous origin.
	Check() error
}

// TerminalReceiptDriver is the optional trusted ordered-driver contract. It is
// not a generic graceful-drain capability. BeginTerminal must establish the full
// frame boundary, install the shared authority classifier across ALL reader,
// writer and idle checks, and reject unsupported carriers before mutation.
// SendTerminal must freshly validate owned evidence and consume the exact permit
// at the serialized ciphertext handoff, repoll blocked I/O, and abort on any
// failure without replay. StopTerminal interrupts I/O without joining itself.
// Custom drivers must implement the whole contract or return no capability.
type TerminalReceiptDriver interface {
	// TerminalClock returns this driver's original trusted clock.
	TerminalClock() TerminalClock
	// TerminalBinding returns current confirmed evidence for this exact channel.
	TerminalBinding() (TerminalChannelBinding, bool)
	// BeginTerminal joins the ordinary frame and identity-check barriers.
	BeginTerminal(context.Context, *TerminalPermit) error
	// ValidateTerminal classifies current authority; true requires owned commit.
	ValidateTerminal(context.Context, *TerminalPermit, bool) error
	// SendTerminal consumes one permit and attempts only its fixed ciphertext.
	// After a complete write, call MarkWritten before returning.
	SendTerminal(context.Context, *TerminalPermit) error
	// StopTerminal interrupts the carrier without joining the caller's operation.
	StopTerminal()
}

// terminalReservationDriver publishes the driver's local admission fence without
// waiting for a writer or invoking authority. Called under the host's lock.
type terminalReservationDriver interface {
	ReserveTerminal(*TerminalPermit) error
}

// terminalTeardownDriver performs write-side shutdown only; it cannot send
// another record. The elapsed cutoff is in the driver's own clock domain.
type terminalTeardownDriver interface {
	FinishTerminal(context.Context, *TerminalPermit, time.Duration) error
}

// TerminalChannelBinding is confirmed transport evidence for the authority
// adapter. It is not a peer-supplied ID or a transferable receipt capability.
type TerminalChannelBinding struct {
	Identity      ChannelIdentity
	ServerKeyID   uint32
	HandshakeHash [32]byte
}

// TerminalReceiptProvider forwards the capability to the actual transport owner.
// Wrappers must preserve owner identity; nil means unsupported/default-disabled.
type TerminalReceiptProvider interface {
	// TerminalReceiptDriver returns the exact coordinated owner, or nil.
	TerminalReceiptDriver() TerminalReceiptDriver
}

// TerminalPermit is an SDK-created, connection-private one-use permission. Its
// zero value grants nothing. Applications cannot create it through the handler
// API. Exported methods exist only for trusted driver integration, not policy or
// peer assertions; do not store permits across connections or expose them.
type TerminalPermit struct {
	mu            sync.Mutex
	transition    TerminalTransition
	policy        TerminalMethodPolicy
	clock         TerminalClock
	budget        RequestBudget         // immutable original receipt budget, when available
	parents       *requestBudgetParents // immutable caller timing, also enforced through handoff
	until         time.Duration
	wallUntil     time.Time
	tail          time.Duration
	freshUntil    time.Duration
	observedAt    time.Duration
	frame         []byte
	valid         bool
	committing    bool   // owned evidence cannot precede mutation admission
	proven        bool   // only a required-final read can select the frame
	owned         bool   // final evidence; pending alone never authorizes handoff
	revision      uint64 // pinned by the first owned observation, including pending
	outcomeID     uint8
	selected      bool
	consumed      bool
	failure       error
	owner         *terminalRequest
	caller        context.Context
	failureCtx    context.Context
	failureCancel context.CancelFunc
	failed        chan struct{}
	writeDone     chan struct{}           // closes only after the complete local record write
	stopIO        func()                  // immutable, prompt and nonjoining driver interrupt
	handoff       *terminalReceiptHandoff // non-nil only for the handler-return path
}

// terminalFailure hides authority diagnostics behind one stable refusal.
func terminalFailure() error {
	return NewRpcError(ErrorCodeFailedPrecondition, "syntra: terminal receipt unavailable")
}

// CheckTime enforces the current phase's original deadline and sticky failures.
func (p *TerminalPermit) CheckTime() error {
	if p == nil || !p.valid || p.clock == nil {
		return terminalFailure()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checkTimeLocked()
	return p.failure
}

// checkTimeLocked samples both clocks at a serialized decision, not before a
// potentially delayed lock acquisition. It never invokes application I/O.
func (p *TerminalPermit) checkTimeLocked() {
	age := p.clock.Age()
	until, wall := p.until, p.wallUntil
	written := p.isWritten()
	if written {
		until += p.tail
		wall = wall.Add(p.tail)
	}
	if p.clock.Check() != nil || age >= until || !time.Now().Before(wall) {
		p.failLocked(context.DeadlineExceeded)
	}
	if !written && p.freshUntil != 0 && age >= p.freshUntil {
		p.failLocked(terminalFailure())
	}
	parents := p.parents
	if parents == nil {
		parents = p.budget.parents
	}
	if parents != nil && parents.remaining() == 0 {
		p.failLocked(context.DeadlineExceeded)
	}
}

// Written closes when the exact result finishes locally. No new data or
// authority observation may be admitted after this transition.
func (p *TerminalPermit) Written() <-chan struct{} { return p.writeDone }

func (p *TerminalPermit) isWritten() bool {
	select {
	case <-p.writeDone:
		return true
	default:
		return false
	}
}

// CheckTeardown permits only the tail of an already completed write, retaining
// the original final deadline and all published failures.
func (p *TerminalPermit) CheckTeardown() error {
	if p == nil || !p.isWritten() {
		return terminalFailure()
	}
	return p.CheckTime()
}

// ClampFreshness enters reserved-phase freshness before waiting for a writer.
// The current binding cutoff and the permit must use the same elapsed origin.
func (p *TerminalPermit) ClampFreshness(previousUntil time.Duration) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checkTimeLocked()
	now := p.clock.Age()
	if p.failure != nil || p.isWritten() || p.freshUntil != 0 || previousUntil != 0 && now >= previousUntil {
		return terminalFailure()
	}
	p.observedAt = now
	p.freshUntil = now + p.policy.ObservationTimeout
	if previousUntil != 0 {
		p.freshUntil = min(p.freshUntil, previousUntil)
	}
	return nil
}

// ObservationWindow bounds waiting on the serialized reader separately from
// reading. A preceding read may renew freshness while this caller is queued.
func (p *TerminalPermit) ObservationWindow() (time.Duration, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.isWritten() {
		return 0, terminalFailure()
	}
	p.checkTimeLocked()
	return p.observationWindowLocked(p.clock.Age()), p.failure
}

func (p *TerminalPermit) observationWindowLocked(start time.Duration) time.Duration {
	end := min(p.until, start+p.policy.ObservationTimeout)
	if p.freshUntil != 0 {
		end = min(end, p.freshUntil)
	}
	return end
}

// NextObservation is the reserved-phase watchdog target in channel elapsed time.
func (p *TerminalPermit) NextObservation() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.observedAt + p.policy.ObservationTimeout/2
}

// ObservationInterval is the terminal watchdog cadence, independent of the
// active connection's idle freshness interval.
func (p *TerminalPermit) ObservationInterval() time.Duration {
	return p.policy.ObservationTimeout / 2
}

// authorityContext derives callback timing from the permit's absolute cutoffs,
// retaining the original receipt/clock origin. Declared SDK timers retain their
// own absolute elapsed cutoffs; scheduler-only parents are conservatively mapped
// through the original pair. Every intersection can only shorten the allowance.
// A positive timeout additionally bounds one observation;
// zero means the operation cutoff (Commit). Driver refresh parents need not carry
// a root RequestBudget. Without an original receipt pair, manual permits retain their
// declared cutoffs but can only project a parent's allowance from attachment,
// not its unknown creation time. Parent cancellation remains intact.
func (p *TerminalPermit) authorityContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc, RequestBudget) {
	return p.authorityContextUntil(ctx, timeout, p.until)
}

func (p *TerminalPermit) authorityContextUntil(ctx context.Context, timeout, until time.Duration) (context.Context, context.CancelFunc, RequestBudget) {
	b := p.budget
	if b.deadline.IsZero() {
		b = RequestBudget{deadline: p.wallUntil, receipt: requestReceipt{clock: p.clock}, until: p.until}
	}
	if p.parents != nil {
		// Reservation captured caller-only timing absent from scope.ctx.
		// Its ancestry already includes the original budget's constraints.
		b.parents = p.parents
	}
	b.deadline = minTime(b.deadline, p.wallUntil)
	b.until = min(b.until, until)
	age := p.clock.Age()
	now := time.Now()
	if p.clock.Check() != nil || age < 0 || age < b.receipt.age || age >= b.until || b.invalid {
		b.invalid = true
		b.deadline = minTime(b.deadline, now)
	} else {
		// Project scheduler cutoffs ONCE using elapsed-before-scheduler samples.
		// Resampling age after computing remaining would forgive suspension.
		remaining := min(b.until-age, b.deadline.Sub(now))
		// SDK driver timers retain their own absolute elapsed cutoff. Only
		// undeclared plain deadlines are projected through the original pair;
		// metadata inheritance alone cannot exempt a stricter plain child.
		var parentRemaining time.Duration
		b, parentRemaining = clampParentRequest(ctx, b)
		remaining = min(remaining, parentRemaining)
		if timeout > 0 {
			remaining = min(remaining, timeout)
		}
		// remaining <= until-age makes this addition nonoverflowing and
		// never extends the original absolute permit cutoff.
		b.until = min(b.until, age+max(0, remaining))
		// The actual context timer must honor the elapsed cutoff at this
		// sample, not wait for a later watchdog poll to notice it.
		timerNow := time.Now()
		b.deadline = minTime(b.deadline, timerNow.Add(b.Remaining()))
	}
	if d, ok := ctx.Deadline(); ok {
		b.deadline = minTime(b.deadline, d)
	}
	callbackCtx, cancel := elapsedctx.WithDeadline(context.WithValue(ctx, requestBudgetKey{}, b), b.receipt.clock, b.until, b.deadline)
	return callbackCtx, cancel, b
}

// Fail installs an irreversible failure and synchronously cancels an admitted
// Commit's context before returning. It never joins carrier I/O. Late callback or
// read success cannot clear the failure or restore delivery eligibility.
func (p *TerminalPermit) Fail(err error) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failLocked(err)
}

// FailWhileWriting publishes a write- or observation-phase failure only if
// that phase still owns the connection. Hard failures must use Fail instead.
func (p *TerminalPermit) FailWhileWriting(err error) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.isWritten() {
		return false
	}
	p.failLocked(err)
	return true
}

// failLocked publishes failure and synchronously cancels any admitted Commit's
// context. Carrier interruption is handled by nonjoining watchdogs; invoking a
// driver here could recurse from that driver's own retirement lock.
func (p *TerminalPermit) failLocked(err error) {
	if p.failure == nil {
		p.failure = terminalFailure()
		if errors.Is(err, context.DeadlineExceeded) {
			p.failure = context.DeadlineExceeded
		}
		if p.failureCancel != nil {
			p.failureCancel()
		}
		if p.failed != nil {
			close(p.failed)
		}
	}
}

// Observe validates fresh typed evidence. Drivers serialize observations; no
// local mutex is held across authority I/O. Unknown/error/mismatch is sticky.
// Active never permits a receipt or ordinary traffic on the fenced connection.
// Once committed, a stale Active read cannot resurrect state.
// Every authority callback, including driver refresh, receives an SDK budget and
// context deadline clamped by the permit, this read's bound and the parent.
// Retained ancestor clocks are rechecked by the watchdog and after callback return;
// a valid-looking observation cannot repair an expired or discontinuous ancestor.
//
// Rust reference: Bound both the serialized read wait and the actual observation; renew freshness only from the start of accepted evidence.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L690-L809
func (p *TerminalPermit) Observe(ctx context.Context, requireCommit bool) (TerminalAuthorityState, error) {
	if err := p.CheckTime(); err != nil {
		return TerminalUnknown, err
	}
	if p.policy.ObservationTimeout <= 0 {
		p.FailWhileWriting(terminalFailure())
		return TerminalUnknown, terminalFailure()
	}
	p.mu.Lock()
	if p.isWritten() {
		p.mu.Unlock()
		return TerminalUnknown, terminalFailure()
	}
	p.checkTimeLocked()
	start := p.clock.Age()
	readUntil, failure := p.observationWindowLocked(start), p.failure
	p.mu.Unlock()
	if failure != nil {
		return TerminalUnknown, failure
	}
	readCtx, cancel, readBudget := p.authorityContextUntil(ctx, 0, readUntil)
	defer cancel()
	readErr := readCtx.Err()
	if readErr == nil {
		readErr = readBudget.Err()
	}
	if readErr != nil {
		if p.FailWhileWriting(readErr) && p.stopIO != nil {
			p.stopIO()
		}
		return TerminalUnknown, terminalFailure()
	}
	// Admit this observation against the completed-write transition. An
	// admitted callback runs unlocked and retains its charge until it returns.
	p.mu.Lock()
	p.checkTimeLocked()
	canRead := p.failure == nil && !p.isWritten()
	p.mu.Unlock()
	if !canRead {
		return TerminalUnknown, terminalFailure()
	}
	finished, watched := make(chan struct{}), make(chan struct{})
	// This owner is independent of the authority callback and the serialized
	// driver observer gate. A callback ignoring cancellation retains its charge,
	// but cannot postpone read cutoff or carrier interruption until its return.
	go func() {
		defer close(watched)
		tick := time.NewTicker(terminalPollInterval)
		defer tick.Stop()
		abort := func(err error) {
			failed := p.FailWhileWriting(err)
			cancel()
			if failed && p.stopIO != nil {
				p.stopIO()
			}
		}
		for {
			if readBudget.Err() != nil {
				abort(context.DeadlineExceeded)
				return
			}
			select {
			case <-finished:
				return
			case <-p.Written():
				cancel()
				return
			case <-p.failed:
				cancel()
				if p.stopIO != nil {
					p.stopIO()
				}
				return
			case <-readCtx.Done():
				select {
				case <-finished:
					return
				default:
				}
				abort(readCtx.Err())
				return
			case <-tick.C:
			}
		}
	}()
	observation, err := func() (TerminalObservation, error) {
		defer func() { close(finished); <-watched }()
		return p.policy.Authority.Observe(readCtx, p.transition)
	}()
	if err != nil || readCtx.Err() != nil || readBudget.Err() != nil {
		if err == nil {
			err = context.DeadlineExceeded
		}
		if p.FailWhileWriting(err) && p.stopIO != nil {
			p.stopIO()
		}
		return TerminalUnknown, terminalFailure()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.isWritten() {
		return TerminalUnknown, terminalFailure()
	}
	p.checkTimeLocked()
	if p.failure != nil {
		return TerminalUnknown, p.failure
	}
	if readBudget.Err() != nil {
		p.failLocked(context.DeadlineExceeded)
		return TerminalUnknown, p.failure
	}
	if !p.acceptObservationLocked(observation, requireCommit) {
		p.failLocked(terminalFailure())
		return TerminalUnknown, p.failure
	}
	if requireCommit {
		p.proven = true
	}
	if p.freshUntil != 0 {
		p.observedAt = start
		p.freshUntil = start + p.policy.ObservationTimeout
	}
	return observation.State, nil
}

// acceptObservationLocked advances evidence monotonically. All owned shapes
// identify the same withdrawal; finality adds evidence, never a new revision.
//
// Rust reference: Require exact ownership and pin the first advancing revision and final outcome, rejecting changes or loss of finality.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L458-L479
func (p *TerminalPermit) acceptObservationLocked(o TerminalObservation, requireFinal bool) bool {
	if o.Transition != p.transition {
		return false
	}
	if o.State == TerminalActive {
		return !requireFinal && p.revision == 0 && o.Revision == p.transition.ExpectedRevision && o.OutcomeID == 0
	}
	if p.owner != nil && !p.committing {
		return false
	}
	if o.Revision <= p.transition.ExpectedRevision || (p.revision != 0 && o.Revision != p.revision) {
		return false
	}
	outcomes := p.policy.OutcomePayloads
	switch o.State {
	case TerminalOwnedPending:
		if outcomes == nil || o.OutcomeID != 0 || p.owned || requireFinal {
			return false
		}
	case TerminalOwnedOutcome:
		if o.OutcomeID == 0 || int(o.OutcomeID) > len(outcomes) || (p.owned && o.OutcomeID != p.outcomeID) {
			return false
		}
	case TerminalOwnedCommitted:
		if outcomes != nil || o.OutcomeID != 0 {
			return false
		}
	default:
		return false
	}
	p.revision, p.outcomeID = o.Revision, o.OutcomeID
	p.owned = o.State != TerminalOwnedPending
	return true
}

// Frame returns an owned copy of the fixed frame, or nil for an outcome policy
// until the proven frame has been selected. It does not grant write permission.
func (p *TerminalPermit) Frame() []byte {
	if p == nil || !p.valid {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return bytes.Clone(p.frame)
}

// MatchesChannel checks exact authenticated enrollment scope for a trusted driver.
func (p *TerminalPermit) MatchesChannel(binding TerminalChannelBinding) bool {
	return p != nil && p.valid && p.transition.Channel == binding.Identity && p.transition.ServerKeyID == binding.ServerKeyID && p.transition.HandshakeHash == binding.HandshakeHash
}

// Handoff consumes the permit once after fresh driver validation. Concurrent
// locally observed denial serialized before this point wins. Remote denial after
// the last observation may race the first bytes; handed-off bytes cannot be recalled.
func (p *TerminalPermit) Handoff() error {
	return p.WithRawWrite(true, true, nil, nil)
}

// WithRawWrite orders one synchronous nonblocking carrier attempt with local
// denial and Host stop. The first receipt attempt consumes its exact grant;
// later attempts retain that grant, and an already active ordinary frame never
// consumes it. Only the trusted driver may supply check and attempt; neither
// may wait for I/O, read authority, call application code or reenter the driver.
//
// Rust reference: Consume the selected receipt only on the first raw write poll; later attempts require the same live grant.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L580-L613
func (p *TerminalPermit) WithRawWrite(receipt, first bool, check, attempt func() error) error {
	if p == nil || !p.valid || p.clock == nil || p.owner == nil {
		return terminalFailure()
	}
	h, hc, cc := p.owner.host, p.owner.conn, p.owner.call
	h.mu.Lock()
	defer h.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checkTimeLocked()
	if h.closed || hc.closing || hc.authorizationRevoked || hc.terminal != p || hc.cancels[cc.id] != cc {
		p.failLocked(terminalFailure())
	}
	if p.failure != nil {
		return p.failure
	}
	if p.isWritten() {
		return terminalFailure()
	}
	if receipt {
		if !p.selected || !p.proven || !p.owned || p.consumed == first {
			return terminalFailure()
		}
	} else if first || p.selected {
		return terminalFailure()
	}
	if check != nil {
		if err := check(); err != nil {
			p.failLocked(err)
			return err
		}
		p.checkTimeLocked()
		if p.failure != nil {
			return p.failure
		}
	}
	if receipt && first {
		p.consumed = true
	}
	if attempt != nil {
		return attempt()
	}
	return nil
}

// MarkWritten atomically retires data and authority permission after the full
// record returns successfully. The optional final clock check must be local,
// prompt and non-reentrant, just as in WithRawWrite.
//
// Rust reference: Finishing the local write is distinct from peer acknowledgment and joined cleanup; Go separately uses the reserved tail for carrier shutdown.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L938-L975
func (p *TerminalPermit) MarkWritten(check func() error) error {
	if p == nil || !p.valid || p.clock == nil || p.owner == nil || p.writeDone == nil {
		return terminalFailure()
	}
	h, hc, cc := p.owner.host, p.owner.conn, p.owner.call
	h.mu.Lock()
	defer h.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checkTimeLocked()
	if h.closed || hc.closing || hc.authorizationRevoked || hc.terminal != p || hc.cancels[cc.id] != cc {
		p.failLocked(terminalFailure())
	}
	if p.failure != nil {
		return p.failure
	}
	if p.isWritten() {
		return nil
	}
	if !p.consumed {
		return terminalFailure()
	}
	if check != nil {
		if err := check(); err != nil {
			p.failLocked(err)
			return err
		}
		p.checkTimeLocked()
		if p.failure != nil {
			return p.failure
		}
	}
	close(p.writeDone)
	return nil
}

// terminalRequestKey prevents application values from manufacturing handler scope.
type terminalRequestKey struct{}

type terminalCommitKey struct{}

// TerminalCommitAllowed is the local entry gate for an authority adapter that
// schedules Commit on another execution owner. It does not renew authority,
// and should be checked immediately before entering application code.
func TerminalCommitAllowed(ctx context.Context) bool {
	p, _ := ctx.Value(terminalCommitKey{}).(*TerminalPermit)
	if p == nil || p.owner == nil {
		return false
	}
	h := p.owner.host
	h.mu.Lock()
	defer h.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.committing && p.commitAllowedLocked(ctx)
}

func (p *TerminalPermit) commitAllowedLocked(ctx context.Context) bool {
	scope := p.owner
	h, hc, cc := scope.host, scope.conn, scope.call
	p.checkTimeLocked()
	return p.failure == nil && !p.isWritten() && p.revision == 0 && ctx.Err() == nil && scope.ctx.Err() == nil &&
		(p.caller == nil || p.caller.Err() == nil) &&
		!h.closed && !hc.closing && !hc.authorizationRevoked && hc.terminal == p &&
		hc.cancels[cc.id] == cc && hc.core.terminalPending(cc.id)
}

// terminalRequest is minted only after method authorization, for the exact live
// callback pointer. Public/diagnostic request IDs cannot manufacture this scope.
type terminalRequest struct {
	host     *Host
	conn     *hostConn
	call     *callCancel
	ctx      context.Context
	method   string
	returned bool // guarded by Host.mu
}

// CompleteTerminalReceipt is the legacy synchronous helper. Call it before any
// application mutation; only the configured authority's Commit may mutate.
// It selects and attempts the proven result independently of handler return and
// closes the connection on every reserved path. Nil means complete local write,
// not client receipt, durable client storage, or joined cleanup. Loss is unknown
// and never authorizes automatic replay. See RetireWithTerminalReceipt for
// selection after handler return.
func CompleteTerminalReceipt(ctx context.Context, operation string, expectedRevision uint64) error {
	_, err := retireWithTerminalReceipt(ctx, operation, expectedRevision, false)
	return err
}

// RetireWithTerminalReceipt reserves and fences the authorized request, lets the
// configured authority conditionally commit, then verifies independent owned
// evidence. Call it before any application mutation and return its result and
// error directly from the handler. Only a normal return of the exact evidenced
// success can select that result. The helper does not select it or await output.
// After reservation, failure closes the connection without a fallback.
// Use the handler context: canceling a derived context before return can defeat
// selection. Loss is an unknown operation outcome, not permission to retry.
//
// Rust reference: Return the proven handler outcome without awaiting its output.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L328-L346
func RetireWithTerminalReceipt(ctx context.Context, operation string, expectedRevision uint64) (*RpcResult, error) {
	return retireWithTerminalReceipt(ctx, operation, expectedRevision, true)
}

type terminalReceiptHandoff struct {
	driver    TerminalReceiptDriver
	ctx       context.Context
	cancel    context.CancelFunc
	watchDone chan struct{}
	frame     []byte // required final proof has returned; guarded by TerminalPermit.mu
	payload   []byte // immutable configured payload corresponding to frame
}

// finishTerminalHandler handles a normal handler return only, before the worker
// publishes any ordinary outcome or cancels its request context. A true result
// means the caller must not publish an ordinary result, including on write loss.
//
// Rust reference: Select after the handler returns and give only the exact
// selected frame and its output charge to the sole writer.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1696-L1747
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L890-L936
func finishTerminalHandler(ctx context.Context, result *RpcResult, handlerErr error) (handled bool) {
	scope, _ := ctx.Value(terminalRequestKey{}).(*terminalRequest)
	if scope == nil {
		return false
	}
	h, hc := scope.host, scope.conn
	h.mu.Lock()
	scope.returned = true
	p := hc.terminal
	if p == nil || p.owner != scope || p.handoff == nil {
		h.mu.Unlock()
		return false
	}
	handled = true
	io := p.handoff
	p.mu.Lock()
	payload, ok := result.GetOutcome().(*syntrav1.RpcResult_Payload)
	if handlerErr != nil || io.frame == nil || !ok || payload == nil ||
		!bytes.Equal(payload.Payload, io.payload) || len(result.ProtoReflect().GetUnknown()) != 0 {
		p.failLocked(terminalFailure())
		p.mu.Unlock()
		h.mu.Unlock()
		return true
	}
	charge, err := p.selectLocked(io.ctx, io.frame, io.payload)
	p.mu.Unlock()
	h.mu.Unlock()
	if err == nil {
		defer charge.release()
		defer io.close(p)
		// Record the panic before close cancels Serve, as the Rust worker does.
		// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1751-L1767
		returned := false
		defer func() {
			if !returned {
				_ = recover()
				h.mu.Lock()
				h.failCallbackLocked(hc, NewRpcError(ErrorCodeInternal, "syntra: terminal receipt writer panicked"))
				h.mu.Unlock()
			}
		}()
		_ = io.write(p)
		returned = true
	}
	return true
}

// canSelectLocked checks the shared first-terminal gate with Host.mu and p.mu
// held, before exposing a staged result and again at actual selection.
func (p *TerminalPermit) canSelectLocked(writeCtx context.Context) bool {
	scope := p.owner
	h, hc, cc := scope.host, scope.conn, scope.call
	p.checkTimeLocked()
	return p.failure == nil && writeCtx.Err() == nil && p.proven && p.owned && !p.selected &&
		scope.ctx.Err() == nil && p.caller.Err() == nil && hc.cancels[cc.id] == cc &&
		!h.closed && !hc.closing && !hc.authorizationRevoked && hc.terminal == p &&
		hc.core.terminalPending(cc.id)
}

func (p *TerminalPermit) selectLocked(writeCtx context.Context, frame, payload []byte) (*outputReservation, error) {
	if p.canSelectLocked(writeCtx) {
		hc, cc := p.owner.conn, p.owner.call
		out, _, err := hc.core.answerOutput(cc.id, NewSuccessResult(payload))
		if err == nil && out.encodeResult() == nil && bytes.Equal(out.frame, frame) {
			p.frame = frame
			p.selected = true
			return out.reservation, nil
		}
		out.reservation.release()
	}
	p.failLocked(terminalFailure())
	return nil, terminalFailure()
}

func (io *terminalReceiptHandoff) close(p *TerminalPermit) {
	io.cancel()
	<-io.watchDone
	io.driver.StopTerminal()
	p.owner.conn.stop()
	p.failureCancel()
}

// Rust reference: Reserve against the original request with a bounded teardown tail, pre-encode the candidates, and install a private operation owner.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L621-L681
func retireWithTerminalReceipt(ctx context.Context, operation string, expectedRevision uint64, returnFirst bool) (*RpcResult, error) {
	scope, ok := ctx.Value(terminalRequestKey{}).(*terminalRequest)
	if !ok || scope == nil || len(operation) > 4096 || expectedRevision == 0 || expectedRevision == ^uint64(0) || ctx.Err() != nil {
		return nil, terminalFailure()
	}
	h, hc, cc := scope.host, scope.conn, scope.call
	policy, enabled := h.cfg.terminalMethods[scope.method]
	provider, supported := hc.transport.(TerminalReceiptProvider)
	if !enabled || !supported {
		return nil, terminalFailure()
	}
	driver := provider.TerminalReceiptDriver()
	if driver == nil {
		return nil, terminalFailure()
	}
	clock := driver.TerminalClock()
	budget, hasBudget := RequestBudgetFromContext(scope.ctx)
	if hasBudget {
		// Use the actual complete-frame origin. Sampling at reservation and
		// subtracting wall remaining would forgive authorization-time suspend.
		clock = budget.receipt.clock
		if budget.Err() != nil {
			return nil, terminalFailure()
		}
	}
	if clock == nil || clock.Check() != nil {
		return nil, terminalFailure()
	}
	start := clock.Age()
	wallStart := time.Now()
	if start < 0 || start > time.Duration(math.MaxInt64)-5*time.Second {
		return nil, terminalFailure()
	}
	deadline, ok := scope.ctx.Deadline()
	if !ok {
		return nil, terminalFailure()
	}
	if callerDeadline, ok := ctx.Deadline(); ok {
		deadline = minTime(deadline, callerDeadline)
	}
	initialRemaining := min(deadline.Sub(wallStart), 5*time.Second)
	if hasBudget {
		initialRemaining = min(initialRemaining, budget.until-start)
	}
	// Preserve declared driver timing but never renew an earlier plain
	// caller, including one exhausted before reservation attachment.
	callerBudget, callerRemaining := clampParentRequest(ctx, budget)
	initialRemaining = min(initialRemaining, callerRemaining)
	remaining := min(time.Until(deadline), initialRemaining-time.Since(wallStart))
	tail := min(initialRemaining/4, 250*time.Millisecond)
	if tail <= 0 || remaining-tail <= 2*policy.ObservationTimeout {
		return nil, terminalFailure()
	}
	frames, err := policy.reserveFrames(hc.version, cc.id)
	if err != nil {
		return nil, err
	}
	failureCtx, failureCancel := context.WithCancel(scope.ctx)
	retained := false
	defer func() {
		if !retained {
			failureCancel()
		}
	}()
	p := &TerminalPermit{policy: policy, clock: clock, budget: budget, parents: callerBudget.parents, until: start + remaining - tail,
		owner: scope, caller: ctx, failureCtx: failureCtx, failureCancel: failureCancel, failed: make(chan struct{}), stopIO: driver.StopTerminal,
		wallUntil: minTime(deadline, wallStart.Add(initialRemaining)).Add(-tail), tail: tail, writeDone: make(chan struct{}), valid: true,
		transition: TerminalTransition{Principal: hc.principal, Method: scope.method, Operation: operation, ExpectedRevision: expectedRevision}}
	p.policy.Authority = terminalChargedAuthority{host: h, authority: policy.Authority}
	if policy.OutcomePayloads == nil {
		p.frame = frames[0]
	}
	if _, err := rand.Read(p.transition.ReservationID[:]); err != nil {
		return nil, terminalFailure()
	}
	binding, confirmed := driver.TerminalBinding()
	if !confirmed || binding.Identity.Mode != "returning" {
		return nil, terminalFailure()
	}
	p.transition.Channel = binding.Identity
	p.transition.ServerKeyID = binding.ServerKeyID
	p.transition.HandshakeHash = binding.HandshakeHash
	// Carry its known elapsed cutoff so observers do not reproject the timer
	// through the original receipt and charge the same suspension twice.
	writeCtx, cancel, _ := p.authorityContext(context.WithoutCancel(scope.ctx), 0)
	io := &terminalReceiptHandoff{driver: driver, ctx: writeCtx, cancel: cancel, watchDone: make(chan struct{})}
	defer func() {
		if !retained {
			cancel()
		}
	}()
	if returnFirst {
		p.handoff = io
	}
	h.mu.Lock()
	if scope.returned || h.closed || hc.closing || hc.authorizationRevoked || hc.terminalFenced.Load() ||
		hc.cancels[cc.id] != cc || scope.ctx.Err() != nil || ctx.Err() != nil || writeCtx.Err() != nil || !hc.core.terminalPending(cc.id) {
		h.mu.Unlock()
		return nil, terminalFailure()
	}
	reserver, coordinated := driver.(terminalReservationDriver)
	if coordinated && reserver.ReserveTerminal(p) != nil {
		h.mu.Unlock()
		return nil, terminalFailure()
	}
	hc.terminal = p
	hc.writer.fence()
	hc.core.fenceTerminal()
	hc.terminalFenced.Store(true)
	for id, sibling := range hc.cancels {
		if sibling != cc {
			sibling.stop()
			delete(hc.cancels, id)
		}
	}
	h.mu.Unlock()
	// Install close ownership BEFORE any application transaction. This timer
	// interrupts I/O without joining a writer/authority callback from itself.
	releaseWatch := h.ownPeerWork(hc)
	go func() {
		defer releaseWatch()
		defer close(io.watchDone)
		abort := func() {
			cancel()
			driver.StopTerminal()
			hc.stop()
		}
		tick := time.NewTicker(terminalPollInterval)
		defer tick.Stop()
		for {
			p.mu.Lock()
			if p.isWritten() {
				p.mu.Unlock()
				return
			}
			cancelled := !p.selected && (scope.ctx.Err() != nil || ctx.Err() != nil)
			if cancelled {
				p.failLocked(terminalFailure())
			}
			p.checkTimeLocked()
			failed := p.failure != nil
			p.mu.Unlock()
			if failed {
				abort()
				return
			}
			select {
			case <-p.Written():
				return
			case <-p.failed:
				abort()
				return
			case <-writeCtx.Done():
				if p.FailWhileWriting(writeCtx.Err()) {
					abort()
				}
				return
			case <-tick.C:
			}
		}
	}()
	defer func() {
		if !retained {
			io.close(p)
		}
	}()
	// Re-anchor typed freshness while an already started ordinary frame can
	// still finish. BeginTerminal then joins the whole frame and rechecks.
	//
	// Rust reference: Cross a whole-frame barrier and recheck freshness before Commit, then verify independent evidence before selecting output.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L812-L879
	if coordinated {
		if err := driver.ValidateTerminal(writeCtx, p, false); err != nil {
			p.Fail(err)
			return nil, err
		}
	}
	if err := hc.writer.quiesce(writeCtx); err != nil {
		p.Fail(err)
		return nil, err
	}
	if err := driver.BeginTerminal(writeCtx, p); err != nil {
		p.Fail(err)
		return nil, err
	}
	commitCtx, commitCancel, commitBudget := p.authorityContext(p.failureCtx, 0)
	defer commitCancel()
	commitCtx = context.WithValue(commitCtx, terminalCommitKey{}, p)
	stopCallerCancel := context.AfterFunc(ctx, commitCancel)
	defer stopCallerCancel()
	// Linearize Commit admission against already-published failures, withdrawal,
	// ownership and both deadlines. No mutex is held across the application call.
	// A subsequent failure synchronously cancels commitCtx; it cannot roll back
	// application effects already admitted at this decision point.
	h.mu.Lock()
	p.mu.Lock()
	if !p.commitAllowedLocked(commitCtx) || writeCtx.Err() != nil || commitBudget.Err() != nil || ctx.Err() != nil {
		p.failLocked(terminalFailure())
		p.mu.Unlock()
		h.mu.Unlock()
		return nil, terminalFailure()
	}
	p.committing = true
	p.mu.Unlock()
	h.mu.Unlock()
	err = policy.Authority.Commit(commitCtx, p.transition)
	commitCancel()
	if err != nil {
		p.Fail(err)
		return nil, terminalFailure()
	}
	if err := driver.ValidateTerminal(writeCtx, p, true); err != nil {
		p.Fail(err)
		return nil, err
	}
	h.mu.Lock()
	p.mu.Lock()
	if !p.canSelectLocked(writeCtx) || returnFirst && scope.returned {
		p.failLocked(terminalFailure())
		p.mu.Unlock()
		h.mu.Unlock()
		return nil, terminalFailure()
	}
	frame, payload := frames[0], policy.SuccessPayload
	if policy.OutcomePayloads != nil {
		i := p.outcomeID - 1 // acceptObservationLocked pinned a valid one-based ID
		frame, payload = frames[i], policy.OutcomePayloads[i]
	}
	if returnFirst {
		io.frame, io.payload = frame, payload
		retained = true
		p.mu.Unlock()
		h.mu.Unlock()
		return NewSuccessResult(bytes.Clone(payload)), nil
	}
	charge, err := p.selectLocked(writeCtx, frame, payload)
	p.mu.Unlock()
	h.mu.Unlock()
	if err != nil {
		return nil, err
	}
	defer charge.release()
	return nil, io.write(p)
}

func (io *terminalReceiptHandoff) write(p *TerminalPermit) error {
	if err := io.driver.SendTerminal(io.ctx, p); err != nil {
		p.FailWhileWriting(err)
		return err
	}
	// Ordered drivers publish before returning so neither watchdog can mistake
	// a completed record for a timed-out write. Retain the fallback for custom
	// drivers which consumed the grant but return without marking completion.
	if err := p.MarkWritten(nil); err != nil {
		return err
	}
	<-io.watchDone
	if finisher, ok := io.driver.(terminalTeardownDriver); ok {
		// Receipt bytes must fit before the write cutoff. Only carrier shutdown
		// can use the reserved tail, and it never renews the original deadline.
		teardown, stop := elapsedctx.WithDeadline(context.Background(), p.clock, p.until+p.tail, p.wallUntil.Add(p.tail))
		defer stop()
		if err := p.CheckTeardown(); err != nil {
			return err
		}
		if err := finisher.FinishTerminal(teardown, p, p.until+p.tail); err != nil {
			return err
		}
		return p.CheckTeardown()
	}
	return nil
}

// terminalPollInterval bounds elapsed-deadline/continuity detection while even a
// pre-mutation ordinary frame is blocked.
const terminalPollInterval = 10 * time.Millisecond

// terminalChargedAuthority retains actual observer execution ownership even when
// a deadline closes the socket before a misbehaving callback returns. Commit is
// already charged to the initiating handler; it is never spawned or replayed.
type terminalChargedAuthority struct {
	host      *Host
	authority TerminalAuthority
}

// Commit forwards mutation on the initiating handler's existing execution charge.
func (a terminalChargedAuthority) Commit(ctx context.Context, transition TerminalTransition) error {
	return a.authority.Commit(ctx, transition)
}

// Observe retains a separate execution charge until the authority actually returns.
func (a terminalChargedAuthority) Observe(ctx context.Context, transition TerminalTransition) (TerminalObservation, error) {
	if !a.host.cfg.executions.acquire() {
		return TerminalObservation{}, terminalFailure()
	}
	a.host.owned.Add(1)
	defer a.host.owned.Done()
	defer a.host.cfg.executions.release()
	return a.authority.Observe(ctx, transition)
}

// TerminalReceiptDriver forwards optional coordination without changing its owner.
func (t *ownedTransport) TerminalReceiptDriver() TerminalReceiptDriver {
	if provider, ok := t.Transport.(TerminalReceiptProvider); ok {
		return provider.TerminalReceiptDriver()
	}
	return nil
}

// minTime preserves the earlier absolute deadline without renewing either budget.
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// quiesce drops unstarted snapshots and waits only for the active full frame.
// No cancellation of a partial ordinary frame followed by a receipt is allowed.
func (w *hostWriter) quiesce(ctx context.Context) error {
	idle := w.fence()
	select {
	case <-idle:
		return w.err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// fence seals admission synchronously with the host's reservation decision.
func (w *hostWriter) fence() <-chan struct{} {
	w.mu.Lock()
	w.fenced = true
	w.accepting = false
	w.signalSpaceLocked()
	w.discardPendingLocked()
	for {
		select {
		case frame := <-w.frames:
			w.finishLocked(frame)
		default:
			// The writer may have removed the last frame before acquiring mu.
			// It retains that frame's charge until it can finish/discard it.
			idle := w.idle
			w.mu.Unlock()
			return idle
		}
	}
}
