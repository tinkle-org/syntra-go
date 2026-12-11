// File core.go implements socket-free client and host protocol state machines.
package syntra

import (
	"sync"
	"time"
)

// newClientCore opens a pure-Go initiator core.
func newClientCore(cfg resolvedClientConfig) (clientCore, error) {
	if cfg.minVersion == 0 || cfg.maxVersion == 0 || cfg.minVersion > cfg.maxVersion {
		return nil, NewRpcError(ErrorCodeInvalidArgument, "syntra: client version range invalid")
	}
	tracker := NewTracker()
	tracker.limit = cfg.maxPending
	return &goClientCore{
		cfg:      cfg,
		tracker:  tracker,
		outcomes: make(map[uint64]*RpcResult),
	}, nil
}

// newHostCore opens a pure-Go responder core for one connection.
//
// Rust reference: Native hosts use only the supported wire version, even if a Hello offers a future maximum.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L703-L722
func newHostCore(cfg resolvedHostConfig) (hostCore, error) {
	if cfg.minVersion == 0 || cfg.maxVersion == 0 || cfg.minVersion > cfg.maxVersion {
		return nil, NewRpcError(ErrorCodeInvalidArgument, "syntra: host version range invalid")
	}
	conn, err := NewConnection(HandshakeConfig{
		ServerMinVersion: max(cfg.minVersion, MinSupportedVersion),
		ServerMaxVersion: min(cfg.maxVersion, MaxSupportedVersion),
	})
	if err != nil {
		return nil, err
	}
	return &goHostCore{
		cfg:         cfg,
		conn:        conn,
		outstanding: make(map[uint64]*hostCall),
	}, nil
}

// goClientCore is the pure-Go initiator core.
//
// Notification queue is bounded by cfg.notifyBuffer with cumulative loss
// accounting: when full, the
// incoming (newest) notification drops and (dropped, droppedBytes) advance
// by exactly one drop plus its payload bytes. The queued prefix is
// preserved; there is no silent oldest-eviction.
type goClientCore struct {
	mu            sync.Mutex
	cfg           resolvedClientConfig
	negotiated    uint32
	active        bool
	closed        bool
	faults        activeFrameFaults
	helloEmitted  bool
	highwater     uint64
	tracker       *Tracker
	outcomes      map[uint64]*RpcResult
	notifications []*Notification
	dropped       uint64
	droppedBytes  uint64
}

func (g *goClientCore) helloFrame() ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed")
	}
	if g.helloEmitted {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: hello already emitted")
	}
	g.helloEmitted = true
	defer func() { g.cfg.credential = nil }()
	hello := &ClientHello{
		MinVersion: g.cfg.minVersion,
		MaxVersion: g.cfg.maxVersion,
		Credential: g.cfg.credential,
	}
	if err := ValidateHello(hello); err != nil {
		return nil, err
	}
	if err := ValidateCredentialSize(hello.GetCredential()); err != nil {
		return nil, err
	}
	return MarshalFrame(NewHelloFrame(hello, g.cfg.maxVersion))
}

// Rust reference: Accept Ready only during the message handshake, checking the selected version and diagnostic ID before activation.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L548-L598
func (g *goClientCore) activate(frame []byte) (*ServerReady, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed")
	}
	if g.active {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: client already active")
	}
	if !g.helloEmitted {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: ready before hello emission")
	}
	ready, err := activateFrame(frame, g.cfg.minVersion, g.cfg.maxVersion)
	if err != nil {
		return nil, err
	}
	g.negotiated = ready.frameVersion
	g.active = true
	return ready.ready, nil
}

func (g *goClientCore) version() uint32 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.negotiated
}

func (g *goClientCore) onFrame(frame []byte) (terminal []uint64, notifications int, fatal *RpcError) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, 0, NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed")
	}
	if !g.active {
		return nil, 0, NewRpcError(ErrorCodeFailedPrecondition, "syntra: frame before handshake completed")
	}
	f, invalidResult, fatal := g.faults.decode(frame, g.negotiated, true, false)
	if invalidResult != 0 {
		return g.selectInboundResultLocked(invalidResult, NewWireErrorResult(ErrorCodeInvalidArgument, "syntra: invalid result outcome"))
	}
	if f == nil {
		return nil, 0, fatal
	}
	switch BodyKindOf(f) {
	case BodyKindResult:
		return g.selectInboundResultLocked(f.GetRequestId(), f.GetResult())
	case BodyKindNotification:
		cap := g.cfg.notifyBuffer
		if cap <= 0 {
			cap = DefaultQueueCapacity
		}
		if len(g.notifications) >= cap {
			payloadLen := len(f.GetNotification().GetPayload())
			g.dropped++
			g.droppedBytes += uint64(payloadLen)
			return nil, 0, nil
		}
		g.notifications = append(g.notifications, f.GetNotification())
		return nil, 1, nil
	default:
		return nil, 0, nil
	}
}

// Rust reference: Select once for a pending ID, giving expiry precedence over an arriving result.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/emission.rs#L168-L197
func (g *goClientCore) selectInboundResultLocked(id uint64, result *RpcResult) ([]uint64, int, *RpcError) {
	if _, dup := g.outcomes[id]; dup {
		// Second terminal result for one id: keep the first.
		return nil, 0, nil
	}
	g.tracker.mu.Lock()
	call, ok := g.tracker.pending[id]
	if !ok {
		g.tracker.mu.Unlock()
		return nil, 0, nil
	}
	withdrawal := result.GetError().GetCode() == ErrorCodeUnauthenticated
	_, code := call.deadline.remaining(time.Now())
	if failure := clientDeadlineError(code); failure != nil {
		result = NewWireErrorResult(failure.Code, failure.Message)
	}
	delete(g.tracker.pending, id)
	g.tracker.mu.Unlock()
	g.outcomes[id] = result
	// Rust reference: A correlated Unauthenticated result also withdraws the client connection; unknown IDs cannot trigger withdrawal.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L672-L685
	if withdrawal && code != ErrorCodeUnavailable {
		return []uint64{id}, 0, NewRpcError(ErrorCodeUnauthenticated, "syntra: credential not accepted")
	}
	return []uint64{id}, 0, nil
}

func (g *goClientCore) beginCall(requestID uint64, method string, payload []byte, timeoutMs uint32, deadline clientCallDeadline) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: client closed")
	}
	if !g.active {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: call before handshake completed")
	}
	if requestID == 0 {
		return nil, NewRpcError(ErrorCodeInvalidArgument, "syntra: request_id must be nonzero")
	}
	if requestID <= g.highwater {
		return nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: request_id was already retired")
	}
	g.highwater = requestID
	if g.tracker.Pending() >= g.cfg.maxPending {
		return nil, NewRpcError(ErrorCodeResourceExhausted, "syntra: too many concurrent RPCs")
	}
	if err := ValidatePayloadSize(len(payload)); err != nil {
		return nil, err
	}
	req := &RpcRequest{Method: method, Payload: payload, TimeoutMs: timeoutMs}
	raw, err := MarshalFrame(NewRequestFrame(g.negotiated, requestID, req))
	if err != nil {
		return nil, err
	}
	// Encoding can fail even when the payload fits: envelope overhead also
	// counts toward MaxFrameBytes. Only track requests we can transmit.
	if deadline.at.IsZero() {
		err = g.tracker.StartWithBudget(time.Now(), requestID, method, timeoutMs)
	} else {
		err = g.tracker.start(requestID, method, deadline)
	}
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func (g *goClientCore) cancelCall(requestID uint64) []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || !g.active {
		return nil
	}
	if !g.tracker.Cancel(requestID) {
		return nil
	}
	raw, err := MarshalFrame(NewCancelFrame(g.negotiated, requestID))
	if err != nil {
		return nil
	}
	return raw
}

// failCall selects one local candidate, preserving a previously selected
// outcome. Deadline expiry precedes every new candidate, including teardown.
func (g *goClientCore) failCall(id uint64, candidate *RpcResult) *RpcResult {
	g.mu.Lock()
	defer g.mu.Unlock()
	if result, ok := g.outcomes[id]; ok {
		delete(g.outcomes, id)
		return result
	}
	g.tracker.mu.Lock()
	defer g.tracker.mu.Unlock()
	if call := g.tracker.pending[id]; call != nil {
		_, code := call.deadline.remaining(time.Now())
		if failure := clientDeadlineError(code); failure != nil {
			candidate = NewWireErrorResult(failure.Code, failure.Message)
		}
		delete(g.tracker.pending, id)
	}
	return candidate
}

func (g *goClientCore) takeOutcome(requestID uint64) (*RpcResult, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	res, ok := g.outcomes[requestID]
	if ok {
		delete(g.outcomes, requestID)
	}
	return res, ok
}

func (g *goClientCore) pollNotification() (*Notification, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.notifications) == 0 {
		return nil, false
	}
	ntf := g.notifications[0]
	g.notifications[0] = nil
	g.notifications = g.notifications[1:]
	return ntf, true
}

// lossTotals reports cumulative notification-loss totals for the pure-Go
// core: (dropped_count, dropped_bytes) for notifications discarded when the
// bounded queue was full. Bounds are unchanged; the queue stays
// non-blocking and drops the newest notification. Counters advance exactly
// once per drop (no double-counting).
func (g *goClientCore) lossTotals() (uint64, uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.dropped, g.droppedBytes
}

func (g *goClientCore) reapExpired(now time.Time) []uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	g.tracker.mu.Lock()
	defer g.tracker.mu.Unlock()
	var expired []uint64
	for id, call := range g.tracker.pending {
		_, code := call.deadline.remaining(now)
		if failure := clientDeadlineError(code); failure != nil {
			delete(g.tracker.pending, id)
			g.outcomes[id] = NewWireErrorResult(failure.Code, failure.Message)
			expired = append(expired, id)
		}
	}
	return expired
}

func (g *goClientCore) close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: client already closed")
	}
	g.closed = true
	g.cfg.credential = nil
	g.notifications = nil
	g.outcomes = nil
	g.tracker = NewTracker()
	return nil
}

// hostCall is one outstanding responder-side call.
type hostCall struct {
	deadline  time.Time
	receipt   requestReceipt // complete-frame origin, retained across dispatch delay
	budget    *RequestBudget // bound at admission, only narrowed before authorization
	cancelled bool
	selected  *RpcResult
	output    *outputReservation
}

type pendingReq struct {
	id  uint64
	req *RpcRequest
}

const hostNotificationBacklogBytes = 8 * MaxFrameBytes

// goHostCore is the pure-Go responder core for one connection.
type goHostCore struct {
	mu                   sync.Mutex
	cfg                  resolvedHostConfig
	conn                 *Connection
	negotiated           uint32
	active               bool
	closed               bool
	faults               activeFrameFaults
	highwater            uint64
	pending              []pendingReq
	outstanding          map[uint64]*hostCall
	outbound             []hostOutput
	terminalFenced       bool // preserve validation/control, never admit new protected work
	gracefulFenced       bool // preserve validation and already admitted output/work
	authorizationRevoked bool // preserve the correlated denial; do not admit requests
}

// Rust reference: Validate Hello and choose the highest overlap before application credential checks.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1104-L1148
func (g *goHostCore) acceptHello(frame []byte) (uint32, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return 0, NewRpcError(ErrorCodeFailedPrecondition, "syntra: host closed")
	}
	f, err := unmarshalSessionFrame(frame)
	if err != nil {
		return 0, err
	}
	if BodyKindOf(f) != BodyKindHello {
		return 0, NewRpcError(ErrorCodeFailedPrecondition, "syntra: first frame must be hello")
	}
	v, err := g.conn.OnHello(f.GetHello())
	if err != nil {
		return 0, err
	}
	g.negotiated = v
	return v, nil
}

func (g *goHostCore) authComplete(principal string) ([]byte, string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, "", NewRpcError(ErrorCodeFailedPrecondition, "syntra: host closed")
	}
	if err := g.conn.BeginAuth(); err != nil {
		return nil, "", err
	}
	if err := g.conn.AuthSuccess(principal); err != nil {
		_ = g.conn.AuthFailure()
		return nil, "", err
	}
	connID, err := NewConnectionID()
	if err != nil {
		return nil, "", err
	}
	ready := &ServerReady{ConnectionId: connID}
	raw, err := MarshalFrame(NewReadyFrame(g.negotiated, ready))
	if err != nil {
		return nil, "", err
	}
	g.active = true
	return raw, connID, nil
}

func (g *goHostCore) onFrame(frame []byte) ([][]byte, []uint64, *RpcError) {
	return g.onFrameAt(frame, time.Now())
}

func (g *goHostCore) onFrameAt(frame []byte, receivedAt time.Time) ([][]byte, []uint64, *RpcError) {
	return g.onFrameReceipt(frame, requestReceipt{at: receivedAt})
}

// onFrameReceipt retains original trusted timing while validating the envelope.
func (g *goHostCore) onFrameReceipt(frame []byte, receipt requestReceipt) ([][]byte, []uint64, *RpcError) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: host closed")
	}
	if !g.active {
		// Only hello is legal pre-ACTIVE and it is consumed by
		// acceptHello; anything else here is a state violation.
		if _, err := unmarshalSessionFrame(frame); err != nil {
			var rpc *RpcError
			if asErr(err, &rpc) {
				return nil, nil, rpc
			}
			return nil, nil, NewRpcError(ErrorCodeInvalidArgument, "syntra: malformed frame")
		}
		return nil, nil, NewRpcError(ErrorCodeFailedPrecondition, "syntra: frame before handshake completed")
	}
	f, _, fatal := g.faults.decode(frame, g.negotiated, false, g.terminalFenced)
	if f == nil {
		return nil, nil, fatal
	}
	switch BodyKindOf(f) {
	case BodyKindRequest:
		return nil, nil, g.onRequestLocked(f, receipt)
	case BodyKindCancel:
		if g.authorizationRevoked {
			return nil, nil, nil
		}
		id := f.GetRequestId()
		if call, ok := g.outstanding[id]; ok {
			call.cancelled = true
			g.selectResultLocked(call, NewWireErrorResult(ErrorCodeCancelled, "syntra: cancelled"))
			return nil, []uint64{id}, nil
		}
		return nil, nil, nil
	default:
		// Clients never send these; tolerate without a storm.
		return nil, nil, nil
	}
}

// onRequestLocked validates one request and either queues it for
// dispatch or answers it immediately with a terminal error. Callers MUST
// hold g.mu.
// onRequestLocked validates monotonic requests, preserving replay rejection even
// while terminal fencing suppresses admission. The caller holds g.mu.
//
// Rust reference: Use the default or capped wire timeout and close on non-increasing IDs; Go also consumes IDs while terminal output is fenced.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1261-L1288
func (g *goHostCore) onRequestLocked(f *Frame, receipt requestReceipt) *RpcError {
	id := f.GetRequestId()
	if id <= g.highwater {
		g.active = false
		_ = g.conn.Close()
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: non-increasing request_id")
	}
	g.highwater = id
	if g.terminalFenced || g.gracefulFenced || g.authorizationRevoked {
		// Continue protocol validation without creating pending work, output or
		// correlation capacity. A fence must not hide fatal replay/framing errors.
		if req := f.GetRequest(); req == nil || ValidateMethod(req.GetMethod()) != nil || ValidatePayloadSize(len(req.GetPayload())) != nil {
			return NewRpcError(ErrorCodeInvalidArgument, "syntra: invalid request during retirement")
		}
		return nil
	}
	if len(g.outbound)+len(g.outstanding) >= g.cfg.writerCapacity+g.cfg.maxPending {
		return NewRpcError(ErrorCodeResourceExhausted, "syntra: terminal output capacity exhausted")
	}
	req := f.GetRequest()
	budget := g.cfg.timeout
	if req.GetTimeoutMs() > 0 {
		budget = time.Duration(req.GetTimeoutMs()) * time.Millisecond
	}
	if budget > g.cfg.maxTimeout {
		budget = g.cfg.maxTimeout
	}
	deadline := receipt.at.Add(budget)
	// Protect immediate rejections and pending calls before selector dispatch.
	originalBudget := requestBudgetAt(receipt, deadline)
	fail := func(code ErrorCode, msg string) *RpcError {
		if originalBudget.Err() != nil {
			code, msg = ErrorCodeDeadlineExceeded, "syntra: deadline exceeded"
		}
		if len(g.outbound) >= g.cfg.writerCapacity+g.cfg.maxPending {
			return NewRpcError(ErrorCodeResourceExhausted, "syntra: terminal output capacity exhausted")
		}
		g.outbound = append(g.outbound, selectedHostOutput(g.negotiated, id, NewWireErrorResult(code, msg), nil))
		return nil
	}
	if req == nil {
		return fail(ErrorCodeInvalidArgument, "syntra: nil request")
	}
	if originalBudget.Err() != nil {
		return fail(ErrorCodeDeadlineExceeded, "syntra: deadline exceeded")
	}
	if err := ValidateMethod(req.GetMethod()); err != nil {
		return fail(ErrorCodeInvalidArgument, "syntra: malformed method")
	}
	if err := ValidatePayloadSize(len(req.GetPayload())); err != nil {
		return fail(ErrorCodeResourceExhausted, "syntra: payload exceeds bound")
	}
	g.outstanding[id] = &hostCall{deadline: deadline, receipt: receipt, budget: &originalBudget}
	g.pending = append(g.pending, pendingReq{id: id, req: req})
	return nil
}

func (g *goHostCore) takePending() (uint64, *RpcRequest, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.pending) == 0 {
		return 0, nil, false
	}
	p := g.pending[0]
	g.pending[0] = pendingReq{}
	g.pending = g.pending[1:]
	return p.id, p.req, true
}

func (g *goHostCore) isCancelled(requestID uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	call, ok := g.outstanding[requestID]
	return ok && call.cancelled
}

func (g *goHostCore) answer(requestID uint64, result *RpcResult) ([]byte, bool, error) {
	out, expired, err := g.answerOutput(requestID, result)
	defer out.reservation.release()
	if err == nil {
		err = out.encodeResult()
	}
	return out.frame, expired, err
}

func (g *goHostCore) answerOutput(requestID uint64, result *RpcResult) (hostOutput, bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return hostOutput{}, false, NewRpcError(ErrorCodeFailedPrecondition, "syntra: host closed")
	}
	call, ok := g.outstanding[requestID]
	if !ok {
		return hostOutput{}, false, nil
	}
	if call.selected == nil {
		if err := ValidateResult(result); err != nil {
			return hostOutput{}, false, err
		}
	}
	g.selectResultLocked(call, result)
	return g.retireCallLocked(requestID, call), false, nil
}

func (g *goHostCore) retireCallLocked(requestID uint64, call *hostCall) hostOutput {
	delete(g.outstanding, requestID)
	out := selectedHostOutput(g.negotiated, requestID, call.selected, call.output)
	if out.size() > MaxFrameBytes {
		out.result = NewWireErrorResult(ErrorCodeResourceExhausted, "syntra: result exceeds bound")
	}
	return out
}

// notify snapshots ordinary notification output unless the connection is fenced.
func (g *goHostCore) notify(payload []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: host closed")
	}
	if g.gracefulFenced || g.authorizationRevoked {
		return NewRpcError(ErrorCodeUnavailable, "syntra: host draining")
	}
	if g.terminalFenced {
		return nil
	}
	if !g.active {
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: notify before handshake completed")
	}
	if err := ValidatePayloadSize(len(payload)); err != nil {
		return err
	}
	if len(g.outbound) >= g.cfg.writerCapacity {
		return NewRpcError(ErrorCodeResourceExhausted, "syntra: outbound notification backlog full")
	}
	raw, err := MarshalFrame(NewNotificationFrame(g.negotiated, &Notification{Payload: payload}))
	if err != nil {
		return err
	}
	bytes := len(raw)
	for _, frame := range g.outbound {
		bytes += frame.size()
	}
	if bytes > hostNotificationBacklogBytes {
		return NewRpcError(ErrorCodeResourceExhausted, "syntra: outbound notification byte backlog full")
	}
	g.outbound = append(g.outbound, hostOutput{frame: raw, notification: true})
	return nil
}

func (g *goHostCore) nextOutbound() ([]byte, bool) {
	out, ok := g.nextOutput()
	defer out.reservation.release()
	if err := out.encodeResult(); err != nil {
		panic("syntra: core marshal failed: " + err.Error())
	}
	return out.frame, ok
}

func (g *goHostCore) nextOutput() (hostOutput, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.outbound) == 0 {
		return hostOutput{}, false
	}
	raw := g.outbound[0]
	g.outbound[0] = hostOutput{} // Do not retain a drained frame in the backing array.
	g.outbound = g.outbound[1:]
	if len(g.outbound) == 0 {
		g.outbound = nil
	}
	return raw, true
}

func (g *goHostCore) reapExpired(now time.Time) []uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	var expired []uint64
	for id, call := range g.outstanding {
		if call.selected != nil {
			continue
		}
		if !now.Before(call.deadline) || call.budget != nil && call.budget.Err() != nil {
			expired = append(expired, id)
		}
	}
	for _, id := range expired {
		call := g.outstanding[id]
		delete(g.outstanding, id)
		result := NewWireErrorResult(ErrorCodeDeadlineExceeded, "syntra: deadline exceeded")
		g.outbound = append(g.outbound, selectedHostOutput(g.negotiated, id, result, call.output))
	}
	kept := g.pending[:0]
	for _, p := range g.pending {
		if _, ok := g.outstanding[p.id]; ok {
			kept = append(kept, p)
		}
	}
	clear(g.pending[len(kept):])
	g.pending = kept
	return expired
}

func (g *goHostCore) selectResult(id uint64, result *RpcResult) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if call := g.outstanding[id]; call != nil {
		g.selectResultLocked(call, result)
	}
}

// Rust reference: A single host outcome wins; expiry at selection beats a new candidate, independently of later writer admission.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L413-L429
func (g *goHostCore) selectResultLocked(call *hostCall, result *RpcResult) {
	if call.selected != nil {
		return
	}
	if !time.Now().Before(call.deadline) || call.budget != nil && call.budget.Err() != nil {
		result = NewWireErrorResult(ErrorCodeDeadlineExceeded, "syntra: deadline exceeded")
	}
	call.selected = result
}

func (g *goHostCore) callDeadline(id uint64) (time.Time, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	call, ok := g.outstanding[id]
	if !ok {
		return time.Time{}, false
	}
	return call.deadline, true
}

// callReceipt returns timing without running application policy under core.mu.
func (g *goHostCore) callReceipt(id uint64) (requestReceipt, time.Time, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	call, ok := g.outstanding[id]
	if !ok {
		return requestReceipt{}, time.Time{}, false
	}
	return call.receipt, call.deadline, true
}

// setRequestBudget updates the core's expiry/selection source as well as the
// callback context. Existing first-terminal selection is never overwritten.
func (g *goHostCore) setRequestBudget(id uint64, budget RequestBudget) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if call := g.outstanding[id]; call != nil {
		call.deadline = minTime(call.deadline, budget.deadline)
		call.budget = &budget
	}
}

// terminalPending excludes cancellation, expiry, and already-selected outcomes.
func (g *goHostCore) terminalPending(id uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.closed && liveHostCall(g.outstanding[id])
}

func liveHostCall(call *hostCall) bool {
	return call != nil && call.selected == nil && !call.cancelled && time.Now().Before(call.deadline) && (call.budget == nil || call.budget.Err() == nil)
}

func (g *goHostCore) reserveOutput(id uint64, payloadBytes int) (*outputReservation, *RpcError) {
	g.mu.Lock()
	defer g.mu.Unlock()
	call := g.outstanding[id]
	if g.closed || g.terminalFenced || !liveHostCall(call) {
		return nil, NewRpcError(ErrorCodeUnavailable, "syntra: request no longer live")
	}
	reservation := g.cfg.outputBudget.reserve(payloadBytes)
	if reservation == nil {
		return nil, NewRpcError(ErrorCodeResourceExhausted, "syntra: output budget exhausted")
	}
	call.output = reservation
	return reservation, nil
}

// fenceTerminal suppresses unstarted core output and request admission while
// retaining existing first-terminal state and fatal protocol validation.
func (g *goHostCore) fenceTerminal() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.terminalFenced = true
	g.pending = nil
	g.discardOutputLocked()
}

func (g *goHostCore) withdrawPrincipal(denialID uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.authorizationRevoked = true
	g.pending = nil
	kept := g.outbound[:0]
	for _, out := range g.outbound {
		if !out.notification {
			kept = append(kept, out)
		}
	}
	clear(g.outbound[len(kept):])
	g.outbound = kept
	denial := NewWireErrorResult(ErrorCodeUnauthenticated, "syntra: credential not accepted")
	for id, call := range g.outstanding {
		if id != denialID {
			g.selectResultLocked(call, denial)
		}
	}
}

// queueWithdrawn keeps the correlated denial ahead of remaining sibling
// results. Already-selected outcomes and output reservations transfer intact.
func (g *goHostCore) queueWithdrawn() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, call := range g.outstanding {
		if call.selected != nil {
			g.outbound = append(g.outbound, g.retireCallLocked(id, call))
		}
	}
}

func (g *goHostCore) close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: host already closed")
	}
	g.closed = true
	g.pending = nil
	g.discardOutputLocked()
	g.outstanding = nil
	return nil
}

func (g *goHostCore) discardOutputLocked() {
	for _, out := range g.outbound {
		out.reservation.release()
	}
	g.outbound = nil
	for _, call := range g.outstanding {
		call.output.release()
		call.output = nil
	}
}

// mustMarshal encodes f or panics. Callers pass frames built by the
// constructors above, which always validate; a failure here is a core
// bug, and panicking surfaces it instead of emitting a half frame.
func mustMarshal(f *Frame) []byte {
	raw, err := MarshalFrame(f)
	if err != nil {
		panic("syntra: core marshal failed: " + err.Error())
	}
	return raw
}

// asErr reports whether err is a *RpcError.
func asErr(err error, target **RpcError) bool {
	if err == nil {
		return false
	}
	rerr, ok := err.(*RpcError)
	if !ok {
		return false
	}
	*target = rerr
	return true
}
