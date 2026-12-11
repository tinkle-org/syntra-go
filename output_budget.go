package syntra

import (
	"sync"
	"sync/atomic"

	"google.golang.org/protobuf/proto"
)

// OutputBudget bounds the logical request payload bytes plus one fixed
// serialized result Frame reservation per admitted handler. Share the same
// budget across connections and Host instances that share a resource limit.
// This is process-local accounting, not a bound on memory or carrier bytes.
// Construct with NewOutputBudget and do not copy a budget after first use.
type OutputBudget struct {
	mu                 sync.Mutex
	used               int
	capacity           int
	responseFrameBytes int
}

// NewOutputBudget creates a byte pool. The per-call responseFrameBytes includes
// the complete Protobuf envelope (even for empty success), but not record
// framing. It must be 1024..MaxFrameBytes; capacity must be at least that large.
// The minimum leaves room for local terminal errors and prevalidated receipts.
// Handlers should bound output before allocating it. An oversized success is
// replaced with ResourceExhausted; an oversized error keeps its code and
// receives a short diagnostic.
func NewOutputBudget(capacity, responseFrameBytes int) (*OutputBudget, error) {
	if responseFrameBytes < 1024 || responseFrameBytes > MaxFrameBytes || capacity < responseFrameBytes {
		return nil, NewRpcError(ErrorCodeInvalidArgument, "syntra: invalid output budget")
	}
	return &OutputBudget{capacity: capacity, responseFrameBytes: responseFrameBytes}, nil
}

// BytesInUse reports bytes held by handlers or by their unsent or active
// results. A reservation is not proof that the peer received the result.
func (b *OutputBudget) BytesInUse() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// Rust reference: Charge request bytes plus the serialized response allowance, retaining the charge across execution and delivery; Go uses a fixed local allowance, not operation grants.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_execution.rs#L281-L304
func (b *OutputBudget) reserve(payloadBytes int) *outputReservation {
	n := payloadBytes + b.responseFrameBytes // each term is at most MaxFrameBytes
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.capacity-b.used {
		return nil
	}
	b.used += n
	r := &outputReservation{budget: b, bytes: n}
	r.refs.Store(2) // independent worker and result delivery owners
	return r
}

type outputReservation struct {
	budget *OutputBudget
	bytes  int
	refs   atomic.Int32
}

func (r *outputReservation) release() {
	if r != nil && r.refs.Add(-1) == 0 {
		r.budget.mu.Lock()
		r.budget.used -= r.bytes
		r.budget.mu.Unlock()
	}
}

// Rust reference: An over-budget success becomes ResourceExhausted; an oversized failure keeps its code with a short diagnostic.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L2320-L2358
func (r *outputReservation) boundResult(version uint32, id uint64, result *RpcResult) *RpcResult {
	if proto.Size(NewResultFrame(version, id, result)) <= r.budget.responseFrameBytes {
		return result
	}
	if err := result.GetError(); err != nil {
		return NewWireErrorResult(NormalizeErrorCode(int32(err.GetCode())), "syntra: request failed")
	}
	return NewWireErrorResult(ErrorCodeResourceExhausted, "syntra: result exceeds bound")
}

// hostOutput owns an encoded frame or a selected result that has not yet
// acquired a writer slot, and the delivery reference to any reservation.
type hostOutput struct {
	frame        []byte
	notification bool
	result       *RpcResult
	requestID    uint64
	version      uint32
	reservation  *outputReservation
}

func selectedHostOutput(version uint32, id uint64, result *RpcResult, reservation *outputReservation) hostOutput {
	return hostOutput{version: version, requestID: id, result: result, reservation: reservation}
}

func (out hostOutput) size() int {
	if out.result != nil {
		return proto.Size(NewResultFrame(out.version, out.requestID, out.result))
	}
	return len(out.frame)
}

func (out *hostOutput) snapshotResult() {
	out.result = proto.Clone(out.result).(*RpcResult)
}

func (out *hostOutput) encodeResult() error {
	if out.result == nil {
		return nil
	}
	raw, err := MarshalFrame(NewResultFrame(out.version, out.requestID, out.result))
	if err != nil {
		return err
	}
	out.frame, out.result = raw, nil
	return nil
}
