package syntra

// activeFrameFaults counts only rejected, complete envelopes that have no
// reliable correlation or immediate connection-fatal cause. The first eight
// are dropped; even intervening good frames do not reset the connection limit.
//
// Rust reference: ResourceExhausted is fatal and the ninth counted ACTIVE fault closes.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L981-L998
type activeFrameFaults uint8

func (n *activeFrameFaults) reject(err error, terminalFenced bool) *RpcError {
	var rpc *RpcError
	if !asErr(err, &rpc) {
		rpc = NewRpcError(ErrorCodeInvalidArgument, "syntra: malformed frame")
	}
	// SNTR-TRC-006 retains hard malformed-input precedence during the
	// scoped terminal fence, not ordinary ACTIVE fault tolerance.
	if terminalFenced || rpc.Code == ErrorCodeResourceExhausted {
		return rpc
	}
	if *n < 8 {
		(*n)++
		return nil
	}
	return rpc
}

// decode validates before using a header for correlation or protocol decisions.
// An initiator may settle one call for an otherwise valid result that has no
// outcome or carries a zero error code.
//
// Rust reference: The initiator settles only narrowly correlated invalid outcomes; Go separately makes a sole future body and zero-ID requests fatal.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L443-L477
func (n *activeFrameFaults) decode(raw []byte, version uint32, correlate, terminalFenced bool) (frame *Frame, invalidResult uint64, fatal *RpcError) {
	scan, err := scanWireStructure(raw)
	if err != nil {
		return nil, 0, n.reject(err, terminalFenced)
	}
	if err := scan.validate(false); err != nil {
		var rpc *RpcError
		if asErr(err, &rpc) && rpc.Code == ErrorCodeUnimplemented && scan.body.future {
			// The connection spec explicitly closes on a sole valid future body.
			return nil, 0, rpc
		}
		if correlate && scan.hasResult && scan.outcome.count == 0 {
			if id, ok := invalidResultID(raw, version); ok {
				return nil, id, nil
			}
		}
		return nil, 0, n.reject(err, terminalFenced)
	}
	if err := scan.validateActiveHeader(version); err != nil {
		return nil, 0, err
	}
	f, err := unmarshalScannedFrame(raw)
	if err != nil {
		if correlate && scan.hasResult {
			if id, ok := invalidResultID(raw, version); ok {
				return nil, id, nil
			}
		}
		return nil, 0, n.reject(err, terminalFenced)
	}
	return f, 0, nil
}

func (s wireScan) validateActiveHeader(version uint32) *RpcError {
	if s.version == 0 {
		return NewRpcError(ErrorCodeInvalidArgument, "syntra: version 0 is never negotiated")
	}
	if s.version != version {
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: frame version mismatch")
	}
	if s.bodyTag == 12 && s.requestID == 0 {
		// CONF-CORE-009 explicitly requires native closure for zero-ID requests.
		return NewRpcError(ErrorCodeInvalidArgument, "syntra: request must carry a nonzero request_id")
	}
	if s.bodyTag == 10 || s.bodyTag == 11 {
		if s.requestID != 0 {
			return NewRpcError(ErrorCodeInvalidArgument, "syntra: handshake frame must carry request_id 0")
		}
		return NewRpcError(ErrorCodeFailedPrecondition, "syntra: re-handshake on the same connection is forbidden")
	}
	return nil
}
