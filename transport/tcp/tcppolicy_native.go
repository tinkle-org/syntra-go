package tcp

import (
	"bytes"
	"context"
	"maps"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/internal/graceful"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
)

// TerminalPolicy enables request-owned retirement on Returning peers. A
// terminal-capable listener uses Observe instead of BindingActive. Methods
// declares 1..8 fixed, non-sensitive success payloads per enabled method.
type TerminalPolicy struct {
	Methods map[string][][]byte
	// Prepare is read-only. Zero Retirement passes to Handle; a typed RPC
	// error returns to this caller without dispatch. Only Commit may mutate.
	Prepare func(context.Context, BoundPeer, string, []byte) (Retirement, error)
	// Observe supplies fresh independent authority, including before Ready and
	// while idle (nil transition), and after Commit (exact owned transition).
	// With a claim, return exact transition evidence even while Active. Without
	// a claim, Active supplies only a valid revision. A successful Commit call
	// alone never authorizes a receipt.
	Observe func(context.Context, VerifiedChannel, *syntra.TerminalTransition) (syntra.TerminalObservation, error)
	// Commit conditionally persists the exact transition, the application
	// effect, and its outcome together. See syntra.TerminalAuthority.
	Commit func(context.Context, VerifiedChannel, syntra.TerminalTransition) error
}

// Retirement is the result of read-only terminal preparation. A nonzero value
// selects the terminal flow; Operation is private application-owned data.
type Retirement struct {
	ExpectedRevision uint64
	Operation        string
}

func (h *Host) installTerminal() error {
	// Rust reference: Configure terminal outcomes per exact method and bound the encoded result before activating a connection.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L1017-L1051
	p := h.cfg.Policy.Terminal
	if p == nil {
		return nil
	}
	if h.cfg.Policy.LookupKey == nil || len(p.Methods) == 0 || len(p.Methods) > 256 || p.Prepare == nil || p.Observe == nil || p.Commit == nil {
		return connectionConfig()
	}
	policy := *p
	policy.Methods = nil
	h.cfg.Policy.Terminal = &policy
	h.core.TerminalMethods = make(map[string]syntra.TerminalMethodPolicy, len(p.Methods))
	for method, payloads := range p.Methods {
		if !validPolicyMethod(method) || len(payloads) == 0 || len(payloads) > 8 {
			return connectionConfig()
		}
		outcomes := make([][]byte, len(payloads))
		for i, payload := range payloads {
			if len(payload) > 1024 { // the runtime validates the tighter complete-frame bound
				return connectionConfig()
			}
			outcomes[i] = bytes.Clone(payload)
		}
		h.core.TerminalMethods[method] = syntra.TerminalMethodPolicy{
			Authority: terminalAuthority{}, OutcomePayloads: outcomes, ObservationTimeout: h.cfg.ReadTimeout,
		}
	}
	return nil
}

func (h *Host) serveAccepted(p *Peer, budget *ordered.EstablishmentBudget) {
	// Rust reference: Returning key lookup is routing before proof, not application authentication.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L446-L453
	policy := h.cfg.Policy
	security := h.security
	if policy.LookupKey != nil {
		security.VerifiedAuthorityOnly = true
		security.LookupKey = func(ctx context.Context, hint securechannel.Context) (securechannel.Key, error) {
			return callback(h, p, ctx, func(ctx context.Context) (securechannel.Key, error) {
				return policy.LookupKey(ctx, p, hint)
			})
		}
	}
	security.Authorize = func(ctx context.Context, id securechannel.VerifiedIdentity) error {
		ch := VerifiedChannel{Peer: p, Context: id.Context(), HandshakeHash: id.HandshakeHash()}
		p.verified.CompareAndSwap(nil, &ch)
		if ch.Context.Mode == securechannel.Bootstrap {
			return nil
		}
		_, err := callbackWithRelease(h.bindingChecks, p, ctx, func() {}, carrierWork, func(ctx context.Context) (struct{}, error) {
			if policy.Terminal == nil {
				return struct{}{}, policy.BindingActive(ctx, ch)
			}
			ev, err := policy.Terminal.Observe(ctx, ch, nil)
			if err != nil || ev.State != syntra.TerminalActive || ev.Revision == 0 || ev.Revision == ^uint64(0) ||
				ev.Transition != (syntra.TerminalTransition{}) || ev.OutcomeID != 0 {
				return struct{}{}, securechannel.ErrAuth
			}
			return struct{}{}, nil
		})
		return err
	}
	core := h.core
	if len(core.TerminalMethods) != 0 {
		core.TerminalMethods = maps.Clone(core.TerminalMethods)
		for method, item := range core.TerminalMethods {
			item.Authority = terminalAuthority{h: h, p: p}
			core.TerminalMethods[method] = item
		}
	}
	// Rust reference: Bind an application principal from explicit Hello credentials only after channel confirmation; Returning cannot bind anonymous.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L410-L423
	core.ChannelPolicy = func(ctx context.Context, _ syntra.ChannelIdentity, credential []byte) (string, error) {
		ch := p.verified.Load()
		if ch == nil {
			return "", securechannel.ErrAuth
		}
		principal, err := callback(h, p, ctx, func(ctx context.Context) (string, error) {
			return policy.Admit(ctx, *ch, credential)
		})
		if err != nil || len(principal) > 4096 || !utf8.ValidString(principal) || strings.TrimSpace(principal) == "" ||
			(ch.Context.Mode == securechannel.Returning && principal == "anonymous") {
			return "", syntra.NewRpcError(syntra.ErrorCodeUnauthenticated, "tcp: credential not accepted")
		}
		p.bound.Store(&BoundPeer{Channel: *ch, Principal: principal})
		return principal, nil
	}
	core.Authorize = func(ctx context.Context, _ string, method string) error { return h.authorize(p, ctx, method) }
	if len(h.budgetMethods) != 0 {
		core.AuthorizedRequestBudget = func(ctx context.Context, _ string, method string, payload []byte) (time.Duration, bool, error) {
			return h.requestCap(p, ctx, method, payload)
		}
	}
	core.Handler = func(ctx context.Context, req *syntra.RpcRequest) (*syntra.RpcResult, error) {
		return h.handle(p, ctx, req)
	}
	runtime, err := syntra.OpenHost(core)
	if err != nil {
		return // all static options were validated before listen
	}
	p.runtime.Store(runtime)
	opts := h.cfg.bindingOptions()
	opts.AttemptTimeout, opts.Budget = h.cfg.AttemptTimeout, budget
	_ = Accept(graceful.WithSession(p.ctx, &p.grace), p.conn, security, runtime, opts)
}

func (cfg HostConfig) bindingOptions() ordered.Options {
	interval := cfg.IdleFreshness / 2
	if cfg.Policy.Terminal != nil {
		return ordered.Options{
			EnableTerminalReceipts: true,
			BindingCheckInterval:   interval,
			BindingCheckTimeout:    cfg.ReadTimeout,
			BindingFreshness:       cfg.IdleFreshness,
		}
	}
	interval = (cfg.IdleFreshness / time.Millisecond / 2) * time.Millisecond
	timeout := min(cfg.ReadTimeout, interval)
	if cfg.IdleFreshness <= 500*time.Millisecond {
		interval, timeout = 250*time.Millisecond, 100*time.Millisecond
	}
	return ordered.Options{
		BindingCheckInterval: interval,
		BindingCheckTimeout:  timeout,
		BindingCloseTimeout:  time.Second,
	}
}

func (h *Host) authorize(p *Peer, ctx context.Context, method string) error {
	// Rust reference: Refuse to dispatch around unresolved authorization; late withdrawal still cancels the exact peer.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L852-L899
	bound := p.bound.Load()
	if bound == nil || h.cfg.Policy.Authorize == nil {
		return errCallback
	}
	// An expired waiter may still return a withdrawal. Don't admit another
	// authorization around that unresolved decision on this generation. The RPC
	// is denied rather than waiting on a timed-out callback.
	select {
	case p.authority <- struct{}{}:
	default:
		return errCallback
	}
	ctx, stop := p.policyTimeout(ctx, h.cfg.AuthorizeTimeout)
	defer stop()
	decision, err := callbackWithRelease(h.callbacks, p, ctx, func() { <-p.authority }, ordinaryWork, func(ctx context.Context) (Admission, error) {
		decision, err := h.cfg.Policy.Authorize(ctx, *bound, method)
		if decision == Withdraw && err == nil {
			p.Cancel()
		}
		return decision, err
	})
	if err != nil || decision != Allow {
		return errCallback
	}
	return nil
}

func (h *Host) requestCap(p *Peer, ctx context.Context, method string, payload []byte) (time.Duration, bool, error) {
	// Rust reference: Run the classifier after authorization; cap the original receipt-based deadline, not a refreshed duration.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1327-L1376
	bound := p.bound.Load()
	if bound == nil {
		return 0, false, errCallback
	}
	if _, ok := h.budgetMethods[method]; !ok {
		return 0, false, nil
	}
	type capResult struct {
		d        time.Duration
		selected bool
	}
	ctx, stop := p.policyTimeout(ctx, 25*time.Millisecond)
	defer stop()
	cap, err := callbackWithRelease(capSlots, p, ctx, func() {}, ordinaryWork, func(ctx context.Context) (capResult, error) {
		d, selected, err := h.cfg.Policy.RequestCap(ctx, *bound, method, payload)
		return capResult{d, selected}, err
	})
	return cap.d, cap.selected, err
}

func (h *Host) handle(p *Peer, ctx context.Context, req *syntra.RpcRequest) (*syntra.RpcResult, error) {
	bound := p.bound.Load()
	if bound == nil {
		return nil, syntra.NewRpcError(syntra.ErrorCodeUnauthenticated, "tcp: credential not accepted")
	}
	method, payload := req.GetMethod(), req.GetPayload()
	type reply struct {
		retirement Retirement
		payload    []byte
	}
	_, terminal := h.core.TerminalMethods[method]
	// Rust reference: Terminal preparation applies to configured Returning methods; pass-through rechecks permission before invoking the ordinary handler.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L1025-L1072
	out, err := ordinaryCallback(h, p, ctx, func(ctx context.Context) (reply, error) {
		if terminal && bound.Channel.Context.Mode == securechannel.Returning {
			decision, err := h.cfg.Policy.Terminal.Prepare(ctx, *bound, method, payload)
			if err != nil || decision != (Retirement{}) {
				return reply{retirement: decision}, err
			}
			if !callbackAllowed(ctx, ordinaryWork) {
				return reply{}, errCallback
			}
		}
		if h.cfg.Policy.Handle == nil {
			return reply{}, syntra.NewRpcError(syntra.ErrorCodeUnimplemented, "tcp: method not implemented")
		}
		out, err := h.cfg.Policy.Handle(ctx, *bound, method, payload)
		if err != nil {
			return reply{}, err
		}
		if err := syntra.ValidatePayloadSize(len(out)); err != nil {
			return reply{}, err
		}
		return reply{payload: bytes.Clone(out)}, nil
	})
	if err != nil {
		return nil, err
	}
	if d := out.retirement; d != (Retirement{}) {
		// Rust reference: Return the proven outcome to the runtime handler;
		// only the runtime selects and sends the exact receipt.
		// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L1080-L1089
		return syntra.RetireWithTerminalReceipt(ctx, d.Operation, d.ExpectedRevision)
	}
	return syntra.NewSuccessResult(out.payload), nil
}

type terminalAuthority struct {
	h *Host
	p *Peer
}

func (a terminalAuthority) Observe(ctx context.Context, claim syntra.TerminalTransition) (syntra.TerminalObservation, error) {
	ch := a.p.verified.Load()
	if ch == nil {
		return syntra.TerminalObservation{}, securechannel.ErrAuth
	}
	return callbackWithRelease(a.h.bindingChecks, a.p, ctx, func() {}, authorityWork, func(ctx context.Context) (syntra.TerminalObservation, error) {
		return a.h.cfg.Policy.Terminal.Observe(ctx, *ch, &claim)
	})
}

func (a terminalAuthority) Commit(ctx context.Context, claim syntra.TerminalTransition) error {
	// Rust reference: Retain the initiating execution lease and check the start gate before mutation; independent evidence, not the commit return, selects the receipt.
	// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L838-L867
	ch := a.p.verified.Load()
	if ch == nil {
		return securechannel.ErrAuth
	}
	// Reservation already owns the initiating RPC's execution slot.
	_, err := callbackWithRelease(nil, a.p, ctx, func() {}, authorityWork, func(ctx context.Context) (struct{}, error) {
		if !syntra.TerminalCommitAllowed(ctx) {
			return struct{}{}, errCallback
		}
		return struct{}{}, a.h.cfg.Policy.Terminal.Commit(ctx, *ch, claim)
	})
	return err
}
