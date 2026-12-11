# Rust rc.12 transport parity

[`syntra-rust.json`](syntra-rust.json) pins the published Rust reference. The
`syntra-net`, `syntra-runtime`, and `syntra-ffi` rc.12 tags point to that same
commit. [Syntra 1.0][spec] is normative if implementations disagree. The pin is
independent of the Go release number and is not a Go build dependency.

`Rust reference:` comments identify the behavior being matched, not where the
Go text was copied from. Some code predates this migration: for example,
`channel_auth.go` and `securechannel/frame.go` are reused from Go rc.4. The
generated Go files trace through their `proto/syntra/v1` inputs, not through
handwritten Rust functions. Platform clock and socket shims, Go contexts, and
resource-ownership helpers are implementation choices; cite the invariant they
serve rather than claiming a direct Rust equivalent.

Keep each reference beside the Go code enforcing the rule, using the full SHA,
file, and a `#Lstart-Lend` range. Review whether that range actually supports
the comment; CI checks only that the link points into the pinned tree. Update
links when changing the reference pin. The following map is an index, not a
claim that a loopback echo covers every rule in a row.

| Area | Rust reference | Go evidence |
| --- | --- | --- |
| Envelope, error and handshake schema; opaque application bytes | [Frame decoding and validation][frame] | `codec.go`, `proto/syntra/v1`, `tests/schema/check-reference.py`, `codec_*_test.go`, `wire_*_test.go` |
| Noise context, exact Returning key routing, first-record confirmation, nonce/record limits | [Responder handshake][noise] and [protected records][records] | `securechannel/channel.go`; vectors, proof, clock, and record-limit tests |
| TCP prefix, WS/WSS binary messages, TLS proof and active I/O bounds | [TCP records][tcp], [WS records][ws], [verified TLS][tls], [active reader][read] | `transport/{tcp,websocket,ordered,tlsstream}` tests and independent carrier fixtures |
| Complete frames in the Ready record and buffered partial-frame deadline | [Initiator readiness handoff][ready] | `connection.Connect`, `TestConnectAccountsForCompleteReadyBatchBeforePublishing`, and ordered readiness/budget tests |
| RPC correlation, malformed frames, cancellation and deadline outcomes | [Initiator result handling][result] and [host cancel handling][cancel] | `session.go`, `runtime_alignment_test.go`, request budget tests and interop |
| Explicit peer admission, callback limits, FIFO authorization, receipt-based caps, real callback joins | [Native listener policy and setup][listener] and [per-peer authorization][authorize] | `transport/tcp/tcphost_native.go`, `transport/tcp/tcppolicy_native.go`, `admission_order_test.go`, `request_budget_test.go` |
| Binding freshness and withdrawal, including before Ready | [Returning authority before Ready][freshness] and [per-poll I/O checks][gate] | Go TCP policy and ordered freshness/retirement tests |
| Exact-generation targeting, push backpressure and loss | [Native peer notification lookup][push] and [initiator notification delivery][notifications] | `Host.Peers`, `Peer.Notify`, `Peer.TryNotify`, `client_notification.go`, writer and TCP lifecycle tests |
| Terminal receipt reservation, barrier, independent commit evidence, scoped output and loss | [Reservation preflight][reservation] and [exact-receipt transport test][receipt] | Go terminal receipt, outcome, callback-budget and writer tests; Returning interop |
| Output accounting and graceful versus abortive shutdown | [Output-charge tests][charges] and [graceful drain][drain] | `output_budget.go`, `connection/graceful.go`, Go host writer, lifecycle, TCP and carrier tests |

The Go API uses `context.Context`, exact `*tcp.Peer` handles and joined
lifecycle methods. A peer handle can cancel before Ready; a ready-peer snapshot
doesn't retain authority. A static method allowlist can be implemented in
`HostPolicy.Authorize` without a separate listener API. The SDK implements
transport and receipt coordination, not the storage transaction: applications
supply enrollment and revocation authority, method policy and durable effects.
Native `Peer.Notify` waits at most 120 seconds in elapsed time or until the
caller or peer stops. `TryNotify` does not wait.

Native TCP takes normal Go addresses and allows DNS resolution inside the
initiator attempt budget; the Rust FFI adapter accepts numeric endpoints.
The Go TCP initiator has a 15 s attempt ceiling; the listener keeps its 5 s
accept-through-Ready ceiling. For shared request/result accounting, Go reserves a
fixed serialized response allowance from an explicit `OutputBudget` rather
than porting Rust-specific operation classes or external quota tickets.
Selected RPC results can wait behind a busy writer without moving into the
wire queue. That pending FIFO is capped by the connection's RPC limit and
8 MiB; exhausting the hard bound can still terminate a stalled connection.
One bounded policy-only fallback slot allows live authorization to run even
when handler execution is saturated; the policy queue itself remains bounded.
Every host admits requests in receive order through authorization and
post-authorization budget selection; admitted handlers still run concurrently.
The runtime selects only v1 even if a Go initiator offers a wider range.
Returning TCP rechecks authority before Ready; the idle watchdog waits until
that check is due again instead of immediately repeating it. Freshness is
measured from observation start in both cases. The native policy adapter's
explicit `Withdraw` verdict stops that peer immediately, including on a late
callback, rather than promising delivery of a correlated denial. At the core
authorization cutoff Go also suppresses notifications not yet handed to the
carrier. Rust's [runtime queue test][withdraw-notify] retains a queued
notification during denial drain; that is not proof of protected wire delivery
past withdrawal.

The SDK owns the Syntra-specific binding of records to TCP, WS and WSS, even
when the embedder supplies the stream or TLS provider. The core and secure
channel do not open sockets. Applications select a permitted binding and
provide policy and trust; they do not implement Syntra framing, deadlines,
or the protected-write gates.

The Go WS/WSS entry points do not dial URLs. To include caller-owned trust-root
loading, resolution and socket dialing in the attempt, start the
[establishment budget before setup](README.md#using-the-sdk) and carry it through
Ready. Rust's URL dialer owns those phases; the connected-stream path can
enforce the same total cutoff without moving sockets into the core.

Like [native Rust WSS][native-tls], Go's built-in TLS provider accepts an
HTTP/1.1 peer that omits ALPN. A [custom provider][tls] must negotiate
`http/1.1`. WS/WSS clients validate the selected binding and ignore unrelated
Upgrade response headers, without storing cookies or following redirects.
Both implementations send an empty WebSocket Close control on graceful
shutdown. Go then explicitly attempts write-side shutdown, including TLS
`close_notify` for WSS. The native Go server rejects a browser Origin with
HTTP 403 as [the spec requires][origin]; Rust rc.12 responds with HTTP 400.
Go retains stricter server-side Upgrade checks for the Host header and
credential or body-framing headers.

A Go `Host`, like the [Rust runtime host][diagnostic-id], rejects a Hello
credential matching an ID in its own live registry before credential policy.
Neither registry is shared across independent hosts or used to resume
authority. Credential policy must still reject diagnostics as credentials.
Go follows the spec and closes immediately for a sole future frame body or a
zero-ID request (`active_frame.go`); the corresponding Rust runtime can count
these as malformed input instead of closing immediately.

The channel stops issuing new verified identity at either record limit.
Previously issued binding evidence does not grant another record. The native
TCP adapter returns the evidenced result from the handler before the runtime
selects and writes it, as the [Rust adapter][retire-handler] does.
Custom Go handlers can use `RetireWithTerminalReceipt` for that contract.
`CompleteTerminalReceipt` retains its synchronous local-write semantics for
existing callers. The declared terminal observation timeout is 100 ms–1 s in
both Go and Rust rc.12. Native TCP defaults to 250 ms; `OpenHost` requires an
explicit bound. The lower bound is an implementation policy, not a wire rule.

Terminal receipts require a carrier that gates every nonblocking raw write
attempt, including poller retries. The built-in TCP path uses directly owned
native sockets on Linux and macOS. On stock Windows builds and on wrapped TCP
streams without this capability, ordinary transport remains available, but
terminal reservation fails before mutation. The Windows amd64/arm64
`syntra_windows_receipts` build tag is for native qualification only. It uses
one synchronous nonblocking Winsock send per gate entry and bounded writability
waits outside the gate. Positive socket linger or failed native writer setup
leaves the pre-mutation refusal in place. Keep the release default unchanged
until both architectures pass the native TCP and pinned interop checks. Rust rc.12 passed
31 terminal receipt tests in its [Windows x64 release job][rust-windows-job];
the partial-send tests inject backpressure on real sockets. The Go qualification
also requires observed kernel backpressure. A successful receipt write
attempts write-side shutdown in the reserved tail, without permitting another
record write. It is not a delivery acknowledgment.

Not in scope: UniFFI, platform packaging, managed reconnect, proxy adapters,
UDP, experimental HTTP/HTTPS record carriers, or the negotiated update-recovery
profile. Application methods, replay, and synchronization are outside the SDK.
The seven retained transport schemas are compared separately from the omitted
recovery profile.

Before release, run the cgo-free tests and isolated consumer build, the race
suite, benchmark smoke, and the pinned interop matrix. Require native Linux,
macOS and Windows results; cross-compilation is not a Windows runtime check.
Downstream integrations should run their own acceptance tests against the
pure-Go candidate before changing dependency pins. The SDK checks qualify
the stated transport surface, not every deployment or a formal proof of
protocol conformance.

[spec]: https://github.com/tinkle-org/syntra-spec/tree/985d90eb5ee6d7aec0d20ea088430f271eed7cd7/specifications
[rust-windows-job]: https://github.com/tinkle-org/syntra-rs/actions/runs/47995775631/job/147238737713
[frame]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-core/src/frame.rs#L101-L161
[noise]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-core/src/secure_channel/mod.rs#L456-L517
[records]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-core/src/secure_channel/mod.rs#L605-L656
[tcp]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/tcp.rs#L24-L56
[ws]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/websocket.rs#L238-L274
[tls]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/tls.rs#L174-L206
[native-tls]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/websocket.rs#L512-L527
[origin]: https://github.com/tinkle-org/syntra-spec/blob/985d90eb5ee6d7aec0d20ea088430f271eed7cd7/specifications/transports.md#L309-L318
[read]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1495-L1539
[ready]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2183-L2229
[result]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L652-L685
[cancel]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1857-L1865
[listener]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L1170-L1270
[authorize]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L837-L916
[diagnostic-id]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host.rs#L1149-L1166
[freshness]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L2514-L2588
[gate]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L906-L970
[push]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L1382-L1430
[notifications]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/initiator.rs#L1096-L1139
[withdraw-notify]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/tests/runtime_defects.rs#L786-L820
[reservation]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L622-L680
[receipt]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/tests/terminal_receipt.rs#L499-L511
[retire-handler]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-ffi/src/uniffi_api/host.rs#L1080-L1089
[charges]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump/operation_output_tests.rs#L141-L159
[drain]: https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/pump.rs#L1644-L1684
