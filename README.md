# Syntra Go

Syntra Go is a native Go implementation of the Syntra 1.0 network transport.
It provides encrypted connections, bounded RPC and notification delivery, and
connection lifecycle management. Applications own credential verification,
authorization policy, payload schemas, durable effects, and synchronization.
The SDK does not replay application requests.

Build the SDK with the standard Go toolchain, including `CGO_ENABLED=0`.
Consumers do not need Rust, a C compiler, native archives, or a custom build
system. Use an explicit pure-Go release version once it is published; Go
`v1.0.0-rc.5` and `v1.0.0-rc.6` are historical Rust-backed releases.

## Protocol and scope

[Syntra 1.0](https://github.com/tinkle-org/syntra-spec/tree/985d90eb5ee6d7aec0d20ea088430f271eed7cd7/specifications)
is normative. [`syntra-rs`](https://github.com/tinkle-org/syntra-rs) is the
independent reference implementation. [`syntra-rust.json`](syntra-rust.json)
pins it for interoperability tests only.

The SDK transports opaque application bytes. The generated `Frame` is an
envelope carried inside encrypted records, not a plaintext protocol. Noise
server pins, key IDs, and scopes must be provisioned through a trusted channel.
A transport timeout, canceled RPC, or successful notification enqueue does not
prove delivery or rollback.

## Using the SDK

Use [`transport/tcp`](transport/tcp) for encrypted TCP. `tcp.DialClient`
establishes one connection through readiness; pass a context to each `Call`
and close the client to stop and join it. Use `CallWithTimeout` to set an
explicit RPC budget. `tcp.Listen` accepts application
policy callbacks for peer admission, verified hello credentials, and live
per-method authorization. The host owns its listener and joins its peers on
shutdown. `Host.Peers` snapshots ready generations; use the exact `Peer` to
enqueue notifications or disconnect. `CloseGracefully` on a client or peer
tries to drain eligible output within the caller's budget; it does not prove
delivery. To supply I/O for a supported carrier, use the lower-level
[`connection`](connection) package with ordered message I/O.
`connection.AcceptPeer` exposes the joined lifecycle of one responder without
owning its shared runtime host.

The [pinned interoperability suite](tests/interoperability) exercises TCP,
WS, and WSS in both Go/Rust directions, including terminal receipts on
Returning TCP. Plain WS is loopback-only. Public WSS requires verified TLS
and separately provisioned Noise identity. The SDK does not enable the
experimental HTTP/HTTPS record carriers or the update-recovery profile.
Syntra 1.0 does not define a UDP binding.

[`transport/websocket`](transport/websocket) takes a connected stream for WS or
a verified TLS proof for WSS. To bound the whole attempt, create an
`ordered.EstablishmentBudget` **before** loading trust roots, resolving DNS, or
dialing. Use `budget.Context(ctx)` for caller-owned setup that accepts a context.
For WS, pass that same budget in `ordered.Options.Budget` to `websocket.Connect`.
For WSS, pass it to `tlsstream.Connect`; `websocket.ConnectTLS` carries the proof's
budget through Upgrade, Noise, and Ready. Keep the original caller context
through Ready. The total attempt is capped at 15 seconds and a shorter caller
deadline wins. The channel phase has its own 5-second maximum without resetting
the attempt. If setup spends 12 seconds of a 15-second attempt, at most 3
seconds remain. The budget cannot interrupt caller-owned work that ignores
cancellation.

Terminal receipts require gated native TCP writes. Stock Windows builds and
unsupported wrapped streams refuse reservation before the application effect;
ordinary TCP remains available. The [Windows candidate writer](RC12-PARITY.md)
is for qualification, not production use.
For authority observations, `tcp.Listen` accepts a `ReadTimeout` of
100 milliseconds to one second (zero selects 250 milliseconds). If you install
a terminal policy directly with `syntra.OpenHost`, set `ObservationTimeout`
explicitly within the same range.

When moving from rc.5 or rc.6, replace generated handle ownership and
cancellation with the native Go lifecycle and contexts. Method handlers,
persistence, and catch-up logic remain in the application.

The pure-Go transport carries forward wire code from rc.4 and uses the
[rc.12 parity checklist](RC12-PARITY.md) to qualify its behavior. Its managed
reconnect, proxy, and recovery packages are not part of this SDK.

See [SECURITY.md](SECURITY.md) for application responsibilities,
[CONTRIBUTING.md](CONTRIBUTING.md) for development checks, and
[BENCHMARKS.md](BENCHMARKS.md) for benchmark scope.
