# Syntra Go

Syntra Go is a generated UniFFI binding for Syntra 1.0 over encrypted TCP.
The Rust `syntra-core`, `syntra-runtime`, and `syntra-net` crates own protocol
validation, secure channels, session lifecycle, and TCP I/O. Go uses the opt-in
UniFFI exports in `syntra-ffi`, separate from that crate's C API. Applications own
credential and key provisioning, authorization policy, payload schemas, and
durable effects.

The SDK builds from a temporary `syntra-rs` checkout pinned in
[`syntra-rust.json`](syntra-rust.json). No Rust source is kept in this module.

## Install on Linux

Pin an exact published and verified Rust-backed version rather than using
`@latest`. Once the Go rc.10 candidate is approved, published, and verified,
install it with:

```sh
go get github.com/tinkle-org/syntra-go@v1.0.0-rc.10
```

Import the root package:

```go
import syntra "github.com/tinkle-org/syntra-go"
```

The release build requires Go 1.23 or later, `CGO_ENABLED=1`, and a native GNU
Linux C toolchain on amd64 or arm64. Consumers do not need a custom build tag,
a Rust toolchain, or a shared Syntra library. The release module carries both
`libsyntra_go_linux_*.a` archives in its root; `go mod vendor` copies them with
the package. macOS arm64 is for local SDK development only; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## TCP API

- `syntra.ConnectTcp(config, cancel)` dials a numeric IP and port and waits for
  readiness under one attempt budget. The resulting `TcpClient` owns one
  connection; it does not reconnect or fall back to another mode. `Call` takes
  a method, opaque bytes, a millisecond timeout (zero uses the runtime default),
  and a `*Cancellation` from `NewCancellation`.
- `syntra.ListenTcp(config, callbacks)` starts a supervised listener. Implement
  `HostCallbacks` with `LookupKey`, `Admit`, `BindingActive`, and `Handle`.
  `Handle` returns `RpcReplyPayload` or `RpcReplyError` for an admitted RPC.
- `TcpHostConfig.MethodRules` is an immutable table that
  matches the exact principal returned by `Admit`, channel mode, and
  canonical method. An empty table or an unmatched request is denied. Use
  `AdmissionAllow` to permit a request, `AdmissionDeny` to reject only the
  request, or `AdmissionWithdraw` to reject it and withdraw the peer binding.
  Rust checks the table before dispatch under the runtime lifecycle read lock,
  without calling Go or waiting on live remote authorization.
- `TcpHost.Notify` enqueues to a listener-local peer ID. `TcpClient.NextNotification`
  reports payloads and cumulative loss for that connection. Use one notification
  reader per client; enqueue success is not proof of delivery.
- Use `TcpClient.Close()` or `TcpHost.Close(timeoutMs)` to shut down and join.
  On incomplete shutdown, keep the handle and retry `Close`. `Destroy` releases
  the generated handle once no longer in use; it does not join shutdown.

See [CONTRIBUTING.md](CONTRIBUTING.md) for regeneration and
[SECURITY.md](SECURITY.md) for callback and trust requirements.

## Scope and limits

The Go binding does not expose terminal receipts. Do not use it for workflows
that require a final authority check ordered with the start of a durable mutation.

The planned handoff is for an independent TCP SDK. This candidate is not ready
for `client-api`: static method rules and periodic binding checks do not provide
live pre-dispatch authorization, and the Go binding does not expose a
caller-selected cap measured from receipt of the complete request frame. An RPC
timeout or a callback-local timer is not that cap.

For production, use a verified tagged build on a supported platform with a
security-patched toolchain. Qualify the exact version and callbacks under your
deployment's trust and failure conditions. Do not deploy a flow that depends on
a guarantee missing above.
