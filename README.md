# Syntra Go

Syntra Go is a generated UniFFI binding for Syntra 1.0 over encrypted TCP.
The Rust `syntra-core`, `syntra-runtime`, and `syntra-net` crates own protocol
validation, secure channels, session lifecycle, and TCP I/O. Go uses the opt-in
UniFFI exports in `syntra-ffi`, separate from that crate's C API. Applications own
credential and key provisioning, authorization policy, payload schemas, and
durable effects.

The SDK builds from a temporary `syntra-rs` checkout pinned in
[`syntra-rust.json`](syntra-rust.json). The Go module does not vendor upstream
Rust source.

## Install on Linux

Check [Releases](https://github.com/tinkle-org/syntra-go/releases) for a published,
verified Rust-backed Go prerelease and pin its exact version. Do not use
`@latest`. The next planned Go prerelease is `v1.0.0-rc.6`, built from Rust
`syntra-ffi-v1.0.0-rc.12`. Use this pin only after the Go release is published
and verified:

```sh
go get github.com/tinkle-org/syntra-go@v1.0.0-rc.6
```

Go versions `v1.0.0-rc.10` and `v1.0.0-rc.11` are retired. Their old contents
remain cached by Go infrastructure; do not install or reuse those versions.
See the [Go version sequence](RELEASING.md#go-version-sequence).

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
- `TcpHost.Notify` enqueues to a listener-local peer ID. `TcpHost.TryNotify`
  enqueues synchronously without blocking or entering the async executor,
  returning `ErrTransportErrorResourceExhausted` when full or momentarily
  contended and `ErrTransportErrorClosed` once closing, fenced, or gone.
  `TcpClient.NextNotification` reports payloads and cumulative loss for that
  connection. Use one notification reader per client; enqueue success is not
  proof of delivery.
- Use `TcpClient.Close()` or `TcpHost.Close(timeoutMs)` to shut down and join.
  On incomplete shutdown, keep the handle and retry `Close`. `Destroy` releases
  the generated handle once no longer in use; it does not join shutdown.

### Opt in to request policy

Use the guarded `syntra.ListenTcpWithRequestPolicy` constructor to opt in to
request budget caps, terminal receipts, or both. `ListenTcp` is unchanged.
Pass the usual `TcpHostConfig` and `HostCallbacks`, a `TcpRequestPolicy`, and an
implementation of `RequestPolicyCallbacks`.

The policy lists select hooks for exact, canonical RPC methods; an empty list
disables that hook. Requests still need an allowing `MethodRules` entry for the
principal, channel mode, and method.

```go
// config includes a Returning allow rule for /example.Session/Retire.
host, err := syntra.ListenTcpWithRequestPolicy(config, hostCallbacks,
    syntra.TcpRequestPolicy{
        BudgetMethods: []string{"/example.Session/Retire"},
        TerminalMethods: []syntra.TerminalMethod{{
            Method:   "/example.Session/Retire",
            Payloads: [][]byte{[]byte("retired")},
        }},
    }, policyCallbacks)
```

- For a method in `BudgetMethods` with a matching allow rule, `RequestCap`
  classifies the request locally. Return `nil, nil` to keep the existing budget
  or a `*uint32` cap in milliseconds. Rust measures the cap from receipt of the
  complete request frame, including time spent in classification. A cap can
  only shorten the existing deadline; zero expires the request. Rust waits at
  most 25 ms for the classifier, or until the earlier RPC cutoff. A classifier
  failure or timeout refuses the request without dispatching it.
- Each `TerminalMethods` entry needs a Returning allow rule (or live
  authorization under `ListenTcpWithHostPolicy`) and one to eight
  predeclared, non-sensitive receipt payloads. For admitted Returning requests
  on these methods, `PrepareTerminal` can pass through to `Handle`, reject,
  return an explicit `TerminalDecisionError` with a registered nonzero Syntra
  error code, or request retirement at an expected authority revision. Rust
  reserves the reply and fences the writer before `CommitTerminal` can make
  the conditional durable change. A fresh `ObserveTerminal` read must return
  matching durable outcome evidence to select a payload by its one-based
  outcome ID. If delivered, the receipt is the ordinary `Call` response
  payload. There is no new wire message.
- With any terminal method configured, `ObserveTerminal` replaces
  `BindingActive` for **all Returning peers** on that listener, including before
  readiness, while idle, and during ordinary traffic. Bootstrap calls do not
  get terminal receipts.

### Opt in to live host policy

Use the guarded `syntra.ListenTcpWithHostPolicy` constructor to opt in to
pre-handshake socket admission, explicit capacity and timeout bounds
(`TcpHostLimits`), live per-RPC authorization, and deterministic peer-closed
notifications. This listener ignores `TcpHostConfig.MethodRules`; request caps
and Returning terminal methods remain opt-in through `TcpRequestPolicy`.

- `TcpHostLimits` configures explicit listener bounds (zero uses the default
  for each field): `MaxCallbacks` (`16..=1024`, default `64`),
  `MaxConcurrentRpcs` (`16..=1024`, default `32`), `DefaultRpcTimeoutMs` and
  `MaxRpcTimeoutMs` (`1..=120000`, defaults `30000` and `120000`),
  `WriterCapacity` (`1..=1024`, default `256`), `AuthorizeTimeoutMs`
  (`1..=5000`, default `250`), `TerminalReadTimeoutMs` (`100..=1000`, default
  `250`), and `IdleFreshnessMs` (`TerminalReadTimeoutMs..=30000`, default
  `TerminalReadTimeoutMs`). `TcpHostConfig.MaxConnections` accepts `1..=100000`.
- `HostPolicyCallbacks.AcceptPeer` receives a `*TcpPeer` (`PeerId`,
  `RemoteAddress`, `Cancel`, `WaitClosed`) on an isolated fast pool before the
  host reads handshake bytes. Returning key lookup uses `LookupPeerKey` with
  that same `*TcpPeer`. `Admit` receives the explicit encrypted hello
  credential, including empty bytes; only Bootstrap accepts an explicit
  `"anonymous"` principal.
- `HostPolicyCallbacks.Authorize` runs live before request-cap classification
  or dispatch under `AuthorizeTimeoutMs`. `AdmissionDeny` rejects only the
  request; `AdmissionWithdraw` also cancels the peer even after a waiter
  timeout. `OnPeerClosed(peerId)` runs once for every `AcceptPeer`-approved
  peer after teardown and before `TcpPeer.WaitClosed` or `TcpHost.Close`
  returns.
- Inside callbacks that receive a `*WorkContext`, `WorkContext.ObserveCancel`
  registers a guarded `CancelObserver` invoked at most once on cancellation,
  commit-gate revocation, or expiry (returning `nil` if already cancelled or if
  the observer is `nil`). When non-nil, dereference the returned
  `**CancelRegistration` once (`*reg`), then call `Cancel()` and `Destroy()` on
  the `*CancelRegistration` once work finishes.

See [SECURITY.md](SECURITY.md#request-policy-callbacks) for callback obligations
and the [Rust FFI rc.12 adapter contract](https://github.com/tinkle-org/syntra-rs/blob/syntra-ffi-v1.0.0-rc.12/README.md#optional-uniffi-tcp-adapter)
for upstream behavior. See [CONTRIBUTING.md](CONTRIBUTING.md) for regeneration.

## Scope and limits

This is an independent TCP SDK; this prerelease does not qualify `client-api`
as a whole. The request cap is a host-side timing limit, and terminal ordering
applies only to configured Returning retirement calls. `ListenTcp` and
`ListenTcpWithRequestPolicy` enforce only static `MethodRules`; live per-RPC
authorization requires opting in to `ListenTcpWithHostPolicy`. Qualify each
application flow against the exact behavior it needs.

For production, use a verified tagged build on a supported platform with a
security-patched toolchain. Test the exact version and callbacks under your
deployment's trust and failure conditions.
