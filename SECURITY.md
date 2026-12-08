# Security policy

Syntra Go delegates the encrypted TCP protocol and runtime to the Rust crates
pinned in [`syntra-rust.json`](syntra-rust.json). Application callbacks are trusted
code. The SDK does not replace an application's identity, authorization, storage,
or resource controls.

## Deploy securely

- Provision the server public key, key ID, and scope through a trusted channel.
  Never learn the pin from the dialed endpoint. Keep server private keys and
  Returning authorization keys in application-controlled storage. Enable only
  the channel modes you intend to serve; never downgrade to Bootstrap on failure.
- `LookupKey` sees unverified routing data. Check scope, key ID, handle, epoch,
  expiry, and revocation, and do not grant identity or run effects there. In
  `Admit`, verify the explicit encrypted hello credential and its binding to
  the verified channel. Reject missing or invalid credentials. Bootstrap proof,
  connection IDs, and peer IDs do not authenticate an application principal.
- Grant only the exact principal, channel mode, and method combinations needed
  in `TcpHostConfig.MethodRules` when using `ListenTcp` or
  `ListenTcpWithRequestPolicy`. An empty table or no match denies. Those
  listeners check the immutable table locally while holding the runtime
  lifecycle read lock; they do not call Go or a remote authority for this
  decision. For live per-RPC authorization, opt in to
  `ListenTcpWithHostPolicy` (see below).
- Keep Returning binding validity checks current, including while idle. Use
  `BindingActive` unless terminal methods are configured (see below). Binding
  validity is not live per-request authorization. If needed, check application
  policy in `Handle` before effects; this runs after runtime admission and
  cannot reproduce pre-dispatch withdrawal. `TcpHost.Disconnect` fences the
  affected connection, but removing a stale static grant requires recreating
  the listener with updated rules.
- Callbacks can run concurrently. Where supplied, check `WorkContext` for
  cancellation and remaining time. Bound all work, including callbacks without
  a context, and join any workers before returning. Do not wait on blocking
  transport methods, even through another goroutine. The SDK cannot forcibly
  stop Go callbacks; incomplete shutdown retains ownership.
- Cancellation or timeout does not prove rollback or make an RPC retry safe.

Do not log keys, credentials, raw payloads, or private callback errors. RPC error
text must be safe to send to a peer. Do not assume complete erasure of secrets
across Go, cgo, and Rust. See [README.md](README.md) for production-use conditions
and current limits. CI is not a security audit.

## Request policy callbacks

Use the public `ListenTcpWithRequestPolicy` constructor. Application callbacks
remain trusted code and must enforce their own deadlines cooperatively.
All four request policy callbacks receive a `WorkContext`; check
`IsCancelled()` and `RemainingMillis()` before work and honor them throughout.

- Keep `RequestCap` read-only and local. Do not wait on network or storage.
  A cap limits elapsed request time, not permissions; a `Call` timeout or a
  callback-local timer does not replace the complete-frame cap.
- Keep `PrepareTerminal` read-only. Validate the request and read the expected
  active revision. Of the policy callbacks, only `CommitTerminal` may mutate.
  Apply the exact claim conditionally at that revision after Rust fences the
  writer. Record the withdrawal and its reservation together, and persist the
  outcome with the effect. Keep the claim and its operation data private.
- With terminal methods configured, `ObserveTerminal` is the binding validity
  check for every Returning peer, including peers that only make ordinary
  calls. `TerminalEvidenceActive` must establish enrollment, scope, expiry, and
  revocation status. Report external or superseding denial as
  `TerminalEvidenceHardDenied`. Return owned evidence only from a fresh,
  independent read that matches the exact claim; do not infer success from the
  commit callback's return.
- A terminal receipt is eligible only for the initiating Returning request.
  Pending, unknown, or mismatched evidence cannot authorize a receipt. An error
  from `CommitTerminal` does not authorize one either. Even a complete local
  write does not prove peer receipt, and a missing receipt does not prove the
  mutation failed. Reconcile durable state before retrying; there is no
  automatic replay.
- `TerminalDecisionError` text is sent to the peer as an RPC error message and
  must not contain private diagnostics or secrets.

## Host policy and cancellation callbacks

Use the public `ListenTcpWithHostPolicy` constructor and guarded
`WorkContext.ObserveCancel` method.

- `AcceptPeer` and `LookupPeerKey` receive unverified pre-proof data
  (`TcpPeer.RemoteAddress()`, `TcpPeer.PeerId()`, and `KeyLookup`). Neither the
  socket endpoint nor the lookup fields authenticate an application principal;
  do not bind identity or run application effects there.
- Under `ListenTcpWithHostPolicy`, `Admit` receives the explicit encrypted
  hello credential even when empty. Hosts that require a credential must reject
  empty bytes in `Admit`. Only Bootstrap accepts an explicit `"anonymous"`
  principal, which does not prove enrollment or authorize any RPC.
- `Authorize` runs live before request-cap classification or dispatch within
  `TcpHostLimits.AuthorizeTimeoutMs` (default 250 ms) and fails closed on
  timeout, callback failure, invalid `Admission` values, or exhausted callback
  capacity. `AdmissionWithdraw` cancels the peer even if the waiter already
  timed out.
- `OnPeerClosed` runs once for each peer where `AcceptPeer` returned `true`,
  after transport, runtime, and callback teardown. It must return promptly and
  must not call blocking transport lifecycle methods (`WaitClosed`,
  `Disconnect`, `Close`).
- `CancelObserver.OnCancel` must return promptly without blocking or calling
  blocking transport methods. When non-nil, dereference the returned
  `**CancelRegistration` once (`*reg`) and call `Cancel()` and `Destroy()` on
  the `*CancelRegistration` once callback work completes.

## Private vulnerability reports

Use the project's Security tab to report a vulnerability privately. If private
reporting is unavailable, contact the maintainers to arrange a private channel
before sending details. Keep vulnerability details out of public issues and
pull requests.

Include the affected version or commit, platform, toolchain, impact, and a
minimal reproducer with neutral fixtures. Do not include real credentials,
customer data, or private deployment diagnostics. Maintainers coordinate fixes
and disclosure with the reporter and credit reporters only with consent.
