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
  in `TcpHostConfig.MethodRules`. An empty table or no match denies. The runtime
  checks the immutable table locally while holding its lifecycle read lock; it
  does not call Go or a remote authority for this decision.
- Keep `BindingActive` current for Returning peers, including while idle. It
  checks channel binding validity, not fresh per-request authorization. Do not
  substitute a broad rule for a live check. If needed, check application policy
  in `Handle` before performing effects; this happens after runtime admission
  and cannot reproduce pre-dispatch withdrawal. `TcpHost.Disconnect` fences the
  affected connection, but removing a stale static grant requires recreating the
  listener with updated rules.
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

## Private vulnerability reports

Use the project's Security tab to report a vulnerability privately. If private
reporting is unavailable, contact the maintainers to arrange a private channel
before sending details. Keep vulnerability details out of public issues and
pull requests.

Include the affected version or commit, platform, toolchain, impact, and a
minimal reproducer with neutral fixtures. Do not include real credentials,
customer data, or private deployment diagnostics. Maintainers coordinate fixes
and disclosure with the reporter and credit reporters only with consent.
