# Security policy

The SDK protects the network transport. Application callbacks are trusted
code and own credential verification, authorization and durable effects.

Provision the Noise server public key, key ID, and scope over a trusted
channel; never learn them from the endpoint. Keep private keys and Returning
authorization keys in application-controlled storage. Never downgrade to
Bootstrap after a failed Returning attempt.

Pre-handshake peer addresses and lookup data are unverified. They can be used
to limit admission and find a key, not to authenticate an application principal
or apply effects. Verify the explicit encrypted hello credential against the
confirmed binding. Use fail-closed per-method authorization and check the
current authority and its revocation state. Never issue or accept a
`ServerReady.connection_id` as a credential or resumption token. A diagnostic
from a different host instance or a retired connection is not in the live
host's registry.

Bound callback work, honor cancellation, and join work before returning. The
SDK cannot forcibly stop Go application code. Keep callback errors, keys,
credentials and opaque application payloads out of logs; RPC error text is
peer-visible. Complete erasure of Go-managed memory is not guaranteed.

When enabling request-owned terminal receipts, reserve only bounded,
non-sensitive replies. The SDK owns fencing and final transport delivery;
the application owns authorization, conditional commit, and fresh observation
of the exact operation. A missing receipt does not prove the mutation failed,
and a local write does not prove the peer saw it. Reconcile durable state before
retrying. Transport notifications are not durable delivery evidence.

Use the project's Security tab to report vulnerabilities privately. Include
the affected commit, platform, toolchain, impact, and minimal fixture. Do not
include actual credentials or customer data. Passing tests are not an
independent security audit.
