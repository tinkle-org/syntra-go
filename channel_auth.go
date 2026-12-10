package syntra

import "context"

// ChannelIdentity is the authenticated channel binding supplied by a transport.
// Principal is evidence for ChannelPolicy to verify, not an automatic RPC identity.
type ChannelIdentity struct {
	Mode      string
	Carrier   string
	Scope     string
	Handle    [8]byte
	Epoch     uint64
	Principal string
}

// ChannelIdentityProvider supplies channel authentication after receiving a
// client record. The bool is true only when the responder has authenticated at
// least one client record, providing fresh confirmation of the channel binding.
//
// Rust reference: Fresh responder identity carries the context and handshake hash only after record confirmation; the Go rc.4 interface is a local adapter.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-core/src/secure_channel/mod.rs#L605-L611
type ChannelIdentityProvider interface {
	ChannelIdentity() (ChannelIdentity, bool)
}

// ChannelPolicy verifies a freshly confirmed channel identity and the explicit
// hello credential, returning the nonempty principal to bind to the session.
// An empty credential does not implicitly select the channel's Principal.
type ChannelPolicy func(context.Context, ChannelIdentity, []byte) (string, error)
