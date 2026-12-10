package securechannel

import (
	"context"
	"testing"
)

func TestVerifiedAuthorityOnlyRequiresConfirmedCurrentBinding(t *testing.T) {
	for _, only := range []bool{false, true} {
		name := "default"
		if only {
			name = "explicit"
		}
		t.Run(name, func(t *testing.T) {
			f := newChannelFixture(t, Returning)
			var lookups, checks int
			f.server.Lookup = nil
			f.server.LookupKey = func(context.Context, Context) (Key, error) {
				lookups++
				return f.client.AuthorizationKey, nil
			}
			active := true
			f.server.Authorize = func(_ context.Context, id VerifiedIdentity) error {
				checks++
				if !active || id.Context() != f.client.Context {
					return ErrAuth
				}
				return nil
			}
			f.server.VerifiedAuthorityOnly = only
			client, server := channelPair(t, f)
			defer client.Close()
			defer server.Close()
			ctx := context.Background()
			if lookups != 1 || checks != 0 || f.server.CheckIdentity(ctx, VerifiedIdentity{}) != ErrAuth {
				t.Fatal("authority was consulted before confirmation")
			}
			record, err := client.Encrypt(nil, []byte("confirm"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := server.Decrypt(nil, record); err != nil {
				t.Fatal(err)
			}
			id, ok := server.VerifiedIdentity()
			if !ok || f.server.CheckIdentity(ctx, id) != nil || checks != 1 {
				t.Fatal("confirmed live binding did not reach authority")
			}
			wantLookups := 2
			if only {
				wantLookups = 1
				if err := f.server.Check(ctx, id.peer); err != ErrAuth {
					t.Fatal("unverified check bypassed the explicit authority")
				}
			}
			if lookups != wantLookups {
				t.Fatalf("lookups=%d, want %d", lookups, wantLookups)
			}
			wrong := f.server
			wrong.ServerKeyID++
			expired, stop := context.WithCancel(ctx)
			stop()
			if wrong.CheckIdentity(ctx, id) != ErrAuth || f.server.CheckIdentity(expired, id) != ErrAuth || checks != 1 {
				t.Fatal("wrong or canceled binding reached the authority")
			}
			active = false
			if f.server.CheckIdentity(ctx, id) != ErrAuth || checks != 2 {
				t.Fatal("inactive authority did not withdraw the binding")
			}
			server.Close()
			if f.server.CheckIdentity(ctx, id) != ErrAuth || checks != 2 {
				t.Fatal("closed channel reached the authority")
			}
		})
	}
}

func TestVerifiedAuthorityOnlyRejectsMissingCallbacks(t *testing.T) {
	f := newChannelFixture(t, Returning)
	f.server.VerifiedAuthorityOnly = true
	if f.server.Validate() != ErrConfig {
		t.Fatal("accepted enrollment lookup instead of key-only verifier")
	}
	f.server.Lookup = nil
	f.server.LookupKey = func(context.Context, Context) (Key, error) { return f.client.AuthorizationKey, nil }
	if f.server.Validate() != ErrConfig {
		t.Fatal("accepted proof lookup without live authority")
	}
	f.server.LookupKey = nil
	f.server.AllowBootstrap = true
	f.server.Authorize = func(context.Context, VerifiedIdentity) error { return nil }
	if f.server.Validate() != ErrConfig {
		t.Fatal("accepted verified-only mode without proof lookup")
	}
}
