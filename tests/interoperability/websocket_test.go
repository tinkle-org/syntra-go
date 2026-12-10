//go:build syntra_interop

package interoperability_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	syntra "github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/connection"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/ordered"
	"github.com/tinkle-org/syntra-go/transport/tlsstream"
	"github.com/tinkle-org/syntra-go/transport/websocket"
)

func TestWebSocketMatrix(t *testing.T) {
	peer := rustPeer(t)
	for _, lane := range []struct {
		name    string
		carrier securechannel.Carrier
	}{{"ws", securechannel.WS}, {"wss", securechannel.WSS}} {
		t.Run(lane.name, func(t *testing.T) {
			var tlsFixture fixtureTLS
			if lane.carrier == securechannel.WSS {
				tlsFixture = newFixtureTLS(t)
			}
			for _, mode := range []securechannel.Mode{securechannel.Bootstrap, securechannel.Returning} {
				t.Run(mode.String(), func(t *testing.T) {
					client, tcpServer := security(t, mode)
					client.Context.Carrier = lane.carrier
					server := securechannel.ServerConfig{
						StaticKey: tcpServer.StaticKey, ServerKeyID: keyID, Scope: scope,
						Carrier: lane.carrier, AllowBootstrap: mode == securechannel.Bootstrap,
					}
					if mode == securechannel.Returning {
						server.Lookup = func(ctx context.Context, c securechannel.Context) (securechannel.Enrollment, error) {
							if c != client.Context {
								return securechannel.Enrollment{}, securechannel.ErrAuth
							}
							return securechannel.Enrollment{
								Key: client.AuthorizationKey, Principal: principal, ExpiresAt: time.Now().Add(time.Hour),
							}, ctx.Err()
						}
					}
					for _, pair := range pairings {
						t.Run(pair.client+"-to-"+pair.server, func(t *testing.T) {
							ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
							t.Cleanup(cancel)
							var addr string
							var checkServer func()
							if pair.server == "go" {
								addr, checkServer = goWebSocketServer(t, ctx, client.Context, server, tlsFixture.provider)
							} else {
								args := []string{"serve", mode.String(), lane.name}
								if tlsFixture.provider != nil {
									args = append(args, tlsFixture.cert, tlsFixture.key)
								}
								addr = rustServer(t, ctx, peer, args...)
							}
							if pair.client == "go" {
								authority := tlsAuthority(t, addr)
								ordinaryProbe(t, ctx, false, func(hello string) (ordinaryClient, error) {
									return goWebSocketDial(ctx, authority, client, tlsFixture.provider, hello)
								})
							} else {
								args := []string{"probe", mode.String(), lane.name, addr, pin(client)}
								if tlsFixture.provider != nil {
									args = append(args, tlsFixture.cert)
								}
								rustProbe(t, ctx, peer, args...)
							}
							if checkServer != nil {
								checkServer()
							}
						})
					}
				})
			}
		})
	}
}

// TestWSSTrustMatrix checks the mixed-language equivalents of the pinned Rust cases:
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/tests/wss.rs#L575-L605
func TestWSSTrustMatrix(t *testing.T) {
	peer := rustPeer(t)
	for _, rejection := range []string{"untrusted-root", "wrong-hostname"} {
		t.Run(rejection, func(t *testing.T) {
			fixture := newFixtureTLS(t)
			trust := fixture
			if rejection == "untrusted-root" {
				trust = newFixtureTLS(t)
			}
			t.Run("go-to-rust", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				t.Cleanup(cancel)
				addr := rustServer(t, ctx, peer, "trust-serve", "bootstrap", "wss", fixture.cert, fixture.key)
				authority := tlsAuthority(t, addr)
				if rejection == "wrong-hostname" {
					var err error
					authority, err = tlsstream.NewAuthority("localhost", authority.Port())
					if err != nil {
						t.Fatal(err)
					}
				}
				budget, err := ordered.NewEstablishmentBudget(securechannel.NewClock(), callBudget)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
				if err != nil {
					t.Fatal("dial Rust WSS listener:", err)
				}
				// Assert at TLS: Upgrade can also report ErrConfig.
				proof, err := tlsstream.Connect(ctx, raw, trust.provider, authority, budget)
				if proof != nil {
					_ = proof.Close()
					t.Fatal("Go client established TLS with a rejected certificate")
				}
				if !errors.Is(err, securechannel.ErrConfig) {
					t.Fatalf("Go client TLS: want configuration rejection, got %v", err)
				}
			})
			t.Run("rust-to-go", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				addr, checkTLS := goWSSTrustServer(t, ctx, fixture.provider)
				client, _ := security(t, securechannel.Bootstrap)
				rustProbe(t, ctx, peer, "trust-probe", "bootstrap", "wss", addr, pin(client), trust.cert, rejection)
				checkTLS()
			})
		})
	}
}

func goWSSTrustServer(t *testing.T, ctx context.Context, provider *tlsstream.StandardProvider) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("listen for Go WSS trust fixture:", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(callBudget):
			t.Error("Go WSS trust fixture did not join")
		}
	})
	addr := listener.Addr().String()
	authority := tlsAuthority(t, addr)
	var acceptErr error
	go func() {
		defer close(done)
		// Accept the WSS dial and the reason-specific Rustls probe separately.
		for range 2 {
			raw, err := listener.Accept()
			if err != nil {
				acceptErr = err
				return
			}
			budget, err := ordered.NewEstablishmentBudget(securechannel.NewClock(), callBudget)
			if err != nil {
				_ = raw.Close()
				acceptErr = err
				return
			}
			proof, err := tlsstream.Accept(ctx, raw, provider, authority, budget)
			if proof != nil {
				_ = proof.Close()
				acceptErr = errors.New("Go responder unexpectedly established TLS")
				return
			}
			// Rustls may close without flushing an alert. EOF only corroborates
			// rejection here; the Rust probe must independently attest the cause.
			if !errors.Is(err, securechannel.ErrConfig) && !errors.Is(err, ordered.ErrClosed) {
				if err == nil {
					err = errors.New("Go responder reported success without a TLS proof")
				}
				acceptErr = err
				return
			}
		}
	}()
	return addr, func() {
		t.Helper()
		select {
		case <-done:
			if acceptErr != nil {
				t.Fatalf("Go server did not witness both attempts fail before Upgrade: %v", acceptErr)
			}
		case <-ctx.Done():
			t.Fatal("Go server did not report TLS rejection")
		}
	}
}

type fixtureTLS struct {
	provider  *tlsstream.StandardProvider
	cert, key string
}

func newFixtureTLS(t *testing.T) fixtureTLS {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	// Distinct issuers keep the unrelated root case from becoming a bad-signature case.
	template.Subject.CommonName = "interop-" + hex.EncodeToString(pub[:8])
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	provider, err := tlsstream.NewStandardProvider(
		&tls.Config{RootCAs: roots},
		&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fixture := fixtureTLS{provider: provider, cert: filepath.Join(dir, "cert.der"), key: filepath.Join(dir, "key.der")}
	for path, data := range map[string][]byte{fixture.cert: der, fixture.key: key} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return fixture
}

func tlsAuthority(t *testing.T, address string) tlsstream.Authority {
	t.Helper()
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !addr.Addr().IsLoopback() {
		t.Fatal("invalid loopback authority")
	}
	authority, err := tlsstream.NewAuthority(addr.Addr().String(), addr.Port())
	if err != nil {
		t.Fatal(err)
	}
	return authority
}

type wsClient struct{ *connection.Client }

// Give both clients the same valid 101 with unrelated, repeated response
// headers. Neither client uses these fields for TLS, routing, or Syntra auth.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-net/src/websocket.rs#L155-L192
type wsUpgradeMetadata struct {
	net.Conn
	upgraded bool
}

func (c *wsUpgradeMetadata) Write(p []byte) (int, error) {
	if c.upgraded {
		return c.Conn.Write(p)
	}
	const prefix = "HTTP/1.1 101 "
	if len(p) < len(prefix)+4 || string(p[:len(prefix)]) != prefix || string(p[len(p)-4:]) != "\r\n\r\n" {
		return 0, errors.New("expected initial WS Upgrade response")
	}
	c.upgraded = true
	wire := string(p[:len(p)-2]) + "Set-Cookie: unused=a\r\nSet-Cookie: unused=b\r\nX-Trace: a\r\nX-Trace: b\r\n\r\n"
	if _, err := c.Conn.Write([]byte(wire)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c wsClient) Call(ctx context.Context, method string, payload []byte) ([]byte, error) {
	return c.Client.Call(ctx, method, payload, 0)
}

func (c wsClient) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), lifecycleLimit)
	defer cancel()
	return c.Client.CloseGracefully(ctx)
}

func goWebSocketDial(ctx context.Context, authority tlsstream.Authority, security securechannel.ClientConfig,
	provider *tlsstream.StandardProvider, credential string) (ordinaryClient, error) {
	budget, err := ordered.NewEstablishmentBudget(securechannel.NewClock(), callBudget)
	if err != nil {
		return nil, err
	}
	attempt, stop := budget.Context(ctx)
	defer stop()
	raw, err := (&net.Dialer{}).DialContext(attempt, "tcp", authority.String())
	if err != nil {
		return nil, err
	}
	cfg := syntra.ClientConfig{Credential: []byte(credential)}
	var c *connection.Client
	if provider == nil {
		// A wider Hello must still reach Ready at the sole implemented version.
		// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-core/src/handshake.rs#L53-L70
		cfg.MaxVersion = 2
		c, err = websocket.Connect(attempt, raw, "ws://"+authority.String()+websocket.EndpointPath,
			security, cfg, ordered.Options{Budget: budget})
	} else {
		proof, tlsErr := tlsstream.Connect(attempt, raw, provider, authority, budget)
		if tlsErr != nil {
			return nil, tlsErr
		}
		c, err = websocket.ConnectTLS(attempt, proof, "wss://"+authority.String()+websocket.EndpointPath,
			security, cfg, ordered.Options{})
	}
	if err != nil {
		return nil, err
	}
	return wsClient{c}, nil
}

func goWebSocketServer(t *testing.T, lifetime context.Context, binding securechannel.Context, cfg securechannel.ServerConfig,
	provider *tlsstream.StandardProvider) (string, func()) {
	t.Helper()
	handle := ordinaryHandler(lifetime)
	var host *syntra.Host
	var err error
	host, err = syntra.OpenHost(syntra.HostConfig{
		ChannelPolicy: func(ctx context.Context, ch syntra.ChannelIdentity, supplied []byte) (string, error) {
			if ch.Mode != binding.Mode.String() || ch.Carrier != binding.Carrier.String() ||
				ch.Scope != scope || ch.Handle != binding.Handle || ch.Epoch != binding.Epoch {
				return "", syntra.NewRpcError(syntra.ErrorCodePermissionDenied, "unexpected fixture binding")
			}
			if string(supplied) != credential {
				return "", syntra.NewRpcError(syntra.ErrorCodeUnauthenticated, "credential not accepted")
			}
			return principal, ctx.Err()
		},
		Authorize: func(ctx context.Context, subject, method string) error {
			if !ordinaryAllowed(subject, method) {
				return syntra.NewRpcError(syntra.ErrorCodePermissionDenied, "method denied")
			}
			return ctx.Err()
		},
		Handler: func(ctx context.Context, req *syntra.RpcRequest) (*syntra.RpcResult, error) {
			payload, err := handle(ctx, req.GetMethod(), req.GetPayload(), host.Notify)
			if err != nil {
				return nil, err
			}
			return syntra.NewSuccessResult(payload), nil
		},
	})
	if err != nil {
		t.Fatal("open Go WebSocket host:", err)
	}
	t.Cleanup(func() {
		if err := host.Close(); err != nil {
			t.Error("close Go WebSocket host:", err)
		}
	})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("listen for Go WebSocket fixture:", err)
	}
	ctx, cancel := context.WithCancel(lifetime)
	addr := listener.Addr().String()
	authority := tlsAuthority(t, addr)
	done := make(chan struct{})
	var rejected, closed error
	var rejectedLocally bool
	go func() {
		defer close(done)
		accept := func() error {
			raw, err := listener.Accept()
			if err != nil {
				return err
			}
			if provider == nil {
				return websocket.Accept(ctx, &wsUpgradeMetadata{Conn: raw}, cfg, host, ordered.Options{})
			}
			budget, err := ordered.NewEstablishmentBudget(securechannel.NewClock(), callBudget)
			if err != nil {
				_ = raw.Close()
				return err
			}
			proof, err := tlsstream.Accept(ctx, raw, provider, authority, budget)
			if err != nil {
				return err
			}
			return websocket.AcceptTLS(ctx, proof, authority, cfg, host, ordered.Options{})
		}
		rejected = accept()
		rejectedLocally = rpcCode(rejected, syntra.ErrorCodeUnauthenticated)
		if rejectedLocally {
			closed = accept()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			t.Error("Go WebSocket server did not join")
		}
	})
	return addr, func() {
		t.Helper()
		watch, stop := context.WithTimeout(ctx, lifecycleLimit)
		defer stop()
		select {
		case <-done:
			if !rejectedLocally {
				t.Fatalf("Go WebSocket host did not report credential rejection: %v", rejected)
			}
			if closed != nil && !errors.Is(closed, ordered.ErrClosed) &&
				!errors.Is(closed, ordered.ErrIO) && !rpcCode(closed, syntra.ErrorCodeUnavailable) {
				t.Fatalf("unexpected Go WebSocket server close result: %v", closed)
			}
		case <-watch.Done():
			t.Fatal("client close did not join the Go WebSocket server connection")
		}
	}
}
