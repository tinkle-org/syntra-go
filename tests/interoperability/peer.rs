//! Loopback fixture built inside an export of the pinned Rust workspace.
mod terminal;

use rustls::{
    pki_types::{PrivatePkcs8KeyDer, ServerName},
    CertificateError,
};
use std::{
    cell::Cell,
    io::Write,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use syntra_core::{
    secure_channel::{
        self, Carrier, ClientConfig, Context, KeyStore, Mode, Secret32, ServerConfig,
    },
    ErrorCode, MAX_FRAME_BYTES,
};
use syntra_net::{
    tcp, websocket as ws, AuthenticatorFactory, ClientHandle, Error, Limits, TransportShutdown,
};
use syntra_runtime::{
    AuthError, Authenticator, CancelToken, ConnectionConfig, Handler, HandlerFut, HandlerOutcome,
    Initiator, Principal, StaticToken,
};
use tokio::{
    io::AsyncReadExt,
    net::TcpListener,
    sync::{mpsc, Barrier},
    time::timeout,
};

const ECHO: &str = "/interop.Fixture/Echo";
const PARALLEL: &str = "/interop.Fixture/ParallelEcho";
const WAIT: &str = "/interop.Fixture/Wait";
const DENIED: &str = "/interop.Fixture/Denied";
const LARGE: &str = "/interop.Fixture/LargeReply";
const WITHDRAW: &str = "/interop.Fixture/Withdraw";
const CREDENTIAL: &[u8] = b"interop-credential";
const PRINCIPAL: &str = "interop-principal";
const SCOPE: &[u8] = b"interop/loopback";
const KEY_ID: u32 = 19;
const HANDLE: [u8; 8] = *b"interop1";
const EPOCH: u64 = 7;
const CALL_MS: u32 = 5_000;
const DEADLINE_MS: u32 = 1_000;
const CANCEL_MS: u32 = 10_000;
const LIFECYCLE_LIMIT: Duration = Duration::from_secs(4);
const CLOSE: Duration = Duration::from_secs(3);

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct FixtureStore(Carrier);

impl KeyStore for FixtureStore {
    fn lookup(&self, context: &Context) -> std::result::Result<Secret32, secure_channel::Error> {
        if *context != self::context(Mode::Returning, self.0) {
            return Err(secure_channel::Error::Authentication);
        }
        Ok(Secret32::new([0x37; 32]))
    }
}

fn context(mode: Mode, carrier: Carrier) -> Context {
    let returning = mode == Mode::Returning;
    Context {
        mode,
        carrier,
        server_key_id: KEY_ID,
        scope: SCOPE.to_vec(),
        handle: if returning { HANDLE } else { [0; 8] },
        epoch: if returning { EPOCH } else { 0 },
    }
}

fn server_security(mode: Mode, carrier: Carrier) -> ServerConfig {
    ServerConfig {
        mode,
        carrier,
        server_key_id: KEY_ID,
        scope: SCOPE.to_vec(),
        private_key: Secret32::new([0x42; 32]),
        store: (mode == Mode::Returning)
            .then(|| Arc::new(FixtureStore(carrier)) as Arc<dyn KeyStore>),
    }
}

fn client_security(mode: Mode, carrier: Carrier, public: [u8; 32]) -> ClientConfig {
    ClientConfig {
        context: context(mode, carrier),
        server_public_key: public,
        authorization_key: (mode == Mode::Returning).then(|| Secret32::new([0x37; 32])),
    }
}

fn announce(address: SocketAddr) -> Result<()> {
    println!("READY {address}");
    std::io::stdout().flush()?;
    Ok(())
}

struct Echo {
    barrier: Arc<Barrier>,
    events: mpsc::Sender<Vec<u8>>,
}

struct WaitStopped {
    phase: &'static str,
    events: mpsc::Sender<Vec<u8>>,
}

impl Drop for WaitStopped {
    fn drop(&mut self) {
        // The runtime can drop the future instead of polling it again at expiry.
        let _ = self
            .events
            .try_send(format!("{}:stopped", self.phase).into_bytes());
    }
}

impl Handler for Echo {
    fn authorize(&self, principal: &Principal, method: &str) -> std::result::Result<(), AuthError> {
        if principal.subject == PRINCIPAL
            && matches!(method, ECHO | PARALLEL | WAIT | LARGE | WITHDRAW)
        {
            Ok(())
        } else {
            Err(AuthError::denied())
        }
    }

    fn handle(&self, method: String, payload: Vec<u8>, cancel: CancelToken) -> HandlerFut {
        let barrier = self.barrier.clone();
        let events = self.events.clone();
        Box::pin(async move {
            match method.as_str() {
                ECHO => (),
                LARGE => return HandlerOutcome::Payload(vec![0; MAX_FRAME_BYTES]),
                WITHDRAW => {
                    return HandlerOutcome::error(ErrorCode::Unauthenticated, "binding withdrawn");
                }
                PARALLEL => {
                    // This barrier is used for exactly one batch; a cancelled batch fails the case.
                    tokio::select! {
                        _ = cancel.cancelled() => return HandlerOutcome::error(ErrorCode::Cancelled, "cancelled"),
                        _ = barrier.wait() => (),
                    }
                }
                WAIT => {
                    let phase = match payload.as_slice() {
                        b"deadline" => "deadline",
                        b"cancel" => "cancel",
                        b"withdraw" => "withdraw",
                        _ => {
                            return HandlerOutcome::error(
                                ErrorCode::InvalidArgument,
                                "unexpected fixture phase",
                            )
                        }
                    };
                    if events
                        .try_send(format!("{phase}:started").into_bytes())
                        .is_err()
                    {
                        return HandlerOutcome::error(
                            ErrorCode::Internal,
                            "fixture notification queue unavailable",
                        );
                    }
                    let _stopped = (phase != "withdraw").then(|| WaitStopped { phase, events });
                    cancel.cancelled().await;
                    return HandlerOutcome::error(ErrorCode::Cancelled, "cancelled");
                }
                _ => return HandlerOutcome::error(ErrorCode::Internal, "unexpected dispatch"),
            }
            HandlerOutcome::Payload(payload)
        })
    }
}

async fn serve(
    mode: Mode,
    carrier: Carrier,
    tls_paths: &[String],
    expect_tls_rejection: bool,
) -> Result<()> {
    let tcp_listener = if carrier == Carrier::Tcp {
        Some(tcp::Listener::bind("127.0.0.1:0", 2).await?)
    } else {
        None
    };
    let ws_listener = if tcp_listener.is_none() {
        Some(TcpListener::bind("127.0.0.1:0").await?)
    } else {
        None
    };
    let tls = match (carrier, tls_paths) {
        (Carrier::SecureWebSocket, [cert, key]) => Some(ws::TlsServerSettings::new(
            vec![std::fs::read(cert)?.into()],
            PrivatePkcs8KeyDer::from(std::fs::read(key)?).into(),
        )?),
        (Carrier::Tcp | Carrier::WebSocket, []) => None,
        _ => return Err("unexpected server TLS fixture arguments".into()),
    };
    let security = server_security(mode, carrier);
    let reached_auth = Arc::new(AtomicBool::new(false));
    let observed_auth = reached_auth.clone();
    let factory: Arc<dyn AuthenticatorFactory> = Arc::new(
        move |identity: &secure_channel::VerifiedIdentity|
              -> std::result::Result<Arc<dyn Authenticator>, AuthError> {
            observed_auth.store(true, Ordering::Relaxed);
            if *identity.context() != context(mode, carrier) {
                return Err(AuthError::denied());
            }
            Ok(Arc::new(StaticToken::new(CREDENTIAL.to_vec(), PRINCIPAL)))
        },
    );
    let (events, mut event_rx) = mpsc::channel(4);
    let handler = Arc::new(Echo {
        barrier: Arc::new(Barrier::new(4)),
        events,
    });
    let accept = || async {
        let cfg = ConnectionConfig::default();
        let limits = Limits::default();
        match (&tcp_listener, &ws_listener, &tls) {
            (Some(listener), _, _) => {
                listener
                    .accept(&security, factory.clone(), handler.clone(), cfg, limits)
                    .await
            }
            (_, Some(listener), Some(tls)) => {
                let (socket, _) = listener.accept().await?;
                ws::accept_tls_stream(
                    socket,
                    tls,
                    &security,
                    factory.clone(),
                    handler.clone(),
                    cfg,
                    limits,
                )
                .await
            }
            (_, Some(listener), None) => {
                ws::accept(
                    listener,
                    &security,
                    factory.clone(),
                    handler.clone(),
                    cfg,
                    limits,
                )
                .await
            }
            _ => unreachable!("fixture listener"),
        }
    };

    announce(match (&tcp_listener, &ws_listener) {
        (Some(listener), _) => listener.local_addr()?,
        (_, Some(listener)) => listener.local_addr()?,
        _ => unreachable!("fixture listener"),
    })?;
    if expect_tls_rejection {
        return match accept().await {
            Err(Error::Configuration) if !reached_auth.load(Ordering::Relaxed) => Ok(()),
            Err(err) => {
                Err(format!("expected pre-auth WSS configuration rejection, got {err}").into())
            }
            Ok(host) => {
                host.close().await;
                Err("rejected certificate reached Rust server readiness".into())
            }
        };
    }
    let mut stdin = tokio::io::stdin();
    let mut signal = [0];
    let stop = stdin.read(&mut signal);
    tokio::pin!(stop);
    let connections = async {
        match accept().await {
            Err(Error::LocalProtocol(ErrorCode::Unauthenticated)) => (),
            Err(err) => return Err(format!("expected local UNAUTHENTICATED, got {err}").into()),
            Ok(host) => {
                host.close().await;
                return Err("invalid credential reached Rust readiness".into());
            }
        }
        Ok::<_, Box<dyn std::error::Error>>(accept().await?)
    };
    let mut host = tokio::select! {
        result = connections => result?,
        _ = &mut stop => return Err("driver stopped before both connection attempts".into()),
    };
    let mut closed = host.host.subscribe_close();
    // Send through the live host's notification path, not the RPC result.
    // The Go driver closes the pipe only after the client has finished its checks.
    let signal = loop {
        tokio::select! {
            result = &mut stop => break result?,
            Some(event) = event_rx.recv() => host.host.notify(event).await?,
        }
    };
    if signal != 0 {
        return Err("expected EOF on Rust server control pipe".into());
    }
    if carrier != Carrier::Tcp {
        timeout(CLOSE, closed.wait_for(|closed| *closed)).await??;
    }
    if host.shutdown_transport(CLOSE).await? != TransportShutdown::Complete {
        return Err("Rust server transport did not join".into());
    }
    Ok(())
}

async fn echo(conn: &Initiator, method: &str, payload: Vec<u8>, case: &str) -> Result<()> {
    match conn.call(method, payload.clone(), CALL_MS).await {
        Ok(result) if result == payload => Ok(()),
        Ok(_) => Err(format!("{case}: payload mismatch").into()),
        Err(err) => Err(format!("{case}: RPC failed ({:?})", err.code()).into()),
    }
}

async fn expect_event(conn: &Initiator, phase: &str, event: &str) -> Result<()> {
    let expected = format!("{phase}:{event}");
    if conn.next_notification().await.as_deref() != Some(expected.as_bytes()) {
        return Err(format!("{phase}: missing or unexpected {event} notification").into());
    }
    Ok(())
}

async fn check_wait(conn: &Initiator, phase: &str, wire_ms: u32, want: ErrorCode) -> Result<()> {
    let cancel = CancelToken::new();
    let settled = Cell::new(false);
    let call = async {
        let result = conn
            .call_cancellable(WAIT, phase.as_bytes().to_vec(), wire_ms, &cancel)
            .await;
        settled.set(true);
        result
    };
    let events = async {
        let started = expect_event(conn, phase, "started").await;
        if want == ErrorCode::Cancelled && settled.get() {
            return Err("blocked RPC ended before explicit cancellation".into());
        }
        if started.is_err() || want == ErrorCode::Cancelled {
            cancel.cancel();
        }
        started?;
        expect_event(conn, phase, "stopped").await
    };
    let (result, events) = timeout(LIFECYCLE_LIMIT, async { tokio::join!(call, events) })
        .await
        .map_err(|_| format!("{phase}: timed out waiting for RPC or notifications"))?;
    events?;
    match result {
        Err(err) if err.code() == want => Ok(()),
        Err(err) => Err(format!("{phase}: expected {want:?}, got {:?}", err.code()).into()),
        Ok(_) => Err(format!("{phase}: blocked RPC unexpectedly succeeded").into()),
    }
}

fn read_root(cert: &str) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(std::fs::read(cert)?.into())?;
    Ok(roots)
}

async fn trust_probe(
    address: SocketAddr,
    public: [u8; 32],
    cert: &str,
    rejection: &str,
) -> Result<()> {
    let (authority, name) = match rejection {
        "untrusted-root" => (address.to_string(), address.ip().to_string()),
        // Like the pinned Rust test, the certificate covers only the loopback IP.
        "wrong-hostname" => (format!("localhost:{}", address.port()), "localhost".into()),
        _ => return Err("unexpected WSS trust case".into()),
    };
    let url = format!("wss://{authority}{}", ws::ENDPOINT_PATH);
    let security = client_security(Mode::Bootstrap, Carrier::SecureWebSocket, public);
    let roots = read_root(cert)?;
    match ws::connect_with_roots(
        &url,
        roots.clone(),
        security,
        CREDENTIAL.to_vec(),
        ConnectionConfig::default(),
        Limits::default(),
    )
    .await
    {
        Err(Error::Configuration) => (),
        Err(err) => return Err(format!("expected WSS configuration rejection, got {err}").into()),
        Ok(client) => {
            client.close().await;
            return Err("rejected certificate reached Rust client readiness".into());
        }
    }
    // The carrier sanitizes its errors. Repeat just TLS with the same trust
    // inputs against the same listener to distinguish the exact rejection.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let socket = tokio::net::TcpStream::connect(address).await?;
    let err = match connector.connect(ServerName::try_from(name)?, socket).await {
        Ok(_) => return Err("Rustls unexpectedly established TLS".into()),
        Err(err) => err,
    };
    let cause = err
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<rustls::Error>());
    match (rejection, cause) {
        (
            "untrusted-root",
            Some(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)),
        )
        | (
            "wrong-hostname",
            Some(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )),
        ) => Ok(()),
        _ => Err("Rustls did not report the expected certificate rejection".into()),
    }
}

async fn probe(
    mode: Mode,
    carrier: Carrier,
    address: SocketAddr,
    public: [u8; 32],
    tls_paths: &[String],
) -> Result<()> {
    let roots = match (carrier, tls_paths) {
        (Carrier::SecureWebSocket, [cert]) => Some(read_root(cert)?),
        (Carrier::Tcp | Carrier::WebSocket, []) => None,
        _ => return Err("unexpected client TLS fixture arguments".into()),
    };
    let url = format!(
        "{}://{address}{}",
        if roots.is_some() { "wss" } else { "ws" },
        ws::ENDPOINT_PATH
    );
    let connect = |credential: &'static [u8]| async {
        let security = client_security(mode, carrier, public);
        let cfg = ConnectionConfig::default();
        let limits = Limits::default();
        let credential = credential.to_vec();
        match (carrier, &roots) {
            (Carrier::Tcp, _) => tcp::connect(address, security, credential, cfg, limits).await,
            (Carrier::WebSocket, _) => ws::connect(&url, security, credential, cfg, limits).await,
            (_, Some(roots)) => {
                ws::connect_with_roots(&url, roots.clone(), security, credential, cfg, limits).await
            }
            _ => unreachable!("fixture client carrier"),
        }
    };
    // No error frame is permitted before Ready. The host checks its local typed cause.
    match connect(b"invalid").await {
        Err(Error::Closed | Error::Io(_)) => (),
        Err(err) => return Err(format!("expected pre-Ready disconnect, got {err}").into()),
        Ok(client) => {
            client.close().await;
            return Err("invalid credential reached Rust client readiness".into());
        }
    }
    let client = connect(CREDENTIAL).await?;
    let result = ordinary_calls(&client, carrier == Carrier::Tcp).await;
    if carrier == Carrier::Tcp || result.is_err() {
        let mut client = client;
        let shutdown = client.shutdown_transport(CLOSE).await;
        result?;
        if shutdown? != TransportShutdown::Complete {
            return Err("Rust client transport did not join".into());
        }
    } else {
        client.close_gracefully(CLOSE).await?;
    }
    Ok(())
}

async fn ordinary_calls(client: &ClientHandle, check_withdrawal: bool) -> Result<()> {
    if client.version != 1 {
        return Err("unexpected negotiated version".into());
    }
    let conn = &client.conn;
    echo(conn, ECHO, vec![], "empty echo").await?;
    echo(conn, ECHO, vec![0, 255, 128, 10], "binary echo").await?;
    let large = (0..200_000).map(|i| (i % 251) as u8).collect();
    echo(conn, ECHO, large, "multi-record echo").await?;
    let (a, b, c, d) = tokio::join!(
        echo(conn, PARALLEL, vec![0; 31], "parallel echo 0"),
        echo(conn, PARALLEL, vec![1; 32], "parallel echo 1"),
        echo(conn, PARALLEL, vec![2; 33], "parallel echo 2"),
        echo(conn, PARALLEL, vec![3; 34], "parallel echo 3"),
    );
    a?;
    b?;
    c?;
    d?;
    match conn.call(DENIED, vec![], CALL_MS).await {
        Err(err) if err.code() == ErrorCode::PermissionDenied => (),
        Err(err) => return Err(format!("expected PERMISSION_DENIED, got {:?}", err.code()).into()),
        Ok(_) => return Err("denied RPC succeeded".into()),
    }
    match conn.call(LARGE, vec![], CALL_MS).await {
        Err(err) if err.code() == ErrorCode::ResourceExhausted => (),
        Err(err) => return Err(format!("expected RESOURCE_EXHAUSTED, got {:?}", err.code()).into()),
        Ok(_) => return Err("oversized reply succeeded".into()),
    }
    echo(conn, ECHO, b"still-ready".to_vec(), "echo after denial").await?;
    check_wait(conn, "deadline", DEADLINE_MS, ErrorCode::DeadlineExceeded).await?;
    check_wait(conn, "cancel", CANCEL_MS, ErrorCode::Cancelled).await?;
    echo(
        conn,
        ECHO,
        b"after-wait".to_vec(),
        "echo after deadline and cancellation",
    )
    .await?;
    if check_withdrawal {
        let pending = conn.call(WAIT, b"withdraw".to_vec(), CANCEL_MS);
        let withdraw = async {
            expect_event(conn, "withdraw", "started").await?;
            match conn.call(WITHDRAW, vec![], CALL_MS).await {
                Err(err) if err.code() == ErrorCode::Unauthenticated => {
                    Ok::<(), Box<dyn std::error::Error>>(())
                }
                Err(err) => Err(format!("correlated withdrawal returned {:?}", err.code()).into()),
                Ok(_) => Err("correlated withdrawal succeeded".into()),
            }
        };
        let (pending, withdrawal) =
            timeout(LIFECYCLE_LIMIT, async { tokio::join!(pending, withdraw) })
                .await
                .map_err(|_| "withdrawal did not settle pending calls")?;
        withdrawal?;
        match pending {
            Err(err) if err.code() == ErrorCode::Unavailable => (),
            Err(err) => {
                return Err(format!("unrelated pending call returned {:?}", err.code()).into())
            }
            Ok(_) => return Err("unrelated pending call succeeded".into()),
        }
    }
    Ok(())
}

fn public_pin(hex: &str) -> Result<[u8; 32]> {
    let mut key = [0; 32];
    if hex.len() != 2 * key.len() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid fixture public pin".into());
    }
    for (slot, hex) in key.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(hex)?, 16)?;
    }
    Ok(key)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    timeout(Duration::from_secs(20), run(&args)).await?
}

fn loopback(addr: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = addr.parse()?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err("expected an assigned loopback endpoint".into());
    }
    Ok(addr)
}

async fn run(args: &[String]) -> Result<()> {
    match args {
        [role, scenario] if role == "terminal-serve" => {
            return terminal::serve(scenario.parse()?).await
        }
        [role, scenario, addr, pin] if role == "terminal-probe" => {
            return terminal::probe(scenario.parse()?, loopback(addr)?, public_pin(pin)?).await;
        }
        _ => (),
    }
    let mode = match args.get(1).map(String::as_str) {
        Some("bootstrap") => Mode::Bootstrap,
        Some("returning") => Mode::Returning,
        _ => return Err("expected a fixture mode".into()),
    };
    let carrier = match args.get(2).map(String::as_str) {
        Some("tcp") => Carrier::Tcp,
        Some("ws") => Carrier::WebSocket,
        Some("wss") => Carrier::SecureWebSocket,
        _ => return Err("expected a fixture carrier".into()),
    };
    match args {
        [role, _, _, tls_paths @ ..] if role == "serve" => {
            serve(mode, carrier, tls_paths, false).await
        }
        [role, _, _, tls_paths @ ..] if role == "trust-serve" && carrier == Carrier::SecureWebSocket => {
            serve(mode, carrier, tls_paths, true).await
        }
        [role, _, _, addr, pin, tls_paths @ ..] if role == "probe" => {
            probe(mode, carrier, loopback(addr)?, public_pin(pin)?, tls_paths).await
        }
        [role, _, _, addr, pin, cert, rejection]
            if role == "trust-probe"
                && mode == Mode::Bootstrap && carrier == Carrier::SecureWebSocket =>
        {
            trust_probe(loopback(addr)?, public_pin(pin)?, cert, rejection).await
        }
        _ => Err("expected serve MODE CARRIER or probe MODE CARRIER ADDRESS PUBLIC_PIN, then TLS paths if WSS".into()),
    }
}
