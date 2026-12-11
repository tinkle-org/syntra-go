use super::*;
use futures_util::future::BoxFuture;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};
use syntra_runtime::{
    elapsed::ElapsedDeadline,
    terminal::{
        Authority, MethodPolicy, MethodReceipts, Observation, OutcomeEvidence, OwnedWithdrawal,
        Transition,
    },
    ExecutionLease, RequestContext,
};

const METHOD: &str = "/interop.Fixture/Retire";
const OPERATION: &[u8] = b"fixture-retirement";
const RECEIPT: &[u8] = &[0, 255, 128, 10];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Scenario {
    Success,
    Refused,
    Unknown,
    Lost,
}

impl std::str::FromStr for Scenario {
    type Err = Box<dyn std::error::Error>;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "success" => Ok(Self::Success),
            "preflight-refused" => Ok(Self::Refused),
            "post-commit-unknown" => Ok(Self::Unknown),
            "receipt-lost" => Ok(Self::Lost),
            _ => Err("unknown terminal fixture scenario".into()),
        }
    }
}

#[derive(Default)]
struct State {
    owner: Option<Transition>,
    commit_calls: usize,
    reserved_reads: usize,
    unknown_reads: usize,
}

struct Fixture {
    scenario: Scenario,
    state: Mutex<State>,
    retire_calls: AtomicUsize,
}

impl KeyStore for Fixture {
    fn lookup(&self, c: &Context) -> std::result::Result<Secret32, secure_channel::Error> {
        if self.state.lock().unwrap().owner.is_some() {
            return Err(secure_channel::Error::Authentication);
        }
        FixtureStore(Carrier::Tcp).lookup(c)
    }
}

impl Authority for Fixture {
    fn observe(&self, _: Option<Transition>) -> BoxFuture<'_, Observation> {
        Box::pin(async {
            if self.state.lock().unwrap().owner.is_some() {
                Observation::HardDenied
            } else {
                Observation::Active { revision: 1 }
            }
        })
    }

    fn observe_outcome_with_budget(
        &self,
        claim: Transition,
        _: ElapsedDeadline,
    ) -> BoxFuture<'_, OutcomeEvidence> {
        Box::pin(async move {
            let mut state = self.state.lock().unwrap();
            state.reserved_reads += 1;
            let Some(owner) = &state.owner else {
                return OutcomeEvidence::Binding(Observation::Active { revision: 1 });
            };
            if self.scenario == Scenario::Unknown || owner.reservation != claim.reservation {
                state.unknown_reads += 1;
                return OutcomeEvidence::Binding(Observation::Unknown);
            }
            OutcomeEvidence::OwnedOutcome {
                withdrawal: OwnedWithdrawal {
                    reservation: owner.reservation.clone(),
                    expected_revision: 1,
                    revision: 2,
                },
                outcome_id: 2,
            }
        })
    }

    fn commit(&self, claim: Transition, _: ExecutionLease) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut state = self.state.lock().unwrap();
            state.commit_calls += 1;
            if state.owner.is_none()
                && claim.expected_revision == 1
                && claim.principal.subject == PRINCIPAL
                && claim.method == METHOD
                && claim.operation() == OPERATION
                && *claim.reservation.as_bytes() != [0; 32]
            {
                state.owner = Some(claim);
            }
        })
    }
}

struct Factory(Arc<Fixture>);

impl AuthenticatorFactory for Factory {
    fn create(
        &self,
        id: &secure_channel::VerifiedIdentity,
    ) -> std::result::Result<Arc<dyn Authenticator>, AuthError> {
        if *id.context() != context(Mode::Returning, Carrier::Tcp) {
            return Err(AuthError::denied());
        }
        Ok(Arc::new(StaticToken::new(CREDENTIAL.to_vec(), PRINCIPAL)))
    }

    fn terminal_methods(&self, _: &secure_channel::VerifiedIdentity) -> Option<MethodPolicy> {
        Some(MethodPolicy {
            methods: [(
                METHOD.into(),
                MethodReceipts::Outcomes(vec![vec![], RECEIPT.to_vec()]),
            )]
            .into(),
            authority: self.0.clone(),
            read_timeout: Duration::from_millis(200),
            idle_freshness: None,
        })
    }
}

impl Handler for Fixture {
    fn authorize(&self, principal: &Principal, method: &str) -> std::result::Result<(), AuthError> {
        if principal.subject == PRINCIPAL && matches!(method, ECHO | METHOD) {
            Ok(())
        } else {
            Err(AuthError::denied())
        }
    }

    fn handle(&self, method: String, payload: Vec<u8>, _: CancelToken) -> HandlerFut {
        Box::pin(async move {
            if method == ECHO {
                HandlerOutcome::Payload(payload)
            } else {
                HandlerOutcome::error(ErrorCode::Internal, "missing terminal request context")
            }
        })
    }

    fn handle_with_context(
        &self,
        method: String,
        payload: Vec<u8>,
        cancel: CancelToken,
        _: ExecutionLease,
        ctx: RequestContext,
    ) -> HandlerFut {
        if method != METHOD {
            return self.handle(method, payload, cancel);
        }
        self.retire_calls.fetch_add(1, Ordering::SeqCst);
        let revision = u64::from(self.scenario != Scenario::Refused);
        Box::pin(async move {
            ctx.retire_with_operation(revision, OPERATION.to_vec())
                .await
                .unwrap_or_else(|_| {
                    HandlerOutcome::error(ErrorCode::FailedPrecondition, "terminal receipt refused")
                })
        })
    }
}

pub(super) async fn serve(scenario: Scenario) -> Result<()> {
    let fixture = Arc::new(Fixture {
        scenario,
        state: Mutex::new(State::default()),
        retire_calls: AtomicUsize::new(0),
    });
    let listener = tcp::Listener::bind("127.0.0.1:0", 2).await?;
    let mut security = server_security(Mode::Returning, Carrier::Tcp);
    security.store = Some(fixture.clone());
    announce(listener.local_addr()?)?;
    let mut stdin = tokio::io::stdin();
    let mut signal = [0];
    let stop = stdin.read(&mut signal);
    tokio::pin!(stop);
    let mut host = tokio::select! {
        result = listener.accept(
            &security, Arc::new(Factory(fixture.clone())), fixture.clone(),
            ConnectionConfig::default(), Limits::default(),
        ) => result?,
        _ = &mut stop => return Err("driver stopped before terminal connection".into()),
    };
    if stop.await? != 0 {
        return Err("expected EOF on terminal server control pipe".into());
    }
    timeout(CLOSE, host.host.subscribe_close().wait_for(|v| *v)).await??;
    if host.shutdown_transport(CLOSE).await? != TransportShutdown::Complete {
        return Err("terminal host transport did not join".into());
    }
    let state = fixture.state.lock().unwrap();
    let committed = scenario != Scenario::Refused;
    if fixture.retire_calls.load(Ordering::SeqCst) != 1
        || state.commit_calls != usize::from(committed)
        || state.owner.is_some() != committed
        || (state.reserved_reads > 0) != committed
        || (state.unknown_reads > 0) != (scenario == Scenario::Unknown)
    {
        return Err("unexpected terminal invocation, reservation or commit evidence".into());
    }
    Ok(())
}

pub(super) async fn probe(scenario: Scenario, address: SocketAddr, pin: [u8; 32]) -> Result<()> {
    let mut client = tcp::connect(
        address,
        client_security(Mode::Returning, Carrier::Tcp, pin),
        CREDENTIAL.to_vec(),
        ConnectionConfig::default(),
        Limits::default(),
    )
    .await?;
    let result = async {
        let conn = &client.conn;
        echo(conn, ECHO, b"ready".to_vec(), "terminal warm-up").await?;
        if scenario == Scenario::Lost {
            // Wait until the driver is discarding only post-warm-up server output.
            println!("ARM");
            std::io::stdout().flush()?;
            let mut signal = [0];
            tokio::io::stdin().read_exact(&mut signal).await?;
            if signal != [1] {
                return Err("expected the relay arm acknowledgement".into());
            }
        }
        let result = conn
            .call(METHOD, b"not the receipt".to_vec(), CALL_MS)
            .await;
        match (scenario, result) {
            (Scenario::Success, Ok(payload)) if payload == RECEIPT => (),
            (Scenario::Refused, Err(err)) if err.code() == ErrorCode::FailedPrecondition => {
                return echo(
                    conn,
                    ECHO,
                    b"still-ready".to_vec(),
                    "echo after terminal refusal",
                )
                .await;
            }
            (Scenario::Unknown | Scenario::Lost, Err(err))
                if err.code() == ErrorCode::Unavailable =>
            {
                ()
            }
            _ => return Err("unexpected terminal RPC result or error category".into()),
        }
        timeout(CLOSE, conn.subscribe_close().wait_for(|v| *v)).await??;
        match conn.call(ECHO, vec![], CALL_MS).await {
            Err(syntra_core::SyntraError::Closed(_)) => Ok(()),
            _ => Err("retired Rust client accepted new work".into()),
        }
    }
    .await;
    let shutdown = client.shutdown_transport(CLOSE).await;
    result?;
    if shutdown? != TransportShutdown::Complete {
        return Err("terminal client transport did not join".into());
    }
    Ok(())
}
