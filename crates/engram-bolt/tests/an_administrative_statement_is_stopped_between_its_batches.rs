//! An administrative statement is registered with the statement registry as
//! every other statement is: past its statement timeout the watchdog's sweep
//! stops it, and so do its client's RESET, its client's going away and its
//! session's revocation. Its executor reads the flag between the batches it
//! runs, so it stops there, and the session answers why, with what the
//! executor said is left. Administrative statements were never registered,
//! and ran on to their end whatever was asked of them.
//!
//! Sans-io: the session is fed its messages, and the executor stands in for
//! the server's. It runs up to ten batches, each taking 100 ms on the
//! registry's clock, reads its flag before each, as the server's rewrites of
//! a graph's values do, and between two batches lets the test do what a
//! watchdog or a connection's reader would.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram_authz::{
    ChainAuthenticator, LocalAccount, LocalAuthenticator, Lockout, LoginThrottle, PolicySnapshot, ThrottleConfig,
    hash_password,
};
use engram_bolt::{
    AdminContext, AdminExecutor, AdminRefusal, BookmarkKey, BoltServer, Decoder, GraphResolver, NoAudit, Pack,
    ResolveError, SessionSecurity, StatementRegistry,
};
use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId};
use engram_cypher::{AdminCmd, Value};
use engram_graph::{Graph, QueryResult};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The connection the session is, as its server and its reader know it.
const CONNECTION: u64 = 41;
/// How long a batch takes, on the registry's clock.
const BATCH_MS: u64 = 100;
/// How many batches the executor runs when nothing stops it.
const BATCHES: u64 = 10;
/// Where the registry's clock starts.
const START_MS: u64 = 1_000_000;

/// What the test does between two batches, given the registry, the batch
/// just run (from 1) and the registry's clock then.
type Between = Box<dyn Fn(&StatementRegistry, u64, u64) + Send + Sync>;

/// The stand-in executor: [`BATCHES`] batches, the flag read before each.
struct Batches {
    clock: Arc<AtomicU64>,
    registry: Arc<StatementRegistry>,
    between: Between,
    ran: AtomicU64,
}

impl AdminExecutor for Batches {
    fn execute(&self, _cx: &mut AdminContext<'_>, _cmd: &AdminCmd) -> Result<QueryResult, AdminRefusal> {
        for batch in 1..=BATCHES {
            if engram_graph::cancel_requested() {
                return Err(AdminRefusal::new(
                    "Neo.DatabaseError.General.UnknownError",
                    format!("the rewrite stopped after {} batch(es), and the next start finishes it", batch - 1),
                ));
            }
            let now = self.clock.fetch_add(BATCH_MS, Ordering::SeqCst) + BATCH_MS;
            self.ran.fetch_add(1, Ordering::SeqCst);
            (self.between)(&self.registry, batch, now);
        }
        Ok(QueryResult {
            columns: vec!["batches".into()],
            rows: vec![vec![Value::Int(BATCHES as i64)]],
        })
    }
}

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// The replies in `bytes`: each one's tag, and a FAILURE's code and message.
fn replies(bytes: &[u8]) -> Vec<(u8, Option<(String, String)>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                let failure = fields.into_iter().next().and_then(|f| f.into_value().ok()).and_then(|v| match v {
                    Value::Map(m) => match (m.get("code"), m.get("message")) {
                        (Some(Value::Str(c)), Some(Value::Str(t))) => Some((c.clone(), t.clone())),
                        _ => None,
                    },
                    _ => None,
                });
                out.push((tag, failure));
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

/// A security administrator's session over TLS, on a server whose
/// statements run under `timeout_ms` (`0` is none) and whose executor is
/// [`Batches`] with `between`; and the executor.
fn administering(timeout_ms: u64, between: Between) -> (BoltServer, Arc<Batches>) {
    let rng = DeterministicKeyRng::from_seed(9);
    let local = LocalAuthenticator::with_kdf(
        vec![LocalAccount {
            subject: "sec".into(),
            verifier: hash_password("pw", &rng, (64, 1, 1)).expect("hash"),
            realms: Default::default(),
            roles: ["security_admin".to_string()].into_iter().collect(),
            disabled: false,
        }],
        Lockout::default(),
        &rng,
        (64, 1, 1),
    );
    let clock = Arc::new(AtomicU64::new(START_MS));
    let c = Arc::clone(&clock);
    let registry = Arc::new(StatementRegistry::new(timeout_ms, Arc::new(move || c.load(Ordering::SeqCst))));
    let batches = Arc::new(Batches {
        clock: Arc::clone(&clock),
        registry: Arc::clone(&registry),
        between,
        ran: AtomicU64::new(0),
    });
    let snap = Arc::new(PolicySnapshot::new());
    let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &rng).expect("key");
    let c = Arc::clone(&clock);
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(ChainAuthenticator::new().with(Arc::new(local))),
        policy: Arc::new(move || Arc::clone(&snap)),
        clock: Arc::new(move || c.load(Ordering::SeqCst)),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::new(NoAudit),
        bookmarks: Arc::new(BookmarkKey::new(&dek)),
        max_token_lifetime_ms: None,
        default_namespace: Namespace(1),
        admin: Some(Arc::clone(&batches) as Arc<dyn AdminExecutor>),
        admin_step_up: false,
        prepare: None,
        keys_unavailable: None,
        limits: None,
        certificate_revoked: None,
    });
    let placeholder = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let resolver: Arc<GraphResolver> = Arc::new(|_: Realm, _: Namespace| Err(ResolveError::NotServed));
    let mut s = BoltServer::routed(resolver, placeholder);
    s.set_security(security);
    s.set_statements(Arc::clone(&registry));
    s.set_connection_id(CONNECTION);
    s.set_transport(true, false);
    registry.open(CONNECTION);
    s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    assert_eq!(replies(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello"))[0].0, 0x70);
    let logon = msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str("sec".into())),
            ("credentials", Value::Str("pw".into())),
        ])],
    );
    assert_eq!(replies(&s.feed(&logon).expect("logon"))[0].0, 0x70, "the security administrator logs on");
    (s, batches)
}

/// What an administrative statement is answered with: `None` for SUCCESS,
/// else the failure's code and message.
fn run_admin(s: &mut BoltServer) -> Option<(String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(Value::Str("SHOW REQUESTS".into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let r = replies(&s.feed(&b).expect("run"));
    match r.first() {
        Some((0x70, _)) => None,
        Some((0x7F, failure)) => Some(failure.clone().expect("a failure's code and message")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_administrative_statement_past_its_statement_timeout_is_stopped_between_its_batches() {
    // The control: within its timeout it runs every batch.
    let (mut s, batches) = administering(
        BATCH_MS * BATCHES * 2,
        Box::new(|registry: &StatementRegistry, _, now| {
            registry.sweep(now, 0, None);
        }),
    );
    assert_eq!(run_admin(&mut s), None, "the control: a statement inside its timeout ran to its end");
    assert_eq!(batches.ran.load(Ordering::SeqCst), BATCHES);

    // 250 ms: the sweep after the third batch finds it past its timeout,
    // and the fourth is not begun.
    let (mut s, batches) = administering(
        250,
        Box::new(|registry: &StatementRegistry, _, now| {
            registry.sweep(now, 0, None);
        }),
    );
    let (code, message) = run_admin(&mut s).unwrap_or_else(|| {
        panic!(
            "an administrative statement ran {} batch(es), past its statement timeout, to its end",
            batches.ran.load(Ordering::SeqCst)
        )
    });
    assert_eq!(code, "Neo.ClientError.Transaction.TransactionTimedOut", "{message}");
    assert_eq!(batches.ran.load(Ordering::SeqCst), 3, "{message}");
    assert!(
        message.contains("statement timeout") && message.contains("after 3 batch(es)") && message.contains("next start"),
        "the answer does not say why it stopped and what is left: {message}"
    );
}

#[test]
fn an_administrative_statement_is_stopped_between_its_batches_by_a_reset_a_disconnect_or_a_revocation() {
    type Stop = fn(&StatementRegistry, u64);
    let stops: [(&str, Stop, &str); 3] = [
        (
            "RESET",
            |registry, _| {
                registry.reset(CONNECTION);
            },
            "Neo.ClientError.Transaction.Terminated",
        ),
        (
            "a disconnect",
            |registry, _| {
                registry.disconnected(CONNECTION);
            },
            "Neo.ClientError.Transaction.Terminated",
        ),
        (
            "a revocation of its subject's sessions",
            |registry, now| {
                let mut revoked = PolicySnapshot::new();
                revoked.revoke_sessions("local", "sec", now);
                registry.sweep(now, now, Some(&revoked));
            },
            "Neo.ClientError.Security.Unauthorized",
        ),
    ];
    for (what, stop, wanted) in stops {
        // After the second batch.
        let (mut s, batches) = administering(
            0,
            Box::new(move |registry: &StatementRegistry, batch, now| {
                if batch == 2 {
                    stop(registry, now);
                }
            }),
        );
        let (code, message) = run_admin(&mut s)
            .unwrap_or_else(|| panic!("an administrative statement ran on to its end past {what}"));
        assert_eq!(code, wanted, "{what}: {message}");
        assert_eq!(batches.ran.load(Ordering::SeqCst), 2, "{what}: {message}");
        assert!(message.contains("after 2 batch(es)"), "{what}: the executor's word is lost: {message}");
    }
}
