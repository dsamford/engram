//! A session that binds no graph — an administrator's, which holds the
//! placeholder, the server's default coordinate — runs its statements under
//! the statement timeout of the tenant it counts as (decision D8), never
//! under the placeholder graph's realm's: its identity's tenant's when the
//! identity belongs to one tenant, and the server's own, realm 0, otherwise.
//! A transaction it opens is bounded by that tenant's timeout too.
//!
//! The statement under test is a server procedure, one of the two kinds of
//! statement such a session runs, and the one whose time a test can set: an
//! administrative statement is registered too, and held to the same bound
//! (`an_administrative_statement_is_stopped_between_its_batches.rs`). The
//! procedure, `engram.checkpoint`, takes 200 ms on the registry's clock, and
//! the watchdog sweeps while it runs, so whether a realm's bound stops it is
//! decided without a statement that runs long.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram_authz::{
    ChainAuthenticator, LocalAccount, LocalAuthenticator, Lockout, LoginThrottle, PolicySnapshot, SYSTEM_REALM,
    ThrottleConfig, hash_password,
};
use engram_bolt::{
    BookmarkKey, BoltServer, Decoder, GraphResolver, NoAudit, Pack, ResolveError, SessionSecurity, StatementRegistry,
};
use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId};
use engram_cypher::Value;
use engram_graph::{CheckpointReport, Graph};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The realm of the placeholder graph a session that binds none holds.
const PLACEHOLDER: Realm = Realm(1);
/// How long the checkpoint takes, on the registry's clock.
const CHECKPOINT_MS: u64 = 200;
/// The bound a realm is given: well inside the checkpoint.
const BOUND_MS: u64 = 100;
const TIMED_OUT: &str = "Neo.ClientError.Transaction.TransactionTimedOut";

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

/// The replies in `bytes`: each one's tag, and a FAILURE's code.
fn replies(bytes: &[u8]) -> Vec<(u8, Option<String>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                let code = fields.into_iter().next().and_then(|f| f.into_value().ok()).and_then(|v| match v {
                    Value::Map(m) => match m.get("code") {
                        Some(Value::Str(c)) => Some(c.clone()),
                        _ => None,
                    },
                    _ => None,
                });
                out.push((tag, code));
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

/// A session logged on as `who` and bound to no graph, on a server whose
/// statements run under no timeout of the server's, and under `bounds`' for
/// the realms it names; and the registry's clock.
fn logged_on(who: &str, bounds: &[(Realm, u64)]) -> (BoltServer, Arc<AtomicU64>) {
    let rng = DeterministicKeyRng::from_seed(8);
    // Two server administrators, who read no graph: one of realm 2 alone,
    // who counts as realm 2, and one of realms 2 and 3, who counts as the
    // server's own.
    let account = |subject: &str, realms: &[u32]| LocalAccount {
        subject: subject.into(),
        verifier: hash_password("pw", &rng, (64, 1, 1)).expect("hash"),
        realms: realms.iter().map(|r| Realm(*r)).collect(),
        roles: ["server_admin".to_string()].into_iter().collect(),
        disabled: false,
    };
    let local = LocalAuthenticator::with_kdf(
        vec![account("alice", &[2]), account("bob", &[2, 3])],
        Lockout::default(),
        &rng,
        (64, 1, 1),
    );
    let snap = Arc::new(PolicySnapshot::new());
    let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &rng).expect("key");
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let c = Arc::clone(&clock);
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(ChainAuthenticator::new().with(Arc::new(local))),
        policy: Arc::new(move || Arc::clone(&snap)),
        clock: Arc::new(move || c.load(Ordering::Relaxed)),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::new(NoAudit),
        bookmarks: Arc::new(BookmarkKey::new(&dek)),
        max_token_lifetime_ms: None,
        default_namespace: Namespace(1),
        admin: None,
        admin_step_up: false,
        prepare: None,
        keys_unavailable: None,
        limits: None,
        certificate_revoked: None,
    });
    let c = Arc::clone(&clock);
    let registry = Arc::new(
        StatementRegistry::new(0, Arc::new(move || c.load(Ordering::Relaxed)))
            .with_realm_timeouts(bounds.iter().copied().collect()),
    );
    let placeholder = Arc::new(Graph::new(Store::new(), PLACEHOLDER, Namespace(1)));
    // The checkpoint takes its time, and the watchdog sweeps while it does.
    let (r, c) = (Arc::clone(&registry), Arc::clone(&clock));
    placeholder.set_checkpoint_hook(Some(Arc::new(move || {
        let now = c.fetch_add(CHECKPOINT_MS, Ordering::Relaxed) + CHECKPOINT_MS;
        r.sweep(now, 0, None);
        Ok(CheckpointReport { spilled: 0, segments: 0, resident: 0, tail: 0 })
    })));
    let resolver: Arc<GraphResolver> = Arc::new(|_: Realm, _: Namespace| Err(ResolveError::NotServed));
    let mut s = BoltServer::routed(resolver, placeholder);
    s.set_security(security);
    s.set_statements(registry);
    s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    assert_eq!(replies(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello"))[0].0, 0x70);
    let logon = msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str(who.into())),
            ("credentials", Value::Str("pw".into())),
        ])],
    );
    assert_eq!(replies(&s.feed(&logon).expect("logon")), vec![(0x70, None)], "{who} logs on to a graph of none");
    (s, clock)
}

/// What a RUN of `query` is answered with: `None` for SUCCESS, else the
/// failure's code.
fn run(s: &mut BoltServer, query: &str) -> Option<String> {
    let mut b = msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let r = replies(&s.feed(&b).expect("run"));
    match r.first() {
        Some((0x70, _)) => {
            assert_eq!(r.last().map(|p| p.0), Some(0x70), "{query}: its PULL: {r:?}");
            None
        }
        Some((0x7F, code)) => Some(code.clone().expect("a failure's code")),
        other => panic!("{query}: {other:?}"),
    }
}

/// `who`'s checkpoint under `bounds`.
fn checkpoint(who: &str, bounds: &[(Realm, u64)]) -> Option<String> {
    run(&mut logged_on(who, bounds).0, "CALL engram.checkpoint()")
}

/// What a statement is answered with in a transaction `who` opens under
/// `bounds`, with a `tx_timeout` well past every bound, once twice a bound
/// has passed since the BEGIN.
fn in_transaction(who: &str, bounds: &[(Realm, u64)]) -> Option<String> {
    let (mut s, clock) = logged_on(who, bounds);
    let begin = msg(0x11, vec![map(&[("tx_timeout", Value::Int(60_000))])]);
    assert_eq!(replies(&s.feed(&begin).expect("begin")), vec![(0x70, None)], "BEGIN");
    clock.fetch_add(BOUND_MS * 2, Ordering::Relaxed);
    run(&mut s, "CALL engram.checkpoint()")
}

#[test]
fn a_session_bound_to_no_graph_runs_under_its_tenants_statement_timeout() {
    let timed_out = Some(TIMED_OUT.to_string());
    // alice counts as realm 2, and realm 2's bound stops her statement.
    assert_eq!(
        checkpoint("alice", &[(Realm(2), BOUND_MS)]),
        timed_out,
        "a session bound to no graph was not held to its tenant's statement timeout"
    );
    // The placeholder graph's realm's bound is not hers, nor the server's own.
    for realm in [PLACEHOLDER, SYSTEM_REALM] {
        assert_eq!(
            checkpoint("alice", &[(realm, BOUND_MS)]),
            None,
            "realm 2's administrator was held to {realm:?}'s statement timeout"
        );
    }
    // bob, of two realms, counts as the server's own, realm 0: its bound is
    // his, and neither of his realms' nor the placeholder's is.
    assert_eq!(
        checkpoint("bob", &[(SYSTEM_REALM, BOUND_MS)]),
        timed_out,
        "an administrator of two realms was not held to realm 0's statement timeout"
    );
    assert_eq!(
        checkpoint("bob", &[(Realm(2), BOUND_MS), (Realm(3), BOUND_MS), (PLACEHOLDER, BOUND_MS)]),
        None,
        "an administrator of two realms was held to a realm's statement timeout other than realm 0's"
    );
    // A transaction alice opens ends at realm 2's bound, not at the longer
    // tx_timeout she gave it: answered as the realm's timeout, never as her
    // client's.
    assert_eq!(
        in_transaction("alice", &[(Realm(2), BOUND_MS)]),
        timed_out,
        "a transaction of a session bound to no graph outlived its tenant's statement timeout"
    );
    assert_eq!(
        in_transaction("alice", &[(PLACEHOLDER, BOUND_MS)]),
        None,
        "a transaction of realm 2's administrator was held to the placeholder's statement timeout"
    );
}
