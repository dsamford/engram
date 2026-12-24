//! A limited statement writes no count of its session's security (ledger
//! L-1642). Every session of a server shares one `SessionSecurity`, and the
//! statement path cloned its `Arc` to reach the limiter, the clock and the
//! trail while it went on to answer the session: at the statement's
//! boundary, at its admission under the rate limits, at its finish, and at
//! each record it made. Each clone is an increment and a decrement of a count
//! every worker's statements write, the shared write libfloor's remedies
//! took off the statement path (L-1258, L-1461). The session borrows its
//! security instead.
//!
//! Nor of the two its statements reach through it, which every session of a
//! server shares too: the policy published now, which the boundary took a
//! clone of to revalidate the session's own (L-1760), and the bookmark key,
//! which each statement cloned for the positions it seals (L-1762). The
//! boundary is lent the policy where it is published, and the session makes
//! its sealed positions once and lends them to each statement.
//!
//! In process, through the session's own `feed`: no server is started, and
//! nothing reaches a socket. The session's clock, its audit trail, its keys'
//! preparation, the policy's source and the bookmark key's generation read
//! the three counts of references while the statements run, and every count
//! they read must be what the test and the session hold.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use engram_audit::AuditEvent;
use engram_authz::{
    Action, ChainAuthenticator, Effect, Grant, LimitConfig, Limiter, LocalAccount, LocalAuthenticator, Lockout,
    LoginThrottle, PolicySnapshot, Principal, Resource, ThrottleConfig, hash_password,
};
use engram_bolt::{
    AuditRefused, AuditSink, AuditTicket, BookmarkKey, BookmarkKeyError, BookmarkKeys, BoltServer, Decoder,
    GraphResolver, Pack, PolicySource, ResolveError, SessionSecurity,
};
use engram_crypto::{BookmarkCipher, Dek, DeterministicKeyRng, KeyEpoch, KeyId};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// What the session's clock, trail, key preparation, policy source and
/// bookmark key saw of the references to what every session shares.
#[derive(Default)]
struct Watch {
    /// The security, once it is made.
    security: OnceLock<Weak<SessionSecurity>>,
    /// The policy published, once it is made.
    policy: OnceLock<Weak<PolicySnapshot>>,
    /// The bookmark key, once it is made.
    key: OnceLock<Weak<BookmarkKey>>,
    /// Whether the statements under watch are running.
    on: AtomicBool,
    /// Each count read while they ran, and where: the security's, the
    /// policy's and the bookmark key's.
    seen: Mutex<Vec<(&'static str, [usize; 3])>>,
    /// The copies of the policy taken while they ran.
    kept: AtomicUsize,
}

impl Watch {
    fn counts(&self) -> [usize; 3] {
        [
            self.security.get().map_or(0, Weak::strong_count),
            self.policy.get().map_or(0, Weak::strong_count),
            self.key.get().map_or(0, Weak::strong_count),
        ]
    }

    fn read(&self, at: &'static str) {
        if self.on.load(Ordering::Acquire) {
            self.seen.lock().expect("lock").push((at, self.counts()));
        }
    }
}

/// The policy published, lent where it is kept, as a server's catalogue
/// lends it; a copy taken of it is noted.
struct Published(Arc<PolicySnapshot>, Arc<Watch>);

impl PolicySource for Published {
    fn read(&self, read: &mut dyn FnMut(&PolicySnapshot)) {
        self.1.read("the policy lent");
        read(&self.0)
    }

    fn snapshot(&self) -> Arc<PolicySnapshot> {
        if self.1.on.load(Ordering::Acquire) {
            self.1.kept.fetch_add(1, Ordering::Relaxed);
        }
        Arc::clone(&self.0)
    }
}

/// The bookmark key's one generation, taken by the positions a statement
/// seals and by its session for the bookmarks it is handed.
struct Generation(Arc<BookmarkCipher>, Arc<Watch>);

impl BookmarkKeys for Generation {
    fn stamp(&self) -> u64 {
        self.1.read("a bookmark sealed");
        0
    }

    fn current(&self) -> Option<Arc<BookmarkCipher>> {
        self.1.read("a generation taken");
        Some(Arc::clone(&self.0))
    }

    fn generation(&self, epoch: KeyEpoch) -> Result<Arc<BookmarkCipher>, BookmarkKeyError> {
        (epoch == self.0.epoch()).then(|| Arc::clone(&self.0)).ok_or(BookmarkKeyError::Unknown)
    }
}

/// A trail that keeps nothing, and reads the security's count at each record.
struct Trail(Arc<Watch>);

impl AuditSink for Trail {
    fn record(&self, _: u64, _: Realm, _: Option<&Principal>, _: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        self.0.read("a record");
        Ok(None)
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

/// `(tag, first field as a map)` per reply message.
fn replies(bytes: &[u8]) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                let m = match fields.into_iter().next().map(|f| f.into_value()) {
                    Some(Ok(Value::Map(m))) => m,
                    _ => BTreeMap::new(),
                };
                out.push((tag, m));
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

/// The failure code a RUN was answered with, or `None` for a success.
fn answer(s: &mut BoltServer, q: &str) -> Option<String> {
    let mut b = msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let r = replies(&s.feed(&b).expect("run"));
    let failed = match r.first() {
        Some((0x7F, m)) => match m.get("code") {
            Some(Value::Str(c)) => Some(c.clone()),
            other => panic!("a failure with no code: {other:?}"),
        },
        Some((0x70, _)) => None,
        other => panic!("RUN was answered {other:?}"),
    };
    if failed.is_some() {
        assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset")).last().map(|r| r.0), Some(0x70));
    }
    failed
}

const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";
const RATE_LIMITED: &str = "Neo.TransientError.General.RateLimitExceeded";

#[test]
fn a_limited_statement_writes_no_count_of_its_sessions_security() {
    let rng = DeterministicKeyRng::from_seed(1642);
    let local = LocalAuthenticator::with_kdf(
        vec![LocalAccount {
            subject: "alice".into(),
            verifier: hash_password("pw", &rng, (64, 1, 1)).expect("hash"),
            realms: [Realm(1)].into_iter().collect(),
            roles: ["reader".to_string()].into_iter().collect(),
            disabled: false,
        }],
        Lockout::default(),
        &rng,
        (64, 1, 1),
    );
    let mut snap = PolicySnapshot::new();
    snap.declare_role("reader", None).expect("role");
    snap.grant(Grant::new("reader", Effect::Allow, Action::Read, Resource::Realm(Realm(1))).expect("g"))
        .expect("grant");
    let snap = Arc::new(snap);
    let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &rng).expect("key");
    let watch = Arc::new(Watch::default());
    watch.policy.set(Arc::downgrade(&snap)).expect("set once");
    let generation = Generation(Arc::new(BookmarkCipher::new(&dek)), Arc::clone(&watch));
    let key = Arc::new(BookmarkKey::over(Arc::new(generation)));
    watch.key.set(Arc::downgrade(&key)).expect("set once");
    let (clock, prepared) = (Arc::clone(&watch), Arc::clone(&watch));
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(ChainAuthenticator::new().with(Arc::new(local))),
        policy: Arc::new(Published(snap, Arc::clone(&watch))),
        // A clock that stands still, so the rate refills nothing, and reads
        // the security's count each time a statement asks it the time.
        clock: Arc::new(move || {
            clock.read("the clock");
            1_000_000
        }),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::new(Trail(Arc::clone(&watch))) as Arc<dyn AuditSink>,
        bookmarks: key,
        max_token_lifetime_ms: None,
        default_namespace: Namespace(1),
        admin: None,
        admin_step_up: true,
        // Asked at each boundary, after the policy is revalidated.
        prepare: Some(Arc::new(move |_| {
            prepared.read("the keys prepared");
            Ok(())
        })),
        keys_unavailable: None,
        // Four statements from rest: the fifth is refused.
        limits: Some(Arc::new(Limiter::new(LimitConfig {
            statements_per_sec: 1,
            statement_burst: 4,
            ..LimitConfig::default()
        }))),
        certificate_revoked: None,
    });
    watch.security.set(Arc::downgrade(&security)).expect("set once");
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let g = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
        if (r, n) == (Realm(1), Namespace(1)) { Ok(Arc::clone(&g)) } else { Err(ResolveError::NotServed) }
    });
    let mut s = BoltServer::routed(resolver, graph);
    s.set_security(Arc::clone(&security));
    s.set_peer_addr("10.0.0.42".into());
    s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    assert_eq!(replies(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello"))[0].0, 0x70);
    let logon = msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str("alice".into())),
            ("credentials", Value::Str("pw".into())),
        ])],
    );
    assert_eq!(replies(&s.feed(&logon).expect("logon"))[0].0, 0x70, "alice logs on");

    // What the test and the session hold, and nothing else.
    let held = watch.counts();
    watch.on.store(true, Ordering::Release);
    // A read admitted and finished; a write she may not make, denied and on
    // the record; a read admitted; one that seals a position, admitted; and
    // one past her rate, refused and on the record.
    assert_eq!(answer(&mut s, "RETURN 1"), None, "a read within her rate");
    assert_eq!(answer(&mut s, "CREATE (:Note)").as_deref(), Some(FORBIDDEN), "a reader's write");
    assert_eq!(answer(&mut s, "RETURN 2"), None, "a read within her rate");
    assert_eq!(answer(&mut s, "CALL db.cdc.current() YIELD id RETURN id"), None, "a position within her rate");
    assert_eq!(answer(&mut s, "RETURN 3").as_deref(), Some(RATE_LIMITED), "a read past her rate");
    watch.on.store(false, Ordering::Release);

    let seen = watch.seen.lock().expect("lock");
    let kept = watch.kept.load(Ordering::Relaxed);
    let mut took = Vec::new();
    for (i, what) in ["their session's security", "the policy published", "the bookmark key"].into_iter().enumerate() {
        let shared: Vec<(&str, usize)> = seen.iter().filter(|(_, n)| n[i] != held[i]).map(|(w, n)| (*w, n[i])).collect();
        if !shared.is_empty() {
            took.push(format!(
                "a count of {what}: {} references seen where the test and the session hold {}, {} times of {} \
                 ({shared:?})",
                shared.iter().map(|(_, n)| *n).max().unwrap_or(0),
                held[i],
                shared.len(),
                seen.len()
            ));
        }
    }
    if kept > 0 {
        took.push(format!("{kept} copies of the policy published, each a count every session writes"));
    }
    assert!(took.is_empty(), "the statements took {}", took.join("; and "));
    for at in ["the clock", "a record", "the keys prepared", "the policy lent", "a generation taken", "a bookmark sealed"] {
        assert!(seen.iter().any(|(w, _)| *w == at), "{at} was never read while the statements ran: {seen:?}");
    }
}
