//! A session that does not authenticate, on a connection whose client
//! certificate the server holds it to (remediation plan L1), sans-io. A
//! server that requires a client certificate and authenticates nobody has
//! mutual TLS as its only gate; the session is held to its certificate at
//! every statement, as an authenticating session is by its security: once a
//! revocation list the server serves names the certificate, or its chain's
//! notAfter passes, the session runs nothing more, and the transaction it
//! had open publishes nothing. What it holds unpulled is let go as an
//! authenticating session's is (ledger L-1598): by the watchdog's sweep once
//! a list names the certificate, and refused to a PULL from then on; past
//! the certificate's notAfter, once it drains as an expired credential's
//! result does.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use engram_authz::{PeerCert, PolicySnapshot};
use engram_bolt::{BoltServer, Decoder, Pack, ResultLedger};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const FAILURE: u8 = 0x7F;

/// Bolt 5.4, the version a 5.x driver asks for first.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn empty() -> Pack {
    Pack::Value(Value::Map(BTreeMap::new()))
}

/// Each reply message: its tag and its fields.
fn replies(bytes: &[u8]) -> Vec<(u8, Vec<Pack>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                    panic!("an undecodable reply");
                };
                out.push((tag, fields));
                payload.clear();
            }
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

/// A failure's `code` and `message`.
fn failure(fields: &[Pack]) -> (String, String) {
    let Some(Pack::Value(Value::Map(meta))) = fields.first() else {
        panic!("a failure with no metadata");
    };
    let text = |k: &str| match meta.get(k) {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    (text("code"), text("message"))
}

/// `q` run and pulled: every reply.
fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Pack>)> {
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(q.into())), empty(), empty()]);
    bytes.extend(msg(0x3F, vec![Pack::Value(Value::Map(pull))]));
    replies(&s.feed(&bytes).expect("run"))
}

/// A session over `graph` that has negotiated, said HELLO and logged on.
fn ready(graph: &Arc<Graph>) -> BoltServer {
    let mut s = BoltServer::shared(Arc::clone(graph));
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    assert_eq!(replies(&s.feed(&msg(0x01, vec![empty()])).expect("hello"))[0].0, SUCCESS, "HELLO");
    assert_eq!(replies(&s.feed(&msg(0x6A, vec![empty()])).expect("logon"))[0].0, SUCCESS, "LOGON");
    s
}

/// A certificate the transport verified, valid through `not_after_ms`.
fn certificate(not_after_ms: u64) -> PeerCert {
    PeerCert {
        subject_dn: "CN=worker".into(),
        san_uris: vec!["spiffe://engram.test/worker".into()],
        spki_sha256: [7; 32],
        root_spki_sha256: Some([9; 32]),
        administrative: false,
        not_after_ms: Some(not_after_ms),
        chain_serials: Vec::new(),
    }
}

/// A session held to `certificate(not_after_ms)` by `clock` and `revoked`.
fn held(graph: &Arc<Graph>, not_after_ms: u64, clock: &Arc<AtomicU64>, revoked: &Arc<AtomicBool>) -> BoltServer {
    let mut s = ready(graph);
    s.set_peer_identity(Some(certificate(not_after_ms)));
    let (c, r) = (Arc::clone(clock), Arc::clone(revoked));
    s.set_certificate_standing(
        Arc::new(move |_: &PeerCert| r.load(Ordering::Relaxed)),
        Arc::new(move || c.load(Ordering::Relaxed)),
    );
    s
}

#[test]
fn a_session_past_its_certificates_not_after_runs_nothing_and_its_transaction_publishes_nothing() {
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let clock = Arc::new(AtomicU64::new(1_000));
    let revoked = Arc::new(AtomicBool::new(false));
    let mut s = held(&graph, 5_999, &clock, &revoked);
    assert_eq!(run(&mut s, "RETURN 1 AS one")[0].0, SUCCESS, "a statement while the certificate is valid");
    assert_eq!(replies(&s.feed(&msg(0x11, vec![empty()])).expect("begin"))[0].0, SUCCESS, "BEGIN");
    assert_eq!(run(&mut s, "CREATE (:Unpublished)")[0].0, SUCCESS, "a write in the transaction");
    // The last millisecond the certificate is valid in, and the first after.
    clock.store(5_999, Ordering::Relaxed);
    assert_eq!(run(&mut s, "RETURN 1 AS one")[0].0, SUCCESS, "a statement in the certificate's last millisecond");
    clock.store(6_000, Ordering::Relaxed);
    let refused = run(&mut s, "RETURN 1 AS one");
    assert_eq!(refused[0].0, FAILURE, "a session ran a statement past its certificate's notAfter");
    let (code, said) = failure(&refused[0].1);
    assert_eq!(code, "Neo.ClientError.Security.TokenExpired", "{said}");
    assert!(said.contains("certificate") && said.contains("expired"), "the refusal does not say why: {said}");
    // RESET is answered; the session still runs nothing.
    assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset"))[0].0, SUCCESS, "RESET");
    assert_eq!(run(&mut s, "RETURN 1 AS one")[0].0, FAILURE, "a statement after RESET ran");
    // What the transaction wrote was rolled back, not published.
    let mut other = ready(&graph);
    let counted = run(&mut other, "MATCH (n:Unpublished) RETURN count(n) AS n");
    assert_eq!(counted[0].0, SUCCESS);
    assert_eq!(counted[1].0, RECORD);
    let Some(Pack::Value(Value::List(row))) = counted[1].1.first() else {
        panic!("a record with no row");
    };
    assert_eq!(row.first(), Some(&Value::Int(0)), "the refused session's transaction was published");
}

#[test]
fn a_session_whose_certificate_the_served_lists_now_revoke_runs_nothing() {
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let clock = Arc::new(AtomicU64::new(1_000));
    let revoked = Arc::new(AtomicBool::new(false));
    let mut s = held(&graph, u64::MAX, &clock, &revoked);
    assert_eq!(run(&mut s, "RETURN 1 AS one")[0].0, SUCCESS, "a statement before any list names it");
    revoked.store(true, Ordering::Relaxed);
    let refused = run(&mut s, "RETURN 1 AS one");
    assert_eq!(refused[0].0, FAILURE, "a session ran a statement after a list served now revoked its certificate");
    let (code, said) = failure(&refused[0].1);
    assert_eq!(code, "Neo.ClientError.Security.Unauthorized", "{said}");
    assert!(said.contains("certificate") && said.contains("revoked"), "the refusal does not say why: {said}");
    // A session on a connection that presented no certificate has nothing to
    // be held to, and runs.
    let mut plain = ready(&graph);
    let (c, r) = (Arc::clone(&clock), Arc::clone(&revoked));
    plain.set_certificate_standing(
        Arc::new(move |_: &PeerCert| r.load(Ordering::Relaxed)),
        Arc::new(move || c.load(Ordering::Relaxed)),
    );
    assert_eq!(run(&mut plain, "RETURN 1 AS one")[0].0, SUCCESS, "a connection with no certificate was refused");
}

/// A result of a few records, small enough to be held against a thread's
/// share of the allowance had the session presented no certificate.
const FIVE: &str = "UNWIND range(1, 5) AS x RETURN x";

/// `q` run, and not pulled: every reply.
fn open(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Pack>)> {
    replies(&s.feed(&msg(0x10, vec![Pack::Value(Value::Str(q.into())), empty(), empty()])).expect("run"))
}

/// A PULL (`emit`) or a DISCARD of `n` records of the latest stream: every
/// reply.
fn take(s: &mut BoltServer, emit: bool, n: i64) -> Vec<(u8, Vec<Pack>)> {
    let mut extras = BTreeMap::new();
    extras.insert("n".to_string(), Value::Int(n));
    let tag = if emit { 0x3F } else { 0x2F };
    replies(&s.feed(&msg(tag, vec![Pack::Value(Value::Map(extras))])).expect("pull"))
}

/// The tags of `replies`.
fn tags(replies: &[(u8, Vec<Pack>)]) -> Vec<u8> {
    replies.iter().map(|r| r.0).collect()
}

/// A session held to `certificate(not_after_ms)`, as [`held`], whose
/// results `ledger` holds.
fn holding(
    graph: &Arc<Graph>,
    not_after_ms: u64,
    clock: &Arc<AtomicU64>,
    revoked: &Arc<AtomicBool>,
    ledger: &Arc<ResultLedger>,
) -> BoltServer {
    let mut s = held(graph, not_after_ms, clock, revoked);
    s.set_result_ledger(Arc::clone(ledger));
    s
}

/// A result a session that does not authenticate holds unpulled is released
/// by the watchdog's sweep once a revocation list the server serves names
/// its connection's client certificate (the owner's decision of 2026-10-17,
/// item 62; ledger L-1598), without waiting for the session's next
/// statement, which a client that never pulls never sends. What it was
/// charged against the allowance such sessions share goes with it, and a
/// PULL of it is told why.
#[test]
fn the_sweep_releases_a_result_of_a_session_whose_certificate_the_served_lists_now_revoke() {
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let clock = Arc::new(AtomicU64::new(1_000));
    let revoked = Arc::new(AtomicBool::new(false));
    let ledger = ResultLedger::new(1 << 20);
    let mut s = holding(&graph, u64::MAX, &clock, &revoked, &ledger);
    assert_eq!(open(&mut s, FIVE)[0].0, SUCCESS, "RUN");
    assert!(ledger.held_unauthenticated() > 0, "the result was not held");
    let lists = |_: &PeerCert| revoked.load(Ordering::Relaxed);
    let catalogue = PolicySnapshot::new();
    assert_eq!(
        ledger.sweep_with(&catalogue, 2_000, Some(&lists)),
        0,
        "a sweep released a result of a certificate no list names"
    );
    revoked.store(true, Ordering::Relaxed);
    assert_eq!(
        ledger.sweep_with(&catalogue, 2_000, Some(&lists)),
        1,
        "the sweep kept the result of a session that does not authenticate, whose certificate the lists served now revoke"
    );
    assert_eq!(ledger.held_unauthenticated(), 0, "the released result is still charged to the shared allowance");
    let pulled = take(&mut s, true, -1);
    assert_eq!(pulled[0].0, FAILURE, "a released result was pulled");
    let (code, said) = failure(&pulled[0].1);
    assert_eq!(code, "Neo.ClientError.Security.Unauthorized", "{said}");
    assert!(
        said.contains("certificate") && said.contains("revoked") && said.contains("released"),
        "the PULL of a released result does not say why: {said}"
    );
}

/// A PULL or a DISCARD of a result its session holds is refused once a
/// revocation list the server serves names the connection's client
/// certificate, by a refusal that says so, and the session's results go
/// with it (ledger L-1598). The lists are asked at the PULL itself: what the
/// session holds is not read until the watchdog's next sweep lets go of it,
/// a tenth of a second on.
#[test]
fn a_pull_or_discard_once_the_served_lists_revoke_its_certificate_is_refused_before_any_sweep() {
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let clock = Arc::new(AtomicU64::new(1_000));
    let revoked = Arc::new(AtomicBool::new(false));
    let ledger = ResultLedger::new(1 << 20);
    let mut pulling = holding(&graph, u64::MAX, &clock, &revoked, &ledger);
    let mut discarding = holding(&graph, u64::MAX, &clock, &revoked, &ledger);
    assert_eq!(open(&mut pulling, FIVE)[0].0, SUCCESS, "RUN");
    assert_eq!(open(&mut discarding, FIVE)[0].0, SUCCESS, "RUN");
    assert_eq!(tags(&take(&mut pulling, true, 1)), vec![RECORD, SUCCESS], "a PULL while the certificate stands");
    revoked.store(true, Ordering::Relaxed);
    for (s, emit, what) in [(&mut pulling, true, "PULL"), (&mut discarding, false, "DISCARD")] {
        let answered = take(s, emit, -1);
        assert_eq!(
            answered[0].0, FAILURE,
            "a {what} took a result after the lists served now revoked its connection's certificate"
        );
        let (code, said) = failure(&answered[0].1);
        assert_eq!(code, "Neo.ClientError.Security.Unauthorized", "{what}: {said}");
        assert!(said.contains("certificate") && said.contains("revoked"), "{what}: the refusal does not say why: {said}");
    }
    assert_eq!(ledger.held_unauthenticated(), 0, "the refused sessions' results are still held");
}

/// A result a session that does not authenticate holds outlives its
/// connection's client certificate as a result outlives an expired
/// credential (security milestone §4.2): the certificate is all the
/// credential such a session has (ledger L-1598). It drains while its client
/// reads it — kept within a minute of the last read, and never past the
/// ledger's drain after the certificate's notAfter — and is then released by
/// the sweep, or refused to a PULL, each saying the certificate expired.
#[test]
fn a_result_held_past_its_certificates_not_after_drains_as_an_expired_credentials_does() {
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let clock = Arc::new(AtomicU64::new(1_000));
    let revoked = Arc::new(AtomicBool::new(false));
    // Two minutes' drain after the certificate's notAfter.
    let ledger = ResultLedger::with_expired_stream_drain(1 << 20, 120_000);
    let mut idle = holding(&graph, 5_999, &clock, &revoked, &ledger);
    let mut reading = holding(&graph, 5_999, &clock, &revoked, &ledger);
    // Read at 1_000, by the RUNs that opened them; expired from 6_000.
    assert_eq!(open(&mut idle, FIVE)[0].0, SUCCESS, "RUN");
    assert_eq!(open(&mut reading, FIVE)[0].0, SUCCESS, "RUN");
    let lists = |_: &PeerCert| false;
    let catalogue = PolicySnapshot::new();
    // The certificate's last valid millisecond is pinned with no drain
    // (below): here the minute since the RUNs keeps both whatever it says.
    assert_eq!(
        ledger.sweep_with(&catalogue, 60_999, Some(&lists)),
        0,
        "a sweep released a result its client read within the minute"
    );
    clock.store(60_000, Ordering::Relaxed);
    assert_eq!(tags(&take(&mut reading, true, 1)), vec![RECORD, SUCCESS], "a result was not read in its drain");
    assert_eq!(
        ledger.sweep_with(&catalogue, 61_000, Some(&lists)),
        1,
        "the sweep kept a result its client left unread for a minute past its certificate's notAfter"
    );
    let refused = take(&mut idle, true, -1);
    assert_eq!(refused[0].0, FAILURE, "a released result was pulled");
    let (code, said) = failure(&refused[0].1);
    assert_eq!(code, "Neo.ClientError.Security.TokenExpired", "{said}");
    assert!(
        said.contains("certificate") && said.contains("expired") && said.contains("released"),
        "the PULL of a released result does not say why: {said}"
    );
    // However recently it was read, nothing of it is read once the drain has
    // passed.
    clock.store(125_999, Ordering::Relaxed);
    assert_eq!(
        tags(&take(&mut reading, true, 1)),
        vec![RECORD, SUCCESS],
        "a result was not read in its drain's last millisecond"
    );
    clock.store(126_000, Ordering::Relaxed);
    let refused = take(&mut reading, true, 1);
    assert_eq!(refused[0].0, FAILURE, "a result was read past the drain after its certificate's notAfter");
    let (code, said) = failure(&refused[0].1);
    assert_eq!(code, "Neo.ClientError.Security.TokenExpired", "{said}");
    assert!(said.contains("certificate") && said.contains("expired"), "the refusal does not say why: {said}");
    assert_eq!(ledger.held_unauthenticated(), 0, "a result refused past its drain is still held");
}

/// With no drain (`expired_stream_drain_secs = 0`), a result a session that
/// does not authenticate holds is let go at its connection's client
/// certificate's notAfter, however recently its client read it (ledger
/// L-1598): the sweep keeps it through the certificate's last valid
/// millisecond, in which a PULL still reads it, and releases it at the
/// first one past it; the next PULL is told the certificate expired.
#[test]
fn with_no_drain_a_result_held_to_a_certificate_is_released_at_its_not_after() {
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let clock = Arc::new(AtomicU64::new(1_000));
    let revoked = Arc::new(AtomicBool::new(false));
    let ledger = ResultLedger::with_expired_stream_drain(1 << 20, 0);
    let mut s = holding(&graph, 5_999, &clock, &revoked, &ledger);
    assert_eq!(open(&mut s, FIVE)[0].0, SUCCESS, "RUN");
    clock.store(5_999, Ordering::Relaxed);
    assert_eq!(
        tags(&take(&mut s, true, 1)),
        vec![RECORD, SUCCESS],
        "a result was not read in its certificate's last valid millisecond"
    );
    let lists = |_: &PeerCert| false;
    let catalogue = PolicySnapshot::new();
    assert_eq!(
        ledger.sweep_with(&catalogue, 5_999, Some(&lists)),
        0,
        "a sweep released a result in its certificate's last valid millisecond"
    );
    assert_eq!(
        ledger.sweep_with(&catalogue, 6_000, Some(&lists)),
        1,
        "with no drain, the sweep kept a result its client had just read past its certificate's notAfter"
    );
    assert_eq!(ledger.held_unauthenticated(), 0, "the released result is still charged to the shared allowance");
    clock.store(6_000, Ordering::Relaxed);
    let refused = take(&mut s, true, 1);
    assert_eq!(refused[0].0, FAILURE, "a released result was pulled");
    let (code, said) = failure(&refused[0].1);
    assert_eq!(code, "Neo.ClientError.Security.TokenExpired", "{said}");
    assert!(
        said.contains("certificate") && said.contains("expired") && said.contains("released"),
        "the PULL of a released result does not say why: {said}"
    );
}
