#![allow(clippy::disallowed_methods)]
//! Results a client has not pulled count against its principal, and are
//! released when the session lets them go (remediation plan M40, named in the
//! security milestone plan's §9.1).
//!
//! A statement's whole result is built before RUN is answered and stays in
//! its session until the last record is pulled. A principal that runs
//! statements and pulls nothing parked that memory for as long as its
//! connections lived, on every connection it may hold. Each open result is
//! held against its principal now, by size, and a principal past its
//! allowance is refused its next one by name — while another principal is
//! not — and the hold goes at LOGOFF, at disconnect, when the stream ends,
//! and, without the client's help, when its sessions are revoked. It shrinks
//! before then, as the client reads: what a PULL sends goes once its reply is
//! written, and what a DISCARD drops at once.
//!
//! The ledger is one lock every principal's RUN takes, so nothing is freed
//! under it: a result going — at RESET, at disconnect, in the watchdog's
//! sweep — must not make another principal's statement wait for the length
//! of its deallocation.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_audit::AuditEvent;
use engram_authz::{
    Action, ChainAuthenticator, Effect, Grant, LocalAccount, LocalAuthenticator, Lockout, LoginThrottle,
    PolicySnapshot, Principal, Resource, ThrottleConfig, hash_password,
};
use engram_bolt::{
    AuditRefused, AuditSink, AuditTicket, BookmarkKey, BoltServer, CertificateRevoked, Decoder, GraphResolver, Pack,
    PeerCert, ResolveError, ResultHold, ResultLedger, RevocationListsServed, SessionSecurity, result_bytes,
};
use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Every event recorded, in order.
#[derive(Default)]
struct Recorded(Mutex<Vec<AuditEvent>>);

impl AuditSink for Recorded {
    fn record(&self, _: u64, _: Realm, _: Option<&Principal>, e: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        self.0.lock().expect("lock").push(e);
        Ok(None)
    }
}

/// The clock every session reads: it does not move.
const NOW_MS: u64 = 1_000_000;

/// A result of a few tens of kilobytes.
const QUERY: &str = "UNWIND range(1, 400) AS i RETURN i, 'a row with some text in it' AS s";
/// Ten times the result above: more than the whole allowance.
const TOO_LARGE: &str = "UNWIND range(1, 4000) AS i RETURN i, 'a row with some text in it' AS s";

const HELD: &str = "Neo.TransientError.General.MemoryPoolOutOfMemoryError";
const TOO_LARGE_CODE: &str = "Neo.ClientError.Statement.ExecutionFailed";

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

/// The failure code `bytes` answered with, or `None` for a success.
fn code(bytes: &[u8]) -> Option<String> {
    match replies(bytes).first() {
        Some((0x7F, m)) => match m.get("code") {
            Some(Value::Str(c)) => Some(c.clone()),
            other => panic!("a failure with no code: {other:?}"),
        },
        Some((0x70, _)) => None,
        other => panic!("answered {other:?}"),
    }
}

/// RUN `q` without pulling: its failure code, or `None` when its result is
/// open. A failed session is RESET, as a driver does.
fn run(s: &mut BoltServer, q: &str) -> Option<String> {
    let failed = code(&s.feed(&msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])])).expect("run"));
    if failed.is_some() {
        reset(s);
    }
    failed
}

fn reset(s: &mut BoltServer) {
    assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset")).last().map(|r| r.0), Some(0x70));
}

/// PULL everything: the records, or the failure code.
fn pull_all(s: &mut BoltServer) -> Result<usize, String> {
    let r = replies(&s.feed(&msg(0x3F, vec![map(&[("n", Value::Int(-1))])])).expect("pull"));
    match r.last() {
        Some((0x70, _)) => Ok(r.iter().filter(|(t, _)| *t == 0x71).count()),
        Some((0x7F, m)) => Err(match m.get("code") {
            Some(Value::Str(c)) => c.clone(),
            other => panic!("a failure with no code: {other:?}"),
        }),
        other => panic!("PULL was answered {other:?}"),
    }
}

struct Fixture {
    graph: Arc<Graph>,
    security: Arc<SessionSecurity>,
    ledger: Arc<ResultLedger>,
    /// What one `QUERY` result is held at.
    one: usize,
}

fn fixture() -> Fixture {
    fixture_allowing(|one| one * 3 / 2)
}

/// A fixture whose ledger allows each principal `allowance(one)` bytes,
/// `one` being what a `QUERY` result is held at.
fn fixture_allowing(allowance: impl FnOnce(usize) -> usize) -> Fixture {
    fixture_with(allowance, None)
}

/// [`fixture_allowing`], its sessions' connections' client certificates
/// asked of `certificate_revoked`, as the revocation lists the server serves
/// now.
fn fixture_with(allowance: impl FnOnce(usize) -> usize, certificate_revoked: Option<CertificateRevoked>) -> Fixture {
    let rng = DeterministicKeyRng::from_seed(40);
    let account = |subject: &str| LocalAccount {
        subject: subject.into(),
        verifier: hash_password("pw", &rng, (64, 1, 1)).expect("hash"),
        realms: [Realm(1)].into_iter().collect(),
        roles: ["member".to_string()].into_iter().collect(),
        disabled: false,
    };
    let local = LocalAuthenticator::with_kdf(vec![account("alice"), account("bob")], Lockout::default(), &rng, (64, 1, 1));
    let mut snap = PolicySnapshot::new();
    snap.declare_role("member", None).expect("role");
    for action in [Action::Read, Action::Write] {
        snap.grant(Grant::new("member", Effect::Allow, action, Resource::Realm(Realm(1))).expect("g"))
            .expect("grant");
    }
    let snap = Arc::new(snap);
    let dek = Dek::generate(
        KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)),
        &rng,
    )
    .expect("key");
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(ChainAuthenticator::new().with(Arc::new(local))),
        policy: Arc::new(move || Arc::clone(&snap)),
        clock: Arc::new(|| NOW_MS),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::new(Recorded::default()) as Arc<dyn AuditSink>,
        bookmarks: Arc::new(BookmarkKey::new(&dek)),
        max_token_lifetime_ms: None,
        default_namespace: Namespace(1),
        admin: None,
        admin_step_up: true,
        prepare: None,
        keys_unavailable: None,
        limits: None,
        certificate_revoked,
    });
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    // What the session's result will hold: the same statement on the same
    // graph builds the same rows.
    let one = result_bytes(&run_stmt(&graph, &parse_any(QUERY).expect("parse"), BTreeMap::new()).expect("query"));
    assert!(one > 10_000, "the result holds something worth counting: {one} bytes");
    // Room for one result, not two, as `fixture` asks.
    let ledger = ResultLedger::new(allowance(one));
    Fixture {
        graph,
        security,
        ledger,
        one,
    }
}

/// A session of `who`, logged on.
fn session(f: &Fixture, who: &str) -> BoltServer {
    session_presenting(f, who, None, None)
}

/// [`session`], on a connection that presented `peer`, which asks the
/// revocation lists of it once for each configuration `served` names.
fn session_presenting(f: &Fixture, who: &str, peer: Option<PeerCert>, served: Option<RevocationListsServed>) -> BoltServer {
    let g = Arc::clone(&f.graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
        if (r, n) == (Realm(1), Namespace(1)) { Ok(Arc::clone(&g)) } else { Err(ResolveError::NotServed) }
    });
    let mut s = BoltServer::routed(resolver, Arc::clone(&f.graph));
    s.set_security(Arc::clone(&f.security));
    s.set_result_ledger(Arc::clone(&f.ledger));
    s.set_peer_addr("10.0.0.40".into());
    s.set_peer_identity(peer);
    if let Some(served) = served {
        s.set_revocation_lists_served(served);
    }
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
    assert_eq!(replies(&s.feed(&logon).expect("logon"))[0].0, 0x70, "{who} logs on");
    s
}

fn held(f: &Fixture, who: &str) -> usize {
    f.ledger.held_by("local", who)
}

#[test]
fn unpulled_results_count_against_their_principal_and_are_released_at_logoff() {
    let f = fixture();
    let (mut first, mut second, mut bob) = (session(&f, "alice"), session(&f, "alice"), session(&f, "bob"));

    // Alice runs a statement on one connection and pulls nothing.
    assert_eq!(run(&mut first, QUERY), None);
    assert_eq!(
        held(&f, "alice"),
        f.one,
        "a result alice has not pulled is not counted against her: a principal could park results \
         without bound"
    );
    // On her second connection the next one does not fit beside it.
    assert_eq!(
        run(&mut second, QUERY).as_deref(),
        Some(HELD),
        "a second result past alice's allowance was kept for her"
    );
    assert_eq!(held(&f, "alice"), f.one, "the refused result holds nothing");
    // Bob is another principal: alice's results are not his to wait on.
    assert_eq!(run(&mut bob, QUERY), None, "bob was refused for what alice holds");
    assert_eq!(held(&f, "bob"), f.one);

    // LOGOFF lets alice's result go, and her other connection's next fits.
    assert_eq!(replies(&first.feed(&msg(0x6B, vec![])).expect("logoff"))[0].0, 0x70);
    assert_eq!(held(&f, "alice"), 0, "LOGOFF left alice's unpulled result held against her");
    assert_eq!(run(&mut second, QUERY), None);
    assert_eq!(held(&f, "alice"), f.one);
    // Pulled to its end, a stream holds nothing.
    assert_eq!(pull_all(&mut second), Ok(400));
    assert_eq!(held(&f, "alice"), 0, "a stream pulled to its end is still held");

    // A result larger than the whole allowance is refused as such.
    assert_eq!(run(&mut second, TOO_LARGE).as_deref(), Some(TOO_LARGE_CODE));
    assert_eq!(held(&f, "alice"), 0);
    // RESET lets a result go too.
    assert_eq!(run(&mut second, QUERY), None);
    reset(&mut second);
    assert_eq!(held(&f, "alice"), 0, "RESET left alice's unpulled result held against her");
    assert_eq!(f.ledger.open(), 1, "only bob's result is still open");
}

#[test]
fn unpulled_results_are_released_at_disconnect_and_when_their_sessions_are_revoked() {
    let f = fixture();
    let mut gone = session(&f, "alice");
    assert_eq!(run(&mut gone, QUERY), None);
    assert_eq!(held(&f, "alice"), f.one);
    drop(gone);
    assert_eq!(held(&f, "alice"), 0, "a session that went left its unpulled result held");

    // Revoked while it holds a result it never pulls: the watchdog's sweep
    // releases it, with nothing from the client.
    let mut parked = session(&f, "alice");
    let mut bob = session(&f, "bob");
    assert_eq!(run(&mut parked, QUERY), None);
    assert_eq!(run(&mut bob, QUERY), None);
    let mut revoked = (*f.security.policy.snapshot()).clone();
    revoked.revoke_sessions("local", "alice", NOW_MS);
    assert_eq!(f.ledger.sweep(&PolicySnapshot::new(), NOW_MS), 0, "a sweep releases nothing of a standing session");
    assert_eq!(f.ledger.sweep(&revoked, NOW_MS), 1, "the sweep released alice's result alone");
    assert_eq!(held(&f, "alice"), 0, "a revoked session's unpulled result is still held");
    assert_eq!(held(&f, "bob"), f.one, "bob's result went with alice's");
    // Its client is told why at its next PULL.
    assert_eq!(pull_all(&mut parked), Err("Neo.ClientError.Security.Unauthorized".to_string()));
    assert_eq!(pull_all(&mut bob), Ok(400));
}

#[test]
fn a_writing_statement_whose_result_is_refused_writes_nothing() {
    let f = fixture();
    let mut s = session(&f, "alice");
    // Its result is charged before its commit: refused, its writes are not
    // published, so the failure its client sees is the whole truth and a
    // driver's retry does not write them twice.
    let write = "UNWIND range(1, 4000) AS i CREATE (:W {i: i}) RETURN i, 'a row with some text in it' AS s";
    assert_eq!(run(&mut s, write).as_deref(), Some(TOO_LARGE_CODE));
    let count = parse_any("MATCH (w:W) RETURN count(w) AS n").expect("parse");
    let n = run_stmt(&f.graph, &count, BTreeMap::new()).expect("count").rows;
    assert_eq!(n, vec![vec![Value::Int(0)]], "a statement refused for its result published its writes");
    assert_eq!(held(&f, "alice"), 0);
}

#[test]
fn a_result_pulled_to_its_end_stays_charged_until_its_reply_is_written() {
    let f = fixture();
    // A session whose replies are written after `feed` returns them, as a
    // socket's are by its connection's writer.
    let mut s = session(&f, "alice");
    s.set_results_held_until_written(true);
    assert_eq!(run(&mut s, QUERY), None);
    assert_eq!(pull_all(&mut s), Ok(400));
    assert_eq!(
        held(&f, "alice"),
        f.one,
        "pulled and not yet written, a result is charged to nobody: its records wait with the \
         connection's writer for as long as its client does not read"
    );
    assert_eq!(f.ledger.open(), 1);
    // The next does not fit beside the bytes still to be written, on this
    // connection or another of hers.
    assert_eq!(run(&mut s, QUERY).as_deref(), Some(HELD));
    let mut other = session(&f, "alice");
    assert_eq!(run(&mut other, QUERY).as_deref(), Some(HELD));
    // Nor is it the sweep's to release: its rows have gone, and the bytes
    // are the writer's.
    let mut revoked = (*f.security.policy.snapshot()).clone();
    revoked.revoke_sessions("local", "alice", NOW_MS);
    assert_eq!(f.ledger.sweep(&revoked, NOW_MS), 0);
    assert_eq!(held(&f, "alice"), f.one);
    // The adapter takes the hold with the reply, and gives it back by
    // dropping it once the reply is written.
    let unwritten = s.take_unwritten_results();
    assert_eq!(unwritten.len(), 1);
    assert!(s.take_unwritten_results().is_empty(), "a hold is handed over once");
    assert_eq!(held(&f, "alice"), f.one);
    drop(unwritten);
    assert_eq!(held(&f, "alice"), 0, "written, the result is still charged");
    assert_eq!(run(&mut other, QUERY), None);
    reset(&mut other);

    // A DISCARD encodes nothing: its hold goes with its stream.
    assert_eq!(run(&mut s, QUERY), None);
    assert_eq!(replies(&s.feed(&msg(0x2F, vec![map(&[("n", Value::Int(-1))])])).expect("discard"))[0].0, 0x70);
    assert_eq!(held(&f, "alice"), 0, "a discarded result is still charged");
    assert!(s.take_unwritten_results().is_empty());
    // A hold not yet taken goes with its session.
    assert_eq!(run(&mut s, QUERY), None);
    assert_eq!(pull_all(&mut s), Ok(400));
    assert_eq!(held(&f, "alice"), f.one);
    drop(s);
    assert_eq!(held(&f, "alice"), 0, "a session that went left its unwritten result charged");

    // A session whose caller has each reply as it is produced — the default —
    // holds nothing past its stream's end.
    let mut direct = session(&f, "alice");
    assert_eq!(run(&mut direct, QUERY), None);
    assert_eq!(pull_all(&mut direct), Ok(400));
    assert_eq!(held(&f, "alice"), 0);
    assert!(direct.take_unwritten_results().is_empty());
}

/// PULL `n` records of the open stream: how many came.
fn pull_some(s: &mut BoltServer, n: i64) -> usize {
    let r = replies(&s.feed(&msg(0x3F, vec![map(&[("n", Value::Int(n))])])).expect("pull"));
    assert_eq!(r.last().map(|x| x.0), Some(0x70), "the PULL succeeds");
    r.iter().filter(|(t, _)| *t == 0x71).count()
}

/// The holds the adapter takes with the replies fed so far, and what they
/// stand for together.
fn sent(s: &mut BoltServer) -> (Vec<ResultHold>, usize) {
    let holds = s.take_unwritten_results();
    let bytes = holds.iter().map(ResultHold::bytes).sum();
    (holds, bytes)
}

#[test]
fn a_stream_that_sent_records_keeps_its_charge_until_they_are_written_however_it_ends() {
    let f = fixture();
    let mut s = session(&f, "alice");
    s.set_results_held_until_written(true);

    // All but one record pulled, then RESET: the stream is gone, and its
    // records are bytes the connection's writer has still to write. The
    // record it never sent goes with its rows.
    assert_eq!(run(&mut s, QUERY), None);
    assert_eq!(pull_some(&mut s, 399), 399);
    assert_eq!(held(&f, "alice"), f.one, "records a PULL sent were given back before their reply was written");
    let (riding, sending) = sent(&mut s);
    assert_eq!(riding.len(), 1, "the records a PULL sent go to the adapter with its reply");
    assert!(sending > f.one / 2, "399 records of 400 are charged at {sending} of {} bytes", f.one);
    reset(&mut s);
    assert_eq!(
        held(&f, "alice"),
        sending,
        "a RESET gave back the charge of records that still wait to be written: RUN, PULL all but one, \
         RESET — repeated by a client that never reads — parks every result with the writer"
    );
    assert_eq!(run(&mut s, QUERY).as_deref(), Some(HELD), "the next result fits beside unwritten records");
    assert!(s.take_unwritten_results().is_empty(), "a RESET handed over the charge of records never sent");
    drop(riding);
    assert_eq!(held(&f, "alice"), 0);

    // LOGOFF, likewise.
    assert_eq!(run(&mut s, QUERY), None);
    assert_eq!(pull_some(&mut s, 1), 1);
    let (riding, sending) = sent(&mut s);
    assert!(sending > 0, "a record sent is charged at nothing");
    assert_eq!(replies(&s.feed(&msg(0x6B, vec![])).expect("logoff"))[0].0, 0x70);
    assert_eq!(held(&f, "alice"), sending, "a LOGOFF gave back the charge of records still to be written");
    drop(riding);
    assert_eq!(held(&f, "alice"), 0);

    // A stream that sent nothing — discarded in part, never pulled — goes
    // with its RESET, as it always did: nothing of it waits to be written.
    let mut s = session(&f, "alice");
    s.set_results_held_until_written(true);
    assert_eq!(run(&mut s, QUERY), None);
    assert_eq!(replies(&s.feed(&msg(0x2F, vec![map(&[("n", Value::Int(100))])])).expect("discard"))[0].0, 0x70);
    reset(&mut s);
    assert_eq!(held(&f, "alice"), 0, "a result no record of which was sent is still charged after its RESET");
    assert!(s.take_unwritten_results().is_empty());

    // The sweep frees the rows of a revoked session's stream and leaves
    // the charge of the records it had sent to the writer.
    assert_eq!(run(&mut s, QUERY), None);
    assert_eq!(pull_some(&mut s, 399), 399);
    let (riding, sending) = sent(&mut s);
    let mut revoked = (*f.security.policy.snapshot()).clone();
    revoked.revoke_sessions("local", "alice", NOW_MS);
    assert_eq!(f.ledger.sweep(&revoked, NOW_MS), 1, "the sweep released the stream's rows");
    assert_eq!(f.ledger.sweep(&revoked, NOW_MS), 0, "and once only");
    assert_eq!(held(&f, "alice"), sending, "the sweep gave back the charge of records still to be written");
    assert_eq!(pull_all(&mut s), Err("Neo.ClientError.Security.Unauthorized".to_string()));
    assert_eq!(held(&f, "alice"), sending);
    assert!(s.take_unwritten_results().is_empty(), "the released stream handed over the charge of rows freed");
    drop(riding);
    assert_eq!(held(&f, "alice"), 0);

    // The connection going: the adapter ends the streams first, and takes
    // what records were sent of.
    let mut s = session(&f, "bob");
    s.set_results_held_until_written(true);
    assert_eq!(run(&mut s, QUERY), None);
    assert_eq!(pull_some(&mut s, 399), 399);
    s.end_streams();
    let (riding, sending) = sent(&mut s);
    assert!(sending > f.one / 2, "399 records of 400 are charged at {sending} of {} bytes", f.one);
    drop(s);
    assert_eq!(held(&f, "bob"), sending, "the session went, and its records are the writer's still");
    drop(riding);
    assert_eq!(held(&f, "bob"), 0);
}

/// A result of a few hundred thousand rows, each with a string of its own:
/// freeing it is hundreds of thousands of deallocations.
const LARGE: &str = "UNWIND range(1, 400000) AS i RETURN i, 'a row with some text in it ' + toString(i) AS s";

/// Run `free` on this thread while another asks the ledger how many
/// results are open, over and over: how long `free` took, and the longest
/// the other thread waited for one answer meanwhile. The ledger keeps each
/// principal's results in one of its shards, and that question takes every
/// shard's lock in turn, so it waits on whichever shard a free holds — a
/// question about bob alone would ask only bob's shard, which is not
/// alice's, and would not wait however long alice's result held hers.
fn ledger_wait_while(ledger: &Arc<ResultLedger>, free: impl FnOnce()) -> (Duration, Duration) {
    let (stop, asking) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let prober = {
        let (ledger, stop, asking) = (Arc::clone(ledger), Arc::clone(&stop), Arc::clone(&asking));
        std::thread::spawn(move || {
            let mut longest = Duration::ZERO;
            while !stop.load(Ordering::Acquire) {
                let t = Instant::now();
                let _ = ledger.open();
                longest = longest.max(t.elapsed());
                asking.store(true, Ordering::Release);
            }
            longest
        })
    };
    while !asking.load(Ordering::Acquire) {
        std::thread::yield_now();
    }
    let t = Instant::now();
    free();
    let took = t.elapsed();
    stop.store(true, Ordering::Release);
    (took, prober.join().expect("the prober"))
}

fn assert_the_ledger_was_not_held(what: &str, (took, waited): (Duration, Duration)) {
    assert!(
        took >= Duration::from_millis(10),
        "{what} took {took:?}: the result is too small to tell whether the ledger was held while it was freed"
    );
    assert!(
        waited < took / 2,
        "{what} took {took:?}, and another thread waited {waited:?} of it for the ledger: the result was \
         freed under its shard's lock, which the RUN of every principal kept in that shard takes"
    );
}

#[test]
fn freeing_one_principals_result_does_not_hold_the_ledger_against_another() {
    // No allowance: nothing is refused, and every result is still held.
    let f = fixture_allowing(|_| 0);

    // RESET drops the stream, and with it the result's last reference.
    let mut s = session(&f, "alice");
    assert_eq!(run(&mut s, LARGE), None);
    assert!(held(&f, "alice") > 10 << 20, "the large result is held: {} bytes", held(&f, "alice"));
    let reset_frees = ledger_wait_while(&f.ledger, || reset(&mut s));
    assert_eq!(held(&f, "alice"), 0);
    assert_the_ledger_was_not_held("a RESET of a large unpulled result", reset_frees);

    // So does the session going.
    assert_eq!(run(&mut s, LARGE), None);
    let disconnect_frees = ledger_wait_while(&f.ledger, || drop(s));
    assert_eq!(held(&f, "alice"), 0);
    assert_the_ledger_was_not_held("a disconnect with a large unpulled result", disconnect_frees);

    // And the watchdog's sweep, releasing a revoked session's result.
    let mut parked = session(&f, "alice");
    assert_eq!(run(&mut parked, LARGE), None);
    let mut revoked = (*f.security.policy.snapshot()).clone();
    revoked.revoke_sessions("local", "alice", NOW_MS);
    let sweep_frees = ledger_wait_while(&f.ledger, || {
        assert_eq!(f.ledger.sweep(&revoked, NOW_MS), 1, "the sweep released alice's result");
    });
    assert_eq!(held(&f, "alice"), 0);
    assert_the_ledger_was_not_held("the sweep of a revoked session's large result", sweep_frees);
    assert_eq!(pull_all(&mut parked), Err("Neo.ClientError.Security.Unauthorized".to_string()));
}

/// DISCARD `n` records of the open stream, leaving more to come.
fn discard_some(s: &mut BoltServer, n: i64) {
    let r = replies(&s.feed(&msg(0x2F, vec![map(&[("n", Value::Int(n))])])).expect("discard"));
    assert_eq!(r.last().map(|x| (x.0, x.1.get("has_more").cloned())), Some((0x70, Some(Value::Bool(true)))));
}

#[test]
fn a_partly_pulled_result_gives_back_its_records_once_they_are_written() {
    let f = fixture();
    let mut other = session(&f, "alice");

    // A caller that has each reply as it is produced, as an in-process one
    // does: what a PULL sends is the caller's at once, and its rows are freed.
    let mut direct = session(&f, "alice");
    assert_eq!(run(&mut direct, QUERY), None);
    assert_eq!(pull_some(&mut direct, 300), 300);
    let left = held(&f, "alice");
    assert_eq!(
        run(&mut other, QUERY),
        None,
        "a result three quarters read still held the whole of its charge ({left} of {} bytes): a client paging \
         through a result holds its principal's allowance until the last page",
        f.one
    );
    reset(&mut other);
    assert_eq!(held(&f, "alice"), left);
    // A DISCARD gives back what it drops.
    discard_some(&mut direct, 50);
    assert!(held(&f, "alice") < left, "records discarded are still charged");
    assert_eq!(pull_all(&mut direct), Ok(50));
    assert_eq!(held(&f, "alice"), 0);

    // Replies written later than they are produced, as a socket's are: the
    // records a PULL sends stay charged, riding with its reply, until it has
    // been written.
    let mut s = session(&f, "alice");
    s.set_results_held_until_written(true);
    assert_eq!(run(&mut s, QUERY), None);
    assert_eq!(pull_some(&mut s, 300), 300);
    assert_eq!(held(&f, "alice"), f.one, "records a PULL sent were given back before their reply was written");
    let sent = s.take_unwritten_results();
    assert_eq!(sent.len(), 1, "the records a PULL sent do not ride with its reply");
    assert_eq!(run(&mut other, QUERY).as_deref(), Some(HELD), "the next result fits beside unwritten records");
    drop(sent);
    assert_eq!(held(&f, "alice"), left, "written, the records a PULL sent are still charged");
    assert_eq!(run(&mut other, QUERY), None);
    reset(&mut other);
    // What it never sent goes with its rows, at RESET.
    reset(&mut s);
    assert_eq!(held(&f, "alice"), 0, "a RESET left the charge of records never sent");
    assert!(s.take_unwritten_results().is_empty());
}

/// A session of a server that authenticates nobody, holding its results in
/// `ledger`, its replies written later than they are produced, as a
/// socket's are.
fn unauthenticated(ledger: &Arc<ResultLedger>) -> BoltServer {
    let mut s = BoltServer::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    s.set_result_ledger(Arc::clone(ledger));
    s.set_results_held_until_written(true);
    s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    assert_eq!(replies(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello"))[0].0, 0x70);
    let logon = msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]);
    assert_eq!(replies(&s.feed(&logon).expect("logon"))[0].0, 0x70);
    s
}

#[test]
fn with_no_bound_a_result_of_a_session_that_authenticates_nobody_is_held_nowhere() {
    // Under a bound, such a session's results are held together, and what
    // its PULLs send rides with their replies until they are written.
    let bounded = ResultLedger::new(1 << 20);
    let mut s = unauthenticated(&bounded);
    assert_eq!(run(&mut s, QUERY), None);
    assert!(bounded.held_unauthenticated() > 0, "a bounded result of a session that authenticates nobody was not held");
    assert_eq!(pull_some(&mut s, 100), 100);
    assert_eq!(pull_all(&mut s), Ok(300));
    let riding = s.take_unwritten_results();
    assert_eq!(riding.len(), 2, "a PULL leaving records to come, and the last, each hand the writer a hold");
    drop(riding);
    assert_eq!(bounded.held_unauthenticated(), 0);

    // With no bound there is nothing to weigh the result against, and
    // nothing ends such a session's streams but the session: the result is
    // held nowhere, so no PULL of it sizes the rows it frees or hands the
    // writer a hold to carry.
    let unbounded = ResultLedger::new(0);
    let mut s = unauthenticated(&unbounded);
    assert_eq!(run(&mut s, QUERY), None);
    assert_eq!(pull_some(&mut s, 100), 100);
    assert_eq!(pull_all(&mut s), Ok(300));
    let riding = s.take_unwritten_results();
    assert!(
        riding.is_empty(),
        "with no bound, {} hold(s) of a result of a session that authenticates nobody rode with its replies: \
         the bound turned off still sized the result and the rows each PULL freed, and the writer took a lock \
         for each to carry a hold that stands for nothing",
        riding.len()
    );
    assert_eq!(unbounded.held_unauthenticated(), 0);
}

#[test]
fn a_result_paged_through_and_never_read_keeps_one_place_in_the_ledger() {
    // A PULL is held to no rate, and a client that pages through a result a
    // record at a time and reads nothing leaves every page's charge riding
    // with its writer. The ledger is the one lock every principal's RUN
    // takes and the watchdog's sweep walks: it must not grow by a PULL.
    let f = fixture();
    let mut s = session(&f, "alice");
    s.set_results_held_until_written(true);
    assert_eq!(run(&mut s, QUERY), None);
    let mut riding = Vec::new();
    for _ in 0..399 {
        assert_eq!(pull_some(&mut s, 1), 1);
        riding.extend(s.take_unwritten_results());
    }
    assert_eq!(riding.len(), 399, "each page's records ride with its reply");
    assert_eq!(held(&f, "alice"), f.one, "pages not yet written were given back");
    assert_eq!(
        f.ledger.open(),
        1,
        "one result paged through a record at a time holds {} places in the ledger: a client pipelining \
         PULL {{n: 1}} and never reading grows the lock every principal's RUN takes, and the sweep walks, \
         by a PULL",
        f.ledger.open()
    );

    // The stream ends with its pages unwritten: what it never sent goes,
    // and its one place stays until the last page is written.
    reset(&mut s);
    let pages: usize = riding.iter().map(ResultHold::bytes).sum();
    assert_eq!(held(&f, "alice"), pages, "a RESET gave back pages still to be written");
    let last = riding.pop().expect("a page");
    drop(riding);
    assert_eq!(held(&f, "alice"), last.bytes());
    assert_eq!(f.ledger.open(), 1, "a result with a page still to be written left the ledger");
    drop(last);
    assert_eq!(held(&f, "alice"), 0);
    assert_eq!(f.ledger.open(), 0, "a result whose every page is written still has its place in the ledger");
}

/// A client certificate the transport verified, with no notAfter.
fn certificate() -> PeerCert {
    PeerCert {
        subject_dn: "CN=worker".into(),
        san_uris: vec!["spiffe://engram.test/worker".into()],
        spki_sha256: [7; 32],
        root_spki_sha256: Some([9; 32]),
        administrative: false,
        not_after_ms: None,
        chain_serials: Vec::new(),
    }
}

/// The code and message of the failure a PULL (`0x3F`) or a DISCARD
/// (`0x2F`) of every record left was answered with.
fn refused(s: &mut BoltServer, tag: u8) -> (String, String) {
    let answered = replies(&s.feed(&msg(tag, vec![map(&[("n", Value::Int(-1))])])).expect("answered"));
    let Some((0x7F, meta)) = answered.first() else {
        let tags: Vec<u8> = answered.iter().map(|r| r.0).collect();
        panic!("answered with the tags {tags:02X?}, not refused");
    };
    let text = |k: &str| match meta.get(k) {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    (text("code"), text("message"))
}

/// A PULL or a DISCARD of a result an authenticated session holds is
/// refused once the revocation lists the server serves name its
/// connection's client certificate (the owner's decision of 2026-10-17, item
/// 62), by a refusal that says so: asked at the PULL or the DISCARD itself,
/// not left to the watchdog's next sweep a tenth of a second on. What the
/// session held goes with the refusal.
#[test]
fn a_pull_or_discard_of_an_authenticated_session_is_refused_once_the_served_lists_revoke_its_certificate() {
    let revoked = Arc::new(AtomicBool::new(false));
    let lists = Arc::clone(&revoked);
    let f = fixture_with(|one| one * 3 / 2, Some(Arc::new(move |_: &PeerCert| lists.load(Ordering::Relaxed))));
    let mut pulling = session_presenting(&f, "alice", Some(certificate()), None);
    let mut discarding = session_presenting(&f, "bob", Some(certificate()), None);
    assert_eq!(run(&mut pulling, QUERY), None);
    assert_eq!(run(&mut discarding, QUERY), None);
    assert_eq!(pull_some(&mut pulling, 1), 1, "a PULL while the certificate stands");
    assert_eq!(held(&f, "bob"), f.one);
    revoked.store(true, Ordering::Relaxed);
    for (s, tag, what) in [(&mut pulling, 0x3F, "PULL"), (&mut discarding, 0x2F, "DISCARD")] {
        let (code, said) = refused(s, tag);
        assert_eq!(code, "Neo.ClientError.Security.Unauthorized", "{what}: {said}");
        assert!(said.contains("certificate") && said.contains("revoked"), "{what}: the refusal does not say why: {said}");
    }
    assert_eq!((held(&f, "alice"), held(&f, "bob")), (0, 0), "the refused sessions' results are still held");
}

/// A session asks the revocation lists of its connection's client
/// certificate once for each TLS configuration the server serves: what they
/// say of it changes only when they do. Neither its PULLs and DISCARDs nor
/// its statements ask again until a reload has changed what is served, and
/// the first check after one does: refused, once the reloaded lists name
/// the certificate, and the statement after it is refused on that answer.
#[test]
fn a_session_asks_the_lists_of_its_certificate_again_only_once_a_reload_has_changed_them() {
    let (revoked, asked, served) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicU64::new(1)));
    let (lists, asking) = (Arc::clone(&revoked), Arc::clone(&asked));
    let f = fixture_with(
        |one| one * 3 / 2,
        Some(Arc::new(move |_: &PeerCert| {
            asking.fetch_add(1, Ordering::Relaxed);
            lists.load(Ordering::Relaxed)
        })),
    );
    let serving = Arc::clone(&served);
    let mut s = session_presenting(&f, "alice", Some(certificate()), Some(Arc::new(move || serving.load(Ordering::Relaxed))));
    assert_eq!(run(&mut s, "RETURN 1"), None);
    assert_eq!(pull_all(&mut s), Ok(1));
    assert_eq!(run(&mut s, QUERY), None);
    for _ in 0..3 {
        assert_eq!(pull_some(&mut s, 1), 1);
    }
    discard_some(&mut s, 1);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the lists were asked of the certificate again while the configuration serving was unchanged"
    );
    // A reload, whose lists name the certificate.
    revoked.store(true, Ordering::Relaxed);
    served.store(2, Ordering::Relaxed);
    let (code, said) = refused(&mut s, 0x3F);
    assert_eq!(code, "Neo.ClientError.Security.Unauthorized", "{said}");
    assert!(said.contains("certificate") && said.contains("revoked"), "the refusal does not say why: {said}");
    assert_eq!(asked.load(Ordering::Relaxed), 2, "the lists were not asked again after a reload");
    assert_eq!(held(&f, "alice"), 0, "the refused session's result is still held");
    reset(&mut s);
    assert_eq!(
        run(&mut s, "RETURN 1").as_deref(),
        Some("Neo.ClientError.Security.Unauthorized"),
        "a statement ran on a connection whose certificate the lists serving now revoke"
    );
    assert_eq!(asked.load(Ordering::Relaxed), 2, "the lists were asked again with nothing reloaded");
}
