#![allow(clippy::disallowed_methods)]
//! An administrative statement never unwraps a remote key under a store lock
//! (remediation plan NEW-1's follow-up, M26).
//!
//! A statement's keys are resolved when it starts, with no store latch held,
//! and carried with it: inside it, a key it misses is refused as pending,
//! never fetched from a key manager over a network. An administrative
//! statement runs with no session's view, and the work it does in a graph —
//! a column's backfill, rewriting every value of the property — ran with no
//! view at all, where a key missed was fetched inline: under the latches a
//! read of the store's tail holds, so a tenant's key manager that stalled
//! held every other tenant's writes, and the readers queued behind them.
//!
//! Each piece of that work now runs under a named view — a graph's
//! administration, the security catalogue's — whose keys are resolved at its
//! start and which holds remote unwraps for as long as it is installed. The
//! statement itself runs under a view of its own that reaches no row, and
//! starts there: nothing is read under it, so an unwrap at a start under it
//! waits on no latch, as one with no view at all does not. Here
//! realm 1's keys are held by a key manager that can be made to stall, and
//! that records where each unwrap was asked: at a start, the realm pinned and
//! no view installed yet, or anywhere else. Realm 1's people are in the
//! store's tail. Kate's column statements on realm 1's graph, each with its
//! keys out of the ring, ask the key manager at their start and nowhere else;
//! while it stalls one of them there, bob reads and writes realm 2 at once.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_crypto::{
    Custodian, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable,
    SystemKeyRng, WrappedKey,
};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::{AtRest, Store};

const HELLO: u8 = 0x01;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// How long bob's statements may take while realm 1's key manager stalls:
/// far more than either needs, far less than the stall.
const PROMPT: Duration = Duration::from_secs(3);

/// How long any reply may take before the test calls it a stall.
const PATIENCE: Duration = Duration::from_secs(60);

/// How long a stalled unwrap waits before it gives up: past any bound here,
/// so the stall ends only when the test ends it — or, should an assertion
/// fail first, not never.
const OUTAGE: Duration = Duration::from_secs(30);

/// Realm 1's people, each with an `ssn` kate's column encrypts.
const PEOPLE: i64 = 30;

#[derive(Default)]
struct Gate {
    stalled: bool,
    waiting: usize,
    /// Unwraps asked at a start: the realm pinned, and no view installed
    /// that reaches a row — none, or an administrative statement's own.
    at_a_start: usize,
    /// Every other unwrap, said where.
    elsewhere: Vec<String>,
}

/// Realm 1's key manager, in another process: the keystore's custodian under
/// a name of its own, saying an unwrap is a round trip, that can be made to
/// stall, and that records where each unwrap was asked.
struct Watched {
    inner: LocalCustodian,
    /// The ring it wraps for, to see whether a start has pinned the realm.
    ring: OnceLock<Weak<KeyRing>>,
    gate: Mutex<Gate>,
    moved: Condvar,
}

impl Watched {
    fn stall(&self) {
        self.gate.lock().expect("gate").stalled = true;
    }

    fn release(&self) {
        self.gate.lock().expect("gate").stalled = false;
        self.moved.notify_all();
    }

    /// Until an unwrap is waiting on the stall, for `within` at most:
    /// whether one is.
    fn wait_for_a_waiter(&self, within: Duration) -> bool {
        let until = Instant::now() + within;
        let mut g = self.gate.lock().expect("gate");
        while g.waiting == 0 && Instant::now() < until {
            g = self.moved.wait_timeout(g, Duration::from_millis(10)).expect("gate").0;
        }
        g.waiting > 0
    }

    /// The unwraps asked at a start, and where every other one was asked,
    /// since the last time this was read.
    fn asked(&self) -> (usize, Vec<String>) {
        let mut g = self.gate.lock().expect("gate");
        (std::mem::take(&mut g.at_a_start), std::mem::take(&mut g.elsewhere))
    }
}

impl Custodian for Watched {
    fn name(&self) -> &str {
        "remote:watched"
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let mut w = self.inner.wrap(id, material)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        let pinned = self
            .ring
            .get()
            .and_then(Weak::upgrade)
            .is_some_and(|ring| ring.pinned_realms().contains(&id.realm));
        let view = engram_store::current_key_view();
        let reaches_a_row = view.as_ref().is_some_and(|v| !v.reaches_no_row());
        let mut g = self.gate.lock().expect("gate");
        match (reaches_a_row, pinned) {
            (false, true) => g.at_a_start += 1,
            _ => {
                let place = match view.as_ref().map(|v| (v.primary(), v.reaches_no_row())) {
                    Some((Some(at), _)) => format!("inside the key view of {at:?}"),
                    Some((None, false)) => "inside the key view of every realm".to_string(),
                    Some((None, true)) => {
                        "inside an administrative statement's own view, its realm not pinned by a start".to_string()
                    }
                    None => "with no key view, its realm not pinned by a start".to_string(),
                };
                let thread = std::thread::current().name().unwrap_or("?").to_string();
                g.elsewhere.push(format!("{id:?}, {place}, on {thread}"));
            }
        }
        if g.stalled {
            g.waiting += 1;
            self.moved.notify_all();
            let (woken, t) = self.moved.wait_timeout_while(g, OUTAGE, |g| g.stalled).expect("gate");
            g = woken;
            g.waiting -= 1;
            if t.timed_out() && g.stalled {
                return Err(KeyError::Unavailable {
                    detail: "the key manager did not answer".into(),
                });
            }
        }
        drop(g);
        self.inner.unwrap(id, wrapped)
    }
}

/// Ends any stall when the test ends, passed or not.
struct Released(Arc<Watched>);

impl Drop for Released {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// A directory, removed when the test ends.
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A store sealed at rest, realm 1's keys held by [`Watched`] and realm 2's
/// by the keystore, served on three workers — one for each tenant's session
/// and one for administration's — with kate administering realm 1, ann
/// writing it and bob writing realm 2.
fn served(dir: &TempDir) -> (Host, Arc<KeyRing>, Arc<Watched>) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
        rng.clone(),
        KeyRingConfig::default(),
    ));
    let custodian = Arc::new(Watched {
        inner: LocalCustodian::new(vec![(1, [8; 32])], rng),
        ring: OnceLock::new(),
        gate: Mutex::new(Gate::default()),
        moved: Condvar::new(),
    });
    let _ = custodian.ring.set(Arc::downgrade(&ring));
    ring.register(Arc::clone(&custodian) as Arc<dyn Custodian>);
    ring.bind_realm(Realm(1), Arc::clone(&custodian) as Arc<dyn Custodian>);
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let mut text = String::from("[auth]\nadmin_step_up = false\n\n[[namespace]]\nrealm = 1\nnamespace = 1\n");
    for (who, realm, roles) in [
        ("kate", 1, "\"key_admin\", \"tenant_admin:1\""),
        ("ann", 1, "\"ones\""),
        ("bob", 2, "\"twos\""),
    ] {
        let phc = engram_authz::hash_password("pw", &SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let at = dir.0.join(format!("{who}.phc"));
        std::fs::write(&at, format!("{phc}\n")).expect("a verifier");
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"file:{}\"\nrealms = [{realm}]\nroles = [{roles}]\n",
            at.display().to_string().replace('\\', "/")
        ));
    }
    for (role, realm) in [("ones", 1), ("twos", 2)] {
        text.push_str(&format!("[[auth.role]]\nname = \"{role}\"\n"));
        for action in ["read", "write"] {
            text.push_str(&format!(
                "[[auth.grant]]\nrole = \"{role}\"\naction = \"{action}\"\nresource = \"realm:{realm}\"\n"
            ));
        }
    }
    let security = SecurityConfig::parse(&text).expect("the configuration parses");
    let host = Host::start(
        move || (store, Realm(2), Namespace(1)),
        ServerConfig {
            workers: 3,
            read_timeout: None,
            security: Some(Arc::new(security)),
            ..ServerConfig::default()
        },
        HostOptions::default(),
    )
    .expect("the host boots");
    (host, ring, custodian)
}

// ─── Wire ───────────────────────────────────────────────────────────────────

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

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// A HELLO naming `(realm, ns)`, or no graph at all.
fn hello(at: Option<(u32, u32)>) -> Vec<u8> {
    let mut fields = vec![("user_agent", s("admin-unwrap-test/1"))];
    if let Some((realm, ns)) = at {
        fields.push(("realm", Value::Int(realm.into())));
        fields.push(("namespace", Value::Int(ns.into())));
    }
    msg(HELLO, vec![map(&fields)])
}

/// A message's tag and its fields' values.
type Said = (u8, Vec<Value>);

/// An in-process connection's replies, one message at a time.
struct InProcess(Connection, VecDeque<Said>);

impl InProcess {
    /// A new in-process session of `who`, logged on after a HELLO naming
    /// `at`.
    fn signed_on(host: &Host, at: Option<(u32, u32)>, who: &str) -> InProcess {
        let mut c = InProcess(host.connect().expect("an in-process connection"), VecDeque::new());
        c.0.send(DRIVER_HANDSHAKE.to_vec()).expect("send");
        assert_eq!(c.0.recv_timeout(PATIENCE).expect("the version").len(), 4, "the version");
        c.send(hello(at));
        assert_eq!(c.next(PATIENCE).0, SUCCESS, "{who}'s HELLO");
        c.send(msg(
            LOGON,
            vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
        ));
        let said = c.next(PATIENCE);
        assert_eq!(said.0, SUCCESS, "{who}'s LOGON: {said:?}");
        c
    }

    fn send(&mut self, bytes: Vec<u8>) {
        self.0.send(bytes).expect("send");
    }

    /// The next message, within `within`.
    fn next(&mut self, within: Duration) -> Said {
        while self.1.is_empty() {
            let bytes = self.0.recv_timeout(within).unwrap_or_else(|e| panic!("no reply within {within:?}: {e:?}"));
            let (mut payload, mut at) = (Vec::new(), 0);
            while at + 2 <= bytes.len() {
                let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
                at += 2;
                if size == 0 {
                    if !payload.is_empty() {
                        let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                            panic!("an undecodable message");
                        };
                        self.1.push_back((tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect()));
                        payload.clear();
                    }
                    continue;
                }
                payload.extend_from_slice(&bytes[at..at + size]);
                at += size;
            }
        }
        self.1.pop_front().expect("a message")
    }

    /// Send `q` with a PULL of all it returns.
    fn start(&mut self, q: &str) {
        let mut b = msg(RUN, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
        b.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
        self.send(b);
    }

    /// The records of the statement [`InProcess::start`] sent, each answered
    /// within `within`; a failure panics.
    fn rows_within(&mut self, q: &str, within: Duration) -> Vec<Vec<Value>> {
        let said = self.next(within);
        assert_eq!(said.0, SUCCESS, "`{q}`: {said:?}");
        let mut rows = Vec::new();
        loop {
            match self.next(within) {
                (RECORD, fields) => rows.push(match fields.into_iter().next() {
                    Some(Value::List(l)) => l.to_vec(),
                    other => panic!("`{q}`: a record that is not a list: {other:?}"),
                }),
                (SUCCESS, _) => return rows,
                other => panic!("`{q}` answered {other:?}"),
            }
        }
    }

    /// What `q` returns; a failure panics.
    fn ok(&mut self, q: &str) -> Vec<Vec<Value>> {
        self.start(q);
        self.rows_within(q, PATIENCE)
    }
}

/// Kate's column statements on realm 1's graph, each with realm 1's keys out
/// of the ring, as a cache bounded by a share lets them go: each asks realm
/// 1's key manager at its start and nowhere else — never inside a key view,
/// where the store may hold a latch, and never with no view at all. While the
/// key manager stalls the one that rewrites every value of the property, at
/// its start, bob reads and writes realm 2 at once; and once it answers, the
/// statement completes, every value backfilled.
#[test]
fn an_administrative_statement_never_unwraps_a_remote_key_under_a_store_lock() {
    let dir = TempDir(std::env::temp_dir().join(format!("engram-srv-admin-unwrap-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).expect("dir");
    let (host, ring, custodian) = served(&dir);
    let _released = Released(Arc::clone(&custodian));
    let mut ann = InProcess::signed_on(&host, Some((1, 1)), "ann");
    ann.ok(&format!("UNWIND range(1, {PEOPLE}) AS i CREATE (:Person {{ssn: 'SSN-' + toString(i)}})"));
    assert!(
        host.store().tail_versions() > 0,
        "the fixture: realm 1's people are not in the store's tail, where a read of them holds its latches"
    );
    let mut kate = InProcess::signed_on(&host, None, "kate");
    let mut bob = InProcess::signed_on(&host, Some((2, 1)), "bob");
    bob.ok("UNWIND range(1, 10) AS i CREATE (:Item {k: i})");
    let _ = custodian.asked();

    ring.evict(Realm(1));
    kate.ok("CREATE COLUMN KEY pii ON GRAPH 1/1");

    // The statement that reads and rewrites every value of the property,
    // with realm 1's keys out of the ring and its key manager stalled.
    const ENCRYPT: &str = "ALTER PROPERTY ssn ON GRAPH 1/1 ENCRYPT WITH KEY pii";
    ring.evict(Realm(1));
    custodian.stall();
    kate.start(ENCRYPT);
    assert!(
        custodian.wait_for_a_waiter(PATIENCE),
        "the fixture: kate's statement never asked realm 1's key manager"
    );
    for (q, answer) in [
        ("MATCH (i:Item) RETURN count(i)", Some(10)),
        ("CREATE (:Item {k: 99})", None),
        ("MATCH (i:Item) RETURN count(i)", Some(11)),
    ] {
        let began = Instant::now();
        bob.start(q);
        let rows = bob.rows_within(q, PROMPT);
        assert!(
            began.elapsed() < PROMPT,
            "bob's `{q}` took {:?} while realm 1's key manager stalled an administrative statement",
            began.elapsed()
        );
        if let Some(n) = answer {
            assert_eq!(rows, vec![vec![Value::Int(n)]], "bob's `{q}`");
        }
    }
    custodian.release();
    let rows = kate.rows_within(ENCRYPT, PATIENCE);
    assert_eq!(
        rows.first().and_then(|r| r.get(3)),
        Some(&Value::Int(PEOPLE)),
        "every value of the property was backfilled once realm 1's key manager answered: {rows:?}"
    );

    // The rest of a column's statements, each with the keys out of the ring.
    for q in [
        "SHOW ENCRYPTED PROPERTIES ON GRAPH 1/1",
        "ALTER PROPERTY ssn ON GRAPH 1/1 AUDIT READS",
        "ROTATE COLUMN KEY pii ON GRAPH 1/1",
    ] {
        ring.evict(Realm(1));
        kate.ok(q);
    }
    let (at_a_start, elsewhere) = custodian.asked();
    assert!(
        elsewhere.is_empty(),
        "an administrative statement unwrapped a remote key other than at a start, with nothing held: {elsewhere:#?}"
    );
    assert!(at_a_start > 0, "the fixture: no statement asked realm 1's key manager at its start");
    drop((ann, kate, bob));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}
