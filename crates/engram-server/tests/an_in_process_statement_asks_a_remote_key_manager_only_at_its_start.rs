#![allow(clippy::disallowed_methods)]
//! The in-process path asks a remote key manager for a key only where a
//! statement or a commit starts, never inside one (remediation plan M26).
//!
//! An embedding's in-process connection (`host::Connection`) runs its
//! statements on the same session machine a socket's do, as `Run` (a
//! statement and the typed call that takes its result, in one turn) or as
//! bytes. Inside a statement the store may hold a latch, and a key fetched
//! there from a key manager over a network held every reader and writer of
//! the store for the round trip, or for the timeout in an outage. So here,
//! as over Bolt, the keys a statement or a commit needs are resolved when it
//! starts, before its key view is installed, and nothing inside asks the
//! key manager for one.
//!
//! The key manager below records, for every unwrap, where it was asked:
//! inside a statement's or a graph pass's key view, where none may be; at a
//! statement's or a commit's start, resolving its keys; or anywhere else —
//! a commit that made its sealer with no keys resolved asked there, inline,
//! under the store's sealer latch, and succeeded all the same.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_crypto::{
    Custodian, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable,
    SystemKeyRng, WrappedKey,
};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::{AtRest, Store};

const HELLO: u8 = 0x01;
const RUN: u8 = 0x10;
const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// What a typed call's reply is, beside the statement's.
const MARK: u8 = 0xA5;

const ROWS: i64 = 20;

/// A key manager in another process, for realm 1: the keystore's custodian
/// under a name of its own, saying an unwrap is a round trip, and counting
/// its unwraps by where they were asked — inside a statement's or a graph
/// pass's key view; at a start resolving the realm's keys, which pins the
/// realm before it unwraps what it misses, with no view installed yet; or
/// elsewhere.
struct Watching {
    inner: LocalCustodian,
    /// The ring it wraps for, to see whether a start has pinned the realm.
    ring: OnceLock<Weak<KeyRing>>,
    inside: AtomicU64,
    at_a_start: AtomicU64,
    elsewhere: AtomicU64,
}

impl Custodian for Watching {
    fn name(&self) -> &str {
        "remote:watching"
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
        // A view with a coordinate is a statement's or one graph's pass; the
        // view of every realm is compaction's, replay's or an open's.
        let pinned = || {
            self.ring
                .get()
                .and_then(Weak::upgrade)
                .is_some_and(|ring| ring.pinned_realms().contains(&id.realm))
        };
        if engram_store::current_key_view().is_some_and(|v| v.primary().is_some()) {
            self.inside.fetch_add(1, Ordering::SeqCst);
        } else if pinned() {
            self.at_a_start.fetch_add(1, Ordering::SeqCst);
        } else {
            self.elsewhere.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.unwrap(id, wrapped)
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

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn run_message(query: &str) -> Vec<u8> {
    msg(RUN, vec![Pack::Value(s(query)), map(&[]), map(&[])])
}

fn pull() -> Vec<u8> {
    msg(PULL, vec![map(&[("n", Value::Int(-1))])])
}

/// An in-process connection's replies, one message at a time: its tag, and
/// a failure's code or a record's first value.
struct InProcess(Connection, VecDeque<(u8, Option<Value>)>);

impl InProcess {
    fn send(&mut self, bytes: Vec<u8>) {
        self.0.send(bytes).expect("send");
    }

    /// The next reply's bytes, whole.
    fn reply(&mut self) -> Vec<u8> {
        self.0.recv_timeout(Duration::from_secs(60)).expect("a reply")
    }

    fn next(&mut self) -> (u8, Option<Value>) {
        while self.1.is_empty() {
            let bytes = self.reply();
            let (mut payload, mut at) = (Vec::new(), 0);
            while at + 2 <= bytes.len() {
                let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
                at += 2;
                if size == 0 {
                    if !payload.is_empty() {
                        self.1.push_back(decoded(&payload));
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
}

fn decoded(payload: &[u8]) -> (u8, Option<Value>) {
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(payload).decode() else {
        panic!("an undecodable message");
    };
    (tag, fields.into_iter().next().and_then(|f| f.into_value().ok()))
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every unwrap of the remote key manager inside a statement's or a graph
/// pass's key view: none, ever.
fn none_inside(custodian: &Watching, what: &str) {
    assert_eq!(
        custodian.inside.load(Ordering::SeqCst),
        0,
        "{what}: the remote key manager was asked for a key inside a statement"
    );
}

#[test]
fn an_in_process_statement_and_commit_ask_a_remote_key_manager_only_at_their_start() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
        rng.clone(),
        KeyRingConfig::default(),
    ));
    let custodian = Arc::new(Watching {
        inner: LocalCustodian::new(vec![(1, [8; 32])], rng),
        ring: OnceLock::new(),
        inside: AtomicU64::new(0),
        at_a_start: AtomicU64::new(0),
        elsewhere: AtomicU64::new(0),
    });
    let _ = custodian.ring.set(Arc::downgrade(&ring));
    ring.register(Arc::clone(&custodian) as Arc<dyn Custodian>);
    ring.bind_realm(Realm(1), Arc::clone(&custodian) as Arc<dyn Custodian>);
    let at_rest = AtRest::new(Arc::clone(&ring), Arc::new(|| 1));
    let store = Store::with_at_rest(Arc::clone(&at_rest));
    // Realm 1's values, sealed at rest in segment files behind a small block
    // cache: a read opens each value it takes under realm 1's key.
    let writer = Graph::new(store.clone(), Realm(1), Namespace(1));
    let q = engram_cypher::parse_statement(&format!("UNWIND range(0, {}) AS i CREATE (:Kept {{v: i}})", ROWS - 1))
        .expect("parse");
    engram_graph::run_query(&writer, &q, BTreeMap::new()).expect("create");
    drop(writer);
    let dir = Dir(std::env::temp_dir().join(format!("engram-srv-m26-in-process-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).expect("dir");
    store.into_paged(&dir.0, 64 << 10).expect("into paged");

    let served = store.clone();
    let host = Host::start(
        move || (served, Realm(1), Namespace(1)),
        ServerConfig {
            workers: 2,
            read_timeout: None,
            ..ServerConfig::default()
        },
        HostOptions::default(),
    )
    .expect("the host boots");
    let mut w = InProcess(host.connect().expect("an in-process connection"), VecDeque::new());
    w.send(DRIVER_HANDSHAKE.to_vec());
    assert_eq!(w.reply().len(), 4, "the version");
    w.send(msg(HELLO, vec![map(&[("user_agent", s("m26-in-process-test/1"))])]));
    assert_eq!(w.next().0, SUCCESS, "HELLO");
    w.send(msg(LOGON, vec![map(&[("scheme", s("none"))])]));
    assert_eq!(w.next().0, SUCCESS, "LOGON");

    // A statement run as an embedding runs one — its bytes and the typed
    // call that takes its result, in one turn — after the ring gave realm
    // 1's keys up: they are unwrapped at its start, and it reads every value.
    for round in 0..2 {
        ring.evict(Realm(1));
        let before = custodian.at_a_start.load(Ordering::SeqCst);
        let taken: Arc<Mutex<Option<usize>>> = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&taken);
        w.0.run(run_message("MATCH (n:Kept) RETURN n.v AS v ORDER BY v"), move |server| {
            *slot.lock().expect("slot") = server.take_result(None).map(|r| r.rows.len());
            vec![MARK]
        })
        .expect("run");
        assert_eq!(w.next().0, SUCCESS, "round {round}: the statement's RUN");
        assert_eq!(w.reply(), vec![MARK], "round {round}: the typed call's reply");
        assert_eq!(
            *taken.lock().expect("slot"),
            Some(ROWS as usize),
            "round {round}: every value is read"
        );
        none_inside(&custodian, "a statement run in-process");
        assert!(
            custodian.at_a_start.load(Ordering::SeqCst) > before,
            "round {round}: the keys the ring gave up were unwrapped at the statement's start"
        );
    }

    // An explicit transaction whose realm rotates before its COMMIT: the
    // generation the commit seals under is in no cache, and is unwrapped at
    // the commit's start. The ring holds a key it makes from its making (a
    // pass running meanwhile is served it), so here it gives the realm's
    // keys up after the rotation, as a full cache would.
    w.send(msg(BEGIN, vec![map(&[])]));
    assert_eq!(w.next().0, SUCCESS, "BEGIN");
    let mut create = run_message("CREATE (:Inside {v: 1})");
    create.extend(pull());
    w.send(create);
    assert_eq!(w.next().0, SUCCESS, "the transaction's RUN");
    assert_eq!(w.next().0, SUCCESS, "its PULL");
    let rotated = at_rest.rotate(Realm(1)).expect("rotate");
    ring.evict(Realm(1));
    assert!(
        !ring.resident().contains(&KeyId::new(Realm(1), rotated)),
        "the fixture: a rotation leaves its new generation unwrapped"
    );
    let before = custodian.at_a_start.load(Ordering::SeqCst);
    let elsewhere = custodian.elsewhere.load(Ordering::SeqCst);
    w.send(msg(COMMIT, vec![]));
    let (tag, why) = w.next();
    assert_eq!(tag, SUCCESS, "a COMMIT in-process after its remote realm rotated: {why:?}");
    none_inside(&custodian, "a commit in-process");
    assert_eq!(
        custodian.elsewhere.load(Ordering::SeqCst) - elsewhere,
        0,
        "the COMMIT asked for the new generation with no keys resolved at its start: inline, under the store's sealer latch"
    );
    assert!(
        custodian.at_a_start.load(Ordering::SeqCst) > before,
        "the new generation was unwrapped at the commit's start"
    );
    let mut read = run_message("MATCH (n:Inside) RETURN n.v AS v");
    read.extend(pull());
    w.send(read);
    assert_eq!(w.next().0, SUCCESS, "RUN");
    assert_eq!(w.next(), (RECORD, Some(Value::List(Arc::new(vec![Value::Int(1)])))), "what the transaction wrote");
    assert_eq!(w.next().0, SUCCESS, "PULL");
    none_inside(&custodian, "the read after the commit");
    drop(w);
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}
