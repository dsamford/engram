#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A key a statement misses is never fetched from a remote custodian under a
//! store latch (remediation plan M26).
//!
//! A key manager such as OpenBao answers over a network, and in an outage it
//! answers only when its timeout runs out. A span read over a tail that holds
//! rows takes every tail shard's read latch and holds them across the merge,
//! which opens each value it takes. So a value whose key had left the ring,
//! opened there, put a network round trip inside those latches: every writer
//! of the store waited for it, and every reader queued behind a waiting
//! writer did too — whichever tenant they were.
//!
//! Keys are resolved when a statement starts instead, with no latch held, and
//! carried with it. A key missed inside a statement is refused there as
//! pending, at once: the statement fails, transiently, and the custodian is
//! asked again only at the next statement's start. A pass over every realm —
//! a replica's batch among them, which applies while the replica serves —
//! resolves its keys at its start in the same way.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use engram_crypto::{
    Custodian, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable,
    SystemKeyRng, WrappedKey,
};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_log::Entry;
use engram_store::paged::BlockCache;
use engram_store::{AtRest, KeyView, Replica, Store, StoreError, StoredValue, with_key_view};

/// How long the blocked custodian holds an unwrap before it answers that it
/// could not: longer than any wait the test allows another session.
const OUTAGE: Duration = Duration::from_secs(6);

/// How long another session's read or write may take while the custodian is
/// blocked: far more than either needs, far less than the outage.
const PROMPT: Duration = Duration::from_secs(3);

/// A key manager over a network, for realm 1: while it is blocked, an unwrap
/// waits until it is released, or answers `Unavailable` after [`OUTAGE`], as
/// a remote custodian whose server does not answer would.
struct Blocking {
    inner: LocalCustodian,
    gate: Mutex<Gate>,
    moved: Condvar,
}

#[derive(Default)]
struct Gate {
    blocked: bool,
    /// Whether an unwrap answers `Unavailable` at once, as a key manager
    /// that refuses this server does.
    down: bool,
    /// Unwraps waiting on the gate now.
    waiting: usize,
    /// Unwraps asked for while the gate was shut.
    asked_while_blocked: usize,
    /// Every unwrap asked for.
    asked: usize,
    /// Whether a replica's batch is past its start: it has met an entry.
    midway: bool,
    /// Unwraps asked for after that.
    asked_midway: usize,
}

impl Blocking {
    fn new() -> Blocking {
        Blocking {
            inner: LocalCustodian::new(vec![(1, [9; 32])], Arc::new(SystemKeyRng::new())),
            gate: Mutex::new(Gate::default()),
            moved: Condvar::new(),
        }
    }

    fn block(&self) {
        let mut g = self.gate.lock().expect("gate");
        g.blocked = true;
        g.asked_while_blocked = 0;
    }

    fn release(&self) {
        self.gate.lock().expect("gate").blocked = false;
        self.moved.notify_all();
    }

    fn asked_while_blocked(&self) -> usize {
        self.gate.lock().expect("gate").asked_while_blocked
    }

    fn asked(&self) -> usize {
        self.gate.lock().expect("gate").asked
    }

    fn set_down(&self, down: bool) {
        self.gate.lock().expect("gate").down = down;
    }

    /// From here on, an unwrap is asked for in the middle of a batch.
    fn mark_midway(&self) {
        self.gate.lock().expect("gate").midway = true;
    }

    /// A new pass begins: nothing asked of it yet, and nothing midway.
    fn not_midway(&self) {
        let mut g = self.gate.lock().expect("gate");
        g.midway = false;
        g.asked_midway = 0;
    }

    fn asked_midway(&self) -> usize {
        self.gate.lock().expect("gate").asked_midway
    }

    /// Until an unwrap is waiting on the gate, or `done` is set, for `within`
    /// at most: whether one is waiting.
    fn wait_for_a_waiter(&self, done: &AtomicBool, within: Duration) -> bool {
        let until = Instant::now() + within;
        let mut g = self.gate.lock().expect("gate");
        while g.waiting == 0 && !done.load(Ordering::Acquire) && Instant::now() < until {
            g = self.moved.wait_timeout(g, Duration::from_millis(10)).expect("gate").0;
        }
        g.waiting > 0
    }
}

impl Custodian for Blocking {
    fn name(&self) -> &str {
        "remote:blocking"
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
        let mut g = self.gate.lock().expect("gate");
        g.asked += 1;
        if g.midway {
            g.asked_midway += 1;
        }
        if g.down {
            return Err(KeyError::Unavailable {
                detail: "the key manager refused this server".into(),
            });
        }
        if g.blocked {
            g.asked_while_blocked += 1;
            g.waiting += 1;
            self.moved.notify_all();
            let (mut g, t) = self.moved.wait_timeout_while(g, OUTAGE, |g| g.blocked).expect("gate");
            g.waiting -= 1;
            if t.timed_out() && g.blocked {
                return Err(KeyError::Unavailable {
                    detail: "the key manager did not answer".into(),
                });
            }
        }
        self.inner.unwrap(id, wrapped)
    }
}

fn pfx(realm: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind: Kind::KV,
        partition: Partition(1),
    }
}

const ROWS: u32 = 40;

struct Rig {
    store: Store,
    at_rest: Arc<AtRest>,
    ring: Arc<KeyRing>,
    custodian: Arc<Blocking>,
    dir: std::path::PathBuf,
    /// The block cache the paged segments read through.
    cache: Arc<BlockCache>,
    /// The store's clock, in milliseconds.
    clock: Arc<AtomicU64>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.custodian.release();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Realm 1, whose keys a blocking remote custodian holds, and realm 2, under
/// the local keystore, each with [`ROWS`] values sealed at rest in segment
/// files; one more of realm 2's in the tail, so a span read takes the tail's
/// latches (the copy-out is off, as for a span over its row cap); and realm
/// 1's keys gone from the ring.
fn rig(name: &str) -> Rig {
    let rng = Arc::new(SystemKeyRng::new());
    let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        table,
        rng,
        KeyRingConfig::default(),
    ));
    let custodian = Arc::new(Blocking::new());
    ring.register(Arc::clone(&custodian) as Arc<dyn Custodian>);
    ring.bind_realm(Realm(1), Arc::clone(&custodian) as Arc<dyn Custodian>);
    let clock = Arc::new(AtomicU64::new(1));
    let now = Arc::clone(&clock);
    let at_rest = AtRest::new(Arc::clone(&ring), Arc::new(move || now.load(Ordering::Relaxed)));
    let store = Store::with_at_rest(Arc::clone(&at_rest));
    for realm in [1, 2] {
        for i in 0..ROWS {
            let mut body = b"r".to_vec();
            body.extend_from_slice(&i.to_be_bytes());
            store
                .put(&pfx(realm), &body, StoredValue::Plain(format!("realm {realm} value {i}").into_bytes()))
                .expect("put");
        }
    }
    let dir = std::env::temp_dir().join(format!("engram-m26-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let cache = store.into_paged(&dir, 64 << 10).expect("into paged");
    store.set_tail_span_copyout(false);
    store.put(&pfx(2), b"tail", StoredValue::Plain(b"in the tail".to_vec())).expect("a tail row");
    ring.evict(Realm(1));
    Rig {
        store,
        at_rest,
        ring,
        custodian,
        dir,
        cache,
        clock,
    }
}

/// A span read of `realm`'s values under a statement's key view: the values
/// it was answered, and what the view refused.
fn read(store: &Store, view: Arc<KeyView>, realm: u32) -> (usize, Option<StoreError>) {
    let mut n = 0usize;
    with_key_view(Arc::clone(&view), || {
        store.for_each_span(&pfx(realm), b"", u64::MAX, &mut |_, _| {
            n += 1;
            true
        });
    });
    (n, view.refusal())
}

fn statement(realm: u32) -> Arc<KeyView> {
    KeyView::statement((Realm(realm), Namespace(1)), &[])
}

/// While realm 1's custodian is not answering, another tenant's write and
/// read on the same store each complete in [`PROMPT`]: nothing waits on the
/// custodian under the latches they need.
fn others_complete_meanwhile(rig: &Rig, during: &str) {
    let (store_w, store_r) = (rig.store.clone(), rig.store.clone());
    let (wrote, write_done) = channel();
    let (read_tx, read_done) = channel();
    let writer = std::thread::spawn(move || {
        store_w.put(&pfx(2), b"meanwhile", StoredValue::Plain(b"written".to_vec())).expect("put");
        let _ = wrote.send(());
    });
    // The writer first: once it waits on a latch, a reader asking for the
    // same latch waits behind it.
    std::thread::sleep(Duration::from_millis(200));
    let reader = std::thread::spawn(move || {
        let r = read(&store_r, statement(2), 2);
        let _ = read_tx.send(r);
    });
    let asked = Instant::now();
    let w = write_done.recv_timeout(PROMPT);
    let r = read_done.recv_timeout(PROMPT.saturating_sub(asked.elapsed()));
    rig.custodian.release();
    let _ = writer.join();
    let _ = reader.join();
    assert!(
        w.is_ok(),
        "another tenant's write waited {:?} on realm 1's custodian {during}",
        asked.elapsed()
    );
    let (n, refused) = r.unwrap_or_else(|_| {
        panic!("another tenant's read waited {:?} on realm 1's custodian {during}", asked.elapsed())
    });
    assert_eq!((n, refused), (ROWS as usize + 2, None), "realm 2 reads every one of its values");
}

/// The test the milestone plan names (§9.1): with realm 1's key out of the
/// ring and its custodian blocked, realm 1's read inside a statement waits on
/// nothing — it is refused as pending, at once, never answered with a value
/// missing — and another tenant's write and read on the same store complete
/// meanwhile. Its next statement resolves the key at its start, with no latch
/// held: the custodian is waited on there, and nobody else waits with it.
#[test]
fn a_key_miss_never_waits_under_a_store_lock() {
    let rig = rig("miss");
    rig.custodian.block();
    let done = Arc::new(AtomicBool::new(false));
    let (store, flag) = (rig.store.clone(), Arc::clone(&done));
    let asked = Instant::now();
    let statement_a = std::thread::spawn(move || {
        let r = read(&store, statement(1), 1);
        flag.store(true, Ordering::Release);
        r
    });
    let waited_inside = rig.custodian.wait_for_a_waiter(&done, Duration::from_secs(2));
    others_complete_meanwhile(&rig, "under the store's latches");
    let (n, refused) = statement_a.join().expect("realm 1's statement");
    assert!(!waited_inside, "realm 1's read waited on its custodian inside the statement");
    assert!(
        asked.elapsed() < PROMPT,
        "realm 1's statement took {:?}: it waited on its custodian",
        asked.elapsed()
    );
    match refused {
        Some(StoreError::ReadRefused(engram_store::AtRestError::Unavailable(why))) => {
            assert!(why.contains("pending"), "refused as a key not resolved at the statement's start: {why}");
        }
        other => panic!("realm 1's read of a key out of the ring was not refused as unavailable: {other:?}"),
    }
    assert_eq!(n, 0, "a value of a refused read was answered");

    // The next statement resolves its keys at its start, before it touches
    // the store: the blocked custodian holds that statement there, under no
    // latch, while the other tenant's work goes on.
    rig.custodian.block();
    let done = Arc::new(AtomicBool::new(false));
    let (store, at_rest, flag) = (rig.store.clone(), Arc::clone(&rig.at_rest), Arc::clone(&done));
    let statement_b = std::thread::spawn(move || {
        let view = statement(1);
        let resolved = at_rest.resolve(&view);
        let r = resolved.map(|()| read(&store, view, 1));
        flag.store(true, Ordering::Release);
        r
    });
    assert!(
        rig.custodian.wait_for_a_waiter(&done, Duration::from_secs(2)),
        "the next statement did not ask the custodian at its start"
    );
    others_complete_meanwhile(&rig, "at the start of another statement");
    let (n, refused) = statement_b.join().expect("realm 1's next statement").expect("its keys resolve");
    assert_eq!((n, refused), (ROWS as usize, None), "once the custodian answers, every value is read");
    assert!(
        rig.ring.resident().iter().any(|id| id.realm == Realm(1)),
        "the keys resolved at the statement's start stay resident"
    );
}

/// The custodian not answering at all fails the statement that needs it —
/// at its start, by name — and nothing else: the store goes on serving, and
/// the same statement succeeds once the custodian answers.
#[test]
fn an_unavailable_remote_custodian_fails_the_statement_at_its_start() {
    let rig = rig("start");
    rig.custodian.block();
    let view = statement(1);
    let (tx, rx) = channel();
    let at_rest = Arc::clone(&rig.at_rest);
    let v = Arc::clone(&view);
    let t = std::thread::spawn(move || {
        let _ = tx.send(at_rest.resolve(&v));
    });
    assert!(rig.custodian.wait_for_a_waiter(&AtomicBool::new(false), Duration::from_secs(2)));
    assert!(rx.try_recv().is_err(), "the start returned while its custodian was asked");
    let resolved = rx.recv_timeout(OUTAGE + PROMPT).expect("the start answers once the custodian times out");
    t.join().expect("the start");
    match resolved {
        Err(engram_store::AtRestError::Unavailable(why)) => {
            assert!(why.contains("did not answer"), "the custodian's answer is the cause: {why}");
        }
        other => panic!("a start whose custodian did not answer was {other:?}"),
    }
    assert_eq!(rig.custodian.asked_while_blocked(), 1, "one unwrap, at the start, and no more");
    assert_eq!(read(&rig.store, statement(2), 2), (ROWS as usize + 1, None), "the store goes on serving");
    rig.custodian.release();
    let view = statement(1);
    rig.at_rest.resolve(&view).expect("the custodian answers again");
    assert_eq!(read(&rig.store, view, 1), (ROWS as usize, None));
}

/// A shred, or a drop of the namespace, reaches a statement already running
/// under a remote custodian (remediation plan NEW-8, and M26's review): the
/// keys its start resolved are carried in its view, and from the record on
/// none of them opens a value of what was destroyed — the values read as
/// shredded — and none seals a new one there. A carried key used to be served
/// before the ring was asked, so the statement read the shredded tenant's
/// values, and wrote into the dropped namespace, for the rest of its run.
#[test]
fn a_shred_or_a_drop_reaches_a_statement_already_running() {
    for what in ["shred", "drop"] {
        let rig = rig(what);
        let view = statement(1);
        rig.at_rest.resolve(&view).expect("its custodian answers");
        assert_eq!(read(&rig.store, Arc::clone(&view), 1), (ROWS as usize, None), "{what}: before it");
        match what {
            "shred" => {
                rig.at_rest.shred(Realm(1)).expect("the tenant's shred");
            }
            _ => rig.at_rest.drop_namespace(Realm(1), Namespace(1), &[]).expect("DROP NAMESPACE"),
        }
        assert_eq!(
            read(&rig.store, Arc::clone(&view), 1),
            (0, None),
            "{what}: the running statement read values of what was destroyed"
        );
        let wrote = with_key_view(Arc::clone(&view), || {
            rig.store.put(&pfx(1), b"after", StoredValue::Plain(b"written after it".to_vec()))
        });
        assert!(
            matches!(wrote, Err(StoreError::AtRest(engram_store::AtRestError::Shredded(_)))),
            "{what}: the running statement wrote into what was destroyed: {wrote:?}"
        );
        assert_eq!(
            read(&rig.store, statement(2), 2),
            (ROWS as usize + 1, None),
            "{what}: another tenant's values"
        );
    }
}

/// The keystore's custodian on a replica, which runs `midway` the first time
/// it is asked for a key. The replica's cache starts cold, so its apply asks
/// for realm 2's key at realm 2's first entry: in the middle of its batch,
/// after the batch's start.
struct Midway {
    inner: LocalCustodian,
    midway: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Custodian for Midway {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        self.inner.wrap(id, material)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        let midway = self.midway.lock().expect("midway").take();
        if let Some(f) = midway {
            f();
        }
        self.inner.unwrap(id, wrapped)
    }
}

/// A primary's stream and a replica holding its keys, in a ring of its own
/// over the same key table, its cache cold.
struct ReplicaRig {
    /// Realm 2's [`ROWS`] values, then realm 1's: the replica meets a
    /// local key before it meets the remote one.
    stream: Vec<Entry>,
    /// The replica's key ring.
    ring: Arc<KeyRing>,
    /// Realm 1's key manager, the primary's and the replica's.
    custodian: Arc<Blocking>,
    midway: Arc<Midway>,
}

impl Drop for ReplicaRig {
    fn drop(&mut self) {
        self.custodian.release();
    }
}

impl ReplicaRig {
    /// Run `f` when the replica's apply first asks the keystore for a key.
    fn at_midway(&self, f: impl FnOnce() + Send + 'static) {
        *self.midway.midway.lock().expect("midway") = Some(Box::new(f));
    }
}

/// `records`, a sealed primary's, as the stream a primary whose log is a file
/// sends them (L-1778): begun with a beacon over its empty chain and closed
/// by one after the last record, each MACed with `mac`, the store's integrity
/// key's. A replica holding the keys applies only what an authentic beacon
/// covers, and refuses by name a stream from its first record that no beacon
/// covers — what a primary that keeps its log in memory, as these tests'
/// primaries do, sends.
fn beaconed_with(mac: engram_log::BeaconMac, records: &[Entry]) -> Vec<Entry> {
    let mut log = engram_log::CommitLog::new();
    log.set_beacons(mac);
    log.append_beacon(engram_log::BeaconKind::Batch);
    for e in records.iter().filter(|e| !engram_log::is_beacon(&e.header)) {
        log.append(e.header, e.payload.clone());
    }
    log.append_beacon(engram_log::BeaconKind::Batch);
    log.tail(0).to_vec()
}

/// What `primary` logged, as [`beaconed_with`] sends it.
fn beaconed(primary: &Store) -> Vec<Entry> {
    let mac = primary.at_rest().expect("a sealed primary").beacon_mac().expect("its integrity key");
    beaconed_with(mac, &primary.log_tail(0))
}

fn replica_rig() -> (ReplicaRig, Replica) {
    let rng = Arc::new(SystemKeyRng::new());
    let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
    let custodian = Arc::new(Blocking::new());
    let primary_ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        Arc::clone(&table),
        rng.clone(),
        KeyRingConfig::default(),
    ));
    primary_ring.register(Arc::clone(&custodian) as Arc<dyn Custodian>);
    primary_ring.bind_realm(Realm(1), Arc::clone(&custodian) as Arc<dyn Custodian>);
    let primary = Store::with_at_rest(AtRest::new(primary_ring, Arc::new(|| 1)));
    for realm in [2, 1] {
        for i in 0..ROWS {
            let mut body = b"r".to_vec();
            body.extend_from_slice(&i.to_be_bytes());
            primary
                .put(&pfx(realm), &body, StoredValue::Plain(format!("realm {realm} value {i}").into_bytes()))
                .expect("put");
        }
    }
    let midway = Arc::new(Midway {
        inner: LocalCustodian::new(vec![(1, [4; 32])], rng.clone()),
        midway: Mutex::new(None),
    });
    let ring = Arc::new(KeyRing::new(
        Arc::clone(&midway) as Arc<dyn Custodian>,
        table,
        rng,
        KeyRingConfig::default(),
    ));
    ring.register(Arc::clone(&custodian) as Arc<dyn Custodian>);
    ring.bind_realm(Realm(1), Arc::clone(&custodian) as Arc<dyn Custodian>);
    let replica = Replica::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let rig = ReplicaRig {
        stream: beaconed(&primary),
        ring,
        custodian,
        midway,
    };
    (rig, replica)
}

/// What the replica answers for `realm`'s values: every one, as the primary
/// wrote it.
fn replicated_all(store: &Store, realm: u32) -> bool {
    (0..ROWS).all(|i| {
        let mut body = b"r".to_vec();
        body.extend_from_slice(&i.to_be_bytes());
        store.get(&pfx(realm), &body) == Some(format!("realm {realm} value {i}").into_bytes())
    })
}

/// A replica holding the keys applies a stream while it serves, and opens
/// each value it applies (remediation plan M26). A value of a realm whose key
/// manager is remote, met in the middle of a batch with its key out of the
/// ring, used to be unwrapped there, entry by entry: a round trip inside the
/// apply, where the statements' rule has none. Every remote realm the batch
/// names is resolved at its start instead, and the batch carries its keys:
/// the key manager is asked there, and never once the batch has met an
/// entry.
#[test]
fn a_replica_applying_a_stream_never_asks_a_remote_key_manager_inline() {
    let (rig, mut replica) = replica_rig();
    let custodian = Arc::clone(&rig.custodian);
    rig.at_midway(move || custodian.mark_midway());
    let report = replica.apply(&rig.stream).expect("the replica applies the stream");
    assert_eq!(report.applied, rig.stream.len(), "every entry is applied");
    assert_eq!(
        rig.custodian.asked_midway(),
        0,
        "the replica asked realm 1's key manager in the middle of its batch, after it had applied entries"
    );
    assert!(rig.custodian.asked() > 0, "realm 1's keys were resolved at the batch's start");
    for realm in [1, 2] {
        assert!(replicated_all(replica.store(), realm), "the replica answers realm {realm}'s values");
    }
}

/// The key manager stalling in the middle of a replica's batch, on a key the
/// ring has given up since the batch started, holds up nothing (remediation
/// plan M26): the batch opens realm 1's values from the keys it resolved at
/// its start, and applies every entry at once, while another tenant's read on
/// the replica completes meanwhile. A key the batch missed used to be fetched
/// there, and the apply waited out the key manager's timeout before it could
/// publish anything after it.
///
/// The values are opened at the apply, not put off: a key the batch cannot
/// have is applied still sealed and opened where it is read (L-1676), so a
/// batch that resolved nothing at its start would also apply every entry at
/// once, and its values would open after the key manager came back. Here
/// none is applied sealed, and realm 1's statement reads every value while
/// its key manager still stalls.
#[test]
fn a_replica_applying_a_stream_never_waits_on_a_remote_key_manager() {
    let (rig, mut replica) = replica_rig();
    let (met_tx, met) = channel();
    let (ring, custodian) = (Arc::clone(&rig.ring), Arc::clone(&rig.custodian));
    rig.at_midway(move || {
        ring.evict(Realm(1));
        custodian.block();
        let _ = met_tx.send(());
    });
    let store = replica.store().clone();
    let stream = rig.stream.clone();
    let (applied_tx, applied) = channel();
    let asked = Instant::now();
    let applying = std::thread::spawn(move || {
        let (r, trace) = engram_observe::with_trace(|| replica.apply(&stream));
        let sealed = trace.counters().get("store.replicated records applied sealed: their key could not be had").copied();
        let _ = applied_tx.send((r, sealed.unwrap_or(0)));
        replica
    });
    met.recv_timeout(PROMPT).expect("the batch met realm 2's first entry");
    let (read_tx, read_done) = channel();
    let reader_store = store.clone();
    let reader = std::thread::spawn(move || {
        let _ = read_tx.send(read(&reader_store, statement(2), 2));
    });
    let r = read_done.recv_timeout(PROMPT);
    let a = applied.recv_timeout(PROMPT.saturating_sub(asked.elapsed()));
    let waited = asked.elapsed();
    // Realm 1's statement, its key manager still stalled and its keys out of
    // the ring: a value the apply opened needs no key, and one it kept sealed
    // is refused as pending.
    let realm_1 = a.is_ok().then(|| read(&store, statement(1), 1));
    rig.custodian.release();
    let _ = reader.join();
    let _replica = applying.join().expect("the replica's apply");
    let (outcome, sealed) = a.unwrap_or_else(|_| {
        panic!("the replica's apply waited {waited:?} on realm 1's key manager, stalled on a key given up mid-batch")
    });
    let report = outcome.expect("the replica applies the stream");
    assert_eq!(report.applied, rig.stream.len(), "every entry is applied");
    assert_eq!(
        sealed, 0,
        "the batch applied {sealed} of realm 1's values sealed, their keys not had, where it opens them from the keys \
         it resolved at its start"
    );
    assert_eq!(
        realm_1,
        Some((ROWS as usize, None)),
        "realm 1's statement did not read every value while its key manager stalled"
    );
    assert_eq!(rig.custodian.asked_while_blocked(), 0, "the key manager was asked while it stalled");
    let (_, refused) = r.unwrap_or_else(|_| panic!("another tenant's read on the replica waited {waited:?}"));
    assert_eq!(refused, None, "another tenant's read on the replica was refused");
    for realm in [1, 2] {
        assert!(replicated_all(&store, realm), "the replica answers realm {realm}'s values");
    }
}

/// One tenant's key manager down holds up no pass over every tenant's files
/// (remediation plan M26, and its review): a spill and a compaction each
/// asked the realm it left offline again at their start, and waited out its
/// timeout there before they began, whether or not they touched that
/// tenant's rows. A realm left offline is asked by its own statements'
/// starts, and by a pass only once the TTL has passed since; meanwhile a
/// pass carries what of it is resident, and where it needs a key it lacks it
/// fails there, at once.
#[test]
fn a_pass_over_every_realm_never_waits_on_a_tenants_key_manager_that_is_down() {
    let rig = rig("down");
    // Realm 1 offline: its key manager did not answer a statement's start,
    // past the time its keys were last verified.
    rig.clock.fetch_add(KeyRingConfig::default().remote_ttl_ms, Ordering::Relaxed);
    rig.custodian.set_down(true);
    assert!(rig.at_rest.resolve(&statement(1)).is_err(), "a start whose key manager refused it was served");
    assert!(rig.ring.is_offline(Realm(1)));
    // From here on, an unwrap waits on the key manager, as on one that does
    // not answer.
    rig.custodian.set_down(false);
    rig.custodian.block();
    rig.store.put(&pfx(2), b"spilled", StoredValue::Plain(b"spilled".to_vec())).expect("another tenant's write");
    rig.store.seal();
    let asked = Instant::now();
    let spilled = rig.store.spill_sealed_into(&rig.dir, &rig.cache);
    let spill_took = asked.elapsed();
    let asked = Instant::now();
    let compacted = rig.store.compact_paged_to_dir(&rig.dir, &rig.cache);
    let compaction_took = asked.elapsed();
    rig.custodian.release();
    assert!(
        spill_took < PROMPT,
        "a spill of another tenant's rows waited {spill_took:?} on realm 1's key manager, which is down"
    );
    assert!(compaction_took < PROMPT, "a compaction waited {compaction_took:?} on realm 1's key manager, which is down");
    assert_eq!(rig.custodian.asked_while_blocked(), 0, "a pass asked the key manager of a realm left offline");
    spilled.expect("the spill of another tenant's rows");
    // The compaction met realm 1's values, whose keys it does not hold: it
    // failed at once, or merged with what it carried, and either way the
    // store answers as before.
    let _ = compacted;
    assert_eq!(read(&rig.store, statement(2), 2), (ROWS as usize + 2, None), "another tenant's values");
    let view = statement(1);
    rig.at_rest.resolve(&view).expect("realm 1's key manager answers again");
    assert_eq!(read(&rig.store, view, 1), (ROWS as usize, None), "realm 1's values, once it is back");
}

/// `CALL engram.checkpoint()` seals and spills inside its statement
/// (remediation plan M26, and its review): a pass nested in a statement holds
/// the statement's remote unwraps, so it resolves nothing over a network —
/// it carries what is resident — and asks no key manager. It used to ask a
/// remote realm not verified within its time-to-live again, unwrapping each
/// of its keys inside the statement, while the spill's lock was held.
#[test]
fn a_spill_inside_a_statement_asks_no_remote_key_manager() {
    let rig = rig("inside");
    // Realm 1's rows among those the checkpoint spills: its sealer is held
    // already, as a commit leaves it.
    rig.store.put(&pfx(1), b"checkpointed", StoredValue::Plain(b"spilled inside".to_vec())).expect("put");
    rig.store.seal();
    // Past the time realm 1's keys were last verified, as a server's
    // maintenance finds a tenant that has been idle.
    rig.clock.fetch_add(KeyRingConfig::default().remote_ttl_ms, Ordering::Relaxed);
    rig.custodian.block();
    let asked = Instant::now();
    let spilled = with_key_view(statement(2), || rig.store.spill_sealed_into(&rig.dir, &rig.cache));
    let took = asked.elapsed();
    rig.custodian.release();
    assert!(took < PROMPT, "a spill inside a statement waited {took:?} on realm 1's key manager");
    assert_eq!(rig.custodian.asked_while_blocked(), 0, "a spill inside a statement asked a remote key manager");
    assert_eq!(spilled.expect("the checkpoint's spill"), 1, "the resident segment was spilled");
}

/// A pass resolves the keys of the tenants whose rows it may meet, and of no
/// other (remediation plan M26, and its review): a spill of one tenant's
/// writes asks no other tenant's key manager. A spill used to resolve every
/// remote tenant the key table knows at its start, on every maintenance
/// tick, asking each one's key manager for every key it did not hold.
#[test]
fn a_spill_asks_no_key_manager_of_a_tenant_whose_rows_it_does_not_write() {
    let rig = rig("meets");
    let before = rig.custodian.asked();
    rig.store.put(&pfx(2), b"spilled", StoredValue::Plain(b"spilled".to_vec())).expect("another tenant's write");
    rig.store.seal();
    assert_eq!(rig.store.spill_sealed_into(&rig.dir, &rig.cache).expect("spill"), 1);
    assert_eq!(
        rig.custodian.asked(),
        before,
        "a spill of realm 2's rows asked realm 1's key manager, its keys out of the ring"
    );
    // A compaction meets every tenant's files, and resolves realm 1's keys at
    // its start.
    rig.store.compact_paged_to_dir(&rig.dir, &rig.cache).expect("compaction");
    assert!(rig.custodian.asked() > before, "the compaction met realm 1's values and resolved their keys");
    for realm in [1, 2] {
        let view = statement(realm);
        rig.at_rest.resolve(&view).expect("resolved");
        let rows = ROWS as usize + if realm == 2 { 2 } else { 0 };
        assert_eq!(read(&rig.store, view, realm), (rows, None), "realm {realm}'s values after the compaction");
    }
}

/// A paged directory holding plaintext, opted in to encryption at rest under
/// a remote key manager — `custodian = "bao"`: every realm's keys are
/// OpenBao's, the system realm's among them (remediation plan M20, M26, and
/// M26's review). The opt-in's open rewrites every segment file under keys
/// the rewrite makes, no realm having one yet; the rewrite is a pass over
/// every realm, holding remote unwraps, and a key it made was refused as
/// pending by the very next read of it there, since its start had resolved
/// the keys that existed then. So the open failed, the directory's marker
/// was never written, and every later boot opted in again and failed again.
#[test]
fn a_paged_directory_holding_plaintext_opts_in_under_a_remote_key_manager() {
    let dir = std::env::temp_dir().join(format!("engram-m26-opt-in-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let wal = dir.join("engram.wal");
    // The plaintext directory: values spilled into a segment file and the
    // log checkpointed behind them, then more left in the log.
    let (store, cache) = Store::open_paged_dir_with_wal(&dir, 1 << 20, &wal).expect("a plaintext directory");
    let value = |realm: u32, i: u32| format!("realm {realm} value {i}").into_bytes();
    let body = |i: u32| [b"r".as_slice(), &i.to_be_bytes()].concat();
    for realm in [1, 2] {
        for i in 0..ROWS {
            store.put(&pfx(realm), &body(i), StoredValue::Plain(value(realm, i))).expect("put");
        }
    }
    store.seal();
    let (_, upto) = store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
    for realm in [1, 2] {
        store.put(&pfx(realm), &body(ROWS), StoredValue::Plain(value(realm, ROWS))).expect("a row in the log");
    }
    drop(store);
    let every = |store: &Store| {
        [1, 2].iter().all(|&realm| (0..=ROWS).all(|i| store.get(&pfx(realm), &body(i)) == Some(value(realm, i))))
    };

    let custodian = Arc::new(Blocking::new());
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::clone(&custodian) as Arc<dyn Custodian>,
        Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
        rng,
        KeyRingConfig::default(),
    ));
    let at_rest = AtRest::new(ring, Arc::new(|| 1));
    at_rest.set_opting_in(true);
    let opened = Store::open_paged_dir_with_wal_with(&dir, 1 << 20, &wal, Some(Arc::clone(&at_rest)));
    let (store, _) = opened.unwrap_or_else(|e| panic!("the opt-in did not adopt the directory under a remote key manager: {e}"));
    assert!(every(&store), "the opted-in directory did not answer what it held");
    drop(store);
    at_rest.set_opting_in(false);
    let (store, _) = Store::open_paged_dir_with_wal_with(&dir, 1 << 20, &wal, Some(Arc::clone(&at_rest)))
        .unwrap_or_else(|e| panic!("the adopted directory did not open sealed: {e}"));
    assert!(every(&store), "the adopted directory answered differently");
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The realm under a remote key manager in [`every_pass_over_a_cold_ring_resolves_its_remote_keys_at_its_start`]:
/// it sorts after realm 1, under the keystore, so a pass reads one of realm
/// 1's values — and asks the keystore for its key — before it meets realm 3's.
const COLD_REMOTE: u32 = 3;

/// A ring over `table` as a process that has just opened the directory has
/// it, its cache cold: realm [`COLD_REMOTE`]'s keys `custodian`'s, every
/// other realm's the keystore's, whose custodian marks the first key a pass
/// reads.
fn cold_ring(table: &Arc<dyn KeyTable>, custodian: &Arc<Blocking>) -> (Arc<KeyRing>, Arc<AtRest>, Arc<Midway>) {
    let rng = Arc::new(SystemKeyRng::new());
    let midway = Arc::new(Midway {
        inner: LocalCustodian::new(vec![(1, [4; 32])], rng.clone()),
        midway: Mutex::new(None),
    });
    let ring = Arc::new(KeyRing::new(
        Arc::clone(&midway) as Arc<dyn Custodian>,
        Arc::clone(table),
        rng,
        KeyRingConfig::default(),
    ));
    ring.register(Arc::clone(custodian) as Arc<dyn Custodian>);
    ring.bind_realm(Realm(COLD_REMOTE), Arc::clone(custodian) as Arc<dyn Custodian>);
    let at_rest = AtRest::new(Arc::clone(&ring), Arc::new(|| 1));
    (ring, at_rest, midway)
}

/// Every pass over every realm resolves its remote keys at its start, from a
/// ring whose cache holds none of them (remediation plan M26, and its
/// review): a directory's opening, a compaction and a spill each ask realm
/// 3's key manager before they read a value, and never after. A pass begun
/// under every realm's view without that resolve is refused each remote key
/// it meets as pending; one that held no remote unwraps would ask for it in
/// the middle of the pass. The remote tenant's tests above all ran on a ring
/// whose cache was warm.
#[test]
fn every_pass_over_a_cold_ring_resolves_its_remote_keys_at_its_start() {
    let custodian = Arc::new(Blocking::new());
    let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
    let dir = std::env::temp_dir().join(format!("engram-m26-cold-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let value = |realm: u32, i: u32| format!("realm {realm} value {i}").into_bytes();
    let body = |i: u32| [b"r".as_slice(), &i.to_be_bytes()].concat();
    let put = |store: &Store, from: u32| {
        for realm in [1, COLD_REMOTE] {
            for i in from..from + ROWS {
                store.put(&pfx(realm), &body(i), StoredValue::Plain(value(realm, i))).expect("put");
            }
        }
    };
    let (_, at_rest, _) = cold_ring(&table, &custodian);
    let store = Store::with_at_rest(at_rest);
    put(&store, 0);
    store.into_paged(&dir, 64 << 10).expect("into paged");
    drop(store);

    // A pass begins: every key out of the ring, every sealer forgotten, and
    // the keystore's first unwrap marks the pass's first read.
    let begin = |ring: &KeyRing, at_rest: &AtRest, midway: &Midway| {
        for realm in [0, 1, COLD_REMOTE] {
            ring.evict(Realm(realm));
        }
        at_rest.keys_changed();
        custodian.not_midway();
        let c = Arc::clone(&custodian);
        *midway.midway.lock().expect("midway") = Some(Box::new(move || c.mark_midway()));
    };
    let (ring, at_rest, midway) = cold_ring(&table, &custodian);
    begin(&ring, &at_rest, &midway);
    let asked = custodian.asked();
    let (store, cache) =
        Store::open_paged_dir_with(&dir, 64 << 10, Some(Arc::clone(&at_rest))).expect("the directory opens");
    assert_eq!(custodian.asked_midway(), 0, "the directory's opening asked the remote key manager midway");
    assert!(custodian.asked() > asked, "the directory's opening resolved realm 3's keys at its start");

    begin(&ring, &at_rest, &midway);
    store.compact_paged_to_dir(&dir, &cache).expect("a compaction over a cold ring");
    assert_eq!(custodian.asked_midway(), 0, "the compaction asked the remote key manager midway");

    put(&store, ROWS);
    store.seal();
    begin(&ring, &at_rest, &midway);
    assert_eq!(store.spill_sealed_into(&dir, &cache).expect("a spill over a cold ring"), 1);
    assert_eq!(custodian.asked_midway(), 0, "the spill asked the remote key manager midway");
    drop(store);

    let (ring, at_rest, midway) = cold_ring(&table, &custodian);
    begin(&ring, &at_rest, &midway);
    let (store, _) = Store::open_paged_dir_with(&dir, 64 << 10, Some(at_rest)).expect("the directory opens again");
    for realm in [1, COLD_REMOTE] {
        for i in 0..2 * ROWS {
            assert_eq!(store.get(&pfx(realm), &body(i)), Some(value(realm, i)), "realm {realm}'s value {i}");
        }
    }
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The replay of a paged directory's log as the store opens is a pass over
/// every realm the log names (the M26 review's follow-up): it resolves those
/// realms' remote keys at its start and asks no key manager in the middle of
/// the replay. It ran under no view, after the directory's opening had let go
/// of its own, so each remote key it met was unwrapped inline, with the log's
/// latch held: a key manager the opening had just found down was asked
/// again there, for the first of its tenant's records, and waited on as long
/// as it took to answer.
#[test]
fn the_replay_of_a_paged_directorys_log_asks_no_key_manager_midway() {
    let custodian = Arc::new(Blocking::new());
    let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
    let dir = std::env::temp_dir().join(format!("engram-m26-paged-replay-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let wal = dir.join("engram.wal");
    let value = |realm: u32, i: u32| format!("realm {realm} value {i}").into_bytes();
    let body = |i: u32| [b"r".as_slice(), &i.to_be_bytes()].concat();
    // Values of realm 1, under the keystore, and of realm 3, under the
    // remote custodian, spilled to a segment file and the log checkpointed
    // behind them; then more of each left in the log.
    {
        let (_, at_rest, _) = cold_ring(&table, &custodian);
        let (store, cache) =
            Store::open_paged_dir_with_wal_with(&dir, 1 << 20, &wal, Some(at_rest)).expect("a sealed directory");
        for realm in [1, COLD_REMOTE] {
            for i in 0..ROWS {
                store.put(&pfx(realm), &body(i), StoredValue::Plain(value(realm, i))).expect("put");
            }
        }
        store.seal();
        let (_, upto) = store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
        store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
        for realm in [1, COLD_REMOTE] {
            store.put(&pfx(realm), &body(ROWS), StoredValue::Plain(value(realm, ROWS))).expect("a row in the log");
        }
    }
    // The next open, its ring's cache cold and realm 3's key manager down.
    let (_, at_rest, _) = cold_ring(&table, &custodian);
    custodian.set_down(true);
    let asked = custodian.asked();
    let (opened, trace) = engram_observe::with_trace(|| {
        Store::open_paged_dir_with_wal_with(&dir, 1 << 20, &wal, Some(Arc::clone(&at_rest)))
    });
    let asked = custodian.asked() - asked;
    // The control: the replay met the log's realm-3 record, and kept it
    // sealed, its key not to be had (L-1530). It used to refuse the whole
    // directory there.
    drop(opened.unwrap_or_else(|e| panic!("the directory did not open with one tenant's key manager down: {e}")));
    assert_eq!(
        trace.counters().get("store.log records replayed sealed: their key could not be had").copied(),
        Some(1),
        "the control: the replay did not meet the log's realm-3 record"
    );
    assert_eq!(
        asked, 1,
        "realm 3's key manager, down, was asked {asked} times as the directory opened: once at the opening's start, \
         and again in the middle of the replay of its log"
    );
    // Back, the directory opens and answers what it holds.
    custodian.set_down(false);
    let (_, at_rest, _) = cold_ring(&table, &custodian);
    let (store, _) = Store::open_paged_dir_with_wal_with(&dir, 1 << 20, &wal, Some(at_rest)).expect("the directory opens");
    for realm in [1, COLD_REMOTE] {
        for i in 0..=ROWS {
            assert_eq!(store.get(&pfx(realm), &body(i)), Some(value(realm, i)), "realm {realm}'s value {i}");
        }
    }
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `realm`'s values `0..=last` under a statement of its own, resolved at its
/// start: each value it was answered, or what refused the statement.
fn statement_reads(store: &Store, at_rest: &AtRest, realm: u32, last: u32) -> Result<Vec<Option<Vec<u8>>>, String> {
    let view = statement(realm);
    at_rest.resolve(&view).map_err(|e| e.to_string())?;
    let read = with_key_view(Arc::clone(&view), || {
        (0..=last)
            .map(|i| store.get(&pfx(realm), &[b"r".as_slice(), &i.to_be_bytes()].concat()))
            .collect()
    });
    match view.refusal() {
        Some(e) => Err(e.to_string()),
        None => Ok(read),
    }
}

/// One tenant's key manager down at boot holds up no other tenant of a
/// paged directory whose log holds that tenant's records (L-1530). The
/// replay of the log opened every value it replayed, so with realm 3's key
/// manager down and a realm-3 record in the log the directory did not open,
/// and every tenant in it went unserved until that key manager answered. A
/// record whose key cannot be had now is replayed still sealed, as a paged
/// block is cached: the directory opens, realm 1 is served, realm 3's
/// statements are refused at their start as unavailable — transiently, as a
/// statement over its segment files is — and a spill meanwhile writes the
/// sealed record as it is, so no tenant's spill waits on that key manager
/// either. Once it answers, realm 3's next statement reads every value.
#[test]
fn one_tenants_key_manager_down_at_boot_holds_up_no_other_tenant_of_a_paged_directory() {
    let custodian = Arc::new(Blocking::new());
    let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
    let dir = std::env::temp_dir().join(format!("engram-l1530-paged-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let wal = dir.join("engram.wal");
    let value = |realm: u32, i: u32| format!("realm {realm} value {i}").into_bytes();
    let body = |i: u32| [b"r".as_slice(), &i.to_be_bytes()].concat();
    {
        let (_, at_rest, _) = cold_ring(&table, &custodian);
        let (store, cache) =
            Store::open_paged_dir_with_wal_with(&dir, 1 << 20, &wal, Some(at_rest)).expect("a sealed directory");
        for realm in [1, COLD_REMOTE] {
            for i in 0..ROWS {
                store.put(&pfx(realm), &body(i), StoredValue::Plain(value(realm, i))).expect("put");
            }
        }
        store.seal();
        let (_, upto) = store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
        store.checkpoint_wal(upto.expect("a boundary")).expect("checkpoint");
        for realm in [1, COLD_REMOTE] {
            store.put(&pfx(realm), &body(ROWS), StoredValue::Plain(value(realm, ROWS))).expect("a row in the log");
        }
    }
    let (_, at_rest, _) = cold_ring(&table, &custodian);
    custodian.set_down(true);
    let (store, cache) = Store::open_paged_dir_with_wal_with(&dir, 1 << 20, &wal, Some(Arc::clone(&at_rest)))
        .unwrap_or_else(|e| panic!("one tenant's key manager down refused every tenant of the directory: {e}"));
    let realm_1 = || (0..=ROWS).map(|i| Some(value(1, i))).collect::<Vec<_>>();
    assert_eq!(statement_reads(&store, &at_rest, 1, ROWS), Ok(realm_1()), "realm 1, its key manager up");
    let refused = statement_reads(&store, &at_rest, COLD_REMOTE, ROWS).expect_err("realm 3 was served with its key manager down");
    assert!(refused.contains("unavailable"), "realm 3's statement is refused as unavailable: {refused}");
    // A spill of what the tail holds, realm 3's sealed record among it.
    store.put(&pfx(1), &body(ROWS + 1), StoredValue::Plain(value(1, ROWS + 1))).expect("realm 1 writes meanwhile");
    store.seal();
    let spilled = store.spill_sealed_into(&dir, &cache);
    assert_eq!(spilled.map_err(|e| e.to_string()), Ok(1), "a spill waited on realm 3's key manager, which is down");
    assert_eq!(statement_reads(&store, &at_rest, 1, ROWS + 1).map(|v| v.len()), Ok(ROWS as usize + 2));
    // Back: realm 3's next statement reads every value, the one the log held.
    custodian.set_down(false);
    let realm_3 = (0..=ROWS).map(|i| Some(value(COLD_REMOTE, i))).collect::<Vec<_>>();
    assert_eq!(statement_reads(&store, &at_rest, COLD_REMOTE, ROWS), Ok(realm_3.clone()), "realm 3, back");
    drop(store);
    // And the directory the spill wrote opens with every value.
    let (_, at_rest, _) = cold_ring(&table, &custodian);
    let (store, _) = Store::open_paged_dir_with_wal_with(&dir, 1 << 20, &wal, Some(Arc::clone(&at_rest))).expect("reopens");
    assert_eq!(statement_reads(&store, &at_rest, COLD_REMOTE, ROWS), Ok(realm_3), "realm 3, after the spill");
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same for a data directory's log replayed into memory (L-1530): one
/// tenant's key manager down at boot refused the whole store.
#[test]
fn one_tenants_key_manager_down_at_boot_holds_up_no_other_tenant_of_a_log() {
    let custodian = Arc::new(Blocking::new());
    let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
    let dir = std::env::temp_dir().join(format!("engram-l1530-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let wal = dir.join("engram.wal");
    let value = |realm: u32, i: u32| format!("realm {realm} value {i}").into_bytes();
    let body = |i: u32| [b"r".as_slice(), &i.to_be_bytes()].concat();
    {
        let (_, at_rest, _) = cold_ring(&table, &custodian);
        let store = Store::open_wal_with(&wal, Some(at_rest)).expect("a sealed log");
        for realm in [1, COLD_REMOTE] {
            for i in 0..=ROWS {
                store.put(&pfx(realm), &body(i), StoredValue::Plain(value(realm, i))).expect("put");
            }
        }
    }
    let (_, at_rest, _) = cold_ring(&table, &custodian);
    custodian.set_down(true);
    let store = Store::open_wal_with(&wal, Some(Arc::clone(&at_rest)))
        .unwrap_or_else(|e| panic!("one tenant's key manager down refused every tenant of the log: {e}"));
    let realm_1 = (0..=ROWS).map(|i| Some(value(1, i))).collect::<Vec<_>>();
    assert_eq!(statement_reads(&store, &at_rest, 1, ROWS), Ok(realm_1), "realm 1, its key manager up");
    let refused = statement_reads(&store, &at_rest, COLD_REMOTE, ROWS).expect_err("realm 3 was served with its key manager down");
    assert!(refused.contains("unavailable"), "realm 3's statement is refused as unavailable: {refused}");
    custodian.set_down(false);
    let realm_3 = (0..=ROWS).map(|i| Some(value(COLD_REMOTE, i))).collect::<Vec<_>>();
    assert_eq!(statement_reads(&store, &at_rest, COLD_REMOTE, ROWS), Ok(realm_3), "realm 3, back");
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A log recovered from its entries — a stream another holder sent, the
/// offline export's replay of a directory — opens every value it holds with
/// its keys, and one whose key cannot be had is refused at the replay, by
/// name (the review of L-1530). A store's own log replayed as it opens, and
/// a replica's batch (L-1676), keep such a record sealed, to be opened where
/// it is read; a recovery from entries does not: one that kept it so
/// answered as recovered, and its caller read through no key view — the
/// offline export's — and met a panic where the replay had named the key it
/// could not have.
#[test]
fn a_log_recovered_from_its_entries_refuses_a_value_whose_key_cannot_be_had() {
    let custodian = Arc::new(Blocking::new());
    let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
    let body = |i: u32| [b"r".as_slice(), &i.to_be_bytes()].concat();
    let stream = {
        let (_, at_rest, _) = cold_ring(&table, &custodian);
        let store = Store::with_at_rest(at_rest);
        for realm in [1, COLD_REMOTE] {
            store.put(&pfx(realm), &body(0), StoredValue::Plain(format!("realm {realm}").into_bytes())).expect("put");
        }
        store.log_tail(0)
    };
    let (_, at_rest, _) = cold_ring(&table, &custodian);
    custodian.set_down(true);
    match Store::recover_with(&stream, Some(Arc::clone(&at_rest))) {
        Err(engram_store::RecoverError::AtRest { error: engram_store::AtRestError::Unavailable(why), .. }) => {
            assert!(!why.is_empty(), "the refusal names nothing");
        }
        Err(other) => panic!("refused, but not as a key that cannot be had: {other:?}"),
        Ok(_) => panic!("a log whose realm-3 value's key could not be had recovered as though it had opened it"),
    }
    custodian.set_down(false);
    let (_, at_rest, _) = cold_ring(&table, &custodian);
    let store = Store::recover_with(&stream, Some(Arc::clone(&at_rest))).expect("recovered once the key manager answers");
    assert_eq!(statement_reads(&store, &at_rest, COLD_REMOTE, 0), Ok(vec![Some(b"realm 3".to_vec())]));
}

/// One tenant's key manager down holds up no other tenant of a replica's
/// batch (L-1676). A replica holding the keys stopped its batch at a record
/// whose key could not be had, refused as pending until the next batch
/// asked again: with realm 3's key manager down, every tenant's entries
/// after realm 3's first waited, unapplied, until that key manager answered,
/// where a store's own log replayed at its open keeps such a record sealed
/// (L-1530). The record is applied still sealed, as that replay keeps it,
/// and opened where it is read: the batch applies every entry, realm 1 reads
/// every value, realm 3's statements are refused at their start as
/// unavailable, and once its key manager answers realm 3 reads every value.
/// Only a key that cannot be had now is put off so: a value whose envelope
/// does not authenticate still stops the batch at its entry, by name. Each
/// record put off is counted as the replica's own, and none is reported as
/// a keyless replica's apply, which this replica, holding the keys, is not.
#[test]
fn one_tenants_key_manager_down_holds_up_no_other_tenant_of_a_replicas_batch() {
    use engram_store::{ApplyError, AtRestError};
    let custodian = Arc::new(Blocking::new());
    let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
    let value = |realm: u32, i: u32| format!("realm {realm} value {i}").into_bytes();
    let body = |i: u32| [b"r".as_slice(), &i.to_be_bytes()].concat();
    // Realm 3's records first: the batch meets one before any of realm 1's.
    let (stream, records, mac) = {
        let (_, at_rest, _) = cold_ring(&table, &custodian);
        let mac = at_rest.beacon_mac().expect("the integrity key");
        let primary = Store::with_at_rest(at_rest);
        for realm in [COLD_REMOTE, 1] {
            for i in 0..ROWS {
                primary.put(&pfx(realm), &body(i), StoredValue::Plain(value(realm, i))).expect("put");
            }
        }
        (beaconed(&primary), primary.log_tail(0), mac)
    };
    let every = |realm: u32| (0..ROWS).map(|i| Some(value(realm, i))).collect::<Vec<_>>();
    let (_, at_rest, _) = cold_ring(&table, &custodian);
    custodian.set_down(true);
    let mut replica = Replica::with_at_rest(Arc::clone(&at_rest));
    let (applied, trace) = engram_observe::with_trace(|| replica.apply(&stream));
    let report =
        applied.unwrap_or_else(|e| panic!("one tenant's key manager down stopped the replica's batch for every tenant: {e}"));
    assert_eq!(report.applied, stream.len(), "every entry is applied");
    assert!(
        !trace.sometimes_hit().contains("store.a keyless replica applied a value sealed at rest"),
        "a replica holding the keys reported its deferred records as a keyless replica's apply"
    );
    assert_eq!(
        trace.counters().get("store.replicated records applied sealed: their key could not be had").copied(),
        Some(u64::from(ROWS)),
        "each of realm 3's records applied sealed is counted as the replica's"
    );
    let store = replica.store();
    assert_eq!(statement_reads(store, &at_rest, 1, ROWS - 1), Ok(every(1)), "realm 1, its key manager up");
    let refused =
        statement_reads(store, &at_rest, COLD_REMOTE, ROWS - 1).expect_err("realm 3 was served with its key manager down");
    assert!(refused.contains("unavailable"), "realm 3's statement is refused as unavailable: {refused}");
    custodian.set_down(false);
    assert_eq!(statement_reads(store, &at_rest, COLD_REMOTE, ROWS - 1), Ok(every(COLD_REMOTE)), "realm 3, back");

    // A realm-1 value's envelope changed, and the stream's chain and its
    // beacons made over it. A writer without the keys can remake the chain,
    // not the beacons, and is refused at the first beacon after the change
    // (a_file_a_keyless_writer_changed_is_refused.rs, L-1778): these beacons
    // are made under the integrity key, so that what refuses the value here
    // is its own envelope.
    let mut changed = records.clone();
    let at = changed.iter().position(|e| e.header.realm == Realm(1)).expect("a realm-1 entry");
    let last = changed[at].payload.len() - 1;
    changed[at].payload[last] ^= 1;
    let forged = beaconed_with(mac, &changed);
    let at = forged.iter().position(|e| e.payload == changed[at].payload).expect("the changed entry");
    let (_, at_rest, _) = cold_ring(&table, &custodian);
    custodian.set_down(true);
    match Replica::with_at_rest(at_rest).apply(&forged) {
        Err(ApplyError::NotOpened { seq, error: AtRestError::Refused }) => {
            assert_eq!(seq, forged[at].seq, "refused at another entry than the changed one");
        }
        other => panic!("a value whose envelope does not authenticate was not refused at its entry: {other:?}"),
    }
    custodian.set_down(false);
}

/// What a replica batch's start costs through the store (remediation plan
/// M26, and its review): `Replica::apply` of one batch of [`BATCH`] sealed
/// values, half realm 1's and half realm 2's, each applied by a fresh replica
/// over the same keys, resident. Same binary, the arms interleaved in each of
/// seven rounds, medians with their ranges, per batch and per entry: realm
/// 1's keys under the keystore, as every realm's, so the batch's start is one
/// atomic load and names no realm; and realm 1's keys a remote key manager's,
/// so its start lists the remote realms, builds the set of realms the batch
/// names, resolves realm 1's keys and installs them in its view. Run with
/// `cargo test --release -p engram-store --test a_key_miss_never_waits_under_a_store_lock -- --ignored --nocapture what_a_replica_batchs_start_costs`.
#[test]
#[ignore]
fn what_a_replica_batchs_start_costs_through_the_store() {
    use std::hint::black_box;
    const BATCH: u32 = 1_000;
    const BATCHES: usize = 20;
    // A primary's stream, and the keys a replica of it holds: realm 1's
    // under `remote`, when there is one.
    let arm = |remote: Option<Arc<Blocking>>| {
        let rng = Arc::new(SystemKeyRng::new());
        let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
        let keys = |table: &Arc<dyn KeyTable>| {
            let ring = Arc::new(KeyRing::new(
                Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
                Arc::clone(table),
                rng.clone(),
                KeyRingConfig::default(),
            ));
            if let Some(c) = &remote {
                ring.register(Arc::clone(c) as Arc<dyn Custodian>);
                ring.bind_realm(Realm(1), Arc::clone(c) as Arc<dyn Custodian>);
            }
            AtRest::new(ring, Arc::new(|| 1))
        };
        let primary = Store::with_at_rest(keys(&table));
        for i in 0..BATCH {
            let body = [b"r".as_slice(), &i.to_be_bytes()].concat();
            primary
                .put(&pfx(1 + i % 2), &body, StoredValue::Plain(format!("value {i}").into_bytes()))
                .expect("put");
        }
        let at_rest = keys(&table);
        let stream = beaconed(&primary);
        // The replica's keys made resident, as a replica that has applied
        // a batch before holds them.
        Replica::with_at_rest(Arc::clone(&at_rest)).apply(&stream).expect("applies");
        (at_rest, stream)
    };
    let (local, local_stream) = arm(None);
    let (remote, remote_stream) = arm(Some(Arc::new(Blocking::new())));
    let per = |at_rest: &Arc<AtRest>, stream: &[Entry]| {
        let t = Instant::now();
        for _ in 0..BATCHES {
            let mut replica = Replica::with_at_rest(Arc::clone(at_rest));
            black_box(replica.apply(stream).expect("applies"));
        }
        t.elapsed().as_nanos() as f64 / BATCHES as f64
    };
    let mut arms: [Vec<f64>; 2] = Default::default();
    for _ in 0..7 {
        arms[0].push(per(&local, &local_stream));
        arms[1].push(per(&remote, &remote_stream));
    }
    let names = [
        "a replica batch, every realm under the keystore",
        "a replica batch naming a realm under a remote key manager, its keys resident",
    ];
    let entries = local_stream.len() as f64;
    for (name, a) in names.iter().zip(arms.iter_mut()) {
        a.sort_by(f64::total_cmp);
        eprintln!(
            "[m26 replica batch] {name}: {:.1} us a batch of {entries} entries ({:.1}-{:.1}), {:.1} ns an entry",
            a[3] / 1_000.0,
            a[0] / 1_000.0,
            a[6] / 1_000.0,
            a[3] / entries
        );
    }
    let (l, r) = (arms[0][3], arms[1][3]);
    eprintln!("[m26 replica batch] the remote realm's start: {:+.1} us a batch ({:+.1}%)", (r - l) / 1_000.0, (r - l) / l * 100.0);
}

/// What a statement's start and a commit's key view cost through the store,
/// beside the key ring's own arms (remediation plan M26, and its review): a
/// statement or a commit pays `AtRest::resolve`, not `KeyRing::resolve`
/// alone, and a commit builds and installs a key view besides. Same binary,
/// arms interleaved, medians of seven with their ranges, the clock the
/// server's (the system time): the cache hit and `KeyRing::resolve` for a
/// realm under the local keystore, for reference; `AtRest::resolve` for a
/// statement's view of that realm; and a commit's view — made, resolved,
/// installed and taken down around nothing — each while no realm's keys are
/// remote and once a remote realm is bound. And the remote realm's own: a
/// statement's view of it resolved, its keys resident, beside the same
/// realm's graph maintenance view, whose carried set the ring registers as
/// every pass's — the registry's cost a statement's start no longer pays
/// (remediation plan L-1464). Run with
/// `cargo test --release -p engram-store --test a_key_miss_never_waits_under_a_store_lock -- --ignored --nocapture what_a_statements_start_and_a_commits_view_cost`.
#[test]
#[ignore]
fn what_a_statements_start_and_a_commits_view_cost_through_the_store() {
    use std::hint::black_box;
    const N: usize = 200_000;
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
        rng,
        KeyRingConfig::default(),
    ));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    });
    let at_rest = AtRest::new(Arc::clone(&ring), clock);
    let store = Store::with_at_rest(Arc::clone(&at_rest));
    store.put(&pfx(2), b"a", StoredValue::Plain(b"a value".to_vec())).expect("put");
    let ns = Namespace(1);
    let epoch = ring.current_epoch(Realm(2)).expect("provisioned");
    let id = KeyId::in_namespace(Realm(2), ns, epoch);
    ring.key(id).expect("resident");
    let view = statement(2);
    let per = |f: &dyn Fn(), n: usize| {
        let t = Instant::now();
        for _ in 0..n {
            f();
        }
        t.elapsed().as_nanos() as f64 / n as f64
    };
    let hit = || {
        black_box(ring.key(id).expect("a hit"));
    };
    let ring_start = || {
        black_box(ring.resolve(Realm(2), &[ns], 1).expect("nothing to resolve"));
    };
    let store_start = || {
        at_rest.resolve(&view).expect("nothing to resolve");
    };
    let commit_view = || {
        let view = statement(2);
        at_rest.resolve(&view).expect("nothing to resolve");
        with_key_view(view, || black_box(()));
    };
    let mut arms: [Vec<f64>; 10] = Default::default();
    for _ in 0..7 {
        arms[0].push(per(&hit, N));
        arms[1].push(per(&ring_start, N));
        arms[2].push(per(&store_start, N));
        arms[3].push(per(&commit_view, N));
    }
    let custodian = Arc::new(Blocking::new());
    ring.register(Arc::clone(&custodian) as Arc<dyn Custodian>);
    ring.bind_realm(Realm(1), Arc::clone(&custodian) as Arc<dyn Custodian>);
    // Realm 1's keys, made under the remote custodian and resident.
    ring.resolve(Realm(1), &[ns], 1).expect("realm 1's keys made");
    let (remote_statement, remote_pass) = (statement(1), engram_store::MaintenanceView::graph(Realm(1), ns));
    let remote_start = || {
        at_rest.resolve(&remote_statement).expect("resident");
    };
    let remote_pass_start = || {
        at_rest.resolve(&remote_pass).expect("resident");
    };
    for _ in 0..7 {
        arms[4].push(per(&ring_start, N));
        arms[5].push(per(&store_start, N));
        arms[6].push(per(&commit_view, N));
        arms[7].push(per(&hit, N));
        arms[8].push(per(&remote_start, N / 10));
        arms[9].push(per(&remote_pass_start, N / 10));
    }
    let names = [
        "the cache hit",
        "KeyRing::resolve, local keystore, no remote realm",
        "AtRest::resolve, a statement's view, no remote realm",
        "a commit's view made, resolved, installed and taken down, no remote realm",
        "KeyRing::resolve, local keystore, a remote realm bound",
        "AtRest::resolve, a statement's view, a remote realm bound",
        "a commit's view made, resolved, installed and taken down, a remote realm bound",
        "the cache hit, a remote realm bound",
        "AtRest::resolve, a statement's view of the remote realm, its keys resident",
        "AtRest::resolve, a graph maintenance view of the remote realm, its set registered with the ring",
    ];
    for (name, a) in names.iter().zip(arms.iter_mut()) {
        a.sort_by(f64::total_cmp);
        eprintln!("[statement start] {name}: {:.1} ns ({:.1}-{:.1})", a[3], a[0], a[6]);
    }
}
