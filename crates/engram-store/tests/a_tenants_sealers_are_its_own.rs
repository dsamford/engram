#![allow(clippy::disallowed_methods)]
//! A tenant's sealers are its own (L-1579): what one tenant's keys do — a
//! rotation, a reservation of nonce streams — makes no other tenant's
//! writer make a sealer again, or wait.
//!
//! The store makes a sealer for each namespace a writer shard seals under,
//! and keeps it until the keys change; each takes a nonce stream from its
//! realm generation's pool, and a pool emptied is a durable reservation of
//! the key table — over a table held to a witness, a second synced write on
//! the data volume; held to an anchor, an OpenBao round trip. Two things made
//! that reservation everyone's:
//!
//! * a rotation of any one tenant's key forgot every tenant's sealers, so
//!   after a few rotations anywhere every active tenant reserved again;
//! * a sealer was made under its writer shard's lock, so a reservation held
//!   every writer on that shard, of every tenant, for as long as it took.
//!
//! A rotation, a shred and a namespace's drop now forget their own realm's
//! sealers alone, and a sealer is made with no shard held.
//!
//! `what_a_tenants_sealers_reserve_at_a_start_and_at_a_rotation` measures how
//! often keys reserve, at 10,000 tenants, one of them writing many
//! namespaces: counts, which a debug build gives as a release one does,
//! though far more slowly. Run it with
//!
//! ```text
//! cargo test --release -p engram-store --test a_tenants_sealers_are_its_own -- --ignored --nocapture
//! ```

// THE ALLOCATOR THE SERVER RUNS ON, as every measurement here declares it:
// musl-only, as in `engram-server`.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use engram_crypto::{
    KeyEpoch, KeyError, KeyId, KeyRing, KeyRingConfig, KeyRow, KeyTable, LocalCustodian, MemoryKeyTable, ShredRecord,
    SystemKeyRng,
};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, Store, StoredValue};

/// A key table that counts every reservation of nonce streams, by realm,
/// and holds one realm's reservations until it is let go.
#[derive(Default)]
struct Counting {
    inner: MemoryKeyTable,
    reserved: Mutex<BTreeMap<Realm, u64>>,
    held: Mutex<Option<Realm>>,
    let_go: Condvar,
    waiting: AtomicUsize,
}

impl Counting {
    fn hold(&self, realm: Realm) {
        *self.held.lock().expect("held") = Some(realm);
    }
    fn let_go(&self) {
        *self.held.lock().expect("held") = None;
        self.let_go.notify_all();
    }
    /// Every reservation so far, by realm, and their sum.
    fn reservations(&self) -> (BTreeMap<Realm, u64>, u64) {
        let r = self.reserved.lock().expect("reserved").clone();
        let sum = r.values().sum();
        (r, sum)
    }
}

impl KeyTable for Counting {
    fn get(&self, id: KeyId) -> Result<Option<KeyRow>, KeyError> {
        self.inner.get(id)
    }
    fn put(&self, id: KeyId, row: KeyRow) -> Result<(), KeyError> {
        self.inner.put(id, row)
    }
    fn put_new(&self, id: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        self.inner.put_new(id, row)
    }
    fn begin_shred(&self, realm: Realm, record: ShredRecord) -> Result<(), KeyError> {
        self.inner.begin_shred(realm, record)
    }
    fn finish_shred(&self, realm: Realm) -> Result<(), KeyError> {
        self.inner.finish_shred(realm)
    }
    fn shreds(&self) -> Result<BTreeMap<Realm, ShredRecord>, KeyError> {
        self.inner.shreds()
    }
    fn begin_destroy(&self, ids: &[KeyId], at_ms: u64) -> Result<(), KeyError> {
        self.inner.begin_destroy(ids, at_ms)
    }
    fn pending_destroys(&self) -> Result<Vec<KeyId>, KeyError> {
        self.inner.pending_destroys()
    }
    fn doomed(&self, id: KeyId) -> Result<bool, KeyError> {
        self.inner.doomed(id)
    }
    fn epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError> {
        self.inner.epochs(realm)
    }
    fn keys(&self, realm: Realm) -> Result<Vec<KeyId>, KeyError> {
        self.inner.keys(realm)
    }
    fn realms(&self) -> Result<Vec<Realm>, KeyError> {
        self.inner.realms()
    }
    fn reserve_streams(&self, id: KeyId, n: u32) -> Result<std::ops::Range<u32>, KeyError> {
        *self.reserved.lock().expect("reserved").entry(id.realm).or_insert(0) += 1;
        let mut held = self.held.lock().expect("held");
        if *held == Some(id.realm) {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(30);
            while *held == Some(id.realm) && Instant::now() < deadline {
                held = self.let_go.wait_timeout(held, Duration::from_millis(50)).expect("held").0;
            }
            self.waiting.fetch_sub(1, Ordering::SeqCst);
        }
        drop(held);
        self.inner.reserve_streams(id, n)
    }
    fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_sealed_directory(dir)
    }
    fn sealed_directories(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.sealed_directories()
    }
    fn record_opt_in(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_opt_in(dir)
    }
    fn opt_ins(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.opt_ins()
    }
}

/// A key ring over `table`, reserving `block` streams at a time.
fn ring(table: &Arc<Counting>, block: u32, resident: usize) -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        Arc::clone(table) as Arc<dyn KeyTable>,
        rng,
        KeyRingConfig {
            stream_block: block,
            max_resident: resident,
            ..KeyRingConfig::default()
        },
    ))
}

fn pfx(realm: u32, ns: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(ns),
        kind: Kind::NODE,
        partition: Partition(0),
    }
}

/// How many nonce streams this thread's work in `f` was handed: one for
/// each sealer it made.
fn streams_handed_out<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let (out, trace) = engram_observe::with_trace(f);
    let n = trace.counters().get("keyring.nonce streams handed out").copied().unwrap_or(0);
    (out, n)
}

/// A rotation of one tenant's key leaves every other tenant's sealers
/// (L-1579): the store forgot every sealer it held at any tenant's rotation,
/// shred or namespace drop, so each tenant's next write made a sealer again
/// and took another stream from its key's pool — and, the pool used up, a
/// durable reservation of the key table, at a rate set by every other
/// tenant's rotations. Realm 1's writer keeps its sealer across realm 2's
/// rotation; realm 2's makes one under its new generation.
#[test]
fn a_rotation_of_one_tenants_key_leaves_every_other_tenants_sealers() {
    let table = Arc::new(Counting::default());
    let ar = AtRest::new(ring(&table, 64, 1024), Arc::new(|| 1_000));
    let store = Store::with_at_rest(Arc::clone(&ar));
    let write = |realm: u32, i: u32| {
        store.put(&pfx(realm, 1), &i.to_be_bytes(), StoredValue::Plain(vec![7; 16])).expect("put");
    };
    let ((), first) = streams_handed_out(|| {
        write(1, 0);
        write(2, 0);
    });
    assert_eq!(first, 2, "the control: each tenant's first write made a sealer");
    ar.rotate(Realm(2)).expect("realm 2's key rotated");
    let ((), kept) = streams_handed_out(|| write(1, 1));
    assert_eq!(kept, 0, "realm 2's rotation made realm 1's writer make its sealer again");
    let ((), rotated) = streams_handed_out(|| write(2, 1));
    assert_eq!(rotated, 1, "realm 2's writer did not make a sealer under its new generation");
    // And so for a shred.
    ar.shred(Realm(2)).expect("realm 2 shredded");
    let ((), kept) = streams_handed_out(|| write(1, 2));
    assert_eq!(kept, 0, "realm 2's shred made realm 1's writer make its sealer again");
}

/// One tenant's sealer reserving its key's nonce streams holds no other
/// tenant's writer on its shard (L-1579): the sealer was made under its
/// writer shard's lock, so while realm 100's reservation waited — over a
/// witnessed table a synced write on the data volume, over an anchored one
/// an OpenBao round trip — every writer of every tenant whose thread maps to
/// that shard waited with it. Realm 100's reservation is held; 48 writers,
/// each of a tenant of its own, write meanwhile, some of them on its shard.
#[test]
fn one_tenants_reservation_holds_no_other_tenants_writer_on_its_shard() {
    const OTHERS: u32 = 48;
    let table = Arc::new(Counting::default());
    let ar = AtRest::new(ring(&table, 64, 1024), Arc::new(|| 1_000));
    let store = Store::with_at_rest(Arc::clone(&ar));
    table.hold(Realm(100));
    let held = {
        let store = store.clone();
        std::thread::spawn(move || store.put(&pfx(100, 1), b"held", StoredValue::Plain(vec![7; 16])))
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while table.waiting.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the fixture: realm 100's reservation never began");
        std::thread::sleep(Duration::from_millis(1));
    }
    let (done, finished) = mpsc::channel();
    let writers: Vec<_> = (1..=OTHERS)
        .map(|realm| {
            let (store, done) = (store.clone(), done.clone());
            std::thread::spawn(move || {
                let wrote = store.put(&pfx(realm, 1), b"other", StoredValue::Plain(vec![7; 16]));
                let _ = done.send((realm, wrote.is_ok()));
            })
        })
        .collect();
    drop(done);
    let until = Instant::now() + Duration::from_secs(5);
    let mut wrote = BTreeSet::new();
    while wrote.len() < OTHERS as usize {
        let Ok((realm, ok)) = finished.recv_timeout(until.saturating_duration_since(Instant::now())) else {
            break;
        };
        assert!(ok, "realm {realm}'s write was refused");
        wrote.insert(realm);
    }
    let waited: Vec<u32> = (1..=OTHERS).filter(|r| !wrote.contains(r)).collect();
    table.let_go();
    assert!(held.join().expect("the held writer").is_ok(), "realm 100's write, let go, was refused");
    for w in writers {
        w.join().expect("a writer");
    }
    assert!(
        waited.is_empty(),
        "the writers of {} other tenant(s) — {waited:?} — waited on realm 100's reservation of its nonce streams",
        waited.len()
    );
}

/// How often a tenant's keys reserve nonce streams (L-1579), counted at a
/// start — sixteen writers, one on each writer shard, sealing once under
/// every namespace of 10,000 tenants, one of which writes 64 namespaces — and
/// at each rotation of a tenant's key that follows, each followed by every
/// writer sealing once more everywhere. Same binary, four arms interleaved in
/// each of three rounds: the block of nonce streams a key reserves at a time
/// (`WITNESSED_STREAM_BLOCK` as it was, 128, and as it is, 4096), and a
/// rotation that forgets every tenant's sealers (as the store did) or the
/// rotated tenant's alone (as it does). The table counts its reservations,
/// by realm; each writer's trace counts the streams it was handed — a sealer
/// made — and the values it sealed. The seal is a sidecar's, which takes
/// the same shard's sealer a write takes, without a write's log. Counts, not
/// times: a reservation's cost is the table's (a witnessed one's measured in
/// `engram-keystore`'s `what_a_witness_adds_to_a_nonce_stream_reservation`).
#[test]
#[ignore]
fn what_a_tenants_sealers_reserve_at_a_start_and_at_a_rotation() {
    const TENANTS: u32 = 10_000;
    const MANY: u32 = 64;
    const WRITERS: usize = 16;
    const ROUNDS: usize = 3;
    // The tenant of many namespaces first, then three of one namespace.
    let rotated = [Realm(1), Realm(2), Realm(3), Realm(4)];
    let namespaces = |realm: u32| if realm == 1 { MANY } else { 1 };
    #[derive(Default, Clone)]
    struct Counted {
        start: u64,
        start_many: u64,
        start_streams: u64,
        /// Each phase's time, from its writers' start to the last's end.
        took: Vec<Duration>,
        events: Vec<(u64, u64, u64)>,
    }
    let arms: [(u32, bool); 4] = [(128, true), (4096, true), (128, false), (4096, false)];
    let mut results: BTreeMap<(u32, bool), Vec<Counted>> = BTreeMap::new();
    for round in 0..ROUNDS {
        for &(block, everyone) in &arms {
            let table = Arc::new(Counting::default());
            // The server's default of resident keys, `[keys] max_resident_keys`.
            let ar = AtRest::new(ring(&table, block, KeyRingConfig::default().max_resident), Arc::new(|| 1_000));
            let phases = 1 + rotated.len();
            let start = Arc::new(Barrier::new(WRITERS + 1));
            let end = Arc::new(Barrier::new(WRITERS + 1));
            let writers: Vec<_> = (0..WRITERS)
                .map(|_| {
                    let (ar, start, end) = (Arc::clone(&ar), Arc::clone(&start), Arc::clone(&end));
                    // A seal refused is counted, never a panic: a writer that
                    // stopped would leave the others at the barrier.
                    std::thread::spawn(move || {
                        let mut streams = Vec::with_capacity(phases);
                        let mut refused = Vec::new();
                        for _ in 0..phases {
                            start.wait();
                            let ((), n) = streams_handed_out(|| {
                                for realm in 1..=TENANTS {
                                    for ns in 1..=namespaces(realm) {
                                        if let Err(e) =
                                            ar.seal_sidecar(Realm(realm), Namespace(ns), b"what-a-tenants-sealers-reserve", &[7; 16])
                                        {
                                            refused.push(format!("realm {realm}, namespace {ns}: {e:?}"));
                                        }
                                    }
                                }
                            });
                            streams.push(n);
                            end.wait();
                        }
                        (streams, refused)
                    })
                })
                .collect();
            let mut counted = Counted::default();
            let mut before = 0;
            let mut before_many = 0;
            for phase in 0..phases {
                if phase > 0 {
                    let realm = rotated[phase - 1];
                    ar.rotate(realm).expect("a rotation");
                    if everyone {
                        // What a rotation did: every tenant's sealers forgotten.
                        ar.keys_changed();
                    }
                }
                let t = Instant::now();
                start.wait();
                end.wait();
                counted.took.push(t.elapsed());
                let (by_realm, sum) = table.reservations();
                let many = by_realm.get(&Realm(1)).copied().unwrap_or(0);
                if phase == 0 {
                    counted.start = sum;
                    counted.start_many = many;
                } else {
                    counted.events.push((sum - before, many - before_many, 0));
                }
                before = sum;
                before_many = many;
            }
            let (streams, refused): (Vec<Vec<u64>>, Vec<Vec<String>>) =
                writers.into_iter().map(|w| w.join().expect("a writer")).unzip();
            let refused: Vec<String> = refused.into_iter().flatten().collect();
            assert!(refused.is_empty(), "{} seal(s) refused, the first: {:?}", refused.len(), refused.first());
            counted.start_streams = streams.iter().map(|s| s[0]).sum();
            for (e, event) in counted.events.iter_mut().enumerate() {
                event.2 = streams.iter().map(|s| s[e + 1]).sum();
            }
            eprintln!(
                "[sealers] round {round}, block {block}, a rotation forgets {}: at the start {} reservations ({} of the \
                 tenant of {MANY} namespaces), {} streams; at each rotation (reservations, of them the tenant of \
                 {MANY} namespaces', streams): {:?}; each phase took {:?}",
                if everyone { "every tenant's sealers" } else { "its own tenant's" },
                counted.start,
                counted.start_many,
                counted.start_streams,
                counted.events,
                counted.took
            );
            results.entry((block, everyone)).or_default().push(counted);
        }
    }
    for (&(block, everyone), rounds) in &results {
        let median = |mut v: Vec<u64>| {
            v.sort_unstable();
            (v[v.len() / 2], v[0], v[v.len() - 1])
        };
        let start = median(rounds.iter().map(|c| c.start).collect());
        let many = median(rounds.iter().map(|c| c.start_many).collect());
        let per_event: Vec<_> = (0..rotated.len())
            .map(|e| {
                (
                    median(rounds.iter().map(|c| c.events[e].0).collect()),
                    median(rounds.iter().map(|c| c.events[e].2).collect()),
                )
            })
            .collect();
        eprintln!(
            "[sealers] block {block}, {}: start {start:?} reservations, {many:?} of them the tenant of {MANY} \
             namespaces'; each rotation, (reservations, streams) as (median, low, high): {per_event:?}",
            if everyone { "store-wide forgetting" } else { "the tenant's own" }
        );
    }
    // The design's claim: a rotation of one tenant's key reserves only for
    // that tenant, and a block of 4096 reserves once for a tenant of 64
    // namespaces at a start.
    for c in &results[&(4096, false)] {
        assert_eq!(c.start_many, 1, "the tenant of {MANY} namespaces reserved {} times at a start", c.start_many);
        for (e, (n, _, _)) in c.events.iter().enumerate() {
            assert_eq!(*n, 1, "rotation {e} reserved {n} times, not once for its own tenant");
        }
    }
}
