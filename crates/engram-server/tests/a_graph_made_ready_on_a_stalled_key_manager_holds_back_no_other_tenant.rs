#![allow(clippy::disallowed_methods)]
//! A graph is made ready to serve outside the lock every tenant's LOGON takes
//! (remediation plan M23, G3).
//!
//! Before a graph serves its first statement it moves its unique-constraint
//! markers under keyed digests, and that step reads the graph's sealed rows:
//! its keys are resolved first, and a tenant's key manager — a customer's,
//! over a network — may be slow to answer, or not answer at all. The step
//! ran while the resolver held the lock every tenant's HELLO, LOGON and
//! federated read goes through, so one tenant's stalled key manager held
//! every other tenant's logins for as long as it stalled; and a graph whose
//! step was done read its record outside any key view, where a key that
//! could not be had was refused by a panic that dropped the session rather
//! than the graph being refused.
//!
//! Here realm 1's keys are held by a remote key manager that can be made to
//! stall or to fail, and realm 2's by the keystore. Realm 1's first session
//! opens its graph while its key manager stalls; realm 2's session, meanwhile,
//! is answered at once. And a graph whose key manager fails is refused, by
//! name in the log, and refused again at once for a moment rather than made
//! to wait out the same failure, then served once its key is back.
//!
//! And the edges of the step. A start whose default graph cannot be made
//! ready fails, naming the graph, rather than serving without it. The start's
//! pass over the graphs no session opened — which opens none of a shredded
//! realm or a dropped namespace — asks for one purge of the moved markers'
//! old rows, when it ends, for every graph made ready while it ran, and a
//! graph made ready after it asks at once. And an opener that panics refuses
//! the sessions waiting on it and lets go of its coordinate, so the next
//! session opens the graph afresh rather than waiting for an answer that
//! never comes; one that panics in the start's pass is refused alone, the
//! pass going on to the graphs after it and ending with its purge.
//!
//! A graph's encrypted properties are installed on it at the same step, and
//! wait on the same key manager: a graph with a column opened on a stalled
//! one — by a session or by administration — holds back no other tenant
//! either, an install administration makes meanwhile lands after the
//! opening's, and a column whose key cannot be had refuses its graph, by name
//! and remembered for a moment, and panics nothing.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_crypto::{
    Custodian, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable,
    STABLE_EPOCH, SystemKeyRng, WrappedKey, is_column_epoch,
};
use engram_cypher::Value;
use engram_graph::Graph;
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
const FAILURE: u8 = 0x7F;

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// How long realm 2's HELLO and LOGON may take while realm 1's key manager
/// stalls. A debug build on a loaded machine answers in milliseconds; one
/// parked behind the stall answers when the stall ends.
const LOGON_BOUND: Duration = Duration::from_secs(2);

/// How long any reply may take before the test calls it a stall.
const PATIENCE: Duration = Duration::from_secs(60);

/// How long a stalled unwrap waits before it gives up: past any bound here,
/// so the stall ends only when the test ends it — or, should an assertion
/// fail first, not never.
const OUTAGE: Duration = Duration::from_secs(30);

/// How long a graph refused a moment ago is refused again at once
/// (`resident::RETRY_REFUSED_AFTER`), and a margin past it.
const RETRY_PAST: Duration = Duration::from_millis(2_500);

const PEOPLE: i64 = 50;

#[derive(Default)]
struct Gate {
    stalled: bool,
    /// Stall the start's pass only: an unwrap on its thread.
    stall_pass: bool,
    /// Panic at the next unwrap, once it is past any stall.
    panics: bool,
    failing: bool,
    /// Fail only the unwraps of the keys a realm's values are sealed under
    /// ([`seals_values`]), and answer the rest.
    failing_values: bool,
    /// Fail only the unwraps of this one of the realm's data generations,
    /// and answer the rest: what a key manager that lost that generation's
    /// key answers.
    failing_generation: Option<u32>,
    waiting: usize,
    asked: usize,
}

impl Gate {
    /// Whether an unwrap made on the start's pass's thread, or not, waits.
    fn holds(&self, on_the_pass: bool) -> bool {
        self.stalled || (self.stall_pass && on_the_pass)
    }
}

/// The thread the start's pass over every graph's markers runs on, as the
/// server names it.
const PASS_THREAD: &str = "marker-keying";

/// Realm 1's key manager, or another tenant's, in another process: the
/// keystore's custodian under a name of its own, saying an unwrap is a round
/// trip, that can be made to stall until it is released, to fail every
/// unwrap, or to panic in one. Or, [`Remote::local`], one in this process,
/// whose keys are unwrapped wherever they are first needed.
struct Remote {
    name: &'static str,
    /// Whether it says an unwrap is a round trip ([`Custodian::is_remote`]).
    remote: bool,
    inner: LocalCustodian,
    gate: Mutex<Gate>,
    moved: Condvar,
}

impl Remote {
    fn new(rng: Arc<SystemKeyRng>) -> Remote {
        Remote::named("remote:customer", rng)
    }

    /// Another tenant's key manager: one per realm, each its own name.
    fn named(name: &'static str, rng: Arc<SystemKeyRng>) -> Remote {
        Remote {
            name,
            remote: true,
            inner: LocalCustodian::new(vec![(1, [8; 32])], rng),
            gate: Mutex::new(Gate::default()),
            moved: Condvar::new(),
        }
    }

    /// A tenant's key manager in this process: not remote, so a statement
    /// or a pass resolves none of its keys at its start, and each is
    /// unwrapped where it is first needed — in the middle of a step too.
    fn local(name: &'static str, rng: Arc<SystemKeyRng>) -> Remote {
        Remote {
            remote: false,
            ..Remote::named(name, rng)
        }
    }

    fn stall(&self) {
        self.gate.lock().expect("gate").stalled = true;
    }

    /// Stall the start's pass when it asks, and nothing else: the start
    /// itself, on the thread that starts the server, is answered.
    fn stall_the_pass(&self) {
        self.gate.lock().expect("gate").stall_pass = true;
    }

    /// The next unwrap — a stalled one, once released — panics, as a key
    /// manager's client with a bug in it would, mid-answer.
    fn panic_once(&self) {
        self.gate.lock().expect("gate").panics = true;
    }

    fn release(&self) {
        let mut g = self.gate.lock().expect("gate");
        g.stalled = false;
        g.stall_pass = false;
        drop(g);
        self.moved.notify_all();
    }

    fn fail(&self, failing: bool) {
        self.gate.lock().expect("gate").failing = failing;
    }

    /// Fail every unwrap of a key the realm's values are sealed under, and
    /// answer the rest — its namespace's own key among them, which its
    /// dictionary's names are hashed under: so a graph's names are found,
    /// and none of its values, read from the files, opens.
    fn fail_values(&self, failing: bool) {
        self.gate.lock().expect("gate").failing_values = failing;
    }

    /// Fail every unwrap of the realm's data generation `epoch`, and answer
    /// the rest.
    fn fail_generation(&self, epoch: Option<u32>) {
        self.gate.lock().expect("gate").failing_generation = epoch;
    }

    fn asked(&self) -> usize {
        self.gate.lock().expect("gate").asked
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
}

impl Custodian for Remote {
    fn name(&self) -> &str {
        self.name
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        self.remote
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let mut w = self.inner.wrap(id, material)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        let mut g = self.gate.lock().expect("gate");
        g.asked += 1;
        let lost = g.failing_generation.is_some_and(|lost| seals_values(id) && id.epoch.0 == lost);
        if g.failing || (g.failing_values && seals_values(id)) || lost {
            return Err(KeyError::Unavailable {
                detail: "the key manager is not answering".into(),
            });
        }
        let on_the_pass = std::thread::current().name() == Some(PASS_THREAD);
        if g.holds(on_the_pass) {
            g.waiting += 1;
            self.moved.notify_all();
            let (woken, t) = self.moved.wait_timeout_while(g, OUTAGE, |g| g.holds(on_the_pass)).expect("gate");
            g = woken;
            g.waiting -= 1;
            // Released into a failure: a key manager that stopped
            // answering while the unwrap waited on it.
            if (t.timed_out() && g.holds(on_the_pass)) || g.failing {
                return Err(KeyError::Unavailable {
                    detail: "the key manager did not answer".into(),
                });
            }
        }
        if std::mem::take(&mut g.panics) {
            // Let go of first, so the gate is not poisoned for what follows.
            drop(g);
            panic!("the key manager's client panicked mid-answer");
        }
        drop(g);
        self.inner.unwrap(id, wrapped)
    }
}

/// Whether `id` is one of a realm's data generations: what its namespaces'
/// values are sealed under, each with the namespace's own key — not that
/// key, the realm's stable key or a column key.
fn seals_values(id: KeyId) -> bool {
    id.ns.is_none() && id.epoch != STABLE_EPOCH && !is_column_epoch(id.epoch)
}

/// Ends any stall when the test ends, passed or not, so nothing it held
/// waits out [`OUTAGE`].
struct Released(Arc<Remote>);

impl Drop for Released {
    fn drop(&mut self) {
        self.0.gate.lock().unwrap_or_else(|e| e.into_inner()).panics = false;
        // Answering again before the release, so what it wakes is answered.
        self.0.fail(false);
        self.0.fail_values(false);
        self.0.fail_generation(None);
        self.0.release();
    }
}

/// A store sealed at rest, its values in segment files: realm 1's graph —
/// its people under a unique constraint — keyed by [`Remote`], realm 2's by
/// the keystore.
struct Rig {
    store: Store,
    ring: Arc<KeyRing>,
    custodian: Arc<Remote>,
    dir: PathBuf,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_file(self.dir.with_extension("pw.phc"));
    }
}

fn ddl(g: &Graph, q: &str) {
    let s = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    engram_graph::run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

impl Rig {
    /// With realm 1's step already done and recorded when `finished`.
    fn new(name: &str, finished: bool) -> Rig {
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
            rng.clone(),
            KeyRingConfig::default(),
        ));
        let custodian = Arc::new(Remote::new(rng));
        ring.register(Arc::clone(&custodian) as Arc<dyn Custodian>);
        ring.bind_realm(Realm(1), Arc::clone(&custodian) as Arc<dyn Custodian>);
        let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
        let people = Graph::new(store.clone(), Realm(1), Namespace(1));
        ddl(&people, "CREATE CONSTRAINT person_national_id FOR (p:Person) REQUIRE p.nid IS UNIQUE");
        ddl(&people, &format!("UNWIND range(1, {PEOPLE}) AS i CREATE (:Person {{nid: 'SSN-' + toString(i)}})"));
        if finished {
            people.key_constraint_markers().expect("the step, recorded");
        }
        drop(people);
        ddl(&Graph::new(store.clone(), Realm(2), Namespace(1)), "UNWIND range(1, 10) AS i CREATE (:Item {k: i})");
        let dir = std::env::temp_dir().join(format!("engram-srv-m23-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        store.into_paged(&dir, 64 << 10).expect("into paged");
        Rig {
            store,
            ring,
            custodian,
            dir,
        }
    }

    /// Realm 1's keys gone from the ring, as a cache bounded by a share
    /// lets them go: opening its graph now asks its key manager. After the
    /// start, which unwraps every key of a remote realm.
    fn evicted(&self) {
        self.ring.evict(Realm(1));
    }

    /// The store served, realm 2's graph the default, on two workers: one
    /// for each tenant's session.
    fn host(&self) -> Host {
        let served = self.store.clone();
        Host::start(
            move || (served, Realm(2), Namespace(1)),
            ServerConfig {
                workers: 2,
                read_timeout: None,
                ..ServerConfig::default()
            },
            HostOptions::default(),
        )
        .expect("the host boots")
    }

    /// The store served with authentication, on `workers` workers, to two
    /// tenants: realm 2's graph the default, read by `bob`, and realm 1's,
    /// read by `alice`. The share of the workers divides them.
    fn secured_host(&self, workers: usize) -> Host {
        let phc = engram_authz::hash_password("pw", &SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let verifier = self.dir.with_extension("pw.phc");
        std::fs::write(&verifier, format!("{phc}\n")).expect("write");
        let verifier = format!("'file:{}'", verifier.display());
        let mut text = String::from(
            "[auth]\nadmin_step_up = false\nunauthenticated_per_source = 64\n\n\
             [[namespace]]\nrealm = 1\nnamespace = 1\n\n",
        );
        for (who, realm) in [("alice", 1), ("bob", 2)] {
            text.push_str(&format!(
                "[[auth.role]]\nname = \"reader{realm}\"\n\
                 [[auth.grant]]\nrole = \"reader{realm}\"\naction = \"read\"\nresource = \"realm:{realm}\"\n\
                 [[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = [{realm}]\nroles = [\"reader{realm}\"]\n"
            ));
        }
        let security = engram_server::config::SecurityConfig::parse(&text).expect("the test configuration parses");
        let served = self.store.clone();
        Host::start(
            move || (served, Realm(2), Namespace(1)),
            ServerConfig {
                workers,
                security: Some(Arc::new(security)),
                read_timeout: None,
                ..ServerConfig::default()
            },
            HostOptions::default(),
        )
        .expect("the host boots")
    }
}

/// How many people each graph of an [`OptedIn`] directory holds: as many
/// markers for it to move.
const MARKED: usize = 20;

/// A directory, removed when the test ends.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A log written in the clear — each of its graphs holding [`MARKED`] people
/// under a unique constraint — opened again encrypted at rest, as the opt-in
/// opens it: every marker still under its unkeyed digest, for its graph to
/// move when it is made ready. Each remote realm has a key manager of its
/// own, which made the realm's keys when a statement first started there.
struct OptedIn {
    store: Store,
    remotes: BTreeMap<u32, Arc<Remote>>,
    // Last: the store lets go of its log before the directory goes.
    _dir: TempDir,
}

impl OptedIn {
    fn new(name: &str, graphs: &[(u32, u32)], remote: &[(u32, &'static str)]) -> OptedIn {
        let dir = TempDir(std::env::temp_dir().join(format!("engram-srv-m23-{name}-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).expect("dir");
        let wal = dir.0.join("engram.wal");
        {
            let clear = Store::open_wal(&wal).expect("a log written in the clear");
            for &(r, n) in graphs {
                let g = Graph::new(clear.clone(), Realm(r), Namespace(n));
                ddl(&g, "CREATE CONSTRAINT person_national_id FOR (p:Person) REQUIRE p.nid IS UNIQUE");
                ddl(&g, &format!("UNWIND range(1, {MARKED}) AS i CREATE (:Person {{nid: 'SSN-' + toString(i)}})"));
            }
        }
        let rng = Arc::new(SystemKeyRng::new());
        // A remote realm's key manager is asked again at every start of a
        // statement or a pass there, the store's clock standing still — so
        // the start's pass asks it too, whatever the start had resolved.
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
            rng.clone(),
            KeyRingConfig {
                remote_ttl_ms: 0,
                ..KeyRingConfig::default()
            },
        ));
        let mut remotes = BTreeMap::new();
        for &(r, name) in remote {
            let custodian = Arc::new(Remote::named(name, rng.clone()));
            ring.register(Arc::clone(&custodian) as Arc<dyn Custodian>);
            ring.bind_realm(Realm(r), Arc::clone(&custodian) as Arc<dyn Custodian>);
            remotes.insert(r, custodian);
        }
        let keys = AtRest::new(ring, Arc::new(|| 1));
        keys.set_opting_in(true);
        let store = Store::open_wal_with(&wal, Some(keys)).expect("the opt-in adopts the log");
        // A remote realm's keys are made where a statement starts, never by
        // a pass: one statement in each, as its first session would run.
        for &(r, n) in graphs.iter().filter(|(r, _)| remotes.contains_key(r)) {
            ddl(&Graph::new(store.clone(), Realm(r), Namespace(n)), "MATCH (p:Person) RETURN count(p)");
        }
        OptedIn {
            store,
            remotes,
            _dir: dir,
        }
    }

    /// A log written in the clear whose one graph, `(r, n)`, holds a person
    /// and no constraint, and one unique-constraint marker of a constraint it
    /// no longer has — a dropped one's straggler, under the unkeyed digest —
    /// opened again encrypted at rest, as the opt-in opens it.
    fn with_a_stray_marker(name: &str, (r, n): (u32, u32)) -> OptedIn {
        let dir = TempDir(std::env::temp_dir().join(format!("engram-srv-m23-{name}-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).expect("dir");
        let wal = dir.0.join("engram.wal");
        {
            let clear = Store::open_wal(&wal).expect("a log written in the clear");
            let g = Graph::new(clear.clone(), Realm(r), Namespace(n));
            ddl(&g, "CREATE (:Person {nid: 'SSN-1'})");
            // `U`, the identity of a constraint the graph does not have, and
            // a value's digest: what matters is that no constraint names it.
            let mut stray = vec![b'U'];
            stray.extend_from_slice(&[0xA5; 8]);
            stray.extend_from_slice(&[0x5A; 16]);
            let index = engram_key::KeyPrefix {
                realm: Realm(r),
                namespace: Namespace(n),
                kind: engram_key::Kind::INDEX_ENTRY,
                partition: engram_key::Partition(0),
            };
            clear
                .put(&index, &stray, engram_store::StoredValue::Plain(1u64.to_be_bytes().to_vec()))
                .expect("the stray marker");
        }
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
            rng,
            KeyRingConfig::default(),
        ));
        let keys = AtRest::new(ring, Arc::new(|| 1));
        keys.set_opting_in(true);
        let store = Store::open_wal_with(&wal, Some(keys)).expect("the opt-in adopts the log");
        OptedIn {
            store,
            remotes: BTreeMap::new(),
            _dir: dir,
        }
    }

    /// Realm 14's graph, `(14, 1)`, its [`MARKED`] people under a unique
    /// constraint written in the clear, and realm 15's as [`OptedIn::new`]
    /// writes it, keyed by a remote key manager; opened again encrypted at
    /// rest, as the opt-in opens it, into segment files. Realm 14's keys are
    /// held by a key manager in this process ([`Remote::local`]), which has
    /// lost its second data generation: everything of realm 14's is sealed
    /// in the files under its first, but for one person — the one whose
    /// unkeyed marker the step reaches last, and the last created — written
    /// again under the second into a segment of its own, and the realm is
    /// on its third, which new writes are sealed under. So the step's
    /// batches before that person's commit, and the batch that reads that
    /// person is refused its key: a step that fails after a batch committed.
    /// Returns the person's value.
    fn losing_a_generation_mid_step(name: &str) -> (OptedIn, String) {
        let dir = TempDir(std::env::temp_dir().join(format!("engram-srv-m23-{name}-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).expect("dir");
        let wal = dir.0.join("engram.wal");
        // The value whose marker the step reaches last: its markers are
        // drained in 256 slices, by the first byte of the value's digest.
        let values: Vec<String> = (1..=MARKED).map(|i| format!("SSN-{i}")).collect();
        let last = values.iter().max_by_key(|v| unkeyed_digest(v)).expect("people").clone();
        assert!(
            values.iter().any(|v| unkeyed_digest(v)[0] < unkeyed_digest(&last)[0]),
            "the fixture: every marker is in the last one's slice, so no batch commits before it"
        );
        {
            let clear = Store::open_wal(&wal).expect("a log written in the clear");
            let g = Graph::new(clear.clone(), Realm(14), Namespace(1));
            ddl(&g, "CREATE CONSTRAINT person_national_id FOR (p:Person) REQUIRE p.nid IS UNIQUE");
            // Created last, so that person's record is the graph's last node
            // row: the segment it is written again into holds nothing a read
            // of any other row of the graph's looks in.
            for v in values.iter().filter(|v| **v != last).chain([&last]) {
                ddl(&g, &format!("CREATE (:Person {{nid: '{v}', seen: false}})"));
            }
            let g = Graph::new(clear.clone(), Realm(15), Namespace(1));
            ddl(&g, "CREATE CONSTRAINT person_national_id FOR (p:Person) REQUIRE p.nid IS UNIQUE");
            ddl(&g, &format!("UNWIND range(1, {MARKED}) AS i CREATE (:Person {{nid: 'SSN-' + toString(i)}})"));
        }
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
            rng.clone(),
            KeyRingConfig {
                remote_ttl_ms: 0,
                ..KeyRingConfig::default()
            },
        ));
        let fifteen = Arc::new(Remote::named("remote:fifteen", rng.clone()));
        let fourteen = Arc::new(Remote::local("local:fourteen", rng));
        for (r, custodian) in [(15, &fifteen), (14, &fourteen)] {
            ring.register(Arc::clone(custodian) as Arc<dyn Custodian>);
            ring.bind_realm(Realm(r), Arc::clone(custodian) as Arc<dyn Custodian>);
        }
        let keys = AtRest::new(Arc::clone(&ring), Arc::new(|| 1));
        keys.set_opting_in(true);
        let store = Store::open_wal_with(&wal, Some(keys)).expect("the opt-in adopts the log");
        ddl(&Graph::new(store.clone(), Realm(15), Namespace(1)), "MATCH (p:Person) RETURN count(p)");
        ring.provision(Realm(14), 1).expect("realm 14's first generation");
        let cache = store.into_paged(&dir.0, 64 << 10).expect("into segment files, under the first");
        let at_rest = Arc::clone(store.at_rest().expect("sealed at rest"));
        let lost = ring.rotate(Realm(14), 1).expect("realm 14's second generation");
        at_rest.keys_changed_in(Realm(14));
        ddl(
            &Graph::new(store.clone(), Realm(14), Namespace(1)),
            &format!("MATCH (p:Person {{nid: '{last}'}}) SET p.seen = true"),
        );
        store.seal();
        store.spill_sealed_into(&dir.0, &cache).expect("that person into a segment of its own, under the second");
        ring.rotate(Realm(14), 1).expect("realm 14's third generation");
        at_rest.keys_changed_in(Realm(14));
        ring.evict(Realm(14));
        fourteen.fail_generation(Some(lost.0));
        let remotes = BTreeMap::from([(14, fourteen), (15, fifteen)]);
        (OptedIn { store, remotes, _dir: dir }, last)
    }

    fn remote(&self, r: u32) -> Arc<Remote> {
        Arc::clone(&self.remotes[&r])
    }

    /// [`OptedIn::start`], which boots.
    fn host(&self, default: (u32, u32), declared: &[(u32, u32)]) -> Host {
        self.start(default, declared).expect("the host boots")
    }

    /// The store served with `default` its default graph and `declared`
    /// beside it, so the start's pass runs over them. The maintenance thread
    /// takes a purge asked of the store, and here nothing wakes it — no tick
    /// within the test, no refresh, no seal — so the test takes each one.
    fn start(&self, default: (u32, u32), declared: &[(u32, u32)]) -> std::io::Result<Host> {
        let mut text = String::from("[auth]\nmode = \"off\"\n");
        for (r, n) in declared {
            text.push_str(&format!("\n[[namespace]]\nrealm = {r}\nnamespace = {n}\n"));
        }
        let security = SecurityConfig::parse(&text).expect("the configuration parses");
        let served = self.store.clone();
        Host::start(
            move || (served, Realm(default.0), Namespace(default.1)),
            ServerConfig {
                workers: 2,
                read_timeout: None,
                security: Some(Arc::new(security)),
                maintenance_tick: Duration::from_secs(3600),
                refresh_after_writes: 0,
                seal_after_versions: usize::MAX,
                ..ServerConfig::default()
            },
            HostOptions::default(),
        )
    }
}

/// Whether the log holds a line containing `needle`.
fn said(lines: &Lines, needle: &str) -> bool {
    lines.0.lock().expect("lines").iter().any(|l| l.contains(needle))
}

/// The digest a directory written without encryption keys a marker of
/// `value` under: a string's canonical form, hashed unkeyed.
fn unkeyed_digest(value: &str) -> [u8; 16] {
    let mut canon = vec![0x04];
    canon.extend_from_slice(&(value.len() as u32).to_be_bytes());
    canon.extend_from_slice(value.as_bytes());
    let mut h = blake3::Hasher::new();
    h.update(b"tuple:");
    h.update(&canon);
    h.finalize().as_bytes()[..16].try_into().expect("16")
}

/// The markers of `(r, n)`'s people still under their unkeyed digests.
fn unkeyed_people_markers(store: &Store, (r, n): (u32, u32)) -> Vec<Vec<u8>> {
    let mut h = blake3::Hasher::new();
    h.update(b"con:");
    h.update(b"person_national_id");
    let mut family = vec![b'U'];
    family.extend_from_slice(&h.finalize().as_bytes()[..8]);
    let index = engram_key::KeyPrefix {
        realm: Realm(r),
        namespace: Namespace(n),
        kind: engram_key::Kind::INDEX_ENTRY,
        partition: engram_key::Partition(0),
    };
    let view = engram_store::MaintenanceView::graph(Realm(r), Namespace(n));
    let markers = engram_store::with_key_view(Arc::clone(&view), || store.scan_bodies_prefix(&index, &family));
    assert!(view.refusal().is_none(), "the count of {r}/{n}'s unkeyed markers was refused: {:?}", view.refusal());
    markers
}

/// Whether a purge of `store`'s history is asked for within [`PATIENCE`].
fn purge_asked(store: &Store) -> bool {
    let until = Instant::now() + PATIENCE;
    while !store.take_history_purge() {
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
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

/// A HELLO naming the graph `(realm, namespace)`.
fn hello(realm: u32, ns: u32) -> Vec<u8> {
    msg(
        HELLO,
        vec![map(&[
            ("user_agent", s("m23-test/1")),
            ("realm", Value::Int(realm.into())),
            ("namespace", Value::Int(ns.into())),
        ])],
    )
}

fn logon() -> Vec<u8> {
    msg(LOGON, vec![map(&[("scheme", s("none"))])])
}

/// A LOGON as `who`, with its password.
fn logon_as(who: &str) -> Vec<u8> {
    msg(LOGON, vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])])
}

/// What a message said: its tag, and a failure's code or a record's first
/// value.
type Said = (u8, Option<Value>);

/// An in-process connection's replies, one message at a time.
struct InProcess(Connection, VecDeque<Said>);

impl InProcess {
    /// A new in-process connection, past its handshake.
    fn open(host: &Host) -> InProcess {
        let c = InProcess(host.connect().expect("an in-process connection"), VecDeque::new());
        c.0.send(DRIVER_HANDSHAKE.to_vec()).expect("send");
        let version = c.0.recv_timeout(PATIENCE).expect("the version");
        assert_eq!(version.len(), 4, "the version");
        c
    }

    fn send(&mut self, bytes: Vec<u8>) {
        self.0.send(bytes).expect("send");
    }

    /// The next message, within `within`: `Err` with what the connection
    /// said instead — nothing in time, or its close.
    fn next_within(&mut self, within: Duration) -> Result<Said, String> {
        while self.1.is_empty() {
            let bytes = self.0.recv_timeout(within).map_err(|e| format!("{e:?}"))?;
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
        Ok(self.1.pop_front().expect("a message"))
    }

    fn next(&mut self) -> Said {
        self.next_within(PATIENCE).unwrap_or_else(|e| panic!("no reply: {e}"))
    }
}

fn decoded(payload: &[u8]) -> Said {
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(payload).decode() else {
        panic!("an undecodable message");
    };
    let first = fields.into_iter().next().and_then(|f| f.into_value().ok());
    let said = match (tag, first) {
        (FAILURE, Some(Value::Map(m))) => m.get("code").cloned(),
        (RECORD, Some(Value::List(l))) => l.first().cloned(),
        _ => None,
    };
    (tag, said)
}

/// Every line the server logs, from the first test that asks.
fn logged() -> &'static Arc<Lines> {
    static LINES: OnceLock<Arc<Lines>> = OnceLock::new();
    LINES.get_or_init(|| {
        let lines = Arc::new(Lines(Mutex::new(Vec::new())));
        engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
        lines
    })
}

struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        self.0.lock().expect("lines").push(line.to_string());
    }
}

/// Realm 1's first session opens its graph while realm 1's key manager
/// stalls; realm 2's session, meanwhile, logs on within [`LOGON_BOUND`] —
/// and realm 1's is answered once its key manager is.
#[test]
fn a_tenant_whose_key_manager_stalls_its_graphs_opening_holds_back_no_other_tenants_logon() {
    let rig = Rig::new("stall", false);
    let host = rig.host();
    let _released = Released(Arc::clone(&rig.custodian));

    rig.evicted();
    rig.custodian.stall();
    let mut realm1 = InProcess::open(&host);
    realm1.send(hello(1, 1));
    assert!(
        rig.custodian.wait_for_a_waiter(PATIENCE),
        "the fixture: realm 1's graph was opened without asking its key manager"
    );

    // Realm 2's session, while realm 1's graph waits on its key manager.
    let began = Instant::now();
    let mut realm2 = InProcess::open(&host);
    realm2.send(hello(2, 1));
    let said = realm2.next_within(LOGON_BOUND).unwrap_or_else(|e| {
        panic!(
            "realm 2's HELLO was not answered within {LOGON_BOUND:?} while realm 1's key manager stalled \
             ({e}): it waited on another tenant's graph being opened"
        )
    });
    assert_eq!(said.0, SUCCESS, "realm 2's HELLO: {said:?}");
    realm2.send(logon());
    let said = realm2.next_within(LOGON_BOUND).unwrap_or_else(|e| panic!("realm 2's LOGON: {e}"));
    assert_eq!(said.0, SUCCESS, "realm 2's LOGON: {said:?}");
    assert!(
        began.elapsed() < LOGON_BOUND,
        "realm 2 logged on in {:?} while realm 1's key manager stalled",
        began.elapsed()
    );
    let mut count = msg(RUN, vec![Pack::Value(s("MATCH (i:Item) RETURN count(i)")), map(&[]), map(&[])]);
    count.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    realm2.send(count);
    assert_eq!(realm2.next().0, SUCCESS, "realm 2's RUN");
    assert_eq!(realm2.next(), (RECORD, Some(Value::Int(10))), "realm 2's items");
    assert_eq!(realm2.next().0, SUCCESS, "realm 2's PULL");

    // Realm 1's key manager answers, and its graph is served.
    rig.custodian.release();
    assert_eq!(realm1.next().0, SUCCESS, "realm 1's HELLO, once its key manager answered");
    realm1.send(logon());
    assert_eq!(realm1.next().0, SUCCESS, "realm 1's LOGON");
    drop((realm1, realm2));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// A HELLO as the standard drivers send it: it names no graph, and the
/// LOGON after it binds its principal's one realm, in the default namespace.
fn driver_hello() -> Vec<u8> {
    msg(HELLO, vec![map(&[("user_agent", s("m23-test/1"))])])
}

/// A burst of one tenant's first LOGONs while its key manager stalls holds
/// back no other tenant's. With authentication, a LOGON's graph is opened
/// when its verdict is answered: realm 1's first LOGON opens its graph and
/// waits on the key manager, and every other LOGON of realm 1 waits on that
/// opening, each on the engine worker that answers its verdict. Counted to no
/// realm — a session not yet logged on had none — eight of them held every
/// one of four workers, and realm 2's HELLO was never answered. Counted to
/// the realm their credential proved, they are held to its share of the
/// workers, and realm 2's HELLO and LOGON are answered on the worker they
/// leave, within [`LOGON_BOUND`]; once the key manager answers, every one of
/// realm 1's LOGONs is.
#[test]
fn a_burst_of_one_tenants_first_logons_on_a_stalled_key_manager_holds_back_no_other_tenants_logon() {
    a_burst_of_first_logons_holds_back_no_other_tenant("burst", || hello(1, 1), || hello(2, 1));
}

/// The same burst from drivers that name no graph in their HELLO, as the
/// standard drivers do: each LOGON binds its principal's one realm, and its
/// verdict is counted to that realm though its HELLO named none. Counted by
/// the coordinate a HELLO named alone, these verdicts were counted to no
/// realm, and held every worker as before.
#[test]
fn a_burst_of_first_logons_whose_hello_names_no_graph_on_a_stalled_key_manager_holds_back_no_other_tenants_logon() {
    a_burst_of_first_logons_holds_back_no_other_tenant("burst-unnamed", driver_hello, driver_hello);
}

/// Eight first LOGONs as `alice`, realm 1, after `realm1_hello` each, while
/// realm 1's key manager stalls; then `bob`, realm 2, after `realm2_hello`,
/// answered within [`LOGON_BOUND`].
fn a_burst_of_first_logons_holds_back_no_other_tenant(
    name: &str,
    realm1_hello: fn() -> Vec<u8>,
    realm2_hello: fn() -> Vec<u8>,
) {
    // Its step done and recorded, so the start's pass over the graphs whose
    // markers may need moving leaves it alone: it is first opened by a
    // LOGON below, which still asks its key manager.
    let rig = Rig::new(name, true);
    let host = rig.secured_host(4);
    let _released = Released(Arc::clone(&rig.custodian));

    rig.evicted();
    rig.custodian.stall();
    // Each HELLO and its LOGON in one send, as a driver that does not wait
    // for HELLO's answer sends them.
    let burst: Vec<InProcess> = (0..8)
        .map(|_| {
            let mut c = InProcess::open(&host);
            let mut bytes = realm1_hello();
            bytes.extend(logon_as("alice"));
            c.send(bytes);
            c
        })
        .collect();
    assert!(
        rig.custodian.wait_for_a_waiter(PATIENCE),
        "the fixture: realm 1's graph was opened without asking its key manager"
    );
    // Long enough for every worker that can take a verdict to be waiting on
    // the opening.
    std::thread::sleep(Duration::from_millis(500));

    let began = Instant::now();
    let mut realm2 = InProcess::open(&host);
    realm2.send(realm2_hello());
    let said = realm2.next_within(LOGON_BOUND).unwrap_or_else(|e| {
        panic!(
            "realm 2's HELLO was not answered within {LOGON_BOUND:?} while realm 1's LOGONs waited on its key \
             manager ({e}): they held every worker"
        )
    });
    assert_eq!(said.0, SUCCESS, "realm 2's HELLO: {said:?}");
    realm2.send(logon_as("bob"));
    let said = realm2.next_within(LOGON_BOUND).unwrap_or_else(|e| panic!("realm 2's LOGON: {e}"));
    assert_eq!(said.0, SUCCESS, "realm 2's LOGON: {said:?}");
    assert!(
        began.elapsed() < LOGON_BOUND,
        "realm 2 logged on in {:?} while realm 1's LOGONs waited on its key manager",
        began.elapsed()
    );
    let mut count = msg(RUN, vec![Pack::Value(s("MATCH (i:Item) RETURN count(i)")), map(&[]), map(&[])]);
    count.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    realm2.send(count);
    assert_eq!(realm2.next().0, SUCCESS, "realm 2's RUN");
    assert_eq!(realm2.next(), (RECORD, Some(Value::Int(10))), "realm 2's items");
    assert_eq!(realm2.next().0, SUCCESS, "realm 2's PULL");

    // Realm 1's key manager answers, and every LOGON of the burst is.
    rig.custodian.release();
    for (i, mut c) in burst.into_iter().enumerate() {
        assert_eq!(c.next().0, SUCCESS, "realm 1's HELLO {i}");
        assert_eq!(c.next().0, SUCCESS, "realm 1's LOGON {i}, once its key manager answered");
    }
    drop(realm2);
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// A graph whose step was done, opened while its key manager fails: refused,
/// and the log names it and why — never a panic that drops the session. A
/// session after it, a moment later, is refused at once without its key
/// manager being asked again; and once the key manager answers, the graph
/// is served, its constraint holding.
#[test]
fn a_graph_whose_markers_key_cannot_be_had_is_refused_by_name_and_not_asked_for_again_at_once() {
    let lines = logged();
    let rig = Rig::new("refused", true);
    let host = rig.host();
    let _released = Released(Arc::clone(&rig.custodian));

    rig.evicted();
    rig.custodian.fail(true);
    let mut first = InProcess::open(&host);
    first.send(hello(1, 1));
    let said = first.next_within(PATIENCE).unwrap_or_else(|e| {
        panic!(
            "realm 1's HELLO was answered with nothing ({e}): its session was dropped, the worker having \
             panicked over a key it could not have, rather than the graph being refused"
        )
    });
    assert_eq!(
        said,
        (FAILURE, Some(s("Neo.ClientError.Database.DatabaseNotFound"))),
        "a graph whose key could not be had"
    );
    assert!(
        lines.0.lock().expect("lines").iter().any(|l| l.contains(
            "graph 1/1 is REFUSED: its unique-constraint markers could not be keyed"
        )),
        "the log does not name the graph refused, nor why"
    );
    let asked = rig.custodian.asked();
    assert!(asked > 0, "the fixture: the graph's opening asked its key manager");

    let mut again = InProcess::open(&host);
    again.send(hello(1, 1));
    assert_eq!(again.next().0, FAILURE, "a graph refused a moment ago");
    assert_eq!(
        rig.custodian.asked(),
        asked,
        "a graph refused a moment ago asked its key manager again at once, and waited out the same failure"
    );

    rig.custodian.fail(false);
    std::thread::sleep(RETRY_PAST);
    let mut served = InProcess::open(&host);
    served.send(hello(1, 1));
    assert_eq!(served.next().0, SUCCESS, "realm 1's graph, once its key manager answered");
    served.send(logon());
    assert_eq!(served.next().0, SUCCESS, "LOGON");
    let mut dup = msg(RUN, vec![Pack::Value(s("CREATE (:Person {nid: 'SSN-7'})")), map(&[]), map(&[])]);
    dup.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    served.send(dup);
    assert_eq!(
        served.next(),
        (FAILURE, Some(s("Neo.ClientError.Schema.ConstraintValidationFailed"))),
        "a duplicate, once the graph is served"
    );
    drop((first, again, served));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// A start whose default graph cannot be made ready — its tenant's key
/// manager failing, so its markers cannot be keyed — fails, naming the graph
/// and saying why: a start needs its default graph's keys as it needs its
/// log's, and a graph served past the failure would keep its values'
/// unkeyed digests on disk, unsaid.
#[test]
fn a_start_whose_default_graphs_markers_cannot_be_keyed_fails_by_name() {
    let lines = logged();
    let rig = OptedIn::new("default", &[(31, 1)], &[(31, "remote:thirty-one")]);
    let custodian = rig.remote(31);
    let _released = Released(Arc::clone(&custodian));
    custodian.fail(true);

    let refused = match rig.start((31, 1), &[]) {
        Ok(host) => {
            let _ = host.shutdown(Duration::from_secs(10));
            panic!("a start served its default graph 31/1, whose unique-constraint markers could not be keyed");
        }
        Err(e) => e.to_string(),
    };
    assert!(custodian.asked() > 0, "the fixture: the start never asked realm 31's key manager");
    assert!(
        refused.contains("the default graph 31/1 cannot be served"),
        "the start's refusal does not name its default graph: {refused}"
    );
    assert!(
        said(lines, "graph 31/1 is REFUSED: its unique-constraint markers could not be keyed"),
        "the log does not say why the default graph could not be served"
    );
}

/// What a move of the markers deletes stays in the files until a compaction
/// rewrites them. One purge is asked when the start's pass ends, for every
/// graph made ready while it ran — the default graph at the start, and the
/// pass's own — rather than a rewrite of every segment for each of them; and
/// a graph made ready after it, here one the pass could not key, asks at once.
#[test]
fn the_starts_pass_asks_for_one_purge_when_it_ends_and_a_graph_keyed_after_it_asks_at_once() {
    let lines = logged();
    // Realm 12's graph the default, realm 11's two keyed by the keystore;
    // realm 13's key manager fails through the start, and realm 15's holds
    // the start's pass at the last graph it reaches.
    let rig = OptedIn::new(
        "purges",
        &[(11, 1), (11, 2), (12, 1), (13, 1), (15, 1)],
        &[(13, "remote:thirteen"), (15, "remote:fifteen")],
    );
    let (thirteen, fifteen) = (rig.remote(13), rig.remote(15));
    let _released = (Released(Arc::clone(&thirteen)), Released(Arc::clone(&fifteen)));
    thirteen.fail(true);
    fifteen.stall_the_pass();
    assert!(!rig.store.take_history_purge(), "the fixture: a purge was asked before the start");

    let host = rig.host((12, 1), &[(11, 1), (11, 2), (13, 1), (15, 1)]);
    assert!(
        fifteen.wait_for_a_waiter(PATIENCE),
        "the fixture: the start's pass never asked realm 15's key manager"
    );
    let moved = |g: &str| format!("graph {g}: moved {MARKED} unique-constraint marker(s)");
    for line in [moved("12/1"), moved("11/1"), moved("11/2"), "graph 13/1 is REFUSED".to_string()] {
        assert!(said(lines, &line), "the fixture: the log does not say `{line}` before the pass's last graph");
    }
    assert!(
        !rig.store.take_history_purge(),
        "graphs made ready while the start's pass ran asked for a purge before it ended: a rewrite of every \
         segment for each graph, rather than one for the pass"
    );

    fifteen.release();
    assert!(
        purge_asked(&rig.store),
        "the start's pass ended without asking for a purge of the rows its moves deleted"
    );
    assert!(
        said(lines, &moved("15/1")),
        "the purge was asked before the pass's last graph had moved its markers"
    );

    // Realm 13's graph, which the pass could not key, made ready by a session
    // once its key manager answers: after the pass, so it asks at once.
    thirteen.fail(false);
    std::thread::sleep(RETRY_PAST);
    let mut late = InProcess::open(&host);
    late.send(hello(13, 1));
    assert_eq!(late.next().0, SUCCESS, "realm 13's HELLO");
    late.send(logon());
    assert_eq!(late.next().0, SUCCESS, "realm 13's LOGON, its key manager answering");
    assert!(
        said(lines, &moved("13/1")),
        "the fixture: realm 13's graph moved no markers when it was opened"
    );
    assert!(
        rig.store.take_history_purge(),
        "a graph made ready after the start's pass moved its markers and asked for no purge: their old rows, \
         under the unkeyed digests, stay in the files until some other compaction"
    );
    drop(late);
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// A graph whose unkeyed markers are all of no constraint — a dropped one's
/// stragglers — moves none when it is made ready, and deletes them: digests
/// of values, which stay in the files until a history purge. The step owes
/// that purge beside the log before its deletes commit, but the server asked
/// for it only when the step moved markers, so a running server kept the
/// deleted digests in its files until a restart or an unrelated purge (ledger
/// L-1867). It is asked whenever the step deleted anything.
#[test]
fn a_graph_whose_keying_deletes_only_stray_markers_asks_for_its_purge_in_process() {
    let rig = OptedIn::with_a_stray_marker("strays", (31, 1));
    assert!(!rig.store.take_history_purge(), "the fixture: a purge was asked before the start");
    let host = rig.host((31, 1), &[]);
    assert!(
        purge_asked(&rig.store),
        "a graph made ready whose keying deleted only stray markers asked for no purge: the deleted digests stay in \
         the files of a running server until a restart"
    );
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// A graph whose step fails AFTER A BATCH COMMITTED, in the start's pass —
/// here realm 14's, whose key manager has lost the generation one of its
/// people was written under, which the step's last batch reads — is refused,
/// and the batches that committed deleted their unkeyed rows, which stay in
/// the files until a purge. The step owed that purge before its first batch
/// committed and handed it on as it failed: it is asked once the pass ends,
/// not at once — while realm 15's graph holds the pass — and not never. Here
/// it is the only purge owed: the default graph holds nothing, and realm 15's
/// key manager fails when the pass is let go, so its graph moves nothing.
///
/// And the batch whose read was refused commits nothing. The step read the
/// person's record as absent, took the person's marker for a stale one and
/// deleted it, writing no keyed marker in its place, and committed that:
/// once the key was back, the step found nothing of that person's left to
/// move, and a duplicate of the person's value was admitted.
#[test]
fn a_starts_pass_whose_step_fails_after_a_committed_batch_asks_for_its_purge_when_the_pass_ends() {
    let lines = logged();
    let (rig, last) = OptedIn::losing_a_generation_mid_step("failed-mid-step");
    let (fourteen, fifteen) = (rig.remote(14), rig.remote(15));
    let _released = (Released(Arc::clone(&fourteen)), Released(Arc::clone(&fifteen)));
    fifteen.stall_the_pass();
    assert_eq!(unkeyed_people_markers(&rig.store, (14, 1)).len(), MARKED, "the fixture: realm 14's markers unmoved");
    assert!(!rig.store.take_history_purge(), "the fixture: a purge was asked before the start");

    let host = rig.host((12, 1), &[(14, 1), (15, 1)]);
    assert!(
        fifteen.wait_for_a_waiter(PATIENCE),
        "the fixture: the start's pass never asked realm 15's key manager"
    );
    assert!(
        said(lines, "graph 14/1 is REFUSED: its unique-constraint markers could not be keyed"),
        "the fixture: realm 14's step was not refused before the pass's last graph"
    );
    assert!(
        said(lines, "the key is unavailable: the key manager is not answering"),
        "the fixture: realm 14's step was refused for something other than its lost key"
    );
    let left = unkeyed_people_markers(&rig.store, (14, 1));
    assert!(
        left.len() < MARKED,
        "the fixture: realm 14's step left all its {MARKED} markers unmoved, so no batch committed before it failed"
    );
    assert!(
        left.iter().any(|m| m.ends_with(&unkeyed_digest(&last))),
        "the batch refused the key of `{last}`'s record committed: it read the record as absent, deleted the \
         person's marker as a stale one, and keyed none in its place ({} of {MARKED} markers left unmoved)",
        left.len()
    );
    assert!(
        !rig.store.take_history_purge(),
        "a step that failed after a batch committed asked for its purge at once, while the start's pass ran: a \
         rewrite of every segment for one graph, rather than one for the pass"
    );

    fifteen.fail(true);
    fifteen.release();
    assert!(
        purge_asked(&rig.store),
        "the start's pass ended without asking for the purge its failed step owed: the rows its committed batches \
         deleted, under the unkeyed digests, stay in the files"
    );
    assert!(
        said(lines, "graph 15/1 is REFUSED"),
        "the fixture: realm 15's graph was keyed when the pass was let go, so its own purge was owed too"
    );

    // Realm 14's key manager answers again: its graph, made ready by a
    // session, moves what was left, and the person's value stays unique.
    fourteen.fail_generation(None);
    std::thread::sleep(RETRY_PAST);
    let mut late = InProcess::open(&host);
    late.send(hello(14, 1));
    assert_eq!(late.next().0, SUCCESS, "realm 14's HELLO, its key manager answering");
    late.send(logon());
    assert_eq!(late.next().0, SUCCESS, "realm 14's LOGON");
    assert!(unkeyed_people_markers(&rig.store, (14, 1)).is_empty(), "the step left a marker unmoved once its key was back");
    let mut dup = msg(RUN, vec![Pack::Value(s(&format!("CREATE (:Person {{nid: '{last}'}})"))), map(&[]), map(&[])]);
    dup.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    late.send(dup);
    assert_eq!(
        late.next(),
        (FAILURE, Some(s("Neo.ClientError.Schema.ConstraintValidationFailed"))),
        "a duplicate of `{last}`, whose marker the refused batch had taken for a stale one"
    );
    drop(late);
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// The start's pass opens no graph of a shredded realm or a dropped
/// namespace, whatever markers their rows hold until compaction drops them:
/// their keys are gone, and there is nothing left to serve or to move.
#[test]
fn the_starts_pass_opens_no_graph_of_a_shredded_realm_or_a_dropped_namespace() {
    let lines = logged();
    let rig = OptedIn::new("passed-over", &[(21, 1), (21, 2), (22, 1)], &[]);
    let keys = rig.store.at_rest().expect("sealed at rest");
    // Each given keys of its own to destroy, by a write under the opt-in.
    for (r, n) in [(21, 2), (22, 1)] {
        ddl(&Graph::new(rig.store.clone(), Realm(r), Namespace(n)), "CREATE (:Sealed)");
    }
    keys.shred(Realm(22)).expect("realm 22 shredded");
    keys.drop_namespace(Realm(21), Namespace(2), &[]).expect("namespace 21/2 dropped");
    let _ = rig.store.take_history_purge();

    let host = rig.host((21, 1), &[(21, 2), (22, 1)]);
    // The pass has ended once it asks for its purge: the default graph moved
    // its markers at the start.
    assert!(purge_asked(&rig.store), "the fixture: the start's pass never ended");
    let held: Vec<(Realm, Namespace)> = host.graphs().iter().map(|g| g.coordinate()).collect();
    for gone in [(Realm(22), Namespace(1)), (Realm(21), Namespace(2))] {
        assert!(
            !held.contains(&gone),
            "the start's pass opened {gone:?}, of a realm shredded or a namespace dropped: {held:?}"
        );
    }
    let named: Vec<String> = lines
        .0
        .lock()
        .expect("lines")
        .iter()
        .filter(|l| l.contains("graph 22/1") || l.contains("graph 21/2"))
        .cloned()
        .collect();
    assert!(
        named.is_empty(),
        "the start's pass made ready a graph of a shredded realm or a dropped namespace: {named:?}"
    );
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// An opener that panics while it makes its graph ready — here its tenant's
/// key manager's client, mid-answer — refuses the sessions waiting on it, the
/// graph unavailable, rather than leaving them parked on an answer that never
/// comes; and it lets go of the coordinate, so the next session opens the
/// graph afresh and is served, as is a session waiting on that opening.
#[test]
fn an_opener_that_panics_refuses_its_waiters_and_the_next_session_opens_the_graph() {
    let rig = Rig::new("panic", false);
    let host = rig.host();
    let _released = Released(Arc::clone(&rig.custodian));

    rig.evicted();
    rig.custodian.stall();
    let mut opener = InProcess::open(&host);
    opener.send(hello(1, 1));
    assert!(
        rig.custodian.wait_for_a_waiter(PATIENCE),
        "the fixture: realm 1's graph was opened without asking its key manager"
    );
    // A second session of the graph, on the other worker, waiting on the
    // first one's opening of it.
    let mut waiter = waiting_on_the_opening(&host, (1, 1));

    rig.custodian.panic_once();
    rig.custodian.release();
    assert_eq!(
        waiter.next(),
        (FAILURE, Some(s("Neo.ClientError.Database.DatabaseNotFound"))),
        "a session waiting on an opening whose opener panicked"
    );
    // The opener's own session: its turn ended in the panic, so it is
    // answered once, with the code no driver runs again, and then ended
    // (ledger L-2268).
    assert_eq!(
        opener.next_within(PATIENCE),
        Ok((FAILURE, Some(s("Neo.DatabaseError.General.UnknownError")))),
        "the opener's session, its worker having panicked under it"
    );
    assert_eq!(
        opener.next_within(PATIENCE),
        Err("ConnectionClosed".to_string()),
        "the opener's session, once it was answered"
    );

    // The coordinate let go of: the next session opens the graph afresh,
    // asking its key manager — and one waiting on that opening, which ends
    // well, is served the graph it made ready.
    rig.custodian.stall();
    let mut next = InProcess::open(&host);
    next.send(hello(1, 1));
    assert!(
        rig.custodian.wait_for_a_waiter(PATIENCE),
        "the graph's next session, after its opener panicked, did not open it: the coordinate was left to an \
         opening that had ended"
    );
    let mut beside = waiting_on_the_opening(&host, (1, 1));
    rig.custodian.release();
    assert_eq!(next.next().0, SUCCESS, "the graph's next session, after its opener panicked");
    assert_eq!(beside.next().0, SUCCESS, "a session waiting on an opening that ended well");
    for session in [&mut next, &mut beside] {
        session.send(logon());
        assert_eq!(session.next().0, SUCCESS, "LOGON");
    }
    drop((opener, waiter, next, beside));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// A graph whose opening panics in the start's pass — its tenant's key
/// manager's client, mid-answer — is that graph's failure alone. The pass
/// goes on to the graphs after it, and still ends: its purge is asked for
/// the moves made before the panic and after it, and a graph made ready
/// after the pass asks at once. A pass the panic ended there left every
/// later graph unkeyed for the rest of the start, and every move's old rows,
/// under the unkeyed digests, in the files.
#[test]
fn a_graph_whose_opening_panics_in_the_starts_pass_holds_back_neither_the_graphs_after_it_nor_the_purge() {
    let lines = logged();
    // Realm 51's graph the default, realm 53's reached by the pass after
    // realm 52's, whose key manager panics when the pass asks it.
    let rig = OptedIn::new("pass-panic", &[(51, 1), (52, 1), (53, 1)], &[(52, "remote:fifty-two")]);
    let fifty_two = rig.remote(52);
    let _released = Released(Arc::clone(&fifty_two));
    fifty_two.stall_the_pass();
    assert!(!rig.store.take_history_purge(), "the fixture: a purge was asked before the start");

    let host = rig.host((51, 1), &[(52, 1), (53, 1)]);
    assert!(
        fifty_two.wait_for_a_waiter(PATIENCE),
        "the fixture: the start's pass never asked realm 52's key manager"
    );
    fifty_two.panic_once();
    fifty_two.release();
    assert!(
        purge_asked(&rig.store),
        "the start's pass never ended once a graph's opening panicked in it: the default graph's moved markers \
         were never purged, and no move after it asks for a purge either"
    );
    let moved = |g: &str| format!("graph {g}: moved {MARKED} unique-constraint marker(s)");
    assert!(
        said(lines, &moved("53/1")),
        "the start's pass did not key the graph after one whose opening panicked"
    );
    assert!(
        said(lines, "graph 52/1 is REFUSED: making it ready to serve panicked"),
        "the log does not name the graph whose opening panicked in the start's pass"
    );

    // Realm 52's graph, let go of by its opener, made ready by a session:
    // after the pass, so it asks at once.
    let mut late = InProcess::open(&host);
    late.send(hello(52, 1));
    assert_eq!(late.next().0, SUCCESS, "realm 52's HELLO, after its opening panicked in the start's pass");
    late.send(logon());
    assert_eq!(late.next().0, SUCCESS, "realm 52's LOGON");
    assert!(
        said(lines, &moved("52/1")),
        "the fixture: realm 52's graph moved no markers when its session opened it"
    );
    assert!(
        rig.store.take_history_purge(),
        "a graph made ready after a start's pass that a panic ended moved its markers and asked for no purge"
    );
    drop(late);
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// A new in-process session that sent a HELLO naming the graph `at`, once
/// it waits on another's opening of that graph — on `host`, so no other
/// test's session, waiting on its own host's opening, is taken for it.
fn waiting_on_the_opening(host: &Host, at: (u32, u32)) -> InProcess {
    let mut session = InProcess::open(host);
    session.send(hello(at.0, at.1));
    waited_on_the_opening(host, at, "the fixture: the session never waited on the graph's opening");
    session
}

/// Until a resolver of the graph `at` on `host` waits on its opening, for
/// [`PATIENCE`] at most; past it, `never` is the failure. Asked of `host`
/// alone: the process's count of such waits moves with every test's.
fn waited_on_the_opening(host: &Host, (realm, ns): (u32, u32), never: &str) {
    let until = Instant::now() + PATIENCE;
    while host.waiting_on_opening(Realm(realm), Namespace(ns)) == 0 {
        assert!(Instant::now() < until, "{never}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ─── A graph with encrypted columns (remediation plan M23, its first gap) ───
//
// A graph's encrypted properties are installed on it from the security
// catalogue before it serves its first statement, and installing them reads
// the graph's sealed dictionary under its keys: the same wait on its tenant's
// key manager as its markers' move, so the same place to do it — outside the
// lock every tenant's LOGON takes, under the graph's own key view.

/// How many people realm 1's graph of a [`Columned`] directory holds, each
/// with an `ssn` the catalogue encrypts.
const CARRIERS: i64 = 30;

/// A log sealed at rest whose security catalogue encrypts realm 1's `ssn`:
/// realm 1's graph, keyed by [`Remote`], holds [`CARRIERS`] people, and realm
/// 2's, keyed by the keystore, ten items. A first start's key administrator,
/// kate, made the column; every start after it opens realm 1's graph only
/// when something names it, with a column to install before it serves. Ann
/// reads realm 1, and may not decrypt; bob reads realm 2.
struct Columned {
    ring: Arc<KeyRing>,
    custodian: Arc<Remote>,
    wal: PathBuf,
    security: String,
    // Last: every store lets go of its log before the directory goes.
    dir: TempDir,
}

impl Columned {
    fn new(name: &str) -> Columned {
        let dir = TempDir(std::env::temp_dir().join(format!("engram-srv-m23-{name}-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).expect("dir");
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
            rng.clone(),
            KeyRingConfig::default(),
        ));
        let custodian = Arc::new(Remote::new(rng));
        ring.register(Arc::clone(&custodian) as Arc<dyn Custodian>);
        ring.bind_realm(Realm(1), Arc::clone(&custodian) as Arc<dyn Custodian>);
        let mut security = String::from("[auth]\nadmin_step_up = false\n\n[[namespace]]\nrealm = 1\nnamespace = 1\n");
        // Kate administers realm 1 and reads nothing: her session binds no
        // graph, so nothing she does opens one but what her statements name.
        for (who, realm, roles) in [
            ("kate", 1, "\"key_admin\", \"tenant_admin:1\""),
            ("ann", 1, "\"ones\""),
            ("bob", 2, "\"twos\""),
        ] {
            let phc = engram_authz::hash_password("pw", &SystemKeyRng::new(), (64, 1, 1)).expect("hash");
            let at = dir.0.join(format!("{who}.phc"));
            std::fs::write(&at, format!("{phc}\n")).expect("a verifier");
            security.push_str(&format!(
                "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"file:{}\"\nrealms = [{realm}]\nroles = [{roles}]\n",
                at.display().to_string().replace('\\', "/")
            ));
        }
        for (role, realm) in [("ones", 1), ("twos", 2)] {
            security.push_str(&format!(
                "[[auth.role]]\nname = \"{role}\"\n\
                 [[auth.grant]]\nrole = \"{role}\"\naction = \"read\"\nresource = \"realm:{realm}\"\n"
            ));
        }
        let rig = Columned {
            ring,
            custodian,
            wal: dir.0.join("engram.wal"),
            security,
            dir,
        };
        {
            let store = rig.store();
            ddl(
                &Graph::new(store.clone(), Realm(1), Namespace(1)),
                &format!("UNWIND range(1, {CARRIERS}) AS i CREATE (:Person {{ssn: 'SSN-' + toString(i)}})"),
            );
            ddl(&Graph::new(store.clone(), Realm(2), Namespace(1)), "UNWIND range(1, 10) AS i CREATE (:Item {k: i})");
            let host = rig.serve(store);
            let mut kate = InProcess::signed_on(&host, hello_naming_nothing(), "kate");
            kate.ok("CREATE COLUMN KEY pii ON GRAPH 1/1");
            kate.ok("ALTER PROPERTY ssn ON GRAPH 1/1 ENCRYPT WITH KEY pii");
            drop(kate);
            assert!(host.shutdown(Duration::from_secs(10)).complete(), "the first start stops");
        }
        rig
    }

    /// The log, opened under the keys.
    fn store(&self) -> Store {
        Store::open_wal_with(&self.wal, Some(AtRest::new(Arc::clone(&self.ring), Arc::new(|| 1)))).expect("the log")
    }

    /// `store` served, realm 2's graph the default, on three workers: one
    /// for each tenant's session, and one for administration's.
    fn serve(&self, store: Store) -> Host {
        let security = SecurityConfig::parse(&self.security).expect("the configuration parses");
        Host::start(
            move || (store, Realm(2), Namespace(1)),
            ServerConfig {
                workers: 3,
                read_timeout: None,
                security: Some(Arc::new(security)),
                ..ServerConfig::default()
            },
            HostOptions::default(),
        )
        .expect("the host boots")
    }

    /// The log opened again and served — see [`Columned::ready`].
    fn host(&self) -> Host {
        self.ready(self.store())
    }

    /// [`Columned::host`], its rows read from segment files sealed at rest:
    /// the log opened again and written out to them before it is served.
    /// Opened from its log alone, a store replays every value into memory in
    /// the clear, and a read of it opens nothing; read from its files, each
    /// value opens under its realm's keys as it is read — the graph's
    /// dictionary's among them.
    fn paged_host(&self) -> Host {
        let store = self.store();
        let files = self.dir.0.join("paged");
        std::fs::create_dir_all(&files).expect("dir");
        store.into_paged(&files, 64 << 10).expect("into paged");
        self.ready(store)
    }

    /// `store` served: realm 1's graph is not open until something names
    /// it, and its keys are out of the ring, as a cache bounded by a share
    /// lets them go, so opening it asks its key manager.
    fn ready(&self, store: Store) -> Host {
        let host = self.serve(store);
        assert!(
            graph_held(&host, (1, 1)).is_none(),
            "the fixture: the start opened realm 1's graph before anything named it"
        );
        self.ring.evict(Realm(1));
        host
    }
}

/// The graph `host` holds at `(realm, ns)`, if it holds one.
fn graph_held(host: &Host, (realm, ns): (u32, u32)) -> Option<Arc<Graph>> {
    host.graphs().into_iter().find(|g| g.coordinate() == (Realm(realm), Namespace(ns)))
}

/// Whether the graph `host` holds of realm 1 has `ssn` encrypted, with
/// `AUDIT READS` set as `audited` says.
fn installed(host: &Host, audited: bool) -> bool {
    graph_held(host, (1, 1)).is_some_and(|g| {
        g.is_encrypted_property("ssn") && g.column_catalog().columns.get("ssn").is_some_and(|d| d.audit_reads == audited)
    })
}

/// A HELLO naming no graph: an administrator's, whose session binds none.
fn hello_naming_nothing() -> Vec<u8> {
    msg(HELLO, vec![map(&[("user_agent", s("m23-test/1"))])])
}

/// RUN `q` and PULL all it returns.
fn run_all(q: &str) -> Vec<u8> {
    let mut b = msg(RUN, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    b
}

impl InProcess {
    /// A new in-process session of `who`, logged on after `hello`.
    fn signed_on(host: &Host, hello: Vec<u8>, who: &str) -> InProcess {
        let mut c = InProcess::open(host);
        c.send(hello);
        assert_eq!(c.next().0, SUCCESS, "{who}'s HELLO");
        c.send(logon_as(who));
        let said = c.next();
        assert_eq!(said.0, SUCCESS, "{who}'s LOGON: {said:?}");
        c
    }

    /// What `q` returns, each record's first value; a failure panics.
    fn ok(&mut self, q: &str) -> Vec<Option<Value>> {
        self.send(run_all(q));
        self.rows(q)
    }

    /// What a statement sent with [`run_all`] returns, each record's first
    /// value; a failure panics.
    fn rows(&mut self, q: &str) -> Vec<Option<Value>> {
        let said = self.next();
        assert_eq!(said.0, SUCCESS, "`{q}`: {said:?}");
        let mut rows = Vec::new();
        loop {
            match self.next() {
                (RECORD, first) => rows.push(first),
                (SUCCESS, _) => return rows,
                other => panic!("`{q}` answered {other:?}"),
            }
        }
    }
}

/// Realm 1's graph, its `ssn` encrypted, is opened by its first session while
/// realm 1's key manager stalls; realm 2's session, meanwhile, logs on within
/// [`LOGON_BOUND`]. The column is installed on the graph — under its key
/// view, its keys resolved at the start, outside the lock every LOGON takes —
/// before the graph serves anything, so realm 1's session, which may not
/// decrypt, reads none of the values once its key manager answers.
#[test]
fn a_graph_with_encrypted_columns_made_ready_on_a_stalled_key_manager_holds_back_no_other_tenant() {
    let rig = Columned::new("columns-session");
    let host = rig.host();
    let _released = Released(Arc::clone(&rig.custodian));

    rig.custodian.stall();
    let mut ann = InProcess::open(&host);
    ann.send(hello(1, 1));
    assert_eq!(ann.next().0, SUCCESS, "ann's HELLO");
    ann.send(logon_as("ann"));
    assert!(
        rig.custodian.wait_for_a_waiter(PATIENCE),
        "the fixture: realm 1's graph was opened without asking its key manager"
    );

    // Bob's session, while realm 1's graph waits on its key manager.
    let began = Instant::now();
    let mut bob = InProcess::open(&host);
    bob.send(hello(2, 1));
    let said = bob.next_within(LOGON_BOUND).unwrap_or_else(|e| panic!("bob's HELLO: {e}"));
    assert_eq!(said.0, SUCCESS, "bob's HELLO: {said:?}");
    bob.send(logon_as("bob"));
    let said = bob.next_within(LOGON_BOUND).unwrap_or_else(|e| {
        panic!(
            "bob's LOGON was not answered within {LOGON_BOUND:?} while realm 1's key manager stalled ({e}): it \
             waited on another tenant's encrypted columns being installed"
        )
    });
    assert_eq!(said.0, SUCCESS, "bob's LOGON: {said:?}");
    assert!(
        began.elapsed() < LOGON_BOUND,
        "bob logged on in {:?} while realm 1's key manager stalled",
        began.elapsed()
    );
    assert_eq!(bob.ok("MATCH (i:Item) RETURN count(i)"), vec![Some(Value::Int(10))], "bob's items");

    // Realm 1's key manager answers: its graph serves, its column installed
    // first, and ann is refused the values she may not decrypt.
    rig.custodian.release();
    let said = ann.next();
    assert_eq!(said.0, SUCCESS, "ann's LOGON, once realm 1's key manager answered: {said:?}");
    assert!(installed(&host, false), "realm 1's graph served without its encrypted column");
    ann.send(run_all("MATCH (p:Person) RETURN p.ssn LIMIT 1"));
    assert_eq!(
        ann.next(),
        (FAILURE, Some(s("Neo.ClientError.Security.Forbidden"))),
        "a session that may not decrypt was not refused an encrypted value"
    );
    drop((ann, bob));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// Realm 1's graph is opened by its first session while realm 1's key
/// manager stalls, and administration names it meanwhile — kate's `AUDIT
/// READS` on its column — and waits on that opening, as every resolver of the
/// graph does, while realm 2's session logs on. The column the opening
/// installs is the catalogue as it was when the graph was built; kate's
/// statement publishes a new one once the graph is ready, and installs it
/// after the opening's, never before, so the graph is left with `AUDIT
/// READS` set — an install that landed first would have been undone by the
/// opening's older one.
#[test]
fn a_graph_with_encrypted_columns_opened_on_a_stalled_key_manager_holds_back_no_other_tenant() {
    let rig = Columned::new("columns-admin");
    let host = rig.host();
    let _released = Released(Arc::clone(&rig.custodian));
    let mut kate = InProcess::signed_on(&host, hello_naming_nothing(), "kate");

    rig.custodian.stall();
    let mut ann = InProcess::open(&host);
    ann.send([hello(1, 1), logon_as("ann")].concat());
    assert!(
        rig.custodian.wait_for_a_waiter(PATIENCE),
        "the fixture: realm 1's graph was opened without asking its key manager"
    );
    // Ann's session is the opener, and waits on nothing: the one resolver of
    // the graph waiting on its opening, on this host, is kate's.
    kate.send(run_all("ALTER PROPERTY ssn ON GRAPH 1/1 AUDIT READS"));
    waited_on_the_opening(
        &host,
        (1, 1),
        "kate's statement never waited on the graph's opening: it waited on the lock every resolver takes, which \
         the opening held, or did not resolve the graph at all",
    );

    let began = Instant::now();
    let mut bob = InProcess::open(&host);
    bob.send(hello(2, 1));
    let said = bob.next_within(LOGON_BOUND).unwrap_or_else(|e| panic!("bob's HELLO: {e}"));
    assert_eq!(said.0, SUCCESS, "bob's HELLO: {said:?}");
    bob.send(logon_as("bob"));
    let said = bob.next_within(LOGON_BOUND).unwrap_or_else(|e| {
        panic!(
            "bob's LOGON was not answered within {LOGON_BOUND:?} while realm 1's graph was opened on a stalled \
             key manager, and administration waited on it ({e})"
        )
    });
    assert_eq!(said.0, SUCCESS, "bob's LOGON: {said:?}");
    assert!(began.elapsed() < LOGON_BOUND, "bob logged on in {:?}", began.elapsed());

    rig.custodian.release();
    assert_eq!(ann.next().0, SUCCESS, "ann's HELLO");
    assert_eq!(ann.next().0, SUCCESS, "ann's LOGON, once realm 1's key manager answered");
    kate.rows("ALTER PROPERTY ssn ON GRAPH 1/1 AUDIT READS");
    assert!(
        installed(&host, true),
        "the catalogue kate's statement published was not the one left installed: the opening's older one \
         landed after it"
    );
    drop((kate, bob, ann));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// Realm 1's graph is opened while the key its encrypted column is read
/// under cannot be had, so the column cannot be installed: the graph is
/// refused — the session told it is not available, never dropped by a panic
/// — and the log names it and why. A session a moment later is refused at
/// once, without the key manager being asked again; and once the key manager
/// answers, the graph serves, its column installed.
///
/// Twice. First with realm 1's rows read from its files, and its key manager
/// failing only the keys its values are sealed under: the name hasher's key
/// is had, so the install finds the dictionary row its property's name is
/// kept under, reads it, and the row does not open — which, read with no key
/// view, is refused by a panic, under whatever lock its reader holds. Then
/// with every unwrap failing, as a key manager that is down fails them.
#[test]
fn a_column_catalogue_whose_key_cannot_be_had_refuses_its_graph_and_panics_nothing() {
    let lines = logged();
    let rig = Columned::new("columns-values-refused");
    refused_and_then_served(lines, &rig, rig.paged_host(), "failing only its values' keys", |r, failing| {
        r.fail_values(failing)
    });
    let rig = Columned::new("columns-refused");
    refused_and_then_served(lines, &rig, rig.host(), "failing every unwrap", |r, failing| r.fail(failing));
}

/// [`a_column_catalogue_whose_key_cannot_be_had_refuses_its_graph_and_panics_nothing`]
/// on `host`, served by `rig`, with realm 1's key manager failing as `fail`
/// makes it fail — `how`, as the failures say.
fn refused_and_then_served(lines: &Lines, rig: &Columned, host: Host, how: &str, fail: impl Fn(&Remote, bool)) {
    let _released = Released(Arc::clone(&rig.custodian));
    let refusal = "graph 1/1 is REFUSED: its encrypted properties could not be installed";
    let refused_before = said_count(lines, refusal);

    fail(&rig.custodian, true);
    let mut first = InProcess::open(&host);
    first.send(hello(1, 1));
    assert_eq!(first.next().0, SUCCESS, "ann's HELLO");
    first.send(logon_as("ann"));
    let said = first.next_within(PATIENCE).unwrap_or_else(|e| {
        panic!(
            "ann's LOGON, realm 1's key manager {how}, was answered with nothing ({e}): her session was dropped, \
             the worker having panicked over a key it could not have, rather than the graph being refused"
        )
    });
    assert_eq!(
        said,
        (FAILURE, Some(s("Neo.ClientError.Database.DatabaseNotFound"))),
        "a graph whose column's key could not be had, realm 1's key manager {how}"
    );
    assert!(
        said_again(lines, refusal, refused_before),
        "the log does not name the graph refused, nor why, realm 1's key manager {how}"
    );
    assert!(graph_held(&host, (1, 1)).is_none(), "a graph whose column was not installed is held ({how})");
    let asked = rig.custodian.asked();
    assert!(asked > 0, "the fixture: the graph's opening asked its key manager ({how})");

    let mut again = InProcess::open(&host);
    again.send(hello(1, 1));
    assert_eq!(again.next().0, SUCCESS, "ann's HELLO");
    again.send(logon_as("ann"));
    assert_eq!(again.next().0, FAILURE, "a graph refused a moment ago ({how})");
    assert_eq!(
        rig.custodian.asked(),
        asked,
        "a graph refused a moment ago asked its key manager again at once, and waited out the same failure ({how})"
    );

    fail(&rig.custodian, false);
    std::thread::sleep(RETRY_PAST);
    let mut served = InProcess::signed_on(&host, hello(1, 1), "ann");
    assert!(installed(&host, false), "realm 1's graph served without its encrypted column ({how})");
    assert_eq!(served.ok("MATCH (p:Person) RETURN count(p)"), vec![Some(Value::Int(CARRIERS))]);
    drop((first, again, served));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

/// How many lines of the log contain `needle`.
fn said_count(lines: &Lines, needle: &str) -> usize {
    lines.0.lock().expect("lines").iter().filter(|l| l.contains(needle)).count()
}

/// Whether the log holds more than `before` lines containing `needle`,
/// within [`PATIENCE`]: a refusal is logged by the worker that met it, which
/// answers the session first, and one logged before is not this one.
fn said_again(lines: &Lines, needle: &str, before: usize) -> bool {
    let until = Instant::now() + PATIENCE;
    while said_count(lines, needle) <= before {
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}
