#![allow(clippy::disallowed_methods)]
//! The tenant-isolation differential (security milestone §10) — the gate that
//! would have caught §2.7, and the one the milestone treats as release-blocking.
//!
//! Isolation is proven here, not argued from the key layout. Two tenants are
//! built on ONE store, deliberately made to collide everywhere a per-graph
//! structure could be confused for another graph's:
//!
//! - the same node ids — both graphs create the same number of nodes in the
//!   same order, and ids are minted per namespace;
//! - the same label and relationship-type names, but for a label, a type and
//!   a property each tenant alone has: what tells a catalogue answered from
//!   every graph's names at once, the store's, apart from each graph's own;
//! - the same property-token NUMBERS for DIFFERENT property names — tenant A
//!   mints `name` first, tenant B mints `age` first, so A's `name` and B's `age`
//!   share a token (asserted, not assumed);
//! - both tenants' sidecars in one directory.
//!
//! A battery covering the engine's main paths — label scans, index seeks and
//! ranges, string predicates, traversals, variable-length and shortest paths,
//! aggregation, OPTIONAL MATCH, full-text search, graph algorithms, catalogue
//! procedures — runs in each tenant over a hand-written network, both of them
//! Cypher text in `support/isolation_corpora.rs`, and every answer, its
//! column names with its rows, must equal that tenant's answer on a store
//! holding it ALONE. It
//! runs resident; after a paged restart that adopts both tenants' sidecars;
//! after a second maintenance tick and restart; after a write in one tenant;
//! and after a restart that follows the write. Twice over: two realms, and
//! two namespaces of one realm.
//!
//! The same differential runs over a matrix of the configurations production
//! serves (remediation plan V1):
//!
//! - **plain, or sealed**: a sealed store seals every value at rest under its
//!   namespace's own key, from a keystore and a key table on disk as the
//!   server opens them, and keys its schema dictionary under the same key.
//!   The tenant alone is built in the same configuration. A restart opens the
//!   keystore and the table again, so what the reopened store reads, it reads
//!   under the keys the table kept. The arm is asserted, not assumed, in both
//!   directions: values were sealed and opened only on a sealed store, no
//!   schema name reaches a sealed store's log while every one reaches a plain
//!   store's, and no name of one tenant keys the same dictionary row as the
//!   same name of the other. Last, the second tenant's key is destroyed — its
//!   namespace dropped, or its realm shredded — and the first answers as it
//!   does alone while none of the second's values opens, which no answer
//!   could show: a value sealed and opened under the other tenant's key
//!   answers the same;
//! - **serial, or six wide**: a six-wide morsel executor on the shared graphs
//!   and on the graphs alone, with the floors below which nothing is split
//!   lowered so the parallel paths engage — counted where the work was handed
//!   to the workers, or the arm is vacuous. A tenant alone answers six wide
//!   exactly as it does serially;
//! - **the battery above, or the benchmark corpora**: every LSQB statement and
//!   every SNB Interactive read `engram-bench` sends, from its catalogues,
//!   bound from a colliding social network in each tenant
//!   (`support/isolation_corpora.rs`).
//!
//! `the_isolation_matrix_reduced` runs a fixed subset of the corpora in every
//! cell; `the_isolation_matrix_in_full`, ignored by default and run by name in
//! the scheduled lane, runs both batteries in full, larger, in every cell.
//! The matrix's Bolt column — the same cells, a server over Bolt in place of
//! the graph layer, sending the same networks and batteries — is the
//! server's twin of each
//! (`crates/engram-server/tests/two_tenants_over_bolt_answer_exactly_as_each_does_alone.rs`).
//!
//! Any new structure that is store-wide where it should be per-graph — the
//! class of §2.7 — changes an answer here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, KeyRng, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, ScopedExec, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_keystore::{CreateOptions, FileKeyTable, Keystore, UnlockSource};
use engram_store::{AtRest, Store};

#[path = "support/isolation_corpora.rs"]
mod corpora;

use corpora::{Flavour, HAND_A, HAND_B, HAND_BATTERY, Hand, PARALLEL, SUBSET, Social};

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "engram-isolation-{}-{}-{}",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ── The cells ───────────────────────────────────────────────────────────────

/// How a store keeps its values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keys {
    /// In the clear.
    Plain,
    /// Sealed at rest, each namespace under its own key, its dictionary keyed.
    Sealed,
}

/// How wide a statement runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Width {
    Serial,
    Six,
}

/// One configuration the differential runs in.
#[derive(Clone, Copy, Debug)]
struct Cell {
    keys: Keys,
    width: Width,
}

const PLAIN: Cell = Cell { keys: Keys::Plain, width: Width::Serial };
const SEALED: Cell = Cell { keys: Keys::Sealed, width: Width::Serial };
const PLAIN_SIX: Cell = Cell { keys: Keys::Plain, width: Width::Six };
const SEALED_SIX: Cell = Cell { keys: Keys::Sealed, width: Width::Six };

/// Every cell of the matrix.
const CELLS: [Cell; 4] = [PLAIN, SEALED, PLAIN_SIX, SEALED_SIX];

impl Cell {
    fn name(self) -> String {
        let keys = match self.keys {
            Keys::Plain => "plain",
            Keys::Sealed => "sealed",
        };
        let width = match self.width {
            Width::Serial => "serial",
            Width::Six => "six wide",
        };
        format!("{keys}, {width}")
    }
}

/// The morsel executor's width in a six-wide cell.
const WIDTH: usize = 6;

/// A morsel executor over scoped threads, as the server's is: `width`
/// workers drawing morsels from one cursor.
///
/// A trace is its thread's own, so a worker records into one of its own and
/// its counters are added to the caller's: a value a morsel opened counts as
/// it would on one thread, and a six-wide cell's counters are as complete as
/// a serial one's.
#[derive(Debug)]
struct Threads {
    width: usize,
}

impl ScopedExec for Threads {
    fn width(&self) -> usize {
        self.width
    }
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let threads = self.width.min(n).max(1);
        if threads <= 1 {
            (0..n).for_each(f);
            return;
        }
        let cursor = std::sync::atomic::AtomicUsize::new(0);
        let drain = || {
            loop {
                let i = cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= n {
                    break;
                }
                f(i);
            }
        };
        let traced = engram_observe::tracing();
        let counted: Vec<BTreeMap<String, u64>> = std::thread::scope(|s| {
            let workers: Vec<_> = (0..threads)
                .map(|_| {
                    s.spawn(|| {
                        if traced {
                            engram_observe::with_trace(drain).1.counters().clone()
                        } else {
                            drain();
                            BTreeMap::new()
                        }
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().expect("a morsel worker panicked")).collect()
        });
        for (k, by) in counted.into_iter().flatten() {
            engram_observe::count(&k, by);
        }
    }
}

/// Run `g` at `width`, as the server arms a graph when its query parallelism
/// is above one (`ENGRAM_QUERY_PARALLELISM`): the executor, the parallel
/// expand, algorithms, count fold and columnar group-by fold — and the floors
/// below which nothing is split lowered, from 256 rows and from an algorithm
/// projection's 65,536 vertices, so these small corpora take the morsel paths
/// at all. Serial puts every one back.
fn widen(g: &Graph, width: Width) {
    let six = width == Width::Six;
    g.set_exec(six.then(|| Arc::new(Threads { width: WIDTH }) as Arc<dyn ScopedExec>));
    g.set_parallel_expand(six);
    g.set_algo_parallel(six);
    g.set_parallel_fold(six);
    g.set_parallel_group_fold(six);
    g.set_parallel_min_rows(if six { 2 } else { 256 });
    g.set_algo_min_vertices(if six { 2 } else { 65_536 });
}

// ── Keys ────────────────────────────────────────────────────────────────────

/// What a key provisioned in these tests is stamped with.
const CLOCK: u64 = 1_700_000_000_000;

/// A keystore and its key table on disk, opened as the server opens them
/// (`audit::open_ring`): the root key unlocked from a file, every
/// namespace's key wrapped under it in a durable table that one opener holds
/// at a time. Each open is a new ring over the files, so a reopened store
/// reads under exactly the keys the table kept.
struct KeyFiles {
    keystore: PathBuf,
    unlock: UnlockSource,
}

impl KeyFiles {
    fn create(dir: &Path) -> KeyFiles {
        let keystore = dir.join("keystore");
        let unlock = UnlockSource::File(dir.join("unlock"));
        Keystore::create(&keystore, &unlock, None, &SystemKeyRng::new(), CreateOptions::default())
            .expect("create the keystore");
        KeyFiles { keystore, unlock }
    }

    fn at_rest(&self) -> Arc<AtRest> {
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let keystore = Keystore::open(&self.keystore, &self.unlock, None).expect("open the keystore");
        let table = FileKeyTable::open(&self.keystore.with_extension("table")).expect("open the key table");
        let ring = KeyRing::new(
            Arc::new(keystore.custodian(Arc::clone(&rng))),
            Arc::new(table),
            rng,
            KeyRingConfig::default(),
        );
        AtRest::new(Arc::new(ring), Arc::new(|| CLOCK))
    }
}

/// Where one store of a cell lives: its directory, and in a sealed cell its
/// keys, beside the data as a keys directory is.
struct Site {
    dir: TmpDir,
    keys: Option<KeyFiles>,
}

impl Site {
    fn new(cell: Cell, tag: &str) -> Site {
        let dir = TmpDir::new(tag);
        std::fs::create_dir_all(dir.path().join("data")).expect("mkdir data");
        let keys = (cell.keys == Keys::Sealed).then(|| {
            let keys = dir.path().join("keys");
            std::fs::create_dir_all(&keys).expect("mkdir keys");
            KeyFiles::create(&keys)
        });
        Site { dir, keys }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    /// A new store, sealing at rest in a sealed cell.
    fn store(&self) -> Store {
        match &self.keys {
            None => Store::new(),
            Some(k) => Store::with_at_rest(k.at_rest()),
        }
    }

    /// The store reopened from its directory, its keys opened again.
    fn reopen(&self) -> (Store, Arc<engram_store::paged::BlockCache>) {
        Store::open_paged_dir_with(&self.data(), 1 << 20, self.keys.as_ref().map(KeyFiles::at_rest))
            .expect("reopen")
    }
}

// ── Running statements ──────────────────────────────────────────────────────

fn run(g: &Graph, src: &str) -> String {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let r = run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    format!("{:?}", r.rows)
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse ddl"), BTreeMap::new()).expect("ddl");
}

/// Whether rows say anything: a statement that matched nothing answers no
/// row, or one row of zeros (a count) or of -1 (a missing path).
fn informative(rows: &[Vec<Value>]) -> bool {
    !rows.is_empty() && !rows.iter().all(|r| r.iter().all(|v| matches!(v, Value::Null | Value::Int(0 | -1))))
}

/// One battery's answers in one tenant.
struct Answers {
    /// Each statement's column names and rows.
    texts: Vec<String>,
    /// How many statements answered something.
    informative: usize,
    /// The statements that took a parallel path, by name.
    parallel: Vec<String>,
    /// Values opened at rest while it ran.
    opened: u64,
}

fn battery(phase: &str, g: &Graph, load: &Load) -> Answers {
    let mut out = Answers {
        texts: Vec::with_capacity(load.battery.len()),
        informative: 0,
        parallel: Vec::new(),
        opened: 0,
    };
    for (name, src) in &load.battery {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("{phase}: parse {name} `{src}`: {e}"));
        let (r, t) = engram_observe::with_trace(|| {
            run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("{phase}: run {name} `{src}`: {e}"))
        });
        let c = t.counters();
        if PARALLEL.iter().any(|k| c.get(*k).is_some_and(|n| *n > 0)) {
            out.parallel.push(name.clone());
        }
        out.opened += c.get("store.values opened at rest").copied().unwrap_or(0);
        out.informative += usize::from(informative(&r.rows));
        out.texts.push(format!("{:?} {:?}", r.columns, r.rows));
    }
    out
}

/// What one tenant builds and asks.
struct Load {
    coord: (Realm, Namespace),
    /// The build, as a list of steps, so two tenants can be built INTERLEAVED
    /// on one store — commit timestamps and id allocation alternate between
    /// them, the way a shared server's would.
    steps: Vec<Step>,
    /// `(name, statement)`.
    battery: Vec<(String, String)>,
    /// A write that moves some of the tenant's answers.
    late: String,
    /// The property it mints first.
    first: &'static str,
    /// Schema names its build writes: in the clear in a plain store's log,
    /// and nowhere in a sealed store's.
    names: Vec<String>,
}

/// One step of a tenant's build.
type Step = Box<dyn Fn(&Graph)>;

/// A build's statements, as steps.
fn steps(build: Vec<String>) -> Vec<Step> {
    build.into_iter().map(|src| Box::new(move |g: &Graph| ddl(g, &src)) as Step).collect()
}

// ── The hand-written corpus ─────────────────────────────────────────────────

/// The catalogue procedures, which answer from a graph's own names, by name.
/// Every battery runs them, the corpora's included: each tenant has names of
/// its own ([`corpora::own_names`]), so a catalogue answered from every
/// graph's names at once answers a tenant otherwise than it is answered
/// alone (ledger L-1251).
const CATALOGUE: [(&str, &str); 3] = [
    ("catalogue: labels", "CALL db.labels() YIELD label RETURN label ORDER BY label"),
    (
        "catalogue: relationship types",
        "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType ORDER BY relationshipType",
    ),
    (
        "catalogue: property keys",
        "CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey ORDER BY propertyKey",
    ),
];

/// [`CATALOGUE`], as a battery's `(name, statement)`s.
fn catalogue() -> impl Iterator<Item = (String, String)> {
    CATALOGUE.iter().map(|(n, q)| (n.to_string(), q.to_string()))
}

/// The hand-written network `h` and its battery, as the tenant at `coord`
/// loads them (`support/isolation_corpora.rs`, which the server's Bolt
/// column sends too).
fn hand(h: Hand, coord: (Realm, Namespace)) -> Load {
    Load {
        coord,
        steps: steps(h.build()),
        battery: HAND_BATTERY.iter().map(|q| (q.to_string(), q.to_string())).chain(catalogue()).collect(),
        late: h.late_write(),
        first: h.first,
        names: h.schema_names(),
    }
}

// ── The benchmark corpora ───────────────────────────────────────────────────

const FLAVOUR_A: Flavour = Flavour {
    tag: "a",
    seed: 11,
    hops: [1, 2, 3],
    reversed: false,
};

const FLAVOUR_B: Flavour = Flavour {
    tag: "b",
    seed: 29,
    hops: [1, 3, 4],
    reversed: true,
};

/// The persons in the default runs' networks, and in the full matrix's.
const PERSONS: usize = 24;
const PERSONS_IN_FULL: usize = 64;

/// The LSQB and SNB Interactive corpora over tenant `flavour`'s social
/// network of `persons` persons; only the statements `subset` names when
/// there is one.
fn corpora(flavour: Flavour, coord: (Realm, Namespace), persons: usize, subset: Option<&[&str]>) -> Load {
    let social = Social::generate(flavour, persons);
    let battery = social
        .statements()
        .into_iter()
        .filter(|b| subset.is_none_or(|s| s.contains(&b.name.as_str())))
        .map(|b| (b.name, b.text))
        .chain(catalogue())
        .collect();
    Load {
        coord,
        steps: steps(social.build()),
        battery,
        late: social.late_write(),
        first: social.first_property(),
        names: corpora::SCHEMA_NAMES.iter().map(|n| (*n).to_string()).collect(),
    }
}

// ── The differential ────────────────────────────────────────────────────────

fn assert_same(phase: &str, tenant: &str, load: &Load, got: &Answers, alone: &Answers) {
    assert_eq!(got.texts.len(), alone.texts.len(), "{phase}: tenant {tenant} ran another battery");
    for (((name, q), got), alone) in load.battery.iter().zip(&got.texts).zip(&alone.texts) {
        assert_eq!(
            got, alone,
            "{phase}: tenant {tenant} answered differently on a shared store than alone\n\
             statement {name}: {q}"
        );
    }
}

/// The parallel arm took the morsel paths: at least a quarter of a battery's
/// statements ran a stage on the executor, or two serial runs agreeing would
/// pass here as a six-wide one.
fn assert_engaged(phase: &str, tenant: &str, cell: Cell, got: &Answers) {
    if cell.width == Width::Six {
        assert!(
            got.parallel.len() * 4 >= got.texts.len() && !got.parallel.is_empty(),
            "{phase}: only {} of tenant {tenant}'s {} statements took a parallel path — the width arm is vacuous: {:?}",
            got.parallel.len(),
            got.texts.len(),
            got.parallel
        );
    }
}

/// A sealed store's restarted battery opened values under its keys; a plain
/// one's opened none.
fn assert_opened(phase: &str, tenant: &str, cell: Cell, got: &Answers) {
    match cell.keys {
        Keys::Sealed => assert!(got.opened > 0, "{phase}: tenant {tenant} opened no value at rest on a sealed store"),
        Keys::Plain => assert_eq!(got.opened, 0, "{phase}: tenant {tenant} opened values at rest on a plain store"),
    }
}

/// A tenant alone, on a store of its own in the cell's configuration.
fn alone(site: &Site, load: &Load, cell: Cell) -> (Graph, Store) {
    let store = site.store();
    let g = Graph::new(store.clone(), load.coord.0, load.coord.1);
    widen(&g, cell.width);
    for step in &load.steps {
        step(&g);
    }
    (g, store)
}

/// What a tenant alone answers: serially, and in a six-wide cell six wide
/// as well, which must be the same answers. Leaves it at the cell's width.
fn reference(phase: &str, tenant: &str, g: &Graph, load: &Load, cell: Cell) -> Answers {
    widen(g, Width::Serial);
    let serial = battery(phase, g, load);
    widen(g, cell.width);
    if cell.width == Width::Serial {
        return serial;
    }
    let wide = battery(phase, g, load);
    for (((name, q), wide), serial) in load.battery.iter().zip(&wide.texts).zip(&serial.texts) {
        assert_eq!(wide, serial, "{phase}: tenant {tenant} alone answered six wide unlike serially\nstatement {name}: {q}");
    }
    assert_engaged(phase, tenant, cell, &wide);
    wide
}

fn open(store: &Store, coord: (Realm, Namespace), cell: Cell) -> Graph {
    let g = Graph::new(store.clone(), coord.0, coord.1);
    g.set_persist_derived(true);
    widen(&g, cell.width);
    g
}

/// The quiescent maintenance tick, for both tenants into ONE directory: every
/// declared range index, and the derived bases.
fn maintenance_tick(dir: &std::path::Path, graphs: &[&Graph]) {
    for g in graphs {
        let props = g.declared_index_props();
        let refs: Vec<&str> = props.iter().map(String::as_str).collect();
        g.persist_indexes(dir, &refs).expect("persist indexes");
        g.persist_derived_at_stop(dir, 0);
    }
}

fn sidecars(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".idx") || n.ends_with(".dsc"))
        .collect();
    v.sort();
    v
}

/// The bodies of every schema-dictionary row the store's log wrote: a
/// family, then the name — or, keyed, its hash under the namespace's key.
fn dictionary(store: &Store) -> BTreeSet<Vec<u8>> {
    store
        .log_tail(0)
        .iter()
        .filter_map(|e| {
            let len = (u32::from_be_bytes(e.payload.get(..4)?.try_into().ok()?) & 0x7FFF_FFFF) as usize;
            let body = e.payload.get(4..4 + len)?;
            ["lbl:", "typ:", "prop:"]
                .iter()
                .any(|f| body.starts_with(f.as_bytes()))
                .then(|| body.to_vec())
        })
        .collect()
}

/// The schema names of `names` that occur anywhere in the store's log.
fn named_in_log(store: &Store, names: &[String]) -> Vec<String> {
    let log = store.log_tail(0);
    names
        .iter()
        .filter(|n| log.iter().any(|e| e.payload.windows(n.len()).any(|w| w == n.as_bytes())))
        .cloned()
        .collect()
}

/// The sealed arm is what it says, in both directions: values were sealed at
/// rest, no schema name reached the log, and each tenant's dictionary is
/// keyed under its own namespace's key, so the same name keys a different
/// row in each — on a sealed store, and on no plain one.
fn assert_keys(tag: &str, cell: Cell, shared: &Store, sealed: u64, alone: [&Store; 2], loads: [&Load; 2]) {
    let names: Vec<String> =
        loads.iter().flat_map(|l| l.names.iter().cloned()).collect::<BTreeSet<_>>().into_iter().collect();
    let (dict, dict_a, dict_b) = (dictionary(shared), dictionary(alone[0]), dictionary(alone[1]));
    assert!(!dict_a.is_empty() && !dict_b.is_empty(), "{tag}: the premise — the log holds dictionary rows");
    match cell.keys {
        Keys::Plain => {
            assert_eq!(sealed, 0, "{tag}: a plain store sealed values at rest");
            assert_eq!(named_in_log(shared, &names), names, "{tag}: the control — a plain dictionary keeps its names");
            assert_eq!(
                dict,
                dict_a.union(&dict_b).cloned().collect(),
                "{tag}: the control — a plain dictionary keys one name by the same row in both tenants"
            );
        }
        Keys::Sealed => {
            assert!(sealed > 0, "{tag}: a sealed store sealed no value at rest");
            assert_eq!(named_in_log(shared, &names), Vec::<String>::new(), "{tag}: a schema name reached a sealed log");
            assert_eq!(
                dict.len(),
                dict_a.len() + dict_b.len(),
                "{tag}: a name keyed the same dictionary row in both tenants — one key hashed two namespaces' names"
            );
        }
    }
}

/// Both tenants, each against itself alone, through every phase. Returns
/// what each answered alone, before the write.
fn two_tenants_answer_as_they_do_alone(tag: &str, cell: Cell, a: &Load, b: &Load) -> [Answers; 2] {
    let tag = &format!("{tag} ({})", cell.name());
    let (site_a, site_b) = (Site::new(cell, "alone-a"), Site::new(cell, "alone-b"));
    let ((alone_a, store_a), (alone_b, store_b)) = (alone(&site_a, a, cell), alone(&site_b, b, cell));
    let want_a = reference(&format!("{tag}/alone"), "A", &alone_a, a, cell);
    let want_b = reference(&format!("{tag}/alone"), "B", &alone_b, b, cell);
    assert_ne!(want_a.texts, want_b.texts, "{tag}: the tenants' corpora must differ, or nothing is tested");

    // ── Resident: both tenants built interleaved on one store. ──────────────
    let site = Site::new(cell, "shared");
    let store = site.store();
    let (ga, gb) = (open(&store, a.coord, cell), open(&store, b.coord, cell));
    assert_eq!(a.steps.len(), b.steps.len(), "{tag}: the builds interleave step for step");
    let ((), built) = engram_observe::with_trace(|| {
        for (sa, sb) in a.steps.iter().zip(&b.steps) {
            sa(&ga);
            sb(&gb);
        }
    });
    assert_eq!(
        ga.prop_token_peek(a.first),
        gb.prop_token_peek(b.first),
        "{tag}: the premise — A's `{}` and B's `{}` share a token number",
        a.first,
        b.first
    );
    assert_ne!(
        ga.prop_token_peek(a.first),
        gb.prop_token_peek(a.first),
        "{tag}: and the same NAME has different numbers in the two tenants"
    );
    let ids = "MATCH (p:Person) RETURN min(id(p)) AS lo, max(id(p)) AS hi";
    assert_eq!(run(&ga, ids), run(&gb, ids), "{tag}: the premise — node ids collide");
    let sealed = built.counters().get("store.values sealed at rest").copied().unwrap_or(0);
    assert_keys(tag, cell, &store, sealed, [&store_a, &store_b], [a, b]);
    let phase = format!("{tag}/resident");
    let (got_a, got_b) = (battery(&phase, &ga, a), battery(&phase, &gb, b));
    assert_same(&phase, "A", a, &got_a, &want_a);
    assert_same(&phase, "B", b, &got_b, &want_b);
    assert_engaged(&phase, "A", cell, &got_a);
    assert_engaged(&phase, "B", cell, &got_b);

    // ── Paged, then a maintenance tick writing BOTH tenants' sidecars into one
    //    directory, then a restart that adopts them — in a sealed cell under
    //    the keys the key table kept. ───────────────────────────────────────
    let dir = site.data();
    store.seal();
    let _ = store.into_paged(&dir, 1 << 20).expect("into_paged");
    maintenance_tick(&dir, &[&ga, &gb]);
    let declared = ga.declared_index_props().len() + gb.declared_index_props().len();
    // Both builds index two properties: an unreadable catalogue answers no
    // declaration, which must not pass as nothing to persist.
    assert!(declared >= 4, "{tag}: the premise — each tenant declares its range indexes, {declared} in all");
    let on_disk = sidecars(&dir);
    assert!(
        on_disk.iter().filter(|n| n.ends_with(".idx")).count() >= declared,
        "{tag}: both tenants' {declared} declared indexes are on disk side by side: {on_disk:?}"
    );
    assert_eq!(
        on_disk.iter().filter(|n| n.ends_with(".dsc")).count(),
        2,
        "{tag}: both tenants' derived bases are on disk side by side: {on_disk:?}"
    );
    drop((ga, gb));
    drop(store);

    let (store, _cache) = site.reopen();
    let (ga, gb) = (open(&store, a.coord, cell), open(&store, b.coord, cell));
    ga.adopt_derived_sidecar(&dir);
    gb.adopt_derived_sidecar(&dir);
    let phase = format!("{tag}/restarted");
    let (got_a, got_b) = (battery(&phase, &ga, a), battery(&phase, &gb, b));
    assert_same(&phase, "A", a, &got_a, &want_a);
    assert_same(&phase, "B", b, &got_b, &want_b);
    assert_opened(&phase, "A", cell, &got_a);
    assert_opened(&phase, "B", cell, &got_b);
    assert_engaged(&phase, "A", cell, &got_a);
    assert_engaged(&phase, "B", cell, &got_b);

    // ── A second tick and restart: sidecars written by a reopened store. ────
    maintenance_tick(&dir, &[&ga, &gb]);
    drop((ga, gb));
    drop(store);
    let (store, _cache) = site.reopen();
    let (ga, gb) = (open(&store, a.coord, cell), open(&store, b.coord, cell));
    ga.adopt_derived_sidecar(&dir);
    gb.adopt_derived_sidecar(&dir);
    let phase = format!("{tag}/restarted twice");
    let (got_a, got_b) = (battery(&phase, &ga, a), battery(&phase, &gb, b));
    assert_same(&phase, "A", a, &got_a, &want_a);
    assert_same(&phase, "B", b, &got_b, &want_b);

    // ── A write in B moves B's answers, exactly as it moves B-alone's, and
    //    moves none of A's. ──────────────────────────────────────────────────
    run(&gb, &b.late);
    run(&alone_b, &b.late);
    let want_b_after = reference(&format!("{tag}/alone after B wrote"), "B", &alone_b, b, cell);
    assert_ne!(want_b_after.texts, want_b.texts, "{tag}: the write is visible to B-alone");
    let phase = format!("{tag}/after B wrote");
    assert_same(&phase, "B", b, &battery(&phase, &gb, b), &want_b_after);
    assert_same(&phase, "A", a, &battery(&phase, &ga, a), &want_a);

    // ── A restart after the write: what B wrote — in a sealed cell, sealed
    //    through a ring reopened from the key table — read back from disk
    //    under the keys the table kept. ───────────────────────────────────────
    let _ = store.into_paged(&dir, 1 << 20).expect("into_paged after the write");
    maintenance_tick(&dir, &[&ga, &gb]);
    drop((ga, gb));
    drop(store);
    let (store, _cache) = site.reopen();
    let (ga, gb) = (open(&store, a.coord, cell), open(&store, b.coord, cell));
    ga.adopt_derived_sidecar(&dir);
    gb.adopt_derived_sidecar(&dir);
    let phase = format!("{tag}/restarted after B wrote");
    let (got_a, got_b) = (battery(&phase, &ga, a), battery(&phase, &gb, b));
    assert_same(&phase, "A", a, &got_a, &want_a);
    assert_same(&phase, "B", b, &got_b, &want_b_after);
    assert_opened(&phase, "A", cell, &got_a);
    assert_opened(&phase, "B", cell, &got_b);
    assert_engaged(&phase, "A", cell, &got_a);
    assert_engaged(&phase, "B", cell, &got_b);

    if cell.keys == Keys::Sealed {
        assert_destroying_b_keys_leaves_a_alone(tag, &store, [&ga, &gb], [a, b], &want_a);
    }
    [want_a, want_b]
}

/// B's key destroyed on the shared store — its namespace dropped, or its realm
/// shredded when B is a realm of its own: A answers exactly as it does alone,
/// and B's values are found shredded and none of them opens. The answers alone
/// cannot show that each tenant's values are sealed under that tenant's own
/// key: a value of B's sealed and opened under A's key answers the same. It
/// would survive the drop, though, and open here.
fn assert_destroying_b_keys_leaves_a_alone(
    tag: &str,
    store: &Store,
    [ga, gb]: [&Graph; 2],
    [a, b]: [&Load; 2],
    want_a: &Answers,
) {
    let at_rest = store.at_rest().expect("a sealed store has keys");
    let (realm, ns) = b.coord;
    if realm == a.coord.0 {
        at_rest.drop_namespace(realm, ns, &[]).expect("drop B's namespace");
    } else {
        at_rest.shred(realm).expect("shred B's realm");
    }
    let phase = format!("{tag}/after B's key was destroyed");
    assert_same(&phase, "A", a, &battery(&phase, ga, a), want_a);
    // B's statements may answer less, or fail on what reads as absent: what
    // they must not do is open anything.
    let (mut shredded, mut opened) = (0u64, 0u64);
    for (name, src) in &b.battery {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("{phase}: parse {name} `{src}`: {e}"));
        let (_, t) = engram_observe::with_trace(|| run_query(gb, &q, BTreeMap::new()));
        let c = t.counters();
        shredded += c.get("store.values found shredded").copied().unwrap_or(0);
        opened += c.get("store.values opened at rest").copied().unwrap_or(0);
    }
    assert_eq!(
        opened, 0,
        "{phase}: B's values opened after B's key was destroyed — they were sealed under another tenant's key"
    );
    assert!(shredded > 0, "{phase}: B's battery found none of B's values shredded — it read nothing at rest");
}

// ── The cells, by name ──────────────────────────────────────────────────────

const REALMS: [(Realm, Namespace); 2] = [(Realm(1), Namespace(1)), (Realm(2), Namespace(1))];
const NAMESPACES: [(Realm, Namespace); 2] = [(Realm(1), Namespace(1)), (Realm(1), Namespace(2))];

fn hand_written(tag: &str, cell: Cell, pair: [(Realm, Namespace); 2]) {
    two_tenants_answer_as_they_do_alone(tag, cell, &hand(HAND_A, pair[0]), &hand(HAND_B, pair[1]));
}

fn benchmark(tag: &str, cell: Cell, pair: [(Realm, Namespace); 2], persons: usize, subset: Option<&[&str]>) -> [Answers; 2] {
    let (a, b) = (corpora(FLAVOUR_A, pair[0], persons, subset), corpora(FLAVOUR_B, pair[1], persons, subset));
    two_tenants_answer_as_they_do_alone(tag, cell, &a, &b)
}

#[test]
fn two_realms_on_one_store_answer_exactly_as_each_does_alone() {
    hand_written("realms", PLAIN, REALMS);
}

#[test]
fn two_namespaces_of_one_realm_answer_exactly_as_each_does_alone() {
    hand_written("namespaces", PLAIN, NAMESPACES);
}

/// Two realms on one sealed store: each realm's values under its own keys.
#[test]
fn two_sealed_tenants_on_one_store_answer_exactly_as_each_does_alone() {
    hand_written("realms", SEALED, REALMS);
}

/// Two namespaces of one realm on one sealed store: each namespace's values,
/// sidecars and dictionary under its own key, though the realm is one.
#[test]
fn two_tenants_on_a_sealed_store_answer_exactly_as_each_does_alone() {
    hand_written("namespaces", SEALED, NAMESPACES);
}

#[test]
fn two_tenants_answer_as_they_do_alone_at_width_six() {
    hand_written("realms", PLAIN_SIX, REALMS);
    hand_written("namespaces", PLAIN_SIX, NAMESPACES);
}

/// Six workers opening sealed blocks at once, through one key ring per store.
#[test]
fn two_tenants_answer_as_they_do_alone_on_six_workers() {
    hand_written("realms", SEALED_SIX, REALMS);
    hand_written("namespaces", SEALED_SIX, NAMESPACES);
}

/// What ran in each tenant alone was every statement the catalogues hold,
/// and every one of them matched something on its network — so a corpus that
/// binds nothing, or a network on which the statements match nothing, fails
/// here rather than passing as an empty battery that agrees with itself.
fn assert_every_statement_answered(tag: &str, answered: &[Answers; 2], ran: usize) {
    for (tenant, alone) in ["A", "B"].iter().zip(answered) {
        assert_eq!(alone.texts.len(), ran, "{tag}: tenant {tenant} bound and ran {} of {ran} statements", alone.texts.len());
        assert_eq!(
            alone.informative, ran,
            "{tag}: only {} of tenant {tenant}'s {ran} statements matched anything",
            alone.informative
        );
    }
}

/// Every LSQB statement and SNB Interactive read the bench sends, bound in
/// each tenant from its own network, and counted.
#[test]
fn two_tenants_answer_the_lsqb_and_snb_corpora_as_each_does_alone() {
    for (tag, pair) in [("realms", REALMS), ("namespaces", NAMESPACES)] {
        let answered = benchmark(&format!("{tag}, corpora"), PLAIN, pair, PERSONS, None);
        assert_every_statement_answered(tag, &answered, Social::catalogued() + CATALOGUE.len());
    }
}

/// The matrix in the default run: every cell, both pairs of tenants, the
/// subset of the corpora.
#[test]
fn the_isolation_matrix_reduced() {
    for cell in CELLS {
        for (tag, pair) in [("realms", REALMS), ("namespaces", NAMESPACES)] {
            let answered = benchmark(&format!("{tag}, reduced"), cell, pair, PERSONS, Some(SUBSET));
            assert_every_statement_answered(tag, &answered, SUBSET.len() + CATALOGUE.len());
        }
    }
}

/// The full matrix, for the scheduled lane: every cell, both pairs of
/// tenants, the hand-written battery and every corpus statement, on larger
/// networks.
#[test]
#[ignore = "the full matrix: run by name in the scheduled lane"]
fn the_isolation_matrix_in_full() {
    for cell in CELLS {
        for (tag, pair) in [("realms", REALMS), ("namespaces", NAMESPACES)] {
            hand_written(tag, cell, pair);
            let answered = benchmark(&format!("{tag}, corpora in full"), cell, pair, PERSONS_IN_FULL, None);
            assert_every_statement_answered(tag, &answered, Social::catalogued() + CATALOGUE.len());
        }
    }
}
