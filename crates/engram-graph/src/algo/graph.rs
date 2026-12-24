//! The projection an algorithm iterates: a dense CSR at one snapshot.

use std::collections::BTreeMap;

use engram_observe::{counted, sometimes};

use super::Refusal;
use crate::{Dir, Graph, GraphError};

/// Which slice of the graph an algorithm runs over.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProjectionKey {
    /// The labels whose members are vertices. Empty means every node.
    pub labels: Vec<String>,
    /// The relationship types that are edges. Empty means every type.
    pub types: Vec<String>,
    /// Which direction an edge is followed in.
    pub dir: Dir,
    /// The property carrying an edge weight, if the algorithm is weighted.
    pub weight: Option<String>,
}

/// A pinned, dense, compressed view of one projection.
///
/// # The numbering is the determinism argument
///
/// Vertices are numbered by their position in the ASCENDING member id vector,
/// so the numbering is a pure function of the member set — two builds at the
/// same snapshot produce byte-identical arrays, and therefore an identical
/// order of floating-point additions. Everything downstream rests on that, so
/// the ascent is CHECKED rather than assumed.
#[derive(Debug, Clone)]
pub struct AlgoGraph {
    /// The snapshot this describes, as its graph's own commit sequence
    /// ([`Graph::commit_seq`]) — never the store's clock, which counts every
    /// tenant's commits. Carried to every result row.
    pub as_of: u64,
    /// Dense offset to node id, ascending.
    pub ids: Vec<u64>,
    /// Row starts into [`AlgoGraph::targets`], length `n + 1`.
    pub offsets: Vec<u64>,
    /// Neighbours as dense offsets, each row sorted.
    pub targets: Vec<u32>,
    /// Per-edge weight, parallel to `targets`.
    ///
    /// Absent means unweighted. **Never defaulted to 1.0 silently**: a
    /// weighted algorithm over a projection with no weight property should say
    /// so rather than quietly compute an unweighted answer.
    pub weights: Option<Vec<f64>>,
    /// Edges whose peer fell outside the projection. Reported, never dropped
    /// silently.
    pub outside: u64,
}

impl AlgoGraph {
    /// How many vertices.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether the projection is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// One vertex's neighbours, as dense offsets.
    #[must_use]
    pub fn neighbours(&self, v: u32) -> &[u32] {
        let lo = self.offsets[v as usize] as usize;
        let hi = self.offsets[v as usize + 1] as usize;
        &self.targets[lo..hi]
    }

    /// One vertex's edge weights, if the projection is weighted.
    #[must_use]
    pub fn weights_of(&self, v: u32) -> Option<&[f64]> {
        let w = self.weights.as_ref()?;
        let lo = self.offsets[v as usize] as usize;
        let hi = self.offsets[v as usize + 1] as usize;
        Some(&w[lo..hi])
    }

    /// The out-degree of `v`.
    #[must_use]
    pub fn degree(&self, v: u32) -> usize {
        (self.offsets[v as usize + 1] - self.offsets[v as usize]) as usize
    }

    /// How many edges the projection holds.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.targets.len()
    }

    /// The node id at a dense offset.
    #[must_use]
    pub fn id_of(&self, v: u32) -> u64 {
        self.ids[v as usize]
    }

    /// The dense offset of a node id, if it is in the projection.
    #[must_use]
    pub fn offset_of(&self, id: u64) -> Option<u32> {
        self.ids.binary_search(&id).ok().map(|i| i as u32)
    }

    /// The reverse projection: every edge turned around.
    ///
    /// A PULL kernel reads its IN-neighbours, and the store gives out-edges, so
    /// this is built once per projection rather than per iteration.
    #[must_use]
    pub fn reversed(&self) -> AlgoGraph {
        let n = self.len();
        let mut counts = vec![0u64; n + 1];
        for &t in &self.targets {
            counts[t as usize + 1] += 1;
        }
        for i in 0..n {
            counts[i + 1] += counts[i];
        }
        let mut cursor = counts.clone();
        let mut targets = vec![0u32; self.targets.len()];
        let mut weights = self.weights.as_ref().map(|_| vec![0.0; self.targets.len()]);
        for v in 0..n as u32 {
            let lo = self.offsets[v as usize] as usize;
            for (k, &t) in self.neighbours(v).iter().enumerate() {
                let at = cursor[t as usize] as usize;
                targets[at] = v;
                if let (Some(w), Some(src)) = (weights.as_mut(), self.weights.as_ref()) {
                    w[at] = src[lo + k];
                }
                cursor[t as usize] += 1;
            }
        }
        // Each reversed row must be sorted too — the counting sort above
        // emits them in source order, which is not dense order.
        for v in 0..n {
            let (lo, hi) = (counts[v] as usize, counts[v + 1] as usize);
            if let Some(w) = weights.as_mut() {
                let mut pairs: Vec<(u32, f64)> = targets[lo..hi]
                    .iter()
                    .copied()
                    .zip(w[lo..hi].iter().copied())
                    .collect();
                pairs.sort_by_key(|(t, _)| *t);
                for (k, (t, wt)) in pairs.into_iter().enumerate() {
                    targets[lo + k] = t;
                    w[lo + k] = wt;
                }
            } else {
                targets[lo..hi].sort_unstable();
            }
        }
        AlgoGraph {
            as_of: self.as_of,
            ids: self.ids.clone(),
            offsets: counts,
            targets,
            weights,
            outside: self.outside,
        }
    }
}

/// A built projection as the kernels receive it: shared, never copied, with
/// its REVERSE (the PULL kernels' in-neighbours) built at most once, when a
/// kernel first asks for it. BFS and SSSP never do; they built it anyway, on
/// every call, before the kernel ran.
#[derive(Debug, Clone)]
pub(crate) struct AlgoProjection {
    graph: std::sync::Arc<AlgoGraph>,
    reversed: std::sync::Arc<std::sync::OnceLock<AlgoGraph>>,
}

impl AlgoProjection {
    pub(crate) fn new(graph: std::sync::Arc<AlgoGraph>) -> Self {
        AlgoProjection {
            graph,
            reversed: std::sync::Arc::new(std::sync::OnceLock::new()),
        }
    }

    /// Every edge turned around ([`AlgoGraph::reversed`]), built on first use
    /// and kept with the projection.
    pub(crate) fn reversed(&self) -> &AlgoGraph {
        self.reversed.get_or_init(|| {
            counted!("algo.reverse built");
            self.graph.reversed()
        })
    }

    /// Whether a kernel has built the reverse ([`AlgoProjection::reversed`]).
    pub(crate) fn reversed_built(&self) -> bool {
        self.reversed.get().is_some()
    }

    /// The bytes the forward arrays hold (the reverse holds as many again
    /// once built).
    pub(crate) fn bytes(&self) -> u64 {
        let g = &self.graph;
        let arrays = g.ids.len() * 8
            + g.offsets.len() * 8
            + g.targets.len() * 4
            + g.weights.as_ref().map_or(0, |w| w.len() * 8);
        arrays as u64
    }
}

impl std::ops::Deref for AlgoProjection {
    type Target = AlgoGraph;
    fn deref(&self) -> &AlgoGraph {
        &self.graph
    }
}

/// One projection kept between statements: built at its graph's vintage `at`
/// (`Graph::cache_vintage`) for `key` ([`Graph::algo_graph`]).
type KeptProjection = (u64, ProjectionKey, AlgoProjection);

/// One graph's kept projections, under a lock of its own.
type KeptSlot = std::sync::Arc<std::sync::Mutex<Vec<KeptProjection>>>;

/// How many projections a graph keeps between statements: an unweighted one
/// and a weighted one serve a Graphalytics graph's six kernels.
const KEPT_PROJECTIONS: usize = 2;

/// The projections kept between statements, of every graph in the process:
/// each graph's under a lock of its own, found through a map read without a
/// lock.
///
/// PROCESS-WIDE AND KEYED BY `graph_id` (never reused, unlike an address)
/// rather than a field of `Graph`. The first build held them in a field, and
/// the field moved `Graph`'s layout: SNB BI bi2, which reaches nothing of the
/// algorithm layer, ran ~22% slower on that build at SF3 and at SF10 (ab137:
/// 585-611 ms against 461-510 on the builds before and after it; chain117 at
/// SF10 1,997 against 1,633), while every other statement measured the same.
/// A graph's entries go when it does (`Drop for Graph`).
///
/// ONE LOCK PER GRAPH, NOT ONE FOR THE PROCESS. They were one list behind one
/// mutex: once any graph kept a projection, every tenant's algorithm call
/// took it to look for its own, and every graph's drop and every ENCRYPT took
/// it to run a retain over every tenant's entries, so its hold time grew with
/// all of them.
///
/// IN [`KEPT_SHARDS`] PARTS, BY GRAPH ID. A part is swapped whole when a graph
/// of it keeps its first projection or goes: a copy of one entry per graph of
/// the part that keeps any. As one map it was a copy of every graph's, and
/// arrivals at once retried their copies against each other: with 10,000
/// graphs keeping, a first keep cost 76.8 µs an operation on one thread and,
/// from eight at once, up to 256 ms; a graph's drop, up to 524 ms. In parts,
/// 2.5 µs and 1.1 µs, the slowest of either 1.5 ms (the review of the
/// follow-up L-1168; `what_a_kept_projections_arrival_and_departure_cost_at_ten_thousand_graphs`).
static KEPT: std::sync::LazyLock<[arc_swap::ArcSwap<BTreeMap<u64, KeptSlot>>; KEPT_SHARDS]> =
    std::sync::LazyLock::new(|| std::array::from_fn(|_| arc_swap::ArcSwap::from_pointee(BTreeMap::new())));

/// How many parts the kept projections' map is in ([`KEPT`]). Graph ids are
/// handed out in turn, so consecutive graphs land in different parts.
const KEPT_SHARDS: usize = 64;

/// The part of [`KEPT`] graph `graph_id`'s projections are kept in.
fn kept_shard(graph_id: u64) -> &'static arc_swap::ArcSwap<BTreeMap<u64, KeptSlot>> {
    &KEPT[(graph_id % KEPT_SHARDS as u64) as usize]
}

/// Graph `graph_id`'s kept projections, if it keeps any.
fn kept_slot(graph_id: u64) -> Option<KeptSlot> {
    kept_shard(graph_id).load().get(&graph_id).cloned()
}

/// Graph `graph_id`'s kept projections, made empty if it keeps none.
fn kept_slot_made(graph_id: u64) -> KeptSlot {
    if let Some(slot) = kept_slot(graph_id) {
        return slot;
    }
    let fresh = KeptSlot::default();
    let mut mine = None;
    kept_shard(graph_id).rcu(|m| match m.get(&graph_id) {
        Some(slot) => {
            mine = Some(std::sync::Arc::clone(slot));
            std::sync::Arc::clone(m)
        }
        None => {
            counted!("algo.kept projections' map entries copied", m.len() as u64);
            let mut n = (**m).clone();
            n.insert(graph_id, std::sync::Arc::clone(&fresh));
            mine = Some(std::sync::Arc::clone(&fresh));
            std::sync::Arc::new(n)
        }
    });
    mine.unwrap_or(fresh)
}

/// Forget graph `graph_id`'s kept projections: its `Drop`.
pub(crate) fn forget_kept_projections(graph_id: u64) {
    let shard = kept_shard(graph_id);
    if !shard.load().contains_key(&graph_id) {
        return;
    }
    shard.rcu(|m| {
        counted!("algo.kept projections' map entries copied", m.len() as u64);
        let mut n = (**m).clone();
        n.remove(&graph_id);
        n
    });
}

/// Forget graph `graph_id`'s kept projections weighted by property `name`:
/// it has just been encrypted, and their weights are its plaintext. Under the
/// graph's lock, which a projection is kept under after its build checks the
/// weight again, so none weighted by it is kept after this.
pub(crate) fn forget_kept_projections_weighted_by(graph_id: u64, name: &str) {
    if let Some(slot) = kept_slot(graph_id) {
        let mut kept = slot.lock().unwrap_or_else(|e| e.into_inner());
        kept.retain(|(_, k, _)| k.weight.as_deref() != Some(name));
    }
}

/// The projection a statement built last: `(statement generation, graph_id,
/// key, built)`.
type StatementProjection = (u64, u64, ProjectionKey, AlgoProjection);

thread_local! {
    // The projection built for the CURRENT statement, if any.
    //
    // `algo_graph` is a pure function of committed state, and it was rebuilt
    // ON EVERY CALL. LDBC SNB BI **bi19** calls
    // `engram.algo.kshortestpaths.stream` once per (person, person) pair —
    // 52 x 43 = 2,236 times at SF3 — over the SAME 565,247-edge projection,
    // and measured it rebuilt it 2,236 times: 1 call 7 s, 5 calls 29 s, 20
    // calls 105 s, with `algo.graph built` equal to the call count each time.
    // Linear, and essentially all of it the build.
    //
    // The memo is keyed by the STATEMENT generation, not by an epoch. A
    // statement sees one snapshot, so a projection built inside it cannot go
    // stale inside it — which is a far narrower claim than a cross-statement
    // cache would need, and it is the whole win for a query that calls an
    // algorithm in a loop. (The cross-statement keep, `Graph::algo_graph`,
    // makes the wider claim on the graph's commit sequence.)
    //
    // A statement that WRITES is excluded: its own buffered writes could
    // change the projection under the next call.
    //
    // And it is keyed by the GRAPH too, because a statement is not one graph:
    // a `CALL { USE NAMESPACE n ... }` body runs on namespace n's graph under
    // the same generation, and the same call there was handed the statement's
    // own graph's projection (or the reverse), answering one namespace's node
    // ids and scores as the other's.
    static STATEMENT_PROJECTION: std::cell::RefCell<Option<StatementProjection>> =
        const { std::cell::RefCell::new(None) };
}

/// Let go of the projection this thread's statement built, when that
/// statement's outermost scope ends: no later statement can read it, and it
/// stayed until this thread's next algorithm call built another — holding a
/// graph's structure and, weighted, its values, past even a shred of its
/// realm (the R3 review of NEW-8+L10).
pub(crate) fn release_statement_projection() {
    let _ = STATEMENT_PROJECTION.try_with(|c| c.borrow_mut().take());
}

/// The projections ONE statement built from ROWS by `engram.algo.project`,
/// keyed by the graph that built each and the caller's name.
///
/// THE STATEMENT'S, NOT THE PROCESS'S. The algorithm that reads one may run
/// on a WORKER thread of the same statement, so the holder is shared rather
/// than thread-local: the statement's own thread keeps it (`STATEMENT_NAMED`)
/// and the morsel executor hands it to every worker
/// (`interp::CarryStatement`). Its lock is that statement's alone. The
/// registry was one map behind one process-wide mutex, and its release ran at
/// the end of every statement once a projection was live anywhere: while one
/// tenant held a projection, every tenant's statement took the shared lock as
/// it ended.
///
/// OPENED ONLY WHERE IT WAS BUILT (H5). This was keyed `(generation, name)`
/// and resolved `name#generation` from any thread, so the handle of a
/// statement still running in ANOTHER tenant opened from anywhere and handed
/// over its node ids and weights — and the generation, a process-wide
/// sequence, told every caller how many statements the process had run. Now
/// resolution takes the calling graph and the calling statement's holder,
/// never a number from the handle, and the handle's `#k` is only the
/// projection's index within its own statement.
///
/// The byte budget is the REALM's, across its statements and its namespaces'
/// graphs: each realm keeps an account of the bytes its live projections hold
/// (`realm_projection_bytes`), charged when one is built and refunded when it
/// goes. So the budget is neither a field of `Graph` — a realm's graphs (one
/// per namespace) are separate `Graph`s, and a field moves `Graph`'s layout,
/// which `KEPT` above measured costing an unrelated query ~22% — nor a sum
/// over every tenant's projections under one lock.
///
/// The realm charged is the BUILDING STATEMENT's, not the graph's. Tenants
/// share a corpus (realm 0) and build over it through `USE NAMESPACE`, and
/// charging the corpus's realm put every one of them on a single budget: one
/// tenant holding a projection got another's refused, and the refusal counted
/// the holder's bytes.
///
/// STATEMENT-SCOPED: the creating thread's outermost `StatementScope` empties
/// it when it ends. Nothing outlives its statement, so this is not the graph
/// catalogue `proc.rs` declines to promise by refusing `gds.*` names.
#[derive(Default)]
pub(crate) struct StatementProjections {
    /// `(graph_id, name)` → the projection.
    named: std::sync::Mutex<BTreeMap<(u64, String), NamedEntry>>,
    /// Whether the statement writes nothing (ledger L-2679), as it began:
    /// only such a statement holds a composite for all its rows.
    reads_only: bool,
    /// The declared composites a statement that writes nothing answers its
    /// rows from (ledger L-2679), by graph and composite key: each as its
    /// first probe brought it current, after the statement began.
    composites: std::sync::Mutex<BTreeMap<(u64, Vec<u32>), HeldComposite>>,
}

/// A composite a statement holds (ledger L-2679), its bytes counted as
/// statements' for as long as it is held
/// ([`crate::counters::COMPOSITE_BYTES_HELD_BY_STATEMENTS`]): one its slot no
/// longer holds, or the memory reclaim would let go of, is in memory until
/// its statement ends, and is seen there.
struct HeldComposite {
    index: std::sync::Arc<engram_store::RangeIndex>,
    bytes: u64,
}

impl HeldComposite {
    fn new(index: std::sync::Arc<engram_store::RangeIndex>) -> Self {
        let bytes = index.approx_bytes() as u64;
        crate::counters::COMPOSITE_BYTES_HELD_BY_STATEMENTS.fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
        HeldComposite { index, bytes }
    }
}

impl Drop for HeldComposite {
    fn drop(&mut self) {
        crate::counters::COMPOSITE_BYTES_HELD_BY_STATEMENTS.fetch_sub(self.bytes, std::sync::atomic::Ordering::Relaxed);
    }
}

impl StatementProjections {
    /// The composite graph `graph_id`'s probe of this statement reads for
    /// `key` (ledger L-2679): for a statement that writes nothing, the one it
    /// holds, or the one `make` brings current now, held from here on; for
    /// any other, `make`'s, held nowhere. The second is whether this call
    /// began the hold.
    pub(crate) fn composite(
        &self,
        graph_id: u64,
        key: &[u32],
        make: impl FnOnce() -> Option<std::sync::Arc<engram_store::RangeIndex>>,
    ) -> (Option<std::sync::Arc<engram_store::RangeIndex>>, bool) {
        if !self.reads_only {
            return (make(), false);
        }
        let k = (graph_id, key.to_vec());
        if let Some(held) = self.composites.lock().unwrap_or_else(|p| p.into_inner()).get(&k) {
            counted!("graph.composite index served from its statement's hold");
            crate::counters::COMPOSITES_SERVED_FROM_A_STATEMENTS_HOLD
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return (Some(std::sync::Arc::clone(&held.index)), false);
        }
        // Made outside the lock: a derivation reads its label.
        let Some(made) = make() else {
            return (None, false);
        };
        let mut held = self.composites.lock().unwrap_or_else(|p| p.into_inner());
        let began = !held.contains_key(&k);
        let index = std::sync::Arc::clone(
            &held.entry(k).or_insert_with(|| HeldComposite::new(std::sync::Arc::clone(&made))).index,
        );
        if began {
            counted!("graph.composite index held for its statement");
        }
        (Some(index), began)
    }

    /// Let go of the composites the statement held.
    fn let_go_of_composites(&self) {
        let gone = std::mem::take(&mut *self.composites.lock().unwrap_or_else(|p| p.into_inner()));
        drop(gone);
    }
}

struct NamedEntry {
    graph: std::sync::Arc<AlgoGraph>,
    bytes: u64,
    /// The account its bytes are charged to, and refunded to when it goes:
    /// the building statement's realm's (`federation::primary_realm`), which
    /// a shared corpus's graph is not.
    account: RealmBytes,
    /// Whose account that is: `(store instance, realm)`.
    charged: (u64, u32),
    /// Its index within the statement that built it: the `k` of `name#k`.
    index: u64,
}

impl Drop for NamedEntry {
    fn drop(&mut self) {
        // However it goes — its statement's end, or its thread's — its bytes
        // stop counting against the realm.
        self.account.fetch_sub(self.bytes, std::sync::atomic::Ordering::AcqRel);
    }
}

/// One realm's account of the bytes its live row-built projections hold.
type RealmBytes = std::sync::Arc<std::sync::atomic::AtomicU64>;

/// Each realm's account of the bytes its live row-built projections hold, by
/// the store it is held in ([`engram_store::Store::instance`]) and the realm,
/// as `interp::realm_statements` keys a realm's count: one database's realm 1
/// is not another's. Held weakly, by the projections charged to it, so a
/// realm holding none keeps no entry.
///
/// The lock is taken to find an account when a statement first builds one,
/// for a map lookup, and by nothing else: never while a projection is priced,
/// read or let go of.
static REALM_PROJECTION_BYTES: std::sync::Mutex<
    BTreeMap<(u64, u32), std::sync::Weak<std::sync::atomic::AtomicU64>>,
> = std::sync::Mutex::new(BTreeMap::new());

/// The account of the bytes realm `realm`'s live row-built projections hold
/// in the store `store` identifies.
fn realm_projection_bytes(store: u64, realm: u32) -> RealmBytes {
    let mut accounts = REALM_PROJECTION_BYTES.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(account) = accounts.get(&(store, realm)).and_then(std::sync::Weak::upgrade) {
        return account;
    }
    // Only when an entry is made: the map is then bounded by the realms
    // holding a projection, not by every realm that ever built one.
    accounts.retain(|_, w| w.strong_count() > 0);
    let account = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    accounts.insert((store, realm), std::sync::Arc::downgrade(&account));
    account
}

thread_local! {
    /// The holder of the row-built projections of the statement this thread
    /// is running, made when the statement first needs one.
    static STATEMENT_NAMED: std::cell::RefCell<Option<std::sync::Arc<StatementProjections>>> =
        const { std::cell::RefCell::new(None) };
    /// Whether this thread's statement has built a row projection, so a
    /// statement that built none lets go of its holder without taking even
    /// its own lock.
    static BUILT_NAMED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The holder of the row-built projections of the statement this thread is
/// running — made now, when `make` and it has none yet. Only a statement's
/// own thread has one; a morsel worker is handed its statement's
/// (`interp::projection_statement`).
pub(crate) fn own_projections(make: bool) -> Option<std::sync::Arc<StatementProjections>> {
    STATEMENT_NAMED
        .try_with(|c| {
            let mut c = c.borrow_mut();
            if c.is_none() && make {
                *c = Some(std::sync::Arc::new(StatementProjections {
                    reads_only: crate::interp::statement_reads_only(),
                    ..StatementProjections::default()
                }));
            }
            c.clone()
        })
        .ok()
        .flatten()
}

/// Drop every projection this thread's statement built; called when that
/// statement's outermost scope ends. A statement that built none takes no
/// lock at all.
pub(crate) fn release_named_projections() {
    let held = STATEMENT_NAMED.try_with(|c| c.borrow_mut().take()).ok().flatten();
    // The composites it held go with it (ledger L-2679), whoever still
    // holds the holder.
    if let Some(h) = &held {
        h.let_go_of_composites();
    }
    if !BUILT_NAMED.try_with(|b| b.replace(false)).unwrap_or(false) {
        return;
    }
    let Some(held) = held else {
        return;
    };
    // Emptied, not only let go of: a worker's executor may still hold the
    // holder, and nothing of the statement's may be opened through it.
    let gone = std::mem::take(&mut *held.named.lock().unwrap_or_else(|p| p.into_inner()));
    if !gone.is_empty() {
        counted!("algo.row projection released with its statement");
    }
    // Freed, and refunded to their realms, outside the lock.
    drop(gone);
}

impl Graph {
    /// Publish a row-built projection of this graph's as `name`, held by
    /// statement `generation` (this thread's own, or it is refused by name),
    /// within a byte budget shared by the live ones of the calling
    /// statement's REALM alone — another tenant's projections are not this
    /// one's to pay for, over this graph or any other. Returns the handle a
    /// reader passes back.
    pub(crate) fn register_named_projection(
        &self,
        generation: u64,
        name: &str,
        graph: AlgoGraph,
        bytes: u64,
        budget: u64,
    ) -> Result<String, String> {
        // Held by the statement, so built on its own thread: a worker's
        // statement is not its to hold a projection for.
        let held = (generation != 0 && generation == crate::interp::statement_gen())
            .then(|| own_projections(true))
            .flatten()
            .ok_or_else(|| {
                "`engram.algo.project` must run on its statement's own thread: a row-built \
                 projection is held by the statement that built it"
                    .to_string()
            })?;
        // The caller's realm, which this graph's is not when the statement
        // reads a shared corpus through `USE NAMESPACE`.
        let realm = crate::federation::primary_realm()
            .unwrap_or(self.realm())
            .0;
        let charged = (self.store.instance(), realm);
        let mut named = held.named.lock().unwrap_or_else(|p| p.into_inner());
        let key = (self.graph_id, name.to_string());
        // An account this statement already charges is used as it stands:
        // the realms' lock is taken once per statement, not per build.
        let account = named
            .values()
            .find(|e| e.charged == charged)
            .map(|e| std::sync::Arc::clone(&e.account))
            .unwrap_or_else(|| realm_projection_bytes(charged.0, charged.1));
        // Re-projecting a name replaces its bytes in the realm's sum.
        let replaced = named
            .get(&key)
            .filter(|e| std::sync::Arc::ptr_eq(&e.account, &account))
            .map_or(0, |e| e.bytes);
        let charge = account.fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |sum| {
                let want = sum.saturating_sub(replaced).saturating_add(bytes);
                (want <= budget).then_some(want)
            },
        );
        if let Err(sum) = charge {
            return Err(Refusal {
                algorithm: "engram.algo.project".to_string(),
                what: "bytes of live row-built projections",
                measured: sum.saturating_sub(replaced).saturating_add(bytes),
                ceiling: budget,
                lever: "ENGRAM_ALGO_BYTE_CEILING",
            }
            .to_string());
        }
        let graph = std::sync::Arc::new(graph);
        // Re-projecting a name keeps its index; a new name takes the next.
        let index = match named.get_mut(&key) {
            // Charged to the same account: the entry takes the new bytes in
            // place, as the account just did.
            Some(e) if std::sync::Arc::ptr_eq(&e.account, &account) => {
                e.graph = graph;
                e.bytes = bytes;
                e.index
            }
            found => {
                let index = match found {
                    Some(e) => e.index,
                    None => 1 + named.keys().filter(|(g, _)| *g == self.graph_id).count() as u64,
                };
                // Another account's entry it replaces is refunded there as
                // it drops.
                named.insert(
                    key,
                    NamedEntry {
                        graph,
                        bytes,
                        account,
                        charged,
                        index,
                    },
                );
                index
            }
        };
        BUILT_NAMED.with(|b| b.set(true));
        Ok(format!("{name}#{index}"))
    }

    /// Resolve a handle (`name#k`) or a bare name — in this graph, and in the
    /// statement this thread is running or working for. Nowhere else: the
    /// handle names a projection, it does not locate one.
    pub(crate) fn named_projection(&self, handle: &str) -> Result<std::sync::Arc<AlgoGraph>, String> {
        let (name, index) = match handle.rsplit_once('#') {
            Some((n, k)) => match k.parse::<u64>() {
                Ok(k) => (n, Some(k)),
                Err(_) => (handle, None),
            },
            None => (handle, None),
        };
        let found = crate::interp::projection_statement(false).and_then(|held| {
            let named = held.named.lock().unwrap_or_else(|p| p.into_inner());
            named
                .get(&(self.graph_id, name.to_string()))
                .filter(|e| index.is_none_or(|k| k == e.index))
                .map(|e| std::sync::Arc::clone(&e.graph))
        });
        found.ok_or_else(|| {
            format!(
                "no projection `{handle}` in this statement. A projection built by \
                 engram.algo.project opens only in the statement that built it, and lives \
                 only until that statement ends."
            )
        })
    }
}

/// The bytes a row-built projection holds: ids and offsets per vertex,
/// targets and weights per edge.
pub(crate) fn row_projection_bytes(nodes: u64, edges: u64) -> u64 {
    nodes
        .saturating_mul(8 + 8)
        .saturating_add(edges.saturating_mul(4 + 8))
}

impl Graph {
    /// Build a projection from an EDGE LIST (`engram.algo.project`).
    ///
    /// The vertices are the members of `labels` — not the edges' endpoints —
    /// so a node with no edge is still in the graph, and a route to it is
    /// "none" rather than "that node is not in this projection". SNB BI bi15
    /// needs exactly that: `-1.0` for a disconnected pair.
    ///
    /// THE NUMBERING IS THE SAME DETERMINISM ARGUMENT AS `algo_graph`'s:
    /// vertices by ascending id, and each row's edges SORTED — by target, then
    /// by weight bits for parallel edges — so the arrays are a pure function
    /// of the edge SET, whatever order the rows arrived in and whichever
    /// worker produced them.
    ///
    /// Priced before built, against the same ceilings as a stored projection.
    pub(crate) fn algo_graph_from_edges(
        &self,
        labels: &[String],
        dir: Dir,
        edges: &[(u64, u64, f64)],
    ) -> Result<AlgoGraph, String> {
        let full = "engram.algo.project".to_string();
        let mut ids: Vec<u64> = Vec::new();
        if labels.is_empty() {
            ids.extend(self.members(None).map_err(|e| format!("{e:?}"))?.iter());
        } else {
            for l in labels {
                ids.extend(self.members(Some(l)).map_err(|e| format!("{e:?}"))?.iter());
            }
        }
        ids.sort_unstable();
        ids.dedup();
        let n = ids.len() as u64;
        if n > self.algo_node_ceiling() {
            return Err(Refusal {
                algorithm: full,
                what: "nodes",
                measured: n,
                ceiling: self.algo_node_ceiling(),
                lever: "ENGRAM_ALGO_NODE_CEILING",
            }
            .to_string());
        }
        let e = (edges.len() as u64).saturating_mul(if dir == Dir::Both { 2 } else { 1 });
        if e > self.algo_edge_ceiling() {
            return Err(Refusal {
                algorithm: full,
                what: "edges",
                measured: e,
                ceiling: self.algo_edge_ceiling(),
                lever: "ENGRAM_ALGO_EDGE_CEILING",
            }
            .to_string());
        }
        let bytes = row_projection_bytes(n, e);
        if bytes > self.algo_byte_ceiling() {
            return Err(Refusal {
                algorithm: full,
                what: "bytes of working set",
                measured: bytes,
                ceiling: self.algo_byte_ceiling(),
                lever: "ENGRAM_ALGO_BYTE_CEILING",
            }
            .to_string());
        }
        let mut rows: Vec<Vec<(u32, f64)>> = vec![Vec::new(); ids.len()];
        let mut outside = 0u64;
        for &(s, t, w) in edges {
            let (Ok(si), Ok(ti)) = (ids.binary_search(&s), ids.binary_search(&t)) else {
                // an endpoint outside `nodeLabels`: counted, never silently kept
                outside += 1;
                continue;
            };
            let (si, ti) = (si as u32, ti as u32);
            match dir {
                Dir::Out => rows[si as usize].push((ti, w)),
                Dir::In => rows[ti as usize].push((si, w)),
                Dir::Both => {
                    rows[si as usize].push((ti, w));
                    rows[ti as usize].push((si, w));
                }
            }
        }
        let mut offsets = Vec::with_capacity(ids.len() + 1);
        let mut targets = Vec::with_capacity(e as usize);
        let mut weights = Vec::with_capacity(e as usize);
        offsets.push(0u64);
        for row in &mut rows {
            row.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.to_bits().cmp(&b.1.to_bits())));
            for &(t, w) in row.iter() {
                targets.push(t);
                weights.push(w);
            }
            offsets.push(targets.len() as u64);
        }
        if outside > 0 {
            sometimes!("algo.a row projection edge fell outside its nodeLabels", true);
        }
        counted!("algo.graph built from rows");
        Ok(AlgoGraph {
            as_of: self.commit_seq(),
            ids,
            offsets,
            targets,
            weights: Some(weights),
            outside,
        })
    }

    /// Price a projection, and refuse before building it if it is too large.
    ///
    /// **BEFORE, not after.** An algorithm has no slower path to decline into,
    /// so the refusal has to happen where the cost is known and nothing has
    /// been allocated. "Build it and let the allocator decide" is what an LDBC
    /// IC13 out-of-memory taught this engine costs.
    pub(crate) fn algo_price(
        &self,
        algorithm: &str,
        key: &ProjectionKey,
        state_bytes_per_node: u64,
        // Whether the CALLER will price `nodes x edges` against the all-pairs
        // work ceiling. Only then does an over-estimated edge count risk
        // refusing work the exact figure would admit, so only then must the
        // cheap bound clear that ceiling too.
        all_pairs: bool,
    ) -> Result<(u64, u64), Refusal> {
        let n = if key.labels.is_empty() {
            self.count_all_nodes()
        } else {
            key.labels.iter().map(|l| self.count_label_nodes(l)).sum()
        };
        if n > self.algo_node_ceiling() {
            return Err(Refusal {
                algorithm: algorithm.to_string(),
                what: "nodes",
                measured: n,
                ceiling: self.algo_node_ceiling(),
                lever: "ENGRAM_ALGO_NODE_CEILING",
            });
        }
        // THE REFUSAL MUST BE CHEAPER THAN THE THING IT REFUSES, and the
        // per-node pass below is not: `count_adjacent_memo` on a cold type
        // builds a whole-store degree table, so pricing the SF3 friendship
        // graph (24,328 people, 1.13M friendships) cost 35 s before a build
        // whose own reads are free once the adjacency tables exist. Measured:
        // a materialising traversal of the same edges on the same cold server
        // takes 0 s, and the projection still took 35 s after it.
        //
        // So try an O(1) UPPER BOUND from the maintained counts first. Summing
        // per-node degree over a label subset cannot exceed the type's total
        // edge count (doubled for an undirected view, where each edge is seen
        // from both ends), so a bound that clears every ceiling guarantees the
        // exact figure clears them too — the decision is identical, without
        // the pass. A bound that does NOT clear them proves nothing, and falls
        // through to the exact count, which is what decides as before.
        //
        // Every ceiling is checked against the bound, the all-pairs work one
        // included: returning a bound the caller then multiplies could refuse
        // work the exact figure would admit, which would be a behaviour change
        // rather than an optimisation.
        let type_tokens = self.algo_type_tokens(key);
        let sample: Vec<u64> = if key.labels.is_empty() {
            self.members(None)
                .map(|m| m.iter().collect())
                .unwrap_or_default()
        } else {
            let mut v: Vec<u64> = Vec::new();
            for l in &key.labels {
                if let Ok(m) = self.members(Some(l)) {
                    v.extend(m.iter());
                }
            }
            v.sort_unstable();
            v.dedup();
            v
        };
        // `count_adjacent_memo`, NOT `edge_count_slim`.
        //
        // `edge_count_slim(from, dir, types, TO)` counts the edges between two
        // NAMED nodes; its last parameter is a peer id, not a cap. This priced
        // every projection by asking how many edges ran from each node to node
        // `u64::MAX`, which is none — so `e` was ZERO for every projection ever
        // priced, and with it the edge ceiling, the edge term of the byte
        // ceiling, and the all-pairs work ceiling that multiplies by it. Three
        // guards that could not fire, reading as three guards that never
        // needed to.
        //
        // The guard existed, was checked, and measured the wrong quantity —
        // and a pair probe and a degree differ by one argument's meaning,
        // which is exactly the kind of thing a type does not catch and a test
        // only catches if it sets the ceiling low enough to expect a refusal.
        // ids + offsets + targets, doubled for the reverse view, plus per-node
        // algorithm state — the same formula the exact path uses below.
        let bytes_for = |e: u64| -> u64 {
            n.saturating_mul(8 + 8 + state_bytes_per_node)
                .saturating_add(e.saturating_mul(4 * 2))
                .saturating_add(if key.weight.is_some() {
                    e.saturating_mul(8 * 2)
                } else {
                    0
                })
        };
        let bound = {
            let per_type = self.type_edge_count(&type_tokens);
            match key.dir {
                crate::Dir::Both => per_type.saturating_mul(2),
                _ => per_type,
            }
        };
        // THE WORK CEILING IS THE CALLER'S, AND ONLY FOR AN ALL-PAIRS
        // ALGORITHM. Requiring it here regardless is what made the first
        // version of this fix a no-op: BFS is not all-pairs, but
        // 24,328 x 1,130,494 is 27.5 billion, so the bound never cleared a
        // ceiling that was never going to be applied to it, and every call
        // fell through to the 32.6 s degree pass it was written to skip.
        if bound <= self.algo_edge_ceiling()
            && bytes_for(bound) <= self.algo_byte_ceiling()
            && (!all_pairs || n.saturating_mul(bound) <= self.algo_work_ceiling())
        {
            counted!("algo.priced from the maintained counts, without a degree pass");
            return Ok((n, bound));
        }

        counted!("algo.priced by counting every node's degree");
        let e: u64 = sample
            .iter()
            .map(|id| self.count_adjacent_memo(*id, key.dir, &type_tokens))
            .sum();
        if e > self.algo_edge_ceiling() {
            return Err(Refusal {
                algorithm: algorithm.to_string(),
                what: "edges",
                measured: e,
                ceiling: self.algo_edge_ceiling(),
                lever: "ENGRAM_ALGO_EDGE_CEILING",
            });
        }
        let bytes = bytes_for(e);
        if bytes > self.algo_byte_ceiling() {
            return Err(Refusal {
                algorithm: algorithm.to_string(),
                what: "bytes of working set",
                measured: bytes,
                ceiling: self.algo_byte_ceiling(),
                lever: "ENGRAM_ALGO_BYTE_CEILING",
            });
        }
        Ok((n, e))
    }

    fn algo_type_tokens(&self, key: &ProjectionKey) -> Option<Vec<u32>> {
        if key.types.is_empty() {
            return None;
        }
        let mut out: Vec<u32> = key
            .types
            .iter()
            .filter_map(|t| {
                self.type_tokens_peek(std::slice::from_ref(t))
                    .and_then(|v| v.first().copied())
            })
            .collect();
        out.sort_unstable();
        out.dedup();
        Some(out)
    }

    /// Build the projection.
    ///
    /// Vertices come from the labels' membership, ASCENDING and deduplicated;
    /// edges from the adjacency the store already holds. No record is read: an
    /// algorithm needs structure, not properties, unless it is weighted.
    pub(crate) fn algo_graph(&self, key: &ProjectionKey) -> Result<AlgoProjection, GraphError> {
        let stmt_gen = crate::interp::statement_gen();
        let memoable = stmt_gen != 0 && !self.in_txn_with_writes();
        let graph_id = self.graph_id;
        if memoable {
            let hit = STATEMENT_PROJECTION.with(|c| match &*c.borrow() {
                Some((g, gid, k, built)) if *g == stmt_gen && *gid == graph_id && k == key => {
                    Some(built.clone())
                }
                _ => None,
            });
            if let Some(built) = hit {
                counted!("algo.graph reused within the statement");
                return Ok(built);
            }
        }
        // KEPT BETWEEN STATEMENTS WHILE THIS GRAPH COMMITS NOTHING.
        //
        // The projection is a pure function of committed state, so one built
        // at vintage `v` is exact for every statement that runs while the
        // graph's vintage still reads `v`: the rule the relationship memo
        // keeps its values by (`RelPropMemo`), coarse and needing no change
        // log. It was rebuilt by every statement. On LDBC Graphalytics that
        // put the build in every timed repetition: SSSP on datagen-7_5-fb
        // (34,185,747 edges) read 163-190 s a call, the weights one full
        // relationship record per edge, against a Dijkstra of seconds, and a
        // warm-up call made before the repetitions could not take the build
        // out of them. The vintage is read BEFORE the build, so a commit that
        // lands during it leaves the kept projection already stale; while a
        // commit is publishing there is none, and nothing is kept or served.
        // It is the graph's OWN commit sequence (`Graph::cache_vintage`), not
        // the store's clock, which every tenant's commit moved: one tenant's
        // write threw away every other tenant's projection, and the rebuild
        // was a clock they could time (remediation plan M39). A transaction
        // with buffered writes neither reads nor keeps one.
        let vintage = self.cache_vintage();
        // Nor is one weighted by an encrypted property (remediation plan
        // H13): its weights are what the session that built it could
        // decrypt, and the key says nothing of who that was. The statement
        // that asks is held to its own grants before it gets here
        // (`access::hold_call`); this keeps a projection built from values
        // one session may open from ever serving another.
        let keep = !self.in_txn_with_writes()
            && !key.weight.as_deref().is_some_and(|p| self.is_encrypted_property(p));
        let kept_at = vintage.filter(|_| keep);
        if let Some((clock, slot)) = kept_at.and_then(|clock| kept_slot(graph_id).map(|slot| (clock, slot))) {
            let hit = {
                let kept = slot.lock().unwrap_or_else(|e| e.into_inner());
                kept.iter().find(|(at, k, _)| *at == clock && k == key).map(|(_, _, built)| built.clone())
            };
            if let Some(built) = hit {
                counted!("algo.graph reused across statements: nothing committed since its build");
                if memoable {
                    STATEMENT_PROJECTION.with(|c| {
                        *c.borrow_mut() = Some((stmt_gen, graph_id, key.clone(), built.clone()));
                    });
                }
                return Ok(built);
            }
        }
        let mut ids: Vec<u64> = Vec::new();
        if key.labels.is_empty() {
            ids.extend(self.members(None)?.iter());
        } else {
            for l in &key.labels {
                ids.extend(self.members(Some(l))?.iter());
            }
        }
        ids.sort_unstable();
        ids.dedup();
        // THE NUMBERING'S PRECONDITION, CHECKED. Everything below rests on the
        // dense id being a pure function of this vector, so a vector that is
        // not strictly ascending would make two builds disagree.
        debug_assert!(ids.windows(2).all(|w| w[0] < w[1]));

        let n = ids.len();
        let type_tokens = self.algo_type_tokens(key);
        let weight_token = key
            .weight
            .as_ref()
            .and_then(|p| self.token_peek("prop:", &self.props, p));

        let mut rows: Vec<Vec<(u32, f64)>> = vec![Vec::new(); n];
        // A WEIGHTED projection keeps each edge's relationship id beside its
        // target, so that each edge is given its own weight.
        let mut rel_rows: Vec<Vec<(u32, u64)>> = if weight_token.is_some() {
            vec![Vec::new(); n]
        } else {
            Vec::new()
        };
        let mut outside = 0u64;
        for (v, id) in ids.iter().enumerate() {
            // A statement told to stop leaves its projection unbuilt: one
            // missing edges is never kept for the next (`crate::cancel`).
            if crate::cancel::every(v as u32) && crate::cancel::cancel_requested() {
                return Err(GraphError::Cancelled);
            }
            let row = &mut rows[v];
            let mut rel_row = rel_rows.get_mut(v);
            self.adjacent_slim_for_each(*id, key.dir, &type_tokens, |adj| {
                match ids.binary_search(&adj.peer) {
                    Ok(t) => {
                        row.push((t as u32, 1.0));
                        if let Some(rr) = rel_row.as_mut() {
                            rr.push((t as u32, adj.rel));
                        }
                    }
                    // An edge whose other end is not in the projection is not
                    // an error — a label-scoped projection has a boundary — but
                    // it is COUNTED, because a projection quietly losing most
                    // of its edges is the kind of thing that looks like a bad
                    // algorithm rather than a bad projection.
                    Err(_) => outside += 1,
                }
            });
            // THE ROW ORDER IS THE STORE'S, WHICH IS NOT A PROPERTY OF THE
            // GRAPH: it depends on the relationship type layout and on which
            // cached table served. Sorting makes it one. A weighted row sorts
            // by target and then by relationship id, so parallel edges keep
            // a fixed order too.
            row.sort_by_key(|(t, _)| *t);
            if let Some(rr) = rel_row {
                rr.sort_unstable();
            }
        }

        if let Some(wt) = weight_token {
            self.algo_fill_weights(&mut rows, &rel_rows, key, wt)?;
        }

        let mut offsets = Vec::with_capacity(n + 1);
        let mut targets = Vec::new();
        let mut weights = if key.weight.is_some() {
            Some(Vec::new())
        } else {
            None
        };
        offsets.push(0u64);
        for row in &rows {
            for (t, w) in row {
                targets.push(*t);
                if let Some(ws) = weights.as_mut() {
                    ws.push(*w);
                }
            }
            offsets.push(targets.len() as u64);
        }
        if outside > 0 {
            sometimes!("algo.an edge left the projection", true);
        }
        counted!("algo.graph built");
        let built = AlgoProjection::new(std::sync::Arc::new(AlgoGraph {
            // The graph's own sequence, for the client; the kept copy is
            // validated by the same sequence, read before the build.
            as_of: self.commit_seq(),
            ids,
            offsets,
            targets,
            weights,
            outside,
        }));
        if memoable {
            STATEMENT_PROJECTION.with(|c| {
                *c.borrow_mut() = Some((stmt_gen, graph_id, key.clone(), built.clone()));
            });
        }
        // Built while the statement's key view refused a read (remediation
        // plan NEW-1), the projection is missing the edges it was not shown:
        // it serves this statement's failure, and is never kept for the next,
        // which would run on it with no read and so meet no refusal. The
        // misroute suite found `degree.stream` answering every degree as zero
        // from a projection a refused `pageRank.stream` had kept.
        let refused = crate::statement_view::view_refusal().is_some();
        if keep && refused {
            counted!("algo.graph not kept: a read under its view was refused");
        }
        if let Some(clock) = kept_at.filter(|_| !refused) {
            // A graph keeps at most `KEPT_PROJECTIONS`, within its algorithm
            // byte ceiling twice over (a projection and its reverse); one from
            // an older vintage can never be read again. Other graphs' entries
            // are theirs.
            let ceiling = self.algo_byte_ceiling().saturating_mul(2);
            let slot = kept_slot_made(graph_id);
            let mut kept = slot.lock().unwrap_or_else(|e| e.into_inner());
            // Its weight encrypted during the build, it is kept no more: an
            // ENCRYPT drops what is kept weighted by the property under this
            // lock (`forget_kept_projections_weighted_by`), after it installs.
            if !key.weight.as_deref().is_some_and(|p| self.is_encrypted_property(p)) {
                kept.retain(|(at, k, _)| *at == clock && k != key);
                let mut total: u64 = kept.iter().map(|(_, _, p)| p.bytes() * 2).sum();
                while !kept.is_empty() && (kept.len() >= KEPT_PROJECTIONS || total + built.bytes() * 2 > ceiling) {
                    let (_, _, gone) = kept.remove(0);
                    total -= gone.bytes() * 2;
                }
                if built.bytes() * 2 <= ceiling {
                    kept.push((clock, key.clone(), built.clone()));
                    counted!("algo.graph kept for the next statement");
                }
            }
        }
        Ok(built)
    }

    /// Each edge's weight from its relationship property, as ONE sorted
    /// gather for the whole projection (`column_entries_gather`): the
    /// property is read off each record's bytes through a shared block
    /// cursor, never the record decoded. It read one full relationship record
    /// per edge (`rel`): 34,185,747 of them for Graphalytics SSSP on
    /// datagen-7_5-fb, 163-190 s a call. `rel_rows` holds, per row, the
    /// `(target, relationship)` pairs in the row's own order, so each edge
    /// takes its own weight. The per-target map it replaces gave parallel
    /// edges between one pair the weight of whichever was read last. Inside a
    /// transaction with buffered writes the committed values cannot see them,
    /// so each edge is read by a projected read at the transaction's snapshot.
    fn algo_fill_weights(
        &self,
        rows: &mut [Vec<(u32, f64)>],
        rel_rows: &[Vec<(u32, u64)>],
        key: &ProjectionKey,
        _weight_token: u32,
    ) -> Result<(), GraphError> {
        let prop = key.weight.as_deref().unwrap_or_default();
        let gathered: Option<Vec<(u64, crate::Value)>> = if self.in_txn_with_writes() {
            None
        } else {
            let mut all: Vec<u64> = rel_rows
                .iter()
                .flat_map(|r| r.iter().map(|&(_, rel)| rel))
                .collect();
            all.sort_unstable();
            all.dedup();
            counted!("algo.weights read in one gather", all.len() as u64);
            // Sorted by id, a relationship without the property left out.
            Some(self.column_entries_gather(crate::ColumnFamily::Rels, prop, &all)?)
        };
        let want: std::collections::BTreeSet<String> = std::iter::once(prop.to_string()).collect();
        let mut missing = 0u64;
        for (row, rel_row) in rows.iter_mut().zip(rel_rows) {
            debug_assert_eq!(row.len(), rel_row.len());
            // Both are sorted by target; `rel_row` then by relationship id.
            // Parallel edges share their target, so the slots of one target
            // take its relationships' weights in relationship order.
            for ((t, w), &(rt, rel)) in row.iter_mut().zip(rel_row) {
                debug_assert_eq!(*t, rt);
                let value = match &gathered {
                    Some(col) => col
                        .binary_search_by_key(&rel, |(id, _)| *id)
                        .ok()
                        .map(|at| col[at].1.clone()),
                    None => self.rel_projected(rel, &want)?.and_then(|r| r.props.get(prop).cloned()),
                };
                *w = match value {
                    Some(crate::Value::Float(f)) => f,
                    Some(crate::Value::Int(i)) => i as f64,
                    // A relationship with no weight, or one whose weight is
                    // not a number, contributes 1.0 — and is COUNTED, so a
                    // projection whose weights are mostly absent is visible
                    // rather than looking like a badly-weighted graph.
                    _ => {
                        missing += 1;
                        1.0
                    }
                };
            }
        }
        if missing > 0 {
            sometimes!("algo.a weight property was missing", true);
            counted!("algo.weights defaulted");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real pool: every index on a thread of its own.
    struct Threads;

    impl crate::ScopedExec for Threads {
        fn width(&self) -> usize {
            3
        }

        #[allow(clippy::disallowed_methods)]
        fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
            std::thread::scope(|s| {
                for i in 0..n {
                    s.spawn(move || f(i));
                }
            });
        }
    }

    /// The statement rides to its morsel workers (`CarryStatement`), so a
    /// worker opens the statement's row-built projection as its own thread
    /// does — and a thread the statement handed nothing opens none of it.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn a_statements_workers_open_its_projection_and_no_other_thread_does() {
        let g = Graph::new(
            engram_store::Store::new(),
            engram_key::Realm(1),
            engram_key::Namespace(1),
        );
        g.set_exec(Some(std::sync::Arc::new(Threads)));
        let _statement = crate::interp::StatementScope::enter();
        let empty = AlgoGraph {
            as_of: 0,
            ids: Vec::new(),
            offsets: vec![0],
            targets: Vec::new(),
            weights: None,
            outside: 0,
        };
        let handle = g
            .register_named_projection(crate::interp::statement_gen(), "g", empty, 0, u64::MAX)
            .expect("registered");
        assert_eq!(handle, "g#1");
        let here = std::thread::current().id();
        let opened = std::sync::Mutex::new(Vec::new());
        g.exec().expect("installed").for_each(4, &|_| {
            let ok = g.named_projection(&handle).is_ok();
            opened
                .lock()
                .expect("opened")
                .push((std::thread::current().id() != here, ok));
        });
        let opened = opened.into_inner().expect("opened");
        assert_eq!(opened.len(), 4);
        assert!(opened.iter().all(|(elsewhere, _)| *elsewhere), "the pool ran nothing on a worker");
        assert!(opened.iter().all(|(_, ok)| *ok), "a worker of the statement could not open it");
        let stray = std::thread::scope(|s| {
            s.spawn(|| g.named_projection(&handle).is_ok())
                .join()
                .expect("stray")
        });
        assert!(!stray, "a thread outside the statement opened its projection");
    }

    /// Run `f` holding the lock this thread's statement's row-built
    /// projections are held under.
    fn holding_this_statements_projections<R>(f: impl FnOnce() -> R) -> R {
        let held = own_projections(false).expect("this statement holds a projection");
        let _held = held.named.lock().unwrap_or_else(|p| p.into_inner());
        f()
    }

    /// A statement that built no projection ends without the lock another
    /// realm's live projection is held under. The registry was one map behind
    /// one process-wide mutex, and its release ran at the end of EVERY
    /// statement once a projection was live anywhere: while one tenant held a
    /// projection, every tenant's statement took the shared lock as it ended.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn a_statement_of_another_realm_ends_without_the_lock_a_live_projection_is_held_under() {
        let store = engram_store::Store::new();
        let one = Graph::new(store.clone(), engram_key::Realm(1), engram_key::Namespace(1));
        let two = std::sync::Arc::new(Graph::new(store, engram_key::Realm(2), engram_key::Namespace(1)));
        let _statement = crate::interp::StatementScope::enter();
        let empty = AlgoGraph {
            as_of: 0,
            ids: Vec::new(),
            offsets: vec![0],
            targets: Vec::new(),
            weights: None,
            outside: 0,
        };
        one.register_named_projection(crate::interp::statement_gen(), "g", empty, 0, u64::MAX)
            .expect("registered");
        let (tx, rx) = std::sync::mpsc::channel();
        let ended = holding_this_statements_projections(|| {
            // Their own thread, so statements of their own, start to end: one
            // that builds nothing, and one that builds and holds its own.
            std::thread::spawn(move || {
                for q in [
                    "RETURN 1",
                    "CALL engram.algo.project({name: 'g', nodeLabels: ['P'], edges: []}) \
                     YIELD projection RETURN projection",
                ] {
                    let s = engram_cypher::parse_statement(q).expect("parses");
                    let ran = crate::run_query(&two, &s, BTreeMap::new());
                    let _ = tx.send(ran.map(|_| ()).map_err(|e| e.to_string()));
                }
            });
            let wait = std::time::Duration::from_secs(10);
            (rx.recv_timeout(wait), rx.recv_timeout(wait))
        });
        assert_eq!(
            ended.0,
            Ok(Ok(())),
            "realm 2's statement waited, at its end, on the lock realm 1's live projection is held under"
        );
        assert_eq!(
            ended.1,
            Ok(Ok(())),
            "realm 2's statement building its own projection waited on the lock realm 1's is held under"
        );
    }

    /// Run `f` holding the lock graph `graph_id`'s kept projections are held
    /// under.
    fn holding_kept_projections_of<R>(graph_id: u64, f: impl FnOnce() -> R) -> R {
        let slot = kept_slot(graph_id).expect("the graph keeps a projection");
        let _held = slot.lock().unwrap_or_else(|p| p.into_inner());
        f()
    }

    /// A graph of another realm is dropped, and runs an algorithm, without
    /// the lock a realm's kept projection is held under. The projections kept
    /// between statements were one process-wide list behind one mutex: once
    /// any graph kept one, every tenant's algorithm call and every graph's
    /// drop took it, and each ran a retain over every tenant's entries.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn a_graph_dropped_in_one_realm_takes_no_lock_another_realms_kept_projection_is_held_under() {
        let store = engram_store::Store::new();
        let one = Graph::new(store.clone(), engram_key::Realm(1), engram_key::Namespace(1));
        let wcc = engram_cypher::parse_statement("CALL engram.algo.wcc.stream({}) YIELD nodeId RETURN count(nodeId)").expect("parses");
        let load = engram_cypher::parse_statement("UNWIND range(1, 3) AS i CREATE (:P {i: i})").expect("parses");
        crate::run_query(&one, &load, BTreeMap::new()).expect("load");
        crate::run_query(&one, &wcc, BTreeMap::new()).expect("realm 1 keeps a projection");
        let kept = |g: &Graph| {
            let ((), trace) = engram_observe::with_trace(|| {
                crate::run_query(g, &wcc, BTreeMap::new()).expect("wcc");
            });
            trace.counters().get("algo.graph reused across statements: nothing committed since its build").copied().unwrap_or(0) > 0
        };
        assert!(kept(&one), "realm 1's projection was kept");
        let two = Graph::new(store, engram_key::Realm(2), engram_key::Namespace(1));
        crate::run_query(&two, &load, BTreeMap::new()).expect("load");
        let (tx, rx) = std::sync::mpsc::channel();
        let its_wcc = wcc.clone();
        let done = holding_kept_projections_of(one.graph_id, || {
            std::thread::spawn(move || {
                // An algorithm call, which keeps a projection of its own; and
                // the graph's drop, which forgets it.
                let ran = crate::run_query(&two, &its_wcc, BTreeMap::new()).map(|_| ()).map_err(|e| e.to_string());
                let _ = tx.send(ran);
                drop(two);
                let _ = tx.send(Ok(()));
            });
            let wait = std::time::Duration::from_secs(10);
            (rx.recv_timeout(wait), rx.recv_timeout(wait))
        });
        assert_eq!(done.0, Ok(Ok(())), "realm 2's algorithm call waited on the lock realm 1's kept projection is held under");
        assert_eq!(done.1, Ok(Ok(())), "realm 2's graph drop waited on the lock realm 1's kept projection is held under");
        assert!(kept(&one), "realm 1's projection is still kept");
    }

    /// Graph ids no `Graph` of this process takes: the tests below make
    /// their graphs' slots by id, with no graph behind them.
    fn far_ids(from: u64, n: u64) -> std::ops::Range<u64> {
        let base = u64::MAX / 2 + from;
        base..base + n
    }

    /// A graph's first kept projection, and its graph's drop, copy one part
    /// of the map the kept projections are found through, not all of it, with
    /// 10,000 graphs keeping projections (the owner's direction, item 48);
    /// and a graph whose kept projections are held under its lock keeps none
    /// of the 10,000 waiting (the review of the follow-up L-1168). As one map,
    /// each copied every graph's entry, so 10,000 arrivals copied about fifty
    /// million.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn a_first_kept_projection_copies_one_part_of_the_map_at_ten_thousand_graphs() {
        const N: u64 = 10_000;
        const COPIED: &str = "algo.kept projections' map entries copied";
        let held = far_ids(0, 1).start;
        let slot = kept_slot_made(held);
        let ids: Vec<u64> = far_ids(1, N).collect();
        let _held = slot.lock().unwrap_or_else(|p| p.into_inner());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut most = 0u64;
            for op in [kept_slot_made as fn(u64) -> KeptSlot, |id| {
                forget_kept_projections(id);
                KeptSlot::default()
            }] {
                for id in &ids {
                    let (_, t) = engram_observe::with_trace(|| op(*id));
                    most = most.max(t.counters().get(COPIED).copied().unwrap_or(0));
                }
            }
            let _ = tx.send(most);
        });
        let most = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("10,000 graphs' first kept projections and drops waited on one graph's lock");
        // A part's graphs — some 160 — and room for other tests' graphs in
        // it, far below the 10,000 a copy of the whole map holds.
        assert!(most <= N / 16, "one arrival or departure copied {most} entries of the 10,000 graphs keeping projections");
        drop(_held);
        forget_kept_projections(held);
    }

    /// What a graph's first kept projection, and its graph's drop, cost with
    /// 10,000 graphs keeping projections (the owner's direction, item 48:
    /// per-tenant structures are tested at thousands of tenants). Arrivals
    /// and departures from one thread, then from eight at once; per
    /// operation, the mean and the slowest. A measurement, not a gate: run
    /// in release with `--ignored --nocapture`.
    #[test]
    #[ignore = "a measurement: run in release with --ignored --nocapture"]
    #[allow(clippy::disallowed_methods)]
    fn what_a_kept_projections_arrival_and_departure_cost_at_ten_thousand_graphs() {
        const N: u64 = 10_000;
        let time = |what: &str, ids: Vec<u64>, threads: usize, f: fn(u64)| {
            let per = ids.len().div_ceil(threads);
            let t = std::time::Instant::now();
            let slowest: Vec<std::time::Duration> = std::thread::scope(|s| {
                let handles: Vec<_> = ids
                    .chunks(per)
                    .map(|part| {
                        s.spawn(move || {
                            part.iter()
                                .map(|id| {
                                    let t = std::time::Instant::now();
                                    f(*id);
                                    t.elapsed()
                                })
                                .max()
                                .unwrap_or_default()
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().expect("joined")).collect()
            });
            let total = t.elapsed();
            println!(
                "{what:44} {threads} thread(s): {:8.1} ms in all, {:6.2} µs an operation, the slowest {:8.1} µs",
                total.as_secs_f64() * 1e3,
                total.as_secs_f64() * 1e6 / ids.len() as f64,
                slowest.iter().max().copied().unwrap_or_default().as_secs_f64() * 1e6
            );
        };
        for threads in [1, 8] {
            let ids: Vec<u64> = far_ids(threads as u64 * 4 * N, N).collect();
            time("first kept projection of each of 10,000 graphs", ids.clone(), threads, |id| {
                kept_slot_made(id);
            });
            time("a kept projection, 10,000 graphs keeping", ids.clone(), threads, |id| {
                kept_slot_made(id);
            });
            time("drop of each of 10,000 graphs keeping", ids, threads, forget_kept_projections);
        }
    }
}
