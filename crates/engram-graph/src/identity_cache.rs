//! The imported-identity resolver cache (ledger L-2362): a node's imported identity, held across statements once a
//! read has found it, so a graph with imported identities reads a node's reverse identity row once, not at every row
//! that returns the node.
//!
//! On a graph with imported identities (ledger L-2348), every node a statement returns, every relationship's endpoint
//! and every `elementId()` reads the node's reverse identity row: a point get in a second key space, unsealed at rest
//! where the store seals, at every row. The identity is the same every time: it is set once and never changed while
//! the node lives, and engram never reuses a node id (`Graph::next_id`) or a graph's `graph_id`. So an identity read
//! from the committed store is held here, keyed by the graph and the node.
//!
//! The cache answers exactly what a read of the store at its visible clock answers (`Graph::imported_identity`):
//! - **Committed rows only.** An entry is put only from a read of the committed store, which reads at the visible
//!   clock; that clock only advances, so any later read of the store would answer the same, until a delete. A
//!   transaction's own buffered row (its adopt, which a rollback takes back, or the delete that forgot it) is read from
//!   its buffer and never held, and its read is recorded in its read set exactly as the uncached read records it.
//! - **Never across a point-in-time view.** A view (`Graph::view_ts`, a transaction's view of its snapshot among them)
//!   is a graph of its own, with its own `graph_id`, and neither reads the cache nor fills it: it reads its rows at its
//!   point, before an adopt or after.
//! - **Under the key view.** A hit is served only where this thread's key view admits a read of the graph's index rows
//!   (`Store::admits_read`, its refusal latched as a refused read's), as the read it stands for would be.
//! - **No negative entries.** A node without an identity reads its row each time, so an adopt is seen at once.
//! - **A delete lets go at its commit, exactly.** A transaction that forgets a node's identity names the node to its
//!   commit, which, once its rows are visible, moves its graph's forget epoch and then lets go of the node's entry
//!   (`Graph::let_go_of_forgotten_identities`); a rolled-back delete lets go of nothing. A reader takes the epoch
//!   before its store read and puts what it read only if the epoch has not moved, judged under the shard's lock, so a
//!   read that saw the row before the delete was visible cannot put it back after.
//! - **A shred lets go of its coordinate's entries, resident or not.** Each graph that puts an entry is registered
//!   under its coordinate (realm, namespace) at its first put. A realm's shred, a namespace's drop and a key's
//!   destruction let go of every entry of every graph registered there (`complete_realm_shred`,
//!   `complete_namespace_drop`, which run whether or not a graph of it is resident, and `Graph::forget_all_cached`),
//!   so no identity stays resident after the key that sealed it is gone, even one a graph let go of before the shred
//!   put there: one scan of the cache, only where a graph of the coordinate put an entry. A graph merely dropped (let
//!   go of past the server's cap of graphs held, say) scans nothing: its entries are keyed by a `graph_id` no graph
//!   has again, so they are never served; they age out of the bound as any entry not read again, unless a shred of
//!   its coordinate lets go of them first. With thousands of tenants cycling through residency, a drop costs the
//!   cache nothing, and the registry holds one id a graph that cached.
//! - **Bounded, and given back under pressure.** [`SHARDS`] shards of two generations each: a shard whose young
//!   generation reaches its share of [`ENTRIES`] makes it the old one, letting go of the old, and an old entry read
//!   again moves young; at most twice [`ENTRIES`] entries. The server's memory reclaim lets go of the whole cache
//!   ([`let_go_of_everything`]) before any graph's structures. [`IDENTITY_CACHE_BYTES`] and
//!   [`IDENTITY_CACHE_ENTRIES`] say what it holds, [`IDENTITY_CACHE_SERVED`] and [`IDENTITY_CACHE_LET_GO`] what it did.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use engram_key::{Namespace, Realm};
use engram_observe::counted;

/// Entries the cache aims to hold across every graph of the process. With [`ENTRY_OVERHEAD`] and a Neo4j elementId's
/// 45 bytes, about 55 MB a generation at this bound, 110 MB at most.
pub(crate) const ENTRIES: usize = 1 << 19;

/// Shards, each under its own lock, so readers on different workers rarely meet.
pub(crate) const SHARDS: usize = 64;

/// What an entry holds besides its identity's bytes, as [`IDENTITY_CACHE_BYTES`] counts it: the key, the `Arc`'s
/// counts and pointer, and the map's slot and spare room.
pub(crate) const ENTRY_OVERHEAD: u64 = 64;

const PER_SHARD: usize = ENTRIES / SHARDS;

/// Bytes the identity resolver cache holds now (ledger L-2362): 64 bytes an entry and its identity's length (a gauge).
pub static IDENTITY_CACHE_BYTES: AtomicU64 = AtomicU64::new(0);
/// Entries the identity resolver cache holds now (a gauge).
pub static IDENTITY_CACHE_ENTRIES: AtomicU64 = AtomicU64::new(0);
/// Reads of a node's imported identity the cache served.
pub static IDENTITY_CACHE_SERVED: AtomicU64 = AtomicU64::new(0);
/// Entries the cache let go of to stay in its bound or under memory pressure (not those a delete, a shred or a
/// dropped graph let go of).
pub static IDENTITY_CACHE_LET_GO: AtomicU64 = AtomicU64::new(0);

type Key = (u64, u64);

#[derive(Default)]
struct Generation {
    // A B-tree, as everywhere in this crate (no hashed iteration order): about 13 comparisons at a shard's 8,192.
    map: BTreeMap<Key, Arc<str>>,
    bytes: u64,
}

fn weight(v: &str) -> u64 {
    ENTRY_OVERHEAD + v.len() as u64
}

impl Generation {
    fn insert(&mut self, key: Key, v: Arc<str>) {
        let add = weight(&v);
        match self.map.insert(key, v) {
            Some(was) => {
                self.bytes = self.bytes - weight(&was) + add;
                IDENTITY_CACHE_BYTES.fetch_add(add, Ordering::Relaxed);
                IDENTITY_CACHE_BYTES.fetch_sub(weight(&was), Ordering::Relaxed);
            }
            None => {
                self.bytes += add;
                IDENTITY_CACHE_BYTES.fetch_add(add, Ordering::Relaxed);
                IDENTITY_CACHE_ENTRIES.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn remove(&mut self, key: &Key) -> Option<Arc<str>> {
        let v = self.map.remove(key)?;
        self.bytes -= weight(&v);
        IDENTITY_CACHE_BYTES.fetch_sub(weight(&v), Ordering::Relaxed);
        IDENTITY_CACHE_ENTRIES.fetch_sub(1, Ordering::Relaxed);
        Some(v)
    }

    fn retain(&mut self, keep: impl Fn(&Key) -> bool) {
        let before = (self.map.len() as u64, self.bytes);
        let mut bytes = 0;
        self.map.retain(|k, v| {
            let kept = keep(k);
            if kept {
                bytes += weight(v);
            }
            kept
        });
        self.bytes = bytes;
        IDENTITY_CACHE_BYTES.fetch_sub(before.1 - bytes, Ordering::Relaxed);
        IDENTITY_CACHE_ENTRIES.fetch_sub(before.0 - self.map.len() as u64, Ordering::Relaxed);
    }

    /// Let go of every entry: `(entries, bytes)` it held.
    fn clear(&mut self) -> (u64, u64) {
        let held = (self.map.len() as u64, self.bytes);
        self.map = BTreeMap::new();
        self.bytes = 0;
        IDENTITY_CACHE_BYTES.fetch_sub(held.1, Ordering::Relaxed);
        IDENTITY_CACHE_ENTRIES.fetch_sub(held.0, Ordering::Relaxed);
        held
    }
}

#[derive(Default)]
struct Shard {
    young: Generation,
    old: Generation,
}

impl Shard {
    fn get(&mut self, key: Key, cap: usize) -> Option<Arc<str>> {
        if let Some(v) = self.young.map.get(&key) {
            return Some(Arc::clone(v));
        }
        let v = self.old.remove(&key)?;
        self.hold(key, Arc::clone(&v), cap);
        Some(v)
    }

    /// Hold `v` for `key` in the young generation, which becomes the old one first where it is full. Not named put:
    /// the store-writer review (xtask hygiene) reads a method call of that name as a store write, and this writes
    /// none.
    fn hold(&mut self, key: Key, v: Arc<str>, cap: usize) {
        if self.young.map.len() >= cap && !self.young.map.contains_key(&key) {
            let (entries, _) = self.old.clear();
            IDENTITY_CACHE_LET_GO.fetch_add(entries, Ordering::Relaxed);
            counted!("graph.identity resolver cache let an old generation go");
            self.old = std::mem::take(&mut self.young);
        }
        self.young.insert(key, v);
    }

    fn forget(&mut self, key: Key) {
        self.young.remove(&key);
        self.old.remove(&key);
    }

    fn held(&self, graph: u64) -> usize {
        self.young.map.keys().chain(self.old.map.keys()).filter(|k| k.0 == graph).count()
    }
}

static CACHE: LazyLock<Vec<Mutex<Shard>>> = LazyLock::new(|| (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect());

fn shard(key: Key) -> MutexGuard<'static, Shard> {
    // The node id mixed, so a run of consecutive ids spreads over the shards.
    let i = (key.1.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as usize % SHARDS;
    CACHE[i].lock().unwrap_or_else(|e| e.into_inner())
}

/// The identity held for `node` of graph `graph`, if any.
pub(crate) fn get(graph: u64, node: u64) -> Option<Arc<str>> {
    let held = shard((graph, node)).get((graph, node), PER_SHARD);
    if held.is_some() {
        IDENTITY_CACHE_SERVED.fetch_add(1, Ordering::Relaxed);
        counted!("graph.identity resolver cache served a node's identity");
    }
    held
}

/// Hold `identity` for `node` of graph `graph` of coordinate `at`, read from the committed store after the graph's
/// forget epoch read `seen`. Put only:
/// - with the graph registered under `at`, judged and put under the registry's read lock, which a shred of `at` takes
///   to write while it unregisters the coordinate's graphs and scans their entries out: an entry is never held for a
///   graph a shred has unregistered. The first put of a graph, and its first after a shred, registers it.
/// - if `epoch` still reads `seen`, judged under the shard's lock: a committed delete, and a shred of a resident graph,
///   move the epoch before they let go, so a read made before either puts nothing after it.
///
/// Whether it was put.
pub(crate) fn put_unless_forgotten(
    at: (Realm, Namespace),
    graph: u64,
    node: u64,
    identity: &str,
    epoch: &AtomicU64,
    seen: u64,
) -> bool {
    loop {
        {
            let by = put_by_read();
            if by.by_coordinate.get(&at).is_some_and(|ids| ids.contains(&graph)) {
                let mut s = shard((graph, node));
                if epoch.load(Ordering::SeqCst) != seen {
                    counted!("graph.identity resolver cache put passed over: a delete committed across its read");
                    return false;
                }
                s.hold((graph, node), Arc::from(identity), PER_SHARD);
                return true;
            }
        }
        put_by_write().by_coordinate.entry(at).or_default().insert(graph);
    }
}

/// Let go of `node`'s entry of graph `graph`: a committed delete forgot its identity. The caller moved the graph's
/// forget epoch first.
pub(crate) fn forget(graph: u64, node: u64) {
    shard((graph, node)).forget((graph, node));
}

/// Graphs dropped since the last prune of their entries: at this many, one scan lets go of them all.
pub(crate) const DROPPED_BEFORE_A_PRUNE: usize = 1024;

/// The graphs that have put an entry, by coordinate, and which of them are dropped: what a shred of a coordinate lets
/// go of, whether or not its graph is still resident. One id a live graph that cached, and fewer than
/// [`DROPPED_BEFORE_A_PRUNE`] of graphs dropped since the last prune, so it is bounded by the graphs held, not by how
/// often they were opened.
#[derive(Default)]
struct PutBy {
    by_coordinate: BTreeMap<(Realm, Namespace), BTreeSet<u64>>,
    dropped: BTreeMap<u64, (Realm, Namespace)>,
}

impl PutBy {
    fn remove(&mut self, graphs: &BTreeMap<u64, (Realm, Namespace)>) {
        for (g, at) in graphs {
            if let Some(ids) = self.by_coordinate.get_mut(at) {
                ids.remove(g);
                if ids.is_empty() {
                    self.by_coordinate.remove(at);
                }
            }
            self.dropped.remove(g);
        }
    }
}

/// The registry, read by every put and written by a first put, a drop and a shred. Its lock is taken before any
/// shard's, wherever both are held.
static PUT_BY: LazyLock<RwLock<PutBy>> = LazyLock::new(|| RwLock::new(PutBy::default()));

fn put_by_read() -> RwLockReadGuard<'static, PutBy> {
    PUT_BY.read().unwrap_or_else(|e| e.into_inner())
}

fn put_by_write() -> RwLockWriteGuard<'static, PutBy> {
    PUT_BY.write().unwrap_or_else(|e| e.into_inner())
}

/// Let go of every entry of `graphs`, under the registry's write lock.
fn scan_out(graphs: &BTreeMap<u64, (Realm, Namespace)>) {
    for s in CACHE.iter() {
        let mut s = s.lock().unwrap_or_else(|e| e.into_inner());
        s.young.retain(|k| !graphs.contains_key(&k.0));
        s.old.retain(|k| !graphs.contains_key(&k.0));
    }
}

/// Graph `graph` of coordinate `at`, which put entries, is dropped. Its entries are never served again (no graph has
/// its id again) and age out of the bound; until then a shred of `at` still finds them. At
/// [`DROPPED_BEFORE_A_PRUNE`] graphs dropped, one scan lets go of all of their entries and of their registry ids. A
/// graph a shred unregistered, and that put nothing since, holds nothing and is not noted.
pub(crate) fn note_dropped(at: (Realm, Namespace), graph: u64) {
    note_dropped_pruning_at(at, graph, DROPPED_BEFORE_A_PRUNE);
}

fn note_dropped_pruning_at(at: (Realm, Namespace), graph: u64, prune_at: usize) {
    let mut by = put_by_write();
    if !by.by_coordinate.get(&at).is_some_and(|ids| ids.contains(&graph)) {
        return;
    }
    by.dropped.insert(graph, at);
    if by.dropped.len() < prune_at {
        return;
    }
    let gone = std::mem::take(&mut by.dropped);
    by.remove(&gone);
    scan_out(&gone);
    counted!("graph.identity resolver cache pruned the entries of graphs dropped");
}

/// Let go of every entry of every graph of realm `realm` (`ns` `None`) or of its namespace `ns` that put one, resident
/// or dropped: the realm is shredded, or the namespace dropped or its key destroyed. One scan of the cache where any
/// graph there put an entry, none otherwise.
pub(crate) fn forget_coordinate(realm: Realm, ns: Option<Namespace>) {
    let mut by = put_by_write();
    let graphs: BTreeMap<u64, (Realm, Namespace)> = by
        .by_coordinate
        .iter()
        .filter(|((r, n), _)| *r == realm && ns.is_none_or(|ns| *n == ns))
        .flat_map(|(at, ids)| ids.iter().map(move |g| (*g, *at)))
        .collect();
    if graphs.is_empty() {
        return;
    }
    by.remove(&graphs);
    scan_out(&graphs);
    counted!("graph.identity resolver cache let go of a shredded coordinate's identities");
}

/// Let go of every entry of every graph, under memory pressure: the bytes they held. Each node's identity is read from
/// its row again at its next read.
pub fn let_go_of_everything() -> u64 {
    let mut bytes = 0;
    for s in CACHE.iter() {
        let mut guard = s.lock().unwrap_or_else(|e| e.into_inner());
        // One reborrow of the guard, so the two generations borrow apart.
        let s = &mut *guard;
        for g in [&mut s.young, &mut s.old] {
            let (entries, b) = g.clear();
            IDENTITY_CACHE_LET_GO.fetch_add(entries, Ordering::Relaxed);
            bytes += b;
        }
    }
    bytes
}

/// Entries held for graph `graph` now.
pub(crate) fn held_for_test(graph: u64) -> usize {
    CACHE.iter().map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).held(graph)).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_is_served_and_let_go_with_its_node_or_its_coordinate() {
        let (g, at) = (u64::MAX - 7, (Realm(u32::MAX - 7), Namespace(3)));
        let epoch = AtomicU64::new(0);
        assert!(put_unless_forgotten(at, g, 1, "4:x:1", &epoch, 0));
        assert!(put_unless_forgotten(at, g, 2, "4:x:2", &epoch, 0));
        assert!(put_by_read().by_coordinate.get(&at).is_some_and(|ids| ids.contains(&g)), "the first put registered it");
        assert_eq!(get(g, 1).as_deref(), Some("4:x:1"));
        assert_eq!(get(g - 1, 1), None, "another graph's node of the same id");
        forget(g, 1);
        assert_eq!(get(g, 1), None);
        assert_eq!(held_for_test(g), 1);
        // Another namespace of the realm keeps its entries; the realm's shred takes both.
        let (h, other) = (u64::MAX - 6, (Realm(u32::MAX - 7), Namespace(4)));
        assert!(put_unless_forgotten(other, h, 1, "4:y:1", &epoch, 0));
        forget_coordinate(at.0, Some(at.1));
        assert_eq!((held_for_test(g), held_for_test(h)), (0, 1));
        assert!(!put_by_read().by_coordinate.contains_key(&at), "the shred unregistered the namespace's graphs");
        forget_coordinate(at.0, None);
        assert_eq!(held_for_test(h), 0);
        // A put after the shred registers its graph again, so the next shred finds it.
        assert!(put_unless_forgotten(at, g, 2, "4:x:2", &epoch, 0));
        forget_coordinate(at.0, None);
        assert_eq!(held_for_test(g), 0);
    }

    #[test]
    fn a_dropped_graphs_entries_go_at_a_shred_of_its_coordinate_or_at_the_next_prune() {
        let at = (Realm(u32::MAX - 8), Namespace(1));
        let epoch = AtomicU64::new(0);
        let (a, b, c) = (u64::MAX - 20, u64::MAX - 21, u64::MAX - 22);
        for g in [a, b, c] {
            assert!(put_unless_forgotten(at, g, 1, "4:z:1", &epoch, 0));
        }
        // Dropped, a graph's entries stay (never served: no graph has its id again) until a shred or a prune.
        note_dropped_pruning_at(at, a, 3);
        assert_eq!(held_for_test(a), 1);
        forget_coordinate(at.0, Some(at.1));
        assert_eq!((held_for_test(a), held_for_test(b), held_for_test(c)), (0, 0, 0), "the shred found the dropped one");
        assert!(!put_by_read().dropped.contains_key(&a));
        // A graph the shred unregistered, which put nothing since, holds nothing and is not noted at its drop.
        note_dropped_pruning_at(at, b, 1);
        assert!(!put_by_read().dropped.contains_key(&b));
        // A prune at its threshold lets go of every dropped graph's entries, and of their ids.
        for g in [a, b, c] {
            assert!(put_unless_forgotten(at, g, 1, "4:z:1", &epoch, 0));
        }
        note_dropped_pruning_at(at, a, 2);
        assert_eq!(held_for_test(a), 1, "under the threshold, nothing is scanned");
        note_dropped_pruning_at(at, b, 2);
        assert_eq!((held_for_test(a), held_for_test(b), held_for_test(c)), (0, 0, 1));
        let ids = put_by_read().by_coordinate.get(&at).cloned().unwrap_or_default();
        assert_eq!(ids, BTreeSet::from([c]), "the pruned ids are gone from the registry");
        forget_coordinate(at.0, None);
        assert_eq!(held_for_test(c), 0);
    }

    #[test]
    fn a_put_after_the_epoch_moved_is_passed_over() {
        let (g, at) = (u64::MAX - 9, (Realm(u32::MAX - 9), Namespace(1)));
        let epoch = AtomicU64::new(0);
        let seen = epoch.load(Ordering::SeqCst);
        // A delete committed between the reader's epoch read and its put.
        epoch.fetch_add(1, Ordering::SeqCst);
        forget(g, 5);
        assert!(!put_unless_forgotten(at, g, 5, "4:x:5", &epoch, seen));
        assert_eq!(get(g, 5), None);
        forget_coordinate(at.0, None);
    }

    #[test]
    fn a_shard_holds_two_generations_counts_its_bytes_and_moves_an_old_entry_read_again_young() {
        let mut s = Shard::default();
        let v = |x: &str| Arc::<str>::from(x);
        for n in 0..4 {
            s.hold((1, n), v("a"), 4);
        }
        assert_eq!(s.young.bytes, 4 * (ENTRY_OVERHEAD + 1));
        // The fifth makes the four the old generation.
        s.hold((1, 4), v("bb"), 4);
        assert_eq!((s.young.map.len(), s.old.map.len()), (1, 4));
        assert_eq!((s.young.bytes, s.old.bytes), (ENTRY_OVERHEAD + 2, 4 * (ENTRY_OVERHEAD + 1)));
        // An old entry read again moves young, so the next roll keeps it.
        assert_eq!(s.get((1, 0), 4).as_deref(), Some("a"));
        assert_eq!((s.young.map.len(), s.old.map.len()), (2, 3));
        for n in 5..7 {
            s.hold((1, n), v("c"), 4);
        }
        s.hold((1, 7), v("d"), 4);
        assert_eq!(s.young.map.len() + s.old.map.len(), 5, "at most two generations");
        assert!(s.get((1, 0), 4).is_some(), "the entry read again survived the roll");
        assert!(s.get((1, 1), 4).is_none(), "an entry not read again did not");
        // Putting a key the young generation holds never rolls it.
        let young = s.young.map.len();
        for _ in 0..10 {
            s.hold((1, 7), v("d"), young);
        }
        assert!(s.get((1, 0), 4).is_some());
        let held: u64 = s.young.map.values().chain(s.old.map.values()).map(|v| weight(v)).sum();
        assert_eq!(s.young.bytes + s.old.bytes, held, "the bytes counted are the bytes held");
        s.young.clear();
        s.old.clear();
        assert_eq!((s.young.bytes, s.old.bytes), (0, 0));
    }
}
