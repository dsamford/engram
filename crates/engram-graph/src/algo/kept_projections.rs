//! What the graphs keep of the projections their algorithms ran over, for the statements
//! after ([`Graph::algo_graph`]): how much of it there may be, how much there is, and what
//! goes first.
//!
//! ONE BOUND FOR THE PROCESS, which one graph alone may fill with the two it keeps at most. A
//! projection is given its room before it is kept, for itself and its reverse, whether that
//! is built or not, and gives it back as it goes, by whatever road. Where the room is not there, one of the realms that
//! hold the most, the newcomer counted to its own, gives its projection read longest ago,
//! and so on until it is. So a realm that holds no more than its equal part of the bound
//! loses nothing to another, and one that builds without end pushes out its own. A
//! projection that would need more than that gives serves its statement and is not kept.
//!
//! WHAT IS KEPT GOES: once its graph has committed, at the server's next look over its graphs
//! or its reclaim's; under memory pressure, with the property columns and before them, those
//! no statement reads any longer first ([`reclaim_kept_projections`]); and with its graph.
//! The next run builds it again, to the same answer. One a statement is reading is passed
//! over by the reclaim; let go of for another's room or for its age, it stays until that
//! statement ends, and the memory line names it so (`let_go_held.rs`).

use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use std::sync::{Arc, Mutex, MutexGuard};

use engram_observe::counted;

use super::graph::{AlgoProjection, KEPT_PROJECTIONS, ProjectionKey, kept_slot, kept_slot_made, kept_slots};
use crate::reclaim::{self, Reclaimed, Tier};
use crate::stmt_memory::in_statement;
use crate::{Graph, build_budget, counters};

/// What the projections of every graph may hold together where nobody says: 4 GiB. A server sets it by the memory it may use.
static BOUND: AtomicU64 = AtomicU64::new(2 * super::BYTE_CEILING);

/// Have the projections every graph of the process keeps hold no more than `bytes` together,
/// from the next that is kept on.
pub fn set_kept_projection_bound(bytes: u64) {
    BOUND.store(bytes, Release);
}

/// One projection a graph keeps.
pub(super) struct KeptProjection {
    /// The graph's vintage it was built at (`Graph::cache_vintage`): it is served at no other.
    at: u64,
    pub(super) key: ProjectionKey,
    built: AlgoProjection,
    realm: u32,
    used: Arc<Used>,
    room: Room,
}

/// When a kept projection was last read.
#[derive(Default)]
struct Used {
    /// As the reclaim stamps what a statement reads, in its own epochs, which stand still where
    /// no reclaim runs.
    hot: AtomicU64,
    /// Its place among the reads of them all: who gives for another's room goes by this.
    read: AtomicU64,
}

/// The reads of kept projections so far.
static READS: AtomicU64 = AtomicU64::new(0);

impl Used {
    /// It is read now.
    fn now(&self) {
        self.read.store(READS.fetch_add(1, Relaxed).saturating_add(1), Relaxed);
        if in_statement() {
            reclaim::stamp(&self.hot);
        }
    }
}

impl KeptProjection {
    /// The projection, where it is `key`'s and stands at `at`.
    pub(super) fn read(&self, at: u64, key: &ProjectionKey) -> Option<AlgoProjection> {
        if self.at != at || self.key != *key {
            return None;
        }
        self.used.now();
        Some(self.built.clone())
    }

    /// Whether letting go of it frees it: no statement reads it.
    fn free_to_go(&self) -> bool {
        self.built.alone()
    }
}

/// A kept projection's room under the process's bound, by its number: given back as it drops.
struct Room(u64);

impl Room {
    /// Whether it was not given up for another's meanwhile. Asked under its graph's lock, it
    /// holds until that goes: who gives it up takes the projection out under the same lock.
    fn stands(&self) -> bool {
        rooms().contains_key(&self.0)
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        rooms().remove(&self.0);
    }
}

/// Whose a room is, and what it is for.
struct Taken {
    realm: u32,
    graph: u64,
    bytes: u64,
    used: Arc<Used>,
}

/// The rooms taken, by their numbers, which rise. Its lock is taken last, a graph's own
/// before it, and only as a projection is kept or goes.
static ROOMS: Mutex<BTreeMap<u64, Taken>> = Mutex::new(BTreeMap::new());
static NEXT_ROOM: AtomicU64 = AtomicU64::new(1);

fn rooms() -> MutexGuard<'static, BTreeMap<u64, Taken>> {
    ROOMS.lock().unwrap_or_else(|e| e.into_inner())
}

/// A room as its giving up is weighed: its place among the reads, its number and its bytes.
type Reading = (u64, u64, u64);

/// Which rooms are given up so that `bytes` more of `realm`'s fit under `bound`: `None` where
/// they do not without taking of a realm that holds less.
fn who_gives(rooms: &BTreeMap<u64, Taken>, realm: u32, bytes: u64, bound: u64) -> Option<Vec<u64>> {
    let mut total = rooms.values().fold(bytes, |sum, t| sum.saturating_add(t.bytes));
    if total <= bound {
        return Some(Vec::new());
    }
    // Each realm's bytes, and its rooms, the one read longest ago last. Sorted once, since
    // every projection's room waits on this lock.
    let mut held: BTreeMap<u32, (u64, Vec<Reading>)> = BTreeMap::from([(realm, (bytes, Vec::new()))]);
    for (number, t) in rooms {
        let of = held.entry(t.realm).or_default();
        of.0 = of.0.saturating_add(t.bytes);
        of.1.push((t.used.read.load(Relaxed), *number, t.bytes));
    }
    held.values_mut().for_each(|of| of.1.sort_unstable_by(|a, b| b.cmp(a)));
    let mut gives: Vec<u64> = Vec::new();
    while total > bound {
        let most = held.values().map(|of| of.0).max()?;
        let of = held
            .values_mut()
            .filter(|of| of.0 == most && !of.1.is_empty())
            .min_by_key(|of| of.1.last().copied())?;
        let (_, number, went) = of.1.pop()?;
        of.0 = of.0.saturating_sub(went);
        total = total.saturating_sub(went);
        gives.push(number);
    }
    Some(gives)
}

/// Room for `bytes` of `graph`'s, of `realm`, and for `instead`, the room of one of its own that
/// goes for it: those that give theirs up have gone by then. Where there is none, all stay.
fn room_for(realm: u32, graph: u64, bytes: u64, used: &Arc<Used>, instead: Option<u64>) -> Option<Room> {
    let (room, gives) = {
        let mut rooms = rooms();
        let its = instead.and_then(|n| rooms.remove(&n).map(|t| (n, t)));
        let Some(gives) = who_gives(&rooms, realm, bytes, BOUND.load(Acquire)) else {
            rooms.extend(its);
            return None;
        };
        let mut gives: Vec<(u64, u64)> =
            gives.into_iter().filter_map(|n| rooms.remove(&n).map(|t| (t.graph, n))).collect();
        gives.extend(its.map(|(n, t)| (t.graph, n)));
        let number = NEXT_ROOM.fetch_add(1, Relaxed);
        let used = Arc::clone(used);
        rooms.insert(number, Taken { realm, graph, bytes, used });
        (Room(number), gives)
    };
    for (graph, number) in gives {
        counted!("algo.kept projection let go of for the room of another");
        free(take(graph, number, |_| true));
    }
    Some(room)
}

/// Takes the projection of room `number` out of what `graph` keeps, where it is there still
/// and `may` go.
fn take(graph: u64, number: u64, may: impl Fn(&KeptProjection) -> bool) -> Vec<KeptProjection> {
    let Some(slot) = kept_slot(graph) else {
        return Vec::new();
    };
    let mut kept = slot.lock().unwrap_or_else(|e| e.into_inner());
    match kept.iter().position(|k| k.room.0 == number && may(k)) {
        Some(at) => vec![kept.remove(at)],
        None => Vec::new(),
    }
}

/// Lets go of what was kept, outside its graph's lock: what was a statement's still stays
/// named on the memory line until that ends. The bytes this frees.
pub(super) fn free(gone: Vec<KeptProjection>) -> u64 {
    let alone = gone.iter().filter(|k| k.free_to_go()).map(|k| k.built.held_bytes()).sum();
    gone.iter().for_each(|k| k.built.note_let_go());
    alone
}

/// Takes out of `kept` what goes as `key` is kept at `at` whatever comes of it: what no longer
/// stands, and an earlier of the same key.
fn outlived(kept: &mut Vec<KeptProjection>, at: u64, key: &ProjectionKey) -> Vec<KeptProjection> {
    let (stay, gone) = std::mem::take(kept).into_iter().partition(|k| k.at == at && k.key != *key);
    *kept = stay;
    gone
}

/// The place in `kept` of the one that goes for another, where the graph keeps as many as it
/// may: the one read longest ago.
fn least_read(kept: &[KeptProjection]) -> Option<usize> {
    let read = |k: &KeptProjection| k.used.read.load(Relaxed);
    let least = (0..kept.len()).min_by_key(|at| read(&kept[*at]));
    least.filter(|_| kept.len() >= KEPT_PROJECTIONS)
}

/// How many projections the graphs of the process keep, those of its views of the past among
/// them, and what they hold.
#[must_use]
pub fn kept_projections_held() -> (usize, usize) {
    kept_slots().iter().fold((0, 0), |(n, bytes), (_, slot)| {
        let kept = slot.lock().unwrap_or_else(|e| e.into_inner());
        (n + kept.len(), bytes.saturating_add(held_in(&kept)))
    })
}

fn held_in(kept: &[KeptProjection]) -> usize {
    let bytes = kept.iter().fold(0u64, |sum, k| sum.saturating_add(k.built.held_bytes()));
    usize::try_from(bytes).unwrap_or(usize::MAX)
}

/// Lets go of kept projections until `bytes` have gone, or nothing cold is left: the memory
/// reclaim's first pass over them. The realm that holds the most of what may go gives first,
/// the largest times longest idle of its own, until another holds more. What a statement
/// reads, what is small and what was read just now are left, as at every rung.
pub fn reclaim_kept_projections(bytes: u64) -> Reclaimed {
    reclaim_at(bytes, Tier::Cold)
}

/// Its second pass: those read again and again, a while apart.
pub fn reclaim_warm_kept_projections(bytes: u64) -> Reclaimed {
    reclaim_at(bytes, Tier::Warm)
}

/// Its last: large ones read just now.
pub fn reclaim_hot_kept_projections(bytes: u64) -> Reclaimed {
    reclaim_at(bytes, Tier::Hot)
}

/// A projection that may go: its order, its graph, its room and what it holds.
type MayGo = (u128, u64, u64, u64);

fn reclaim_at(bytes: u64, tier: Tier) -> Reclaimed {
    let mut out = Reclaimed::default();
    if bytes == 0 {
        return out;
    }
    let mut realms: BTreeMap<u32, (u64, Vec<MayGo>)> = BTreeMap::new();
    for (graph, slot) in kept_slots() {
        // One being read or kept this moment is left.
        let Ok(kept) = slot.try_lock() else {
            continue;
        };
        for k in kept.iter().filter(|k| k.free_to_go()) {
            let (held, stamp) = (k.built.held_bytes(), k.used.hot.load(Relaxed));
            match reclaim::tier_of(held, stamp, false) {
                Ok(t) if t == tier => {
                    let of = realms.entry(k.realm).or_default();
                    of.0 = of.0.saturating_add(held);
                    of.1.push((reclaim::score(held, stamp), graph, k.room.0, held));
                }
                Ok(t) => reclaim::passed_over(t, tier),
                Err(why) => reclaim::note_kept(why),
            }
        }
    }
    realms.values_mut().for_each(|of| of.1.sort_unstable());
    while out.alone < bytes {
        let Some(of) = realms.values_mut().filter(|of| !of.1.is_empty()).max_by_key(|of| of.0) else {
            break;
        };
        let Some((_, graph, number, held)) = of.1.pop() else {
            break;
        };
        of.0 = of.0.saturating_sub(held);
        let gone = take(graph, number, KeptProjection::free_to_go);
        if !gone.is_empty() {
            out.add(free(gone), true);
            counted!("algo.kept projection let go of under memory pressure");
        }
    }
    if out.structures > 0 {
        counters::STRUCTURES_RECLAIMED.fetch_add(out.structures, Relaxed);
        // Room may have appeared for a build deferred for it.
        build_budget::room_moved();
    }
    out
}

impl Graph {
    /// Keeps `built`, the projection of `key` built at vintage `at`, for the statements after,
    /// where there is room for it and its reverse.
    pub(super) fn keep_projection(&self, at: u64, key: &ProjectionKey, built: &AlgoProjection) {
        // One its graph committed past while it was built is served to nobody: it takes no
        // room of another's, nor the place of one built since.
        let stands = || self.cache_vintage() == Some(at);
        if !stands() {
            counted!("algo.graph not kept: its graph committed while it was built");
            return;
        }
        let most = built.most_bytes();
        let slot = kept_slot_made(self.graph_id);
        let lock = || slot.lock().unwrap_or_else(|e| e.into_inner());
        // What goes in any case goes before room is asked for, or another's would for it.
        let gone = outlived(&mut lock(), at, key);
        free(gone);
        // One of the graph's own goes for it only once there is room.
        let instead = {
            let kept = lock();
            least_read(&kept).map(|at| kept[at].room.0)
        };
        let used = Arc::new(Used::default());
        used.now();
        let realm = self.realm().0;
        let Some(room) = room_for(realm, self.graph_id, most, &used, instead) else {
            counted!("algo.graph not kept: the projections kept leave no room for it");
            return;
        };
        let fresh = KeptProjection { at, key: key.clone(), built: built.clone(), realm, used, room };
        let gone = {
            let mut kept = lock();
            // Its weight encrypted during the build, it is kept no more: an ENCRYPT drops
            // what is kept weighted by the property under this lock
            // (`forget_kept_projections_weighted_by`), after it installs. Nor is anything of a
            // graph that goes.
            let withheld = key.weight.as_deref().is_some_and(|p| self.is_encrypted_property(p));
            if self.mark().goes() || withheld || !fresh.room.stands() || !stands() {
                return;
            }
            // Others may have been kept since.
            let mut gone = outlived(&mut kept, at, key);
            while let Some(least) = least_read(&kept) {
                gone.push(kept.remove(least));
            }
            // Before anybody else can read it, who would be charged to this statement.
            built.note_kept();
            kept.push(fresh);
            gone
        };
        free(gone);
        counted!("algo.graph kept for the next statement");
    }

    /// How many projections this graph keeps, and what they hold.
    pub(crate) fn kept_projections(&self) -> (usize, usize) {
        kept_slot(self.graph_id).map_or((0, 0), |slot| {
            let kept = slot.lock().unwrap_or_else(|e| e.into_inner());
            (kept.len(), held_in(&kept))
        })
    }

    /// What the projections it kept before its last commit hold, that nothing reads: no
    /// statement is served one again.
    pub(crate) fn outdated_projections(&self) -> u64 {
        let (Some(now), Some(slot)) = (self.cache_vintage(), kept_slot(self.graph_id)) else {
            return 0;
        };
        let kept = slot.lock().unwrap_or_else(|e| e.into_inner());
        kept.iter().filter(|k| k.at != now && k.free_to_go()).fold(0, |sum, k| sum.saturating_add(k.built.held_bytes()))
    }

    /// Lets go of the projections it kept before its last commit: how many, and the bytes that
    /// frees. The server asks it of each graph it holds twice a minute, and its reclaim at
    /// every step.
    pub fn let_go_of_outdated_projections(&self) -> (usize, u64) {
        let (Some(now), Some(slot)) = (self.cache_vintage(), kept_slot(self.graph_id)) else {
            return (0, 0);
        };
        let gone = {
            let mut kept = slot.lock().unwrap_or_else(|e| e.into_inner());
            let (stay, gone): (Vec<KeptProjection>, Vec<KeptProjection>) =
                std::mem::take(&mut *kept).into_iter().partition(|k| k.at == now);
            *kept = stay;
            gone
        };
        let n = gone.len();
        if n > 0 {
            counted!("algo.kept projection let go of: its graph has committed since");
        }
        (n, free(gone))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_a_statement_reads_is_passed_over_until_it_is_done() {
        use engram_key::{Namespace, Realm};
        let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
        g.create_node(&["P".to_string()], &BTreeMap::new()).expect("a node");
        let key = ProjectionKey { labels: Vec::new(), types: Vec::new(), dir: crate::Dir::Out, weight: None };
        let read = g.algo_graph(&key).expect("a projection");
        let slot = kept_slot(g.graph_id).expect("the graph keeps it");
        let number = slot.lock().unwrap_or_else(|e| e.into_inner())[0].room.0;
        let went = || take(g.graph_id, number, KeptProjection::free_to_go).len();
        assert_eq!(went(), 0, "one a statement reads was let go of under it");
        drop(read);
        assert_eq!(went(), 1, "and goes once nobody does");
        assert!(!rooms().contains_key(&number), "with its room");
    }

    /// A run whose graph committed while it built comes to keep its projection last: it is of
    /// no use to anybody, and the one built since stays.
    #[test]
    fn one_its_graph_committed_past_takes_no_place() {
        use engram_key::{Namespace, Realm};
        let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
        let node = || g.create_node(&["P".to_string()], &BTreeMap::new()).expect("a node");
        node();
        let key = ProjectionKey { labels: Vec::new(), types: Vec::new(), dir: crate::Dir::Out, weight: None };
        let before = g.cache_vintage().expect("nothing publishes");
        let late = g.algo_graph(&key).expect("a projection");
        node();
        let now = g.cache_vintage().expect("nothing publishes");
        assert_eq!(g.algo_graph(&key).expect("a projection").len(), 2);
        let kept = || -> Vec<(u64, usize)> {
            let slot = kept_slot(g.graph_id).expect("the graph keeps one");
            let kept = slot.lock().unwrap_or_else(|e| e.into_inner());
            kept.iter().map(|k| (k.at, k.built.len())).collect()
        };
        assert_eq!(kept(), [(now, 2)], "the premise: the one that stands is kept");
        g.keep_projection(before, &key, &late);
        assert_eq!(kept(), [(now, 2)], "a projection nobody is served took the place of one that stands");
    }

    fn taken(realm: u32, bytes: u64) -> Taken {
        Taken { realm, graph: 0, bytes, used: Arc::default() }
    }

    #[test]
    fn those_who_hold_the_most_give_and_the_longest_idle_of_theirs_first() {
        let rooms = BTreeMap::from([(1, taken(1, 10)), (2, taken(2, 40)), (3, taken(2, 40)), (4, taken(3, 10))]);
        assert_eq!(who_gives(&rooms, 1, 10, 110), Some(vec![]), "it fits");
        assert_eq!(who_gives(&rooms, 1, 10, 100), Some(vec![2]), "a realm that holds less lost its own");
        rooms[&2].used.read.store(9, Relaxed);
        assert_eq!(who_gives(&rooms, 1, 10, 100), Some(vec![3]), "one read since went before one that was not");
        // One that would hold the most itself takes nothing of the others'.
        assert_eq!(who_gives(&rooms, 4, 90, 150), None);
        assert_eq!(who_gives(&rooms, 2, 40, 90), Some(vec![3, 2]), "it pushes out its own");
        // As much each: the oldest goes, whoever's.
        let even = BTreeMap::from([(5, taken(9, 10)), (6, taken(3, 10)), (7, taken(5, 10))]);
        assert_eq!(who_gives(&even, 1, 10, 30), Some(vec![5]));
        assert_eq!(who_gives(&BTreeMap::new(), 1, 31, 30), None);
    }
}
