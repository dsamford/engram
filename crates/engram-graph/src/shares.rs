//! A graph's share of its realm's cache budgets, as it moves with what the
//! realm's other graphs hold.
//!
//! A server gives a realm's graphs shares by what they hold, so a share falls
//! as another graph of the realm fills. What a graph built under the larger
//! share was within it then:
//!
//! - a share that falls by less than a quarter lets go of nothing. It binds
//!   what is built from then on, and what stands is let go of as anything is,
//!   for room or by the memory reclaim;
//! - one that falls by more lets go a quarter at a time, one at each call,
//!   until what stands is within a third of the share: of the columns and the
//!   undeclared indexes the least recently used first, of the adjacency tables
//!   those larger than what is left.
//!
//! So a graph holds at most a third more than its share of what it built
//! before, and builds nothing past it. The setters of a budget
//! (`Graph::set_adj_table_max_entries` and its like) bind at once: a server
//! uses those where the realm's own part of the process falls.
//!
//! What stands beside a share is kept in the graph's account of its index
//! share, which is on the heap: a field of `Graph` moves its layout.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use engram_key::{Namespace, Realm};

use crate::{Graph, GraphError};

/// Whether the graph at a coordinate may be kept open for a pin of its own.
pub type MayPin = Arc<dyn Fn((Realm, Namespace)) -> bool + Send + Sync>;

/// What a graph is judged by when its realm's budgets are shared.
#[derive(Default)]
pub(crate) struct Judged {
    /// What its adjacency tables, its columns and its indexes built under a
    /// larger share may hold still; `0`: what the share says.
    adjacency: AtomicUsize,
    columns: AtomicUsize,
    indexes: AtomicUsize,
    /// One past the last id handed out, of its nodes and its relationships.
    nodes_end: AtomicU64,
    relationships_end: AtomicU64,
    /// Whether those were read of the store: before, what was handed out
    /// since the graph opened is all that is known.
    read: AtomicBool,
    /// When its last live pin ends, on the wall clock; `0` for none.
    pinned_until_ms: AtomicI64,
    may_pin: OnceLock<MayPin>,
}

impl std::fmt::Debug for Judged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Judged")
            .field("nodes_end", &self.nodes_end)
            .field("relationships_end", &self.relationships_end)
            .finish_non_exhaustive()
    }
}

impl Judged {
    /// Ids of `what`, nodes or relationships, are handed out up to `end`, one
    /// past the last.
    pub(crate) fn note_minted(&self, what: &str, end: u64) {
        let of = if what == "node" { &self.nodes_end } else { &self.relationships_end };
        of.fetch_max(end, Ordering::Relaxed);
    }

    /// The adjacency tables hold what their budget says, and nothing more.
    pub(crate) fn bind_adjacency(&self) {
        self.adjacency.store(0, Ordering::Release);
    }

    /// The same of the columns.
    pub(crate) fn bind_columns(&self) {
        self.columns.store(0, Ordering::Release);
    }

    /// The same of the indexes.
    pub(crate) fn bind_indexes(&self) {
        self.indexes.store(0, Ordering::Release);
    }
}

/// What may stand of a structure whose budget was `was`, and of which `kept`
/// stood beside it, once its budget is `now`: all of it, where the budget is
/// three quarters of it or more, else three quarters of it. A budget of `0`
/// switches a structure off and an unbounded one bounds nothing: neither is a
/// size.
fn may_stand(kept: usize, was: usize, now: usize) -> usize {
    let stands = kept.max(was);
    if now == 0 || now >= stands || stands == usize::MAX {
        return now;
    }
    if now as u128 * 4 >= stands as u128 * 3 {
        return stands;
    }
    now.max(stands - stands / 4)
}

impl Graph {
    /// About how many nodes and relationships the graph holds: how many ids it
    /// has handed out, so one emptied since still says what it held. `None`:
    /// not known, since its counters could not be read
    /// ([`Graph::note_what_it_holds`]). It reads nothing and takes no lock.
    pub fn holds_about(&self) -> Option<u64> {
        let judged = &self.index_share.judged;
        let held = |end: &AtomicU64| end.load(Ordering::Relaxed).saturating_sub(1);
        let held = held(&judged.nodes_end).saturating_add(held(&judged.relationships_end));
        (held > 0 || judged.read.load(Ordering::Acquire)).then_some(held)
    }

    /// Read the graph's id counters, for [`Graph::holds_about`]: once, before
    /// it serves anything, since its tenant's key may be asked for. What it
    /// hands out later it notes itself.
    pub fn note_what_it_holds(&self) {
        let Ok(ends) = self.under_maintenance_view(|| (self.minted_end("node"), self.minted_end("rel"))) else {
            return;
        };
        let judged = &self.index_share.judged;
        judged.note_minted("node", ends.0);
        judged.note_minted("rel", ends.1);
        judged.read.store(true, Ordering::Release);
    }

    /// The most entries an adjacency table built before its budget fell may
    /// hold still; `0`: what the budget says.
    pub(crate) fn adj_may_stand(&self) -> usize {
        // A view shares its graph's account, and is held to its own part.
        if self.view_ts().is_some() { 0 } else { self.index_share.judged.adjacency.load(Ordering::Acquire) }
    }

    /// Have the graph's share of the adjacency entries be `n`, as the module says.
    pub fn share_adj_entries(&self, n: usize) {
        let was = self.adj_table_max_entries.get();
        let kept = self.index_share.judged.adjacency.load(Ordering::Acquire);
        let stands = may_stand(kept, was, n);
        if n == was && stands == kept.max(was) {
            return;
        }
        // Both stored before the tables are looked at, as in the setter: one
        // published meanwhile is judged by its publisher.
        self.index_share.judged.adjacency.store(stands, Ordering::Release);
        self.adj_table_max_entries.set(n);
        if n > 0 && stands < kept.max(was) {
            for slot in self.adj_tables.load().values() {
                self.retire_adj_over_budget(slot);
            }
            self.settle_lent_adj();
        }
    }

    /// Have the graph's share of the column bytes be `n`, and what is held to
    /// it beside the columns: the values of relationships, the kept path trees
    /// and end sets, as the module says.
    pub fn share_column_bytes(&self, n: usize) {
        let was = self.prop_column_budget();
        let kept = self.index_share.judged.columns.load(Ordering::Acquire);
        let stands = may_stand(kept, was, n);
        if n == was && stands == kept.max(was) {
            return;
        }
        self.index_share.judged.columns.store(stands, Ordering::Release);
        {
            let mut cache = self.columns_lock();
            cache.budget = stands;
            cache.evict_to(0);
            cache.budget = n;
        }
        self.hold_bfs_trees_beside(stands);
        self.hold_constant_ends_beside(stands);
        let mut memo = self.rel_prop_memo.lock().unwrap_or_else(|e| e.into_inner());
        if memo.bytes > stands {
            let gone = memo.emptied();
            drop(memo);
            self.free_rel_props(gone);
        }
    }

    /// Have the graph's share of the derived-index bytes be `n`, as the module says. A
    /// declared index stays, as under the setter.
    pub fn share_index_bytes(&self, n: usize) {
        let was = self.derived_index_budget();
        let kept = self.index_share.judged.indexes.load(Ordering::Acquire);
        let stands = may_stand(kept, was, n);
        if n == was && stands == kept.max(was) {
            return;
        }
        self.index_share.judged.indexes.store(stands, Ordering::Release);
        self.derived_index_budget.set(n);
        self.index_share.set_share(n);
        crate::build_budget::room_moved();
        if stands < kept.max(was) {
            self.let_go_of_indexes_past(stands);
        }
    }

    /// Ask `may` before the graph takes its first live pin: set by whoever
    /// keeps the graphs open, since one with a live pin is not let go of.
    pub fn set_may_pin(&self, may: MayPin) {
        let _ = self.index_share.judged.may_pin.set(may);
    }

    /// Whether the graph has a live pin (`engram.snapshot.pin`), which goes
    /// with it if it is let go of. It takes no lock.
    pub fn is_pinned(&self) -> bool {
        let until = self.index_share.judged.pinned_until_ms.load(Ordering::Acquire);
        until > 0 && until > self.wall_ms().unwrap_or(0)
    }

    /// Whether the graph may take a pin: one that has a live one may, and any
    /// other where its keeper has room for it. Asked before the pins' lock is
    /// taken: the keeper asks [`Graph::is_pinned`] under its own.
    pub(crate) fn may_pin_here(&self) -> Result<(), GraphError> {
        let may = self.index_share.judged.may_pin.get();
        if self.is_pinned() || may.is_none_or(|may| may(self.coordinate())) {
            return Ok(());
        }
        engram_observe::counted!("graph.pins refused for the graphs their realm's pins keep open");
        Err(GraphError::SchemaConflict(
            "a pin keeps its graph open, and the pins of the realm's other namespaces and databases keep as many open \
             as may be: release one of theirs, or let it expire, first"
                .into(),
        ))
    }

    /// The graph's pins end at `ends`, each on the wall clock.
    pub(crate) fn note_pins(&self, ends: impl Iterator<Item = i64>) {
        self.index_share.judged.pinned_until_ms.store(ends.max().unwrap_or(0), Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::may_stand;

    #[test]
    fn what_stands_falls_a_quarter_at_a_time_and_not_at_all_for_less() {
        assert_eq!(may_stand(0, 100, 100), 100);
        assert_eq!(may_stand(0, 100, 75), 100, "a share that fell by a quarter let go of something");
        assert_eq!(may_stand(100, 75, 75), 100, "what may stand is asked again and falls");
        assert_eq!(may_stand(0, 100, 74), 75);
        // Asked again, until it is within a third of the share.
        let mut stands = 100;
        for _ in 0..20 {
            stands = may_stand(stands, 20, 20);
        }
        assert!((20..=26).contains(&stands), "{stands}");
        assert_eq!(may_stand(100, 20, 120), 120, "a share that grew is held to what stood");
        assert_eq!((may_stand(100, 100, 0), may_stand(0, usize::MAX, 5), may_stand(0, 5, usize::MAX)), (0, 5, usize::MAX));
        assert_eq!(may_stand(0, usize::MAX - 1, usize::MAX / 2), usize::MAX - 1 - (usize::MAX - 1) / 4);
    }
}
