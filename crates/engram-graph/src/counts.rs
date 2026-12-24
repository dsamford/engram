//! What a statement changed, counted as Neo4j's result summary counts it
//! (ledger L-2371).
//!
//! Neo4j ends a statement's stream with a `SUCCESS` whose `stats` map holds
//! what the statement changed, and its drivers read it as
//! `summary.counters`. A client decides by those counts: a delete that
//! reports no node deleted is taken as one that found nothing. So each of
//! the graph's mutations counts what it did, by Neo4j 5.26.27's rule, and
//! the statement's counts go back with its result
//! ([`crate::interp::run_stmt_counted`]).
//!
//! # Whose counts
//!
//! The STATEMENT's, not its transaction's. A `CALL {} IN TRANSACTIONS`
//! commits a transaction a batch and is counted whole; bulk ingest and a
//! direct write publish with no transaction around the statement; and Neo4j
//! reports a statement's counts at its last `PULL` though its transaction
//! may later roll back. So the counts are kept in a tally the statement
//! opens on its thread (`Statement::open`) and every morsel worker of it
//! is handed (`CarryCounts`), as its meter is.
//!
//! An attempt a conflict runs again is counted once: the loops that re-run a
//! change on a conflict (`attempt`) count each attempt into a tally of its
//! own, the thread's sink while it runs and so its workers' too, and keep
//! only the one that committed. A statement that fails returns no counts.
//! A COMMIT's schema work, its revert, the recovery of a stopped COMMIT's
//! intent and the builds a stop left run `Uncounted`, whatever calls them;
//! maintenance and every internal row run outside any statement, or inside
//! one of a primitive's own, and count nothing.
//!
//! # How each counts
//!
//! * a node created: one node, each of its labels, each of its non-null
//!   properties;
//! * a relationship created: one relationship, each of its non-null
//!   properties;
//! * a property set to a value: one, whatever was there, since Neo4j counts
//!   the write and not the change; set to null over a present property: one;
//!   over an absent one: none, except as an entry of a map `SET` (`SET e +=
//!   map`, `SET e = map`), whose null counts one wherever its property's name
//!   exists in the namespace, held or not, and none (making no name) where it
//!   does not (ledger L-2374);
//! * a label added: one for each the node did not carry; removed: one for
//!   each it did;
//! * a node deleted: one, and each relationship a detach took, counted by
//!   the relationship's own delete;
//! * an index or constraint made or dropped: one, and an `IF [NOT] EXISTS`
//!   that found nothing to do none. A constraint's own index is not
//!   counted.
//!
//! # What a scope hides
//!
//! A count is an answer, and answers nothing a session's scope hides
//! (remediation plan M8). Every mutation a count follows passed the write
//! choke point first, which refuses a write of what the scope hides; a
//! statement that would remove a property the session may not read
//! (`REMOVE`, `SET n = map`) is refused before it writes; and a removal that
//! runs is counted only where the session may read the property
//! (`access::shows_prop`).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use engram_cypher::Value;

/// What one statement changed, in Neo4j's eleven counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatementCounts {
    /// Nodes created.
    pub nodes_created: u64,
    /// Nodes deleted.
    pub nodes_deleted: u64,
    /// Relationships created.
    pub relationships_created: u64,
    /// Relationships deleted, a detach's among them.
    pub relationships_deleted: u64,
    /// Property writes: a value set, whatever was there, or a present
    /// property removed.
    pub properties_set: u64,
    /// Labels a node gained.
    pub labels_added: u64,
    /// Labels a node lost.
    pub labels_removed: u64,
    /// Indexes made.
    pub indexes_added: u64,
    /// Indexes dropped.
    pub indexes_removed: u64,
    /// Constraints made.
    pub constraints_added: u64,
    /// Constraints dropped.
    pub constraints_removed: u64,
}

/// One of the eleven counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Count {
    NodesCreated,
    NodesDeleted,
    RelationshipsCreated,
    RelationshipsDeleted,
    PropertiesSet,
    LabelsAdded,
    LabelsRemoved,
    IndexesAdded,
    IndexesRemoved,
    ConstraintsAdded,
    ConstraintsRemoved,
}

const COUNTS: usize = 11;

impl StatementCounts {
    /// Whether the statement changed nothing.
    pub fn is_empty(&self) -> bool {
        self.entries().iter().all(|(_, n)| *n == 0)
    }

    /// Each count under Neo4j's name for it, in Neo4j's order.
    pub fn entries(&self) -> [(&'static str, u64); 11] {
        [
            ("nodes-created", self.nodes_created),
            ("nodes-deleted", self.nodes_deleted),
            ("relationships-created", self.relationships_created),
            ("relationships-deleted", self.relationships_deleted),
            ("properties-set", self.properties_set),
            ("labels-added", self.labels_added),
            ("labels-removed", self.labels_removed),
            ("indexes-added", self.indexes_added),
            ("indexes-removed", self.indexes_removed),
            ("constraints-added", self.constraints_added),
            ("constraints-removed", self.constraints_removed),
        ]
    }

    /// The `stats` map Neo4j's last `SUCCESS` of a statement carries: the
    /// counts that are not 0, and `contains-updates`. `None` where the
    /// statement changed nothing, where Neo4j sends no `stats` at all.
    pub fn neo4j_stats(&self) -> Option<BTreeMap<String, Value>> {
        if self.is_empty() {
            return None;
        }
        let mut stats: BTreeMap<String, Value> = self
            .entries()
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(k, n)| ((*k).to_string(), Value::Int(i64::try_from(*n).unwrap_or(i64::MAX))))
            .collect();
        stats.insert("contains-updates".to_string(), Value::Bool(true));
        Some(stats)
    }

    fn fields(&self) -> [u64; COUNTS] {
        self.entries().map(|(_, n)| n)
    }

    fn from_fields(f: [u64; COUNTS]) -> StatementCounts {
        StatementCounts {
            nodes_created: f[0],
            nodes_deleted: f[1],
            relationships_created: f[2],
            relationships_deleted: f[3],
            properties_set: f[4],
            labels_added: f[5],
            labels_removed: f[6],
            indexes_added: f[7],
            indexes_removed: f[8],
            constraints_added: f[9],
            constraints_removed: f[10],
        }
    }

    fn less(&self, earlier: &StatementCounts) -> StatementCounts {
        let (a, b) = (self.fields(), earlier.fields());
        StatementCounts::from_fields(std::array::from_fn(|i| a[i].saturating_sub(b[i])))
    }
}

/// A statement's counts, or one attempt's, as its threads add to them: its
/// own and each morsel worker it hands work to.
#[derive(Default)]
pub(crate) struct Tally {
    counts: [AtomicU64; COUNTS],
}

impl Tally {
    fn add(&self, which: Count, n: u64) {
        self.counts[which as usize].fetch_add(n, Relaxed);
    }

    fn plus(&self, c: &StatementCounts) {
        for (i, n) in c.fields().into_iter().enumerate() {
            if n > 0 {
                self.counts[i].fetch_add(n, Relaxed);
            }
        }
    }

    fn read(&self) -> StatementCounts {
        StatementCounts::from_fields(std::array::from_fn(|i| self.counts[i].load(Relaxed)))
    }
}

thread_local! {
    /// Where this thread's counts go: the running statement's tally, or the
    /// attempt's open inside it ([`attempt`]), on its thread and its
    /// workers'.
    static TALLY: RefCell<Option<Arc<Tally>>> = const { RefCell::new(None) };
}

/// Count `n` of `which` into this thread's tally: the running statement's,
/// or the attempt's open inside it; nowhere for a write no statement made.
pub(crate) fn add(which: Count, n: u64) {
    if n == 0 {
        return;
    }
    TALLY.with(|t| {
        if let Some(t) = t.borrow().as_ref() {
            t.add(which, n);
        }
    });
}

/// Run `f`, one attempt of a change a conflict may run again, counting what
/// it does into a tally of its own: this thread's sink while it runs, so a
/// worker it hands work to counts there too. The counts come back with its
/// outcome, and are the statement's only once [`keep`] is given them, after
/// the attempt committed; one inside another attempt is kept into that one.
pub(crate) fn attempt<R>(f: impl FnOnce() -> R) -> (R, StatementCounts) {
    // With nothing to keep it into, there is nothing to count.
    if current().is_none() {
        return (f(), StatementCounts::default());
    }
    let own = Arc::new(Tally::default());
    let r = with_tally(Some(Arc::clone(&own)), f);
    (r, own.read())
}

/// An attempt's counts, kept: it committed.
pub(crate) fn keep(c: StatementCounts) {
    if c.is_empty() {
        return;
    }
    TALLY.with(|t| {
        if let Some(t) = t.borrow().as_ref() {
            t.plus(&c);
        }
    });
}

/// Nothing is counted on this thread while it is held, whatever statement
/// called: a COMMIT's schema work, its revert, a stopped COMMIT's recovery
/// and the builds a stop left are no statement's to count, and are made so
/// here rather than by where they are called from.
pub(crate) struct Uncounted(Option<Option<Arc<Tally>>>);

impl Uncounted {
    /// Hold off counting on this thread until the guard is dropped.
    pub(crate) fn enter() -> Uncounted {
        Uncounted(Some(TALLY.with(|t| t.replace(None))))
    }
}

impl Drop for Uncounted {
    fn drop(&mut self) {
        if let Some(prev) = self.0.take() {
            TALLY.with(|t| *t.borrow_mut() = prev);
        }
    }
}

/// A statement's counting, open on its thread from [`Statement::open`] to
/// [`Statement::finish`].
pub(crate) struct Statement {
    tally: Arc<Tally>,
    /// The tally's counts as this statement opened, where it shares one an
    /// enclosing statement opened: this one's counts are the difference.
    from: StatementCounts,
    /// What was installed before, put back when this ends.
    prev: Option<Option<Arc<Tally>>>,
}

impl Statement {
    /// Open a statement's counting on this thread. A statement run inside
    /// another counts into the enclosing one's tally too, and answers its
    /// own part of it.
    pub(crate) fn open() -> Statement {
        let shared = TALLY.with(|t| t.borrow().clone());
        match shared {
            Some(tally) => {
                let from = tally.read();
                Statement { tally, from, prev: None }
            }
            None => {
                let tally = Arc::new(Tally::default());
                let prev = TALLY.with(|t| t.replace(Some(Arc::clone(&tally))));
                Statement {
                    tally,
                    from: StatementCounts::default(),
                    prev: Some(prev),
                }
            }
        }
    }

    /// What the statement changed.
    pub(crate) fn finish(self) -> StatementCounts {
        self.tally.read().less(&self.from)
    }
}

impl Drop for Statement {
    fn drop(&mut self) {
        if let Some(prev) = self.prev.take() {
            TALLY.with(|t| *t.borrow_mut() = prev);
        }
    }
}

/// The statement's tally on this thread, for a worker to be handed.
pub(crate) fn current() -> Option<Arc<Tally>> {
    TALLY.with(|t| t.borrow().clone())
}

/// Run `f` with `tally` as this thread's statement tally, the previous one
/// put back after.
pub(crate) fn with_tally<R>(tally: Option<Arc<Tally>>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Option<Arc<Tally>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(prev) = self.0.take() {
                TALLY.with(|t| *t.borrow_mut() = prev);
            }
        }
    }
    let _restore = Restore(Some(TALLY.with(|t| t.replace(tally))));
    f()
}

/// The morsel executor, handing each worker the statement's tally, as
/// [`crate::stmt_memory::CarryMeter`] hands it the statement's meter: what a
/// worker writes is the statement's to count.
pub(crate) struct CarryCounts {
    pub(crate) inner: Arc<dyn crate::ScopedExec>,
    pub(crate) tally: Arc<Tally>,
}

impl crate::ScopedExec for CarryCounts {
    fn width(&self) -> usize {
        self.inner.width()
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let tally = &self.tally;
        self.inner.for_each(n, &|i| with_tally(Some(Arc::clone(tally)), || f(i)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_changed_sends_no_stats() {
        assert_eq!(StatementCounts::default().neo4j_stats(), None);
    }

    #[test]
    fn the_stats_hold_the_counts_that_are_not_zero_and_contains_updates() {
        let c = StatementCounts {
            nodes_created: 1,
            labels_added: 1,
            properties_set: 2,
            ..Default::default()
        };
        let stats = c.neo4j_stats().expect("a change");
        let keys: Vec<&str> = stats.keys().map(String::as_str).collect();
        assert_eq!(keys, ["contains-updates", "labels-added", "nodes-created", "properties-set"]);
        assert_eq!(stats["properties-set"], Value::Int(2));
        assert_eq!(stats["contains-updates"], Value::Bool(true));
    }

    #[test]
    fn a_count_with_no_statement_open_goes_nowhere() {
        add(Count::NodesCreated, 1);
        let s = Statement::open();
        assert!(s.finish().is_empty());
    }

    #[test]
    fn an_attempt_is_the_statements_only_once_kept() {
        let s = Statement::open();
        let ((), lost) = attempt(|| add(Count::PropertiesSet, 3));
        assert_eq!(lost.properties_set, 3);
        let ((), kept) = attempt(|| add(Count::PropertiesSet, 1));
        keep(kept);
        assert_eq!(s.finish().properties_set, 1, "the attempt a conflict ran again is not counted");
    }

    #[test]
    fn a_statement_inside_another_answers_its_own_part_and_counts_into_both() {
        let outer = Statement::open();
        add(Count::NodesCreated, 2);
        let inner = Statement::open();
        add(Count::NodesCreated, 1);
        assert_eq!(inner.finish().nodes_created, 1);
        assert_eq!(outer.finish().nodes_created, 3);
        assert!(current().is_none(), "the outer statement's end put back no tally");
    }

    #[test]
    fn a_worker_an_attempt_hands_work_to_counts_into_the_attempt() {
        let s = Statement::open();
        let ((), counted) = attempt(|| {
            let sink = current().expect("the attempt's");
            std::thread::scope(|sc| {
                sc.spawn(|| with_tally(Some(Arc::clone(&sink)), || add(Count::PropertiesSet, 2)));
            });
        });
        assert_eq!(counted.properties_set, 2, "the worker's write is the attempt's");
        assert!(s.finish().is_empty(), "and not the statement's, until it is kept");
    }

    #[test]
    fn nothing_is_counted_while_uncounted_is_held() {
        let s = Statement::open();
        {
            let _off = Uncounted::enter();
            add(Count::ConstraintsAdded, 1);
        }
        add(Count::NodesCreated, 1);
        let c = s.finish();
        assert_eq!((c.constraints_added, c.nodes_created), (0, 1));
    }

    #[test]
    fn a_worker_handed_the_tally_counts_into_the_statement() {
        let s = Statement::open();
        let tally = current().expect("open");
        std::thread::scope(|sc| {
            sc.spawn(|| with_tally(Some(Arc::clone(&tally)), || add(Count::RelationshipsCreated, 4)));
        });
        assert_eq!(s.finish().relationships_created, 4);
    }
}
