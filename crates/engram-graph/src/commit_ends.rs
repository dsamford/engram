//! A read that wants columns the cache holds, while a commit of its graph
//! publishes, waits for the commit to end before it reads the nodes' records
//! instead.
//!
//! WHY. While a commit publishes nothing says what a cached column holds of it, so
//! none is served, and the serve itself waits a few thousand yields. A commit that
//! publishes for longer than that, behind the store's log or with its thread put
//! off, sent each read of those columns to the records: a hundred thousand blocks
//! from the disk for values the cache held.
//!
//! ONLY FOR THAT REASON. The serve says why it gave no column ([`Said`]). One whose
//! copies were lost to commits, one a reader may not copy, or one a commit retired is
//! not given sooner for a wait: such a read goes to the records at once. And however
//! often a read asks, its serves copy a column no oftener than one serve may.
//!
//! WHOM IT IS FOR: a walk of a label or of part of one, and a pipeline's or a
//! seek's nodes, where the cache holds EVERY column they read. With one missing the
//! records are read for that one, and the others come with them.
//!
//! HOW LONG: up to 16,384 nodes as long as their records would take to read from
//! memory, at 4 us each, so that such a read at most takes twice as long for having
//! waited in vain, and one of few nodes does not wait at all. From there two
//! seconds: records that many lie on the disk where a graph is larger than its
//! memory, a tenth of a millisecond and more each, and two seconds are little beside
//! them. A read that finds them all in memory, beside a commit of more than two
//! seconds, loses the two seconds.
//!
//! BY WHAT IT IS WOKEN: by nothing. It looks every millisecond at the one word that
//! says whether a commit publishes. No commit does anything for it.
//!
//! NO ANSWER IS OLDER FOR IT. The wait serves nothing: the columns are asked for
//! again, and the cache judges them as it does every time, with no commit
//! publishing, in step with the last, and what commits noted read into them.
//!
//! WHO DOES NOT WAIT: a statement in a transaction, whose snapshot would age; a
//! thread that publishes itself; one past the half of the workers that may wait;
//! one that is stopped.
//!
//! BEFORE A WALK OF COLUMNS THE CACHE HOLDS ([`waited_to_line_up`], switched by
//! [`Graph::set_wait_by_price`]). A statement that would ask its conditions a
//! batch at a time over cached columns lined up with their label's nodes, and is
//! not given one as a commit publishes, walks the label instead. It waits first,
//! at the most as long as that walk would take: so whatever the commit does, it
//! takes at most twice the better of the two. The walk's price is its nodes times
//! what a node of the last walks took, measured by this process as they ran
//! ([`note_a_walk_in_batches`]); until one has, 4 us.
//!
//! ONCE A STATEMENT. What a statement has waited is taken off whatever it would
//! wait next, for another column, another round or its records: a commit that
//! hangs costs it one wait, and commits without end no more. The wait is held to
//! the server's clock beside its looks, which come late on a busy machine.
//!
//! NOTHING A COMMIT NEEDS IS HELD AS IT WAITS. The serve has let go of the cache's
//! lock, and of the turn to line a column up, before it says why it gave no
//! column; the columns lined up before that one are let go of with it. A build
//! with the test hooks panics where the lock is held
//! (`work_outside_the_columns_lock`).

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use engram_observe::counted;

use crate::gather_gate::ColumnKey;
use crate::interp::{RunOnGraph, run_on};
use crate::{Graph, NotServed, PropColumn, SpentOn, counters, spent, waits};

/// The nodes whose records take a millisecond to read from memory, at 4 us each.
const NODES_A_LOOK: usize = 250;

/// The nodes from which a read waits all it may.
const NODES_OF_A_LONG_READ: usize = 16_384;

/// The most looks a read waits, a millisecond each.
const LOOKS_MOST: u32 = 2_000;

/// How often a read asks for its columns again. A commit that begins as another
/// ends sends it back; under commits that never pause it reads the records.
const TRIES: u32 = 4;

const A_LOOK: Duration = Duration::from_millis(1);

#[cfg(test)]
std::thread_local! {
    static LOOKS_FOR_TEST: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
std::thread_local! {
    /// The looks this thread's reads have taken.
    pub(crate) static LOOKED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Have the reads of this thread wait `looks`, whatever they read.
#[cfg(test)]
pub(crate) fn looks_for_test(looks: u32) {
    LOOKS_FOR_TEST.with(|l| l.set(Some(looks)));
}

/// The copies one read's serves made of a column, and whether it was counted that
/// they were not enough.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Copies {
    /// Those that landed.
    pub(crate) made: usize,
    told: bool,
    /// Why the last serve gave no column.
    why: Option<WhyNot>,
}

/// Why a serve gave a reader of the whole label no column, in the order of
/// [`counters::PROP_COLUMN_LINE_UP_WHYS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WhyNot {
    /// The cache doesn't hold it.
    NotHeld,
    /// A commit of the graph published still once the serve's last wait for one
    /// had reached its bound.
    Publishing,
    /// A commit had noted a change on it since the serve's last fold.
    NotePending,
    /// The copies its folds made of it were lost to commits, as often as a
    /// serve copies.
    Copies,
    /// A commit went past it without a note of what it changed: let go of.
    Behind,
    /// The cache keeps nothing.
    KeepsNothing,
}

std::thread_local! {
    /// Why the last column asked for on this thread was not lined up.
    static NOT_LINED_UP: Cell<Option<WhyNot>> = const { Cell::new(None) };
    /// The looks the statement of a run has waited on this thread.
    static WAITED: Cell<(Option<RunOnGraph>, u32)> = const { Cell::new((None, 0)) };
}

/// Forget why a column before was not lined up: others are asked for.
pub(crate) fn asks_for_columns() {
    NOT_LINED_UP.with(|why| why.set(None));
}

/// What a node of a walk judged in batches takes, in nanoseconds: of the last
/// walks of this process, the latest weighed an eighth. 0 before the first.
static A_NODE_IN_BATCHES_NS: AtomicU64 = AtomicU64::new(0);

/// Before a walk was measured, as long as a record takes.
const A_NODE_UNMEASURED_NS: u64 = 1_000_000 / NODES_A_LOOK as u64;

/// The nodes of a walk from which its time says what a node takes.
const NODES_MEASURED: usize = 4_096;

/// A walk of `nodes` nodes was judged in batches, whole, in `micros`.
pub(crate) fn note_a_walk_in_batches(nodes: usize, micros: u64) {
    if nodes < NODES_MEASURED {
        return;
    }
    let took = (micros.saturating_mul(1_000) / nodes as u64).max(1);
    let weighed = |was: u64| if was == 0 { took } else { (was.saturating_mul(7).saturating_add(took) / 8).max(1) };
    let _ = A_NODE_IN_BATCHES_NS.fetch_update(Relaxed, Relaxed, |was| Some(weighed(was)));
}

/// The looks a walk of `nodes` nodes in batches is worth: a millisecond each.
pub(crate) fn price_of_a_walk(nodes: usize) -> u32 {
    let a_node = match A_NODE_IN_BATCHES_NS.load(Relaxed) {
        0 => A_NODE_UNMEASURED_NS,
        measured => measured,
    };
    #[cfg(test)]
    if let Some(looks) = LOOKS_FOR_TEST.with(Cell::get) {
        return looks;
    }
    #[cfg(test)]
    let a_node = A_NODE_FOR_TEST.with(Cell::get).unwrap_or(a_node);
    let looks = (nodes as u64).saturating_mul(a_node) / 1_000_000;
    u32::try_from(looks).unwrap_or(u32::MAX).min(LOOKS_MOST)
}

#[cfg(test)]
std::thread_local! {
    static A_NODE_FOR_TEST: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Have a node of a walk in batches take `nanos` for this thread.
#[cfg(test)]
pub(crate) fn a_node_takes_for_test(nanos: u64) {
    A_NODE_FOR_TEST.with(|n| n.set(Some(nanos)));
}

/// The looks this thread's statement has waited already; none with the switch
/// off, or outside a statement.
fn waited_already(graph: &Graph) -> u32 {
    let run = run_on(graph).filter(|_| graph.wait_by_price_enabled());
    match (run, WAITED.with(Cell::get)) {
        (Some(run), (Some(of), looks)) if run == of => looks,
        _ => 0,
    }
}

pub(crate) fn note_waited(graph: &Graph, looks: u32) {
    if let Some(run) = run_on(graph) {
        let before = waited_already(graph);
        WAITED.with(|w| w.set((Some(run), before.saturating_add(looks))));
    }
}

/// The looks a walk of `nodes` nodes in batches is worth to this statement: its
/// price, less what the statement has waited already, for whatever it waited.
pub(crate) fn worth_waiting(graph: &Graph, nodes: usize) -> u32 {
    price_of_a_walk(nodes).saturating_sub(waited_already(graph)).min(Patience::of(graph, nodes).looks)
}

/// A column of `label` was not lined up for a statement about to ask its
/// conditions of `nodes` nodes: whether to ask for them once more. Only where a
/// commit published and the cache holds every column of `props` and `presence`;
/// after waiting for it, as long as the walk is worth and no longer.
pub(crate) fn waited_to_line_up(graph: &Graph, label: &str, props: &[String], presence: &[String], nodes: usize) -> bool {
    if !graph.wait_by_price_enabled() || NOT_LINED_UP.with(Cell::take) != Some(WhyNot::Publishing) {
        return false;
    }
    let looks = worth_waiting(graph, nodes);
    if looks == 0 {
        return false;
    }
    let (asked, cold) = graph.asked_and_cold_columns(label, props, presence);
    if asked.is_empty() || !cold.is_empty() {
        return false;
    }
    Patience { looks, tries: 1 }.for_a_commit(graph)
}

impl Copies {
    /// With the reason its serve ended without the column.
    pub(crate) fn because(self, why: WhyNot) -> Copies {
        Copies { why: Some(why), ..self }
    }

    /// Count that a column was not served to be lined up with its label's
    /// members, by why: its statement's conditions are asked over a walk.
    pub(crate) fn count_not_lined_up(self) {
        NOT_LINED_UP.with(|last| last.set(self.why));
        if let Some(why) = self.why {
            counters::PROP_COLUMN_LINE_UPS_NOT_SERVED[why as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// With one more where `copied`.
    pub(crate) fn and(self, copied: bool) -> Copies {
        Copies { made: self.made + usize::from(copied), ..self }
    }

    /// Whether it is still to be counted.
    pub(crate) fn tell(self) -> bool {
        !self.told
    }

    /// Counted now.
    pub(crate) fn told(self) -> Copies {
        Copies { told: true, ..self }
    }
}

/// What the serves of one read said of the columns it asked for.
#[derive(Debug, Default)]
pub(crate) struct Said {
    copies: RefCell<BTreeMap<ColumnKey, Copies>>,
    /// The last column not served, and why, as its serve said.
    last: Cell<Option<(ColumnKey, NotServed)>>,
    /// One it asks for no more.
    no_more: Cell<Option<ColumnKey>>,
}

impl Said {
    /// Ask `serve` for the column `key`, handing it the read's copies of it.
    pub(crate) fn of(
        &self,
        key: Option<ColumnKey>,
        serve: impl FnOnce(&Cell<Copies>) -> Result<PropColumn, NotServed>,
    ) -> Result<PropColumn, NotServed> {
        self.last.set(None);
        let Some(key) = key else { return Err(NotServed::Walk) };
        if self.no_more.get() == Some(key) {
            return Err(NotServed::Walk);
        }
        let copies = Cell::new(self.copies.borrow().get(&key).copied().unwrap_or_default());
        let served = serve(&copies);
        if copies.get().made > 0 || copies.get().told {
            self.copies.borrow_mut().insert(key, copies.get());
        }
        if let Err(why) = served {
            self.last.set(Some((key, why)));
        }
        served
    }

    /// Whether the last column was not served for a commit that published.
    pub(crate) fn a_commit_publishes(&self) -> bool {
        matches!(self.last.get(), Some((_, NotServed::Publishing)))
    }

    /// The last column not served is not asked for again.
    pub(crate) fn ask_no_more(&self) {
        self.no_more.set(self.last.get().map(|(key, _)| key));
    }
}

/// What one read may wait for commits to end, in all.
#[derive(Debug)]
pub(crate) struct Patience {
    pub(crate) looks: u32,
    tries: u32,
}

impl Patience {
    /// Of a read of `nodes` nodes of `graph`.
    pub(crate) fn of(graph: &Graph, nodes: usize) -> Patience {
        if graph.in_txn() {
            return Patience { looks: 0, tries: 0 };
        }
        let looks = if nodes < NODES_OF_A_LONG_READ { (nodes / NODES_A_LOOK) as u32 } else { LOOKS_MOST };
        #[cfg(test)]
        let looks = LOOKS_FOR_TEST.with(std::cell::Cell::get).unwrap_or(looks);
        let looks = looks.saturating_sub(waited_already(graph));
        Patience { looks, tries: if looks == 0 { 0 } else { TRIES } }
    }

    /// Whether anything of it is left.
    pub(crate) fn is_left(&self) -> bool {
        self.tries > 0
    }

    /// Where a column was not served for a commit that published, by what `said`:
    /// [`Patience::for_a_commit`]. Never for another reason.
    pub(crate) fn wait(&mut self, graph: &Graph, said: &Said) -> bool {
        said.a_commit_publishes() && self.for_a_commit(graph)
    }

    /// Wait for no commit of `graph` to be publishing: whether that came, and the
    /// columns may be asked for again. At once where the commit has ended since.
    fn for_a_commit(&mut self, graph: &Graph) -> bool {
        // The stop first: a stopped statement asks for nothing again.
        if self.tries == 0 || crate::cancel::cancel_requested() {
            return false;
        }
        self.tries -= 1;
        if graph.cache_vintage().is_some() {
            return true;
        }
        if self.looks == 0 || crate::publishing_fences_held(graph) > 0 {
            return false;
        }
        let Some(_place) = waits::place() else {
            counted!("graph.a read of columns held did not wait for a commit: half the workers wait");
            return false;
        };
        counted!("graph.a read of columns held waited for a commit to end");
        counters::PROP_COLUMN_READS_HELD_FOR_A_COMMIT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _spent = spent::spending(SpentOn::PublishingCommit);
        crate::work_outside_the_columns_lock("wait for a commit");
        let (nobodys, never) = (Mutex::new(()), Condvar::new());
        // What it waits is this statement's, however the wait ends.
        let had = self.looks;
        let from = spent::now_micros().filter(|_| graph.wait_by_price_enabled());
        let ended = loop {
            if self.looks == 0 {
                break Some(false);
            }
            if crate::cancel::cancel_requested() {
                break None;
            }
            self.looks -= 1;
            #[cfg(test)]
            LOOKED.with(|n| n.set(n.get() + 1));
            let held = nobodys.lock().unwrap_or_else(|e| e.into_inner());
            drop(never.wait_timeout(held, A_LOOK));
            if graph.cache_vintage().is_some() {
                break Some(true);
            }
            // By the clock too: a look can take longer than its millisecond.
            if let (Some(from), Some(now)) = (from, spent::now_micros()) {
                let gone = u32::try_from(now.saturating_sub(from) / 1_000).unwrap_or(u32::MAX);
                self.looks = self.looks.min(had.saturating_sub(gone));
            }
        };
        if graph.wait_by_price_enabled() {
            note_waited(graph, had - self.looks);
        }
        if let Some(true) | None = ended {
            return ended.is_some();
        }
        counted!("graph.a read of columns held waited for a commit in vain");
        counters::PROP_COLUMN_READS_HELD_IN_VAIN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        false
    }
}

/// Before `nodes` nodes of `label` are read from its columns of `props` and
/// `presence`: wait, where the cache holds them all and a commit publishes.
pub(crate) fn before_columns_are_read(graph: &Graph, label: &str, props: &[String], presence: &[String], nodes: usize) {
    if graph.cache_vintage().is_some() {
        return;
    }
    let mut patience = Patience::of(graph, nodes);
    if patience.is_left() {
        let (asked, cold) = graph.asked_and_cold_columns(label, props, presence);
        if !asked.is_empty() && cold.is_empty() {
            patience.for_a_commit(graph);
        }
    }
}
