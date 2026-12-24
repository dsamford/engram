//! Measurement levers for the per-graph commit word (remediation plan V12,
//! RP6), compiled only into a build with the `commit-word-levers` feature.
//!
//! RP6 budgets the per-graph commit sequence at "none on the commit path: one
//! increment per graph commit". M39's design needs more than the sequence: a
//! kept cache is served only while no commit of its graph is publishing, so
//! each commit counts itself in the sequence's word before its rows are
//! visible and out again after, and moves the commit point — three atomic
//! read-modify-writes on two words, and a direct write's fence adds and takes
//! away one more. The decision recorded for that excess is that the design
//! stands, and that a same-binary A/B on the write shapes measures it. These
//! are that A/B's arms, each pulled per thread:
//!
//! - [`CommitWord::OneIncrement`]: the plan's one increment per commit — the
//!   sequence moves, nothing counts itself publishing, the point stands
//!   still. A kept cache is then served while a commit is publishing, which
//!   is unsound, and why no serving build holds this lever;
//! - [`with_statement_carried`]`(false)`: the morsel executor handed out
//!   without the statement's holder of row-built projections
//!   (`interp::CarryStatement`), the `Arc` each `Graph::exec` makes and the
//!   one each morsel clones. A worker then opens no row-built projection;
//! - [`with_count_while_publishing`]`(true)`: the count fast path answering
//!   from the count store at once, where a serving build first waits for
//!   every writer whose rows are visible to record what it changed (L-1113).
//!   A count answered while a commit publishes can then be below rows its
//!   reader has just read.
//!
//! The arms are told apart by counters, fired in both directions: under a
//! trace, a commit counts [`PUBLISHED`] or [`ONE_INCREMENT`], and an
//! executor handed out counts [`CARRIED`] or [`NOT_CARRIED`]. Both arms of a
//! lever pay the same thread-local read of it and the same counter call, so
//! what the A/B sees is what the arm takes away.
//!
//! The hygiene gate refuses the feature in any crate but this one, and in any
//! dependency table but this crate's own tests'.

use std::cell::Cell;

/// Counted under a trace by a commit that moved the commit word as every
/// serving build does: its publishing count, its point and its sequence.
pub const PUBLISHED: &str = "graph.commit published through its publishing count";

/// Counted under a trace by a commit that moved the commit word by the one
/// increment the plan budgeted, a measurement arm.
pub const ONE_INCREMENT: &str = "graph.commit counted by one increment, a measurement arm";

/// Counted under a trace by an executor handed out carrying the statement's
/// holder of row-built projections, as every serving build hands it out.
pub const CARRIED: &str = "graph.executor handed out carrying its statement";

/// Counted under a trace by an executor handed out without it, a
/// measurement arm.
pub const NOT_CARRIED: &str = "graph.executor handed out without its statement, a measurement arm";

/// How a commit moves its graph's commit word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitWord {
    /// As a serving build commits: counted publishing before its rows are
    /// visible, its point and its sequence moved after.
    Publishing,
    /// The one increment RP6 budgeted: the sequence alone.
    OneIncrement,
}

thread_local! {
    static ONE_INCREMENT_ARM: Cell<bool> = const { Cell::new(false) };
    static NOT_CARRIED_ARM: Cell<bool> = const { Cell::new(false) };
}

/// Restores a lever when the arm's closure ends, however it ends.
struct Restore {
    cell: &'static std::thread::LocalKey<Cell<bool>>,
    was: bool,
}

impl Drop for Restore {
    fn drop(&mut self) {
        self.cell.with(|c| c.set(self.was));
    }
}

fn pulled<R>(cell: &'static std::thread::LocalKey<Cell<bool>>, on: bool, f: impl FnOnce() -> R) -> R {
    let was = cell.with(|c| c.replace(on));
    let _restore = Restore { cell, was };
    f()
}

/// Run `f` with this thread's commits moving the commit word as `arm` says.
pub fn with_commit_word<R>(arm: CommitWord, f: impl FnOnce() -> R) -> R {
    pulled(&ONE_INCREMENT_ARM, arm == CommitWord::OneIncrement, f)
}

/// Run `f` with the executors this thread hands out carrying their statement
/// (`true`, as a serving build does) or not.
pub fn with_statement_carried<R>(carried: bool, f: impl FnOnce() -> R) -> R {
    pulled(&NOT_CARRIED_ARM, !carried, f)
}

/// Whether this thread's commits count by one increment.
#[inline]
pub(crate) fn one_increment() -> bool {
    ONE_INCREMENT_ARM.with(Cell::get)
}

/// Whether the executors this thread hands out carry their statement.
#[inline]
pub(crate) fn statement_carried() -> bool {
    !NOT_CARRIED_ARM.with(Cell::get)
}

thread_local! {
    static COUNT_WHILE_PUBLISHING_ARM: Cell<bool> = const { Cell::new(false) };
}

/// Run `f` with this thread's count fast path answering from the count store
/// at once (`true`), as it did before it waited for the writers whose rows
/// are visible — a measurement arm, unsound: a count answered while a commit
/// publishes can be below rows the reader has just read — or waiting
/// (`false`, as a serving build does). The A/B of what the wait costs a count
/// under writes.
pub fn with_count_while_publishing<R>(on: bool, f: impl FnOnce() -> R) -> R {
    pulled(&COUNT_WHILE_PUBLISHING_ARM, on, f)
}

/// Whether this thread's count fast path answers while its graph publishes.
#[inline]
pub(crate) fn count_while_publishing() -> bool {
    COUNT_WHILE_PUBLISHING_ARM.with(Cell::get)
}

/// Note commit `ts` of `g` as one of its commits is noted, and do nothing
/// else of a commit: entered among the unnoted commits as the store
/// allocates it (`Publishing::allocated`), then noted once its
/// rows are visible (`Graph::note_point`) — the two `fetch_max`es and the two
/// short sections of the graph's latch of unnoted commits that every commit
/// of a graph pays, measured alone and contended (ledger L-1116,
/// `what_noting_a_commits_point_costs_at_n_writers`). No row is written and
/// the store's clock does not move, so the point it notes names no commit: a
/// graph it is called on is a measurement's and nothing else's.
pub fn note_a_commit(g: &crate::Graph, ts: u64) {
    g.note_allocated(ts);
    g.note_point(ts);
}

/// `g`'s commits entered as allocated and not noted yet: for a measurement
/// that checks every commit it timed was noted.
pub fn unnoted_commits(g: &crate::Graph) -> usize {
    g.unnoted.lock().unwrap_or_else(|e| e.into_inner()).len()
}
