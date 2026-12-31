//! Whole-label column gathers take turns while their columns are cold (ledger
//! L-2708), of a graph that asks for it ([`crate::Graph::set_gathers_in_turn`], a
//! server's `--gathers-in-turn`). OFF BY DEFAULT: nothing here is asked then, no
//! gather waits, is counted or reads its blocks once, and one whose statement was
//! stopped hears it as its meter does and not else.
//!
//! # The defect this closes
//!
//! A whole-label walk gathers the columns it reads and the cache keeps them for
//! the statements after it. With no column kept yet, as a server starts, every
//! statement over a label gathers it: two that want one column each read every
//! record of the label, and as many gathers of different labels run at once as
//! there are workers. What each reads is not what it keeps: a record is read by
//! its block, which a wide record fills alone, for a property of a few bytes.
//! None of that was held to anything, and no meter counts it, as no statement
//! holds it.
//!
//! # The rule
//!
//! A walk that would gather a column the cache holds nothing of asks for a TURN
//! before its first read:
//! - **one gather a column.** Where another statement gathers one of its columns,
//!   it waits for that gather and looks at the cache again. It waits so ONCE: a
//!   gather that ended with its column not kept leaves the waiters to gather for
//!   themselves, and a column the cache lately declined to keep is waited for by
//!   nobody;
//! - **what the gathers hold together is bounded**, by [`GATHERS_CEILING_PART`] of
//!   the memory ceiling, each counted at its estimate before it reads. A gather
//!   past what is left waits for one to end; one larger than the bound runs once
//!   all begun before it have ended, so a walk always runs, later;
//! - **room is given in the order it was asked for** (ledger L-2710). Taken by
//!   whoever looked first as a gather ended, it went to a smaller one that had just
//!   come, again and again, and a large label's gather waited until its client left.
//!   A walk has its number as it first needs room, under the lock it is judged
//!   under: all that read then have lower ones, and are counted. One that waits for
//!   room is passed by none that asked for it later, but for two that wait for
//!   nothing: one of a small estimate, so a label of little is not held up behind
//!   one of much, and one past the waiters' bound below. Those alone are not counted
//!   against it: it has room once what was begun BEFORE it leaves it some, or has
//!   all ended. So the gathers together stand above the bound by those two kinds,
//!   by one larger than it, and by no other. What a walk in the line waits for is a
//!   set that only shrinks: none waits for ever, and one at the head holds back
//!   those behind it no longer than the gathers before it read. A walk that waited
//!   for another's column has no number for that wait, or it would go beside every
//!   gather begun meanwhile. It leaves the line for a statement's gather of its
//!   column once at most, and for the warm's within that wait's limit, and has a new
//!   number as it comes back. A gather that reads waits for nothing, so no two
//!   wait for each other;
//! - **no more than half the server's workers wait** ([`crate::waits`]), the
//!   standby workers among them but while memory is short, for this
//!   or for anything else, over every graph. A waiter
//!   sleeps on its worker, and with every worker asleep a one-row seek is answered
//!   by nobody. One past that gathers for itself: what it gathers is on its
//!   statement's meter as any walk's is, its blocks are read once and let go of,
//!   and there are at most as many such as there are workers;
//! - a waiter whose statement is stopped ends there: the gathers wake it as they
//!   read, and it looks for itself every [`LOOKS_EVERY_MS`] where none does, as one
//!   that joins or keeps its columns, or whose thread is held, wakes nobody;
//! - a gather whose statement is stopped, by its client, its time limit or the end
//!   of its session, reads on and keeps its columns: those who wait want them, and
//!   so does the client's next try. Nothing of it is answered to anyone. But not
//!   once its SERVER STOPS, which the engine is told apart by the flag the server
//!   gives its workers ([`on_a_servers_worker`]), nor where it was given none, nor
//!   one stopped for memory: it reads no further, and nothing of it is kept;
//! - nor where nobody needs it to: such a gather, an ORPHAN, ends where every column
//!   of it is gathered by another as well that had its turn before it, and never for
//!   one begun later, which has less of it; and it ends where the process stands at the line statements are
//!   refused at, whose memory it would hold for nobody waiting by name. Not at the
//!   reclaim's line under it, which a busy server crosses every few minutes. Once
//!   one of its threads has found so, all of it ends.
//!
//! What the gathers hold together by their estimates, its highest and those past the
//! waiters' bound are metrics, and one that held half as much again as its estimate
//! is said in the log ([`note_held`]): the bound is only as good as the estimates.
//!
//! Besides:
//! - a statement in a transaction waits for no other's column, since its snapshot
//!   ages as it waits: it gathers for itself, within the bound.
//!
//! A gather in its turn reads its blocks as a span scan does
//! (`Store::get_many_projected_once_with`): those the cache has no room for are let
//! go of by the thread that read them, and displace nothing.
//!
//! The warm that rebuilds the working set once a server listens takes a turn for
//! the columns of each label it reads ([`take`]): a statement that wants one waits
//! for it as for another statement's. It read its rows beside the warm, each such
//! statement the whole label's records, as many at once as there were workers, for
//! a column the warm had begun to read before it. The warm waits for none, and is
//! held to the column cache's room and the build line instead of the bound.
//!
//! It waits for the WARM no longer than [`WARM_WAIT_MS`]: the warm reads all of a
//! label's columns on one thread, half a minute of a large one. Past that the first
//! statement takes a turn for its own column, beside the warm, and the others wait
//! for that one as for any other statement's: sent on each by itself, a crowd that
//! wants one column would have read the label as many times, three seconds later.
//! The warm, finding the column kept, drops its own; coming to it later, it gathers
//! none. A warm that ends with a column not kept is no gather waited for once
//! either: of those who waited, one gathers it.
//!
//! It is asked only for a cold column, never where the cache holds one behind the
//! graph's commits: those are folded, by whoever reads them, and a queue at each
//! write would make every reader wait for one.
//!
//! A statement that holds a turn waits for no other turn, so two cannot wait for
//! each other: a walk loads its columns and runs no statement while it does.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use engram_observe::counted;

/// A column of a graph: the graph's id, its label's and its property's token,
/// and whether it is of presence only.
pub(crate) type ColumnKey = (u32, u32, bool);

/// The part of the memory ceiling the gathers in flight hold together, by their
/// estimates.
pub(crate) const GATHERS_CEILING_PART: u64 = 16;

/// The part of that bound under which a gather's estimate is small, and waits for
/// no room.
const SMALL_PART: u64 = 64;

/// How often a waiter looks at its stop, and at the gathers in flight, where
/// nothing wakes it.
const LOOKS_EVERY_MS: u64 = 250;

/// How long a statement waits for the warm's reading of its column, in
/// milliseconds: a stated bound, well inside what a client waits.
const WARM_WAIT_MS: u64 = 3_000;

/// The walks that asked for a label's cold columns that are remembered, the latest.
const WANTED: usize = 1_024;

/// How long a label counts as wanted once a walk asked for cold columns of it.
const WANTED_FOR_MS: u64 = 60_000;

/// The columns a gather lately ended without keeping that are remembered.
const UNKEPT: usize = 256;

struct Running {
    turn: u64,
    graph: u64,
    keys: Vec<ColumnKey>,
    bytes: u64,
    /// Its walk's number in the order of asking for room; 0 for the warm's.
    asked: u64,
    /// The bytes of the values its runs have gathered, as each ends.
    gathered: u64,
    /// It was found not worth reading on: every thread of it ends.
    ends: bool,
    /// The warm's reading of a label.
    warm: bool,
    /// A statement's, of a column the warm reads that it waited for long enough.
    beside_the_warm: bool,
}

/// How long one statement has waited for the warm, over all it asks for one walk,
/// and its number in the order of asking for room.
#[derive(Default)]
pub(crate) struct WarmWait {
    since_ms: Option<u64>,
    over: bool,
    /// Its number in the order of asking for room, once it has asked.
    asked: Option<u64>,
    /// It has left the line for a statement's gather of its column, as it does once.
    left_the_line: bool,
    /// The gather whose end it was last counted as waiting for. Its asking ends
    /// as ANY gather of the process ends, to look at the cache again, and it
    /// asks anew: still waiting for the same one, it is the same wait.
    counted_for: Option<u64>,
    /// Its label was noted as wanted, once for a walk.
    noted: bool,
}

impl WarmWait {
    /// Whether the wait is over, by the clock `now`: never with none.
    fn is_over(&mut self, now: Option<u64>) -> bool {
        if let Some(now) = now {
            let since = *self.since_ms.get_or_insert(now);
            self.over |= now.saturating_sub(since) >= WARM_WAIT_MS;
        }
        self.over
    }
}

/// The clock a wait for the warm is held to, in milliseconds: the server's, as the
/// engine reads none; for a graph a test gave a time, that.
fn now_ms(graph: u64) -> Option<u64> {
    #[cfg(test)]
    if let Some(at) = TEST_TIMES.lock().unwrap_or_else(|e| e.into_inner()).get(&graph) {
        return Some(*at);
    }
    let _ = graph;
    crate::spent::now_micros().map(|micros| micros / 1_000)
}

#[cfg(test)]
static TEST_TIMES: Mutex<std::collections::BTreeMap<u64, u64>> = Mutex::new(std::collections::BTreeMap::new());

/// How often a waiter of each graph was sent to look at the cache again.
#[cfg(test)]
static TEST_LOOKS: Mutex<std::collections::BTreeMap<u64, u64>> = Mutex::new(std::collections::BTreeMap::new());

#[cfg(test)]
thread_local! {
    /// What runs once between a walk's look, which found a column cold, and its
    /// asking for a turn.
    static ONCE_LOOKED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// Have `then` run once on this thread, after its next walk has found a column
/// cold and before it asks for its turn.
#[cfg(test)]
pub(crate) fn once_looked_for_test(then: impl FnOnce() + 'static) {
    ONCE_LOOKED.with(|o| *o.borrow_mut() = Some(Box::new(then)));
}

/// A walk has found a column cold ([`once_looked_for_test`]).
#[cfg(test)]
pub(crate) fn looked_for_test() {
    if let Some(then) = ONCE_LOOKED.with(|o| o.borrow_mut().take()) {
        then();
    }
}

#[cfg(test)]
pub(crate) fn looks_for_test(graph: u64) -> u64 {
    TEST_LOOKS.lock().unwrap_or_else(|e| e.into_inner()).get(&graph).copied().unwrap_or(0)
}

/// Have the waits of `graph`'s statements for the warm read the time `ms`.
#[cfg(test)]
pub(crate) fn set_time_for_test(graph: u64, ms: u64) {
    TEST_TIMES.lock().unwrap_or_else(|e| e.into_inner()).insert(graph, ms);
}

struct Gate {
    turns: u64,
    /// The numbers given to those that asked for room.
    asks: u64,
    /// The numbers of those that wait for room.
    line: Vec<u64>,
    /// The turns that have ended.
    ended: u64,
    running: Vec<Running>,
    /// Columns whose gather ended and the cache did not keep, oldest first.
    unkept: VecDeque<(u64, ColumnKey)>,
    /// The graph of each statement that waits.
    waiting: Vec<u64>,
    /// When a walk asked for cold columns, of which graph and label, oldest first.
    wanted: VecDeque<(u64, u64, u32)>,
}

static GATE: Mutex<Gate> = Mutex::new(Gate {
    turns: 0,
    asks: 0,
    line: Vec::new(),
    ended: 0,
    running: Vec::new(),
    unkept: VecDeque::new(),
    waiting: Vec::new(),
    wanted: VecDeque::new(),
});
/// A gather ended, or one that reads asks its waiters to look at their stops.
static MOVED: Condvar = Condvar::new();
/// The statements that wait for a turn, for [`wake`].
static WAITING: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// The turn this thread's walk holds, 0 for none.
    static HOLDS: Cell<u64> = const { Cell::new(0) };
    /// The flag the server this thread works for sets as it stops.
    static SERVER_STOPS: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// This thread runs the statements of a server that sets `stops` as it stops, before
/// it waits for the statements it was given: what tells a gather whose statement was
/// stopped, and that reads on for those who wait, that nobody waits any more.
pub fn on_a_servers_worker(stops: Arc<AtomicBool>) {
    SERVER_STOPS.with(|s| *s.borrow_mut() = Some(stops));
}

/// Whether this thread runs a server's statements ([`on_a_servers_worker`]).
pub(crate) fn is_a_servers_worker() -> bool {
    SERVER_STOPS.with(|s| s.borrow().is_some())
}

/// How a gather on this thread, and on each thread it is split over, reads.
#[derive(Clone)]
pub(crate) struct Reads {
    /// Its blocks are read once: a label's records read whole to keep a column of
    /// them, by a walk in its turn or by the warm.
    pub(crate) once: bool,
    /// Whether it looks for its statement's stop as it reads: where gathers take
    /// turns.
    hears_its_stop: bool,
    /// The turn it reads in, 0 for none.
    turn: u64,
    /// The flag its server sets as it stops, where it has one.
    server_stops: Option<Arc<AtomicBool>>,
    /// The bytes from which what it has read is told its meter as it ends, though they are
    /// under the next step (`GATHER_TOLD_FROM`).
    pub(crate) told_from: u64,
}

impl Reads {
    /// How one of a split gather's runs reads, where each worker's share is `runs` of them:
    /// what they leave untold together is no more than one run a worker's was.
    pub(crate) fn of_one_run_in(&self, runs: usize) -> Reads {
        Reads { told_from: self.told_from / runs.max(1) as u64, ..self.clone() }
    }

    /// Whether the next run of a split gather is not to be begun: its statement was stopped,
    /// and it is not one that reads on. A run's charge hears a stop at each mebibyte, which a
    /// run may not reach; so where there is a meter, or it looks for its stop, it is asked
    /// here between them.
    pub(crate) fn ends_between_runs(&self) -> bool {
        crate::cancel::cancel_requested()
            && (self.hears_its_stop || crate::stmt_memory::current().is_some())
            && !self.reads_on()
    }

    /// How a gather begun on this thread reads. `in_turns`: its graph's gathers take
    /// turns; `warming`: it is the warm's.
    ///
    /// Where they take none it doesn't look for its statement's stop between
    /// records, but its charge does: a gather whose statement is metered, as each is
    /// under a memory ceiling, hears it as its values reach the next mebibyte, reads
    /// no further, and nothing of it is kept. Only one that charges nothing more after
    /// the stop reads to its label's end and has its column kept: one with no meter,
    /// one of presence, one with less than a mebibyte left. So without turns a column
    /// that takes longer to gather than its statement may run is begun again by each
    /// that wants it, and had by none.
    pub(crate) fn here(in_turns: bool, warming: bool) -> Reads {
        Reads {
            once: in_turns && (holds() || warming),
            hears_its_stop: in_turns,
            turn: HOLDS.with(Cell::get),
            server_stops: SERVER_STOPS.with(|s| s.borrow().clone()),
            told_from: crate::GATHER_TOLD_FROM,
        }
    }

    /// Whether the gather reads no further, asked as it reads: its statement was
    /// stopped, and it is not one that reads on.
    pub(crate) fn end_here(&self) -> bool {
        self.hears_its_stop && crate::cancel::cancel_requested() && !self.reads_on()
    }

    /// Whether it reads in a turn, whose bytes are told ([`Reads::gathered`]).
    pub(crate) fn in_turn(&self) -> bool {
        self.turn != 0
    }

    /// A run of it ended with `bytes` of values gathered.
    pub(crate) fn gathered(&self, bytes: u64) {
        if self.in_turn() {
            if let Some(r) = gate().running.iter_mut().find(|r| r.turn == self.turn) {
                r.gathered = r.gathered.saturating_add(bytes);
            }
        }
    }

    /// Whether a gather whose statement was stopped reads on: one in its turn, not
    /// stopped for memory, whose server is known and does not stop, and that
    /// somebody needs ([`an_orphan_reads_on`]).
    pub(crate) fn reads_on(&self) -> bool {
        self.in_turn()
            && self.server_stops.as_ref().is_some_and(|s| !s.load(Ordering::Acquire))
            && !crate::stmt_memory::current().is_some_and(|m| m.stopped())
            && an_orphan_reads_on(self.turn)
    }
}

/// Whether the process stands at the line statements are refused at: they are
/// refused now, or its memory at the last sample is at the high-water mark.
fn at_the_refusal_line() -> bool {
    use crate::interp::{MEMORY_CEILING_REACHED, MEMORY_HIGH_WATER_PCT, MEMORY_MAX_MB, MEMORY_RSS_MB};
    let max = MEMORY_MAX_MB.load(Ordering::Relaxed);
    MEMORY_CEILING_REACHED.load(Ordering::Acquire)
        || (max > 0 && MEMORY_RSS_MB.load(Ordering::Acquire).saturating_mul(100) >= max.saturating_mul(MEMORY_HIGH_WATER_PCT))
}

/// Whether the gather in `turn`, whose statement was stopped, goes on: not where
/// the process stands at the refusal line, nor where each of its columns is
/// gathered by another too that had its turn BEFORE it. A column's earliest gather
/// ends for no other's sake, whether its own statement runs or was stopped, so of
/// the gathers of one column one always goes on, and of the orphans no more go on
/// than there are columns. Yielded to one begun later, as it was, a gather gave way
/// to the retry that began it anew, and a column longer to read than a statement
/// may run was had by nobody while retries came.
fn an_orphan_reads_on(turn: u64) -> bool {
    let at_the_line = at_the_refusal_line();
    let mut g = gate();
    let Some(me) = g.running.iter().position(|r| r.turn == turn) else {
        return false;
    };
    if !g.running[me].ends {
        let its = &g.running[me];
        let another = |k: &ColumnKey| {
            // Not the warm, which may give a column up, or be long at it.
            g.running.iter().filter(|r| !r.warm).any(|r| {
                r.turn < turn && r.graph == its.graph && !r.ends && r.keys.contains(k)
            })
        };
        let twice = its.keys.iter().all(another);
        if at_the_line {
            counted!("graph.a gather whose statement was stopped ended: memory stood at the refusal line");
        } else if twice {
            counted!("graph.a gather whose statement was stopped ended: another gathers its columns");
        }
        g.running[me].ends = at_the_line || twice;
    }
    !g.running[me].ends
}

/// How often at most a gather past its estimate is said.
const PAST_LINE_EVERY_MS: u64 = 60_000;

/// A gather of `label`'s columns held `held` bytes at its peak, `estimate` before it
/// read. Said in the log, once a minute at most, where it held more than one and a
/// half times that, but for one whose bytes are small beside the bound: the bound
/// counts estimates, and one far out lets more in than it says.
pub(crate) fn note_held(label: &str, held: u64, estimate: u64, wall_ms: Option<i64>) {
    use std::sync::atomic::AtomicU64;
    static SAID_AT: AtomicU64 = AtomicU64::new(0);
    static PAST: AtomicU64 = AtomicU64::new(0);
    let bound = bound();
    if bound == u64::MAX || held <= bound / SMALL_PART || held.saturating_mul(2) <= estimate.saturating_mul(3) {
        return;
    }
    counted!("graph.a whole-label gather held more than one and a half times its estimate");
    let n = PAST.fetch_add(1, Ordering::Relaxed) + 1;
    let due = match wall_ms.and_then(|ms| u64::try_from(ms).ok()) {
        Some(now) => {
            let said = SAID_AT.load(Ordering::Relaxed);
            (said == 0 || now.saturating_sub(said) >= PAST_LINE_EVERY_MS)
                && SAID_AT.compare_exchange(said, now.max(1), Ordering::Relaxed, Ordering::Relaxed).is_ok()
        }
        None => n.is_power_of_two(),
    };
    if due {
        engram_observe::log_warn!(
            "[engram-graph] a gather of :{}'s columns held {} MB, estimated at {} MB before it read: the bound on the \
             gathers in flight, {} MB, counts estimates ({n} such gather(s) in this process)",
            engram_observe::escape_for_log(label),
            held >> 20,
            estimate >> 20,
            bound >> 20
        );
    }
}

/// Tell the gauge what the gathers in flight hold by their estimates, and its
/// highest since the start.
fn tell_held(g: &Gate) {
    use crate::counters::{GATHERS_HOLD_BYTES, GATHERS_HOLD_BYTES_MAX};
    let held = g.running.iter().fold(0u64, |a, r| a.saturating_add(r.bytes));
    GATHERS_HOLD_BYTES.store(held, Ordering::Relaxed);
    GATHERS_HOLD_BYTES_MAX.fetch_max(held, Ordering::Relaxed);
}

fn gate() -> MutexGuard<'static, Gate> {
    GATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a walk that asked for its turn was answered.
pub(crate) enum Asked {
    /// Its turn, until it drops.
    Turn(Turn),
    /// A gather has ended: look at the cache again. `its`: it was the one waited
    /// for, which a walk waits for once.
    Look {
        /// Whether the gather waited for is the one that ended.
        its: bool,
    },
    /// Its statement was stopped as it waited.
    Stopped,
}

/// A walk's turn at gathering.
pub(crate) struct Turn {
    turn: u64,
    /// Not `Send`: the thread's own mark goes with it.
    _here: std::marker::PhantomData<*const ()>,
}

impl Turn {
    /// The bytes of the values its runs gathered.
    pub(crate) fn gathered(&self) -> u64 {
        gate().running.iter().find(|r| r.turn == self.turn).map_or(0, |r| r.gathered)
    }

    /// The gather ended with `unkept` of its columns not in the cache: nobody
    /// waits for the next gather of one.
    pub(crate) fn ended_without(&self, unkept: &[ColumnKey]) {
        let mut g = gate();
        let Some(graph) = g.running.iter().find(|r| r.turn == self.turn).map(|r| r.graph) else {
            return;
        };
        for k in unkept {
            if !g.unkept.contains(&(graph, *k)) {
                if g.unkept.len() >= UNKEPT {
                    g.unkept.pop_front();
                }
                g.unkept.push_back((graph, *k));
            }
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        {
            let mut g = gate();
            g.running.retain(|r| r.turn != self.turn);
            g.ended += 1;
            tell_held(&g);
        }
        MOVED.notify_all();
        let _ = HOLDS.try_with(|h| h.set(0));
    }
}

/// Whether this thread's walk holds a turn: what it gathers is a whole label's
/// cold columns, whose blocks are read once.
pub(crate) fn holds() -> bool {
    HOLDS.with(Cell::get) != 0
}

/// Whether this thread's walk gathers a column the warm reads as well, having
/// waited for it as long as a statement does.
pub(crate) fn beside_the_warm() -> bool {
    let turn = HOLDS.with(Cell::get);
    turn != 0 && gate().running.iter().any(|r| r.turn == turn && r.beside_the_warm)
}

/// How many walks asked for cold columns of each of `labels` of `graph` within the
/// last [`WANTED_FOR_MS`]: what the warm reads first. A label nobody asks for any
/// more, its columns kept, falls back by itself.
pub(crate) fn wanted(graph: u64, labels: &[Option<u32>]) -> Vec<u64> {
    let now = now_ms(graph).unwrap_or(0);
    let g = gate();
    let lately = |at: u64| now.saturating_sub(at) <= WANTED_FOR_MS;
    let of = |label: u32| g.wanted.iter().filter(|(at, of, l)| *of == graph && *l == label && lately(*at)).count();
    labels.iter().map(|label| label.map_or(0, |label| of(label) as u64)).collect()
}

/// What the gathers in flight may hold together, under the memory ceiling as it
/// stands; no bound where there is no ceiling.
fn bound() -> u64 {
    match crate::interp::MEMORY_MAX_MB.load(Ordering::Relaxed) {
        0 => u64::MAX,
        mb => mb.saturating_mul(1 << 20) / GATHERS_CEILING_PART,
    }
}

/// Ask for a turn to gather `keys` of `graph`, `bytes` by its estimate. `wait`:
/// whether to wait for another's gather of one of them, which a walk does once.
/// `stopped` is asked as it waits; `warm` is what the walk has waited for the warm.
pub(crate) fn ask_beside_a_warm(
    graph: u64,
    keys: &[ColumnKey],
    bytes: u64,
    wait: bool,
    warm: &mut WarmWait,
    stopped: &dyn Fn() -> bool,
) -> Asked {
    ask_within(bound(), crate::waits::most(), graph, keys, bytes, wait, warm, stopped)
}

/// [`ask_beside_a_warm`], for a walk that has waited for none.
#[cfg(test)]
pub(crate) fn ask(graph: u64, keys: &[ColumnKey], bytes: u64, wait: bool, stopped: &dyn Fn() -> bool) -> Asked {
    ask_beside_a_warm(graph, keys, bytes, wait, &mut WarmWait::default(), stopped)
}

/// The warm's turn at `keys` of `graph`: had at once, and counted against no
/// bound, so that an unrelated label's gather does not wait out a warm of minutes.
/// It is never an orphan: its thread runs no statement whose stop it could hear,
/// and one given a stop reads no further at it, as no server's worker.
pub(crate) fn take(graph: u64, keys: &[ColumnKey]) -> Turn {
    let mut g = gate();
    g.turns += 1;
    let turn = g.turns;
    g.running.push(Running {
        turn,
        graph,
        keys: keys.to_vec(),
        bytes: 0,
        asked: 0,
        gathered: 0,
        ends: false,
        warm: true,
        beside_the_warm: false,
    });
    HOLDS.with(|h| h.set(turn));
    Turn {
        turn,
        _here: std::marker::PhantomData,
    }
}

/// [`ask_beside_a_warm`], the gathers in flight held under `bound` and no more than `may_wait`
/// waiting, for a turn or for anything else.
#[allow(clippy::too_many_arguments)]
fn ask_within(
    bound: u64,
    may_wait: usize,
    graph: u64,
    keys: &[ColumnKey],
    bytes: u64,
    wait: bool,
    warm: &mut WarmWait,
    stopped: &dyn Fn() -> bool,
) -> Asked {
    // Before the gate's lock, so that it leaves the line after that is let go of.
    let mut stands = InLine(None);
    let mut g = gate();
    if let Some((label, ..)) = keys.first().filter(|_| !warm.noted) {
        warm.noted = true;
        if g.wanted.len() >= WANTED {
            g.wanted.pop_front();
        }
        g.wanted.push_back((now_ms(graph).unwrap_or(0), graph, *label));
    }
    let ended = g.ended;
    // The turn waited for by its column, once there is one.
    let mut anothers: Option<u64> = None;
    // Whether that is the warm's.
    let mut the_warms = false;
    let mut counted_full = false;
    // Its place among those who wait, from the first wait to the answer.
    let mut place = None;
    let mut _told: Option<ToldToWait> = None;
    loop {
        if let Some(turn) = anothers {
            // Looked at again as ANY gather ends: one past the waiters' bound may
            // have kept the column while the one waited for reads.
            if g.ended != ended {
                #[cfg(test)]
                TEST_LOOKS.lock().unwrap_or_else(|e| e.into_inner()).entry(graph).and_modify(|n| *n += 1).or_insert(1);
                return Asked::Look {
                    its: !the_warms && !g.running.iter().any(|r| r.turn == turn),
                };
            }
            if the_warms && warm.is_over(now_ms(graph)) {
                counted!("graph.a statement waited for the warm's reading of its column long enough");
                anothers = None;
            }
        }
        if anothers.is_none() {
            let shared = |r: &&Running| {
                r.graph == graph && r.keys.iter().any(|k| keys.contains(k) && !g.unkept.contains(&(graph, *k)))
            };
            let statements = g.running.iter().find(|r| !r.warm && shared(r)).map(|r| r.turn);
            let warms = g.running.iter().find(|r| r.warm && shared(r)).map(|r| r.turn);
            the_warms = wait && statements.is_none() && warms.is_some() && !warm.is_over(now_ms(graph));
            // One that waits for room leaves the line for a statement's gather once.
            let stays = warm.left_the_line && warm.asked.is_some();
            anothers = if the_warms { warms } else { statements.filter(|_| wait && !stays) };
            // Its number, or the next one, which it takes below under this same lock
            // where it is room it waits for or has: all that reads now is before it.
            let mine = warm.asked.unwrap_or(g.asks + 1);
            // What passed it, asking later and waiting for nothing, does not hold it back.
            let before = g.running.iter().filter(|r| r.asked < mine).fold(0u64, |a, r| a.saturating_add(r.bytes));
            let first = !g.line.iter().any(|w| *w < mine);
            let small = bytes <= bound / SMALL_PART;
            let room = small || (first && (before == 0 || before.saturating_add(bytes) <= bound));
            let waits = anothers.is_some() || !room;
            if waits && place.is_none() {
                place = crate::waits::place_within(may_wait);
                _told = place.as_ref().map(|_| ToldToWait::new());
            }
            let full = waits && place.is_none();
            // In the line while it is room it waits for, and not for a gather.
            if anothers.is_some() && !full {
                if stands.leave(&mut g) {
                    warm.asked = None;
                    // The warm it waits for no longer than its limit, however often.
                    warm.left_the_line |= !the_warms;
                }
            } else {
                g.asks = g.asks.max(mine);
                warm.asked = Some(mine);
                if room || full {
                    stands.leave(&mut g);
                } else {
                    stands.stand(&mut g, mine);
                }
            }
            if anothers.is_some() && !full {
                if warm.counted_for != anothers {
                    counted!("graph.a whole-label gather waited for another's of its column");
                    warm.counted_for = anothers;
                }
            } else {
                if full {
                    counted!("graph.a whole-label gather waited for nothing: half the workers wait");
                    crate::counters::GATHERS_PAST_THE_WAITERS_BOUND.fetch_add(1, Ordering::Relaxed);
                }
                if room || full {
                    g.turns += 1;
                    let turn = g.turns;
                    g.running.push(Running {
                        turn,
                        graph,
                        keys: keys.to_vec(),
                        bytes,
                        asked: mine,
                        gathered: 0,
                        ends: false,
                        warm: false,
                        beside_the_warm: warm.over && warms.is_some(),
                    });
                    tell_held(&g);
                    HOLDS.with(|h| h.set(turn));
                    return Asked::Turn(Turn {
                        turn,
                        _here: std::marker::PhantomData,
                    });
                }
                if !counted_full {
                    counted!("graph.a whole-label gather waited for room beside the gathers in flight");
                    counted_full = true;
                }
            }
        }
        if stopped() {
            counted!("graph.a statement stopped while it waited for its turn to gather");
            return Asked::Stopped;
        }
        WAITING.fetch_add(1, Ordering::SeqCst);
        g.waiting.push(graph);
        g = MOVED
            .wait_timeout(g, Duration::from_millis(LOOKS_EVERY_MS))
            .unwrap_or_else(|e| e.into_inner())
            .0;
        if let Some(at) = g.waiting.iter().position(|w| *w == graph) {
            g.waiting.swap_remove(at);
        }
        WAITING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A walk's place in the line of those that wait for room, left as this drops,
/// however its wait ends: a place left behind would hold back all after it.
struct InLine(Option<u64>);

impl InLine {
    fn stand(&mut self, g: &mut Gate, mine: u64) {
        if self.0.is_none() {
            g.line.push(mine);
            self.0 = Some(mine);
        }
    }

    /// Leave it, and have those behind look again; whether it stood there.
    fn leave(&mut self, g: &mut Gate) -> bool {
        let Some(mine) = self.0.take() else {
            return false;
        };
        g.line.retain(|w| *w != mine);
        MOVED.notify_all();
        true
    }
}

impl Drop for InLine {
    fn drop(&mut self) {
        if self.0.is_some() {
            self.leave(&mut gate());
        }
    }
}

/// One statement on the gauge of those that wait for their turn, until it drops.
struct ToldToWait;

impl ToldToWait {
    fn new() -> ToldToWait {
        crate::counters::GATHERS_WAITING.fetch_add(1, Ordering::Relaxed);
        ToldToWait
    }
}

impl Drop for ToldToWait {
    fn drop(&mut self) {
        crate::counters::GATHERS_WAITING.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Have every waiter ask its stop again: called by a gather as it reads, one
/// load where none waits.
pub(crate) fn wake() {
    if WAITING.load(Ordering::Relaxed) > 0 {
        // Under the lock: a waiter between its look and its wait holds it.
        let _g = gate();
        MOVED.notify_all();
    }
}

/// [`ask`] under bounds of the test's.
#[cfg(test)]
pub(crate) fn ask_within_for_test(bound: u64, may_wait: usize, graph: u64, keys: &[ColumnKey], bytes: u64) -> Asked {
    ask_within(bound, may_wait, graph, keys, bytes, true, &mut WarmWait::default(), &|| false)
}

/// [`ask_within_for_test`], `stopped` asked as it waits.
#[cfg(test)]
pub(crate) fn ask_stopped_for_test(bound: u64, graph: u64, keys: &[ColumnKey], bytes: u64, stopped: &dyn Fn() -> bool) -> Asked {
    ask_within(bound, usize::MAX, graph, keys, bytes, true, &mut WarmWait::default(), stopped)
}

/// The turn of a walk that asks as a walk does, waiting for another's column first;
/// `waits_on`: as if each gather it waited for were never the one that ended.
#[cfg(test)]
pub(crate) fn walk_for_test(bound: u64, graph: u64, keys: &[ColumnKey], bytes: u64, waits_on: bool) -> Option<Turn> {
    let (mut wait, mut warm) = (true, WarmWait::default());
    loop {
        match ask_within(bound, usize::MAX, graph, keys, bytes, wait, &mut warm, &|| false) {
            Asked::Turn(turn) => return Some(turn),
            Asked::Look { its } => wait = waits_on || !its,
            Asked::Stopped => return None,
        }
    }
}

/// How many wait for room, of any graph.
#[cfg(test)]
pub(crate) fn in_line() -> usize {
    gate().line.len()
}

/// What `graph`'s gathers in flight hold by their estimates.
#[cfg(test)]
pub(crate) fn held_by(graph: u64) -> u64 {
    gate().running.iter().filter(|r| r.graph == graph).map(|r| r.bytes).sum()
}

/// How many statements of `graph` wait for a turn.
#[cfg(test)]
pub(crate) fn waiting(graph: u64) -> usize {
    gate().waiting.iter().filter(|w| **w == graph).count()
}
