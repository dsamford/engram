//! Where a statement's time goes (ledger L-2189).
//!
//! A loaded server's dual-write follower measured engram's writes at a p99 of
//! 8.6 s and a maximum near half an hour, where Neo4j's were 0.6 s and
//! 99 s, and every stall filled its backlog and dropped the writes behind
//! it. Nothing in the server could say whether that time was the
//! statement's own, its wait for a worker, its commit, or the wait for its
//! reply to be durable: no statement was timed outside the opt-in trace.
//!
//! Each statement is now timed in seven phases, by whether it reads or
//! writes:
//!
//! * `queue`: its wait for an engine worker: from its bytes queued by the
//!   connection's reader, or its session's turn before ending if that came
//!   later, to the turn that took them starting (ledger L-2331);
//! * `behind`: the rest of its wait before a worker started on it, behind
//!   its own session's earlier statements: those its session ran when its
//!   bytes came, and those before it in the turn that took it;
//! * `parse`: from its handler's entry to its being parsed, authorized and
//!   registered;
//! * `execute`: from there to its end, its commit excluded. A read that waits
//!   on another statement's build of a derived structure waits here;
//! * `commit`: every commit attempt, conflict re-runs summed;
//! * `durable`: from its replies held to their release, once the log is
//!   synced and the audit records they follow are on the trail;
//! * `total`: from its bytes queued to its reply released.
//!
//! The handler measures the middle three (`engram_bolt::StatementTiming`);
//! the worker adds the queue, what waited behind and when the replies were
//! held; whichever thread releases the replies records all seven. Each recording thread owns its
//! counters, summed when the metrics are read, so no statement writes a line
//! another thread writes. A statement whose total reaches the slow threshold
//! (`[diagnostics] slow_statement_ms`) is named on one line, by its shape and
//! digest and never its literals, at most once a second.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The kinds a statement is timed as.
const KINDS: [&str; 2] = ["read", "write"];

/// The phases, in the order a statement passes them, `total` last.
const PHASES: [&str; 7] = ["queue", "behind", "parse", "execute", "commit", "durable", "total"];

/// The thresholds of `engram_statement_phase_slower_than_total`, in
/// microseconds: a statement is counted under each it reaches. From a tenth
/// of a millisecond (ledger L-2353: engram is judged by its own response
/// time, and its reads answer in well under a millisecond, where the finest
/// threshold was one) up to five minutes: a one-minute stall is told from a
/// half-hour one. The metric's `ms` label names each in milliseconds.
const AT_LEAST_US: [u64; 19] = [
    100,
    250,
    500,
    1_000,
    2_000,
    5_000,
    10_000,
    25_000,
    50_000,
    100_000,
    250_000,
    500_000,
    1_000_000,
    2_500_000,
    5_000_000,
    10_000_000,
    30_000_000,
    60_000_000,
    300_000_000,
];

/// A threshold of [`AT_LEAST_US`] as the `ms` label writes it: `0.1`,
/// `0.25`, `0.5`, then whole milliseconds.
pub(crate) fn ms_label(us: u64) -> String {
    if us.is_multiple_of(1_000) {
        (us / 1_000).to_string()
    } else {
        let s = format!("{:.3}", us as f64 / 1_000.0);
        s.trim_end_matches('0').to_string()
    }
}

/// The per-shape response-time sketch's buckets (ledger L-2353): four to a
/// doubling from [`SKETCH_FROM_US`], so a percentile it reports (its bucket's
/// upper edge) is at most 19% above the time it stands for, and never below
/// it; the last bucket holds everything slower than about six minutes.
const SKETCH_PER_OCTAVE: f64 = 4.0;
/// The sketch's first bucket's upper edge, in microseconds.
const SKETCH_FROM_US: f64 = 25.0;
/// The sketch's buckets.
const SKETCH_BUCKETS: usize = 96;

/// How many shapes one thread keeps the response times of, by digest and
/// kind; past that a thread's further shapes are kept as one, `other`.
const SHAPES_PER_THREAD: usize = 256;

/// How many shape texts the server remembers, to name the digests by.
const SHAPE_TEXTS_KEPT: usize = 4_096;

/// How many shapes `/statement-shapes` reports, the most total time first.
const SHAPES_REPORTED: usize = 200;

/// How much of a statement's shape the slow line shows.
const SLOW_LINE_CHARS: usize = 240;

/// The slow threshold when `[diagnostics]` sets none.
pub(crate) const DEFAULT_SLOW_STATEMENT_MS: u64 = 1_000;

/// One thread's counters.
struct Times {
    /// Microseconds, by kind and phase.
    micros: [[AtomicU64; PHASES.len()]; KINDS.len()],
    /// Statements timed, by kind.
    timed: [AtomicU64; KINDS.len()],
    /// Statements whose phase reached each threshold, by kind and phase.
    at_least: [[[AtomicU64; AT_LEAST_US.len()]; PHASES.len()]; KINDS.len()],
    /// Statements whose total reached the slow threshold, by kind.
    slow: [AtomicU64; KINDS.len()],
}

impl Times {
    fn new() -> Times {
        Times {
            micros: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            timed: std::array::from_fn(|_| AtomicU64::new(0)),
            at_least: std::array::from_fn(|_| std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0)))),
            slow: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

/// Every thread's counters, registered once per thread and kept after it
/// ends: the counters only grow.
static ALL: Mutex<Vec<Arc<Times>>> = Mutex::new(Vec::new());

thread_local! {
    static MINE: Arc<Times> = {
        let t = Arc::new(Times::new());
        ALL.lock().unwrap_or_else(|e| e.into_inner()).push(Arc::clone(&t));
        t
    };
}

/// One shape's response times (its statements' `total`), in fixed log
/// buckets: additive, so the threads' sketches sum (ledger L-2353).
#[derive(Clone)]
struct Sketch {
    buckets: Box<[u64; SKETCH_BUCKETS]>,
    count: u64,
    sum_us: u64,
    max_us: u64,
}

impl Sketch {
    fn new() -> Sketch {
        Sketch { buckets: Box::new([0; SKETCH_BUCKETS]), count: 0, sum_us: 0, max_us: 0 }
    }

    /// The bucket `us` falls in: 0 up to [`SKETCH_FROM_US`], then four to a
    /// doubling.
    fn bucket(us: u64) -> usize {
        let us = us as f64;
        if us <= SKETCH_FROM_US {
            return 0;
        }
        let i = ((us / SKETCH_FROM_US).log2() * SKETCH_PER_OCTAVE).ceil() as usize;
        i.min(SKETCH_BUCKETS - 1)
    }

    /// Bucket `i`'s upper edge, in microseconds.
    fn upper_us(i: usize) -> f64 {
        SKETCH_FROM_US * (i as f64 / SKETCH_PER_OCTAVE).exp2()
    }

    fn record(&mut self, us: u64) {
        self.buckets[Self::bucket(us)] += 1;
        self.count += 1;
        self.sum_us = self.sum_us.saturating_add(us);
        self.max_us = self.max_us.max(us);
    }

    fn merge(&mut self, other: &Sketch) {
        for (a, b) in self.buckets.iter_mut().zip(other.buckets.iter()) {
            *a += b;
        }
        self.count += other.count;
        self.sum_us = self.sum_us.saturating_add(other.sum_us);
        self.max_us = self.max_us.max(other.max_us);
    }

    /// The `q` quantile's bucket's upper edge in microseconds (never below
    /// the time it stands for), the exact maximum where that is lower; `None`
    /// with nothing recorded.
    fn quantile_us(&self, q: f64) -> Option<f64> {
        if self.count == 0 {
            return None;
        }
        let rank = ((q * self.count as f64).ceil() as u64).clamp(1, self.count);
        let mut seen = 0u64;
        for (i, n) in self.buckets.iter().enumerate() {
            seen += n;
            if seen >= rank {
                return Some(Self::upper_us(i).min(self.max_us as f64));
            }
        }
        Some(self.max_us as f64)
    }
}

/// Shapes, a sketch by (digest, kind) up to a number of them, and the rest
/// as one by kind: a thread's ([`SHAPES_PER_THREAD`]), or the ended
/// threads' ([`SHAPES_RETIRED`]).
struct ShapeBook {
    by: std::collections::HashMap<(u64, usize), Sketch>,
    other: [Sketch; 2],
}

impl ShapeBook {
    fn new() -> ShapeBook {
        ShapeBook { by: std::collections::HashMap::new(), other: [Sketch::new(), Sketch::new()] }
    }

    /// The sketch for `(shape, kind)`, or the kind's `other` once `cap`
    /// shapes are kept.
    fn sketch(&mut self, shape: u64, kind: usize, cap: usize) -> &mut Sketch {
        let full = self.by.len() >= cap;
        if full && !self.by.contains_key(&(shape, kind)) {
            return &mut self.other[kind];
        }
        self.by.entry((shape, kind)).or_insert_with(Sketch::new)
    }

    fn record(&mut self, shape: u64, kind: usize, us: u64) {
        self.sketch(shape, kind, SHAPES_PER_THREAD).record(us);
    }

    /// Fold `ended`, an ended thread's book, into this one, kept to `cap`
    /// shapes.
    fn fold(&mut self, ended: &ShapeBook, cap: usize) {
        for (&(shape, kind), s) in &ended.by {
            self.sketch(shape, kind, cap).merge(s);
        }
        for (mine, theirs) in self.other.iter_mut().zip(ended.other.iter()) {
            mine.merge(theirs);
        }
    }
}

/// How many shapes the ended threads' book keeps.
const SHAPES_RETIRED: usize = 4 * SHAPES_REPORTED;

/// Every live thread's shape book, registered at its first statement. A
/// thread's book is folded into [`RETIRED`] and let go when the thread
/// ends, so a database booted again and again in one process, each boot
/// with workers of its own, keeps no book a thread.
static BOOKS: Mutex<Vec<Arc<Mutex<ShapeBook>>>> = Mutex::new(Vec::new());

/// The ended threads' shapes, together (none until a thread has ended).
static RETIRED: Mutex<Option<ShapeBook>> = Mutex::new(None);

/// A thread's book, folded into [`RETIRED`] when the thread ends.
struct MyBook(Arc<Mutex<ShapeBook>>);

impl Drop for MyBook {
    fn drop(&mut self) {
        // BOOKS, then the book, then RETIRED: the order the rendering takes
        // them in, so a statement shape is counted once, here or there.
        let mut books = BOOKS.lock().unwrap_or_else(|e| e.into_inner());
        books.retain(|b| !Arc::ptr_eq(b, &self.0));
        let mine = self.0.lock().unwrap_or_else(|e| e.into_inner());
        RETIRED.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(ShapeBook::new).fold(&mine, SHAPES_RETIRED);
    }
}

thread_local! {
    static MY_BOOK: MyBook = {
        let b = Arc::new(Mutex::new(ShapeBook::new()));
        BOOKS.lock().unwrap_or_else(|e| e.into_inner()).push(Arc::clone(&b));
        MyBook(b)
    };
}

/// The shapes seen, by digest: what `/statement-shapes` names each by
/// (literals masked, never a statement's text), up to [`SHAPE_TEXTS_KEPT`].
static SHAPE_TEXTS: Mutex<std::collections::BTreeMap<u64, String>> = Mutex::new(std::collections::BTreeMap::new());

/// Remember `shape`'s text, the first time it is seen.
fn remember_shape(shape: u64, text: &str) {
    let mut texts = SHAPE_TEXTS.lock().unwrap_or_else(|e| e.into_inner());
    if texts.len() < SHAPE_TEXTS_KEPT && !texts.contains_key(&shape) {
        texts.insert(shape, text.chars().take(SLOW_LINE_CHARS).collect());
    }
}

/// Slow lines passed over by the once-a-second rate, for the metric.
static SLOW_LINES_PASSED_OVER: AtomicU64 = AtomicU64::new(0);
/// Passed over since the last line, for the next line to say.
static PASSED_OVER_SINCE: AtomicU64 = AtomicU64::new(0);
/// When the last slow line went out, in monotonic microseconds (0: none).
static LAST_SLOW_LINE_US: AtomicU64 = AtomicU64::new(0);

/// A statement on its way to its reply's release: what the handler
/// measured, and what the worker adds.
#[derive(Debug)]
pub(crate) struct Timed {
    /// What the handler measured.
    pub(crate) timing: engram_bolt::StatementTiming,
    /// When its bytes were queued, monotonic microseconds.
    pub(crate) arrival_us: u64,
    /// How long they waited for a worker ([`crate::split_wait`]).
    pub(crate) queue_us: u64,
    /// How long they waited, besides, behind their own session's earlier
    /// statements.
    pub(crate) behind_us: u64,
    /// When its replies were held, monotonic microseconds.
    pub(crate) held_at_us: u64,
    /// The slow threshold in microseconds; `None`: no slow line.
    pub(crate) slow_after_us: Option<u64>,
    /// Whether its replies were held for an audit record of their turn:
    /// its durable phase is then counted apart too ([`held_for_audit`]).
    pub(crate) audited: bool,
}

/// `timed` were held for an audit record of their turn: as each is released,
/// its durable phase is counted apart too
/// (`crate::counters::STATEMENTS_HELD_FOR_AUDIT`; ledger L-2552).
pub(crate) fn held_for_audit(timed: &mut [Timed]) {
    for t in timed {
        t.audited = true;
    }
}

/// The slow threshold, in microseconds, `[diagnostics] slow_statement_ms`
/// gives: `None` for `0`, which writes no slow line.
pub(crate) fn slow_after_us(slow_statement_ms: Option<u64>) -> Option<u64> {
    match slow_statement_ms.unwrap_or(DEFAULT_SLOW_STATEMENT_MS) {
        0 => None,
        ms => Some(ms.saturating_mul(1_000)),
    }
}

/// Record `timed`, whose replies were released now, in this thread's
/// counters, and name any that reached the slow threshold. A worker passes
/// its own list drained, keeping its room; a hand-off, the list it took.
pub(crate) fn released(timed: impl IntoIterator<Item = Timed>) {
    let mut timed = timed.into_iter().peekable();
    if timed.peek().is_none() {
        return;
    }
    let now = crate::mono_micros();
    MINE.with(|mine| {
        for t in timed {
            let s = &t.timing;
            let durable = now.saturating_sub(t.held_at_us);
            let total = now.saturating_sub(t.arrival_us);
            let phases = [t.queue_us, t.behind_us, s.parse_us, s.execute_us, s.commit_us, durable, total];
            let k = usize::from(s.write);
            if t.audited {
                crate::counters::STATEMENTS_HELD_FOR_AUDIT[k].fetch_add(1, Ordering::Relaxed);
                crate::counters::STATEMENTS_HELD_FOR_AUDIT_DURABLE_MICROS[k].fetch_add(durable, Ordering::Relaxed);
                if durable >= crate::SLOW_PAUSE_MICROS {
                    crate::counters::STATEMENTS_HELD_FOR_AUDIT_SLOW[k].fetch_add(1, Ordering::Relaxed);
                }
            }
            mine.timed[k].fetch_add(1, Ordering::Relaxed);
            for (p, &us) in phases.iter().enumerate() {
                mine.micros[k][p].fetch_add(us, Ordering::Relaxed);
                for (i, &at) in AT_LEAST_US.iter().enumerate() {
                    if us < at {
                        break;
                    }
                    mine.at_least[k][p][i].fetch_add(1, Ordering::Relaxed);
                }
            }
            // Its shape's own response time (ledger L-2353).
            if s.shape != 0 {
                // `try_with`: a statement released while its thread ends,
                // its book already folded, goes uncounted, not a panic.
                let _ = MY_BOOK.try_with(|b| b.0.lock().unwrap_or_else(|e| e.into_inner()).record(s.shape, k, total));
                if let Some(text) = s.shape_text.as_deref() {
                    remember_shape(s.shape, text);
                }
            }
            if t.slow_after_us.is_some_and(|after| total >= after) {
                mine.slow[k].fetch_add(1, Ordering::Relaxed);
                slow_line(&t, durable, total, now);
            }
        }
    });
}

/// `held`'s statements as a list of their own, for a hand-off to another
/// thread: exactly their size, while `held` is left empty with its room for
/// the worker's next turn (`mem::take` would give the room away with them).
pub(crate) fn hand_off(held: &mut Vec<Timed>) -> Vec<Timed> {
    let mut times = Vec::with_capacity(held.len());
    times.append(held);
    times
}

/// `head`, and what of the statement's time is known by name: nothing where
/// none is, so such a line is as it was. No colon: the statement's shape
/// follows the line's last.
fn what_took_its_time(mut head: engram_bolt::LineHead, s: &engram_bolt::StatementTiming) -> engram_bolt::LineHead {
    // What of `execute` went into structures it built or waited for (ledger
    // L-2710), each kind of a millisecond or more.
    let mut lead = "; built or waited for ";
    for (name, us) in engram_graph::SPENT_NAMES.iter().zip(s.spent_us) {
        if us >= 1_000 {
            head = head.words(lead).words(name).words(" ").number(us / 1_000).words(" ms");
            lead = ", ";
        }
    }
    // And the blocks it waited for the disk for, a millisecond or more in all
    // (ledger L-2782): part of the times above and of `execute`, and summed
    // over its threads, so with helpers it can be more than either.
    if s.disk.micros >= 1_000 {
        head = head.words("; blocks from disk ").number(s.disk.blocks).words(", ").number(s.disk.micros / 1_000).words(" ms");
    }
    head
}

/// The slow line for `t`, unless one went out less than a second ago, in
/// which case it is counted and the next line says how many were passed over.
fn slow_line(t: &Timed, durable: u64, total: u64, now: u64) {
    let last = LAST_SLOW_LINE_US.load(Ordering::Acquire);
    if (last != 0 && now.saturating_sub(last) < 1_000_000)
        || LAST_SLOW_LINE_US
            .compare_exchange(last, now.max(1), Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        SLOW_LINES_PASSED_OVER.fetch_add(1, Ordering::Relaxed);
        PASSED_OVER_SINCE.fetch_add(1, Ordering::Relaxed);
        return;
    }
    use engram_bolt::{LineHead, StatementForm, StatementLine, log_statement};
    let s = &t.timing;
    let passed = PASSED_OVER_SINCE.swap(0, Ordering::AcqRel);
    let mut head = LineHead::new("[engram-server] t=")
        .number(crate::unix_ms())
        .words(" slow statement ")
        .number(total / 1_000)
        .words(" ms: queue ")
        .number(t.queue_us / 1_000)
        .words(" ms, behind its session ")
        .number(t.behind_us / 1_000)
        .words(" ms, parse ")
        .number(s.parse_us / 1_000)
        .words(" ms, execute ")
        .number(s.execute_us / 1_000)
        .words(" ms, commit ")
        .number(s.commit_us / 1_000)
        .words(" ms (")
        .number(u64::from(s.attempts))
        .words(" attempt(s)), durable ")
        .number(durable / 1_000)
        .words(" ms; ")
        .words(KINDS[usize::from(s.write)])
        .words(" in realm ")
        .number(u64::from(s.realm))
        .words(" namespace ")
        .number(u64::from(s.namespace))
        .words("; ended: ")
        .words(s.ended);
    if passed > 0 {
        head = head.words(" (").number(passed).words(" more passed over since the last line)");
    }
    head = what_took_its_time(head, s);
    // Named by its shape and digest, never its text; one under the threshold
    // when its handler ended kept no text to name.
    let line = match s.statement.as_deref() {
        Some(query) => StatementLine::new(head.words(": "), query, StatementForm::ShapeAndDigest, SLOW_LINE_CHARS),
        None => StatementLine::head_only(
            head.words(": its shape is not kept, being under the threshold when its handler ended"),
        ),
    };
    log_statement(&line);
}

/// Every counter, summed over the threads, as Prometheus text.
pub(crate) fn render(out: &mut String) {
    use std::fmt::Write;
    let all: Vec<Arc<Times>> = ALL.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let sum = |f: &dyn Fn(&Times) -> u64| all.iter().map(|t| f(t)).fold(0u64, u64::wrapping_add);
    let _ = writeln!(
        out,
        "# HELP engram_statement_phase_micros_total Microseconds statements spent in each phase, by read or write \
         (ledger L-2189)."
    );
    let _ = writeln!(out, "# TYPE engram_statement_phase_micros_total counter");
    for (k, kind) in KINDS.iter().enumerate() {
        for (p, phase) in PHASES.iter().enumerate() {
            let v = sum(&|t| t.micros[k][p].load(Ordering::Relaxed));
            let _ = writeln!(out, "engram_statement_phase_micros_total{{kind=\"{kind}\",phase=\"{phase}\"}} {v}");
        }
    }
    let _ = writeln!(out, "# HELP engram_statements_timed_total Statements timed, by read or write.");
    let _ = writeln!(out, "# TYPE engram_statements_timed_total counter");
    for (k, kind) in KINDS.iter().enumerate() {
        let v = sum(&|t| t.timed[k].load(Ordering::Relaxed));
        let _ = writeln!(out, "engram_statements_timed_total{{kind=\"{kind}\"}} {v}");
    }
    let _ = writeln!(
        out,
        "# HELP engram_statement_phase_slower_than_total Statements whose phase took at least `ms` milliseconds, \
         by read or write: two readings' difference is a window's distribution."
    );
    let _ = writeln!(out, "# TYPE engram_statement_phase_slower_than_total counter");
    for (k, kind) in KINDS.iter().enumerate() {
        for (p, phase) in PHASES.iter().enumerate() {
            for (i, &us) in AT_LEAST_US.iter().enumerate() {
                let v = sum(&|t| t.at_least[k][p][i].load(Ordering::Relaxed));
                let ms = ms_label(us);
                let _ = writeln!(
                    out,
                    "engram_statement_phase_slower_than_total{{kind=\"{kind}\",phase=\"{phase}\",ms=\"{ms}\"}} {v}"
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "# HELP engram_statements_slow_total Statements whose total reached [diagnostics] slow_statement_ms, by read or \
         write."
    );
    let _ = writeln!(out, "# TYPE engram_statements_slow_total counter");
    for (k, kind) in KINDS.iter().enumerate() {
        let v = sum(&|t| t.slow[k].load(Ordering::Relaxed));
        let _ = writeln!(out, "engram_statements_slow_total{{kind=\"{kind}\"}} {v}");
    }
    let _ = writeln!(
        out,
        "# HELP engram_slow_statement_lines_passed_over_total Slow statements not named on a line of their own, \
         the slow line being written at most once a second."
    );
    let _ = writeln!(out, "# TYPE engram_slow_statement_lines_passed_over_total counter");
    let _ = writeln!(
        out,
        "engram_slow_statement_lines_passed_over_total {}",
        SLOW_LINES_PASSED_OVER.load(Ordering::Relaxed)
    );
}

/// `s` as a JSON string's contents: quotes, backslashes and control
/// characters escaped.
fn json_escape(s: &str, out: &mut String) {
    use std::fmt::Write;
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

/// One sketch as JSON fields: its count and total, its p50, p95, p99 and
/// maximum in milliseconds, and its buckets that hold any, as `[index,
/// count]` pairs, so a reader diffs two readings for a window's percentiles.
fn sketch_json(s: &Sketch, out: &mut String) {
    use std::fmt::Write;
    let ms = |us: Option<f64>| us.map_or("null".to_string(), |u| format!("{:.3}", u / 1_000.0));
    let _ = write!(
        out,
        "\"count\":{},\"total_ms\":{:.3},\"p50_ms\":{},\"p95_ms\":{},\"p99_ms\":{},\"max_ms\":{:.3},\"buckets\":[",
        s.count,
        s.sum_us as f64 / 1_000.0,
        ms(s.quantile_us(0.50)),
        ms(s.quantile_us(0.95)),
        ms(s.quantile_us(0.99)),
        s.max_us as f64 / 1_000.0
    );
    let mut first = true;
    for (i, n) in s.buckets.iter().enumerate().filter(|(_, n)| **n > 0) {
        if !first {
            out.push(',');
        }
        first = false;
        let _ = write!(out, "[{i},{n}]");
    }
    out.push(']');
}

/// The statement shapes' own response times since the server started, as
/// JSON (`GET /statement-shapes` on the metrics listener, ledger L-2353): the
/// [`SHAPES_REPORTED`] shapes with the most total time, each by its digest
/// (the slow line's), kind and shape (literals masked, never a statement's
/// text), with its count, total, p50, p95, p99 and maximum, every thread's
/// sketches summed; then what fell outside the kept shapes, by kind. A
/// percentile is its sketch bucket's upper edge: never below the time it
/// stands for, at most 19% above it.
pub(crate) fn render_shapes_json() -> String {
    use std::fmt::Write;
    let mut merged: std::collections::HashMap<(u64, usize), Sketch> = std::collections::HashMap::new();
    let mut other = [Sketch::new(), Sketch::new()];
    let mut add = |b: &ShapeBook| {
        for (key, s) in &b.by {
            merged.entry(*key).or_insert_with(Sketch::new).merge(s);
        }
        other[0].merge(&b.other[0]);
        other[1].merge(&b.other[1]);
    };
    {
        // Held while every book is read, as an ending thread holds it while
        // it folds its book into RETIRED: each statement is counted once.
        let books = BOOKS.lock().unwrap_or_else(|e| e.into_inner());
        for b in books.iter() {
            add(&b.lock().unwrap_or_else(|e| e.into_inner()));
        }
        if let Some(retired) = RETIRED.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            add(retired);
        }
    }
    let mut rows: Vec<((u64, usize), Sketch)> = merged.into_iter().collect();
    rows.sort_by(|a, b| b.1.sum_us.cmp(&a.1.sum_us).then(a.0.cmp(&b.0)));
    rows.truncate(SHAPES_REPORTED);
    let texts = SHAPE_TEXTS.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = String::with_capacity(256 * rows.len() + 512);
    let _ = write!(
        out,
        "{{\"sketch\":{{\"from_us\":{SKETCH_FROM_US},\"per_octave\":{SKETCH_PER_OCTAVE},\"reports\":\"the upper edge of the \
         percentile's bucket\"}},\"shapes\":["
    );
    for (i, ((shape, kind), s)) in rows.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"digest\":\"{shape:016x}\",\"kind\":\"{}\",\"shape\":\"", KINDS[*kind]);
        json_escape(texts.get(shape).map_or("", String::as_str), &mut out);
        out.push_str("\",");
        sketch_json(s, &mut out);
        out.push('}');
    }
    out.push_str("],\"other\":{");
    for (k, kind) in KINDS.iter().enumerate() {
        if k > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{kind}\":{{");
        sketch_json(&other[k], &mut out);
        out.push('}');
    }
    out.push_str("}}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timed(write: bool, parse: u64, execute: u64, commit: u64) -> engram_bolt::StatementTiming {
        engram_bolt::StatementTiming {
            write,
            parse_us: parse,
            execute_us: execute,
            commit_us: commit,
            attempts: 1,
            realm: 3,
            namespace: 4,
            statement: None,
            shape: 0,
            shape_text: None,
            ended: "answered",
            spent_us: [0; engram_graph::SPENT_KINDS],
            disk: engram_store::DiskReads::default(),
        }
    }

    /// This thread's counter `f` reads: a test's own, which no other test's
    /// statements write.
    fn mine<R>(f: impl Fn(&Times) -> R) -> R {
        MINE.with(|m| f(m))
    }

    /// Now on the server's clock, once it reads at least `floor`, so a test's
    /// statement that arrived up to `floor` ago arrived after the clock
    /// started. A "now" raised to the floor instead would run ahead of the
    /// one [`released`] reads, and every time it records would read 0 in a
    /// test binary younger than the floor (one that runs these tests alone).
    fn now_past(floor: u64) -> u64 {
        loop {
            let now = crate::mono_micros();
            if now >= floor {
                return now;
            }
            std::thread::sleep(std::time::Duration::from_micros(floor - now));
        }
    }

    /// The row `doc` reports for `shape`, found by its digest.
    fn shape_row(doc: &serde_json::Value, shape: u64) -> &serde_json::Value {
        let digest = format!("{shape:016x}");
        doc["shapes"]
            .as_array()
            .expect("its shapes")
            .iter()
            .find(|row| row["digest"] == digest.as_str())
            .unwrap_or_else(|| panic!("{digest} is reported: {doc}"))
    }

    #[test]
    fn a_released_statement_is_counted_in_every_phase_and_threshold_it_reached() {
        const W: usize = 1;
        const BEHIND: usize = 1;
        const COMMIT: usize = 4;
        const DURABLE: usize = 5;
        const TOTAL: usize = 6;
        let at = |ms: u64| AT_LEAST_US.iter().position(|&u| u == ms * 1_000).expect("a threshold");
        let read = |t: &Times| {
            (
                t.timed[W].load(Ordering::Relaxed),
                t.timed[0].load(Ordering::Relaxed),
                t.micros[W][COMMIT].load(Ordering::Relaxed),
                t.at_least[W][COMMIT][at(10)].load(Ordering::Relaxed),
                t.at_least[W][COMMIT][at(25)].load(Ordering::Relaxed),
                t.at_least[W][TOTAL][at(25)].load(Ordering::Relaxed),
                t.at_least[W][DURABLE][at(5)].load(Ordering::Relaxed),
                t.micros[W][BEHIND].load(Ordering::Relaxed),
            )
        };
        let before = mine(read);
        let now = now_past(60_000);
        released(vec![Timed {
            timing: timed(true, 1_000, 3_000, 12_000),
            arrival_us: now - 30_000,
            queue_us: 2_000,
            behind_us: 7_000,
            held_at_us: now - 5_000,
            slow_after_us: None,
            audited: false,
        }]);
        let after = mine(read);
        assert_eq!(after.0 - before.0, 1, "one write timed");
        assert_eq!(after.1 - before.1, 0, "a write is not counted as a read");
        assert_eq!(after.2 - before.2, 12_000, "its commit's microseconds");
        assert_eq!(after.3 - before.3, 1, "its commit reached 10 ms");
        assert_eq!(after.4 - before.4, 0, "and not 25 ms");
        assert_eq!(after.5 - before.5, 1, "its total reached 25 ms");
        assert_eq!(after.6 - before.6, 1, "its replies waited at least 5 ms to be released");
        assert_eq!(after.7 - before.7, 7_000, "what it waited behind its own session");
        let mut out = String::new();
        render(&mut out);
        assert!(out.contains("engram_statement_phase_slower_than_total{kind=\"write\",phase=\"total\",ms=\"300000\"}"));
        assert!(out.contains("# TYPE engram_statements_timed_total counter"));
    }

    /// THE DISK IS ON THE LINE (ledger L-2782), after what was built: how many
    /// blocks and how long, from a millisecond up, and nothing under it.
    #[test]
    fn a_slow_line_says_what_was_read_from_the_disk() {
        use engram_bolt::LineHead;
        let mut s = timed(false, 10, 9_000_000, 0);
        let line = |s: &engram_bolt::StatementTiming| what_took_its_time(LineHead::new("ended"), s);
        s.disk = engram_store::DiskReads { blocks: 40, micros: 999 };
        assert_eq!(line(&s), LineHead::new("ended"), "less than a millisecond is told");
        s.disk = engram_store::DiskReads { blocks: 40_000, micros: 8_000_999 };
        assert_eq!(line(&s), LineHead::new("ended; blocks from disk 40000, 8000 ms"), "the disk is not on the line");
        s.spent_us[engram_graph::SpentOn::RelPopulation as usize] = 5_000;
        s.spent_us[engram_graph::SpentOn::AdjacencyWalk as usize] = 7_000;
        assert_eq!(
            line(&s),
            LineHead::new(
                "ended; built or waited for relationship population 5 ms, adjacency rows with no table 7 ms; \
                 blocks from disk 40000, 8000 ms"
            )
        );
    }

    #[test]
    fn the_thresholds_reach_below_a_millisecond_and_their_labels_name_them() {
        assert_eq!(
            [ms_label(100), ms_label(250), ms_label(500), ms_label(1_000), ms_label(300_000_000)],
            ["0.1", "0.25", "0.5", "1", "300000"].map(String::from)
        );
        const R: usize = 0;
        const TOTAL: usize = 6;
        let at = |us: u64| AT_LEAST_US.iter().position(|&u| u == us).expect("a threshold");
        let read = |t: &Times| {
            [100, 250, 500, 1_000].map(|us| t.at_least[R][TOTAL][at(us)].load(Ordering::Relaxed))
        };
        let before = mine(read);
        let now = now_past(60_000);
        released(vec![Timed {
            timing: timed(false, 10, 200, 0),
            arrival_us: now - 300,
            queue_us: 0,
            behind_us: 0,
            held_at_us: now,
            slow_after_us: None,
            audited: false,
        }]);
        let after = mine(read);
        let moved: Vec<u64> = after.iter().zip(before.iter()).map(|(a, b)| a - b).collect();
        assert_eq!(moved, vec![1, 1, 0, 0], "a read of 300 us reached 0.1 and 0.25 ms, not 0.5 or 1");
        let mut out = String::new();
        render(&mut out);
        assert!(out.contains("engram_statement_phase_slower_than_total{kind=\"read\",phase=\"total\",ms=\"0.25\"}"));
    }

    #[test]
    fn a_sketch_reports_a_percentile_never_below_it_and_within_a_fifth_above() {
        let mut s = Sketch::new();
        for us in 1..=1_000u64 {
            s.record(us * 37);
        }
        for (q, exact) in [(0.50, 500u64 * 37), (0.95, 950 * 37), (0.99, 990 * 37)] {
            let got = s.quantile_us(q).expect("recorded");
            assert!(got >= exact as f64, "p{q}: {got} under {exact}");
            assert!(got <= exact as f64 * 1.19, "p{q}: {got} more than 19% over {exact}");
        }
        assert_eq!(s.quantile_us(1.0), Some(37_000.0), "the top is the exact maximum");
        assert_eq!(Sketch::new().quantile_us(0.5), None);
        let mut a = Sketch::new();
        a.merge(&s);
        a.merge(&s);
        assert_eq!((a.count, a.sum_us), (2 * s.count, 2 * s.sum_us), "sketches sum");
    }

    #[test]
    fn statement_shapes_report_each_shape_by_its_digest_and_its_masked_text() {
        const SHAPE: u64 = 0x5e1f_7e57_0000_2353;
        let now = now_past(60_000);
        let one = |total: u64, text: Option<&str>| Timed {
            timing: engram_bolt::StatementTiming {
                shape: SHAPE,
                shape_text: text.map(String::from),
                ..timed(false, 5, total - 5, 0)
            },
            arrival_us: now - total,
            queue_us: 0,
            behind_us: 0,
            held_at_us: now,
            slow_after_us: None,
            audited: false,
        };
        released((0..99).map(|i| one(200 + i, if i == 0 { Some("MATCH (n:\"A\") RETURN n.p = ?") } else { None })));
        released(vec![one(50_000, None)]);
        let json = render_shapes_json();
        let doc: serde_json::Value = serde_json::from_str(&json).expect("the document is JSON");
        let row = shape_row(&doc, SHAPE);
        assert_eq!(row["kind"], "read", "{row}");
        assert_eq!(row["shape"], "MATCH (n:\"A\") RETURN n.p = ?", "its text, escaped in the JSON: {json}");
        assert_eq!(row["count"], 100, "{row}");
        let max = row["max_ms"].as_f64().expect("its maximum");
        assert!((50.0..60.0).contains(&max), "the slowest, 50 ms and the moments the test took: {row}");
        let held: u64 = row["buckets"]
            .as_array()
            .expect("its buckets")
            .iter()
            .map(|pair| pair[1].as_u64().expect("[index,count]"))
            .sum();
        assert_eq!(held, 100, "the buckets hold every statement, for a reader to diff: {row}");
        assert!(doc["sketch"]["per_octave"].is_u64(), "the sketch's parameters lead: {json}");
        assert!(doc["other"]["read"]["count"].is_u64(), "what fell outside the kept shapes, by kind: {json}");
    }

    /// A thread's shapes outlive it, held once: folded into the ended
    /// threads' book, its own let go, so a database booted again and again
    /// in one process keeps no book for each worker it ever ran.
    #[test]
    fn an_ended_threads_shapes_are_kept_once_and_its_book_let_go() {
        const SHAPE: u64 = 0x5e1f_7e57_0000_e4d5;
        std::thread::spawn(|| {
            let now = now_past(60_000);
            released((0..7).map(|_| Timed {
                timing: engram_bolt::StatementTiming { shape: SHAPE, shape_text: None, ..timed(true, 5, 300, 50) },
                arrival_us: now - 400,
                queue_us: 0,
                behind_us: 0,
                held_at_us: now,
                slow_after_us: None,
                audited: false,
            }));
        })
        .join()
        .expect("the thread ends");
        let books = BOOKS.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            books.iter().all(|b| !b.lock().unwrap_or_else(|e| e.into_inner()).by.contains_key(&(SHAPE, 1))),
            "the ended thread's book is let go"
        );
        drop(books);
        let retired = RETIRED.lock().unwrap_or_else(|e| e.into_inner());
        let kept = retired.as_ref().and_then(|r| r.by.get(&(SHAPE, 1))).map(|s| s.count);
        assert_eq!(kept, Some(7), "its seven writes are kept, once");
        drop(retired);
        let doc: serde_json::Value = serde_json::from_str(&render_shapes_json()).expect("the document is JSON");
        let row = shape_row(&doc, SHAPE);
        assert_eq!((&row["kind"], &row["count"]), (&serde_json::json!("write"), &serde_json::json!(7)), "still reported: {row}");
    }

    #[test]
    fn the_threshold_is_the_settings_and_zero_writes_no_line() {
        assert_eq!(slow_after_us(None), Some(DEFAULT_SLOW_STATEMENT_MS * 1_000));
        assert_eq!(slow_after_us(Some(250)), Some(250_000));
        assert_eq!(slow_after_us(Some(0)), None);
    }

    /// A statement whose replies were held for an audit record of its turn
    /// is counted apart, with its durable phase, as it is released (ledger
    /// L-2552): what tells a read's wait on the trail from its wait on the
    /// log. The counts are the process's, so each is read as at least what
    /// this test released.
    #[test]
    fn a_statement_held_for_an_audit_record_is_counted_apart_with_its_durable_phase() {
        use crate::counters::{STATEMENTS_HELD_FOR_AUDIT, STATEMENTS_HELD_FOR_AUDIT_DURABLE_MICROS, STATEMENTS_HELD_FOR_AUDIT_SLOW};
        const READ: usize = 0;
        let now = now_past(400_000);
        let before = (
            STATEMENTS_HELD_FOR_AUDIT[READ].load(Ordering::Relaxed),
            STATEMENTS_HELD_FOR_AUDIT_DURABLE_MICROS[READ].load(Ordering::Relaxed),
            STATEMENTS_HELD_FOR_AUDIT_SLOW[READ].load(Ordering::Relaxed),
        );
        let mut held = vec![Timed {
            timing: timed(false, 10, 200, 0),
            arrival_us: now - 300_000,
            queue_us: 0,
            behind_us: 0,
            held_at_us: now - 250_000,
            slow_after_us: None,
            audited: false,
        }];
        held_for_audit(&mut held);
        released(held);
        let after = (
            STATEMENTS_HELD_FOR_AUDIT[READ].load(Ordering::Relaxed),
            STATEMENTS_HELD_FOR_AUDIT_DURABLE_MICROS[READ].load(Ordering::Relaxed),
            STATEMENTS_HELD_FOR_AUDIT_SLOW[READ].load(Ordering::Relaxed),
        );
        assert!(after.0 > before.0, "a read held for an audit record was not counted apart");
        assert!(after.1 - before.1 >= 250_000, "its durable phase was not counted with it");
        assert!(after.2 > before.2, "its durable phase of a quarter second was not counted slow");
    }
}
