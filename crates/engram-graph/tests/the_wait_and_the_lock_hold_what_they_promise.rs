#![allow(clippy::disallowed_methods)]
//! A STATEMENT THAT READS CACHED COLUMNS AS A COMMIT PUBLISHES, and the work done beside the cache's
//! lock: what both promise, held to statements alone.
//!
//! - A commit that hangs costs a statement at most what reading its nodes would have cost, once: not
//!   again for each of ten columns, nor for each time it asks. Its answer holds the commit, whose rows
//!   are visible.
//! - Commits that follow one another without a pause starve no reader, and wait for none.
//! - Never do all of a server's workers wait: with every worker's statement beside a commit that needs
//!   a worker to go on, some read on and answer, and the commit ends.
//! - A cancel, a statement's time limit and a server's stop end a statement where it waits, the commit
//!   held still.
//! - An answer is never older than what was committed as its statement began, holds nothing that was
//!   rolled back, and lacks no node that stood all the while.
//! - What was read or lined up while a commit published is never served to a statement that begins after
//!   that commit.
//! - A session that may not see a label or a property gets nothing of it from another's columns, and
//!   takes nothing from the other's answers.
//!
//! NO SLEEP ORDERS ANYTHING: a commit is held in its window by a hook, what a statement does is told by
//! the engine's own counters, and every wait of a test is a channel's, bounded by a watchdog that names
//! what hangs. Times are measured where a time is what is promised, with room for a slow machine.
//!
//! The counters are the process's, so one test runs at a time. `ENGRAM_SEED` gives another seed.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use engram_cypher::{Value, parse_statement};
use engram_graph::counters::{
    PROP_COLUMN_READS_HELD_FOR_A_COMMIT as WAITED_ASLEEP, PROP_COLUMN_READS_HELD_IN_VAIN as WAITED_IN_VAIN,
    PROP_COLUMN_READS_WAITED_FOR_A_COMMIT as MET_A_COMMIT, PROP_COLUMN_READS_WALKED_WITH_A_COLUMN_HELD as WALKED,
    PROP_COLUMNS_SERVED as SERVED, STATEMENTS_WAITING_MAX,
};
use engram_graph::{AccessScope, Graph, RunError, Visibility, run_query, with_access, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// A name and what turns it on or off.
type Switch = (&'static str, fn(&Graph, bool));
/// A name and a write to the node of that number.
type NamedWrite = (&'static str, fn(&Graph, i64));

/// THE SWITCHES OF WHAT IS TESTED: the wait's and the lock's, each by its name and its setter on a graph.
/// Every test runs in each of their settings, all of them on first. Empty where the tree has none.
const SWITCHES: &[Switch] =
    &[("the work outside the lock", Graph::set_column_work_outside_lock), ("the wait by its price", Graph::set_wait_by_price)];

/// Longer than anything here takes: what is not done by then hangs.
const WATCHDOG: Duration = Duration::from_secs(60);
const SEED: u64 = 0x3a17_2026;

type Rows = Vec<Vec<Value>>;
type Params = BTreeMap<String, Value>;

// ─── Beside every test ──────────────────────────────────────────────────────

fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

fn seed() -> u64 {
    let seed = std::env::var("ENGRAM_SEED").ok().map_or(SEED, |s| s.trim().parse().expect("ENGRAM_SEED is a number"));
    println!("ENGRAM_SEED={seed}");
    seed
}

/// Every setting of [`SWITCHES`]: all on, and then each other.
fn settings() -> Vec<Vec<bool>> {
    (0..1u32 << SWITCHES.len()).map(|off| (0..SWITCHES.len()).map(|i| off & (1 << i) == 0).collect()).collect()
}

/// `g` set so, and the setting's name.
fn set(g: &Graph, setting: &[bool]) -> String {
    let named = SWITCHES.iter().zip(setting).map(|((name, to), on)| {
        to(g, *on);
        format!("{name} {}", if *on { "on" } else { "off" })
    });
    let named: Vec<String> = named.collect();
    if named.is_empty() { "as it is".into() } else { named.join(", ") }
}

struct Rng(u64);

impl Rng {
    fn of(parts: &[u64]) -> Rng {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        for p in parts {
            r.0 ^= p.wrapping_mul(0xff51_afd7_ed55_8ccd);
            r.below(2);
            r.below(2);
        }
        r
    }

    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

fn answer(g: &Graph, q: &str, params: &Params) -> Result<Rows, RunError> {
    run_query(g, &parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}")), params.clone()).map(|r| r.rows)
}

fn ask(g: &Graph, q: &str) -> Rows {
    answer(g, q, &Params::new()).unwrap_or_else(|e| panic!("`{q}`: {e:?}"))
}

/// The same by the general plan, which reads no cached column.
fn by_the_records(g: &Graph, q: &str) -> Rows {
    g.set_columnar_scans(false);
    let rows = ask(g, q);
    g.set_columnar_scans(true);
    rows
}

fn int(v: &Value) -> Option<i64> {
    if let Value::Int(i) = v { Some(*i) } else { None }
}

/// What comes on `from`. Where nothing does, what hangs is named and the program ends: a panic would wait
/// for the threads that hang.
fn within<T>(from: &Receiver<T>, what: &str) -> T {
    from.recv_timeout(WATCHDOG).unwrap_or_else(|e| {
        // Past the test runner's capture, which is lost with the program.
        let _ = writeln!(std::io::stderr(), "\nSTANDSTILL: {what} ({e})");
        std::process::exit(101)
    })
}

fn world() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    g.set_gathers_in_turn(true);
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
    g
}

/// How many properties a crate has beside `k`: `p0` to `p9`.
const TEN: usize = 10;

/// Nothing is counted where the label is this large but by batches, and a wait is as long as it gets.
const MANY: i64 = 17_000;

/// `n` crates, `k` from 0, each `p` a number from `k`.
fn crates(n: i64) -> Graph {
    let g = world();
    let props: Vec<String> = (0..TEN).map(|p| format!("p{p}: i + {p}")).collect();
    ask(&g, &format!("UNWIND range(0, {}) AS i CREATE (:Crate {{k: i, {}}})", n - 1, props.join(", ")));
    g
}

/// Ten columns asked by one statement, folded and listed. Crate 20's `p0` leads both answers once a
/// commit has raised it.
fn of_ten_columns() -> [String; 2] {
    let all: Vec<String> = (0..TEN).map(|p| format!("c.p{p} >= 0")).collect();
    let all = all.join(" AND ");
    [
        format!("MATCH (c:Crate) WHERE {all} RETURN max(c.p0) AS most, count(c.k) AS n"),
        format!("MATCH (c:Crate) WHERE {all} RETURN c.p0 AS most, c.k AS k ORDER BY most DESC, k LIMIT 5"),
    ]
}

/// The statement's columns held: asked till the label is walked no more.
fn warmed(g: &Graph, q: &str) {
    for _ in 0..3 {
        ask(g, q);
    }
    let before = SERVED.load(SeqCst);
    ask(g, q);
    assert!(SERVED.load(SeqCst) > before, "the fixture: no column is served to `{q}`");
}

/// What the statement takes where it reads its nodes and no column is held.
fn its_walk(g: &Graph, q: &str) -> Duration {
    let budget = g.prop_column_budget();
    g.set_prop_column_budget(0);
    let from = Instant::now();
    ask(g, q);
    let took = from.elapsed();
    g.set_prop_column_budget(budget);
    took
}

/// A commit in its window: its rows visible, and the graph not told of it.
struct Held {
    go: Sender<()>,
    ended: Receiver<()>,
}

impl Held {
    /// It goes on, and has ended.
    fn end(self, what: &str) {
        let _ = self.go.send(());
        within(&self.ended, what);
    }
}

/// `write` committed on a thread of `s`, and held.
fn held<'s, 'e>(
    s: &'s std::thread::Scope<'s, 'e>,
    g: &'e Graph,
    write: impl FnOnce(&Graph) + Send + 'e,
) -> Held {
    let ((there, came), (go, gone), (ended, end)) = (channel::<()>(), channel::<()>(), channel::<()>());
    let hold = (Mutex::new(there), Mutex::new(gone));
    // Armed by the thread that commits: no other commit is about to publish as this is called.
    g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
        let _ = hold.0.lock().expect("the sender").send(());
        // Gone with its sender too, so that a test that fails ends.
        let _ = hold.1.lock().expect("the receiver").recv_timeout(WATCHDOG);
    })));
    s.spawn(move || {
        g.begin_txn().expect("begin");
        write(g);
        g.commit_txn().expect("the commit");
        let _ = ended.send(());
    });
    within(&came, "a commit never came to its window");
    Held { go, ended: end }
}

/// The node with `k`, by its id.
fn node(g: &Graph, label: &str, k: i64) -> u64 {
    g.members_ids(Some(label)).expect("members")[k as usize]
}

/// A statement on a thread of its own: its rows and how long it took.
fn asked<'s, 'e>(s: &'s std::thread::Scope<'s, 'e>, g: &'e Graph, q: &'e str) -> Receiver<(Rows, Duration)> {
    let (told, answers) = channel();
    s.spawn(move || {
        let from = Instant::now();
        let rows = ask(g, q);
        let _ = told.send((rows, from.elapsed()));
    });
    answers
}

// ─── A commit that hangs ────────────────────────────────────────────────────

/// THE PRICE IS PAID ONCE. The commit is held for as long as the statement runs, so nothing it waits for
/// comes. It answers all the same, the commit in it: within its walk and ONE wait of two seconds at the
/// most, with as much room again. Ten waits of a walk's length, one for each column, or one in each round,
/// are past it; and so many waits that ran out are counted.
#[test]
fn a_commit_that_hangs_costs_a_statement_of_ten_columns_one_wait() {
    let _one = alone();
    let g = crates(MANY);
    let raised = AtomicU64::new(1_000_000);
    for setting in settings() {
        let name = set(&g, &setting);
        for q in of_ten_columns() {
            let walk = its_walk(&g, &q);
            warmed(&g, &q);
            let to = raised.fetch_add(1, SeqCst) as i64;
            let vain = WAITED_IN_VAIN.load(SeqCst);
            let (rows, took) = std::thread::scope(|s| {
                let id = node(&g, "Crate", 20);
                let commit = held(s, &g, move |g| g.set_prop(true, id, "p0", &Value::Int(to)).expect("the write"));
                let got = within(&asked(s, &g, &q), "a statement beside a commit that hangs never answered");
                commit.end("the commit never ended once it was let go");
                got
            });
            let vain = WAITED_IN_VAIN.load(SeqCst) - vain;
            println!("{name}: {took:?} beside the commit, {walk:?} its walk, {vain} waits in vain: {q}");
            assert_eq!(int(&rows[0][0]), Some(to), "{name}: an answer older than a commit that was visible: {q}");
            assert_eq!(rows, by_the_records(&g, &q), "{name}: {q}");
            let most = walk * 4 + Duration::from_secs(5);
            assert!(took <= most, "{name}: it took {took:?} beside a commit that hangs, its walk {walk:?}: {q}");
            assert!(vain < TEN as u64 / 2, "{name}: {vain} waits ran out for one statement of {TEN} columns: {q}");
        }
    }
}

// ─── Commits without end ────────────────────────────────────────────────────

/// Commits that overlap, each let go only once the next is in its window, so that there is no moment at
/// which none publishes. Until `stop`; `begun` and `ended` tell how many have.
fn without_a_pause(g: &Graph, stop: &AtomicBool, begun: &AtomicU64, ended: &AtomicU64, base: i64) {
    // A crate each, so that no commit meets the write of one that publishes still.
    let ids: Vec<u64> = g.members_ids(Some("Crate")).expect("members")[20..70].to_vec();
    std::thread::scope(|s| {
        let mut last: Option<Held> = None;
        while !stop.load(SeqCst) {
            let link = begun.fetch_add(1, SeqCst) as i64 + 1;
            let id = ids[link as usize % ids.len()];
            let next = held(s, g, move |g| g.set_prop(true, id, "p0", &Value::Int(base + link)).expect("the write"));
            if let Some(before) = last.replace(next) {
                before.end("a commit did not end while another published and statements read");
                ended.fetch_add(1, SeqCst);
            }
        }
        if let Some(before) = last {
            before.end("the last commit did not end");
            ended.fetch_add(1, SeqCst);
        }
    });
}

/// NO READER STARVES, and no commit waits for one. Three readers ask beside the chain; each answer comes
/// in time, no older than the last commit that had ended as it was asked, and the chain goes on.
#[test]
fn commits_without_end_starve_no_reader_and_wait_for_none() {
    const EACH: usize = 6;
    let _one = alone();
    let g = crates(5_000);
    for (n, setting) in settings().iter().enumerate() {
        let name = set(&g, setting);
        let base = 1_000_000 * (n as i64 + 1);
        let of = of_ten_columns();
        let walk = of.iter().map(|q| its_walk(&g, q)).max().expect("two");
        of.iter().for_each(|q| warmed(&g, q));
        let (stop, begun, ended) = (AtomicBool::new(false), AtomicU64::new(0), AtomicU64::new(0));
        let longest = std::thread::scope(|s| {
            let (done, chain) = channel();
            {
                let (g, stop, begun, ended) = (&g, &stop, &begun, &ended);
                s.spawn(move || {
                    without_a_pause(g, stop, begun, ended, base);
                    let _ = done.send(());
                });
            }
            while ended.load(SeqCst) < 2 {
                assert!(chain.try_recv().is_err(), "the chain of commits ended by itself");
                std::thread::yield_now();
            }
            let (told, answers) = channel();
            for reader in 0..3 {
                let (g, of, told, begun, ended) = (&g, &of, told.clone(), &begun, &ended);
                s.spawn(move || {
                    for i in 0..EACH {
                        let (least, from) = (ended.load(SeqCst) as i64, Instant::now());
                        let rows = ask(g, &of[(reader + i) % 2]);
                        let most = begun.load(SeqCst) as i64;
                        let _ = told.send((int(&rows[0][0]), least, most, from.elapsed()));
                    }
                });
            }
            drop(told);
            let mut longest = Duration::ZERO;
            for _ in 0..3 * EACH {
                let (got, least, most, took) = within(&answers, "a reader starved beside commits without end");
                let link = got.expect("a number") - base;
                assert!((least..=most).contains(&link), "{name}: commit {link}'s value, asked after {least} and before {most}");
                longest = longest.max(took);
            }
            stop.store(true, SeqCst);
            within(&chain, "the chain of commits never came to its end");
            longest
        });
        let links = ended.load(SeqCst);
        println!("{name}: {links} commits without a pause, {} answers, the longest {longest:?}, a walk {walk:?}", 3 * EACH);
        let most = walk * 12 + Duration::from_secs(10);
        assert!(longest <= most, "{name}: a statement took {longest:?} beside commits without end, a walk {walk:?}");
        assert!(links >= 3, "{name}: {links} commits ended: they waited for the readers");
    }
}

// ─── The workers ────────────────────────────────────────────────────────────

/// NEVER ALL OF THEM. Four workers, four statements over columns held, and a commit in its window that
/// only a fifth job lets go: the job a worker has to run. Were all four to wait, nobody would run it
/// before their patience ended.
#[test]
fn a_commit_that_needs_a_worker_finds_one() {
    const WORKERS: usize = 4;
    let _one = alone();
    let g = crates(MANY);
    let [q, _] = of_ten_columns();
    let stops = Arc::new(AtomicBool::new(false));
    for (n, setting) in settings().iter().enumerate() {
        let name = set(&g, setting);
        warmed(&g, &q);
        let to = 1_000_000 + n as i64;
        engram_graph::serve_with(WORKERS);
        STATEMENTS_WAITING_MAX.store(0, SeqCst);
        let (asleep, vain) = (WAITED_ASLEEP.load(SeqCst), WAITED_IN_VAIN.load(SeqCst));
        std::thread::scope(|s| {
            let id = node(&g, "Crate", 20);
            let commit = held(s, &g, move |g| g.set_prop(true, id, "p0", &Value::Int(to)).expect("the write"));
            let Held { go, ended } = commit;
            // `None` is the job that lets the commit go.
            let (give, jobs) = channel::<Option<usize>>();
            for i in 0..WORKERS {
                give.send(Some(i)).expect("a job");
            }
            give.send(None).expect("the last job");
            drop(give);
            let jobs = Arc::new(Mutex::new(jobs));
            let (told, done) = channel();
            for _ in 0..WORKERS {
                let (g, q, told, go, jobs, stops) = (&g, &q, told.clone(), go.clone(), Arc::clone(&jobs), Arc::clone(&stops));
                s.spawn(move || {
                    engram_graph::on_a_servers_worker(stops);
                    loop {
                        let job = jobs.lock().unwrap_or_else(|e| e.into_inner()).recv();
                        match job {
                            Ok(Some(i)) => {
                                let _ = told.send((Some(i), ask(g, q)));
                            }
                            Ok(None) => {
                                let _ = go.send(());
                                let _ = told.send((None, Vec::new()));
                            }
                            Err(_) => return,
                        }
                    }
                });
            }
            drop((told, go));
            let mut before_it = 0;
            let mut let_go = false;
            for _ in 0..=WORKERS {
                let (job, rows) = within(&done, "every worker waits for a commit that waits for a worker");
                match job {
                    None => let_go = true,
                    Some(_) => {
                        before_it += usize::from(!let_go);
                        assert_eq!(int(&rows[0][0]), Some(to), "{name}: an answer older than a commit that was visible");
                    }
                }
            }
            within(&ended, "the commit never ended once a worker had let it go");
            println!("{name}: {before_it} statements answered before a worker let the commit go");
        });
        let (asleep, vain) = (WAITED_ASLEEP.load(SeqCst) - asleep, WAITED_IN_VAIN.load(SeqCst) - vain);
        let most = STATEMENTS_WAITING_MAX.load(SeqCst);
        engram_graph::serve_with(usize::MAX);
        println!("{name}: {asleep} waited asleep, {vain} in vain, {most} at once of {WORKERS} workers");
        assert!(most <= WORKERS as u64 / 2, "{name}: {most} of {WORKERS} workers waited at once");
        assert!(n > 0 || asleep >= 1, "the premise: no statement waited, so nothing was seen");
    }
}

// ─── A stop ─────────────────────────────────────────────────────────────────

/// Who ends a statement. The engine has one word for it, the statement's flag, and each sets it.
#[derive(Clone, Copy, Debug)]
enum Stop {
    /// A client's cancel, once the statement has met the commit.
    Cancel,
    /// The statement's time, counted on another thread from its beginning.
    TimeLimit,
    /// The server's: every statement's flag, three of them.
    TheServers,
}

/// HEARD AT ONCE, where the statement waits and the commit is held still. A wait deaf to it would run
/// out first, and be counted in vain.
#[test]
fn a_stop_ends_a_statement_that_waits_for_a_commit() {
    let _one = alone();
    let g = crates(MANY);
    let of = of_ten_columns();
    for (n, setting) in settings().iter().enumerate() {
        let name = set(&g, setting);
        let heard = AtomicU64::new(0);
        for (m, (stop, q)) in [Stop::Cancel, Stop::TimeLimit, Stop::TheServers].into_iter().flat_map(|s| of.iter().map(move |q| (s, q))).enumerate() {
            warmed(&g, q);
            let (met, asleep, vain) = (MET_A_COMMIT.load(SeqCst), WAITED_ASLEEP.load(SeqCst), WAITED_IN_VAIN.load(SeqCst));
            let statements = if matches!(stop, Stop::TheServers) { 3 } else { 1 };
            let took = std::thread::scope(|s| {
                let id = node(&g, "Crate", 20);
                let to = 1_000_000 + (n * 10 + m) as i64;
                let commit = held(s, &g, move |g| g.set_prop(true, id, "p0", &Value::Int(to)).expect("the write"));
                let flags: Vec<Arc<AtomicBool>> = (0..statements).map(|_| Arc::default()).collect();
                let (told, answers) = channel();
                let running = AtomicU64::new(statements);
                let running = &running;
                std::thread::scope(|s| {
                    for flag in &flags {
                        let (g, told, flag) = (&g, told.clone(), Arc::clone(flag));
                        s.spawn(move || {
                            let got = with_cancel(Some(flag), || answer(g, q, &Params::new()));
                            running.fetch_sub(1, SeqCst);
                            let _ = told.send((got, Instant::now()));
                        });
                    }
                    // Told by the engine's count: a statement has met the commit, or it has ended.
                    let raised = |at_least: u64, count: &AtomicU64, was: u64| {
                        while count.load(SeqCst) < was + at_least && running.load(SeqCst) == statements {
                            std::thread::yield_now();
                        }
                    };
                    match stop {
                        Stop::Cancel => raised(1, &WAITED_ASLEEP, asleep),
                        // The limit itself, and no order between two things.
                        Stop::TimeLimit => {
                            let (_never, limit) = channel::<()>();
                            let _ = limit.recv_timeout(Duration::from_millis(150));
                        }
                        Stop::TheServers => raised(1, &MET_A_COMMIT, met),
                    }
                    let from = Instant::now();
                    flags.iter().for_each(|f| f.store(true, SeqCst));
                    let mut longest = Duration::ZERO;
                    for _ in 0..statements {
                        let (got, at) = within(&answers, "a statement went on past its stop, the commit held");
                        // One that had answered before the stop is no premise lost: the others met it.
                        if at >= from {
                            assert!(matches!(got, Err(RunError::Cancelled)), "{name}, {stop:?}: it answered past its stop: {q}");
                            heard.fetch_add(1, SeqCst);
                            longest = longest.max(at - from);
                        }
                    }
                    commit.end("the commit never ended once it was let go");
                    longest
                })
            });
            let vain = WAITED_IN_VAIN.load(SeqCst) - vain;
            println!("{name}, {stop:?}: ended {took:?} after the stop, {vain} waits ran out: {q}");
            assert!(took <= Duration::from_secs(3), "{name}, {stop:?}: ended {took:?} after its stop: {q}");
            assert!(vain == 0 || !matches!(stop, Stop::Cancel), "{name}: a wait ran out past the stop of its statement: {q}");
        }
        assert!(heard.load(SeqCst) >= 3, "the premise: {name}: {heard:?} statements were still running as they were stopped");
    }
}

// ─── After a commit ─────────────────────────────────────────────────────────

/// What a commit does to a label whose columns are held.
const WRITES: [NamedWrite; 5] = [
    ("a value", |g, n| {
        let id = node(g, "Crate", 30);
        g.set_prop(true, id, "p0", &Value::Int(2_000_000 + n)).expect("set");
    }),
    ("a value gone", |g, n| {
        let id = node(g, "Crate", 1_000 + n);
        g.set_prop(true, id, "p1", &Value::Null).expect("removed");
    }),
    ("a node made", |g, n| {
        let props = (0..TEN).map(|p| (format!("p{p}"), Value::Int(3_000_000 + n))).chain([("k".to_string(), Value::Int(9_000_000 + n))]);
        g.create_node(&["Crate".to_string()], &props.collect()).expect("made");
    }),
    ("a node deleted", |g, _| g.delete_node(node(g, "Crate", 100), true).expect("deleted")),
    ("a label taken", |g, _| g.remove_labels(node(g, "Crate", 100), &["Crate".to_string()]).expect("taken")),
];

/// WHAT BEGINS AFTER A COMMIT SEES IT, whatever was read, lined up or kept as it published: by a
/// statement beside the commit in its window, and by one whose gather it lands in, between the last
/// record read and the column's keep.
#[test]
fn what_was_read_as_a_commit_published_is_not_served_after_it() {
    let _one = alone();
    let g = crates(3_000);
    let of = of_ten_columns();
    let mut n = 0;
    for setting in settings() {
        let name = set(&g, &setting);
        for (what, write) in WRITES {
            for q in &of {
                n += 1;
                // Beside the commit in its window.
                warmed(&g, q);
                let before = by_the_records(&g, "MATCH (c:Crate) RETURN count(c) AS n, sum(c.p0) AS s, count(c.p1) AS m");
                std::thread::scope(|s| {
                    let commit = held(s, &g, move |g| write(g, n));
                    within(&asked(s, &g, q), "a statement beside a commit never answered");
                    commit.end("the commit never ended once it was let go");
                });
                let after = by_the_records(&g, "MATCH (c:Crate) RETURN count(c) AS n, sum(c.p0) AS s, count(c.p1) AS m");
                assert_ne!(before, after, "the premise: {what} changed nothing");
                for again in 0..2 {
                    assert_eq!(ask(&g, q), by_the_records(&g, q), "{name}, {what}, statement {again} after the commit it was read beside: {q}");
                }
                // Within a gather: the columns are read afresh, and the commit lands before they are kept.
                n += 1;
                let budget = g.prop_column_budget();
                g.set_prop_column_budget(0);
                g.set_prop_column_budget(budget);
                let landed = Arc::new(AtomicBool::new(false));
                let (told, end) = channel();
                let told = Mutex::new(told);
                let hook = {
                    let landed = Arc::clone(&landed);
                    move |g: &Graph| {
                        std::thread::scope(|s| {
                            s.spawn(|| {
                                g.begin_txn().expect("begin");
                                write(g, n);
                                g.commit_txn().expect("the commit");
                                landed.store(true, SeqCst);
                                let _ = told.lock().expect("the sender").send(());
                            });
                        });
                    }
                };
                g.set_column_gather_hook_for_test(true, Some(Arc::new(hook)));
                std::thread::scope(|s| within(&asked(s, &g, q), "a statement whose gather a commit landed in never answered"));
                g.set_column_gather_hook_for_test(true, None);
                assert!(landed.load(SeqCst), "the premise: no gather was met by `{q}`");
                within(&end, "the commit in the gather never ended");
                for again in 0..2 {
                    assert_eq!(ask(&g, q), by_the_records(&g, q), "{name}, {what}, statement {again} after the commit in its gather: {q}");
                }
            }
        }
    }
}

// ─── A drawn race ───────────────────────────────────────────────────────────

const WRITERS: u64 = 4;
const READERS: u64 = 4;
/// The nodes a writer begins with, beside its marker, which every commit of its raises.
const ITS_OWN: i64 = 40;
/// What a rolled back transaction writes: no answer may hold one.
const NEVER: i64 = 900_000_000;

/// What one writer has committed: after each of its commits, the value of each of its nodes by `k`.
#[derive(Default)]
struct History {
    /// The first is what it began with. Pushed before its commit begins.
    states: RwLock<Vec<Arc<BTreeMap<i64, i64>>>>,
    /// The last whose commit has ended.
    ended: AtomicU64,
}

/// Its values go up by this with each commit, so that each is of one commit alone.
const A_COMMIT: i64 = 1_000;

/// The commits a writer is ahead of the readers at the most: some at once, and some more for each statement
/// they have begun. Every state is kept to hold answers to, so their number has an end.
const AT_ONCE: u64 = 100;
const FOR_AN_ANSWER: u64 = 4;

/// One writer: creates, changes, deletes, and rolls every fourth back, till `stop`; `given` is how many
/// statements the readers have begun.
fn writes(g: &Graph, w: u64, history: &History, ids: &mut BTreeMap<i64, u64>, (stop, given): (&AtomicBool, &AtomicU64), rng: &mut Rng) -> [u64; 2] {
    let marker = w as i64 * 1_000_000;
    let mut next = marker + ITS_OWN + 1;
    let mut done = [0u64; 2];
    while !stop.load(SeqCst) {
        if done[0] >= AT_ONCE + FOR_AN_ANSWER * given.load(SeqCst) {
            std::thread::sleep(Duration::from_micros(100));
            continue;
        }
        let now = Arc::clone(history.states.read().expect("the states").last().expect("one"));
        let version = history.states.read().expect("the states").len() as i64;
        let undone = rng.below(4) == 0;
        let base = if undone { NEVER } else { version * A_COMMIT };
        let mut state = (*now).clone();
        let mut made: Vec<(i64, u64)> = Vec::new();
        let mut gone: Vec<i64> = Vec::new();
        g.begin_txn().expect("begin");
        let set = |state: &mut BTreeMap<i64, i64>, k: i64, v: i64, id: u64| {
            g.set_prop(true, id, "v", &Value::Int(v)).expect("a value");
            state.insert(k, v);
        };
        // The marker's is the greatest of its commit.
        set(&mut state, marker, base + A_COMMIT - 1, ids[&marker]);
        let keys: Vec<i64> = now.keys().copied().filter(|k| *k != marker).collect();
        for i in 0..4 {
            let k = keys[rng.below(keys.len() as u64) as usize];
            set(&mut state, k, base + i, ids[&k]);
        }
        if keys.len() < 20 || (rng.below(2) == 0 && keys.len() < 60) {
            let props = [("k", next), ("w", w as i64), ("v", base + 10)].map(|(p, v)| (p.to_string(), Value::Int(v)));
            made.push((next, g.create_node(&["Crate".to_string()], &BTreeMap::from(props)).expect("a node")));
            state.insert(next, base + 10);
            next += 1;
        } else {
            let k = keys[rng.below(keys.len() as u64) as usize];
            g.delete_node(ids[&k], true).expect("deleted");
            state.remove(&k);
            gone.push(k);
        }
        if undone {
            g.rollback_txn();
            done[1] += 1;
            continue;
        }
        if rng.below(3) == 0 {
            // Its rows visible, and its graph not told yet, for a while told in turns and by no clock.
            let turns = 200 + rng.below(3_000);
            g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
                (0..turns).for_each(|_| std::thread::yield_now());
            })));
        }
        history.states.write().expect("the states").push(Arc::new(state));
        g.commit_txn().expect("no other writer touches these nodes");
        history.ended.store(version as u64, SeqCst);
        ids.extend(made);
        for k in &gone {
            ids.remove(k);
        }
        done[0] += 1;
    }
    done
}

#[derive(Default, Debug)]
struct Seen {
    answers: u64,
    rows: u64,
    /// Of ONE state of each writer.
    of_one_state: u64,
    /// Rows whose node was made meanwhile and whose value was not there yet.
    torn: u64,
    /// The writers' commits that landed while a statement ran, added up.
    beside: u64,
    /// Rows of a node deleted as the statement ran, with none of its values.
    of_the_deleted: u64,
}

/// The rows `(k, v)` of an answer held to what each writer had committed from the statement's start
/// (`least`) to its end (`most`).
fn held_to(rows: &[(i64, Option<i64>)], histories: &[History], least: &[usize], seen: &mut Seen, said: &str) {
    let mut by_writer: Vec<BTreeMap<i64, Option<i64>>> = vec![BTreeMap::new(); histories.len()];
    for (k, v) in rows {
        let w = (k / 1_000_000) as usize;
        assert!(by_writer[w].insert(*k, *v).is_none(), "{said}: node {k} twice");
    }
    let mut one = true;
    for ((got, history), least) in by_writer.iter().zip(histories).zip(least) {
        // Read once the statement has ended: a commit that had begun may be in it.
        let states: Vec<Arc<BTreeMap<i64, i64>>> = history.states.read().expect("the states")[*least..].to_vec();
        seen.beside += states.len() as u64 - 1;
        for (k, v) in got {
            match v {
                Some(v) => assert!(
                    states.iter().any(|s| s.get(k) == Some(v)),
                    "{said}: node {k} holds {v}, and since the statement began it held {:?}",
                    states.iter().map(|s| s.get(k)).collect::<BTreeSet<_>>()
                ),
                None => {
                    assert!(
                        states.iter().any(|s| s.contains_key(k)) && !states.iter().all(|s| s.contains_key(k)),
                        "{said}: node {k} without a value, and it always had one"
                    );
                    seen.torn += 1;
                }
            }
        }
        for k in states[0].keys().filter(|k| states.iter().all(|s| s.contains_key(k))) {
            assert!(got.contains_key(k), "{said}: node {k} is missing, and it stood all the while");
        }
        one &= states.iter().any(|s| s.len() == got.len() && got.iter().all(|(k, v)| s.get(k) == v.as_ref()));
    }
    seen.answers += 1;
    seen.rows += rows.len() as u64;
    seen.of_one_state += u64::from(one);
}

/// WRITERS AND READERS, by columns, thousands of answers. A statement reads what is committed as it
/// runs, node by node, so an answer is held so: every value one its node had between the statement's
/// start and its end, nothing older, nothing that was rolled back, and no node missing that stood all
/// the while. How many are of one state of each writer is counted.
#[test]
fn every_answer_beside_writers_is_of_what_was_committed_since_it_was_asked() {
    const ANSWERS: u64 = 2_400;
    let _one = alone();
    let seed = seed();
    for (n, setting) in settings().iter().enumerate() {
        let g = world();
        let name = set(&g, setting);
        let mut ids: Vec<BTreeMap<i64, u64>> = Vec::new();
        let mut histories: Vec<History> = Vec::new();
        for w in 0..WRITERS {
            let mut own = BTreeMap::new();
            let mut state = BTreeMap::new();
            for i in 0..=ITS_OWN {
                let k = w as i64 * 1_000_000 + i;
                let v = if i == 0 { A_COMMIT - 1 } else { i };
                let props = [("k", k), ("w", w as i64), ("v", v)].map(|(p, v)| (p.to_string(), Value::Int(v)));
                own.insert(k, g.create_node(&["Crate".to_string()], &BTreeMap::from(props)).expect("a node"));
                state.insert(k, v);
            }
            ids.push(own);
            histories.push(History { states: RwLock::new(vec![Arc::new(state)]), ended: AtomicU64::new(0) });
        }
        const LISTED: &str = "MATCH (c:Crate) WHERE c.w >= 0 RETURN c.k AS k, c.v AS v";
        const OF_ONE: &str = "MATCH (c:Crate) WHERE c.w = $w AND c.v >= 0 RETURN c.k AS k, c.v AS v";
        const FOLDED: &str = "MATCH (c:Crate) WHERE c.w >= 0 RETURN c.w AS w, max(c.v) AS most, count(c) AS n";
        let counts = || [&MET_A_COMMIT, &WAITED_ASLEEP, &WAITED_IN_VAIN, &WALKED, &SERVED].map(|c| c.load(SeqCst));
        let before = counts();
        let (stop, given) = (AtomicBool::new(false), AtomicU64::new(0));
        let (seen, commits) = std::thread::scope(|s| {
            let (g, histories, stop, given) = (&g, &histories, &stop, &given);
            let mut writers = Vec::new();
            for (w, mut own) in ids.into_iter().enumerate() {
                let w = w as u64;
                writers.push(s.spawn(move || {
                    let mut rng = Rng::of(&[seed, n as u64, 1, w]);
                    writes(g, w, &histories[w as usize], &mut own, (stop, given), &mut rng)
                }));
            }
            let mut readers = Vec::new();
            let (told, done) = channel();
            for r in 0..READERS {
                let told = told.clone();
                readers.push(s.spawn(move || {
                    // Told as it drops, by a reader that fails too.
                    let _told = Told(told);
                    let mut rng = Rng::of(&[seed, n as u64, 2, r]);
                    let mut seen = Seen::default();
                    while given.fetch_add(1, SeqCst) < ANSWERS {
                        let least: Vec<usize> = histories.iter().map(|h| h.ended.load(SeqCst) as usize).collect();
                        let which = rng.below(8);
                        let one = rng.below(WRITERS);
                        let (q, params) = match which {
                            0..=3 => (LISTED, Params::new()),
                            4 | 5 => (OF_ONE, Params::from([("w".to_string(), Value::Int(one as i64))])),
                            _ => (FOLDED, Params::new()),
                        };
                        let rows = answer(g, q, &params).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
                        let said = format!("ENGRAM_SEED={seed}, {q}");
                        if q == FOLDED {
                            // Each writer's greatest is its marker's: one commit's, not older than the start.
                            assert_eq!(rows.len(), histories.len(), "{said}");
                            for row in &rows {
                                let (w, most) = (int(&row[0]).expect("w") as usize, int(&row[1]).expect("the most"));
                                let version = most / A_COMMIT;
                                let begun = histories[w].states.read().expect("the states").len() as i64;
                                assert!(
                                    most % A_COMMIT == A_COMMIT - 1 && (least[w] as i64..begun).contains(&version),
                                    "{said}: writer {w}'s greatest is {most}, asked after its commit {} and before {begun}",
                                    least[w]
                                );
                            }
                            seen.answers += 1;
                            continue;
                        }
                        // A node deleted as the statement ran may still be a row, with none of its values: left
                        // out here and counted. A row that has one of its values and not its key is wrong.
                        let mut pairs: Vec<(i64, Option<i64>)> = Vec::with_capacity(rows.len());
                        for r in &rows {
                            match (int(&r[0]), int(&r[1])) {
                                (Some(k), v) => pairs.push((k, v)),
                                (None, None) => seen.of_the_deleted += 1,
                                (None, v) => panic!("{said}: a row with the value {v:?} and no key"),
                            }
                        }
                        if q == OF_ONE {
                            assert!(pairs.iter().all(|(k, _)| k / 1_000_000 == one as i64), "{said}: another writer's node");
                            // The others' are not asked for: held to nothing.
                            let own = &histories[one as usize];
                            pairs.iter_mut().for_each(|(k, _)| *k %= 1_000_000);
                            let shifted = History {
                                states: RwLock::new(
                                    own.states.read().expect("the states")[least[one as usize]..]
                                        .iter()
                                        .map(|s| Arc::new(s.iter().map(|(k, v)| (k % 1_000_000, *v)).collect()))
                                        .collect(),
                                ),
                                ended: AtomicU64::new(0),
                            };
                            held_to(&pairs, &[shifted], &[0], &mut seen, &said);
                        } else {
                            held_to(&pairs, histories, &least, &mut seen, &said);
                        }
                    }
                    seen
                }));
            }
            drop(told);
            for _ in 0..READERS {
                within(&done, "a reader beside writers never came to its end");
            }
            stop.store(true, SeqCst);
            let mut seen = Seen::default();
            for r in readers {
                let of = r.join().unwrap_or_else(|p| {
                    stop.store(true, SeqCst);
                    std::panic::resume_unwind(p)
                });
                seen.answers += of.answers;
                seen.rows += of.rows;
                seen.of_one_state += of.of_one_state;
                seen.torn += of.torn;
                seen.beside += of.beside;
                seen.of_the_deleted += of.of_the_deleted;
            }
            let commits = writers.into_iter().map(|w| w.join().expect("a writer")).fold([0, 0], |a, b| [a[0] + b[0], a[1] + b[1]]);
            (seen, commits)
        });
        let moved: Vec<u64> = counts().iter().zip(before).map(|(a, b)| a - b).collect();
        println!(
            "{name}: {seen:?}; {} commits, {} rolled back; met a commit {}, waited asleep {}, in vain {}, walked {}, columns served {}",
            commits[0], commits[1], moved[0], moved[1], moved[2], moved[3], moved[4]
        );
        assert!(seen.answers >= ANSWERS, "{} answers", seen.answers);
        assert!(moved[0] > 0 && moved[4] > 0, "the premise: no column was read beside a commit: {moved:?}");
        assert!(seen.beside > 0 && commits[0] >= 100 && commits[1] >= 20, "the premise: {commits:?} beside {seen:?}");
        // And once all is quiet, the columns are the records.
        for q in [LISTED, FOLDED] {
            let sorted = |mut rows: Rows| {
                rows.sort_by_key(|r| int(&r[0]));
                rows
            };
            assert_eq!(sorted(ask(&g, q)), sorted(by_the_records(&g, q)), "{name}, ENGRAM_SEED={seed}: {q}");
        }
    }
}

/// Sent as it is dropped.
struct Told(Sender<()>);

impl Drop for Told {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

// ─── Two sessions ───────────────────────────────────────────────────────────

/// NEITHER GETS THE OTHER'S. Sessions that may see all, all but a label, and all but a property ask at
/// once, over the same columns, beside commits of what is hidden and of what is not: each gets what it
/// got in the quiet, the values of now in it.
#[test]
fn a_session_gets_nothing_of_anothers_columns() {
    const EACH: usize = 60;
    let _one = alone();
    for setting in settings() {
        let g = world();
        let name = set(&g, &setting);
        ask(&g, "UNWIND range(0, 1999) AS i CREATE (:Crate {k: i, v: 0, seal: -1})");
        ask(&g, "MATCH (c:Crate) WHERE c.k % 10 = 7 SET c:Vault");
        let hides = |labels: &[&str], props: &[&str]| {
            let names = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<BTreeSet<_>>();
            Some(Arc::new(AccessScope {
                labels: Visibility { only: None, hidden: names(labels) },
                types: Visibility::all(),
                denied_props: names(props),
            }))
        };
        let sessions = [("sees all", None), ("a hidden label", hides(&["Vault"], &[])), ("a denied property", hides(&[], &["seal"]))];
        const VALUES: &str = "MATCH (c:Crate) WHERE c.v >= 0 RETURN c.k AS k, c.v AS v";
        const SEALS: &str = "MATCH (c:Crate) WHERE c.k >= 0 RETURN c.k AS k, c.seal AS v";
        type Got = Result<Rows, String>;
        let one = |scope: &Option<Arc<AccessScope>>, q: &str| -> Got {
            with_access(scope.clone(), || answer(&g, q, &Params::new())).map_err(|e| format!("{e:?}"))
        };
        // In the quiet, first by whoever sees all, so that the columns are its.
        let quiet: Vec<[Got; 2]> = sessions.iter().map(|(_, scope)| [VALUES, SEALS].map(|q| one(scope, q))).collect();
        assert_eq!(quiet[0][0].as_ref().map(Vec::len), Ok(2_000), "the fixture: who sees all sees all");
        assert_eq!(quiet[1][0].as_ref().map(Vec::len), Ok(1_800), "the fixture: a hidden label is hidden");
        assert!(quiet[2][1].as_ref().map_or(true, |rows| rows.iter().all(|r| r[1] == Value::Null)), "the fixture: a denied property is denied");
        let (stop, begun, ended) = (AtomicBool::new(false), AtomicU64::new(0), AtomicU64::new(0));
        let (hidden, plain) = (node(&g, "Crate", 7), node(&g, "Crate", 8));
        let answers = std::thread::scope(|s| {
            let (g, stop, begun, ended, one, quiet) = (&g, &stop, &begun, &ended, &one, &quiet);
            let writer = s.spawn(move || {
                while !stop.load(SeqCst) {
                    let v = begun.fetch_add(1, SeqCst) as i64 + 1;
                    g.set_commit_window_hook_for_test(Some(Arc::new(|_: &Graph, _: u64| (0..500).for_each(|_| std::thread::yield_now()))));
                    g.begin_txn().expect("begin");
                    for id in [hidden, plain] {
                        g.set_prop(true, id, "v", &Value::Int(v)).expect("the write");
                    }
                    g.commit_txn().expect("the commit");
                    ended.store(v as u64, SeqCst);
                }
            });
            let (told, done) = channel();
            let mut readers = Vec::new();
            for (i, (who, scope)) in sessions.iter().enumerate() {
                let told = told.clone();
                readers.push(s.spawn(move || {
                    let _told = Told(told);
                    for turn in 0..EACH {
                        let least = ended.load(SeqCst) as i64;
                        let q = if turn % 3 == 2 { SEALS } else { VALUES };
                        let got = one(scope, q);
                        let most = begun.load(SeqCst) as i64;
                        let want = &quiet[i][usize::from(turn % 3 == 2)];
                        match (&got, want) {
                            (Err(a), Err(b)) => assert_eq!(a, b, "{who}: {q}"),
                            (Ok(rows), Ok(want)) => {
                                let ks = |rows: &Rows| rows.iter().map(|r| int(&r[0])).collect::<BTreeSet<_>>();
                                assert_eq!(ks(rows), ks(want), "{who} was given other nodes than its own: {q}");
                                assert_eq!(rows.len(), want.len(), "{who}: {q}");
                                for r in rows {
                                    let (k, v) = (int(&r[0]).expect("k"), int(&r[1]));
                                    if q == SEALS {
                                        let sealed = want[0][1] == Value::Null;
                                        assert_eq!(v, (!sealed).then_some(-1), "{who} was given another's `seal` of {k}: {q}");
                                    } else if k == 7 || k == 8 {
                                        let v = v.expect("a value");
                                        assert!((least..=most).contains(&v), "{who}: {k} holds {v}, asked after {least} and before {most}: {q}");
                                    } else {
                                        assert_eq!(v, Some(0), "{who}: {k}: {q}");
                                    }
                                }
                            }
                            _ => panic!("{who}: {:?} in the quiet and {:?} beside another session: {q}", want.is_ok(), got.is_ok()),
                        }
                    }
                }));
            }
            drop(told);
            for _ in 0..sessions.len() {
                within(&done, "a session's statement never answered beside the others'");
            }
            stop.store(true, SeqCst);
            for r in readers {
                r.join().unwrap_or_else(|p| std::panic::resume_unwind(p));
            }
            writer.join().expect("the writer");
            sessions.len() * EACH
        });
        println!("{name}: {answers} answers of three sessions beside {} commits", ended.load(SeqCst));
        assert!(ended.load(SeqCst) >= 3, "the premise: next to no commit landed");
    }
}
