//! What the wait for a publishing commit and the work done beside the column cache's lock promise,
//! seen from inside: a read that waits holds no lock of the cache and nothing a commit needs, half of a
//! server's workers at most wait, a stop ends the wait; and a column that is let go of, lined up and
//! folded at once is served as one committed state or not at all, with the cache's account what its
//! columns hold. The same promises, held to statements, are in
//! `tests/the_wait_and_the_lock_hold_what_they_promise.rs`.
//!
//! No sleep orders anything: a commit is held by its window's hook, who waits is read off a count of the
//! test's own, and a wait of the test ends with its watchdog, which names what hangs.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::waits::{self, Waits};
use crate::{FOLD_HOOK, FoldAt, Graph, PropColumn, RunError, run_query};

/// The switches of what is tested, as the other file has them.
/// A name and what turns it on or off.
type Switch = (&'static str, fn(&Graph, bool));
const SWITCHES: &[Switch] =
    &[("the work outside the lock", Graph::set_column_work_outside_lock), ("the wait by its price", Graph::set_wait_by_price)];

const WATCHDOG: Duration = Duration::from_secs(60);
const SEED: u64 = 0x3a17_2027;
const IN_VAIN: &str = "graph.a read of columns held waited for a commit in vain";

fn settings() -> Vec<Vec<bool>> {
    (0..1u32 << SWITCHES.len()).map(|off| (0..SWITCHES.len()).map(|i| off & (1 << i) == 0).collect()).collect()
}

fn set(g: &Graph, setting: &[bool]) -> String {
    let named = SWITCHES.iter().zip(setting).map(|((name, to), on)| {
        to(g, *on);
        format!("{name} {}", if *on { "on" } else { "off" })
    });
    let named: Vec<String> = named.collect();
    if named.is_empty() { "as it is".into() } else { named.join(", ") }
}

/// What comes on `from`; or what hangs, named past the runner's capture, and the program's end.
fn within<T>(from: &Receiver<T>, what: &str) -> T {
    from.recv_timeout(WATCHDOG).unwrap_or_else(|e| {
        let _ = writeln!(std::io::stderr(), "\nSTANDSTILL: {what} ({e})");
        std::process::exit(101)
    })
}

/// Turns given up until `is`, or what hangs named.
fn until(is: impl Fn() -> bool, what: &str) {
    let from = Instant::now();
    while !is() {
        if from.elapsed() > WATCHDOG {
            let _ = writeln!(std::io::stderr(), "\nSTANDSTILL: {what}");
            std::process::exit(101);
        }
        std::thread::yield_now();
    }
}

fn world() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    g.set_gathers_in_turn(true);
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
    g
}

fn ask(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_query(g, &engram_cypher::parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}")), BTreeMap::new()).map(|r| r.rows)
}

fn commit(g: &Graph, id: u64, p: &str, v: i64) {
    g.begin_txn().expect("begin");
    g.set_prop(true, id, p, &Value::Int(v)).expect("the write");
    g.commit_txn().expect("the commit");
}

/// The commit of `p = v` on `id`, its rows visible and its graph not told, while `beside` runs, which is
/// given what lets it go and what tells its end.
fn beside_a_commit<T>(g: &Graph, id: u64, v: i64, beside: impl FnOnce(Sender<()>, Receiver<()>) -> T) -> T {
    let ((there, came), (go, gone), (ended, end)) = (channel::<()>(), channel::<()>(), channel::<()>());
    let hold = (Mutex::new(there), Mutex::new(gone));
    g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
        let _ = hold.0.lock().expect("the sender").send(());
        let _ = hold.1.lock().expect("the receiver").recv_timeout(WATCHDOG);
    })));
    std::thread::scope(|s| {
        s.spawn(move || {
            commit(g, id, "p", v);
            let _ = ended.send(());
        });
        within(&came, "a commit never came to its window");
        beside(go, end)
    })
}

/// Enough nodes that a read waits as long as any does.
const MANY: i64 = 17_000;
const WHOLE: &str = "MATCH (c:Crate) WHERE c.p >= 0 AND c.q >= 0 RETURN max(c.p) AS most, count(c.q) AS n";

fn crates() -> (Graph, Arc<Vec<u64>>) {
    let g = world();
    ask(&g, &format!("UNWIND range(1, {MANY}) AS i CREATE (:Crate {{p: i, q: i}})")).expect("made");
    for _ in 0..3 {
        ask(&g, WHOLE).expect("its rows");
    }
    for p in ["p", "q"] {
        assert!(g.prop_column("Crate", p, false).is_some(), "the fixture: the column of {p} is kept");
    }
    let ids = g.members_ids(Some("Crate")).expect("members");
    (g, ids)
}

// ─── Who waits, and what it holds ───────────────────────────────────────────

/// FOUR WORKERS' STATEMENTS beside a commit held still: half of them wait at the most, the others read
/// their nodes and answer while it is held. And one that waits holds NOTHING: the cache's lock is had
/// while it waits, and another commit begins and ends.
#[test]
fn a_read_that_waits_holds_no_lock_and_half_the_workers_go_on() {
    for (n, setting) in settings().iter().enumerate() {
        // Counted by this test alone: a count is a thread's for good.
        let waits: &'static Waits = Box::leak(Box::new(Waits::new()));
        waits.serve(4);
        let (g, ids) = crates();
        let name = set(&g, setting);
        let g = &g;
        let (most, had, rows) = beside_a_commit(g, ids[20], 1_000_000, |go, end| {
            std::thread::scope(|s| {
                let (told, answers) = channel();
                for _ in 0..4 {
                    let told = told.clone();
                    s.spawn(move || {
                        waits::here_for_test(waits);
                        let _ = told.send(ask(g, WHOLE).expect("its rows"));
                    });
                }
                drop(told);
                // Another commit, of a node nobody holds, from its beginning to its end.
                let (done, other) = channel();
                let its = ids[30];
                let mut other_asked = false;
                let (mut most, mut had, mut rows) = (0, 0, Vec::new());
                let from = Instant::now();
                while rows.len() < 2 || (had == 0 && rows.len() < 4) {
                    let waiting = waits.now();
                    most = most.max(waiting);
                    if waiting > 0 {
                        // Had, and a read waited before it was asked for and after it was had.
                        drop(g.columns_lock());
                        had += usize::from(waits.now() > 0);
                        if !other_asked {
                            other_asked = true;
                            let done = done.clone();
                            s.spawn(move || {
                                commit(g, its, "q", 2);
                                let _ = done.send(());
                            });
                        }
                    }
                    rows.extend(answers.try_recv());
                    if from.elapsed() > WATCHDOG {
                        within::<()>(&channel().1, "two of four statements never answered beside a commit held still");
                    }
                    std::thread::yield_now();
                }
                if other_asked {
                    within(&other, "a commit waited for a read that waits, or for the lock it holds");
                }
                let _ = go.send(());
                within(&end, "the commit never ended once it was let go");
                while rows.len() < 4 {
                    rows.push(within(&answers, "a statement never answered once the commit had ended"));
                }
                (most, had, rows)
            })
        });
        assert!(most <= 2, "{name}: {most} of 4 workers waited at once");
        assert!(n > 0 || most > 0, "the premise: no read waited");
        assert!(most == 0 || had > 0, "{name}: the cache's lock was not to be had while a read waited");
        for r in &rows {
            assert_eq!(r[0][0], Value::Int(1_000_000), "{name}: an answer older than a commit that was visible");
        }
        assert_eq!(waits.now(), 0, "{name}: a place was not given back");
    }
}

/// STOPPED WHERE IT WAITS, seen to wait by its place: it ends there, its wait not run out, and gives its
/// place back, the commit held still.
#[test]
fn a_stop_ends_a_read_where_it_waits() {
    for (n, setting) in settings().iter().enumerate() {
        let waits: &'static Waits = Box::leak(Box::new(Waits::new()));
        let (g, ids) = crates();
        let name = set(&g, setting);
        let g = &g;
        beside_a_commit(g, ids[20], 1_000_000, |go, end| {
            let stop = Arc::new(AtomicBool::new(false));
            let (told, answers) = channel();
            std::thread::scope(|s| {
                let flag = Arc::clone(&stop);
                let asking = s.spawn(move || {
                    waits::here_for_test(waits);
                    let (got, t) = engram_observe::with_trace(|| crate::with_cancel(Some(flag), || ask(g, WHOLE)));
                    let _ = told.send((got, t.counters().get(IN_VAIN).copied().unwrap_or(0), Instant::now()));
                });
                until(|| waits.now() > 0 || asking.is_finished(), "a read neither waited nor ended beside a commit");
                let waited = waits.now() > 0;
                let from = Instant::now();
                stop.store(true, SeqCst);
                let (got, vain, at) = within(&answers, "a read that waits did not hear its stop");
                assert!(n > 0 || waited, "the premise: the read did not wait");
                if waited {
                    let took = at.saturating_duration_since(from);
                    assert!(matches!(got, Err(RunError::Cancelled)), "{name}: it answered past its stop");
                    assert_eq!(vain, 0, "{name}: its wait ran out past its stop, {took:?} after it");
                    assert!(took < Duration::from_secs(3), "{name}: it ended {took:?} after its stop");
                }
                assert_eq!(waits.now(), 0, "{name}: a place was not given back");
            });
            let _ = go.send(());
            within(&end, "the commit never ended once it was let go");
        });
    }
}

// ─── A column let go of, lined up and folded at once ────────────────────────

const WRITERS: u64 = 3;
/// A writer's nodes, its first the marker which says in each of its commits which one it is.
const ITS_OWN: usize = 1_500;
const CHANGED: usize = 40;
/// The commits the writers make for each column served, and as many before the first:
/// a state is kept of each, and more of them than are read prove no more.
const COMMITS_A_COLUMN: u64 = 4;

/// A writer's nodes, by id, and what each held after each of its commits: the `n`th gives `CHANGED` of
/// them, chosen by `n`, the value `n`, as text, and its marker with them.
struct Writer {
    ids: Vec<u64>,
    /// The commits that had begun, and that had ended.
    begun: AtomicU64,
    ended: AtomicU64,
    /// After commit `n`, for each node the commit that wrote it last.
    states: RwLock<Vec<Arc<Vec<u32>>>>,
}

/// A text long enough to lie on the heap, so that the account has something to lose.
fn text(n: u32) -> Value {
    Value::Str(format!("the value that commit {n} gave it"))
}

fn below(x: &mut u64, n: u64) -> u64 {
    *x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
    (*x >> 33) % n
}

/// `at(id)` as a column served has it, held to one committed state of each writer, begun before it was
/// asked for (`least`) or since. The commits it may have been beside.
fn of_one_state(writers: &[Writer], least: &[u64], at: impl Fn(u64) -> Option<Value>, said: &str) -> u64 {
    let mut beside = 0;
    for (w, least) in writers.iter().zip(least) {
        let states = w.states.read().unwrap_or_else(|e| e.into_inner()).clone();
        let marker = at(w.ids[0]).unwrap_or_else(|| panic!("{said}: a marker is missing"));
        let n = (0..states.len()).rev().find(|n| marker == text(*n as u32));
        let n = n.unwrap_or_else(|| panic!("{said}: the marker holds {marker:?}, which no commit gave it"));
        assert!(n as u64 >= *least, "{said}: a column of commit {n}, asked for after commit {least}");
        beside += states.len() as u64 - 1 - least;
        for (id, by) in w.ids.iter().zip(states[n].iter()) {
            assert_eq!(at(*id), Some(text(*by)), "{said}: node {id} beside a marker of commit {n}: two states in one column");
        }
    }
    beside
}

/// The cache's account: its sum its entries', and each entry's what its column, its copy and nothing else
/// hold. Asked in the quiet, the notes folded.
fn accounted(g: &Graph, said: &str) {
    let (sum, bytes, parts) = {
        let cache = g.columns_lock();
        let parts: Vec<_> = cache
            .entries
            .values()
            .map(|e| (e.bytes, e.heap, e.aligned_bytes, e.open_corrections, e.pending.len(), e.col.clone(), e.aligned.clone()))
            .collect();
        (cache.entries.values().map(|e| e.bytes).sum::<usize>(), cache.bytes, parts)
    };
    assert_eq!(sum, bytes, "{said}: the cache's account is not its columns'");
    for (bytes, heap, aligned_bytes, open, notes, col, aligned) in parts {
        let (charge, holds) = crate::prop_column_charge(&col);
        let copy = aligned.as_ref().map_or(0, crate::aligned_charge);
        assert_eq!((heap, aligned_bytes, open), (holds, copy, 0), "{said}: a column's parts are not what it holds");
        if notes == 0 {
            assert_eq!(bytes, charge + copy, "{said}: a column's charge is not what it holds");
        }
    }
}

/// THREE WRITERS, one that lines the column up to the label's members and to all but the last of them by
/// turns, so that each is made anew, one that reads and folds it, and one that has it let go of for room
/// and given room again. Every column served is ONE committed state of each writer, no older than as it was
/// asked for; and in the quiet the account is what the columns hold, and comes to nothing with them.
#[test]
fn a_column_let_go_of_lined_up_and_folded_at_once_is_of_one_state() {
    const SERVED: u64 = 400;
    for setting in settings() {
        let g = world();
        let name = set(&g, &setting);
        let mut writers = Vec::new();
        for _ in 0..WRITERS {
            let props = BTreeMap::from([("p".to_string(), text(0)), ("q".to_string(), Value::Int(1))]);
            let ids = (0..ITS_OWN).map(|_| g.create_node(&["Crate".to_string()], &props).expect("a node")).collect();
            writers.push(Writer {
                ids,
                begun: AtomicU64::new(0),
                ended: AtomicU64::new(0),
                states: RwLock::new(vec![Arc::new(vec![0; ITS_OWN])]),
            });
        }
        let members = g.members_ids(Some("Crate")).expect("members");
        let all_but_one = &members[..members.len() - 1];
        let read = "MATCH (c:Crate) RETURN count(c.p) AS n, max(c.q) AS m";
        ask(&g, read).expect("its rows");
        assert!(g.prop_column("Crate", "p", false).is_some(), "the fixture: the column is kept");
        let budget = g.prop_column_budget();
        let (stop, lined_up, folded, gone) = (AtomicBool::new(false), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
        let beside = AtomicU64::new(0);
        std::thread::scope(|s| {
            let (g, writers, members, stop) = (&g, &writers, &members, &stop);
            let (lined_up, folded, gone, beside, name) = (&lined_up, &folded, &gone, &beside, &name);
            /// Ends the others however this thread ends.
            struct Stops<'a>(&'a AtomicBool);
            impl Drop for Stops<'_> {
                fn drop(&mut self) {
                    if std::thread::panicking() {
                        self.0.store(true, SeqCst);
                    }
                }
            }
            for (i, w) in writers.iter().enumerate() {
                s.spawn(move || {
                    let _stops = Stops(stop);
                    let mut x = SEED ^ (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                    while !stop.load(SeqCst) {
                        let served = lined_up.load(SeqCst) + folded.load(SeqCst);
                        if w.begun.load(SeqCst) * WRITERS >= COMMITS_A_COLUMN * (served + 1) {
                            std::thread::yield_now();
                            continue;
                        }
                        let now = Arc::clone(w.states.read().expect("the states").last().expect("one"));
                        let n = w.begun.fetch_add(1, SeqCst) as u32 + 1;
                        let mut state = (*now).clone();
                        g.begin_txn().expect("begin");
                        for at in std::iter::once(0).chain((0..CHANGED).map(|_| below(&mut x, ITS_OWN as u64) as usize)) {
                            g.set_prop(true, w.ids[at], "p", &text(n)).expect("the write");
                            state[at] = n;
                        }
                        w.states.write().expect("the states").push(Arc::new(state));
                        g.commit_txn().expect("no other writer has these nodes");
                        w.ended.store(u64::from(n), SeqCst);
                    }
                });
            }
            let least = move || writers.iter().map(|w| w.ended.load(SeqCst)).collect::<Vec<u64>>();
            s.spawn(move || {
                let _stops = Stops(stop);
                let mut turn = 0u64;
                while !stop.load(SeqCst) {
                    turn += 1;
                    let to: &[u64] = if turn.is_multiple_of(2) { members } else { all_but_one };
                    let from = least();
                    if let Some(col) = g.prop_column_aligned("Crate", "p", to) {
                        assert_eq!(col.len(), to.len(), "{name}: a copy lined up to other members");
                        let at = |id: u64| match to.binary_search(&id) {
                            Ok(i) => Some(col[i].clone()),
                            // The last, in no copy made without it: held to what it is.
                            Err(_) => {
                                let w = writers.last().expect("a writer");
                                let marker = to.binary_search(&w.ids[0]).expect("the marker");
                                let states = w.states.read().unwrap_or_else(|e| e.into_inner()).clone();
                                let n = (0..states.len()).rev().find(|n| col[marker] == text(*n as u32)).expect("its commit");
                                Some(text(states[n][ITS_OWN - 1]))
                            }
                        };
                        beside.fetch_add(of_one_state(writers, &from, at, &format!("{name}, lined up")), SeqCst);
                        lined_up.fetch_add(1, SeqCst);
                    } else {
                        // Not held: read, and kept again.
                        ask(g, read).expect("its rows");
                    }
                }
            });
            s.spawn(move || {
                let _stops = Stops(stop);
                while !stop.load(SeqCst) {
                    let from = least();
                    let Some(PropColumn::Values(col)) = g.prop_column("Crate", "p", false) else {
                        ask(g, read).expect("its rows");
                        continue;
                    };
                    let at = |id: u64| col.binary_search_by_key(&id, |(id, _)| *id).ok().map(|i| col[i].1.clone());
                    beside.fetch_add(of_one_state(writers, &from, at, &format!("{name}, folded")), SeqCst);
                    folded.fetch_add(1, SeqCst);
                }
            });
            s.spawn(move || {
                let _stops = Stops(stop);
                let mut seen = 0;
                while !stop.load(SeqCst) {
                    // Every few it is served, by the others' counts and by no clock.
                    let now = lined_up.load(SeqCst) + folded.load(SeqCst);
                    if now >= seen + 5 {
                        seen = now;
                        g.set_prop_column_budget(1);
                        g.set_prop_column_budget(budget);
                        gone.fetch_add(1, SeqCst);
                    }
                    std::thread::yield_now();
                }
            });
            // A minute without one more of either is a standstill; the whole may take what it takes.
            for part in 1..=SERVED / 2 {
                until(
                    || stop.load(SeqCst) || (lined_up.load(SeqCst) >= part && folded.load(SeqCst) >= part),
                    "columns were served no more beside writers and a cache that lets go of them",
                );
            }
            stop.store(true, SeqCst);
        });
        let commits: u64 = writers.iter().map(|w| w.ended.load(SeqCst)).sum();
        assert!(
            commits >= 50 && gone.load(SeqCst) >= 10 && beside.load(SeqCst) > 0,
            "the premise: next to nothing happened at once: {name}: {lined_up:?} lined up, {folded:?} read, {gone:?} times let go of, {commits} commits, {beside:?} beside a read"
        );
        // The quiet: read, folded, lined up once more, and accounted for.
        ask(&g, read).expect("its rows");
        let col = g.prop_column("Crate", "p", false).expect("the column, in the quiet");
        let copy = g.prop_column_aligned("Crate", "p", &members).expect("lined up, in the quiet");
        for (id, v) in members.iter().zip(copy.iter()) {
            let Some(Value::Node { props, .. }) = g.node(*id).expect("read") else { panic!("{name}: {id} is gone") };
            assert_eq!(props.get("p"), Some(v), "{name}: {id} in the quiet");
        }
        accounted(&g, &name);
        // And all of it is given back with the columns: nobody holds them but this test.
        g.set_prop_column_budget(1);
        let cache = g.columns_lock();
        assert_eq!((cache.entries.len(), cache.bytes), (0, 0), "{name}: the account of a cache that holds nothing");
        drop(cache);
        let PropColumn::Values(col) = col else { panic!("values") };
        assert_eq!((Arc::strong_count(&col), Arc::strong_count(&copy)), (1, 1), "{name}: a column let go of is still held");
        g.set_prop_column_budget(budget);
    }
}

/// THE SAME, STEP BY STEP. A fold has taken its notes, or is about to merge into its copy with the lock
/// let go: the column is let go of there, read anew, lined up, and another commit lands. What the fold
/// brings back is not put over what was kept meanwhile, and what is served after holds both commits.
#[test]
fn a_fold_whose_column_went_puts_nothing_old_back() {
    for setting in settings() {
        for at in [FoldAt::Read, FoldAt::Merging { held: true }, FoldAt::Landed] {
            for again in [false, true] {
                let g = Arc::new(world());
                let name = set(&g, &setting);
                ask(&g, "UNWIND range(1, 3000) AS i CREATE (:Crate {p: 'the value of ' + toString(i), q: i})").expect("made");
                let read = "MATCH (c:Crate) RETURN count(c.p) AS n, max(c.q) AS m";
                ask(&g, read).expect("its rows");
                let ids = g.members_ids(Some("Crate")).expect("members");
                // Held by a statement, so that its fold copies it.
                let held = g.prop_column("Crate", "p", false).expect("the column is kept");
                let budget = g.prop_column_budget();
                let text = |s: &str| Value::Str(s.to_string());
                let write = |g: &Graph, id: u64, v: &str| {
                    g.begin_txn().expect("begin");
                    g.set_prop(true, id, "p", &Value::Str(v.to_string())).expect("the write");
                    g.commit_txn().expect("the commit");
                };
                write(&g, ids[7], "written before the fold, and long enough for the heap");
                let met = Arc::new(AtomicU64::new(0));
                std::thread::scope(|s| {
                    let (g, ids, met) = (&g, &ids, Arc::clone(&met));
                    let folds = s.spawn(move || {
                        let (ours, its) = (Arc::clone(g), Arc::clone(ids));
                        let counted = Arc::clone(&met);
                        FOLD_HOOK.with(|h| {
                            *h.borrow_mut() = Some(Box::new(move |_: &Graph, now: FoldAt| {
                                if std::mem::discriminant(&now) != std::mem::discriminant(&at) || counted.fetch_add(1, SeqCst) > 0 {
                                    return;
                                }
                                std::thread::scope(|s| {
                                    s.spawn(|| {
                                        ours.set_prop_column_budget(1);
                                        ours.set_prop_column_budget(budget);
                                        if again {
                                            // Kept anew, and lined up.
                                            ask(&ours, read).expect("its rows");
                                            drop(ours.prop_column_aligned("Crate", "p", &its));
                                        }
                                        write(&ours, its[9], "written within the fold, and long enough for the heap");
                                    });
                                });
                            }));
                        });
                        let got = g.prop_column("Crate", "p", false);
                        FOLD_HOOK.with(|h| *h.borrow_mut() = None);
                        got.is_some()
                    });
                    folds.join().expect("the fold");
                });
                let said = format!("{name}, let go of at {at:?}, {}", if again { "and kept anew" } else { "and not kept" });
                assert!(met.load(SeqCst) > 0, "the premise: no fold came to {at:?}");
                for turn in 0..2 {
                    ask(&g, read).expect("its rows");
                    let copy = g.prop_column_aligned("Crate", "p", &ids).unwrap_or_else(|| panic!("{said}: nothing lined up in the quiet"));
                    for (i, v) in [(7, "written before the fold, and long enough for the heap"), (9, "written within the fold, and long enough for the heap"), (0, "the value of 1")] {
                        assert_eq!(copy[i], text(v), "{said}: node {i}, look {turn}");
                    }
                }
                drop(held);
                accounted(&g, &said);
            }
        }
    }
}
