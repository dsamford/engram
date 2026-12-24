// Real threads and a real clock: how long one realm's maintenance waits for
// another's is what is measured.
#![allow(clippy::disallowed_methods)]
//! What a realm with many namespaces costs another realm's maintenance
//! (remediation plan V12, F139.a).
//!
//! The derived-structure refresh brings each graph's membership snapshots
//! current from their labels' change logs, so the next reader does not. A
//! catch-up its log covers re-reads no row and is not metered against the
//! pass's rows (`Graph::set_members_unmetered_catch_up` says why), so a realm
//! with k namespaces under a write burst has k graphs' catch-ups due. This
//! measures what that costs a realm of one namespace: the time from the
//! moment both realms' passes are due to the moment the one-namespace realm's
//! own refresh begins. Each realm's pass runs on a thread of the maintenance
//! pool, and while more than one realm is held its catch-ups are metered in
//! log entries, so realm 1's burst is caught up over several passes. A pass
//! that put catch-ups off asks for the realm's next at once, so those passes
//! follow one another rather than a tick apart.
//!
//! The server is a [`Host`] with the refresh on its tick alone, at the
//! default tick (`ServerConfig::maintenance_tick`, five seconds): the time
//! realm 1 takes to be caught up would hide a pass that waited for a tick
//! behind a short one. Each round holds the next passes at their start (a
//! refresh hook on every graph waits) until both realms' are held, writes the
//! burst while they are — `BURST` new `:L` members in each of realm 1's
//! namespaces, one in realm 2's — and lets them go. What each graph's pass
//! did and when is read from the same hook. Three arms, interleaved,
//! `ROUNDS` rounds each: realm 1 with `MANY` namespaces; the same with the
//! catch-up allowance off (`ServerConfig::catch_up_allowance`,
//! `--no-catch-up-allowance`, ledger L-1390), every catch-up in one pass as
//! before the allowance; and realm 1 with one namespace. The arms are told
//! apart by what the passes put off for the allowance
//! (`RefreshReport::members_deferred_by_allowance`), asserted both ways: the
//! many arm's passes put catch-ups off in every round, and the arm with the
//! allowance off put none off in any. Reported, each
//! as a median with its range: realm 2's wait in the rounds where realm 1's
//! refresh began first and in the others; how long realm 1's first pass
//! after the burst took, and its longest; how many passes realm 1 took to
//! catch every graph up; and the time from the passes being let go until the
//! last of realm 1's graphs was caught up.
//!
//! With two realms held, each realm's pass has a thread of the pool to
//! itself, so realm 2 never waits for realm 1's (the first measurement here
//! shows it: 0.0 ms in every round of every arm). What the allowance protects
//! is a realm queued for a thread, which takes more realms held than the pool
//! has threads. So a second measurement here holds as many other realms'
//! passes at their start for the whole run as leave the pool one thread (the
//! pool's threads less one, each a realm of one namespace whose pass never
//! ends while it is measured: the stand-in for realms whose passes are long),
//! and times realm 2's wait for that one thread while realm 1's burst is
//! caught up, with the allowance on and off. Arm identity both ways as above,
//! and the queue's: in every round where realm 1's pass took the thread
//! first, realm 2's began only once realm 1's first pass had ended, and
//! within a second of it, so it was queued behind that pass and not asked for
//! by a later wake.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, RefreshReport, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::Store;

/// Realm 1's namespaces in the many arm.
const MANY: u32 = 16;
/// New members of `:L` in each of realm 1's namespaces per round: under the
/// label log's cap (65,536), so each is a catch-up and never a rebuild.
const BURST: usize = 50_000;
/// Rounds per arm.
const ROUNDS: usize = 14;

// ─── Wire ───────────────────────────────────────────────────────────────────

const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// The tag of each message in one reply.
fn tags(bytes: &[u8]) -> Vec<u8> {
    let (mut out, mut payload, mut at) = (Vec::new(), Vec::new(), 0);
    while at + 2 <= bytes.len() {
        let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                match Decoder::new(&payload).decode() {
                    Ok(Pack::Struct { tag, .. }) => out.push(tag),
                    _ => panic!("an undecodable message"),
                }
                payload.clear();
            }
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

/// An in-process session bound to `(realm, ns)`: its HELLO names the
/// coordinate, which opens that graph (a database without security serves
/// any it is asked for).
fn session_on(host: &Host, realm: u32, ns: u32) -> Connection {
    let c = host.connect().expect("an in-process connection");
    c.send(DRIVER_HANDSHAKE.to_vec()).expect("handshake");
    assert_eq!(c.recv().expect("version").len(), 4, "the version");
    let mut replies = VecDeque::new();
    c.send(msg(
        HELLO,
        vec![map(&[
            ("user_agent", Value::Str("maintenance-measure/1".into())),
            ("realm", Value::Int(i64::from(realm))),
            ("namespace", Value::Int(i64::from(ns))),
        ])],
    ))
    .expect("hello");
    replies.extend(tags(&c.recv_timeout(Duration::from_secs(30)).expect("HELLO's reply")));
    assert_eq!(replies.pop_front(), Some(SUCCESS), "HELLO on ({realm}, {ns})");
    c.send(msg(LOGON, vec![map(&[("scheme", Value::Str("none".into()))])])).expect("logon");
    replies.extend(tags(&c.recv_timeout(Duration::from_secs(30)).expect("LOGON's reply")));
    assert_eq!(replies.pop_front(), Some(SUCCESS), "LOGON on ({realm}, {ns})");
    c
}

fn run(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).expect("parse"), BTreeMap::new()).expect("run");
}

// ─── The hook ───────────────────────────────────────────────────────────────

/// One graph's refresh: when it began (after any hold), and when it ended
/// with how many membership snapshots it caught up.
#[derive(Debug, Clone, Copy)]
struct Pass {
    at: (Realm, Namespace),
    began: Instant,
    ended: Option<(Instant, usize)>,
    /// Catch-ups the pass put off for its realm's allowance.
    deferred: usize,
}

/// What every graph's refresh hook writes to, and the hold it waits on.
#[derive(Default)]
struct Watch {
    state: Mutex<WatchState>,
    cv: Condvar,
}

#[derive(Default)]
struct WatchState {
    passes: Vec<Pass>,
    hold: bool,
    /// Passes of the measured realms held at their start.
    held: usize,
    /// Realms whose passes are held at their start for as long as they are
    /// listed, whatever `hold` says: each holds a thread of the pool.
    blockers: BTreeSet<Realm>,
    /// Passes of those realms held now.
    blockers_held: usize,
}

impl Watch {
    fn hook(self: &Arc<Self>) -> engram_graph::RefreshHook {
        let watch = Arc::clone(self);
        Arc::new(move |g: &Graph, report: Option<&RefreshReport>| {
            let mut st = watch.state.lock().unwrap_or_else(|e| e.into_inner());
            match report {
                None => {
                    let realm = g.coordinate().0;
                    let blocker = st.blockers.contains(&realm);
                    if blocker {
                        st.blockers_held += 1;
                    } else {
                        st.held += 1;
                    }
                    watch.cv.notify_all();
                    while st.blockers.contains(&realm) || (st.hold && !blocker) {
                        st = watch.cv.wait(st).unwrap_or_else(|e| e.into_inner());
                    }
                    if blocker {
                        st.blockers_held -= 1;
                        // A blocker's pass is no measured realm's.
                        return;
                    }
                    st.held -= 1;
                    st.passes.push(Pass { at: g.coordinate(), began: Instant::now(), ended: None, deferred: 0 });
                }
                Some(r) => {
                    let at = g.coordinate();
                    if let Some(p) = st.passes.iter_mut().rev().find(|p| p.at == at && p.ended.is_none()) {
                        p.ended = Some((Instant::now(), r.members_caught_up));
                        p.deferred = r.members_deferred_by_allowance;
                    }
                    watch.cv.notify_all();
                }
            }
        })
    }

    fn hold(&self, on: bool) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).hold = on;
        self.cv.notify_all();
    }

    /// Let the blockers' passes go, so the pool's threads can end.
    fn release_blockers(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).blockers.clear();
        self.cv.notify_all();
    }

    /// Wait until no measured pass is under way and none has ended for
    /// `quiet`: what a pass that left work asks for at once has run, so the
    /// next pass to begin is a wake's, which asks for every realm.
    fn quiet_for(&self, quiet: Duration, within: Duration) {
        let deadline = Instant::now() + within;
        loop {
            {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let running = st.passes.iter().any(|p| p.ended.is_none());
                let last = st.passes.iter().filter_map(|p| p.ended.map(|(t, _)| t)).max();
                if !running && last.is_none_or(|t| t.elapsed() >= quiet) {
                    return;
                }
            }
            assert!(Instant::now() < deadline, "the passes never went quiet");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Wait until `done` holds of the state, or panic after `within`.
    fn until(&self, within: Duration, what: &str, done: impl Fn(&WatchState) -> bool) {
        let deadline = Instant::now() + within;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while !done(&st) {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "timed out waiting for {what}");
            st = self.cv.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

// ─── The rig ────────────────────────────────────────────────────────────────

struct Rig {
    host: Host,
    watch: Arc<Watch>,
    realm1: Vec<Arc<Graph>>,
    realm2: Arc<Graph>,
    /// Realms whose passes hold a thread of the pool each for the whole run.
    blockers: u32,
    _sessions: Vec<Connection>,
}

impl Rig {
    /// The measured realms' passes held at once at a round's start: both,
    /// each on a thread of its own; or, with the pool's other threads held by
    /// blockers, the one that took the thread left, the other queued for it.
    fn holds(&self) -> usize {
        if self.blockers == 0 { 2 } else { 1 }
    }

    fn shutdown(self) {
        self.watch.release_blockers();
        let report = self.host.shutdown(Duration::from_secs(30));
        assert!(report.complete(), "the database closed: {report:?}");
    }
}

/// The threads the server's maintenance pool may start on this host, sized
/// as the server sizes it (`maintenance_pool_threads`: a quarter of the
/// CPUs, at least two and at most four). A pool of more would leave a
/// thread free beside the blockers, and the queue's identity, asserted in
/// every round, would fail.
fn pool_threads() -> usize {
    (engram_server::available_cpus() / 4).clamp(2, 4)
}

fn rig(namespaces: u32, allowance: bool) -> Rig {
    rig_with(namespaces, allowance, 0)
}

/// [`rig`], with `blockers` more realms of one namespace each (realms 3,
/// 4, ...) whose passes are held at their start until the rig shuts down.
fn rig_with(namespaces: u32, allowance: bool, blockers: u32) -> Rig {
    let watch = Arc::new(Watch::default());
    watch.state.lock().unwrap_or_else(|e| e.into_inner()).blockers = (0..blockers).map(|b| Realm(3 + b)).collect();
    let hook = watch.hook();
    let cfg = ServerConfig {
        workers: 2,
        derived_refresh: true,
        // The refresh on its tick alone, the default one: no worker's commit
        // count asks.
        refresh_after_writes: 0,
        catch_up_allowance: allowance,
        configure_graph: Some(Arc::new(move |g: &Graph| g.set_refresh_hook_for_test(Some(Arc::clone(&hook))))),
        ..ServerConfig::default()
    };
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("boot");
    let mut sessions = Vec::new();
    for ns in 1..=namespaces {
        sessions.push(session_on(&host, 1, ns));
    }
    sessions.push(session_on(&host, 2, 1));
    for b in 0..blockers {
        sessions.push(session_on(&host, 3 + b, 1));
    }
    let graphs = host.graphs();
    let find = |r: u32, n: u32| {
        graphs.iter().find(|g| g.coordinate() == (Realm(r), Namespace(n))).cloned().expect("the graph is held")
    };
    let realm1: Vec<Arc<Graph>> = (1..=namespaces).map(|ns| find(1, ns)).collect();
    let realm2 = find(2, 1);
    // A membership snapshot of `:L` on every graph, for the bursts to make
    // stale: the first read builds it, under the graph's own key view, as
    // once the server's boot completes its store refuses a read with none.
    for g in realm1.iter().chain(std::iter::once(&realm2)) {
        run(g, "UNWIND range(1, 100) AS i CREATE (:L {k: i})");
        let built = g.under_maintenance_view(|| g.members(Some("L")).expect("members").len());
        assert_eq!(built.expect("the graph's view"), 100);
    }
    // Every blocker holds its thread before anything is measured: the wakes
    // ask for them in turn, and none of their passes ends.
    watch.until(Duration::from_secs(120), "every blocker's pass held", |st| st.blockers_held == blockers as usize);
    Rig { host, watch, realm1, realm2, blockers, _sessions: sessions }
}

/// What one round cost.
struct Round {
    /// From the pass being let go to realm 2's refresh beginning.
    wait: Duration,
    /// Whether realm 1's refresh began before realm 2's.
    realm_1_first: bool,
    /// Realm 1's first pass after the burst, from its first graph's begin to
    /// its last graph's end.
    first_pass: Duration,
    /// The longest of realm 1's passes until it had caught every graph up.
    longest_pass: Duration,
    /// Passes realm 1 took to catch every one of its graphs up.
    passes: usize,
    /// From the pass being let go to the last of realm 1's graphs being
    /// caught up.
    caught_up: Duration,
    /// Catch-ups realm 1's passes put off for its allowance, until it had
    /// caught every graph up.
    deferred: usize,
    /// From the end of realm 1's first pass to the beginning of realm 2's:
    /// `None` where realm 2's began first.
    after_first_pass: Option<Duration>,
}

/// One round: the next pass held at its start, the burst written, the pass
/// let go, and what it cost realm 2.
fn round(rig: &Rig) -> Round {
    if rig.blockers > 0 {
        // The pass held below is a wake's, which asks for realm 2's too.
        rig.watch.quiet_for(Duration::from_millis(100), Duration::from_secs(60));
    }
    rig.watch.hold(true);
    // Both realms' passes, which the same wake asks for, each on a thread of
    // the pool; or, beside the blockers, the one on the thread left, the
    // other asked for in the same wake and queued for it.
    let holds = rig.holds();
    rig.watch.until(Duration::from_secs(30), "the realms' passes held", |st| st.held >= holds);
    if rig.blockers > 0 {
        // The wake asks for every realm in one loop: the other's ask, done.
        std::thread::sleep(Duration::from_millis(20));
    }
    for g in &rig.realm1 {
        run(g, &format!("UNWIND range(1, {BURST}) AS i CREATE (:L {{k: i}})"));
    }
    run(&rig.realm2, "CREATE (:L {k: 0})");
    let go = Instant::now();
    rig.watch.hold(false);
    let graphs: Vec<(Realm, Namespace)> =
        rig.realm1.iter().chain(std::iter::once(&rig.realm2)).map(|g| g.coordinate()).collect();
    let caught_up = |st: &WatchState, at: (Realm, Namespace)| {
        st.passes.iter().any(|p| p.at == at && p.began >= go && p.ended.is_some_and(|(_, n)| n > 0))
    };
    rig.watch.until(Duration::from_secs(120), "every graph caught up", |st| {
        graphs.iter().all(|at| caught_up(st, *at))
    });
    let st = rig.watch.state.lock().unwrap_or_else(|e| e.into_inner());
    let realm_2 = rig.realm2.coordinate();
    // When the last of realm 1's graphs was first caught up after the burst.
    let realm_1_caught_up = rig
        .realm1
        .iter()
        .map(|g| {
            st.passes
                .iter()
                .filter(|p| p.at == g.coordinate() && p.began >= go)
                .filter_map(|p| p.ended.filter(|(_, n)| *n > 0).map(|(t, _)| t))
                .min()
                .expect("caught up")
        })
        .max()
        .expect("realm 1's graphs")
        .duration_since(go);
    let r2 = *st
        .passes
        .iter()
        .find(|p| p.at == realm_2 && p.began >= go && p.ended.is_some_and(|(_, n)| n > 0))
        .expect("realm 2's pass");
    // Realm 1's refreshes since the hold was let go, up to the last that
    // caught a graph up. A pass refreshes each of the realm's graphs once, so
    // a graph seen again begins the next pass.
    let mut r1: Vec<Pass> =
        st.passes.iter().filter(|p| p.at.0 == Realm(1) && p.began >= go && p.ended.is_some()).copied().collect();
    r1.sort_by_key(|p| p.began);
    let last = r1.iter().rposition(|p| p.ended.is_some_and(|(_, n)| n > 0)).expect("realm 1 caught up");
    r1.truncate(last + 1);
    let mut passes: Vec<Vec<Pass>> = Vec::new();
    for p in r1 {
        match passes.last_mut() {
            Some(pass) if !pass.iter().any(|q| q.at == p.at) => pass.push(p),
            _ => passes.push(vec![p]),
        }
    }
    let span = |pass: &[Pass]| {
        let end = pass.iter().filter_map(|p| p.ended.map(|(t, _)| t)).max().expect("ended");
        end.duration_since(pass[0].began)
    };
    let deferred = passes.iter().flatten().map(|p| p.deferred).sum();
    let first_end = passes[0].iter().filter_map(|p| p.ended.map(|(t, _)| t)).max().expect("ended");
    let after_first_pass = (passes[0][0].began < r2.began).then(|| r2.began.saturating_duration_since(first_end));
    Round {
        deferred,
        after_first_pass,
        wait: r2.began.duration_since(go),
        realm_1_first: passes[0][0].began < r2.began,
        first_pass: span(&passes[0]),
        longest_pass: passes.iter().map(|p| span(p)).max().expect("a pass"),
        passes: passes.len(),
        caught_up: realm_1_caught_up,
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

/// Median and range, in milliseconds.
fn summary(mut v: Vec<Duration>) -> String {
    if v.is_empty() {
        return "no rounds".into();
    }
    v.sort();
    format!(
        "{:.1} ms ({:.1}-{:.1}, n={})",
        ms(v[v.len() / 2]),
        ms(v[0]),
        ms(v[v.len() - 1]),
        v.len()
    )
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_realm_of_many_namespaces_costs_another_realms_maintenance() {
    let tick = ServerConfig::default().maintenance_tick;
    let arms = [("many", MANY, true), ("many, allowance off", MANY, false), ("one", 1, true)];
    let rigs: Vec<Rig> = arms.iter().map(|(_, n, allowance)| rig(*n, *allowance)).collect();
    let mut rounds: Vec<Vec<Round>> = arms.iter().map(|_| Vec::new()).collect();
    for r in 0..ROUNDS {
        // The arms interleaved, their order alternating by round.
        let order: Vec<usize> = if r % 2 == 0 { (0..arms.len()).collect() } else { (0..arms.len()).rev().collect() };
        for a in order {
            rounds[a].push(round(&rigs[a]));
        }
    }
    // Arm identity, both ways: with the allowance on, realm 1's sixteen
    // namespaces' catch-ups are more than a pass takes, so its passes put
    // some off in every round; with it off, none in any.
    for ((name, n, allowance), rounds) in arms.iter().zip(&rounds) {
        let deferred: Vec<usize> = rounds.iter().map(|r| r.deferred).collect();
        if *n == MANY && *allowance {
            assert!(deferred.iter().all(|d| *d > 0), "the {name} arm's passes put nothing off in some round: {deferred:?}");
        }
        if !*allowance {
            assert!(deferred.iter().all(|d| *d == 0), "the {name} arm's passes put catch-ups off: {deferred:?}");
        }
    }
    for ((name, n, allowance), rounds) in arms.iter().zip(rounds) {
        let pick = |after: bool| rounds.iter().filter(|r| r.realm_1_first == after).map(|r| r.wait).collect();
        let mut passes: Vec<usize> = rounds.iter().map(|r| r.passes).collect();
        passes.sort();
        let mut deferred: Vec<usize> = rounds.iter().map(|r| r.deferred).collect();
        deferred.sort();
        println!(
            "[F139.a] realm 1 with {n} namespace(s) ({name}), {BURST} new members each a round; realm 2 with one, \
             one new member; a {tick:?} tick; the catch-up allowance {}:",
            if *allowance { "on" } else { "off" }
        );
        println!(
            "  catch-ups realm 1's passes put off: median {} ({}-{})",
            deferred[deferred.len() / 2],
            deferred[0],
            deferred[deferred.len() - 1]
        );
        println!("  realm 2's wait when realm 1 began first: {}", summary(pick(true)));
        println!("  realm 2's wait otherwise: {}", summary(pick(false)));
        println!("  realm 1's first pass: {}", summary(rounds.iter().map(|r| r.first_pass).collect()));
        println!("  realm 1's longest pass: {}", summary(rounds.iter().map(|r| r.longest_pass).collect()));
        println!(
            "  realm 1's passes to catch up: median {} ({}-{})",
            passes[passes.len() / 2],
            passes[0],
            passes[passes.len() - 1]
        );
        println!("  realm 1 caught up after: {}", summary(rounds.iter().map(|r| r.caught_up).collect()));
    }
    for rig in rigs {
        rig.shutdown();
    }
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_catch_up_allowance_saves_a_realm_queued_for_a_maintenance_thread() {
    let tick = ServerConfig::default().maintenance_tick;
    let threads = pool_threads();
    let blockers = (threads - 1) as u32;
    let arms = [("queued, allowance on", true), ("queued, allowance off", false)];
    let rigs: Vec<Rig> = arms.iter().map(|(_, allowance)| rig_with(MANY, *allowance, blockers)).collect();
    let mut rounds: Vec<Vec<Round>> = arms.iter().map(|_| Vec::new()).collect();
    for r in 0..ROUNDS {
        let order: Vec<usize> = if r % 2 == 0 { (0..arms.len()).collect() } else { (0..arms.len()).rev().collect() };
        for a in order {
            rounds[a].push(round(&rigs[a]));
        }
    }
    for ((name, allowance), rounds) in arms.iter().zip(&rounds) {
        // Arm identity, both ways, as in the measurement above.
        let deferred: Vec<usize> = rounds.iter().map(|r| r.deferred).collect();
        if *allowance {
            assert!(deferred.iter().all(|d| *d > 0), "the {name} arm's passes put nothing off in some round: {deferred:?}");
        } else {
            assert!(deferred.iter().all(|d| *d == 0), "the {name} arm's passes put catch-ups off: {deferred:?}");
        }
        // The queue's: realm 2's pass began only once realm 1's first had
        // ended, and on the thread it let go, not at a later wake.
        let first: Vec<&Round> = rounds.iter().filter(|r| r.realm_1_first).collect();
        assert!(!first.is_empty(), "the {name} arm: realm 1's pass never took the thread first, so nothing queued");
        for r in &first {
            let after = r.after_first_pass.expect("realm 2 began after realm 1");
            assert!(
                after < Duration::from_secs(1),
                "the {name} arm: realm 2's pass began {after:?} after realm 1's first pass ended: it was asked for by a \
                 later wake, not queued behind it"
            );
        }
    }
    for ((name, allowance), rounds) in arms.iter().zip(rounds) {
        let pick = |after: bool| rounds.iter().filter(|r| r.realm_1_first == after).map(|r| r.wait).collect();
        let mut passes: Vec<usize> = rounds.iter().map(|r| r.passes).collect();
        passes.sort();
        let mut deferred: Vec<usize> = rounds.iter().map(|r| r.deferred).collect();
        deferred.sort();
        println!(
            "[F139.a, L-1390] realm 1 with {MANY} namespaces ({name}), {BURST} new members each a round; realm 2 with \
             one, one new member; {blockers} more realm(s) holding {blockers} of the pool's {threads} threads; a \
             {tick:?} tick; the catch-up allowance {}:",
            if *allowance { "on" } else { "off" }
        );
        println!(
            "  catch-ups realm 1's passes put off: median {} ({}-{})",
            deferred[deferred.len() / 2],
            deferred[0],
            deferred[deferred.len() - 1]
        );
        println!("  realm 2's wait for the thread when realm 1 took it first: {}", summary(pick(true)));
        println!("  realm 2's wait otherwise: {}", summary(pick(false)));
        println!("  realm 1's first pass: {}", summary(rounds.iter().map(|r| r.first_pass).collect()));
        println!("  realm 1's longest pass: {}", summary(rounds.iter().map(|r| r.longest_pass).collect()));
        println!(
            "  realm 1's passes to catch up: median {} ({}-{})",
            passes[passes.len() / 2],
            passes[0],
            passes[passes.len() - 1]
        );
        println!("  realm 1 caught up after: {}", summary(rounds.iter().map(|r| r.caught_up).collect()));
    }
    for rig in rigs {
        rig.shutdown();
    }
}
