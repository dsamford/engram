#![allow(non_snake_case)]
// A real clock: that a refused statement does NOT wait is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A memory ceiling the process governs itself against, replacing a killer.
//!
//! The bench harness carried an EXTERNAL sampler that killed the server at a
//! threshold. That is not a memory policy, it is a crash with better manners:
//! at SF10 the `contention` profile took the process to 122 GiB, the sampler
//! killed it, and the eleven profiles queued behind it each recorded 0.00 ops/s
//! against millions of transport errors. One real finding became twelve blanks,
//! and the store was left holding a lock nobody owned.
//!
//! What replaces it has three properties, and each is tested here:
//!
//!   * the ceiling is CONFIGURABLE, defaulting to the container's own limit, so
//!     the process uses the machine it was given rather than a guessed share;
//!   * pressure REFUSES new statements at once, with how long to wait before
//!     retrying (remediation plan H11). It used to queue them, each sleeping on
//!     its worker for up to thirty seconds, and the worker is every session's
//!     pinned to it, not the statement's: one tenant under pressure stalled
//!     every other tenant on that worker. A transient refusal with
//!     `retry_after_ms` costs the refused client a round trip, and a driver
//!     waits out the retry on its own thread. (The file keeps the name it had
//!     when pressure queued.)
//!   * the refusal says nothing of the process: its resident set and ceiling
//!     are every tenant's, and go to the operator's log.
//!
//! These drive `run_stmt`, NOT `run_query`. That is the entry the Bolt server
//! calls (`engram-bolt/src/server.rs:520`, `:528`) and the one that carries the
//! in-flight accounting the row budget divides by, so it is where admission
//! belongs. Written first against `run_query`, these tests passed the gate
//! without ever reaching it — a governor tested below the layer it governs.

use std::sync::atomic::Ordering::Relaxed;

use engram_server::{memory_governor_step, resolve_memory_max};

const GIB: u64 = 1024 * 1024 * 1024;

/// The admission tests drive PROCESS-WIDE atomics, and cargo runs the tests in
/// one binary in parallel. Without this they raced: one test's release of
/// `MEMORY_CEILING_REACHED` admitted another test's statement, so a case that
/// expected a refusal was handed a result. The pure hysteresis tests above take
/// no lock because they touch no shared state.
static GOVERNOR: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Hold the governor, and leave the globals as they were found whatever the
/// test does — a panicking test must not strand every later one behind a
/// ceiling that is never released.
fn governed<T>(f: impl FnOnce() -> T) -> T {
    use engram_graph::interp::{MEMORY_CEILING_REACHED, MEMORY_NARROWED, MEMORY_RETRY_AFTER_MS};
    let _g = GOVERNOR.lock().unwrap_or_else(|e| e.into_inner());
    let out = f();
    MEMORY_CEILING_REACHED.store(false, Relaxed);
    MEMORY_NARROWED.store(false, Relaxed);
    MEMORY_RETRY_AFTER_MS.store(engram_server::memory_retry_after_ms(), Relaxed);
    out
}

// ── The ceiling ─────────────────────────────────────────────────────────────

#[test]
fn nothing_named_uses_the_containers_own_limit() {
    let (ceiling, why) = resolve_memory_max(None);
    let c = ceiling.expect("a default ceiling must exist, not be unlimited");
    assert!(
        c > 0,
        "a zero ceiling would refuse every statement for ever: {why}"
    );
    assert!(
        why.contains("MiB"),
        "the announcement must name the number installed, so a refusal hours \
         later is traceable to this line: {why}"
    );
}

#[test]
fn an_explicit_ceiling_is_taken_as_given() {
    let (ceiling, why) = resolve_memory_max(Some(4096));
    assert_eq!(
        ceiling,
        Some(4 * GIB),
        "an explicit ceiling is the operator's decision, not a suggestion: {why}"
    );
}

#[test]
fn zero_means_unlimited_and_says_so() {
    // A real choice on a dedicated box: the operator would rather have the OOM
    // killer than a refusal. It must be reachable, and it must be loud.
    let (ceiling, why) = resolve_memory_max(Some(0));
    assert_eq!(ceiling, None, "0 disables the ceiling: {why}");
    assert!(
        why.contains("unlimited"),
        "disabling the only memory guard must announce itself: {why}"
    );
}

// ── The hysteresis ──────────────────────────────────────────────────────────
//
// On the governor's own state (ledger L-2013): `memory_governor_step` is the
// two-mark rule alone, which the governor no longer runs, and these tests
// guarded that rule while the governor stepped `GovernorState`.

/// A governor refusing at `rss` of `ceiling`, as its first sample past the
/// high-water mark leaves it.
fn refusing_at(rss: u64, ceiling: u64) -> engram_server::GovernorState {
    let mut s = engram_server::GovernorState::default();
    assert_eq!(s.step(rss, ceiling), engram_server::Admission::Refusing, "the fixture");
    s
}

#[test]
fn above_the_high_water_mark_the_governor_engages() {
    let mut s = engram_server::GovernorState::default();
    assert_eq!(
        s.step(95 * GIB, 100 * GIB),
        engram_server::Admission::Refusing,
        "95% of the ceiling must engage the governor"
    );
}

#[test]
fn below_the_low_water_mark_it_releases() {
    let mut s = refusing_at(95 * GIB, 100 * GIB);
    assert_eq!(
        s.step(50 * GIB, 100 * GIB),
        engram_server::Admission::Open,
        "50% of the ceiling must release it, even from a pressured state"
    );
}

#[test]
fn between_the_marks_the_state_is_held() {
    // THE POINT OF TWO MARKS. With a single threshold, RSS sitting near it
    // flips the flag on every sample and statements are admitted on one and
    // refused on the next — neither backpressure nor throughput.
    let mut pressed = refusing_at(95 * GIB, 100 * GIB);
    assert_eq!(
        pressed.step(85 * GIB, 100 * GIB),
        engram_server::Admission::Refusing,
        "85% while already pressured must STAY pressured"
    );
    let mut calm = engram_server::GovernorState::default();
    assert_eq!(
        calm.step(85 * GIB, 100 * GIB),
        engram_server::Admission::Open,
        "the same 85% while not pressured must stay unpressured"
    );
}

#[test]
fn a_zero_ceiling_never_engages() {
    // Guards the division. A zero ceiling reaching the percentage arithmetic
    // would divide by zero; reaching the governor at all would refuse every
    // statement forever.
    let mut s = engram_server::GovernorState::default();
    assert_eq!(
        s.step(100 * GIB, 0),
        engram_server::Admission::Open,
        "an unlimited ceiling must never report pressure"
    );
}

/// The two-mark rule `memory_governor_step` is moves as the governor's own
/// state does for its opening and its refusal, at whole percents: what its
/// documentation says of it.
#[test]
fn the_two_mark_rule_moves_as_the_governor_does_at_whole_percents() {
    for pct in [50, 79, 80, 81, 85, 89, 90, 95] {
        let mut calm = engram_server::GovernorState::default();
        assert_eq!(
            memory_governor_step(pct * GIB, 100 * GIB, false),
            calm.step(pct * GIB, 100 * GIB) == engram_server::Admission::Refusing,
            "at {pct}% from calm"
        );
        let mut pressed = refusing_at(95 * GIB, 100 * GIB);
        assert_eq!(
            memory_governor_step(pct * GIB, 100 * GIB, true),
            pressed.step(pct * GIB, 100 * GIB) != engram_server::Admission::Open,
            "at {pct}% from refusing"
        );
    }
}

// ── Never refusing for ever (ledger L-1976) ─────────────────────────────────
//
// Past the high-water mark the governor refused every statement until memory
// fell under the low-water mark; memory that settled between the two marks
// meant refusing for as long as the process ran. On the benchmark machine one
// transient past the high-water mark left an idle server refusing everything
// at 19,945 of 21,800 MiB. The governor's state counts SAMPLES, not time: a
// refusal that has seen memory fall by less than 1% of the ceiling over its
// last thirty samples (three seconds) narrows admission to one statement per
// realm at a time, at any level; a narrowed governor refuses again only on a
// rise past the high-water mark of 2% of the ceiling over the lowest it has
// seen since narrowing, and opens at the low-water mark.

use engram_server::{Admission, GovernorState, plan_takes};

/// The governor's state once it has taken each of `samples`, as percentages
/// of a ceiling of 10,000.
fn sampled(state: &mut GovernorState, samples: impl IntoIterator<Item = u64>) -> Vec<Admission> {
    samples.into_iter().map(|pct_x100| state.step(pct_x100, 10_000)).collect()
}

/// THREE SECONDS OF REFUSALS WITH NOTHING FALLING NARROW ADMISSION. Past the
/// high-water mark once, then flat at 85%: under the two-mark rule it refused
/// for ever. The window is thirty samples spent refusing, the first of them
/// the one that crossed: the twenty-ninth flat sample still refuses, and by
/// the thirty-first it has narrowed.
#[test]
fn a_refusal_with_memory_flat_for_three_seconds_narrows() {
    let mut s = GovernorState::default();
    assert_eq!(s.step(9_500, 10_000), Admission::Refusing, "95% of the ceiling refuses");
    let flat = sampled(&mut s, std::iter::repeat_n(8_500, 29));
    assert!(
        flat.iter().all(|a| *a == Admission::Refusing),
        "narrowed before three seconds of refusals: {flat:?}"
    );
    let then = sampled(&mut s, [8_500, 8_500]);
    assert!(
        then.contains(&Admission::Narrowed),
        "thirty-one samples flat at 85% after 95% still refuse every statement: {then:?}"
    );
    assert_eq!(s.admission(), Admission::Narrowed);
    // Flat ABOVE the high-water mark narrows too: memory that does not fall
    // is not brought down by refusing.
    let mut high = GovernorState::default();
    let at95 = sampled(&mut high, std::iter::repeat_n(9_500, 31));
    assert_eq!(at95.last(), Some(&Admission::Narrowed), "flat at 95% refused for ever: {at95:?}");
}

/// MEMORY FALLING KEEPS THE REFUSAL. Falling by 0.05% of the ceiling a
/// sample, 1.5% each three seconds, is draining: the governor keeps refusing,
/// as it always did, until the low-water mark, and then admits everything.
#[test]
fn a_refusal_while_memory_falls_is_kept_until_the_low_water_mark() {
    let mut s = GovernorState::default();
    let falling: Vec<u64> = (0..=300).map(|i| 9_500 - 5 * i).collect();
    let seen = sampled(&mut s, falling.iter().copied());
    for (sample, admission) in falling.iter().zip(&seen) {
        if *sample > 8_000 {
            assert_eq!(*admission, Admission::Refusing, "at {sample} of 10,000, falling, it did not refuse");
        } else {
            assert_eq!(*admission, Admission::Open, "at {sample} of 10,000, the low-water mark, it did not open");
        }
    }
    assert_eq!(s.admission(), Admission::Open);
}

/// NARROWED REFUSES AGAIN ONLY ON A RISE. Narrowed flat at 95%, a sample of
/// 96% is a rise of 1% and stays narrowed; 97% is a rise of 2% past the high-
/// water mark, and refuses. Narrowed at 85%, 89% stays narrowed and 91%
/// refuses; and the low-water mark opens, from either.
#[test]
fn narrowed_returns_to_refusing_only_on_a_rise_of_two_percent_past_the_high_water_mark() {
    let mut high = GovernorState::default();
    let _ = sampled(&mut high, std::iter::repeat_n(9_500, 31));
    assert_eq!(high.admission(), Admission::Narrowed, "the fixture: narrowed at 95%");
    assert_eq!(high.step(9_600, 10_000), Admission::Narrowed, "a rise of 1% refused again");
    assert_eq!(high.step(9_700, 10_000), Admission::Refusing, "a rise of 2% past the high-water mark did not refuse");
    // The window restarts: flat again, it narrows again, after three seconds.
    let again = sampled(&mut high, std::iter::repeat_n(9_700, 30));
    assert_eq!(again.last(), Some(&Admission::Narrowed), "a second refusal with nothing falling is for ever: {again:?}");
    assert_eq!(high.step(8_000, 10_000), Admission::Open, "the low-water mark does not open a narrowed governor");

    let mut low = GovernorState::default();
    let _ = sampled(&mut low, [9_500]);
    let _ = sampled(&mut low, std::iter::repeat_n(8_500, 30));
    assert_eq!(low.admission(), Admission::Narrowed, "the fixture: narrowed at 85%");
    assert_eq!(low.step(8_900, 10_000), Admission::Narrowed, "under the high-water mark it refused again");
    assert_eq!(low.step(9_100, 10_000), Admission::Refusing, "past the high-water mark and 6% up it did not refuse");
}

/// NARROWED, A REALM HAS ONE STATEMENT AT A TIME. With a statement of realm 1
/// in flight, the next of realm 1 is refused with the ceiling's transient
/// refusal and its retry time, and one of realm 2 is admitted; once realm 1's
/// statement ends, realm 1's next is admitted.
#[test]
fn narrowed_admits_one_statement_per_realm_and_refuses_a_second() {
    governed(|| {
        use engram_cypher::parse_any;
        use engram_graph::interp::{MEMORY_NARROWED, MEMORY_NARROWED_REFUSALS, MEMORY_RETRY_AFTER_MS, realm_statements};
        use engram_graph::{Graph, RunError, run_stmt};
        use engram_key::{Namespace, Realm};
        use engram_store::Store;
        use std::collections::BTreeMap;

        let store = Store::new();
        let one = Graph::new(store.clone(), Realm(1), Namespace(1));
        let two = Graph::new(store.clone(), Realm(2), Namespace(1));
        let q = parse_any("RETURN 1 AS n").expect("parse");
        MEMORY_RETRY_AFTER_MS.store(400, Relaxed);
        MEMORY_NARROWED.store(true, Relaxed);
        // As if a statement of realm 1 were running.
        let in_flight = realm_statements(store.instance(), Realm(1));
        in_flight.fetch_add(1, Relaxed);
        let refusals = MEMORY_NARROWED_REFUSALS.load(Relaxed);
        let second = run_stmt(&one, &q, BTreeMap::new());
        let other_realm = run_stmt(&two, &q, BTreeMap::new());
        in_flight.fetch_sub(1, Relaxed);
        let alone = run_stmt(&one, &q, BTreeMap::new());
        MEMORY_NARROWED.store(false, Relaxed);
        match second {
            Err(RunError::MemoryPressure { retry_after_ms }) => {
                assert_eq!(retry_after_ms, 400, "the refusal says when to come back")
            }
            other => panic!("a second statement of a realm was admitted while admission was narrowed: {other:?}"),
        }
        assert!(MEMORY_NARROWED_REFUSALS.load(Relaxed) > refusals, "the narrowed refusal is counted");
        assert!(other_realm.is_ok(), "another realm's statement was refused: {:?}", other_realm.err());
        assert!(alone.is_ok(), "a realm's only statement was refused while narrowed: {:?}", alone.err());
        assert_eq!(in_flight.load(Relaxed), 0, "an admitted statement is no longer counted once it ends");
    });
}

/// THE RECLAIM'S SPLIT IS FAIR AT TEN THOUSAND REALMS (owner item 48). What a
/// rung takes is taken from the realms holding most first: no realm gives up
/// anything while another holds more than it will after the step. Every
/// realm that gives up something ends level with the others that do, within
/// a byte; every realm that gives up nothing holds no more than that level;
/// what is taken is what was asked, or everything when that is less.
#[test]
fn plan_takes_from_the_realms_holding_most_first_at_ten_thousand_realms() {
    use engram_key::Realm;
    // Deterministic holdings: a few large tenants among many small ones.
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let held: Vec<(Realm, u64)> = (0..10_000u32)
        .map(|i| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let bytes = if i % 1000 == 7 { (x % 4_000) << 20 } else { (x % 64) << 20 };
            (Realm(i + 1), bytes)
        })
        .collect();
    let total: u64 = held.iter().map(|(_, b)| b).sum();
    for need in [1u64, 1 << 20, 3_000 << 20, total / 2, total - 1, total, total + 1] {
        let started = std::time::Instant::now();
        let takes = plan_takes(&held, need);
        let took = started.elapsed();
        assert_eq!(takes.len(), held.len());
        assert!(took < std::time::Duration::from_secs(1), "a plan over 10,000 realms took {took:?}");
        let taken: u64 = takes.iter().sum();
        assert_eq!(taken, need.min(total), "asked {need} of {total}, the plan takes {taken}");
        let after: Vec<u64> = held.iter().zip(&takes).map(|((_, h), t)| h - t).collect();
        assert!(held.iter().zip(&takes).all(|((_, h), t)| t <= h), "a realm gives up more than it holds");
        let Some(level) = held.iter().zip(&takes).zip(&after).filter(|((_, t), _)| **t > 0).map(|(_, a)| *a).min()
        else {
            continue;
        };
        for (((realm, h), t), a) in held.iter().zip(&takes).zip(&after) {
            if *t > 0 {
                assert!(*a <= level + 1, "{realm:?} gave up {t} and still holds {a}, above the level {level}");
            } else {
                assert!(*h <= level + 1, "{realm:?} holds {h}, above the level {level}, and gave up nothing");
            }
        }
    }
}

// ── Refused, never parked (remediation plan H11) ────────────────────────────

/// Under pressure a statement is refused AT ONCE, with how long to wait, and
/// the worker that would have slept goes on serving everyone else. Before the
/// refusal the server's statement waited up to 30 s here, polling.
#[test]
fn memory_pressure_refuses_rather_than_sleeping() {
    governed(|| {
        use engram_graph::interp::{MEMORY_CEILING_REACHED, MEMORY_REFUSALS, MEMORY_RETRY_AFTER_MS};
        use engram_graph::{Graph, RunError, run_stmt};
        use std::collections::BTreeMap;
        use engram_cypher::parse_any;
        use engram_key::{Namespace, Realm};
        use engram_store::Store;

        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let q = parse_any("RETURN 1 AS n").expect("parse");
        MEMORY_RETRY_AFTER_MS.store(250, Relaxed);
        MEMORY_CEILING_REACHED.store(true, Relaxed);
        let before = MEMORY_REFUSALS.load(Relaxed);
        let t = std::time::Instant::now();
        let r = run_stmt(&g, &q, BTreeMap::new());
        let took = t.elapsed();
        MEMORY_CEILING_REACHED.store(false, Relaxed);

        assert!(
            took < std::time::Duration::from_millis(100),
            "the statement slept {took:?} on its worker instead of being refused"
        );
        match r {
            Err(RunError::MemoryPressure { retry_after_ms }) => assert_eq!(
                retry_after_ms, 250,
                "a refusal must say when to come back: the retry time the server set"
            ),
            other => panic!("pressure must refuse with a retry time, got {other:?}"),
        }
        assert!(MEMORY_REFUSALS.load(Relaxed) > before, "the refusal counter must move");
    });
}

/// Over the wire the refusal is a TRANSIENT error, so a driver retries it,
/// and it carries `retry_after_ms`, so the driver knows when. It was a
/// `SemanticError` — a client error, which a driver does not retry — after
/// the statement had already slept on its worker.
#[test]
fn a_memory_refusal_tells_the_client_when_to_retry() {
    governed(|| {
        use engram_graph::interp::{MEMORY_CEILING_REACHED, MEMORY_RETRY_AFTER_MS};
        use engram_key::{Namespace, Realm};
        use engram_server::config::SecurityConfig;
        use engram_server::{ServerConfig, run_server_with_config};
        use engram_store::Store;

        // Authentication off and the harness's TLS, as a deployment's server
        // is configured.
        let sec = SecurityConfig::parse(&engram_test_tls::pki().unauthenticated_config())
            .expect("the test configuration parses");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        std::thread::spawn(move || {
            let _ = run_server_with_config(
                listener,
                || (Store::new(), Realm(1), Namespace(1)),
                ServerConfig {
                    workers: 1,
                    security: Some(std::sync::Arc::new(sec)),
                    ..ServerConfig::default()
                },
            );
        });
        let mut c = engram_test_tls::connect(addr).expect("connect");
        MEMORY_RETRY_AFTER_MS.store(750, Relaxed);
        MEMORY_CEILING_REACHED.store(true, Relaxed);
        let t = std::time::Instant::now();
        let refused = c.query("RETURN 1 AS n");
        let took = t.elapsed();
        MEMORY_CEILING_REACHED.store(false, Relaxed);

        let told = refused.expect_err("under pressure the statement is refused").to_string();
        assert!(
            told.contains("Neo.TransientError.General.MemoryPoolOutOfMemoryError"),
            "a refusal a driver retries: {told}"
        );
        assert!(told.contains("\"retry_after_ms\": Int(750)"), "and says when: {told}");
        assert!(took < std::time::Duration::from_secs(2), "refused at once, not after {took:?}");
        // The worker it would have slept on answers the retry.
        assert_eq!(c.query("RETURN 1 AS n").expect("admitted once pressure clears").len(), 1);
    });
}

/// Once the governor releases the ceiling, the statement it refused is
/// admitted when its client retries: a refusal is the pressure's, never the
/// statement's.
#[test]
fn a_statement_retried_after_the_pressure_clears_is_admitted() {
    governed(|| {
        use engram_graph::interp::MEMORY_CEILING_REACHED;
        use engram_graph::{Graph, RunError, run_stmt};
        use std::collections::BTreeMap;
        use engram_cypher::parse_any;
        use engram_key::{Namespace, Realm};
        use engram_store::Store;

        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let q = parse_any("RETURN 1 AS n").expect("parse");
        MEMORY_CEILING_REACHED.store(true, Relaxed);
        let refused = run_stmt(&g, &q, BTreeMap::new());
        MEMORY_CEILING_REACHED.store(false, Relaxed);
        let retried = run_stmt(&g, &q, BTreeMap::new());
        assert!(
            matches!(refused, Err(RunError::MemoryPressure { .. })),
            "under pressure it is refused: {refused:?}"
        );
        assert!(retried.is_ok(), "and once the pressure clears it is admitted: {:?}", retried.err());
    });
}

#[test]
fn an_unpressured_server_never_touches_the_gate() {
    governed(|| {
        // The common case must cost nothing: no sleep, no atomic contention beyond
        // one relaxed load. A regression here would tax every statement on every
        // server, including those with no ceiling configured at all.
        use engram_graph::interp::MEMORY_CEILING_REACHED;
        use std::collections::BTreeMap;
        use engram_cypher::parse_any;
        use engram_graph::{Graph, run_stmt};
        use engram_key::{Namespace, Realm};
        use engram_store::Store;

        MEMORY_CEILING_REACHED.store(false, Relaxed);
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let q = parse_any("RETURN 1 AS n").expect("parse");
        let t = std::time::Instant::now();
        for _ in 0..200 {
            run_stmt(&g, &q, BTreeMap::new()).expect("answer");
        }
        let took = t.elapsed();
        assert!(
            took < std::time::Duration::from_secs(2),
            "200 trivial statements took {took:?}; the admission gate must be free \
             when there is no pressure"
        );
    });
}

// ── A real ceiling, in the binary (ledger L-1462) ───────────────────────────

/// The platforms the server is built and tested on, each of which has a
/// reader of the memory it holds against the process.
const READ_HERE: bool = cfg!(any(target_os = "linux", windows, target_os = "macos"));

/// The server binary, run until this is dropped.
struct Binary(std::process::Child);

impl Drop for Binary {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// THE CEILING THE BINARY IS GIVEN IS ONE IT ENFORCES. Booted with
/// `--memory-max-mb 1`, under what any process holds, the governor's first
/// sample is past the high-water mark, so the server refuses a statement
/// with a retry time and says in its log that the ceiling is reached. This
/// is the case that caught the governor as a silent no-op on Windows, where
/// it once read no memory at all: the boot echoed the ceiling and not one
/// statement was refused. Linux, Windows and macOS each have a reader, so
/// there it must refuse. Elsewhere the test follows the capability, not the
/// platform's name: where the process can read its memory anyway (any
/// platform with `/proc/self/statm`) it must refuse too, and only where it
/// cannot must the boot say instead that the ceiling is not enforced, the
/// weakened default the production profile refuses.
#[test]
fn a_ceiling_the_binary_is_given_refuses_a_statement_where_the_platform_has_a_reader() {
    use std::io::BufRead;
    use std::time::{Duration, Instant};

    let enforceable = engram_server::memory_ceiling_enforceable();
    assert!(
        !READ_HERE || enforceable,
        "Linux, Windows and macOS each have a reader of the memory the platform holds against the process, \
         and here it read nothing"
    );
    let config = std::env::temp_dir().join(format!("engram-a-real-ceiling-{}.toml", std::process::id()));
    std::fs::write(&config, engram_test_tls::pki().unauthenticated_config()).expect("write the configuration");
    let mut server = Binary(
        std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .args(["127.0.0.1:0", "--memory-max-mb", "1", "--config"])
            .arg(&config)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("run the server"),
    );
    let (tx, lines) = std::sync::mpsc::channel::<String>();
    let err = server.0.stderr.take().expect("stderr");
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(err).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut said: Vec<String> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    let addr: std::net::SocketAddr = loop {
        match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(l) => {
                let at = l.contains("listening on").then(|| l.rsplit("://").next().and_then(|a| a.trim().parse().ok()));
                said.push(l);
                if let Some(Some(addr)) = at {
                    break addr;
                }
            }
            Err(_) => panic!("the server never listened:\n{}", said.join("\n")),
        }
    };
    let _ = std::fs::remove_file(&config);

    if !enforceable {
        assert!(
            said.iter().any(|l| l.contains("WEAKENED DEFAULT: memory ceiling: not enforced")),
            "a platform with no reader enforces no ceiling, and the boot did not say so:\n{}",
            said.join("\n")
        );
        return;
    }
    let mut c = engram_test_tls::connect(addr).expect("connect");
    // The governor samples before the listener is bound and every 100 ms
    // after it: two seconds is twenty samples.
    let tried = Instant::now();
    let refused = loop {
        match c.query("RETURN 1 AS n") {
            Err(e) => break e.to_string(),
            Ok(_) if tried.elapsed() < Duration::from_secs(2) => std::thread::sleep(Duration::from_millis(50)),
            Ok(_) => {
                while let Ok(l) = lines.recv_timeout(Duration::from_millis(200)) {
                    said.push(l);
                }
                panic!(
                    "a ceiling of 1 MiB admitted every statement for two seconds: the governor enforces nothing \
                     here, though this platform has a reader. The server said:\n{}",
                    said.join("\n")
                );
            }
        }
    };
    assert!(
        refused.contains("Neo.TransientError.General.MemoryPoolOutOfMemoryError")
            && refused.contains("\"retry_after_ms\": Int(1000)"),
        "the statement was refused, and not by the memory ceiling with its retry time: {refused}"
    );
    drop(server);
    while let Ok(l) = lines.recv_timeout(Duration::from_millis(500)) {
        said.push(l);
    }
    assert!(
        said.iter().any(|l| l.contains("memory ceiling reached at")),
        "the operator's log does not say the ceiling was reached:\n{}",
        said.join("\n")
    );
    assert!(
        !said.iter().any(|l| l.contains("memory ceiling: not enforced")),
        "the boot says a ceiling it enforces is not enforced:\n{}",
        said.join("\n")
    );
}

/// THE CONTRASTING ARM, on every platform. Where the process cannot read the
/// memory its platform holds against it, a ceiling it is given is no
/// ceiling: the governor would read nothing on every sample and refuse
/// nothing. So no governor is started, the boot says the missing ceiling as
/// a weakened default, and the production profile refuses to serve. The
/// boot's own call is driven here with a reader that reads nothing, so this
/// holds on Linux, Windows and macOS, which all have a reader, and not only
/// on a platform nobody tests.
#[test]
fn a_ceiling_the_process_cannot_read_its_memory_for_is_unenforced_said_and_refused_under_production() {
    governed(|| {
        use engram_graph::interp::{MEMORY_MAX_MB, MEMORY_RETRY_AFTER_MS};
        use engram_server::config::SecurityConfig;
        use engram_server::{ServerConfig, bounds_under_the_profile, govern_memory_reading, memory_ceiling_weakened};

        let (max, retry) = (MEMORY_MAX_MB.load(Relaxed), MEMORY_RETRY_AFTER_MS.load(Relaxed));
        let mut cfg = ServerConfig::default();
        govern_memory_reading(&mut cfg, Some(4 * GIB), || None);
        assert!(
            cfg.memory_ceiling_unenforced && !cfg.memory_ceiling_off,
            "a ceiling asked for and not enforceable is set as unenforced, and not as no ceiling"
        );
        assert_eq!(
            (MEMORY_MAX_MB.load(Relaxed), MEMORY_RETRY_AFTER_MS.load(Relaxed)),
            (max, retry),
            "a governor was started for a ceiling the process cannot read its memory against"
        );
        let said = memory_ceiling_weakened(cfg.memory_ceiling_off, cfg.memory_ceiling_unenforced)
            .expect("a ceiling that is not enforced is a weakened default the boot says");
        assert!(said.starts_with("memory ceiling: not enforced"), "{said}");

        // The file's own weakenings are another check's (a production file is
        // held to every one as it is parsed): the profile alone is set here.
        let mut production = SecurityConfig::parse("").expect("parses");
        production.profile = engram_server::config::Profile::Production;
        let refused = bounds_under_the_profile(&production, &cfg)
            .expect_err("the production profile served a ceiling nothing enforces")
            .to_string();
        assert!(
            refused.contains("a memory ceiling this process cannot enforce") && refused.contains("production"),
            "the refusal does not name the profile and the unenforced ceiling: {refused}"
        );
        let default = SecurityConfig::parse("").expect("parses");
        assert!(
            bounds_under_the_profile(&default, &cfg).is_ok(),
            "outside the production profile a weakened default is said, not refused"
        );

        // No ceiling at all (`--memory-max-mb 0`) is the other weakening,
        // and reads nothing to find out.
        let mut none = ServerConfig::default();
        govern_memory_reading(&mut none, None, || panic!("no ceiling, and the process's memory was read"));
        assert!(none.memory_ceiling_off && !none.memory_ceiling_unenforced);
    });
}

/// THE BOOT'S LINE SAYS WHAT THE GOVERNOR DOES (ledger L-1546). The binary
/// says `memory ceiling:` once the governor has started, or found that it
/// cannot: a ceiling it enforces is said with the refusals it makes, and one
/// this process cannot read its memory for is said as not enforced, the
/// weakened default saying why. The line once claimed the refusals before
/// the governor had looked, so a platform with no reader announced a ceiling
/// that refused nothing, corrected only by a later line. Driven as the boot
/// drives it, with a reader that reads nothing, on every platform.
#[test]
fn the_boot_says_a_ceiling_refuses_statements_only_where_the_governor_enforces_it() {
    governed(|| {
        use engram_server::{ServerConfig, govern_memory_reading, memory_ceiling_said};

        for asked in [None, Some(4096)] {
            let (ceiling, why) = resolve_memory_max(asked);
            let mut unread = ServerConfig::default();
            govern_memory_reading(&mut unread, ceiling, || None);
            let said = memory_ceiling_said(&why, &unread);
            assert!(
                !said.contains("refusing"),
                "a ceiling this process cannot enforce is said to refuse statements: {said}"
            );
            assert!(said.contains("not enforced") && said.contains("MiB"), "{said}");

            // Enforced, as `govern_memory` leaves a ceiling it starts a
            // governor for: the refusals are said, with the marks.
            let enforced = ServerConfig::default();
            let said = memory_ceiling_said(&why, &enforced);
            assert!(
                said.contains("refusing new statements above 90%") && said.contains("below 80%"),
                "an enforced ceiling does not say what it refuses: {said}"
            );
            assert!(!said.contains("not enforced"), "{said}");
        }
        // No ceiling says so, and claims nothing.
        let (ceiling, why) = resolve_memory_max(Some(0));
        let mut off = ServerConfig::default();
        govern_memory_reading(&mut off, ceiling, || panic!("no ceiling, and the process's memory was read"));
        let said = memory_ceiling_said(&why, &off);
        assert!(said.contains("unlimited") && !said.contains("refusing"), "{said}");
    });
}

// ── What a refusal tells the client ─────────────────────────────────────────

/// M38: a refusal reaches whichever tenant's statement it refused, so it
/// carries nothing about the PROCESS — its resident set, its ceiling, how
/// many statements everyone else has in flight. Those numbers go to the
/// operator's log line instead. Distinctive values are planted in every
/// global a refusal could read, and none may reach the message.
#[test]
fn a_memory_refusal_tells_the_client_nothing_of_the_process() {
    governed(|| {
        use engram_graph::interp::{MEMORY_CEILING_REACHED, MEMORY_MAX_MB, MEMORY_RSS_MB};
        use std::collections::BTreeMap;
        use engram_cypher::parse_any;
        use engram_graph::{Graph, run_stmt};
        use engram_key::{Namespace, Realm};
        use engram_store::Store;

        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let q = parse_any("RETURN 1 AS n").expect("parse");
        let (rss, max) = (MEMORY_RSS_MB.load(Relaxed), MEMORY_MAX_MB.load(Relaxed));
        MEMORY_RSS_MB.store(987_654, Relaxed);
        MEMORY_MAX_MB.store(876_543, Relaxed);
        MEMORY_CEILING_REACHED.store(true, Relaxed);
        let r = run_stmt(&g, &q, BTreeMap::new());
        MEMORY_CEILING_REACHED.store(false, Relaxed);
        MEMORY_RSS_MB.store(rss, Relaxed);
        MEMORY_MAX_MB.store(max, Relaxed);

        let msg = r.expect_err("a statement under pressure is refused").to_string();
        assert!(msg.contains("memory ceiling"), "the refusal still names its cause: {msg}");
        for (planted, what) in [("987654", "resident set"), ("876543", "ceiling")] {
            assert!(
                !msg.contains(planted),
                "the refusal tells the client the process's {what}: {msg}"
            );
        }
    });
}

/// The row budget's refusal, likewise: a statement's share of the budget is
/// divided by the statements in flight in its realm (remediation plan M40;
/// it was every tenant's, server-wide), and neither that count nor the
/// server's is the client's to read.
#[test]
fn a_row_budget_refusal_tells_the_client_nothing_of_other_statements() {
    governed(|| {
        use engram_graph::interp::realm_statements;
        use std::collections::BTreeMap;
        use engram_cypher::parse_any;
        use engram_graph::{Graph, run_stmt};
        use engram_key::{Namespace, Realm};
        use engram_store::Store;

        let store = Store::new();
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let setup = parse_any("UNWIND range(1, 40) AS i CREATE (:N {v: i})").expect("parse");
        run_stmt(&g, &setup, BTreeMap::new()).expect("setup");
        g.set_row_budget(Some(10_000));
        let q = parse_any("MATCH (a:N), (b:N), (c:N) RETURN a.v, b.v, c.v").expect("parse");
        // As if 4,321 other statements were running in this graph's realm,
        // whose count divides the share — and so in the server, whose count
        // is every realm's together.
        let realm = realm_statements(store.instance(), Realm(1));
        realm.fetch_add(4_321, Relaxed);
        let r = run_stmt(&g, &q, BTreeMap::new());
        realm.fetch_sub(4_321, Relaxed);

        let msg = r.expect_err("64,000 rows exceed a budget of 10,000").to_string();
        assert!(msg.contains("row budget exceeded"), "the refusal still names its cause: {msg}");
        assert!(
            !msg.contains("in flight") && !msg.contains("4322") && !msg.contains("4321"),
            "the refusal tells the client how many statements the server is running: {msg}"
        );

        // A budget under the 1,000,000-row floor is every statement's whole
        // share, so above the share is the budget and the case cannot tell
        // them apart. Above the floor it can: 2,468,000,000 rows across 2,000
        // statements in flight is a share of 1,234,000, which 108 nodes cubed
        // (1,259,712 rows) exceeds. The share encodes the count, so the only
        // number the client may be told is the budget it set.
        let setup = parse_any("UNWIND range(41, 108) AS i CREATE (:N {v: i})").expect("parse");
        run_stmt(&g, &setup, BTreeMap::new()).expect("setup");
        g.set_row_budget(Some(2_468_000_000));
        // This statement counts itself: 1,999 others in its realm make 2,000.
        realm.fetch_add(1_999, Relaxed);
        let r = run_stmt(&g, &q, BTreeMap::new());
        realm.fetch_sub(1_999, Relaxed);

        let msg = r.expect_err("1,259,712 rows exceed a share of 1,234,000").to_string();
        assert!(msg.contains("row budget exceeded"), "the refusal still names its cause: {msg}");
        assert!(
            !msg.contains("1234000") && !msg.contains("2000"),
            "the refusal tells the client its share, and so the statements in flight: {msg}"
        );
        let numbers: Vec<&str> = msg
            .split(|c: char| !c.is_ascii_digit())
            .filter(|n| !n.is_empty())
            .collect();
        assert_eq!(numbers, ["2468000000"], "the budget is the only number the client is told: {msg}");
    });
}
