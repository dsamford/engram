#![allow(clippy::disallowed_methods)]
//! The sealed read arms (security plan P4, remediation plan V5): sealed reads
//! against the same reads with no key ring in them, at width, one binary,
//! rounds interleaved, medians with their ranges — and each arm proven to
//! have fired as it claims, by the key ring's cache hits.
//!
//! The first two tests hold the instrument to its rules on every run,
//! measuring nothing. The other two are measurements, ignored by default; run
//! them in release:
//!
//! ```text
//! cargo test --release -p engram-bench --test what_a_sealed_read_costs_at_width_six_and_twelve -- --ignored --nocapture --test-threads=1
//! ```
//!
//! The tests of this file take turns ([`SERIAL`]), whatever the thread count:
//! each drives up to twelve readers, and each refuses a round in which a
//! block was read from disk, a count the whole process shares — so another
//! test building its stores meanwhile would refuse it, and a measurement
//! made beside another would measure both.
//!
//! Each read is timed to the clock's tick, which the report prints: 100 ns
//! on Windows. Quote reads a second from any run, and a latency under a
//! microsecond only from a run whose clock resolves it, as Linux's does.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use engram_bench::sealedread::{Arm, Config, Report, Run, Shape, fired_as, run};

/// Held by each test of this file for the whole of it: one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("engram-sealedread-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Scratch(d)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A short run of both arms of both shapes at a width of two: the sealed
/// arm's every reader counted key hits, the plain arm's none, and a run
/// counted as the other arm is refused by name.
#[test]
fn the_sealed_read_arms_are_told_apart_by_their_key_hits() {
    let _one = one_at_a_time();
    for shape in [Shape::StoreGet, Shape::RingOpen] {
        let cfg = Config {
            shape,
            rows: 2_000,
            widths: vec![2],
            rounds: 1,
            millis: 50,
            probe_reads: 64,
            ..Config::default()
        };
        let d = Scratch::new("identity");
        let report = run(&cfg, &d.0).expect("each arm fired as it claims");
        let (sealed, plain) = (report.of(2, Arm::Sealed)[0], report.of(2, Arm::Plain)[0]);
        assert!(sealed.reads > 0 && plain.reads > 0, "{shape:?}: {sealed:?} {plain:?}");
        assert!(sealed.fewest_hits > 0, "{shape:?}: a sealed reader's probe counted no key hit: {sealed:?}");
        assert_eq!(plain.hits, 0, "{shape:?}: a plain reader's probe counted key hits: {plain:?}");
        let refused = fired_as(Arm::Plain, &sealed).expect_err("a sealed run passed as plain");
        assert!(refused.contains("keyring.cache hits"), "{refused}");
        fired_as(Arm::Sealed, &plain).expect_err("a plain run passed as sealed");
        assert!(
            report.tick_ns > 0.0 && report.tick_ns.is_finite(),
            "{shape:?}: the clock's tick was not measured: {}",
            report.tick_ns
        );
        assert!(report.render().contains("clock tick"), "{shape:?}: the report does not say the clock's tick");
    }
}

/// A latency difference between the arms smaller than two of the clock's
/// ticks is the clock's, not the reads': the report marks it unresolved, and
/// quotes one of two ticks or more as it is.
#[test]
fn a_latency_difference_under_two_clock_ticks_is_reported_unresolved() {
    let _one = one_at_a_time();
    let at = |p50_ns: f64, p99_ns: f64| Run {
        reads: 1_000,
        per_sec: 1_000.0,
        p50_ns,
        p99_ns,
        hits: 0,
        fewest_hits: 0,
        preads: 0,
    };
    let report = Report {
        shape: Shape::RingOpen,
        widths: vec![12],
        probe_reads: 1,
        tick_ns: 100.0,
        runs: [((12, Arm::Plain), vec![at(404.0, 804.0)]), ((12, Arm::Sealed), vec![at(504.0, 1_204.0)])]
            .into_iter()
            .collect(),
    };
    let rendered = report.render();
    assert!(rendered.contains("clock tick 100 ns"), "{rendered}");
    assert!(rendered.contains("p50 +100 ns (unresolved, under two ticks)"), "{rendered}");
    assert!(rendered.contains("p99 +400 ns,"), "{rendered}");
}

/// `sealedread --arm sealed` runs the sealed arm alone, one posture: the
/// benchmark machine measures the newest build in the production posture with no
/// A/B (the owner, 2026-10-18), and whether 24 to 40 readers meet on the
/// block cache's shards (ledger L-1647, L-1055) is read from the sealed
/// store's reads a second at each width, against nothing. No row compares
/// the arms, and each width says what one reader of it reads a second. A
/// short run at a test's size, measuring nothing.
#[test]
fn sealedread_runs_the_sealed_arm_alone_when_asked() {
    let _one = one_at_a_time();
    let scratch = Scratch::new("alone");
    std::fs::create_dir_all(&scratch.0).expect("the scratch directory");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sealedread"))
        .args(["--arm", "sealed", "--shape", "store", "--rows", "2000", "--widths", "1,2", "--rounds", "1"])
        .args(["--millis", "30"])
        .env("TMPDIR", &scratch.0)
        .env("TMP", &scratch.0)
        .env("TEMP", &scratch.0)
        .output()
        .expect("sealedread runs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("the sealed arm alone"), "the report names its one arm: {stdout}");
    let rows: Vec<&str> = stdout.lines().filter(|l| l.starts_with(|c: char| c.is_ascii_digit())).collect();
    assert!(!rows.is_empty(), "a row a width: {stdout}");
    assert!(
        rows.iter().all(|l| l.split_whitespace().nth(1) == Some("sealed")),
        "every row is the sealed arm's: {stdout}"
    );
    assert!(!stdout.contains("over plain"), "no row compares the arms: {stdout}");
    assert!(stdout.contains("reads/s a reader"), "each width says what a reader of it reads: {stdout}");

    let unknown = std::process::Command::new(env!("CARGO_BIN_EXE_sealedread"))
        .args(["--arm", "both"])
        .output()
        .expect("sealedread runs");
    assert_eq!(unknown.status.code(), Some(2), "an arm it does not know is refused");
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("--arm takes sealed or plain"));
}

/// An arm run alone is the only one timed, every round, and each of its
/// rounds is held to its identity: every reader's probe counted key hits.
#[test]
fn a_sealed_arm_run_alone_times_no_plain_arm() {
    let _one = one_at_a_time();
    let d = Scratch::new("alone-lib");
    let cfg = Config {
        shape: Shape::StoreGet,
        rows: 2_000,
        widths: vec![1, 2],
        rounds: 2,
        millis: 30,
        probe_reads: 64,
        only: Some(Arm::Sealed),
        ..Config::default()
    };
    let report = run(&cfg, &d.0).expect("the sealed arm fired as it claims");
    for w in [1, 2] {
        assert_eq!(report.of(w, Arm::Sealed).len(), 2, "width {w}: a run of the sealed arm each round");
        assert!(report.of(w, Arm::Plain).is_empty(), "width {w}: the plain arm was timed");
        assert!(report.of(w, Arm::Sealed).iter().all(|r| r.fewest_hits > 0), "width {w}: a reader asked no key");
    }
}

/// The P4 gate's arms: width six and twelve, seven rounds, both shapes.
#[test]
#[ignore]
fn what_a_sealed_read_costs_at_width_six_and_twelve() {
    let _one = one_at_a_time();
    for shape in [Shape::StoreGet, Shape::RingOpen] {
        let cfg = Config {
            shape,
            widths: vec![6, 12],
            ..Config::default()
        };
        let d = Scratch::new("six-twelve");
        let report = run(&cfg, &d.0).expect("each arm fired as it claims");
        print!("{}", report.render());
    }
}

/// What the lock-free key hit costs a sealed read against none (the
/// performance evidence for V5): width one, six and twelve, seven rounds,
/// both shapes.
///
/// It is also the release gate of the hit path's cost: at width twelve,
/// envelopes opened through the ring must keep at least half the reads a
/// second of the same opens under a key held outside it. In release the
/// lock-free hit kept 0.91 to 0.98 of them; a process-wide mutex that only
/// hits take — which no test of blocking can see — kept 0.16 to 0.22. A debug
/// build's open costs ten times as much and hides that mutex (0.83), so a
/// debug build is gated by the key ring's own measurement of hits alone,
/// `twelve_readers_make_several_times_the_key_hits_one_does`.
#[test]
#[ignore]
fn what_a_lock_free_key_hit_costs_a_sealed_read() {
    const FLOOR: f64 = 0.5;
    let _one = one_at_a_time();
    for shape in [Shape::RingOpen, Shape::StoreGet] {
        let cfg = Config {
            shape,
            ..Config::default()
        };
        let d = Scratch::new("one-six-twelve");
        let report = run(&cfg, &d.0).expect("each arm fired as it claims");
        print!("{}", report.render());
        if shape == Shape::RingOpen {
            let ratio = report.rate_ratio(12);
            assert!(
                ratio >= FLOOR,
                "at width 12 a sealed open kept x{ratio:.3} of a plain open's reads a second, under the floor of \
                 x{FLOOR}: the key ring's hit path is where the readers queue — a lock, or a write every hit \
                 shares"
            );
        }
    }
}
