//! Group commit, counted: how many fsyncs does a workload actually cost?
//!
//! The crash tests prove nothing is acknowledged before it is on disk. This
//! file proves the OTHER half — that batching happens, and that it does not
//! happen by skipping fsyncs. Latency cannot tell those apart: a single-client
//! durable write measured 0.49 ms after group commit against 2.40 ms before,
//! and "faster than one fsync" reads exactly like "no fsync" until the fsyncs
//! are counted.
//!
//! The server runs IN-PROCESS here so `engram_log::FSYNCS` — a process-wide
//! counter incremented by every real `Wal::sync` — is readable from the test.
//! The subprocess crash tests cannot see it; this one can.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_log::FSYNCS;
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::{Client, pki};

/// Each test's server, stopped as its test ends.
#[path = "support/served.rs"]
mod served;

use served::{Served, serve_until_dropped};

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-gc-fsyncs-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

/// Start a durable server in this process on an ephemeral port, over TLS:
/// stopped when the test drops it ([`Served`]).
fn serve(dir: &std::path::Path, group_commit: bool, workers: usize) -> Served {
    serve_with(
        dir,
        ServerConfig {
            group_commit,
            workers,
            ..ServerConfig::default()
        },
    )
}

/// [`serve`] with the configuration `cfg`, given authentication off and the
/// harness's TLS.
fn serve_with(dir: &std::path::Path, mut cfg: ServerConfig) -> Served {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    cfg.security = Some(Arc::new(sec));
    let wal = dir.join("engram.wal");
    serve_until_dropped(
        move || {
            let s = Store::open_wal(&wal).expect("open wal");
            (s, Realm(1), Namespace(1))
        },
        cfg,
    )
}

/// The measured write: the same attached insert the stress harness issues —
/// a node with two labels and a relationship to an existing node. One
/// statement, several store writes.
fn write(c: &mut Client, i: u64) {
    c.run(&format!(
        "MATCH (p:Person {{id: 0}}) \
         CREATE (m:Message:Comment {{id: {i}, content: 'x'}})-[:HAS_CREATOR]->(p)"
    ))
    .expect("write");
}

fn fsyncs() -> u64 {
    FSYNCS.load(Ordering::Relaxed)
}

/// The counter is PROCESS-WIDE and cargo runs a file's tests in parallel, so
/// two of these running at once would each see the other's fsyncs inside
/// their own delta. Every test holds this for its whole duration. (It failed
/// exactly that way in the full suite while passing under `--test-threads=1`
/// — a test that reads a global must own the global while it reads.)
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// ONE client, group commit on: one statement costs exactly one fsync.
///
/// Not zero — that would be the durability hole — and not the several it used
/// to cost. With one synchronous client nothing else can share the batch, so
/// this is the floor group commit can reach, and the assertion that it reaches
/// exactly it is what separates "batched" from "skipped".
#[test]
fn a_single_client_pays_exactly_one_fsync_per_statement() {
    let _serial = serial();
    let dir = scratch("single");
    let served = serve(&dir, true, 1);
    let mut c = engram_test_tls::connect(format!("127.0.0.1:{}", served.port())).expect("connect");
    c.run("CREATE (:Person {id: 0})").expect("seed");
    write(&mut c, 0); // warm: token minting, index, first-touch costs

    let before = fsyncs();
    const N: u64 = 40;
    for i in 1..=N {
        write(&mut c, i);
    }
    let cost = fsyncs() - before;
    eprintln!("[single, group commit ON] {N} statements cost {cost} fsync(s)");
    assert_eq!(
        cost, N,
        "{N} single-client statements cost {cost} fsyncs. Fewer than {N} means a \
         statement was acknowledged without its own fsync — the durability hole a \
         faster number can hide. More means the batch is not collapsing a statement's \
         several store writes into one sync."
    );
    drop((c, served));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The CONTROL: without group commit, every statement still pays its OWN
/// fsync. Fewer would be a durability hole — a statement acknowledged before
/// its bytes were on the disk.
///
/// **This test used to assert `> N`, and the finding it recorded has since been
/// FIXED rather than weakened.** The several-fsyncs-per-statement it pinned was
/// mostly the id allocator: `next_id` never buffers into the statement's
/// transaction (a buffered counter bump would let a concurrent transaction read
/// the same value and mint a duplicate), so each allocation autocommitted a
/// LOGGED put and, with group commit off, fsync'd on its own. `write()` below
/// creates a node AND a relationship, so it allocated twice — three fsyncs per
/// statement, of which two were the allocator.
///
/// Serving id reservations removed those two. The old behaviour is still
/// reachable, and is asserted directly by
/// `the_id_reservation_is_what_removed_the_allocator_fsyncs` below, so the
/// finding survives as a control arm instead of being deleted.
#[test]
fn without_group_commit_every_statement_still_pays_its_own_fsync() {
    let _serial = serial();
    let dir = scratch("control");
    let served = serve(&dir, false, 1);
    let mut c = engram_test_tls::connect(format!("127.0.0.1:{}", served.port())).expect("connect");
    c.run("CREATE (:Person {id: 0})").expect("seed");
    write(&mut c, 0);

    let before = fsyncs();
    const N: u64 = 40;
    for i in 1..=N {
        write(&mut c, i);
    }
    let cost = fsyncs() - before;
    eprintln!(
        "[single, group commit OFF] {N} statements cost {cost} fsync(s) — {:.1} per statement",
        cost as f64 / N as f64
    );
    assert!(
        cost >= N,
        "with group commit OFF, {N} statements cost only {cost} fsyncs — fewer than \
         one per statement means a statement was acknowledged without its own sync, \
         which is a durability hole no throughput number may buy"
    );
    drop((c, served));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The A/B that pins WHY the control above stopped costing several fsyncs, and
/// keeps the original finding alive as the `id_reservation: 0` arm.
///
/// With reservations off, every entity allocation autocommits a logged counter
/// put and — group commit being off — fsyncs on its own. With them on, that
/// cost amortises across the reservation and disappears from the steady state.
#[test]
fn the_id_reservation_is_what_removed_the_allocator_fsyncs() {
    const N: u64 = 40;
    let measure = |tag: &str, reservation: usize| -> u64 {
        let dir = scratch(tag);
        let served = serve_with(
            &dir,
            ServerConfig {
                group_commit: false,
                workers: 1,
                id_reservation: reservation,
                ..ServerConfig::default()
            },
        );
        let mut c = engram_test_tls::connect(format!("127.0.0.1:{}", served.port())).expect("connect");
        c.run("CREATE (:Person {id: 0})").expect("seed");
        // Warm past the first reservation refill so the steady state is what
        // gets measured, not the one statement that mints the range.
        for i in 0..3 {
            write(&mut c, i);
        }
        let before = fsyncs();
        for i in 10..10 + N {
            write(&mut c, i);
        }
        let cost = fsyncs() - before;
        eprintln!(
            "[group commit OFF, id_reservation {reservation}] {N} statements cost {cost} fsync(s)"
        );
        drop((c, served));
        let _ = std::fs::remove_dir_all(&dir);
        cost
    };

    let _serial = serial();
    let without = measure("alloc-off", 0);
    let with = measure("alloc-on", 256);

    assert!(
        without > N,
        "with reservations OFF a statement must still pay for each allocation it \
         autocommits — {N} statements cost {without}, which is the arm the original \
         several-fsyncs finding was about"
    );
    assert!(
        with < without,
        "reservations must remove allocator fsyncs: {with} with, {without} without"
    );
    assert!(
        with >= N,
        "but never below one per statement — {with} for {N} statements would be a \
         durability hole, not a saving"
    );
}

/// The MAINTENANCE THREAD costs no fsync and splits no batch. The wiring at
/// its most aggressive — a refresh ask on every batch (`refresh_after_writes:
/// 1`) and a 1 ms tick with the derived refresh on — and the single-client
/// invariant above still holds EXACTLY (40 statements, 40 fsyncs: an ask
/// that split a batch or a tick that synced would show as more), and an
/// idle server, ticking and refreshing through ten maintenance passes,
/// performs zero.
///
/// The six-worker count below sat on its bar after the wiring landed
/// (159-163 fsyncs for 320 statements against a `< 160` bar) and the
/// wiring was suspected. Measured on the same host, three rounds each:
/// shipped 156-160, wiring config-gated out (refresh off, 1 h tick) 158-165,
/// every client on its own endpoint (no conflicts, no escalation) 152-159,
/// escalation off 159-163. Identical within noise: the count is the host's
/// fsync latency against the clients' round trip, not the wiring — and
/// this test is the one that would move if the wiring ever did cost one.
#[test]
fn the_maintenance_tick_and_refresh_ask_cost_no_fsync() {
    let _serial = serial();
    let dir = scratch("maintenance");
    let served = serve_with(
        &dir,
        ServerConfig {
            group_commit: true,
            workers: 1,
            derived_refresh: true,
            refresh_after_writes: 1,
            maintenance_tick: Duration::from_millis(1),
            ..ServerConfig::default()
        },
    );
    let mut c = engram_test_tls::connect(format!("127.0.0.1:{}", served.port())).expect("connect");
    c.run("CREATE (:Person {id: 0})").expect("seed");
    write(&mut c, 0);
    // A table for the refresh to keep current, so the ticks have work.
    assert_eq!(
        c.run("MATCH (m:Message)-[:HAS_CREATOR]->(p:Person {id: 0}) RETURN m.id")
            .expect("read"),
        1
    );

    let before = fsyncs();
    const N: u64 = 40;
    for i in 1..=N {
        write(&mut c, i);
    }
    let cost = fsyncs() - before;
    eprintln!("[single, refresh ask every batch, 1 ms tick] {N} statements cost {cost} fsync(s)");
    assert_eq!(
        cost, N,
        "{N} single-client statements cost {cost} fsyncs with a refresh ask on every batch \
         and a 1 ms tick — the maintenance wiring is adding or splitting fsyncs"
    );
    // Idle: the ticks keep coming (this server's own pass count proves it)
    // and sync nothing. Ten passes, however long a loaded runner takes to
    // give them: a window of 300 ms saw nine on one (ledger L-1813).
    let runs_before = served.host.maintenance_passes();
    let before = fsyncs();
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while served.host.maintenance_passes() - runs_before < 10 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let idle = fsyncs() - before;
    let runs = served.host.maintenance_passes() - runs_before;
    eprintln!("[idle, 1 ms tick] {runs} maintenance pass(es), {idle} fsync(s)");
    assert!(runs >= 10, "the maintenance thread barely ticked: {runs} pass(es) in a minute");
    assert_eq!(
        idle, 0,
        "an idle server's maintenance ticks performed {idle} fsync(s)"
    );
    drop((c, served));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A test's server stops when its test ends. The counters every test here
/// reads are the process's, and a server left running counted what it went
/// on doing into each later test's window: this one ticks every millisecond,
/// and once its test is done no maintenance pass is counted (ledger L-1730,
/// the class L-1624 found).
#[test]
fn a_tests_server_counts_nothing_once_its_test_has_ended() {
    let _serial = serial();
    let dir = scratch("ended");
    {
        let served = serve_with(
            &dir,
            ServerConfig {
                group_commit: true,
                workers: 1,
                derived_refresh: true,
                refresh_after_writes: 1,
                maintenance_tick: Duration::from_millis(1),
                ..ServerConfig::default()
            },
        );
        let mut c = engram_test_tls::connect(format!("127.0.0.1:{}", served.port())).expect("connect");
        c.run("CREATE (:Person {id: 0})").expect("seed");
        write(&mut c, 0);
    }
    let runs = engram_server::counters::MAINTENANCE_REFRESH_RUNS.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(300));
    let after = engram_server::counters::MAINTENANCE_REFRESH_RUNS.load(Ordering::Relaxed) - runs;
    assert_eq!(after, 0, "{after} maintenance pass(es) were counted after the test whose server made them had ended");
    let _ = std::fs::remove_dir_all(&dir);
}

/// How long [`concurrent_clients_share_fsyncs`] and
/// [`six_workers_share_one_fsync_across_workers`] hold each group-commit
/// sync back: far longer than the worker takes over a statement, about
/// 0.6 ms in a debug build on the build machine (ledger L-1771), so the other
/// clients' statements are served, and their hand-offs queue, while a sync
/// runs, whatever the host's own fsync costs.
const SLOWER_THAN_THE_WORKER: Duration = Duration::from_millis(10);

/// Eight clients, forty statements each, on a server of `workers` workers
/// with group commit on, each of its syncs held back by `delay`: what the
/// statements cost in fsyncs, and how many statements there were.
fn eight_clients(tag: &str, workers: usize, delay: Duration, first_id: u64) -> (u64, u64) {
    const CLIENTS: u64 = 8;
    const PER: u64 = 40;
    let dir = scratch(tag);
    let served = serve(&dir, true, workers);
    served.host.control().delay_group_commit_syncs(delay);
    let port = served.port();
    {
        let mut c = engram_test_tls::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.run("CREATE (:Person {id: 0})").expect("seed");
        write(&mut c, 0);
    }
    let before = fsyncs();
    let handles: Vec<_> = (0..CLIENTS)
        .map(|cid| {
            std::thread::spawn(move || {
                let mut c = engram_test_tls::connect(format!("127.0.0.1:{port}")).expect("connect");
                for i in 0..PER {
                    write(&mut c, first_id + cid * PER + i);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("writer");
    }
    let cost = fsyncs() - before;
    drop(served);
    let _ = std::fs::remove_dir_all(&dir);
    (cost, CLIENTS * PER)
}

/// MANY clients, group commit on, the disk slower than the worker: N
/// concurrent statements cost well under N fsyncs, and more than zero.
///
/// This is the mechanism itself. The flusher takes every hand-off that
/// queued while it synced into its next sync, and that sync covers every
/// record appended before it. So the clients share a sync where their
/// statements are served while one runs: where a sync takes longer than the
/// worker takes over a statement. Eight clients each issue 40 statements on
/// one worker, and each sync is held back by [`SLOWER_THAN_THE_WORKER`], so
/// while one runs the worker serves the other clients' statements: at least
/// two statements a fsync, which no host's own fsync changes. A flusher that
/// synced each hand-off alone pays about one a statement here (ledger
/// L-1771's failing first). The crash tests have already shown that nothing
/// in those batches was acknowledged early.
///
/// The disk is made the slower side because a host's own may not be: on
/// the build machine's ext4 volume a fsync is quicker than a debug build's
/// statement, nothing queued during one, and one worker's eight clients
/// cost 305 to 320 fsyncs for 320 statements, 320 on most runs (ledger
/// L-1771), one a statement as the design gives there. What a host's own disk costs is
/// [`concurrent_clients_on_the_hosts_own_disk_pay_at_most_one_fsync_a_statement`]'s.
#[test]
fn concurrent_clients_share_fsyncs() {
    let _serial = serial();
    let (cost, statements) = eight_clients("shared", 1, SLOWER_THAN_THE_WORKER, 1_000);
    eprintln!(
        "[8 clients, 1 worker, each sync held back {SLOWER_THAN_THE_WORKER:?}] {statements} statements cost \
         {cost} fsync(s) — {:.1} statements per fsync",
        statements as f64 / cost.max(1) as f64
    );
    assert!(cost > 0, "{statements} durable statements cost NO fsync at all");
    assert!(
        cost * 2 < statements,
        "{statements} concurrent statements on one worker, each sync held back \
         {SLOWER_THAN_THE_WORKER:?}, cost {cost} fsyncs — fewer than two statements a fsync. While a \
         sync runs the worker serves the other clients' statements, so their hand-offs queue for the \
         next: either the flusher is not taking every hand-off that queued into one sync, or the \
         clients were never concurrent."
    );
}

/// The same eight clients on the host's own disk, at one worker and at
/// forty, the release candidate's setting: never more than one fsync a
/// statement, and more than zero.
///
/// How many statements share a fsync here is the host's, and the host's at
/// the time: whether its fsync takes longer than a worker's statement. On
/// the build machine's ext4 volume one worker's eight clients have cost 305 to 320
/// fsyncs for 320 statements, and forty workers have shared 3.44 to 7.80
/// statements a fsync (ledger L-1771, and the 0.3.0 close gate's five runs);
/// on this tree's Windows host one worker's eight to sixteen clients have
/// shared from 1.04 to 7.9 statements a fsync (L-1020, L-1909), as busy as
/// its disk was. So this
/// holds each to what holds on any host, a statement's several writes
/// collapsed into at most one sync, and prints both figures, which a host's
/// run records.
#[test]
fn concurrent_clients_on_the_hosts_own_disk_pay_at_most_one_fsync_a_statement() {
    let _serial = serial();
    for (workers, first_id) in [(1, 20_000), (40, 30_000)] {
        let (cost, statements) = eight_clients(&format!("own-disk-{workers}"), workers, Duration::ZERO, first_id);
        eprintln!(
            "[8 clients, {workers} worker(s), the host's own disk] {statements} statements cost {cost} \
             fsync(s) — {:.2} statements per fsync",
            statements as f64 / cost.max(1) as f64
        );
        assert!(cost > 0, "{statements} durable statements on {workers} worker(s) cost NO fsync at all");
        assert!(
            cost <= statements,
            "{statements} statements on {workers} worker(s) cost {cost} fsyncs — more than one a \
             statement, so the batch is not collapsing a statement's several store writes into one sync"
        );
    }
}

/// SIX WORKERS, sixteen clients: the fsyncs are shared ACROSS workers, not
/// merely within one.
///
/// Every worker hands its batch's replies to the server's one flusher, and
/// the flusher takes every hand-off that queued while it synced into its
/// next sync, whose flush covers every record appended before it, whichever
/// worker appended it (`Store::sync_pending`). So one sync covers what all
/// six workers served while the one before it ran. With each sync held
/// back, the sixteen clients fall into two groups synced in turn, about
/// eight statements a sync. A flusher of each worker's own syncs about what
/// one worker served, sixteen clients over six workers, and a sync of each
/// hand-off alone one statement.
///
/// Each sync is held back by [`SLOWER_THAN_THE_WORKER`], as in
/// [`concurrent_clients_share_fsyncs`], so the other clients' statements are
/// served, and their hand-offs queue, while a sync runs, whatever the host's
/// own fsync costs. On the host's own disk how many statements share a sync
/// is the host's, and on the build machine it sat close to two (ledger L-2505);
/// what the host's own disk costs is
/// [`concurrent_clients_on_the_hosts_own_disk_pay_at_most_one_fsync_a_statement`]'s.
///
/// Held back so, 640 statements on the build machine cost 78 to 86 fsyncs over
/// 20 runs, 7.4 to 8.2 statements a sync, and 81 to 88 over 20 runs beside
/// seven busy threads that filled its CPU quota; with a flusher of each
/// worker's own they cost 236 to 280 (2.3 to 2.7 a sync), and with each
/// hand-off synced alone 627 to 632 (ledger L-2505).
///
/// Three bars: more than zero fsyncs, since none would be the durability
/// hole; more than two statements a fsync; and more statements a fsync than
/// there are workers, which no sync of one worker's batches reaches.
#[test]
fn six_workers_share_one_fsync_across_workers() {
    let _serial = serial();
    const WORKERS: u64 = 6;
    let dir = scratch("six-workers");
    let served = serve(&dir, true, WORKERS as usize);
    served.host.control().delay_group_commit_syncs(SLOWER_THAN_THE_WORKER);
    let port = served.port();
    {
        let mut c = engram_test_tls::connect(format!("127.0.0.1:{port}")).expect("connect");
        c.run("CREATE (:Person {id: 0})").expect("seed");
        write(&mut c, 0);
    }

    const CLIENTS: u64 = 16;
    const PER: u64 = 40;
    let before = fsyncs();
    let handles: Vec<_> = (0..CLIENTS)
        .map(|cid| {
            std::thread::spawn(move || {
                let mut c = engram_test_tls::connect(format!("127.0.0.1:{port}")).expect("connect");
                for i in 0..PER {
                    write(&mut c, 5_000 + cid * PER + i);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("writer");
    }
    let cost = fsyncs() - before;
    let statements = CLIENTS * PER;
    eprintln!(
        "[{WORKERS} workers, {CLIENTS} clients, group commit ON, each sync held back \
         {SLOWER_THAN_THE_WORKER:?}] {statements} statements cost {cost} fsync(s) — {:.1} statements per fsync",
        statements as f64 / cost.max(1) as f64
    );
    assert!(
        cost > 0,
        "{statements} durable statements cost NO fsync at all"
    );
    // Strictly fewer than one per statement is the floor for "any sharing";
    // the bar is set at half, because a cross-worker protocol that only
    // shares occasionally is one whose convoy has merely moved.
    assert!(
        cost * 2 < statements,
        "{statements} statements over {WORKERS} workers cost {cost} fsyncs — fewer than two \
         statements per fsync means workers are NOT sharing fsyncs across the group \
         mutex; each is paying its own, which is the convoy this exists to remove"
    );
    // Across workers: a sync of one worker's batches covers about CLIENTS /
    // WORKERS statements, under three, so more than WORKERS a sync is the
    // others' records covered too.
    assert!(
        cost * WORKERS < statements,
        "{statements} statements over {WORKERS} workers, each sync held back \
         {SLOWER_THAN_THE_WORKER:?}, cost {cost} fsyncs — no more statements a fsync than there \
         are workers, so a sync is not covering the other workers' records: a flusher of each \
         worker's own, or a hand-off synced alone"
    );
    drop(served);
    let _ = std::fs::remove_dir_all(&dir);
}
