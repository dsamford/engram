#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A paged compaction must not stop the spills.
//!
//! # What was wrong
//!
//! The storage-maintenance thread both spilled and compacted, and a paged
//! compaction ran INLINE on it. At SF3 under 32 writing clients a compaction
//! took about seven minutes (434 s in the soak of 2026-09-29), and for all of
//! it nothing spilled: 47 sealed segments backed up in memory, RSS climbed from
//! 22 GB to 29 GB, and they then spilled in one 7.7 s burst. The compaction now
//! runs on a thread of its own (`ServerConfig::background_compaction`, on by
//! default), and the maintenance thread goes on spilling beside it.
//!
//! # What this file measures
//!
//! One paged server per arm, a corpus big enough that a compaction is not
//! free, compaction asked at two segments and a write stream that seals often.
//! `SPILLS_BESIDE_A_COMPACTION` counts spills that started while a background
//! compaction ran.
//!
//! - **Inline** (`--no-background-compaction`) is the control and runs FIRST.
//!   There the count is zero by construction: the thread that would spill is
//!   inside the compaction. It must still have compacted, or the arm below
//!   proves nothing.
//! - **Background** must count a spill beside one of its first
//!   [`FIRST_COMPACTIONS`] compactions.
//!
//! Each arm is held to a number of compactions, not to a time: the control
//! writes until it has begun more compactions than the background arm is
//! judged over, and the background arm until a spill has landed beside a
//! compaction or a compaction past its first [`FIRST_COMPACTIONS`] has
//! begun — one runs at a time, so its first ones have all ended — each
//! counted after every write. [`PATIENCE`] only stops an arm that hangs.
//! Each arm's server is stopped before the next arm begins. A fixed
//! six-second window failed on a loaded host, the background arm counting
//! no spill beside its compactions within it, with the control's server
//! still running beside it and counted in the same process-wide counters
//! (ledger L-1569).

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::{PAGED_COMPACTIONS, SPILLS_BESIDE_A_COMPACTION};
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::pki;

/// Nodes in the corpus each compaction merges: enough that a merge lasts long
/// enough for a seal to land inside it.
const CORPUS: u64 = 60_000;
/// The compactions the background arm is judged over: a spill must land
/// beside one of them. Alone, every one of the first three compactions had
/// 11 to 18 spills beside it (three runs on Windows, ledger L-1569), and the
/// six-second window this replaced took a spill beside any of some nine; so
/// a background compaction that let spills land beside it only now and then
/// fails here as surely as it did in the window, on a host of any speed.
const FIRST_COMPACTIONS: u64 = 3;
/// The most either arm writes for before it is called a failure: far past
/// what a loaded host needs, far short of a hang.
const PATIENCE: Duration = Duration::from_secs(120);

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-spill-beside-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

/// An arm's server, stopped when it is dropped, so that nothing it does is
/// counted in the next arm, nor takes the host from it.
struct Served {
    host: Host,
    handle: ServerHandle,
    port: u16,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let report = self.host.shutdown(Duration::from_secs(30));
        if !std::thread::panicking() {
            assert!(report.still_running.is_empty(), "an arm's server did not stop: {report:?}");
        }
    }
}

/// A paged server, with authentication off and the harness's TLS.
fn serve(dir: &std::path::Path, background: bool) -> Served {
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let cache = engram_store::paged::BlockCache::new(64 << 20);
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 2,
        // A long tick, so the ASKS drive the storage pass (see
        // `the_refresh_must_not_queue_behind_a_compaction.rs` for why a short
        // one would measure the leaked server instead).
        maintenance_tick: Duration::from_secs(2),
        // Seal often and compact at two segments: a storage ask after nearly
        // every batch, and a compaction whenever one is not already running.
        seal_after_versions: 1024,
        compact_after_segments: 2,
        paged_dir: Some(paged),
        paged_spill_cache: Some(cache),
        background_compaction: background,
        ..ServerConfig::default()
    };
    let host = Host::start(
        move || (Store::new(), Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = host.serve(listener).expect("serve");
    Served { host, handle, port }
}

/// What an arm counted: spills beside a compaction and compactions begun,
/// as it stopped writing and once its server had stopped; its writes, and
/// how long it wrote for.
struct Arm {
    beside: u64,
    compactions: u64,
    writes: u64,
    took: Duration,
    /// What the stop finished is the arm's too.
    beside_at_stop: u64,
    compactions_at_stop: u64,
}

/// Load the corpus, then write until `seen` says the arm has what it is
/// for — asked after every write, of the spills beside a compaction and
/// the compactions begun so far — or [`PATIENCE`] runs out; the server is
/// stopped before this returns.
fn run_arm(background: bool, tag: &str, seen: impl Fn(u64, u64) -> bool) -> Arm {
    let dir = scratch(tag);
    let arm = {
        let server = serve(&dir, background);
        let mut c = engram_test_tls::connect(format!("127.0.0.1:{}", server.port)).expect("connect");
        c.run(&format!(
            "UNWIND range(0, {}) AS i CREATE (:Filler {{k: i}})",
            CORPUS - 1
        ))
        .expect("filler");
        let beside_before = SPILLS_BESIDE_A_COMPACTION.load(Ordering::Relaxed);
        let compactions_before = PAGED_COMPACTIONS.load(Ordering::Relaxed);
        let counted = || {
            (
                SPILLS_BESIDE_A_COMPACTION.load(Ordering::Relaxed) - beside_before,
                PAGED_COMPACTIONS.load(Ordering::Relaxed) - compactions_before,
            )
        };
        let start = Instant::now();
        let (mut beside, mut compactions, mut writes) = (0, 0, 0u64);
        while !seen(beside, compactions) && start.elapsed() < PATIENCE {
            c.run(&format!(
                "UNWIND range(0, 15) AS j CREATE (:Message {{id: {} + j}})",
                1_000_000 + writes * 16
            ))
            .expect("write");
            writes += 1;
            (beside, compactions) = counted();
        }
        let took = start.elapsed();
        drop(c);
        drop(server);
        let (beside_at_stop, compactions_at_stop) = counted();
        Arm {
            beside,
            compactions,
            writes,
            took,
            beside_at_stop,
            compactions_at_stop,
        }
    };
    let _ = std::fs::remove_dir_all(&dir);
    arm
}

#[test]
fn spills_continue_while_a_background_compaction_runs_and_not_while_an_inline_one_does() {
    // The control begins more compactions than the background arm is judged
    // over, so its zero is over at least as many chances.
    let inline = run_arm(false, "inline", |_, compactions| compactions > FIRST_COMPACTIONS);
    // A spill beside a compaction, or a compaction past the first ones: one
    // runs at a time, so all of those have ended.
    let background = run_arm(true, "background", |beside, compactions| {
        beside > 0 || compactions > FIRST_COMPACTIONS
    });
    for (name, arm) in [("inline", &inline), ("background", &background)] {
        eprintln!(
            "[spill-beside] {name} over {:?}: {} spill(s) beside, {} compaction(s), {} write(s); once stopped, {} \
             spill(s) beside, {} compaction(s)",
            arm.took, arm.beside, arm.compactions, arm.writes, arm.beside_at_stop, arm.compactions_at_stop
        );
    }

    // The control: it must have compacted, or zero means nothing.
    assert!(
        inline.compactions > FIRST_COMPACTIONS,
        "the inline arm began only {} compaction(s) over {} writes in {:?}, so it controls for nothing: it must \
         begin more than the background arm's first {FIRST_COMPACTIONS}",
        inline.compactions,
        inline.writes,
        inline.took
    );
    assert_eq!(
        inline.beside_at_stop, 0,
        "an inline compaction runs on the thread that spills, so no spill can \
         start beside it — a non-zero count means the counter is wrong"
    );
    assert!(
        background.compactions > 0,
        "the background arm never compacted ({} writes in {:?})",
        background.writes,
        background.took
    );
    assert!(
        background.beside > 0,
        "with the compaction on its own thread, a spill must land while it \
         runs: {} compaction(s) began over {} writes in {:?} and not one spill landed beside the first {}",
        background.compactions,
        background.writes,
        background.took,
        FIRST_COMPACTIONS
    );
}
