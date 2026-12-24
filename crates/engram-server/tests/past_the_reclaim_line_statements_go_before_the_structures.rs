#![allow(clippy::disallowed_methods)]
//! Past the reclaim line the server refuses the statements past their share
//! of the statement pool before it lets go of a structure, and gives way to
//! those within it (ledger L-2055 and the post-RC 3o review).
//!
//! On a loaded server (build 1031 and build 1032, 2026-11-03) the reclaim's
//! ladder let go of the block cache, undeclared and declared indexes,
//! adjacency tables and label memberships before it stopped or refused the
//! statements whose working memory had raised it: at 16:45Z six steps let
//! go of undeclared indexes, adjacency and the cache down to its floor, and
//! only then did the statement memory bound refuse the sweep holding 3,243
//! MB. A declared index let go of turned its seeks into label scans that
//! cost more than it freed: id lookups grew the process by 2,093 and 2,532
//! MB each once the declared `cedarWhorl` and `chestnutBark` indexes had gone.
//!
//! A statement past its share is refused by its own bound as its meter moves,
//! a mebibyte at a time, and by the reclaim at its line if it has not sized
//! since its share fell. One within its share is not refused there: refused
//! by its part of the room under the reclaim's target, which with the
//! structures alone past the target is nothing, every statement over the
//! share floor was refused at 80% of the ceiling with the block cache still
//! above its floor, and a refusal ends an explicit transaction. The cache
//! and the structures give way to it, and the high-water mark's stop is
//! what ends it.
//!
//! Here the process's memory is read through the governor's seam as a base
//! the test sets plus what the statements' meters, the results held for
//! their clients and the open transactions hold, so a statement that
//! materialises moves it as it would the process's. The graph holds a
//! declared index, an undeclared one, label memberships and adjacency, every
//! one of them reclaimable at this scale (the reclaim's small floor and hot
//! window are lowered). The server's log is read through a sink. The server
//! is configured as production is: TLS, a ceiling governed, no development
//! profile.

use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;
/// The ceiling: 1 GiB. Its reclaim line (the low-water mark) is 819.2 MiB,
/// its reclaim target 768 MiB and its high-water mark 921.6 MiB.
const CEILING_MB: u64 = 1024;

/// The process's memory, as the governor's reader sums it: a base the test
/// sets, and what statements and held results hold by their meters.
static BASE: AtomicU64 = AtomicU64::new(0);

static SERIAL: Mutex<()> = Mutex::new(());

fn read() -> Option<usize> {
    let held = BASE.load(Relaxed)
        + engram_graph::stmt_memory::statement_bytes()
        + engram_graph::stmt_memory::result_bytes()
        + engram_graph::stmt_memory::transaction_bytes();
    usize::try_from(held).ok()
}

/// The governor, started once for the process through the boot's own seam.
fn governed(cfg: &mut ServerConfig) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let mut first = ServerConfig::default();
        engram_server::govern_memory_reading(&mut first, Some(CEILING_MB * MIB), read);
        assert!(!first.memory_ceiling_unenforced && !first.memory_ceiling_off, "the ceiling is governed");
    });
    cfg.memory_ceiling_off = false;
    cfg.memory_ceiling_unenforced = false;
}

/// The process's memory read back at nothing, and the governor admitting
/// again, before a test begins: the governor is the process's.
fn calm() {
    use engram_graph::interp::{MEMORY_CEILING_REACHED, MEMORY_NARROWED, MEMORY_RSS_MB};
    BASE.store(0, Relaxed);
    let began = std::time::Instant::now();
    while (MEMORY_RSS_MB.load(Relaxed) >= CEILING_MB * 7 / 10
        || MEMORY_CEILING_REACHED.load(Relaxed)
        || MEMORY_NARROWED.load(Relaxed))
        && began.elapsed() < Duration::from_secs(10)
    {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The reclaim's small floor and hot window as this file sets them: every
/// structure reclaimable however small, and none hot. Put back when dropped.
struct Reclaimable(u64, u32);

impl Reclaimable {
    fn all() -> Reclaimable {
        Reclaimable(
            engram_graph::RECLAIM_SMALL_FLOOR.swap(1, Relaxed),
            engram_graph::RECLAIM_HOT_EPOCHS.swap(0, Relaxed),
        )
    }
}

impl Drop for Reclaimable {
    fn drop(&mut self) {
        engram_graph::RECLAIM_SMALL_FLOOR.store(self.0, Relaxed);
        engram_graph::RECLAIM_HOT_EPOCHS.store(self.1, Relaxed);
    }
}

/// A server governed as production is: TLS, no development profile, a
/// ceiling governed through the test's reader. Its host, the address it
/// serves and its listener's handle.
fn serve() -> (Host, std::net::SocketAddr, engram_server::host::ServerHandle) {
    let mut cfg = ServerConfig {
        security: Some(std::sync::Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        ..ServerConfig::default()
    };
    governed(&mut cfg);
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    (host, addr, handle)
}

/// A graph holding each kind of structure the reclaim may take: a declared
/// index, an undeclared one, label memberships and adjacency tables, each
/// built by a statement as a seek or a hop builds it.
fn structures(c: &mut engram_test_tls::Client) {
    c.query("UNWIND range(1, 20000) AS i CREATE (:Doc {k: i, u: i % 97, s: 'doc-' + toString(i)})-[:MIGRATES_TO]->(:Ref {k: i})")
        .expect("the fixture's nodes");
    c.query("CREATE INDEX doc_k FOR (n:Doc) ON (n.k)").expect("the declared index");
    assert_eq!(c.query("MATCH (n:Doc {k: 7}) RETURN n.k").expect("a seek"), vec![Value::List(vec![Value::Int(7)].into())]);
    c.query("MATCH (n:Doc) WHERE n.u = 7 RETURN count(n)").expect("an undeclared seek");
    c.query("MATCH (:Doc {k: 9})-[:MIGRATES_TO]->(r:Ref) RETURN r.k").expect("a hop");
    c.query("MATCH (r:Ref) WHERE r.k > 0 RETURN count(r)").expect("a label's members");
}

/// What the reclaim has let go of in all, by its counters: the block cache's
/// and every rung's.
fn let_go() -> u64 {
    use engram_server::counters::*;
    [
        &MEMORY_RECLAIMED_CACHE_BYTES,
        &MEMORY_RECLAIMED_UNDECLARED_INDEX_BYTES,
        &MEMORY_RECLAIMED_COLUMN_BYTES,
        &MEMORY_RECLAIMED_ADJACENCY_BYTES,
        &MEMORY_RECLAIMED_MEMBERSHIP_BYTES,
        &MEMORY_RECLAIMED_DECLARED_INDEX_BYTES,
    ]
    .iter()
    .map(|c| c.load(Relaxed))
    .sum()
}

/// The server's log lines, as a sink takes them.
#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _level: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// Puts the sink the test replaced back, however the test ends.
struct SinkGuard(Option<Option<std::sync::Arc<dyn engram_observe::log::LogSink>>>);

impl Drop for SinkGuard {
    fn drop(&mut self) {
        if let Some(was) = self.0.take() {
            engram_observe::log::set_sink(was);
        }
    }
}

/// The process's log taken by a sink of the test's until the guard is
/// dropped.
fn logged() -> (std::sync::Arc<Lines>, SinkGuard) {
    let lines = std::sync::Arc::new(Lines::default());
    let was = engram_observe::log::set_sink(Some(
        std::sync::Arc::clone(&lines) as std::sync::Arc<dyn engram_observe::log::LogSink>
    ));
    (lines, SinkGuard(Some(was)))
}

/// The statement a test grows its memory with: `n` maps collected.
fn collecting(n: u64) -> String {
    format!(
        "UNWIND range(1, {}) AS a UNWIND range(1, 1000) AS b RETURN size(collect({{i: a * 1000 + b}})) AS n",
        n / 1000
    )
}

/// The shape a line names [`collecting`]'s statement by.
const COLLECTING: &str = "UNWIND range(?, ?) AS a UNWIND range(?, ?) AS b RETURN size(collect({i: a * ? + b}))";

/// The bytes one map of [`collecting`]'s statement holds by its meter, read
/// from the growth line of a run of `n` maps with nothing pressing: what the
/// statement that follows is sized by.
fn bytes_a_map(c: &mut engram_test_tls::Client, lines: &Lines, n: u64) -> u64 {
    c.query(&collecting(n)).expect("the calibration's collect");
    let said = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let line = said
        .iter()
        .rev()
        .find(|l| l.contains(" statement grew rss by ") && l.contains(COLLECTING))
        .unwrap_or_else(|| panic!("the calibration's collect wrote no growth line: {said:#?}"));
    let peak: u64 = line
        .split(", meter peak ")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .and_then(|mb| mb.parse().ok())
        .unwrap_or_else(|| panic!("the calibration's growth line names no meter peak: {line}"));
    (peak * MIB / n).max(1)
}

/// A STATEMENT WITHIN ITS SHARE PAST THE RECLAIM LINE IS ANSWERED, THE
/// STRUCTURES GIVING WAY TO IT, AND EACH STEP AND ITS GROWTH LINE NAME IT
/// (the post-RC 3o review of ledger L-2055; L-2056's N1 and N2). The server
/// holds a declared index, an undeclared one, memberships and adjacency, and
/// idles at 68% of its ceiling besides: the reclaim's target, 75%, leaves
/// the statements 72 MiB under it, and the statement pool, the room under
/// the high-water mark, 225 MiB. A statement collects maps up to about 17%
/// of the ceiling by its meter, sized by a calibration run of the same
/// statement with nothing pressing: past the reclaim line, and within its
/// share. It is
/// answered, refused by no one; the reclaim lets go of the structures for
/// what is past the target, but no declared index, which the statement's
/// memory covers. Refused by its part of the room under the target, as this
/// file's test of the batch before had it, it was refused at 80% with the
/// structures held, and a refusal ends an explicit transaction. Each step
/// taken while it ran names it beside the step's line, by its shape; and its
/// growth line names its meter's peak.
#[test]
fn a_statement_within_its_share_past_the_reclaim_line_is_answered_and_the_structures_give_way_to_it() {
    use engram_server::counters::MEMORY_RECLAIMED_DECLARED_INDEX_BYTES;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _reclaimable = Reclaimable::all();
    let (lines, sink) = logged();
    let (host, addr, handle) = serve();
    calm();
    let mut c = engram_test_tls::connect(addr).expect("connect");
    structures(&mut c);
    // Sized at 85% of the ceiling with the process at 68%: midway between the
    // reclaim line (80%) and the high-water mark (90%), where its share ends.
    let a_map = bytes_a_map(&mut c, &lines, 400_000);
    let maps = (CEILING_MB * MIB * 17 / 100 / a_map).div_ceil(1000) * 1000;
    // At 68% of the ceiling with the structures held: under the reclaim line,
    // so nothing is let go of before the statement grows.
    BASE.store(CEILING_MB * MIB * 68 / 100, Relaxed);
    std::thread::sleep(Duration::from_millis(500));
    let before = let_go();
    let declared_before = MEMORY_RECLAIMED_DECLARED_INDEX_BYTES.load(Relaxed);
    let refused_before = engram_graph::stmt_memory::RECLAIM_LINE_REFUSALS.load(Relaxed);
    let grown = c.query(&collecting(maps));
    let after = let_go();
    let declared = MEMORY_RECLAIMED_DECLARED_INDEX_BYTES.load(Relaxed) - declared_before;
    let refused = engram_graph::stmt_memory::RECLAIM_LINE_REFUSALS.load(Relaxed) - refused_before;
    calm();
    // The structures answer as they did.
    let seek = c.query("MATCH (n:Doc {k: 11}) RETURN n.k");
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    drop(sink);
    let said = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let all = said.join("\n");
    let rows = grown.unwrap_or_else(|e| {
        panic!("a statement of {maps} maps of {a_map} bytes, within its share past the reclaim line, was refused: {e}\n{all}")
    });
    assert_eq!(rows, vec![Value::List(vec![Value::Int(maps as i64)].into())]);
    assert_eq!(refused, 0, "a statement within its share was refused at the reclaim line:\n{all}");
    assert!(after > before, "the structures did not give way to a statement within its share past the line:\n{all}");
    assert_eq!(declared, 0, "a declared index was let go of while the statement's memory covered the need:\n{all}");
    assert_eq!(seek.expect("the seek after"), vec![Value::List(vec![Value::Int(11)].into())]);
    assert!(
        said.iter().any(|l| l.contains(" memory reclaim step #") && l.contains(": statement 1 of ") && l.contains(COLLECTING)),
        "no reclaim step taken while the statement ran named it beside its line:\n{all}"
    );
    let grew: Vec<&String> = said.iter().filter(|l| l.contains(" statement grew rss by ") && l.contains(COLLECTING)).collect();
    assert!(
        grew.len() >= 2 && grew.iter().all(|l| l.contains(", meter peak ")),
        "the statement's growth line does not name its meter's peak: {grew:#?}"
    );
}
