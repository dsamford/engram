#![allow(clippy::disallowed_methods)]
//! A start says on its metrics which persisted range-index sidecars it
//! adopted, and why it refused the others (ledger L-2154).
//!
//! Every adoption and refusal of a range-index sidecar was counted only by
//! `counted!`, a test instrument that records nothing in a serving build,
//! and a refusal for the graph's commits since its open was counted by
//! nothing at all. A loaded server's boot of 15:48Z on build 1034 adopted its
//! derived sidecar and none of the about 493 range-index sidecars persisted
//! over the same set, and no line or metric said why. Now each adoption, and
//! each refusal by its reason, is a counter on the metrics endpoint.
//!
//! Here a paged store's declared index is persisted by an idle server; the
//! next start adopts it, and the metrics say so; a write sealed into a
//! segment after the file moves the graph's set, and the start after that
//! adopts it over the set it records, caught up over the write (ledger
//! L-2225), which the metrics say too; and a start after more was written
//! than a catch-up re-reads in a build's time refuses it for that reason. Over TLS, the
//! servers configured as production's are.

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::pki;

fn scratch(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("engram-sidecar-metrics-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(p.join("paged")).expect("scratch dir");
    p
}

/// A paged server over `dir/paged`, its tick a fifth of a second, persisting
/// its declared range indexes or not.
struct Served {
    host: Host,
    handle: ServerHandle,
    addr: SocketAddr,
}

impl Served {
    fn start(dir: &Path, persist_indexes: bool) -> Served {
        let paged = dir.join("paged");
        let (store, cache) = Store::open_paged_dir(&paged, 8 << 20).expect("open paged");
        let cfg = ServerConfig {
            security: Some(Arc::new(
                SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
            )),
            workers: 2,
            compact_after_segments: usize::MAX,
            maintenance_tick: Duration::from_millis(200),
            paged_dir: Some(paged),
            paged_spill_cache: Some(cache),
            persist_indexes_at_seal: persist_indexes,
            ..ServerConfig::default()
        };
        let host = Host::start(
            move || (store, Realm(1), Namespace(1)),
            cfg,
            HostOptions {
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
        )
        .expect("the server boots");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = host.serve(listener).expect("serve");
        Served { host, handle, addr }
    }

    fn stop(self) {
        self.handle.shutdown(Duration::from_secs(10));
        let report = self.host.shutdown(Duration::from_secs(10));
        assert!(report.still_running.is_empty(), "{report:?}");
    }
}

/// The range-index sidecars in `dir/paged`, by name.
fn sidecars(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir.join("paged"))
        .expect("read the directory")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("idx-") && n.ends_with(".idx"))
        .collect();
    out.sort();
    out
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "{what} within 30 s");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The value of the metric `name` on the metrics endpoint's text, or `None`
/// when the endpoint does not name it.
fn metric(name: &str) -> Option<u64> {
    let text = engram_server::metrics::render(None);
    text.lines()
        .find_map(|l| l.strip_prefix(name).and_then(|rest| rest.strip_prefix(' ')))
        .and_then(|v| v.trim().parse().ok())
}

/// The metric `name`, which the endpoint must name.
fn named(name: &str) -> u64 {
    metric(name).unwrap_or_else(|| {
        panic!("the metrics endpoint names no `{name}`: a start's adoptions and refusals of range-index sidecars are said nowhere a serving build reads")
    })
}

/// A START SAYS WHICH SIDECARS IT ADOPTED, AND WHY IT REFUSED ONE. A start
/// over a store whose declared index an idle server persisted adopts it,
/// and the endpoint's adoption count rises; a start after a write sealed
/// into a segment past the file adopts it over the set it records (ledger
/// L-2225), and the endpoint's counts of adoptions over an older set and of
/// the ids caught up rise, its count of refusals for the set moving not; a
/// start after a thousand nodes more sealed past the file — more than a
/// catch-up re-reads in the time a build of the label's 201 members takes —
/// refuses it for that reason, and that count rises. Every reason a file of
/// an older set is refused for is named on the endpoint.
#[test]
fn a_start_counts_on_its_metrics_the_sidecars_it_adopted_and_those_it_refused_by_reason() {
    let dir = scratch("metrics");
    // Loaded and checkpointed by a server that persists no range index; then
    // an idle one persists the declared index the warm built.
    let loader = Served::start(&dir, false);
    let mut c = engram_test_tls::connect(loader.addr).expect("connect");
    c.run("CREATE INDEX p_k FOR (n:P) ON (n.k)").expect("the index");
    c.run("UNWIND range(1, 200) AS i CREATE (:P {k: i})").expect("rows of the label");
    c.run("CALL engram.checkpoint()").expect("a checkpoint: the tail sealed and spilled");
    drop(c);
    loader.stop();
    let idle = Served::start(&dir, true);
    wait_until("an idle tick persisting the declared range index", || !sidecars(&dir).is_empty());
    idle.stop();

    // A start that adopts it.
    let adopted = named("engram_range_sidecars_adopted_total");
    let moved = named("engram_range_sidecars_refused_set_moved_total");
    let next = Served::start(&dir, false);
    let mut c = engram_test_tls::connect(next.addr).expect("connect");
    assert_eq!(c.run("MATCH (n:P {k: 7}) RETURN n.k").expect("a read"), 1, "the restarted server answers");
    let adopted_now = named("engram_range_sidecars_adopted_total") - adopted;
    // A write sealed past the file: the graph's set moves.
    c.run("CREATE (:P {k: 1000})").expect("a write past the file");
    c.run("CALL engram.checkpoint()").expect("a checkpoint: the write sealed into a segment");
    drop(c);
    next.stop();

    // A start that adopts it over the set it records, caught up.
    let adopted = named("engram_range_sidecars_adopted_total");
    let older = named("engram_range_sidecars_adopted_older_total");
    let caught_up_ids = named("engram_range_sidecars_caught_up_ids_total");
    let caught_up = Served::start(&dir, false);
    let mut c = engram_test_tls::connect(caught_up.addr).expect("connect");
    assert_eq!(c.run("MATCH (n:P {k: 1000}) RETURN n.k").expect("a read"), 1, "the server after the write answers");
    let moved_now = named("engram_range_sidecars_refused_set_moved_total") - moved;
    let adopted_after = named("engram_range_sidecars_adopted_total") - adopted;
    let older_now = named("engram_range_sidecars_adopted_older_total") - older;
    let caught_up_ids_now = named("engram_range_sidecars_caught_up_ids_total") - caught_up_ids;
    // A thousand nodes more, of another label, sealed past the file.
    c.run("UNWIND range(1, 1000) AS i CREATE (:Q {k: i})").expect("more writes past the file");
    c.run("CALL engram.checkpoint()").expect("a checkpoint: the writes sealed into a segment");
    drop(c);
    caught_up.stop();

    // A start that refuses it, saying why.
    let past_cost = named("engram_range_sidecars_refused_catch_up_past_cost_total");
    let refused = Served::start(&dir, false);
    let mut c = engram_test_tls::connect(refused.addr).expect("connect");
    assert_eq!(c.run("MATCH (n:P {k: 1000}) RETURN n.k").expect("a read"), 1, "the server after the writes answers");
    let past_cost_now = named("engram_range_sidecars_refused_catch_up_past_cost_total") - past_cost;
    // The other reasons an older set's file is refused for, named.
    let _ = named("engram_range_sidecars_refused_store_behind_stamp_total");
    let _ = named("engram_range_sidecars_refused_older_set_gone_total");
    drop(c);
    refused.stop();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(adopted_now >= 1, "the start over the persisted index adopted it, and the endpoint counted no adoption");
    assert!(
        adopted_after >= 1 && older_now >= 1,
        "the start after a write sealed past the file did not adopt it over the set it records, or the endpoint \
         counted no adoption over an older set"
    );
    assert!(caught_up_ids_now >= 1, "the endpoint counted no id caught up over the write past the file");
    assert_eq!(moved_now, 0, "the start that adopted the file over the set it records counted it refused as moved");
    assert!(
        past_cost_now >= 1,
        "the start after more was written past the file than a catch-up re-reads in a build's time counted no \
         refusal for it"
    );
}
