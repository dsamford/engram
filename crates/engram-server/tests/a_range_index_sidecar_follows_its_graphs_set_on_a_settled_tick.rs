#![allow(clippy::disallowed_methods)]
//! A declared range index's sidecar records the sealed set of its graph it
//! was written over, and a start adopts it only while that is still the
//! graph's set (remediation plan M39, from NEW-5). The server wrote it only
//! on a QUIESCENT tick — a non-empty tail unchanged across two ticks — so a
//! sidecar the set moved past stayed stale until the next write burst
//! settled, and a restart in that window rebuilt every range index:
//!
//! - a compaction that runs after the last quiescent tick's persist (the
//!   cadence floor, or one the persist ran beside) moves every graph's set;
//! - a file the store no longer adopts — written in an earlier format, or in
//!   the clear without its binding — is refused at every start, and a store
//!   nobody writes has no quiescent tick to replace it.
//!
//! The settled tick that re-stamps the derived sidecar — each graph's set
//! unmoved and nothing of it committed for a whole tick, which an idle store
//! reaches — now writes a graph's declared range indexes too, when the file
//! of one names a set other than the graph's or is not one a start adopts
//! (the follow-ups L-729 and L-740).

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::{KeyView, Store, with_key_view};
use engram_test_tls::pki;

fn scratch(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("engram-range-sidecar-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(p.join("paged")).expect("scratch dir");
    p
}

/// A paged server over `dir/paged`, booted through a [`Host`] so it can be
/// stopped and started again over the directory.
struct Served {
    host: Host,
    handle: ServerHandle,
    addr: SocketAddr,
    /// The store it serves, as its open left it.
    store: Store,
}

impl Served {
    /// Serve `dir/paged`, its tick half a second, compacted by the cadence
    /// floor every `compact_every` when given.
    fn start(dir: &Path, compact_every: Option<Duration>) -> Served {
        let paged = dir.join("paged");
        let (store, cache) = Store::open_paged_dir(&paged, 8 << 20).expect("open paged");
        let cfg = ServerConfig {
            security: Some(Arc::new(
                SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
            )),
            workers: 2,
            compact_after_segments: usize::MAX,
            compact_max_interval: compact_every,
            maintenance_tick: Duration::from_millis(500),
            paged_dir: Some(paged),
            paged_spill_cache: Some(cache),
            ..ServerConfig::default()
        };
        let served = store.clone();
        let host = Host::start(
            move || (served, Realm(1), Namespace(1)),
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
        Served { host, handle, addr, store }
    }

    fn stop(self) {
        self.handle.shutdown(Duration::from_secs(10));
        let report = self.host.shutdown(Duration::from_secs(10));
        assert!(report.still_running.is_empty(), "{report:?}");
    }

    /// The graph the server serves, over its store.
    fn graph(&self) -> Graph {
        Graph::new(self.store.clone(), Realm(1), Namespace(1))
    }
}

/// The range-index sidecar of the default graph, and the sealed set its
/// header records — `None` for a file a start would not adopt.
fn sidecar(dir: &Path) -> Option<(PathBuf, Option<u64>)> {
    let rd = std::fs::read_dir(dir.join("paged")).ok()?;
    let path = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "idx") && p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("idx-")))?;
    let bytes = std::fs::read(&path).ok()?;
    let adopted = [&b"ENGRIDWP"[..], b"ENGRIDWQ"];
    let set = (bytes.len() >= 16 && adopted.iter().any(|magic| bytes.starts_with(magic)))
        .then(|| u64::from_le_bytes(bytes[8..16].try_into().expect("8")));
    Some((path, set))
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "{what} within 30 s");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A declared index over `:P(k)`, rows of it, and the server's quiescent
/// tick's sidecar: what each test starts from.
fn indexed(addr: SocketAddr, dir: &Path) -> engram_test_tls::Client {
    let mut c = engram_test_tls::connect(addr).expect("connect");
    c.run("CREATE INDEX p_k FOR (n:P) ON (n.k)").expect("the index");
    c.run("UNWIND range(1, 200) AS i CREATE (:P {k: i})").expect("rows");
    wait_until("the quiescent tick's sidecar", || sidecar(dir).is_some_and(|(_, set)| set.is_some()));
    c
}

/// After an upgrade, a sidecar in a format the store no longer adopts is
/// refused at every start; on a store nobody writes nothing replaced it.
/// Here the file is put back as an earlier build wrote one, and the server
/// started again over it, read and never written: the settled tick writes it
/// again, in the format a start adopts, over the graph's set.
#[test]
fn an_idle_store_after_an_upgrade_rewrites_its_range_index_sidecar_on_a_settled_tick() {
    let dir = scratch("upgrade");
    let first = Served::start(&dir, None);
    drop(indexed(first.addr, &dir));
    first.stop();
    let (path, _) = sidecar(&dir).expect("the sidecar");
    let mut earlier = b"ENGRIDVP".to_vec();
    earlier.extend_from_slice(&[0u8; 64]);
    std::fs::write(&path, &earlier).expect("an earlier build's sidecar");
    let upgraded = Served::start(&dir, None);
    let mut c = engram_test_tls::connect(upgraded.addr).expect("connect");
    c.run("MATCH (n:P) WHERE n.k = 7 RETURN n.k").expect("a read");
    let graph = upgraded.graph();
    wait_until("an idle store's settled tick rewriting the sidecar in the current format over the graph's set", || {
        sidecar(&dir).is_some_and(|(_, set)| set == Some(graph.derived_set_id()))
    });
    drop(c);
    upgraded.stop();
}

/// A compaction after the last persist — the cadence floor, on a store
/// nobody writes again — moves the graph's set past the one the sidecar
/// records, and a restart would rebuild the index. Here a checkpoint seals
/// and spills a second segment, which no quiescent tick follows, and the
/// cadence floor merges the two. Either the compaction carries the sidecar
/// to the set it left (ledger L-2131), when a settled tick wrote it over the
/// two segments first, or the settled tick after it writes the sidecar
/// again, over that set: either way its set, carried, is the graph's.
#[test]
fn a_compaction_after_the_last_quiescent_tick_leaves_the_range_index_sidecar_served_after_a_restart() {
    let dir = scratch("compacted");
    let served = Served::start(&dir, Some(Duration::from_secs(1)));
    let mut c = indexed(served.addr, &dir);
    let (_, first) = sidecar(&dir).expect("the sidecar");
    let graph = served.graph();
    c.run("UNWIND range(201, 400) AS i CREATE (:P {k: i})").expect("more rows");
    c.run("CALL engram.checkpoint()").expect("a checkpoint: a second segment, spilled");
    wait_until("the cadence floor's compaction, which moves the graph's set", || {
        served.store.segment_count() == 1 && Some(graph.derived_set_id()) != first
    });
    wait_until("the sidecar written over the set the compaction left, or carried to it", || {
        sidecar(&dir).is_some_and(|(_, set)| {
            set.map(|s| served.store.carried_index_set(Realm(1), Namespace(1), s)) == Some(graph.derived_set_id())
        })
    });
    drop(c);
    served.stop();
    // And a restart takes it up, over the set the graph holds. The file is
    // the declared label's index over the property (ledger L-1958):
    // `idx-<coordinate>-<property>-<label>.idx`.
    let (path, _) = sidecar(&dir).expect("the sidecar");
    let name = path.file_stem().expect("a name").to_string_lossy().into_owned();
    let mut tokens = name.rsplit('-').map(|t| t.parse::<u32>().expect("a token"));
    let (label, token) = (tokens.next().expect("its label"), tokens.next().expect("its property"));
    let restarted = Served::start(&dir, None);
    let (adopted, named) = with_key_view(KeyView::statement((Realm(1), Namespace(1)), &[]), || {
        let g = restarted.graph();
        (
            restarted
                .store
                .persisted_scoped_index_with_set(Realm(1), Namespace(1), label, token)
                .map(|(_, set)| set),
            (g.label_token_peek("P"), g.prop_token_peek("k")),
        )
    });
    assert_eq!(named, (Some(label), Some(token)), "the sidecar is `:P`'s index over `k`");
    assert_eq!(
        adopted,
        Some(restarted.graph().derived_set_id()),
        "the restart's sidecar is over the graph's set, so its index is served and not rebuilt"
    );
    restarted.stop();
}
