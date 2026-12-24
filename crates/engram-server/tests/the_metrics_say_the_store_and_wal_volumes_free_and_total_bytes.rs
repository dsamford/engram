#![allow(clippy::disallowed_methods)]
//! The metrics endpoint says the store's volume's and the write-ahead log's
//! volume's free and total bytes, and what the store holds on disk (ledger
//! L-2168).
//!
//! The platform's monitoring (ENG-MON.1) alerts when the store's volume has
//! less free than twice the store: a full paged compaction writes the whole
//! store again before it unlinks its inputs. The compaction's room guard
//! read the volume's free bytes and said only a refusal, and on 2026-11-04
//! the disk a loaded server's volume shared filled under its compaction churn and
//! production was down about 9.5 h, with no figure a monitor could have
//! alerted on. The maintenance tick now samples the figures, and the
//! endpoint exports them.
//!
//! Here a paged server, its log in a directory of its own and the store's
//! volume read through the fault hook as holding a known free figure,
//! serves writes over TLS, configured as production's is, and its metrics
//! listener on loopback; a scrape of `GET /metrics` names each figure. The
//! listener serves plaintext HTTP by its own rule, refused off loopback
//! unless the configuration allows plaintext there, and asks nobody who they
//! are, so the scrape is a plain socket, as a monitor's is. Before any tick
//! has read a volume the endpoint gives none of the figures: given as 0, a
//! server with no paged store, or with its log beside the data, reported a
//! volume a monitor could not tell from a full one.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

/// The free bytes the fault hook says the volumes hold: 7 GiB and a little.
const FREE: u64 = (7 << 30) + 12_345;

fn scratch(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("engram-volume-metrics-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(p.join("paged")).expect("scratch dir");
    p
}

/// The five figures, by name.
const FIGURES: [&str; 5] = [
    "engram_store_volume_free_bytes",
    "engram_store_volume_total_bytes",
    "engram_store_bytes",
    "engram_wal_volume_free_bytes",
    "engram_wal_volume_total_bytes",
];

/// The page the metrics listener at `addr` answers `GET /metrics` with.
fn scrape(addr: SocketAddr) -> String {
    let mut s = TcpStream::connect(addr).expect("connect to the metrics listener");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("the scrape");
    let mut page = String::new();
    let _ = s.read_to_string(&mut page);
    assert!(page.starts_with("HTTP/1.1 200"), "the metrics listener did not answer its scrape: {page:?}");
    page
}

/// The value of the metric `name` on a page of the endpoint.
fn metric(page: &str, name: &str) -> Option<u64> {
    page.lines()
        .find_map(|l| l.strip_prefix(name).and_then(|rest| rest.strip_prefix(' ')))
        .and_then(|v| v.trim().parse().ok())
}

/// A loopback port nothing listens on now, for the server's metrics
/// listener, which binds the address it is given.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr").port()
}

/// THE STORE'S AND THE LOG'S VOLUMES ARE ON THE METRICS. Within a few
/// ticks of a paged server's start the endpoint gives the store's volume's
/// free bytes as the volume reads them, its total, the store's bytes on
/// disk — its segments and sidecars once a checkpoint has spilled them —
/// and the log volume's free and total bytes.
#[test]
fn the_store_and_log_volumes_free_and_total_bytes_and_the_stores_bytes_are_on_the_metrics() {
    // No tick has read a volume in this process yet: none is given.
    let unsampled = engram_server::metrics::render(None);
    let given: Vec<&str> = FIGURES.iter().copied().filter(|n| metric(&unsampled, n).is_some()).collect();
    assert!(given.is_empty(), "the endpoint gave volume figures no tick had read: {given:?}");

    let dir = scratch("volumes");
    let paged = dir.join("paged");
    let wal = dir.join("wal");
    std::fs::create_dir_all(&wal).expect("the log's directory");
    engram_store::set_volume_free_space_for_test(Some(|_| Ok(FREE)));
    let (store, cache) = Store::open_paged_dir(&paged, 8 << 20).expect("open paged");
    let cfg = ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        compact_after_segments: usize::MAX,
        maintenance_tick: Duration::from_millis(100),
        paged_dir: Some(paged.clone()),
        paged_spill_cache: Some(cache),
        wal_dir: Some(wal.to_string_lossy().into_owned()),
        metrics_addr: Some(format!("127.0.0.1:{}", free_port())),
        ..ServerConfig::default()
    };
    let metrics_at: SocketAddr = cfg.metrics_addr.as_deref().expect("set").parse().expect("an address");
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
    let mut c = engram_test_tls::connect(addr).expect("connect");
    c.run("UNWIND range(1, 500) AS i CREATE (:Doc {k: i, body: 'some text to hold on disk'})").expect("writes");
    c.run("CALL engram.checkpoint()").expect("a checkpoint: the tail sealed and spilled");
    let on_disk: u64 = std::fs::read_dir(&paged)
        .expect("the store's directory")
        .filter_map(Result::ok)
        .filter_map(|e| e.metadata().ok())
        .filter(std::fs::Metadata::is_file)
        .map(|m| m.len())
        .sum();
    let deadline = Instant::now() + Duration::from_secs(30);
    let read = || {
        let page = scrape(metrics_at);
        (
            metric(&page, FIGURES[0]),
            metric(&page, FIGURES[1]),
            metric(&page, FIGURES[2]),
            metric(&page, FIGURES[3]),
            metric(&page, FIGURES[4]),
        )
    };
    let mut seen = read();
    // Until every figure asserted below is there: the tick samples the
    // store's volume and the log's in turn, so a scrape between the two (gate
    // 473b) saw the store's bytes and no log figure yet.
    while !(seen.0.is_some()
        && seen.1.is_some()
        && seen.2.is_some_and(|b| b >= on_disk)
        && seen.3.is_some()
        && seen.4.is_some())
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(50));
        seen = read();
    }
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    engram_store::set_volume_free_space_for_test(None);
    let _ = std::fs::remove_dir_all(&dir);

    let (free, total, bytes, wal_free, wal_total) = seen;
    assert_eq!(free, Some(FREE), "the store's volume's free bytes, as its volume reads them");
    assert!(total.is_some_and(|t| t > 0), "the store's volume's total bytes: {total:?}");
    assert!(on_disk > 0, "the fixture: the checkpoint spilled the writes");
    assert!(
        bytes.is_some_and(|b| b >= on_disk),
        "the store's bytes on disk: {bytes:?}, where its directory holds {on_disk} bytes of files"
    );
    assert_eq!(wal_free, Some(FREE), "the log's volume's free bytes");
    assert!(wal_total.is_some_and(|t| t > 0), "the log's volume's total bytes: {wal_total:?}");
}
