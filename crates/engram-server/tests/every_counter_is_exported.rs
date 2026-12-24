#![allow(clippy::disallowed_methods)]
//! Prometheus metrics (the remediation plan's A9).
//!
//! * Every process-wide counter the workspace declares (`pub static NAME:
//!   AtomicU64`) is in the exposition. A counter added for a measurement and
//!   left out of it would be invisible to the operator it was added for — the
//!   same ratchet `every_lever_is_reachable_from_the_server.rs` keeps for
//!   levers.
//! * The exposition is well-formed Prometheus text: every sample follows its
//!   `# TYPE`, names are unique and legal, counters end `_total`.
//! * The listener answers `/metrics`, `/healthz` and 404 over real HTTP, and
//!   a client that trickles its request holds it up no longer than one
//!   request's deadline.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use engram_server::metrics::{render, spawn_metrics_listener};
use engram_store::Store;

fn crates_dir() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p
}

/// The C ABI's crate. Its counters are about its own boundary — handles
/// refused, panics caught — and it sits ABOVE the server, which cannot name
/// them: they are exposed by `engram_library_counter` instead, and held to
/// that by a test of their own below.
const C_ABI: &str = "engram-capi";

/// Every `pub static NAME: …AtomicU64 =` in the workspace's crate sources,
/// outside the C ABI's: a plain atomic, one alone on its line
/// (`Alone<AtomicU64>`), a count kept a part a thread (`PerThreadCount`), or
/// an array of either.
fn declared_counters() -> BTreeSet<String> {
    declared_under(crates_dir(), true)
}

/// Whether `ty`, a static's declared type, is a counter's.
fn is_counter(ty: &str) -> bool {
    let ty = ty.trim_start_matches('[');
    ["AtomicU64", "std::sync::atomic::AtomicU64", "Alone<AtomicU64>", "crate::Alone<AtomicU64>", "PerThreadCount"]
        .iter()
        .any(|t| ty.starts_with(t))
}

/// Every counter declared `pub static NAME: … =` under `root`.
fn declared_under(root: PathBuf, skip_c_abi: bool) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name != "target" && name != "tests" && name != "benches" && !(skip_c_abi && name == C_ABI) {
                    stack.push(p);
                }
            } else if p.extension().is_some_and(|x| x == "rs") {
                let text = std::fs::read_to_string(&p).unwrap_or_default();
                for line in text.lines() {
                    let Some(rest) = line.trim_start().strip_prefix("pub static ") else {
                        continue;
                    };
                    let Some((name, ty)) = rest.split_once(':') else { continue };
                    if is_counter(ty.trim_start()) {
                        out.insert(name.trim().to_string());
                    }
                }
            }
        }
    }
    out
}

#[test]
fn every_counter_of_the_c_abi_is_one_its_own_exposition_reads() {
    // The exemption above is only honest if the C ABI's counters are
    // exposed somewhere: each one must be read by `counters::read`, which is
    // what `engram_library_counter` answers from.
    let mut src = crates_dir();
    src.push(C_ABI);
    src.push("src");
    let declared = declared_under(src.clone(), false);
    assert!(
        declared.len() >= 5,
        "the scan found only {} counters in the C ABI — the declaration shape must have changed",
        declared.len()
    );
    src.push("safe/observe.rs");
    let table = std::fs::read_to_string(&src).expect("the C ABI's counter table");
    let read = table
        .split_once("pub fn read(")
        .map(|(_, after)| after)
        .and_then(|after| after.split_once("\n    }\n").map(|(body, _)| body))
        .expect("the function that reads a counter by its number");
    let unread: Vec<&String> = declared.iter().filter(|n| !read.contains(&format!("&{n},"))).collect();
    assert!(
        unread.is_empty(),
        "these counters are declared in the C ABI and `engram_library_counter` cannot read them, so \
         no host can see them:\n  {}",
        unread.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n  ")
    );
}

#[test]
fn every_declared_counter_is_in_the_exposition() {
    let declared = declared_counters();
    assert!(
        declared.len() > 60,
        "the scan found only {} counters — the declaration shape must have changed",
        declared.len()
    );
    let mut src = crates_dir();
    src.push("engram-server/src/metrics.rs");
    let registry = std::fs::read_to_string(&src).expect("metrics.rs");
    let missing: Vec<&String> = declared
        .iter()
        .filter(|n| !registry.contains(&format!("::{n})")) && !registry.contains(&format!("::{n}\n")))
        .collect();
    assert!(
        missing.is_empty(),
        "these process-wide counters are declared but not exported by `metrics.rs`, so no \
         operator can see them:\n  {}",
        missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n  ")
    );
}

#[test]
fn the_exposition_is_well_formed_prometheus_text() {
    let store = Store::new();
    let text = render(Some(&store));
    let mut typed: Option<(String, String)> = None;
    let mut names = BTreeSet::new();
    let mut samples = 0;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest.split_once(' ').expect("# TYPE name kind");
            assert!(matches!(kind, "counter" | "gauge"), "{line}");
            assert!(names.insert(name.to_string()), "{name} is declared twice");
            assert!(
                name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{name} is not a legal metric name"
            );
            if kind == "counter" {
                assert!(name.ends_with("_total"), "counter {name} must end _total");
            }
            typed = Some((name.to_string(), kind.to_string()));
            continue;
        }
        if line.starts_with("# HELP ") {
            continue;
        }
        let (series, value) = line.rsplit_once(' ').expect("series value");
        let name = series.split('{').next().expect("name");
        assert_eq!(
            Some(name),
            typed.as_ref().map(|t| t.0.as_str()),
            "a sample must follow its own # TYPE: {line}"
        );
        value.parse::<u64>().unwrap_or_else(|_| panic!("not an integer sample: {line}"));
        samples += 1;
    }
    assert!(samples >= names.len(), "every metric has a sample");
    for want in [
        "engram_store_txn_conflicts_total",
        "engram_log_fsyncs_total",
        "engram_warm_vector_indexes_total",
        "engram_store_commit_ts",
        "engram_store_log_earliest",
        "engram_store_view_floor",
        "engram_statements_in_flight",
    ] {
        assert!(names.contains(want), "{want} is exported");
    }
    assert!(text.contains("engram_bolt_won_at_total{attempt=\"1\"}"));
    // Without a store, the store gauges are simply absent.
    assert!(!render(None).contains("engram_store_commit_ts"));
}

/// A connection the wire refused is counted by why (the owner's decision of
/// 2026-10-17, item 50): a message past its byte cap, a value nested past
/// the depth limit, bytes that do not decode, a message no state accepts,
/// and a peer that is not Bolt or offers no version this server speaks. The
/// log names only the first five refusals of a process and every
/// thousandth, so the cause of the sixth to the 999th was in no line and no
/// counter.
#[test]
fn a_dropped_connection_is_counted_by_its_cause() {
    let text = render(None);
    for cause in ["byte_cap", "depth", "decode", "protocol", "handshake"] {
        let series = format!("engram_server_connection_wire_refusals_by_cause_total{{cause=\"{cause}\"}} ");
        assert!(text.lines().any(|l| l.starts_with(&series)), "no series counts the wire refusals of cause {cause}");
    }
}

fn get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).expect("connect");
    write!(s, "GET {path} HTTP/1.1\r\nHost: test\r\n\r\n").expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

#[test]
fn the_listener_serves_metrics_health_and_404() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    spawn_metrics_listener(listener, Store::new()).expect("spawn");
    let m = get(addr, "/metrics");
    assert!(m.starts_with("HTTP/1.1 200 OK\r\n"), "{m}");
    assert!(m.contains("Content-Type: text/plain; version=0.0.4"), "{m}");
    assert!(m.contains("# TYPE engram_store_txn_conflicts_total counter"));
    let body = m.split("\r\n\r\n").nth(1).expect("a body");
    let len: usize = m
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .expect("a length")
        .trim()
        .parse()
        .expect("a number");
    assert_eq!(body.len(), len);
    let h = get(addr, "/healthz");
    assert!(h.starts_with("HTTP/1.1 200 OK\r\n") && h.ends_with("ok\n"), "{h}");
    // Each statement shape's own response times (ledger L-2353).
    let s = get(addr, "/statement-shapes");
    assert!(s.starts_with("HTTP/1.1 200 OK\r\n") && s.contains("Content-Type: application/json"), "{s}");
    assert!(s.contains("{\"sketch\":") && s.contains("\"other\":{\"read\":{\"count\":"), "{s}");
    let n = get(addr, "/nothing");
    assert!(n.starts_with("HTTP/1.1 404"), "{n}");
    // Query strings are ignored, not refused.
    assert!(get(addr, "/metrics?x=1").starts_with("HTTP/1.1 200 OK"));
}

/// A client that sends its request a byte at a time, each byte inside the
/// read timeout, held the listener — which answers one connection at a time
/// — for as long as it kept sending: up to the 8 KiB a request head may be,
/// at up to five seconds a byte. A liveness probe on `/healthz` went
/// unanswered meanwhile, and an orchestrator restarts a healthy server whose
/// probe fails. Each request is now held to one deadline from its accept,
/// however its bytes arrive.
#[test]
fn a_client_that_trickles_its_request_does_not_hold_up_the_health_check() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    spawn_metrics_listener(listener, Store::new()).expect("spawn");
    let stop = Arc::new(AtomicBool::new(false));
    let trickler = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).expect("connect");
            // A request head that never ends, a byte every half second.
            for b in b"GET /metrics HTTP/1.1\r\nX-Slow: ".iter().chain(std::iter::repeat(&b'x')) {
                if stop.load(Ordering::Relaxed) || s.write_all(&[*b]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        })
    };
    // The trickler's connection is the one being answered.
    std::thread::sleep(Duration::from_millis(300));
    let started = Instant::now();
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(15))).expect("timeout");
    write!(s, "GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n").expect("write");
    let mut out = String::new();
    let read = s.read_to_string(&mut out);
    let waited = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    trickler.join().expect("the trickler");
    assert!(
        read.is_ok() && out.starts_with("HTTP/1.1 200 OK\r\n") && out.ends_with("ok\n"),
        "the health check went unanswered for {waited:?} behind a client trickling its request: {read:?} {out:?}"
    );
    assert!(waited < Duration::from_secs(10), "the health check waited {waited:?} behind a trickling client");
}

#[test]
fn values_written_are_counted_by_their_tag() {
    let g = engram_graph::Graph::new(Store::new(), engram_key::Realm(1), engram_key::Namespace(1));
    let props = std::collections::BTreeMap::from([
        ("n".to_string(), engram_cypher::Value::Int(1)),
        ("s".to_string(), engram_cypher::Value::Str("x".into())),
        ("f".to_string(), engram_cypher::Value::Float(0.5)),
    ]);
    g.create_node(&["T".to_string()], &props).expect("node");
    let text = render(None);
    for tag in ["INT64", "STRING", "FLOAT64"] {
        let line = text
            .lines()
            .find(|l| l.starts_with(&format!("engram_values_written_total{{tag=\"{tag}\"}} ")))
            .unwrap_or_else(|| panic!("no {tag} series in:
{text}"));
        let n: u64 = line.rsplit_once(' ').and_then(|(_, v)| v.parse().ok()).expect("a count");
        assert!(n >= 1, "{line}");
    }
}
