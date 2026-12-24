#![allow(clippy::disallowed_methods)]
//! A graph dropped and opened again keeps its commit point and its commit
//! sequence (remediation plan L8, the follow-up to H6).
//!
//! A bookmark names the graph's own last commit and an algorithm's `asOf`
//! its own commit count, so that nothing another tenant does moves either.
//! Both are counted in memory, in the graph — and once the server bounds the
//! graphs it holds open, a graph nobody is using is dropped when enough other
//! coordinates are named. Opened again it began at the store's clock and at
//! zero: the tenant's next bookmark moved without a commit of its own, to a
//! point that counted every other graph's commits since, and its `asOf` went
//! back. The server keeps both for a graph it drops now, and the next graph
//! of that coordinate goes on from them.
//!
//! A coordinate that has committed nothing since the server started has no
//! commit to go on from, and keeps the point the server started at: across
//! its first open, however late that is, and across every drop after. Were
//! its graph opened at the store's clock, a tenant that only reads would see
//! its bookmark move with every other tenant's commits each time its graph
//! was dropped — the same leak, for the tenant with the least to hide it.
//!
//! Every graph here is a namespace of one realm, each declared in the
//! server's configuration: a realm's idle graphs make room for its own, so
//! the other graphs that drop one, and whose commits move the store's clock,
//! are its realm's other namespaces.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, counters, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x08, 0x08, 0x05, 0x00, 0x02, 0x04, 0x04, 0x00, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x00, 0x00,
];

/// The namespaces the other graphs commit in, one each. A run of them needs
/// a handful; one that walks past the last fails, as one that runs out its
/// twenty seconds does.
const OTHERS: Range<i64> = 100..500;

/// A server with room for one idle graph, serving the default graph and
/// namespaces 4, 5, 6 and [`OTHERS`] of its realm, with authentication off
/// and the harness's TLS, as a deployment's is configured.
fn serve() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut text = pki().unauthenticated_config();
    for ns in [4, 5, 6].into_iter().chain(OTHERS) {
        text.push_str(&format!("\n[[namespace]]\nrealm = 1\nnamespace = {ns}\n"));
    }
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        resident_graphs: 1,
        workers: 1,
        read_timeout: Some(Duration::from_secs(20)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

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

fn read_one(sock: &mut Stream) -> (u8, Vec<Pack>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("a message");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return (tag, fields);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A session bound to `(1, ns)`, over TLS.
fn session(addr: SocketAddr, ns: i64) -> Stream {
    let mut s = engram_test_tls::stream(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version");
    s.write_all(&msg(0x01, vec![map(&[("realm", Value::Int(1)), ("namespace", Value::Int(ns))])]))
        .expect("hello");
    assert_eq!(read_one(&mut s).0, 0x70, "HELLO");
    s.write_all(&msg(0x6A, vec![map(&[])])).expect("logon");
    assert_eq!(read_one(&mut s).0, 0x70, "LOGON");
    s
}

/// RUN and PULL `q`: its records and the bookmark it ended on.
fn query(s: &mut Stream, q: &str) -> (Vec<Vec<Value>>, String) {
    s.write_all(&msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])]))
        .expect("run");
    assert_eq!(read_one(s).0, 0x70, "RUN `{q}`");
    s.write_all(&msg(0x3F, vec![map(&[("n", Value::Int(-1))])])).expect("pull");
    let mut rows = Vec::new();
    loop {
        let (tag, fields) = read_one(s);
        let first = fields.into_iter().next().map(|f| f.into_value());
        match (tag, first) {
            (0x71, Some(Ok(Value::List(items)))) => rows.push(items.to_vec()),
            (0x70, Some(Ok(Value::Map(meta)))) => {
                let bookmark = match meta.get("bookmark") {
                    Some(Value::Str(b)) => b.clone(),
                    other => panic!("`{q}` ended on no bookmark: {other:?}"),
                };
                return (rows, bookmark);
            }
            (tag, other) => panic!("PULL `{q}` answered {tag:#x}: {other:?}"),
        }
    }
}

fn goodbye(mut s: Stream) {
    let _ = s.write_all(&msg(0x02, vec![]));
    drop(s);
}

const AS_OF: &str = "CALL engram.algo.wcc.stats({nodeLabels: ['N'], relationshipTypes: ['R']}) \
                     YIELD asOf RETURN asOf";

/// What namespace 5 is told: the bookmark a read ends on, and the `asOf` of
/// an algorithm over its graph.
fn what_namespace_5_is_told(addr: SocketAddr) -> (String, Value) {
    let mut s = session(addr, 5);
    let (_, bookmark) = query(&mut s, "MATCH (n:N) RETURN count(n)");
    let (rows, _) = query(&mut s, AS_OF);
    goodbye(s);
    (bookmark, rows[0][0].clone())
}

/// What a namespace that only ever reads is told: the bookmark a read ends
/// on. This server seals no bookmarks (its sessions do not authenticate), so
/// two graphs' bookmarks naming one point are one string.
fn what_a_reader_is_told(addr: SocketAddr, ns: i64) -> String {
    let mut s = session(addr, ns);
    let (rows, bookmark) = query(&mut s, "MATCH (n) RETURN count(n)");
    assert_eq!(rows, vec![vec![Value::Int(0)]], "namespace {ns} holds nothing");
    goodbye(s);
    bookmark
}

fn what_namespace_6_is_told(addr: SocketAddr) -> String {
    what_a_reader_is_told(addr, 6)
}

/// Other graphs commit, each a namespace of its own, from namespace `from`
/// on, until `drops` more graphs have been dropped: with room for one idle
/// graph, the least recently used goes whenever another is opened — once
/// its session's end has reached the server, which is the server's business
/// and why this is a wait and not a count of sessions.
fn others_commit_until_dropped(addr: SocketAddr, from: i64, drops: u64) {
    let target = counters::GRAPHS_DROPPED.load(Ordering::Relaxed) + drops;
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut n = from;
    while counters::GRAPHS_DROPPED.load(Ordering::Relaxed) < target {
        assert!(
            Instant::now() < deadline,
            "other graphs committed for twenty seconds and {drops} graphs were not dropped, so this test \
             proves nothing"
        );
        assert!(OTHERS.contains(&n), "namespace {n} is not one the server declares");
        let mut s = session(addr, n);
        query(&mut s, "CREATE (:Elsewhere)");
        goodbye(s);
        n += 1;
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_graph_evicted_and_reopened_keeps_its_commit_point_and_sequence() {
    let addr = serve();
    // Namespace 4 reads before anything has been committed: its bookmark
    // names the point the server started at.
    let at_start = what_a_reader_is_told(addr, 4);
    let mut s = session(addr, 5);
    query(&mut s, "CREATE (:N)-[:R]->(:N)");
    query(&mut s, "CREATE (:N)-[:R]->(:N)");
    goodbye(s);
    let before = what_namespace_5_is_told(addr);
    assert_ne!(before.0, at_start, "namespace 5's commits did not move its bookmark, so this test proves nothing");
    // Namespace 6 is first named only now, after namespace 5 has moved the
    // store's clock past where the server started, and commits nothing: its
    // graph is opened late, and at the point the server started at all the
    // same.
    let quiet_before = what_namespace_6_is_told(addr);
    assert_eq!(
        quiet_before, at_start,
        "a namespace that has committed nothing was opened at the store's clock: its first bookmark counts \
         the commits other graphs made before it connected"
    );

    // Namespace 5's graph and namespace 6's are the two least recently used,
    // so the first graphs dropped once nothing is using them: after four
    // drops both have gone.
    others_commit_until_dropped(addr, 100, 4);

    let opened = counters::GRAPHS_OPENED.load(Ordering::Relaxed);
    let after = what_namespace_5_is_told(addr);
    assert_eq!(
        after.0, before.0,
        "namespace 5's bookmark moved across a reopen it did not commit through"
    );
    assert_eq!(after.1, before.1, "namespace 5's asOf moved across a reopen");
    assert!(
        counters::GRAPHS_RESUMED.load(Ordering::Relaxed) >= 1,
        "namespace 5's graph was not dropped and opened again, so this test proves nothing"
    );

    // The namespace that only reads: its graph was dropped too, and is opened
    // again here, at a later clock than it was first opened at. No commit of
    // its own stands between its two bookmarks, so they are one bookmark.
    let quiet_after = what_namespace_6_is_told(addr);
    assert_eq!(
        counters::GRAPHS_OPENED.load(Ordering::Relaxed),
        opened + 2,
        "namespace 5's graph and namespace 6's were not both dropped and opened again, so this test proves nothing"
    );
    assert_eq!(
        quiet_after, quiet_before,
        "namespace 6 committed nothing, and its bookmark moved across a reopen: it counts other graphs' commits"
    );

    // And again, with more of other graphs' commits in between: the point a
    // namespace that has committed nothing goes on from is the server's start,
    // at every open.
    others_commit_until_dropped(addr, 300, 4);
    assert_eq!(
        what_namespace_6_is_told(addr),
        quiet_before,
        "namespace 6's bookmark moved across a second reopen it did not commit through"
    );
}
