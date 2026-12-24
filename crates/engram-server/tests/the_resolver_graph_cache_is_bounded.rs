#![allow(clippy::disallowed_methods)]
//! The graphs a server holds open are bounded (remediation plan L8).
//!
//! The resolver kept one graph per coordinate a session had named, in a map
//! nothing ever removed from: in an embedding every coordinate a HELLO names
//! opens one, so a client walking coordinates grew the server without bound,
//! each graph with its caches. Past `resident_graphs`, the least recently
//! used graph nothing is using is dropped now, and opened again when a
//! session next names it — answering from the same store, so a dropped
//! coordinate loses nothing but its caches. A graph a session is using is
//! never dropped.
//!
//! The second map the finding names is bounded with the first: each realm's
//! share of the query-parallelism budget, held for every realm a session had
//! ever named. A realm none of whose graphs is open gives its share up.
//!
//! What grew without bound was the embedding's: a database with no security
//! configuration, which serves every coordinate a HELLO names. So the bounds
//! are reached here as an embedding reaches them, in process and over no
//! socket. Under a security configuration only the coordinates it declares
//! are served, and each realm's graphs are held to the realm's own share of
//! the bound (`one_realm_opening_its_namespaces_never_drops_another_realms_graph`).

use std::io::{Read, Write};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::host::{Connection, Host, HostOptions};
use engram_server::{ServerConfig, counters};
use engram_store::Store;

const CAP: usize = 3;

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x08, 0x08, 0x05, 0x00, 0x02, 0x04, 0x04, 0x00, 0x00, 0x00, 0x03,
    0x00, 0x00, 0x00, 0x00,
];

/// An embedded database with room for [`CAP`] idle graphs and no security
/// configuration.
fn serve() -> Host {
    let cfg = ServerConfig {
        resident_graphs: CAP,
        workers: 1,
        read_timeout: Some(Duration::from_secs(20)),
        ..ServerConfig::default()
    };
    Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the host boots")
}

/// An in-process connection, read and written as a socket is: what is
/// written goes to its session as the bytes a socket's reader would have
/// read, and a read is served from the session's replies, in order.
struct InProcess {
    c: Connection,
    replies: Vec<u8>,
}

impl Read for InProcess {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.replies.is_empty() {
            self.replies = self.c.recv_timeout(Duration::from_secs(20)).map_err(std::io::Error::other)?;
        }
        let n = out.len().min(self.replies.len());
        out[..n].copy_from_slice(&self.replies[..n]);
        self.replies.drain(..n);
        Ok(n)
    }
}

impl Write for InProcess {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.c.send(bytes.to_vec()).map_err(std::io::Error::other)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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

/// The next message's tag and fields.
fn read_one(sock: &mut InProcess) -> (u8, Vec<Pack>) {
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

/// A session bound to `(realm, ns)`.
fn session(host: &Host, realm: i64, ns: i64) -> InProcess {
    let mut s = InProcess {
        c: host.connect().expect("an in-process connection"),
        replies: Vec::new(),
    };
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version");
    s.write_all(&msg(0x01, vec![map(&[("realm", Value::Int(realm)), ("namespace", Value::Int(ns))])]))
        .expect("hello");
    assert_eq!(read_one(&mut s).0, 0x70, "HELLO");
    s.write_all(&msg(0x6A, vec![map(&[])])).expect("logon");
    assert_eq!(read_one(&mut s).0, 0x70, "LOGON");
    s
}

/// RUN and PULL `q`: its records.
fn query(s: &mut InProcess, q: &str) -> Vec<Vec<Value>> {
    s.write_all(&msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])]))
        .expect("run");
    assert_eq!(read_one(s).0, 0x70, "RUN `{q}`");
    s.write_all(&msg(0x3F, vec![map(&[("n", Value::Int(-1))])])).expect("pull");
    let mut rows = Vec::new();
    loop {
        let (tag, fields) = read_one(s);
        match tag {
            0x71 => match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(Value::List(items))) => rows.push(items.to_vec()),
                other => panic!("a record: {other:?}"),
            },
            0x70 => return rows,
            other => panic!("PULL `{q}` answered {other:#x}"),
        }
    }
}

fn goodbye(mut s: InProcess) {
    let _ = s.write_all(&msg(0x02, vec![]));
    drop(s);
}

fn resident() -> u64 {
    counters::GRAPHS_RESIDENT.load(Ordering::Relaxed)
}

/// Realms holding a share of the query-parallelism budget.
fn shares() -> u64 {
    counters::REALM_SHARES_HELD.load(Ordering::Relaxed)
}

#[test]
fn the_resolver_graph_cache_is_bounded() {
    // Statements on two threads, whatever this machine has: a realm holds a
    // share of that budget only on a server whose statements run on more
    // than one, and a single core would leave the second map empty and its
    // bound untested. This file is its own test binary, so the process-wide
    // width reaches no other test.
    engram_server::set_query_parallelism(2);
    let host = serve();
    // One session at a time, each in its own coordinate, writing one node.
    // Each graph is idle once its session has gone; how soon is the server's
    // business, so the bound is checked once the walk settles, with the cap
    // plus the default coordinate (held for the server's life) and the one
    // being served.
    let (mut peak, mut peak_shares) = (0u64, 0u64);
    for i in 0..12i64 {
        let mut s = session(&host, 10 + i, 1);
        let rows = query(&mut s, &format!("CREATE (:Here {{i: {i}}}) RETURN 1"));
        assert_eq!(rows, vec![vec![Value::Int(1)]]);
        goodbye(s);
        peak = peak.max(resident());
        peak_shares = peak_shares.max(shares());
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(peak_shares > 0, "no realm ever held a share of the budget, so its bound is untested");
    // Settling: each look names a coordinate NOT YET OPEN. Graphs are
    // dropped, and both gauges moved, only when one is opened — a look at a
    // coordinate already open changes nothing, and a wait made of those
    // could only ever see what the last open of the walk left.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut fresh = 200i64;
    let mut s = session(&host, fresh, 1);
    query(&mut s, "RETURN 1");
    while (resident() > CAP as u64 + 2 || shares() > CAP as u64 + 2) && Instant::now() < deadline {
        goodbye(s);
        std::thread::sleep(Duration::from_millis(50));
        fresh += 1;
        s = session(&host, fresh, 1);
        query(&mut s, "RETURN 1");
    }
    assert!(
        resident() <= CAP as u64 + 2,
        "{} graphs are open after twelve coordinates were walked, with room for {CAP} idle ones \
         (the peak was {peak})",
        resident()
    );
    // One realm to a graph here, so the realms holding a share are bounded
    // as the graphs are: the default coordinate's, the one in use, and the
    // idle ones.
    assert!(
        shares() <= CAP as u64 + 2,
        "{} realms hold a share of the query-parallelism budget after twelve were walked, with {} graphs \
         open (the peak was {peak_shares})",
        shares(),
        resident()
    );
    assert!(counters::GRAPHS_DROPPED.load(Ordering::Relaxed) >= 8, "the idle graphs were dropped");
    goodbye(s);

    // A dropped coordinate answers from the same store: nothing but its
    // caches went with it.
    let mut again = session(&host, 10, 1);
    assert_eq!(
        query(&mut again, "MATCH (n:Here) RETURN n.i"),
        vec![vec![Value::Int(0)]],
        "a dropped coordinate lost what it held"
    );
    goodbye(again);

    // A graph in use is never dropped, however many others are named: were
    // it dropped, the next session of its coordinate would open a second
    // graph beside it, and each would keep caches the other's writes do not
    // move. So a write through a second session must be seen by the first.
    let mut held = session(&host, 50, 1);
    query(&mut held, "CREATE (:Held {v: 1})");
    assert_eq!(query(&mut held, "MATCH (n:Held) RETURN count(n)"), vec![vec![Value::Int(1)]]);
    for i in 0..(CAP as i64 + 3) {
        let mut s = session(&host, 60 + i, 1);
        query(&mut s, "RETURN 1");
        goodbye(s);
        std::thread::sleep(Duration::from_millis(30));
    }
    let mut other = session(&host, 50, 1);
    query(&mut other, "CREATE (:Held {v: 2})");
    goodbye(other);
    assert_eq!(
        query(&mut held, "MATCH (n:Held) RETURN count(n)"),
        vec![vec![Value::Int(2)]],
        "the graph in use was dropped, and a second one opened beside it"
    );
    goodbye(held);
}
