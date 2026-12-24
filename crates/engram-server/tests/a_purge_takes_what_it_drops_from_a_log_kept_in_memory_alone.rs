#![allow(clippy::disallowed_methods)]
//! A history purge on a server whose store keeps its commit log in memory
//! alone — a resident server with no data directory, a paged server with no
//! write-ahead log — with the change feed's window kept (`--keep-full-log`,
//! `--cdc-retain N`; ledger L-1582). Such a log has no file for a purge to
//! rewrite, and no checkpoint ever cuts it, so the pass rewrote nothing and
//! released nothing: the window held a shredded realm's records, their row
//! keys in the clear, for as long as the flags kept them, and
//! `Store::log_tail` served them. The pass now rewrites the window in memory
//! without what the purge takes (ledger L-1712): the shredded realm's records
//! go, and the neighbour's stay — they went with the whole window before —
//! its updates and deletions among them, though the purge's compaction
//! retired the versions they superseded: a realm's shred takes no other
//! tenant's history, and the neighbour's change-feed position from before its
//! writes is still answered. The window is kept from there on.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, counters, run_server_with_config};
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!("engram-purge-no-file-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets", "data"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let p = self.p(&format!("secrets/{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// Realm 7's and realm 8's administrators and users, and a key
/// administrator who shreds alone. Served over TLS, as a deployment is.
fn config(d: &Dirs) -> SecurityConfig {
    let mut text = format!(
        "[auth]\nadmin_step_up = false\ndual_control = false\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         [[namespace]]\nrealm = 8\nnamespace = 1\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
    );
    for (who, realms, roles) in [
        ("kate", "[]", "[\"key_admin\"]"),
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("tess", "[8]", "[\"tenant_admin:8\"]"),
        ("alice", "[7]", "[]"),
        ("bob", "[8]", "[]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// A server over `store`, with no write-ahead log, sealing at rest, keeping
/// the change feed's window as `keep_full_log` and `cdc_retain` say, whose
/// maintenance ticks fast; `paged` is the directory a paged store spills to.
fn serve(
    sec: SecurityConfig,
    store: Store,
    paged: Option<(PathBuf, Arc<engram_store::paged::BlockCache>)>,
    keep_full_log: bool,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (paged_dir, paged_spill_cache) = match paged {
        Some((dir, cache)) => (Some(dir), Some(cache)),
        None => (None, None),
    };
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        seal_after_versions: 64,
        compact_after_segments: 2,
        paged_dir,
        paged_spill_cache,
        maintenance_tick: Duration::from_millis(150),
        truncate_log_at_seal: !keep_full_log,
        cdc_retain: 100_000,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(7), Namespace(1)), cfg);
    });
    addr
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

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

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn read_one(sock: &mut impl Read) -> (u8, Vec<Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return (tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect());
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A TLS session logged on as `who`.
fn session(addr: SocketAddr, who: &str) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut sock);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// RUN + PULL, asserting success.
fn ok(sock: &mut Stream, q: &str) {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    assert_eq!(tag, 0x70, "{q}: {f:?}");
    loop {
        match read_one(sock).0 {
            0x71 => {}
            0x70 => return,
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

fn wait_until(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen within {within:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The sequences of `realm`'s records the commit log in memory holds — what
/// the change feed reads, as it reads them: its graph's own records, under
/// that graph's key view, as the store requires once its server has booted.
fn in_memory(store: &Store, realm: u32) -> Vec<u64> {
    let graph = KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    };
    engram_store::with_key_view(engram_store::MaintenanceView::graph(Realm(realm), Namespace(1)), || {
        store.log_range_of(&graph, 0, u64::MAX, usize::MAX, false)
    })
    .into_iter()
    .map(|e| e.seq)
    .collect()
}

/// How many of `realm`'s node records the commit log in memory holds, read
/// as [`in_memory`] reads them.
fn nodes_in_memory(store: &Store, realm: u32) -> usize {
    let graph = KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    };
    engram_store::with_key_view(engram_store::MaintenanceView::graph(Realm(realm), Namespace(1)), || {
        store.log_range_of(&graph, 0, u64::MAX, usize::MAX, false)
    })
    .into_iter()
    .filter(|e| e.header.kind == Kind::NODE)
    .count()
}

#[test]
fn a_purge_takes_a_shredded_realms_records_from_a_log_kept_in_memory_alone() {
    for (shape, paged, keep_full_log) in [
        ("resident, --keep-full-log", false, true),
        ("resident, --cdc-retain", false, false),
        ("paged with no log", true, true),
    ] {
        let d = Dirs::new(&shape.replace([' ', ',', '-'], ""));
        let sec = config(&d);
        let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
        let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
        let (store, paged) = if paged {
            let dir = d.p("data");
            let (store, cache) = Store::open_paged_dir_with(&dir, 4 << 20, Some(at_rest)).expect("open paged");
            (store, Some((dir, cache)))
        } else {
            (Store::with_at_rest(at_rest), None)
        };
        assert!(!store.has_wal(), "{shape}: the fixture: the store keeps no log file");
        let addr = serve(sec, store.clone(), paged, keep_full_log);
        for (admin, realm, user) in [("tad", 7, "alice"), ("tess", 8, "bob")] {
            let mut a = session(addr, admin);
            ok(&mut a, &format!("CREATE ROLE staff{realm} FOR REALM {realm}"));
            ok(&mut a, &format!("GRANT READ ON REALM {realm} TO staff{realm}"));
            ok(&mut a, &format!("GRANT WRITE ON REALM {realm} TO staff{realm}"));
            ok(&mut a, &format!("GRANT ROLE staff{realm} TO USER '{user}'"));
        }
        let mut bob = session(addr, "bob");
        ok(&mut session(addr, "alice"), "UNWIND range(1, 200) AS i CREATE (:Secret {v: 'seven', i: i})");
        // The neighbour creates, updates and deletes: the purge's compaction
        // retires the versions its updates and deletions superseded.
        let before_bob = store.now_ts();
        ok(&mut bob, "UNWIND range(1, 200) AS i CREATE (:Secret {v: 'eight', i: i})");
        ok(&mut bob, "MATCH (n:Secret) WHERE n.i <= 50 SET n.v = 'changed'");
        ok(&mut bob, "MATCH (n:Secret) WHERE n.i > 150 DETACH DELETE n");
        assert!(!in_memory(&store, 7).is_empty(), "{shape}: the premise: the window keeps realm 7's records");
        let neighbours = nodes_in_memory(&store, 8);
        assert_eq!(neighbours, 200 + 50 + 50, "{shape}: the premise: the window keeps the neighbour's records");

        let purges = counters::HISTORY_PURGES.load(Ordering::Relaxed);
        ok(&mut session(addr, "kate"), "DESTROY KEYS FOR REALM 7");
        wait_until(&format!("{shape}: the shred's purge"), Duration::from_secs(60), || {
            counters::HISTORY_PURGES.load(Ordering::Relaxed) > purges
        });
        let held = in_memory(&store, 7);
        assert!(
            held.is_empty(),
            "{shape}: the purge is done and the log in memory still holds {} record(s) of the shredded realm, seq {:?}..",
            held.len(),
            held.first()
        );
        // And only what the purge drops (ledger L-1712): the neighbour's
        // records stay in the window, its updates and deletions and the
        // versions they superseded among them. They went with the whole
        // window before.
        assert_eq!(
            nodes_in_memory(&store, 8),
            neighbours,
            "{shape}: a realm's shred took records of the neighbour, none of whose history it purges, from the log in memory"
        );
        assert!(
            !store.log_released_after(Realm(8), Namespace(1), before_bob, u64::MAX),
            "{shape}: a realm's shred refused the neighbour's change-feed position from before its writes"
        );
        // The window is kept again from the purge on.
        let before = in_memory(&store, 8).last().copied().unwrap_or(0);
        ok(&mut bob, "UNWIND range(1, 200) AS i CREATE (:Later {i: i})");
        let after: Vec<u64> = in_memory(&store, 8).into_iter().filter(|s| *s > before).collect();
        assert!(!after.is_empty(), "{shape}: the neighbour's write after the purge is not in the window");
    }
}
