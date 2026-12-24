#![allow(clippy::disallowed_methods)]
//! Every thread a server runs after its boot works under a key view
//! (remediation plan NEW-1's follow-up).
//!
//! A statement reads and writes under its session's view, which names the
//! coordinate it was routed to. The work a server does that is not a
//! statement used to run with no view at all — and a thread with no view was
//! served every tenant's rows. Once a server's boot completes its store
//! refuses an access with no view, so each such thread runs under a named
//! one: administration under the catalogue's, a column statement under its
//! graph's administration, a graph's opening and its background passes
//! under that graph's maintenance view. A thread written without one fails
//! closed, by name, and counted.
//!
//! This drives each kind of that work over a real socket — administration
//! and the catalogue a session's next statement compiles, a column's
//! backfill, the maintenance thread's seal, spill and sidecar, the stats
//! thread's working set, the audit export and a scrape of the metrics
//! listener — and asserts every piece of it was served and nothing was
//! refused for want of a view.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-views-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "export", "secrets", "data"] {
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
    fn export(&self) -> String {
        std::fs::read_to_string(self.p("export/audit.jsonl")).unwrap_or_default()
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

/// Realm 7's administrator, and a user of realm 7 who holds nothing until
/// it grants her something. The server serves TLS, as a deployment does, and
/// the grant is made over it with `admin_step_up` off.
fn config(d: &Dirs) -> SecurityConfig {
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    );
    for (who, roles) in [("tad", "[\"tenant_admin:7\"]"), ("alice", "[]")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = [7]\nroles = {roles}\n",
            d.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// A paged directory sealing at rest, served with an audit trail and a
/// maintenance thread that ticks often: every background pass this test
/// waits for runs within seconds.
fn serve(d: &Dirs) -> (SocketAddr, Store) {
    serve_after(d, |_| {})
}

/// [`serve`], once `before` has run on the store it opened: what a run
/// before this one left in the directory.
fn serve_after(d: &Dirs, before: impl FnOnce(&Store)) -> (SocketAddr, Store) {
    let sec = config(d);
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let data = d.p("data");
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&data, 4 << 20, &data.join("engram.wal"), Some(at_rest)).expect("open");
    before(&store);
    let kept = store.clone();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        seal_after_versions: 64,
        compact_after_segments: 2,
        paged_dir: Some(data),
        paged_spill_cache: Some(cache),
        maintenance_tick: Duration::from_millis(100),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(7), Namespace(1)), cfg);
    });
    (addr, kept)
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
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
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

fn field(fields: &[Value], key: &str) -> String {
    match fields.first() {
        Some(Value::Map(m)) => match m.get(key) {
            Some(Value::Str(c)) => c.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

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

/// RUN + PULL: `Ok(records)` or `Err((code, message))`, the session reset
/// after a failure.
fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let failure = (field(&f, "code"), field(&f, "message"));
        assert_eq!(read_one(sock).0, 0x7E, "PULL after a failure is IGNORED");
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_one(sock).0, 0x70, "RESET");
        return Err(failure);
    }
    let mut rows = Vec::new();
    loop {
        let (tag, f) = read_one(sock);
        match tag {
            0x71 => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("a record that is not a list: {other:?}"),
            }),
            0x70 => return Ok(rows),
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

fn ok(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    run(sock, q).unwrap_or_else(|(c, m)| panic!("{q}: {c}: {m}"))
}

fn wait_for(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen within {within:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn has_file(dir: &Path, pred: impl Fn(&str) -> bool) -> bool {
    std::fs::read_dir(dir).is_ok_and(|rd| rd.flatten().any(|e| e.file_name().to_str().is_some_and(&pred)))
}

/// The page the metrics listener at `addr` answers `GET /metrics` with. The
/// listener serves plaintext HTTP by its own rule, not Bolt, so the scrape is
/// a plain socket.
fn scrape_metrics(addr: SocketAddr) -> String {
    let mut scrape = TcpStream::connect(addr).expect("connect to the metrics listener");
    scrape.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    scrape
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("the scrape");
    let mut page = String::new();
    let _ = scrape.read_to_string(&mut page);
    page
}

#[test]
fn every_server_thread_runs_under_a_named_view() {
    let refused_before = engram_store::UNVIEWED_ACCESSES_REFUSED.load(Ordering::Relaxed);
    let d = Dirs::new("threads");
    let (addr, store) = serve(&d);
    let mut tad = session(addr, "tad");
    assert!(
        store.key_views_required(),
        "the boot completed, and the store still serves work with no key view"
    );

    // Administration, under the catalogue's view: roles, grants, bindings.
    for q in [
        "CREATE ROLE staff FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "GRANT SCHEMA ON REALM 7 TO staff",
        "GRANT ROLE staff TO USER 'alice'",
    ] {
        ok(&mut tad, q);
    }
    // ...which the session's policy is compiled from: she logs on with it,
    // and writes and reads her realm's graph — opened, the first time, under
    // its maintenance view.
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE INDEX person_email FOR (n:Person) ON (n.email)");
    for i in 0..200 {
        ok(
            &mut alice,
            &format!("CREATE (:Person {{email: 'p{i}@example.com', salary: {}}})", 1000 + i),
        );
    }
    assert_eq!(
        ok(&mut alice, "MATCH (n:Person) WHERE n.email > 'p1' RETURN count(n)"),
        vec![vec![Value::Int(199)]]
    );

    // A column's statements, under its graph's administration: a backfill
    // over the 200 values there, the listing's counts, an audit setting.
    ok(&mut tad, "CREATE COLUMN KEY pii ON GRAPH 7/1");
    let rows = ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY pii");
    assert_eq!(rows[0][3], Value::Int(200), "every value there was backfilled: {rows:?}");
    let listed = ok(&mut tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
    assert_eq!(
        listed.iter().map(|r| (r[1].clone(), r[6].clone(), r[7].clone())).collect::<Vec<_>>(),
        vec![(s("salary"), Value::Int(0), s("ACTIVE"))],
        "counted under the graph's view, nothing awaits its backfill: {listed:?}"
    );
    ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 AUDIT READS");

    // A revocation, which her next statement's policy carries.
    ok(&mut tad, "REVOKE WRITE ON REALM 7 FROM staff");
    let (code, m) = run(&mut alice, "CREATE (:Person {email: 'late@example.com'})")
        .expect_err("a write after its grant was revoked");
    assert_eq!(code, "Neo.ClientError.Security.Forbidden", "{m}");

    // The maintenance thread, on its own: the tail sealed and spilled to a
    // segment, and the declared index persisted beside it on a quiet tick.
    let data = d.p("data");
    wait_for("a spill", Duration::from_secs(30), || has_file(&data, |n| n.ends_with(".seg")));
    wait_for("an index sidecar", Duration::from_secs(30), || {
        has_file(&data, |n| n.starts_with("idx-") && n.ends_with(".idx"))
    });

    // The audit trail's thread exported what administration did.
    wait_for("the column's record in the audit export", Duration::from_secs(10), || {
        let text = d.export();
        text.contains("\"command\":\"GRANT ROLE\"") && text.contains("ENCRYPT")
    });

    // The metrics listener's thread, scraped: its counters and the store's
    // clocks and sizes, no tenant's row, so it needs no view of its own.
    let metrics = TcpListener::bind("127.0.0.1:0").expect("bind");
    let scraped = metrics.local_addr().expect("addr");
    engram_server::metrics::spawn_metrics_listener(metrics, store.clone()).expect("the metrics listener");
    let page = scrape_metrics(scraped);
    assert!(
        page.starts_with("HTTP/1.1 200") && page.contains("engram_store_unviewed_accesses_refused_total"),
        "the metrics listener did not answer its scrape: {page:?}"
    );

    // And the server is still serving: nothing above took a thread down.
    assert_eq!(
        ok(&mut alice, "MATCH (n:Person) RETURN count(n)"),
        vec![vec![Value::Int(200)]]
    );
    assert_eq!(
        engram_store::UNVIEWED_ACCESSES_REFUSED.load(Ordering::Relaxed),
        refused_before,
        "a server thread reached the store with no key view after its boot"
    );
}

/// The stats thread, every half minute, names the default graph's property
/// working set for the next start to warm from: a column's label and
/// property, read by token out of the graph's dictionary — a read of the
/// graph's rows, which a store whose boot completed serves only under a key
/// view. Under the graph's own, the set is written beside the data, sealed,
/// and nothing is refused; with none, the thread was refused by a panic that
/// ended it, and with it the counter and memory lines it logs.
#[test]
fn the_stats_thread_names_the_working_set_under_its_graphs_view() {
    let refused_before = engram_store::UNVIEWED_ACCESSES_REFUSED.load(Ordering::Relaxed);
    let d = Dirs::new("warmset");
    let (addr, _store) = serve(&d);
    let mut tad = session(addr, "tad");
    for q in [
        "CREATE ROLE staff FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "GRANT ROLE staff TO USER 'alice'",
    ] {
        ok(&mut tad, q);
    }
    let mut alice = session(addr, "alice");
    ok(&mut alice, "UNWIND range(1, 64) AS i CREATE (:Person {age: i})");
    // A read of a property over a whole label: what fills the default
    // graph's column cache, the working set the stats thread names.
    assert_eq!(
        ok(&mut alice, "MATCH (p:Person) WHERE p.age >= 0 RETURN count(p)"),
        vec![vec![Value::Int(64)]]
    );
    let warmset = d.p("data").join("warmset.tsv");
    wait_for("the working set written beside the data", Duration::from_secs(45), || warmset.exists());
    assert_eq!(
        engram_store::UNVIEWED_ACCESSES_REFUSED.load(Ordering::Relaxed),
        refused_before,
        "a server thread reached the store with no key view after its boot"
    );
}

/// A working set the start warmed — named in the file a run before it left,
/// and rebuilt by name, so the graph's dictionary was asked only for each
/// name's token — is named again by the stats thread, which reads each
/// token's name back out of the graph's dictionary: a read of the graph's
/// rows, which a store whose boot completed serves only under a key view.
/// Under the graph's own, the set is written again, sealed, and nothing is
/// refused; with none, the thread was refused by a panic at its first
/// report, which ended it, and the set was never written again.
#[test]
fn a_working_set_warmed_at_the_start_is_named_again_under_its_graphs_view() {
    let refused_before = engram_store::UNVIEWED_ACCESSES_REFUSED.load(Ordering::Relaxed);
    let d = Dirs::new("rewarm");
    let warmset = d.p("data").join("warmset.tsv");
    // What the run before left: realm 7's people, and the working set it
    // named, as a build that did not seal it wrote it.
    let named = b"Person\tage\t0\n";
    let (addr, _store) = serve_after(&d, |store| {
        let g = engram_graph::Graph::new(store.clone(), Realm(7), Namespace(1));
        let q = "UNWIND range(1, 64) AS i CREATE (:Person {age: i})";
        let s = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
        engram_graph::run_stmt(&g, &s, std::collections::BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e}"));
        std::fs::write(&warmset, named).expect("the working set the run before named");
    });
    // The server is up, its start's warm done.
    drop(session(addr, "tad"));
    wait_for("the working set named again, and sealed", Duration::from_secs(45), || {
        std::fs::read(&warmset).is_ok_and(|now| now != named)
    });
    assert_eq!(
        engram_store::UNVIEWED_ACCESSES_REFUSED.load(Ordering::Relaxed),
        refused_before,
        "a server thread reached the store with no key view after its boot"
    );
}
