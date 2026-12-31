//! A cached property column answers as a walk of its label does, after every
//! way a client has of writing.
//!
//! A server with nothing set carries its cached columns past the commits that
//! leave them alone (`ServerConfig::prop_column_restamp`), and notes on them
//! the nodes the others changed. That holds only while every write says what
//! it wrote. So each way of writing is made here on two servers: one as it
//! comes, and one whose column cache is off, which walks. Both are asked the
//! same before and after it.
//!
//! What is held for each way, or the test fails:
//! - the cache served the column before the write
//!   (`counters::PROP_COLUMNS_SERVED`);
//! - after it, and after a commit that has nothing to do with the column, both
//!   servers answer alike;
//! - where the write is one a column is carried past, no column was retired
//!   and none gathered again: the answer came from the one that was there.
//!
//! | way of writing | test here | carried |
//! |---|---|---|
//! | a statement by itself: `SET` of a property, to null, `REMOVE`, `SET n = {..}`, `SET n = {}`, `SET n += {..}`, `SET n += {}`, a property of a new name | `every_statement..` | yes |
//! | `CREATE`, by `UNWIND`, `MERGE`'s two arms, `FOREACH`, `DELETE`, `DETACH DELETE` | `every_statement..` | yes |
//! | a label added, removed, and a node written while outside the label | `every_statement..` | yes |
//! | relationships alone: made, set, deleted | `every_statement..` | yes |
//! | a transaction of several statements, one rolled back, a statement refused half way | `every_statement..` | yes |
//! | `CALL { .. } IN TRANSACTIONS` | `every_statement..` | yes |
//! | `LOAD CSV`, by itself and in batches | `a_file_read..` | yes |
//! | a uniqueness constraint and an index: made, written under, dropped | `a_schema_change..` | not held to it |
//! | bulk ingest (`--bulk-ingest`) | `bulk_ingest..` | not held to it |
//! | a follower's replay, and one delivered twice | `a_followers_replay..` | yes |
//! | a second database: written, and its home beside it | `a_second_database..` | yes |
//! | a property encrypted, its key turned, decrypted; the database dropped and made again | `a_second_database..` | not held to it |
//!
//! The engine alone, with no server: `a_restamped_column_answers_as_the_store`
//! in `engram-graph`, which has the vector procedure besides. The library's
//! session: `a_programs_writes_leave_its_columns_right` in `engram`.
//!
//! NOT HERE. `engram-server import` and `restore` are processes of their own
//! with no column to serve: a server started on what they left has an empty
//! cache. An algorithm that writes its result back is not asked either.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_graph::{Graph, counters};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};

/// The counters are the process's, so one test at a time reads them.
static ALONE: Mutex<()> = Mutex::new(());

fn alone() -> MutexGuard<'static, ()> {
    ALONE.lock().unwrap_or_else(|e| e.into_inner())
}

static SEQ: AtomicU64 = AtomicU64::new(0);

const SUCCESS: u8 = 0x70;

// ─── Wire ───────────────────────────────────────────────────────────────────

type Rows = Vec<Vec<Value>>;

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn map(pairs: &[(&str, Value)]) -> Value {
    Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
}

/// A session over TLS, which can name a database and give a transaction its
/// metadata.
struct Wire {
    sock: Stream,
    /// The database its statements are sent to; `None`, its home.
    db: Option<&'static str>,
}

impl Wire {
    /// A session of Bolt 5.8: logged on as `who`, or by no scheme.
    fn open(addr: SocketAddr, who: Option<&str>, home: Option<(i64, i64)>, db: Option<&'static str>) -> Wire {
        let sock = engram_test_tls::stream(addr).expect("connect");
        sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
        let mut w = Wire { sock, db };
        let mut hello = vec![0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x08, 0x05];
        hello.extend([0u8; 12]);
        w.sock.write_all(&hello).expect("handshake");
        let mut version = [0u8; 4];
        w.sock.read_exact(&mut version).expect("version");
        assert_eq!(version, [0, 0, 8, 5], "Bolt 5.8");
        let home: Vec<(&str, Value)> =
            home.map(|(r, n)| vec![("realm", Value::Int(r)), ("namespace", Value::Int(n))]).unwrap_or_default();
        w.told(0x01, vec![map(&home)]).expect("HELLO");
        let credential = match who {
            Some(who) => map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))]),
            None => map(&[("scheme", s("none"))]),
        };
        w.told(0x6A, vec![credential]).unwrap_or_else(|e| panic!("LOGON of {who:?}: {e}"));
        w
    }

    fn send(&mut self, tag: u8, fields: Vec<Value>) {
        let fields: Vec<Pack> = fields.into_iter().map(Pack::Value).collect();
        let mut payload = Vec::new();
        engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
        let mut out = Vec::with_capacity(payload.len() + 4);
        for chunk in payload.chunks(0xFFFF) {
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&[0, 0]);
        self.sock.write_all(&out).expect("send");
    }

    /// The next message: its tag, and its first field.
    fn next(&mut self) -> (u8, Option<Value>) {
        let mut payload = Vec::new();
        loop {
            let mut h = [0u8; 2];
            self.sock.read_exact(&mut h).expect("chunk header");
            let size = u16::from_be_bytes(h) as usize;
            if size == 0 {
                if payload.is_empty() {
                    continue;
                }
                break;
            }
            let mut chunk = vec![0u8; size];
            self.sock.read_exact(&mut chunk).expect("chunk");
            payload.extend_from_slice(&chunk);
        }
        let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
            panic!("an undecodable message");
        };
        (tag, fields.into_iter().next().and_then(|f| f.into_value().ok()))
    }

    /// One message that is answered with one: `Err` with what refused it, the
    /// session reset.
    fn told(&mut self, tag: u8, fields: Vec<Value>) -> Result<(), String> {
        self.send(tag, fields);
        match self.next() {
            (SUCCESS, _) => Ok(()),
            (_, said) => Err(self.refused(said)),
        }
    }

    fn refused(&mut self, said: Option<Value>) -> String {
        self.send(0x0F, Vec::new());
        assert_eq!(self.next().0, SUCCESS, "RESET after {said:?}");
        format!("{said:?}")
    }

    fn to(&self) -> Vec<(&'static str, Value)> {
        self.db.map(|n| ("db", s(n))).into_iter().collect()
    }

    /// `q`, run and read whole.
    fn run(&mut self, q: &str) -> Result<Rows, String> {
        let extra = map(&self.to());
        self.told(0x10, vec![s(q), map(&[]), extra])?;
        self.send(0x3F, vec![map(&[("n", Value::Int(-1))])]);
        let mut rows = Vec::new();
        loop {
            match self.next() {
                (0x71, Some(Value::List(row))) => rows.push(row.to_vec()),
                (SUCCESS, _) => return Ok(rows),
                (_, said) => return Err(self.refused(said)),
            }
        }
    }

    fn ok(&mut self, q: &str) -> Rows {
        self.run(q).unwrap_or_else(|e| panic!("`{q}` is refused: {e}"))
    }

    /// BEGIN, with `more` beside the database.
    fn begin(&mut self, more: &[(&'static str, Value)]) -> Result<(), String> {
        let mut extra = self.to();
        extra.extend(more.iter().cloned());
        self.told(0x11, vec![map(&extra)])
    }

    fn commit(&mut self) {
        self.told(0x12, Vec::new()).unwrap_or_else(|e| panic!("COMMIT is refused: {e}"));
    }

    /// GOODBYE, whether or not anyone hears it.
    fn bye(&mut self) {
        let _ = self.sock.write_all(&[0, 2, 0xB0, 0x02, 0, 0]);
    }

    fn rollback(&mut self) {
        self.told(0x13, Vec::new()).unwrap_or_else(|e| panic!("ROLLBACK is refused: {e}"));
    }
}

// ─── Two servers ────────────────────────────────────────────────────────────

/// A directory of the test's own, gone with it.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-carried-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "data", "export", "csv/1/1"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        // Nobody but their owner may write to the folders `LOAD CSV` reads.
        #[cfg(unix)]
        for d in ["csv", "csv/1", "csv/1/1"] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(0o755)).expect("mode");
        }
        Dir(root)
    }

    fn p(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// A server, stopped when it is dropped, with a session that reads and one
/// that writes.
struct Side {
    reads: Wire,
    writes: Wire,
    handle: ServerHandle,
    host: Host,
    addr: SocketAddr,
    who: Option<&'static str>,
    home: Option<(i64, i64)>,
    _dir: Dir,
}

impl Side {
    /// `configure` gives the server its store and its security; what it leaves
    /// is as a server's own defaults are. `cached`: whether it keeps columns.
    fn start(
        at: (u32, u32),
        who: Option<&'static str>,
        home: Option<(i64, i64)>,
        cached: bool,
        configure: &dyn Fn(&Dir) -> (Store, ServerConfig),
    ) -> Side {
        let dir = Dir::new();
        let (store, mut cfg) = configure(&dir);
        if !cached {
            cfg.prop_column_budget_mb = Some(0);
        }
        let host = Host::start(
            move || (store, Realm(at.0), Namespace(at.1)),
            cfg,
            HostOptions { stop_poll: Duration::from_millis(25), ..HostOptions::default() },
        )
        .expect("the server boots");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = host.serve(listener).expect("serve");
        Side {
            reads: Wire::open(addr, who, home, None),
            writes: Wire::open(addr, who, home, None),
            handle,
            host,
            addr,
            who,
            home,
            _dir: dir,
        }
    }

    /// Both sessions afresh, for what was granted since they logged on.
    fn renew(&mut self) {
        self.reads = Wire::open(self.addr, self.who, self.home, self.reads.db);
        self.writes = Wire::open(self.addr, self.who, self.home, self.writes.db);
    }
}

impl Drop for Side {
    fn drop(&mut self) {
        self.reads.bye();
        self.writes.bye();
        self.handle.shutdown(Duration::from_secs(10));
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

/// What the test asks: the first reads both columns whole, the second groups
/// by one, the third gives every node.
const ASKED: [&str; 3] = [
    "MATCH (c:Crate) RETURN sum(c.p) AS s, count(c.p) AS p, count(c.q) AS q, count(*) AS n",
    "MATCH (c:Crate) RETURN c.q AS q, count(*) AS n ORDER BY q",
    "MATCH (c:Crate) RETURN c.k AS k, c.p AS p, c.q AS q ORDER BY k",
];

/// What a column's cache is to have done with a write.
#[derive(Clone, Copy, PartialEq)]
enum Column {
    /// Carried the column past it.
    Carried,
    /// Whatever it did: the answer alone is held.
    AsItMay,
}

fn now(c: &AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

/// The two servers, and what was found of them.
struct Twins {
    kept: Side,
    walked: Side,
    /// Which of [`ASKED`] is to be served from the cache before a write.
    premise: usize,
    wrong: Vec<String>,
}

impl Twins {
    fn of(kept: Side, walked: Side) -> Twins {
        Twins { kept, walked, premise: 0, wrong: Vec::new() }
    }

    /// Two servers that authenticate nobody, `more` in their configuration.
    fn plain(more: &dyn Fn(&Dir) -> String, configure: fn(&mut ServerConfig)) -> Twins {
        let start = |cached| {
            Side::start((1, 1), None, None, cached, &|d: &Dir| {
                let text = format!("{}\n{}", pki().unauthenticated_config(), more(d));
                let sec = SecurityConfig::parse(&text).expect("the configuration parses");
                let mut cfg = ServerConfig { security: Some(Arc::new(sec)), workers: 2, ..ServerConfig::default() };
                configure(&mut cfg);
                (Store::new(), cfg)
            })
        };
        let mut twins = Twins::of(start(true), start(false));
        twins.both(crates);
        twins
    }

    /// `write`, by each server's writing session.
    fn both(&mut self, write: impl Fn(&mut Wire)) {
        write(&mut self.kept.writes);
        write(&mut self.walked.writes);
    }

    /// Both read and write the database `name` from here on.
    fn on(&mut self, name: Option<&'static str>) {
        for w in [&mut self.kept.reads, &mut self.kept.writes, &mut self.walked.reads, &mut self.walked.writes] {
            w.db = name;
        }
    }

    /// `write` on both, the column served from the cache before it, and what
    /// each answers after it.
    fn held(&mut self, way: &str, then: Column, write: impl Fn(&mut Wire)) {
        // Three times: a question may keep a column that the one before it
        // did without.
        for _ in 0..2 {
            for q in ASKED {
                self.kept.reads.ok(q);
            }
        }
        for (at, q) in ASKED.iter().enumerate() {
            let served = now(&counters::PROP_COLUMNS_SERVED);
            self.kept.reads.ok(q);
            assert!(
                at != self.premise || now(&counters::PROP_COLUMNS_SERVED) > served,
                "set-up: {way}: no cached column served `{q}` before the write"
            );
        }
        let retired = now(&counters::PROP_COLUMNS_RETIRED);
        self.both(&write);
        // A commit that has nothing to do with the column, and no read between
        // the two: what would take a column the write left wrong along.
        self.both(|w| {
            w.ok("CREATE (:Elsewhere {z: 1})");
        });
        if then == Column::AsItMay {
            self.kept.renew();
            self.walked.renew();
        }
        let (served, kept) = (now(&counters::PROP_COLUMNS_SERVED), now(&counters::PROP_COLUMNS_KEPT));
        let got: Vec<Rows> = ASKED.iter().map(|q| self.kept.reads.ok(q)).collect();
        let (served, kept, retired) = (
            now(&counters::PROP_COLUMNS_SERVED) - served,
            now(&counters::PROP_COLUMNS_KEPT) - kept,
            now(&counters::PROP_COLUMNS_RETIRED) - retired,
        );
        println!("{way}: {served} column(s) served after it, {kept} gathered, {retired} retired");
        for (q, got) in ASKED.iter().zip(got) {
            let right = self.walked.reads.ok(q);
            if got != right {
                let apart: Vec<_> = got.iter().zip(&right).filter(|(a, b)| a != b).take(3).collect();
                self.wrong.push(format!(
                    "{way}: `{q}` was answered otherwise than by a walk: {} rows for {}, first apart {apart:?}",
                    got.len(),
                    right.len()
                ));
            }
        }
        if then == Column::Carried && (served == 0 || kept > 0 || retired > 0) {
            self.wrong.push(format!(
                "{way}: the column was not carried past it: {served} served, {kept} gathered again, {retired} retired"
            ));
        }
    }

    /// `statements`, each by itself.
    fn each(&mut self, way: &str, then: Column, statements: &[&str]) {
        self.held(way, then, |w| {
            for q in statements {
                w.ok(q);
            }
        });
    }

    fn judged(self) {
        assert!(self.wrong.is_empty(), "{} finding(s):\n{}", self.wrong.len(), self.wrong.join("\n"));
    }
}

/// Two thousand crates with a number and most with a word, a few nodes with
/// another label, and some relationships.
fn crates(w: &mut Wire) {
    for q in [
        "UNWIND range(1, 2000) AS k CREATE (:Crate {k: k, p: k % 50})",
        "MATCH (c:Crate) WHERE c.k % 5 <> 0 SET c.q = ['ash', 'elm', 'oak'][c.k % 3]",
        "MATCH (c:Crate {k: 12}) SET c:Kept",
        "UNWIND range(9001, 9003) AS k CREATE (:Spare {k: k, p: 1, q: 'fir'})",
        "UNWIND range(1, 40) AS k MATCH (a:Crate {k: k}), (b:Crate {k: k + 40}) CREATE (a)-[:ON {w: k}]->(b)",
    ] {
        w.ok(q);
    }
}

fn nothing(_: &Dir) -> String {
    String::new()
}

// ─── The ways ───────────────────────────────────────────────────────────────

/// Every setting is a server's own here, and this one is on.
#[test]
fn a_server_with_nothing_set_carries_its_columns() {
    let cfg = ServerConfig::default();
    assert!(cfg.prop_column_restamp, "a server with nothing set retires its columns at every commit");
    assert!(cfg.prop_column_fold, "a server with nothing set notes no commit's nodes on its columns");
}

#[test]
fn every_statement_and_transaction_leaves_the_column_right() {
    let _alone = alone();
    let mut t = Twins::plain(&nothing, |_| {});
    let ways: [(&str, &[&str]); 22] = [
        ("a property set", &["MATCH (c:Crate {k: 7}) SET c.p = 900"]),
        ("a property set to null", &["MATCH (c:Crate {k: 8}) SET c.p = null"]),
        ("a property removed", &["MATCH (c:Crate {k: 17}) REMOVE c.p"]),
        ("a map laid over a node", &["MATCH (c:Crate {k: 9}) SET c = {k: 9, q: 'yew'}"]),
        ("a node emptied by SET n = {}", &["MATCH (c:Crate {k: 18}) SET c = {}"]),
        ("a map added by SET n +=", &["MATCH (c:Crate {k: 19}) SET c += {p: 901, q: 'yew'}"]),
        ("an empty map added", &["MATCH (c:Crate {k: 19}) SET c += {}"]),
        ("a property of a new name", &["MATCH (c:Crate {k: 21}) SET c.tare = 4"]),
        ("a node made", &["CREATE (:Crate {k: 5001, p: 902, q: 'yew'})"]),
        ("a hundred made by UNWIND", &["UNWIND range(5100, 5199) AS k CREATE (:Crate {k: k, p: 903})"]),
        (
            "MERGE, its two arms",
            &["UNWIND [22, 5002] AS k MERGE (c:Crate {k: k}) ON CREATE SET c.p = 904 ON MATCH SET c.p = 905"],
        ),
        ("FOREACH", &["MATCH (c:Crate {k: 23}) FOREACH (x IN [1, 2] | SET c.p = 900 + x)"]),
        ("a node deleted", &["MATCH (c:Crate {k: 5001}) DELETE c"]),
        ("a node deleted with its relationships", &["MATCH (c:Crate {k: 10}) DETACH DELETE c"]),
        ("a label added", &["MATCH (c:Spare {k: 9001}) SET c:Crate"]),
        ("a label removed", &["MATCH (c:Crate {k: 11}) REMOVE c:Crate"]),
        (
            "written outside the label, then given it",
            &["MATCH (c:Spare {k: 9002}) SET c.p = 906", "MATCH (c:Spare {k: 9002}) SET c:Crate"],
        ),
        (
            "the label taken off, written, given again",
            &[
                "MATCH (c:Kept {k: 12}) REMOVE c:Crate",
                "MATCH (c:Kept {k: 12}) SET c.p = 907, c.q = 'yew'",
                "MATCH (c:Kept {k: 12}) SET c:Crate",
            ],
        ),
        ("a relationship made", &["MATCH (a:Crate {k: 30}), (b:Crate {k: 31}) CREATE (a)-[:ON {w: 7}]->(b)"]),
        ("a relationship's property set", &["MATCH (:Crate {k: 30})-[r:ON]->(:Crate {k: 31}) SET r.w = 8, r.p = 1"]),
        ("a relationship deleted", &["MATCH (:Crate {k: 30})-[r:ON]->(:Crate {k: 31}) DELETE r"]),
        (
            "CALL IN TRANSACTIONS",
            &[
                "UNWIND range(100, 140) AS k CALL { WITH k MATCH (c:Crate {k: k}) SET c.p = 908 } IN TRANSACTIONS OF 7 ROWS",
            ],
        ),
    ];
    for (way, statements) in ways {
        t.each(way, Column::Carried, statements);
    }
    let several = [
        "MATCH (c:Crate {k: 13}) SET c.p = 909",
        "CREATE (:Crate {k: 5003, p: 910})",
        "MATCH (c:Crate {k: 13}) SET c.p = 911, c.q = null",
        "MATCH (c:Spare {k: 9003}) SET c:Crate",
        "MATCH (c:Crate {k: 14}) DETACH DELETE c",
    ];
    // Undone first: what it says is said again by the one that commits.
    t.held("a transaction rolled back", Column::Carried, |w| {
        w.begin(&[]).expect("BEGIN");
        several.iter().for_each(|q| drop(w.ok(q)));
        w.rollback();
    });
    t.held("a transaction of several statements", Column::Carried, |w| {
        w.begin(&[]).expect("BEGIN");
        several.iter().for_each(|q| drop(w.ok(q)));
        w.commit();
    });
    t.held("a node made and deleted in one transaction", Column::Carried, |w| {
        w.begin(&[]).expect("BEGIN");
        w.ok("CREATE (:Crate {k: 5004, p: 912})");
        w.ok("MATCH (c:Crate {k: 5004}) DELETE c");
        w.commit();
    });
    let divides = "MATCH (c:Crate) WHERE c.k IN [40, 41, 42] WITH c ORDER BY c.k SET c.p = 10 / (42 - c.k)";
    t.held("a statement refused half way", Column::Carried, |w| {
        w.run(divides).expect_err("set-up: it divides by zero at the third node");
    });
    t.held("a transaction whose statement is refused", Column::Carried, |w| {
        w.begin(&[]).expect("BEGIN");
        w.ok("MATCH (c:Crate {k: 43}) SET c.p = 913");
        w.run(divides).expect_err("set-up: it divides by zero at the third node");
    });
    t.judged();
}

#[test]
fn a_file_read_by_load_csv_leaves_the_column_right() {
    let _alone = alone();
    let mut t = Twins::plain(
        &|d: &Dir| {
            std::fs::write(d.p("csv/1/1/crates.csv"), "k,p\n21,920\n22,921\n23,922\n6001,923\n").expect("the file");
            format!("[load_csv]\ndir = {}\n", lit(&d.p("csv")))
        },
        |_| {},
    );
    let from = "LOAD CSV WITH HEADERS FROM 'file:///crates.csv' AS row";
    t.each(
        "LOAD CSV",
        Column::Carried,
        &[&format!("{from} MERGE (c:Crate {{k: toInteger(row.k)}}) SET c.p = toInteger(row.p)")],
    );
    t.each(
        "LOAD CSV in batches",
        Column::Carried,
        &[&format!(
            "{from} CALL {{ WITH row MATCH (c:Crate {{k: toInteger(row.k)}}) SET c.p = 924 }} IN TRANSACTIONS OF 2 ROWS"
        )],
    );
    t.judged();
}

#[test]
fn a_schema_change_beside_the_column_leaves_it_right() {
    let _alone = alone();
    let mut t = Twins::plain(&nothing, |_| {});
    for (way, statement) in [
        ("a uniqueness constraint made", "CREATE CONSTRAINT crate_k FOR (c:Crate) REQUIRE c.k IS UNIQUE"),
        ("a write under the constraint", "MERGE (c:Crate {k: 7}) ON MATCH SET c.p = 930"),
        ("a node made under the constraint", "CREATE (:Crate {k: 7001, p: 931})"),
        ("an index made over the column", "CREATE INDEX crate_p FOR (c:Crate) ON (c.p)"),
        ("a write of the indexed property", "MATCH (c:Crate {k: 8}) SET c.p = 932"),
        ("a label removed under the index", "MATCH (c:Crate {k: 9}) REMOVE c:Crate"),
        ("the index dropped", "DROP INDEX crate_p"),
        ("a write once the index is gone", "MATCH (c:Crate {k: 10}) SET c.p = 933"),
        ("the constraint dropped", "DROP CONSTRAINT crate_k"),
        ("a write once the constraint is gone", "MATCH (c:Crate {k: 11}) SET c.p = 934"),
    ] {
        t.each(way, Column::AsItMay, &[statement]);
    }
    t.judged();
}

/// Bulk ingest writes row by row outside any transaction, as `--bulk-ingest`
/// sets a server up. Such a write may retire the column.
#[test]
fn bulk_ingest_leaves_the_column_right() {
    let _alone = alone();
    let mut t = Twins::plain(&nothing, |cfg| {
        cfg.configure_graph = Some(Arc::new(|g: &Graph| {
            g.set_bulk_ingest(true).expect("bulk ingest");
            g.set_serialisable_autocommit(false);
        }));
    });
    for (way, statement) in [
        ("bulk: a property set", "MATCH (c:Crate {k: 7}) SET c.p = 940"),
        ("bulk: several set at once", "MATCH (c:Crate {k: 8}) SET c += {p: 941, q: 'yew'}"),
        ("bulk: a hundred made", "UNWIND range(8001, 8100) AS k CREATE (:Crate {k: k, p: 942})"),
        ("bulk: a label added", "MATCH (c:Spare {k: 9001}) SET c:Crate"),
        ("bulk: a label removed", "MATCH (c:Crate {k: 11}) REMOVE c:Crate"),
        ("bulk: a node deleted", "MATCH (c:Crate {k: 10}) DETACH DELETE c"),
    ] {
        t.each(way, Column::AsItMay, &[statement]);
    }
    t.judged();
}

/// `who` with a password's verifier in `d`, as the configuration writes it.
fn account(d: &Dir, who: &str, realms: &str, roles: &str) -> String {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let file = d.p(&format!("conf/{who}.phc"));
    std::fs::write(&file, format!("{phc}\n")).expect("the verifier");
    format!(
        "[[auth.local]]\nsubject = \"{who}\"\nverifier = 'file:{}'\nrealms = {realms}\nroles = {roles}\n",
        file.display()
    )
}

#[test]
fn a_followers_replay_leaves_the_column_right() {
    let _alone = alone();
    let start = |cached| {
        Side::start((1, 1), Some("fern"), None, cached, &|d: &Dir| {
            let mut text = String::from("[auth]\nadmin_step_up = false\n[[auth.role]]\nname = \"writer\"\n");
            for action in ["read", "write", "schema_write"] {
                text.push_str(&format!(
                    "[[auth.grant]]\nrole = \"writer\"\naction = \"{action}\"\nresource = \"realm:1\"\n"
                ));
            }
            text.push_str(&account(d, "fern", "[1]", "[\"writer\", \"follower:1\"]"));
            text.push_str(&pki().tls_section());
            let sec = SecurityConfig::parse(&text).expect("the configuration parses");
            (Store::new(), ServerConfig { security: Some(Arc::new(sec)), workers: 2, ..ServerConfig::default() })
        })
    };
    let mut t = Twins::of(start(true), start(false));
    t.both(crates);
    let replay = |seq: i64| {
        [("tx_metadata", map(&[("engram.follower", map(&[("stream", s("north")), ("seq", Value::Int(seq))]))]))]
    };
    t.held("a follower's replay", Column::Carried, |w| {
        w.begin(&replay(1)).expect("the replay opens");
        w.ok("MATCH (c:Crate {k: 7}) SET c.p = 950");
        w.ok("CREATE (:Crate {k: 5001, p: 951})");
        w.ok("MATCH (c:Crate {k: 10}) DETACH DELETE c");
        w.commit();
    });
    t.held("a follower's replay delivered again", Column::Carried, |w| {
        let said = w.begin(&replay(1)).expect_err("a second delivery opens");
        assert!(said.contains("AlreadyApplied"), "refused for another reason: {said}");
    });
    t.judged();
}

/// A namespace's second database: its columns are its own, and go with it.
#[test]
fn a_second_database_its_encryption_and_its_drop_leave_the_column_right() {
    let _alone = alone();
    engram_bolt::server::serve_databases_for_test(true);
    const HOME: Option<(i64, i64)> = Some((7, 1));
    let start = |cached| {
        Side::start((7, 1), Some("alice"), HOME, cached, &|d: &Dir| {
            let mut text = format!(
                "[auth]\nadmin_step_up = false\ndual_control = false\n\n\
                 [[auth.role]]\nname = \"staff\"\n\
                 [[auth.grant]]\nrole = \"staff\"\naction = \"read\"\nresource = \"realm:7\"\n\
                 [[auth.grant]]\nrole = \"staff\"\naction = \"write\"\nresource = \"realm:7\"\n\n{}\n\
                 [keys]\nkeystore = {}\nunlock_file = {}\n\n\
                 [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n",
                pki().tls_section(),
                lit(&d.p("conf/keystore")),
                lit(&d.p("conf/unlock")),
                lit(&d.p("audit")),
                lit(&d.p("beacons/beacons")),
                lit(&d.p("export/audit.jsonl")),
            );
            text.push_str(&account(d, "kate", "[]", "[\"key_admin\"]"));
            text.push_str(&account(d, "tad", "[7]", "[\"tenant_admin:7\"]"));
            text.push_str(&account(d, "alice", "[7]", "[\"staff\"]"));
            let sec = SecurityConfig::parse(&text).expect("the configuration parses");
            let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
            let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
            let data = d.p("data");
            let (store, cache) =
                Store::open_paged_dir_with_wal_with(&data, 4 << 20, &data.join("engram.wal"), Some(at_rest))
                    .expect("the store opens");
            let cfg = ServerConfig {
                security: Some(Arc::new(sec)),
                workers: 2,
                paged_dir: Some(data),
                paged_spill_cache: Some(cache),
                ..ServerConfig::default()
            };
            (store, cfg)
        })
    };
    let mut t = Twins::of(start(true), start(false));
    let at = [t.kept.addr, t.walked.addr];
    // What an administrator does, on a session of their own, on both servers.
    let tad = |statements: &[&str]| {
        for addr in at {
            let mut tad = Wire::open(addr, Some("tad"), None, None);
            statements.iter().for_each(|q| drop(tad.ok(q)));
        }
    };
    tad(&[
        "CREATE DATABASE harbor ON GRAPH 7/1",
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT ROLE payroll FOR REALM 7 TO USER 'alice'",
    ]);
    t.both(crates);
    t.on(Some("harbor"));
    t.both(crates);

    t.each("a write in a second database", Column::Carried, &["MATCH (c:Crate {k: 7}) SET c.p = 960"]);
    t.held("a write at home, the second database's column asked", Column::Carried, |w| {
        w.db = None;
        w.ok("MATCH (c:Crate {k: 8}) SET c.p = 961");
        w.db = Some("harbor");
    });
    t.on(None);
    t.held("a write in the second database, the home's column asked", Column::Carried, |w| {
        w.db = Some("harbor");
        w.ok("MATCH (c:Crate {k: 9}) SET c.p = 962");
        w.db = None;
    });
    t.on(Some("harbor"));

    // An administrator's statements, as the write: the kept server's call
    // first, then the walked one's.
    let administer = |t: &mut Twins, way: &str, statements: &[&str]| {
        let turn = std::cell::Cell::new(0);
        t.held(way, Column::AsItMay, |_| {
            let mut tad = Wire::open(at[turn.replace(turn.get() + 1)], Some("tad"), None, None);
            statements.iter().for_each(|q| drop(tad.ok(q)));
        });
    };
    administer(
        &mut t,
        "a property encrypted under its column",
        &[
            "CREATE COLUMN KEY hr ON GRAPH 7/1 DATABASE harbor",
            "ALTER PROPERTY p ON GRAPH 7/1 DATABASE harbor ENCRYPT WITH KEY hr",
            "GRANT DECRYPT ON GRAPH 7/1 DATABASE harbor PROPERTIES p TO payroll",
        ],
    );
    // An encrypted property has no column: from here the word's is asked.
    t.premise = 1;
    administer(&mut t, "the encrypted property's key turned", &["ROTATE COLUMN KEY hr ON GRAPH 7/1 DATABASE harbor"]);
    t.each(
        "a write of the encrypted property and its neighbour",
        Column::AsItMay,
        &["MATCH (c:Crate {k: 13}) SET c.p = 963, c.q = 'yew'"],
    );
    administer(&mut t, "the property decrypted", &["ALTER PROPERTY p ON GRAPH 7/1 DATABASE harbor DECRYPT FORCE"]);
    t.premise = 0;
    t.each("a write once it is decrypted", Column::AsItMay, &["MATCH (c:Crate {k: 15}) SET c.p = 964"]);
    administer(
        &mut t,
        "the database dropped and made again",
        &["DROP DATABASE harbor ON GRAPH 7/1", "CREATE DATABASE harbor ON GRAPH 7/1"],
    );
    let left = t.kept.reads.ok("MATCH (c:Crate) RETURN count(c) AS n");
    assert_eq!(left, [[Value::Int(0)]], "a database made again answers with what the dropped one held");
    t.judged();
}

/// What [`ASKED`] is answered with by hand, so that two servers wrong alike do
/// not pass.
#[test]
fn the_answers_are_the_ones_the_writes_make() {
    let _alone = alone();
    let mut t = Twins::plain(&nothing, |_| {});
    let sum = |rows: Rows| match rows.first().and_then(|r| r.first()) {
        Some(Value::Int(n)) => *n,
        other => panic!("no sum: {other:?}"),
    };
    let before = sum(t.kept.reads.ok(ASKED[0]));
    assert_eq!(before, 2_000 / 50 * (49 * 50 / 2));
    // 7 becomes 900, and a node of 100 comes.
    t.each(
        "a sum by hand",
        Column::Carried,
        &["MATCH (c:Crate {k: 7}) SET c.p = 900", "CREATE (:Crate {k: 5001, p: 100})"],
    );
    assert_eq!(sum(t.kept.reads.ok(ASKED[0])), before - 7 + 900 + 100);
    let words = t.kept.reads.ok(ASKED[1]);
    assert_eq!(words.len(), 4, "three words and none: {words:?}");
    t.judged();
}
