#![allow(clippy::disallowed_methods)]
//! The `db` a driver names, for one transaction or one statement: what runs
//! on which database, over one connection that uses several, however each
//! transaction ended. And what is told of a database the session may not
//! open: the same, byte for byte, as of one there is not.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const NOT_FOUND: &str = "Neo.ClientError.Database.DatabaseNotFound";
const SUCCESS: u8 = 0x70;
const FAILURE: u8 = 0x7F;

// ─── Wire ───────────────────────────────────────────────────────────────────

type Meta = BTreeMap<String, Value>;

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// `{db: name}`, or no extras at all.
fn db(name: Option<&str>) -> Pack {
    map(&name.map(|n| ("db", s(n))).into_iter().collect::<Vec<_>>())
}

struct Client<S>(S);

impl<S: Read + Write> Client<S> {
    /// A session on `sock`, of Bolt 5.8, logged on as `who`.
    fn open(sock: S, who: Option<&str>) -> Client<S> {
        let mut c = Client(sock);
        let mut hello = vec![0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x08, 0x05];
        hello.extend([0u8; 12]);
        c.0.write_all(&hello).expect("handshake");
        let mut version = [0u8; 4];
        c.0.read_exact(&mut version).expect("version");
        assert_eq!(version, [0, 0, 8, 5], "Bolt 5.8");
        assert_eq!(c.ask(0x01, vec![map(&[])]).0, SUCCESS, "HELLO");
        c.log_on(who);
        c
    }

    fn log_on(&mut self, who: Option<&str>) {
        let credential: Vec<(&str, Value)> = who
            .map(|who| vec![("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])
            .unwrap_or_default();
        let (tag, said) = self.ask(0x6A, vec![map(&credential)]);
        assert_eq!(tag, SUCCESS, "LOGON of {who:?}: {said:?}");
    }

    fn send(&mut self, tag: u8, fields: Vec<Pack>) {
        let mut payload = Vec::new();
        engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
        let mut out = (payload.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        self.0.write_all(&out).expect("send");
    }

    /// The next message, as it came.
    fn raw(&mut self) -> Vec<u8> {
        let mut payload = Vec::new();
        loop {
            let mut h = [0u8; 2];
            self.0.read_exact(&mut h).expect("chunk header");
            let size = u16::from_be_bytes(h) as usize;
            if size == 0 {
                if payload.is_empty() {
                    continue;
                }
                return payload;
            }
            let mut chunk = vec![0u8; size];
            self.0.read_exact(&mut chunk).expect("chunk");
            payload.extend_from_slice(&chunk);
        }
    }

    /// The next message: its tag, and its fields.
    fn next(&mut self) -> (u8, Vec<Pack>) {
        let Ok(Pack::Struct { tag, fields }) = Decoder::new(&self.raw()).decode() else {
            panic!("an undecodable message");
        };
        (tag, fields)
    }

    fn meta(&mut self) -> (u8, Meta) {
        let (tag, fields) = self.next();
        match fields.into_iter().next().and_then(|f| f.into_value().ok()) {
            Some(Value::Map(m)) => (tag, m),
            _ => (tag, Meta::new()),
        }
    }

    /// One message, and what it is answered with.
    fn ask(&mut self, tag: u8, fields: Vec<Pack>) -> (u8, Meta) {
        self.send(tag, fields);
        self.meta()
    }

    fn begin(&mut self, name: Option<&str>) -> (u8, Meta) {
        self.ask(0x11, vec![db(name)])
    }

    fn commit(&mut self) -> (u8, Meta) {
        self.ask(0x12, Vec::new())
    }

    fn reset(&mut self) {
        assert_eq!(self.ask(0x0F, Vec::new()).0, SUCCESS, "RESET");
    }

    fn run(&mut self, name: Option<&str>, q: &str) -> (u8, Meta) {
        self.ask(0x10, vec![Pack::Value(s(q)), map(&[]), db(name)])
    }

    /// The records of stream `qid`, each its first field, and what ended it.
    fn pull(&mut self, qid: i64) -> (Vec<Value>, Meta) {
        self.send(0x3F, vec![map(&[("n", Value::Int(-1)), ("qid", Value::Int(qid))])]);
        let mut rows = Vec::new();
        loop {
            let (tag, fields) = self.next();
            let first = fields.into_iter().next().and_then(|f| f.into_value().ok());
            match (tag, first) {
                (0x71, Some(Value::List(row))) => rows.push(row[0].clone()),
                (SUCCESS, Some(Value::Map(m))) => return (rows, m),
                other => panic!("a PULL is answered with {other:?}"),
            }
        }
    }

    /// `q` on `name`, run and read whole: its first column.
    fn all(&mut self, name: Option<&str>, q: &str) -> Vec<Value> {
        let (tag, said) = self.run(name, q);
        assert_eq!(tag, SUCCESS, "{q} on {name:?}: {said:?}");
        let Some(Value::Int(qid)) = said.get("qid") else {
            panic!("a RUN names its stream: {said:?}");
        };
        self.pull(*qid).0
    }

    /// How many crates there are on `name`.
    fn crates(&mut self, name: Option<&str>) -> i64 {
        match self.all(name, "MATCH (c:Crate) RETURN count(c) AS n")[..] {
            [Value::Int(n)] => n,
            ref other => panic!("a count is one number, not {other:?}"),
        }
    }

    /// A refusal's code and words, after which the session goes on.
    fn refused(&mut self, (tag, said): (u8, Meta)) -> (String, String) {
        assert_eq!(tag, FAILURE, "it was answered: {said:?}");
        self.reset();
        let text = |k: &str| match said.get(k) {
            Some(Value::Str(v)) => v.to_string(),
            _ => String::new(),
        };
        // Bolt 5.7 and later name the code apart from the GQL status.
        let code = if said.contains_key("neo4j_code") { text("neo4j_code") } else { text("code") };
        (code, text("message"))
    }
}

struct InProcess {
    c: Connection,
    replies: Vec<u8>,
}

impl Read for InProcess {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.replies.is_empty() {
            self.replies = self.c.recv_timeout(Duration::from_secs(30)).map_err(std::io::Error::other)?;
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

/// An embedding with no security configuration whose namespace has the
/// databases `harbor` and `quarry`, and one session of it.
fn embedded() -> (Host, Client<InProcess>) {
    engram_bolt::server::serve_databases_for_test(true);
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), ServerConfig::default(), HostOptions::default())
        .expect("the host boots");
    let c = host.connect().expect("an in-process connection");
    let mut c = Client::open(InProcess { c, replies: Vec::new() }, None);
    c.all(None, "CREATE DATABASE harbor");
    c.all(None, "CREATE DATABASE quarry");
    (host, c)
}

// ─── Where it runs ──────────────────────────────────────────────────────────

const HARBOR: Option<&str> = Some("harbor");
const QUARRY: Option<&str> = Some("quarry");

#[test]
fn a_statement_runs_where_it_says_and_the_next_one_at_home() {
    let (_host, mut c) = embedded();
    c.all(Some("HARBOR"), "CREATE (:Crate {n: 1})");
    assert_eq!(c.crates(None), 0, "a statement that names no database ran on the last one's");
    assert_eq!(c.crates(HARBOR), 1);
    assert_eq!(c.crates(QUARRY), 0, "a database shows its neighbour's node");
    c.all(None, "CREATE (:Crate {n: 2}) CREATE (:Crate {n: 3})");
    assert_eq!((c.crates(Some("neo4j")), c.crates(HARBOR), c.crates(QUARRY)), (2, 1, 0));
}

/// One connection, two databases, and every way a transaction can end.
#[test]
fn a_transaction_keeps_its_database_until_it_ends_and_no_longer() {
    let (_host, mut c) = embedded();
    // Committed: on its own, whatever its statements leave out. The one that
    // names it comes first: a session that had gone home would refuse it.
    assert_eq!(c.begin(HARBOR).0, SUCCESS);
    let (tag, said) = c.run(HARBOR, "CREATE (:Crate)");
    assert_eq!(tag, SUCCESS, "a statement of a transaction is not on its database: {said:?}");
    let Some(Value::Int(qid)) = said.get("qid") else {
        panic!("a RUN names its stream: {said:?}");
    };
    c.pull(*qid);
    c.all(None, "CREATE (:Crate)");
    assert_eq!(c.commit().0, SUCCESS);
    assert_eq!((c.crates(None), c.crates(HARBOR)), (0, 2), "a transaction's writes landed on another database");

    // A statement of it that names another is refused, and it is rolled
    // back on its own.
    assert_eq!(c.begin(HARBOR).0, SUCCESS);
    c.all(None, "CREATE (:Crate)");
    let elsewhere = c.run(QUARRY, "CREATE (:Crate)");
    assert_eq!(c.refused(elsewhere).0, NOT_FOUND, "a statement left its transaction's database");
    assert_eq!((c.crates(None), c.crates(HARBOR), c.crates(QUARRY)), (0, 2, 0));

    // A second BEGIN moves nothing from under the first.
    assert_eq!(c.begin(HARBOR).0, SUCCESS);
    c.all(None, "CREATE (:Crate)");
    let second = c.begin(QUARRY);
    assert_eq!(
        c.refused(second).0,
        "Neo.ClientError.Transaction.TransactionStartFailed",
        "a second BEGIN was let in by the database it names"
    );
    assert_eq!((c.crates(None), c.crates(HARBOR), c.crates(QUARRY)), (0, 2, 0));

    // Rolled back by its client; failed; left by a LOGOFF. After each the
    // session is at home.
    assert_eq!(c.begin(HARBOR).0, SUCCESS);
    c.all(None, "CREATE (:Crate)");
    assert_eq!(c.ask(0x13, Vec::new()).0, SUCCESS, "ROLLBACK");
    c.all(None, "CREATE (:Crate)");
    assert_eq!((c.crates(None), c.crates(HARBOR)), (1, 2), "a statement after a ROLLBACK ran on the transaction's database");

    assert_eq!(c.begin(HARBOR).0, SUCCESS);
    let failed = c.run(None, "RETURN 1 +");
    c.refused(failed);
    c.all(None, "CREATE (:Crate)");
    assert_eq!((c.crates(None), c.crates(HARBOR)), (2, 2), "a statement after a RESET ran on the transaction's database");

    assert_eq!(c.begin(HARBOR).0, SUCCESS);
    c.all(None, "CREATE (:Crate)");
    assert_eq!(c.ask(0x6B, Vec::new()).0, SUCCESS, "LOGOFF");
    c.log_on(None);
    c.all(None, "CREATE (:Crate)");
    assert_eq!((c.crates(None), c.crates(HARBOR)), (3, 2), "a statement after a LOGOFF ran on the transaction's database");
}

/// A database dropped under an open transaction takes what it wrote with it,
/// and the transaction is told so.
#[test]
fn a_transaction_on_a_dropped_database_commits_nothing() {
    let (host, mut c) = embedded();
    let mut other = Client::open(
        InProcess {
            c: host.connect().expect("an in-process connection"),
            replies: Vec::new(),
        },
        None,
    );
    for name in ["harbor", "quarry"] {
        assert_eq!(c.begin(Some(name)).0, SUCCESS);
        c.all(None, "CREATE (:Crate)");
        other.all(None, &format!("DROP DATABASE {name}"));
        // One asks with its COMMIT, the other with one more statement.
        let next = if name == "harbor" { c.commit() } else { c.run(None, "RETURN 1 AS n") };
        assert_eq!(next.0, FAILURE, "a transaction on a dropped database went on");
        assert_eq!(c.refused(next).0, "Neo.ClientError.Transaction.Terminated");
        let gone = c.run(Some(name), "RETURN 1 AS n");
        assert_eq!(c.refused(gone).0, NOT_FOUND, "a dropped database is opened by its name");
        assert_eq!(c.crates(None), 0);
    }
    // The same name again is another, and empty.
    c.all(None, "CREATE DATABASE harbor");
    assert_eq!(c.crates(HARBOR), 0, "a new database shows what a dropped one held");
}

#[test]
fn what_comes_back_names_the_database_it_came_from() {
    let (_host, mut c) = embedded();
    c.all(HARBOR, "CREATE (:Crate)");
    let at = |said: &Meta| said.get("db").cloned();
    let (_, first) = c.run(Some("Harbor"), "MATCH (c:Crate) RETURN c");
    assert_eq!(at(&first), None, "RUN tells a client that named its database which it is");
    // A second stream, of the home, is opened before the first is read.
    let (_, second) = c.run(None, "RETURN 1 AS n");
    assert_eq!(at(&second), Some(s("neo4j")), "RUN at home");
    let qid = |said: &Meta| match said.get("qid") {
        Some(Value::Int(q)) => *q,
        other => panic!("a stream has a number, not {other:?}"),
    };
    let (_, end) = c.pull(qid(&first));
    assert_eq!(at(&end), Some(s("harbor")), "the last PULL names the database the session is at, and not the stream's");
    let (_, end) = c.pull(qid(&second));
    assert_eq!(at(&end), Some(s("neo4j")), "the last PULL at home");

    let (_, begun) = c.begin(HARBOR);
    assert_eq!(at(&begun), None, "BEGIN tells a client that named its database which it is");
    assert_eq!(c.commit().0, SUCCESS);
    let (_, begun) = c.begin(None);
    assert_eq!(at(&begun), Some(s("neo4j")), "BEGIN at home");
    assert_eq!(c.commit().0, SUCCESS);

    let route = |c: &mut Client<InProcess>, name: Option<&str>| {
        c.ask(0x66, vec![map(&[]), Pack::Value(Value::List(Arc::default())), db(name)])
    };
    for (name, says) in [(None, "neo4j"), (QUARRY, "quarry")] {
        let (_, said) = route(&mut c, name);
        let Some(Value::Map(table)) = said.get("rt") else {
            panic!("ROUTE answers a table: {said:?}");
        };
        assert_eq!(table.get("db"), Some(&s(says)), "ROUTE");
    }
    assert_eq!(c.crates(None), 0, "ROUTE moved the session");
    let nowhere = route(&mut c, Some("orchard"));
    assert_eq!(c.refused(nowhere).0, NOT_FOUND);
}

/// Ids are counted in each database, so the first node of each is node 0 of
/// it: an element id says which.
#[test]
fn an_element_id_finds_nothing_in_another_database() {
    let (_host, mut c) = embedded();
    for name in [None, HARBOR, QUARRY] {
        c.all(name, "CREATE (:Crate {at: 1})-[:BESIDE]->(:Crate {at: 2})");
    }
    let id = |c: &mut Client<InProcess>, name| match c.all(name, "MATCH (c:Crate {at: 1}) RETURN elementId(c) AS id")[..] {
        [Value::Str(ref id)] => id.to_string(),
        ref other => panic!("an element id is a string, not {other:?}"),
    };
    let ids: Vec<String> = [None, HARBOR, QUARRY].into_iter().map(|name| id(&mut c, name)).collect();
    // A relationship's likewise.
    let rel = |c: &mut Client<InProcess>, name| match c.all(name, "MATCH ()-[r:BESIDE]->() RETURN elementId(r) AS id")[..] {
        [Value::Str(ref id)] => id.to_string(),
        ref other => panic!("an element id is a string, not {other:?}"),
    };
    let rels: Vec<String> = [None, HARBOR, QUARRY].into_iter().map(|name| rel(&mut c, name)).collect();
    for (i, own) in rels.iter().enumerate() {
        for (j, name) in [None, HARBOR, QUARRY].into_iter().enumerate() {
            let found = c.all(name, &format!("MATCH ()-[r]->() WHERE elementId(r) = '{own}' RETURN type(r) AS t"));
            let want = if i == j { vec![s("BESIDE")] } else { Vec::new() };
            assert_eq!(found, want, "an element id of one database found a relationship of another: {own} on {name:?}");
        }
    }
    for (i, own) in ids.iter().enumerate() {
        for (j, name) in [None, HARBOR, QUARRY].into_iter().enumerate() {
            let found = c.all(name, &format!("MATCH (c) WHERE elementId(c) = '{own}' RETURN c.at AS at"));
            let want = if i == j { vec![Value::Int(1)] } else { Vec::new() };
            assert_eq!(found, want, "an element id of one database found a node of another: {own} on {name:?}");
            let listed = c.all(name, &format!("MATCH (c) WHERE elementId(c) IN ['{own}'] RETURN c.at AS at"));
            assert_eq!(listed, want, "an element id of one database found a node of another: {own} IN on {name:?}");
        }
    }
    // The id a node goes out with is the one elementId() gives.
    let (_, said) = c.run(HARBOR, "MATCH (c:Crate {at: 1})-[r:BESIDE]->() RETURN c, elementId(r) AS r");
    let Some(Value::Int(qid)) = said.get("qid") else {
        panic!("{said:?}");
    };
    c.send(0x3F, vec![map(&[("n", Value::Int(-1)), ("qid", Value::Int(*qid))])]);
    let sent = String::from_utf8_lossy(&c.raw()).into_owned();
    assert!(sent.contains(&ids[1]), "a node goes out with another id than elementId() gives it: {sent}");
    let relationship = ids[1].replacen("n:", "r:", 1);
    let prefix = &relationship[..relationship.rfind(':').expect("a number")];
    assert!(sent.contains(prefix), "a relationship's element id does not name its database: {sent}");
}

// ─── What a statement says of itself ────────────────────────────────────────

#[test]
fn a_statement_runs_where_its_use_says() {
    let (_host, mut c) = embedded();
    c.all(None, "USE Harbor CREATE (:Crate)");
    assert_eq!((c.crates(None), c.crates(HARBOR)), (0, 1), "a statement did not run where its USE says");
    // Over the extra of its own message, the home's name too.
    c.all(HARBOR, "USE quarry CREATE (:Crate)");
    c.all(HARBOR, "USE neo4j CREATE (:Crate)");
    assert_eq!(
        (c.crates(None), c.crates(HARBOR), c.crates(QUARRY)),
        (1, 1, 1),
        "a statement did not run where its USE says"
    );
    // A schema statement and a listing as well as a query.
    c.all(None, "USE harbor CREATE INDEX by_n FOR (c:Crate) ON (c.n)");
    let named = |c: &mut Client<InProcess>, q: &str| c.all(None, q).contains(&s("by_n"));
    assert!(named(&mut c, "USE harbor SHOW INDEXES YIELD name"));
    assert!(!named(&mut c, "SHOW INDEXES YIELD name"), "a statement with no USE ran on the last one's");
    // Described there, and refused there.
    let (tag, _) = c.run(None, "EXPLAIN USE harbor MATCH (c:Crate) RETURN c");
    assert_eq!(tag, SUCCESS);
    c.reset();
    let by_extra = c.run(Some("orchard"), "RETURN 1 AS n");
    let by_extra = c.refused(by_extra);
    for q in ["USE orchard RETURN 1 AS n", "EXPLAIN USE orchard RETURN 1 AS n"] {
        let by_use = c.run(None, q);
        assert_eq!(c.refused(by_use), by_extra, "{q}");
    }
}

/// One statement is on one database, and one transaction is.
#[test]
fn a_use_leaves_neither_its_transaction_nor_its_statement() {
    let (_host, mut c) = embedded();
    assert_eq!(c.begin(HARBOR).0, SUCCESS);
    c.all(None, "USE harbor CREATE (:Crate)");
    let elsewhere = c.run(None, "USE quarry CREATE (:Crate)");
    assert_eq!(c.refused(elsewhere).0, NOT_FOUND, "a USE left its transaction's database");
    assert_eq!((c.crates(HARBOR), c.crates(QUARRY)), (0, 0));

    c.all(HARBOR, "CREATE (:Crate)");
    let own = "USE harbor CALL { USE harbor MATCH (c:Crate) RETURN count(c) AS n } RETURN n";
    assert_eq!(c.all(None, own), vec![Value::Int(1)]);
    // Another inside it is refused, and alike whether or not it is there.
    let mut told = |name: &str| {
        let q = format!("USE harbor CALL {{ USE {name} MATCH (c:Crate) RETURN count(c) AS n }} RETURN n");
        let answer = c.run(None, &q);
        c.refused(answer)
    };
    let there = told("quarry");
    assert_eq!(there.0, "Neo.ClientError.Statement.SemanticError", "a subquery read another database: {}", there.1);
    assert_eq!(there, told("orchard"), "a refusal tells whether a database is there");
}

#[test]
fn system_takes_administrative_statements_and_no_other() {
    let (_host, mut c) = embedded();
    c.all(None, "CREATE (:Crate)");
    for (name, q) in [
        (Some("system"), "MATCH (c:Crate) RETURN c"),
        (Some("SYSTEM"), "CREATE (:Crate)"),
        (None, "USE system MATCH (c:Crate) RETURN c"),
        (Some("system"), "CREATE INDEX FOR (c:Crate) ON (c.n)"),
    ] {
        let answer = c.run(name, q);
        assert_eq!(answer.0, FAILURE, "`system` answered from the home's graph: {q}");
        assert_eq!(c.refused(answer).0, "Neo.ClientError.Statement.SemanticError", "{q}");
    }
    c.all(Some("system"), "CREATE DATABASE meadow");
    for (name, q) in [(Some("system"), "SHOW DATABASES YIELD name"), (None, "USE system SHOW DATABASES")] {
        assert!(c.all(name, q).contains(&s("meadow")), "{q}");
    }
    assert_eq!(c.crates(None), 1, "a statement after one on `system` is not at home");
}

/// A database closed to writes, and one stopped: for the next statement, and
/// for the COMMIT of a transaction that was open.
#[test]
fn what_is_closed_or_stopped_takes_nothing_more() {
    const READ_ONLY: &str = "Neo.ClientError.General.WriteOnReadOnlyAccessDatabase";
    let (host, mut c) = embedded();
    let mut admin = Client::open(
        InProcess {
            c: host.connect().expect("an in-process connection"),
            replies: Vec::new(),
        },
        None,
    );
    c.all(HARBOR, "CREATE (:Crate)");
    assert_eq!(c.begin(HARBOR).0, SUCCESS);
    c.all(None, "CREATE (:Crate)");
    admin.all(None, "ALTER DATABASE harbor SET ACCESS READ ONLY");
    let late = c.commit();
    assert_eq!(late.0, FAILURE, "a transaction committed its writes to a database closed to them");
    assert_eq!(c.refused(late).0, READ_ONLY);
    for q in ["CREATE (:Crate)", "MATCH (c:Crate) DELETE c", "CREATE INDEX FOR (c:Crate) ON (c.n)"] {
        let write = c.run(HARBOR, q);
        assert_eq!(write.0, FAILURE, "a database closed to writes took one: {q}");
        assert_eq!(c.refused(write).0, READ_ONLY, "{q}");
    }
    // It is read, in a transaction too, and its neighbour is written.
    assert_eq!(c.begin(HARBOR).0, SUCCESS);
    assert_eq!(c.crates(None), 1);
    assert_eq!(c.commit().0, SUCCESS, "a transaction that only read was refused");
    c.all(QUARRY, "CREATE (:Crate)");
    admin.all(None, "ALTER DATABASE harbor SET ACCESS READ WRITE");
    c.all(HARBOR, "CREATE (:Crate)");
    assert_eq!(c.crates(HARBOR), 2);

    assert_eq!(c.begin(HARBOR).0, SUCCESS);
    c.all(None, "CREATE (:Crate)");
    admin.all(None, "STOP DATABASE harbor");
    let late = c.commit();
    assert_eq!(late.0, FAILURE, "a transaction committed in a stopped database");
    c.refused(late);
    let stopped = c.run(HARBOR, "RETURN 1 AS n");
    let told = "the database `harbor` is stopped: its administrator starts it with START DATABASE";
    assert_eq!(c.refused(stopped), (NOT_FOUND.to_string(), told.to_string()), "a stopped database was opened");
    admin.all(None, "START DATABASE harbor");
    assert_eq!(c.crates(HARBOR), 2, "a database started again is not as it was stopped");
}

#[test]
fn a_database_says_what_it_is() {
    let (_host, mut c) = embedded();
    let info = |c: &mut Client<InProcess>, name, what: &str| c.all(name, &format!("CALL db.info() YIELD {what} RETURN {what}"));
    assert_eq!(info(&mut c, HARBOR, "name"), vec![s("harbor")], "db.info() names another database");
    let id = c.all(None, "SHOW DATABASES YIELD name, databaseID WHERE name = 'harbor' RETURN databaseID");
    assert_eq!(info(&mut c, HARBOR, "id"), id);
    assert!(!id.contains(&Value::Null), "{id:?}");
    assert!(!info(&mut c, HARBOR, "creationDate").contains(&Value::Null));
    assert_eq!(info(&mut c, None, "name"), vec![s("neo4j")]);
    assert_eq!(info(&mut c, None, "id"), vec![Value::Null]);
    // In a transaction, whose reads are of a view of the graph.
    assert_eq!(c.begin(QUARRY).0, SUCCESS);
    assert_eq!(info(&mut c, None, "name"), vec![s("quarry")], "db.info() names another database");
    assert_eq!(c.commit().0, SUCCESS);
}

// ─── What is told ───────────────────────────────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-standing-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dir(root)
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

/// A server of realm 1's namespaces 1 and 2: tad is the realm's
/// administrator, and rita reads namespace 1's own graph.
fn serve(d: &Dir) -> SocketAddr {
    engram_bolt::server::serve_databases_for_test(true);
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.0.join("conf/pw.phc"), format!("{phc}\n")).expect("write");
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n{}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         [[namespace]]\nrealm = 1\nnamespace = 2\n\n\
         [[auth.role]]\nname = \"home\"\n\
         [[auth.grant]]\nrole = \"home\"\naction = \"read\"\nresource = \"namespace:1/1\"\n",
        pki().tls_section(),
        lit(&d.0.join("conf/keystore")),
        lit(&d.0.join("conf/unlock")),
        lit(&d.0.join("audit")),
        lit(&d.0.join("beacons/beacons")),
    );
    for (who, roles) in [("tad", "[\"tenant_admin:1\"]"), ("rita", "[\"home\"]")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = 'file:{}'\nrealms = [1]\nroles = {roles}\n",
            d.0.join("conf/pw.phc").display()
        ));
    }
    let security = SecurityConfig::parse(&text).expect("the configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

fn connect(addr: SocketAddr, who: &str) -> Client<Stream> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(sock) => break sock,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    Client::open(sock, Some(who))
}

#[test]
fn a_database_it_may_not_open_is_one_there_is_not() {
    let d = Dir::new();
    let addr = serve(&d);
    // Bound to no graph: it administers, and reads nothing.
    let mut tad = connect(addr, "tad");
    for q in [
        "CREATE DATABASE harbor ON GRAPH 1/1",
        "CREATE DATABASE quarry ON GRAPH 1/1",
        "CREATE DATABASE meadow ON GRAPH 1/2",
        "CREATE ROLE clerks FOR REALM 1",
        "GRANT READ ON GRAPH 1/1 DATABASE harbor TO clerks",
        "GRANT ROLE clerks FOR REALM 1 TO USER 'rita'",
    ] {
        tad.all(None, q);
    }
    let mut rita = connect(addr, "rita");
    assert_eq!(rita.crates(HARBOR), 0, "the control: a database she may read");
    assert_eq!(rita.begin(HARBOR).0, SUCCESS);
    let (_, committed) = rita.commit();
    let bookmark = committed.get("bookmark").cloned().expect("a bookmark");

    // `quarry` is there and not hers, `meadow` is another namespace's, and
    // `orchard` is nowhere. Whatever asks, and with whatever bookmark, the
    // three are told alike.
    let with = |name: &str| map(&[("db", s(name)), ("bookmarks", Value::List(vec![bookmark.clone()].into()))]);
    // The control: the same three, with the same bookmark, of one she may open.
    assert_eq!(rita.ask(0x11, vec![with("harbor")]).0, SUCCESS, "BEGIN");
    assert_eq!(rita.commit().0, SUCCESS);
    let (tag, ran) = rita.ask(0x10, vec![Pack::Value(s("RETURN 1 AS n")), map(&[]), with("harbor")]);
    let (SUCCESS, Some(Value::Int(qid))) = (tag, ran.get("qid")) else {
        panic!("RUN on a database she may open: {ran:?}");
    };
    rita.pull(*qid);
    let (tag, routed) = rita.ask(0x66, vec![map(&[]), Pack::Value(Value::List(Arc::default())), db(HARBOR)]);
    assert_eq!(tag, SUCCESS, "ROUTE: {routed:?}");
    for who in ["rita", "tad"] {
        let mut c = connect(addr, who);
        let mut told = |name: &str| {
            let begun = c.ask(0x11, vec![with(name)]);
            let begun = c.refused(begun);
            let run = c.ask(0x10, vec![Pack::Value(s("RETURN 1 AS n")), map(&[]), with(name)]);
            let run = c.refused(run);
            let used = format!("USE {name} RETURN 1 AS n");
            let used = c.ask(0x10, vec![Pack::Value(s(&used)), map(&[]), map(&[])]);
            let used = c.refused(used);
            let routed = c.ask(0x66, vec![map(&[]), Pack::Value(Value::List(Arc::default())), db(Some(name))]);
            let routed = c.refused(routed);
            [begun, run, used, routed]
        };
        let absent = told("orchard");
        assert!(absent.iter().all(|(code, _)| code == NOT_FOUND), "{absent:?}");
        assert!(!absent.iter().any(|(_, m)| m.contains("orchard")), "a refusal repeats the name: {absent:?}");
        for name in ["quarry", "meadow"] {
            assert_eq!(told(name), absent, "{who} is told that there is a database {name}");
        }
    }

    // What was granted is taken back: from the next statement it is one
    // there is not, and her home goes on.
    tad.all(None, "REVOKE READ ON GRAPH 1/1 DATABASE harbor FROM clerks");
    let gone = rita.run(HARBOR, "RETURN 1 AS n");
    assert_eq!(rita.refused(gone).0, NOT_FOUND, "a database whose grant was revoked is still opened");
    assert_eq!(rita.crates(None), 0);
}
