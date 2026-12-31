//! `CREATE DATABASE`, `SHOW DATABASES` and a grant on one database: who may,
//! what each is told, and that whoever may not learns nothing of what there
//! is. With authentication on, by the server's administration; with none,
//! where anybody may, over the wire.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_audit::AuditEvent;
use engram_authz::{AUTHZ_NS, PolicySnapshot, Principal, PrincipalParts, SessionPolicy};
use engram_bolt::{
    AdminCaller, AdminContext, AdminExecutor, AdminRefusal, AuditRefused, AuditShare, AuditSink, AuditTicket, Decoder,
    Pack,
};
use engram_cypher::{AdminCmd, Stmt, Value};
use engram_graph::QueryResult;
use engram_key::{Namespace, Realm};
use engram_server::admin::{AdminOptions, Administration};
use engram_server::databases::{Databases, FIRST_NUMBER, MOST};
use engram_server::host::{Connection, Host, HostOptions};
use engram_server::{Served, ServerConfig};
use engram_store::{NamespaceRegistry, NamespaceRole, Store};

const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";
const NOT_FOUND: &str = "Neo.ClientError.Database.DatabaseNotFound";

/// What went on the record, or a trail that takes nothing.
#[derive(Default)]
struct Trail {
    taken: Mutex<Vec<String>>,
    full: bool,
}

impl AuditSink for Trail {
    fn record(
        &self,
        _: u64,
        _: Realm,
        _: Option<&Principal>,
        event: AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        if self.full {
            return Err(AuditRefused);
        }
        self.taken.lock().expect("the trail").push(format!("{event:?}"));
        Ok(None)
    }
}

/// An administration of realm 7's namespaces 1 and 2, whose administrator is
/// tad, and of realm 8's namespace 1.
fn administration(store: &Store) -> (Arc<Administration>, Arc<Served>) {
    engram_bolt::server::serve_databases_for_test(true);
    let mut registry = NamespaceRegistry::new();
    registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = registry.mint_system_write().expect("the one capability");
    for (realm, ns) in [(7, 1), (7, 2), (8, 1)] {
        registry.declare(Namespace(ns), NamespaceRole::TenantOverlay(Realm(realm))).expect("declare");
    }
    let served = Arc::new(Served::new(registry));
    let loaded = Administration::open(
        store.clone(),
        Arc::clone(&served),
        cap,
        PolicySnapshot::new(),
        AdminOptions::default(),
        Box::new(|_| {}),
    )
    .unwrap_or_else(|e| panic!("open: {e}"));
    (loaded.admin, served)
}

fn principal(subject: &str, realms: &[u32], roles: &[&str]) -> Principal {
    Principal::new(PrincipalParts {
        subject: subject.into(),
        issuer: "local".into(),
        realms: realms.iter().map(|r| Realm(*r)).collect(),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        authenticated_at_ms: 1_000,
        ..PrincipalParts::default()
    })
}

fn tad() -> Principal {
    principal("tad", &[7], &["tenant_admin:7"])
}

/// `src`, run by `p` in a session of `home`, recorded on `trail`.
fn run_on(
    trail: &Trail,
    admin: &Administration,
    p: &Principal,
    home: Option<(u32, u32)>,
    src: &str,
) -> Result<QueryResult, AdminRefusal> {
    let cmd: AdminCmd = match engram_cypher::parse_any(src) {
        Ok(Stmt::Admin(cmd)) => cmd,
        other => panic!("{src}: {other:?}"),
    };
    let policy = SessionPolicy::compile(p, &admin.policy().load(), 2_000).expect("a policy");
    let mut tickets = Vec::new();
    let caller = AdminCaller {
        connection: 1,
        principal: p,
        policy: &policy,
        now_ms: 2_000,
        tls: true,
        loopback: true,
        statement: [0; 32],
        realm: Realm(7),
        share: AuditShare::Realm(Realm(7)),
    };
    let mut cx = AdminContext::new(caller, trail, &mut tickets).at_home(home.map(|(r, n)| (Realm(r), Namespace(n))));
    admin.execute(&mut cx, &cmd)
}

fn run(admin: &Administration, p: &Principal, home: (u32, u32), src: &str) -> Result<QueryResult, AdminRefusal> {
    run_on(&Trail::default(), admin, p, Some(home), src)
}

fn must(admin: &Administration, p: &Principal, home: (u32, u32), src: &str) -> QueryResult {
    run(admin, p, home, src).unwrap_or_else(|e| panic!("{src}: {}: {}", e.code, e.message))
}

/// What `src` is refused with, or `None`.
fn told(admin: &Administration, p: &Principal, home: (u32, u32), src: &str) -> Option<(String, String)> {
    run(admin, p, home, src).err().map(|e| (e.code.to_string(), e.message))
}

/// The names a listing holds.
fn names(listing: &QueryResult) -> Vec<String> {
    let at = listing.columns.iter().position(|c| c == "name").expect("a name");
    let name = |v: &Value| match v {
        Value::Str(s) => s.to_string(),
        other => panic!("a name is a string, not {other:?}"),
    };
    listing.rows.iter().map(|r| name(&r[at])).collect()
}

#[test]
fn who_may_not_make_one_learns_nothing_of_the_names() {
    let store = Store::new();
    let (admin, _) = administration(&store);
    must(&admin, &tad(), (7, 1), "CREATE DATABASE harbor");
    must(&admin, &tad(), (7, 1), "CREATE ROLE clerks FOR REALM 7");
    must(&admin, &tad(), (7, 1), "GRANT READ ON GRAPH 7/1 TO clerks");
    let rita = principal("rita", &[7], &["clerks"]);
    let boss = principal("boss", &[8], &["tenant_admin:8"]);
    for (who, home) in [(&rita, (7, 1)), (&boss, (8, 1))] {
        let taken = told(&admin, who, home, "CREATE DATABASE harbor ON GRAPH 7/1");
        assert_eq!(taken.as_ref().map(|t| t.0.as_str()), Some(FORBIDDEN), "a session without the right is told whether a name is taken: {taken:?}");
        assert!(taken.as_ref().is_some_and(|t| t.1.contains("may not make databases")), "refused for another reason: {taken:?}");
        for other in ["CREATE DATABASE quarry ON GRAPH 7/1", "CREATE DATABASE x ON GRAPH 7/1"] {
            assert_eq!(told(&admin, who, home, other), taken, "a session without the right is told whether a name is taken");
        }
        // Nor by a grant that names one, which is refused for want of its
        // right in the words of a grant on the home.
        let on_home = told(&admin, who, home, "GRANT READ ON GRAPH 7/1 TO clerks");
        assert_eq!(on_home.as_ref().map(|t| t.0.as_str()), Some(FORBIDDEN), "the control: it may grant nothing in realm 7");
        for name in ["harbor", "quarry"] {
            assert_eq!(
                told(&admin, who, home, &format!("GRANT READ ON GRAPH 7/1 DATABASE {name} TO clerks")),
                on_home,
                "a session without the right is told whether a name is taken"
            );
        }
    }
    // The control: whoever has the right is answered both.
    for q in ["CREATE DATABASE quarry ON GRAPH 7/1", "GRANT READ ON GRAPH 7/1 DATABASE harbor TO clerks"] {
        must(&admin, &tad(), (7, 1), q);
    }
}

#[test]
fn a_session_is_shown_the_databases_it_may_open_and_no_other() {
    let store = Store::new();
    let (admin, served) = administration(&store);
    for (home, name) in [((7, 1), "quarry"), ((7, 1), "Harbor"), ((7, 2), "meadow")] {
        must(&admin, &tad(), home, &format!("CREATE DATABASE {name}"));
    }
    must(&admin, &tad(), (7, 1), "CREATE ROLE clerks FOR REALM 7");
    must(&admin, &tad(), (7, 1), "GRANT READ ON GRAPH 7/1 TO clerks");
    let rita = principal("rita", &[7], &["clerks"]);
    let shown = |p: &Principal, home, src: &str| names(&must(&admin, p, home, src));

    assert_eq!(
        shown(&tad(), (7, 1), "SHOW DATABASES"),
        ["harbor", "neo4j", "quarry", "system"],
        "an administrator is shown another namespace's database, or not its own"
    );
    assert_eq!(shown(&tad(), (7, 2), "SHOW DATABASES"), ["meadow", "neo4j", "system"]);
    assert_eq!(
        shown(&rita, (7, 1), "SHOW DATABASES"),
        ["neo4j", "system"],
        "a session was shown a database it may not open"
    );
    // One it may not open is answered as one there is not.
    let absent = must(&admin, &rita, (7, 1), "SHOW DATABASE orchard");
    let hidden = must(&admin, &rita, (7, 1), "SHOW DATABASE harbor");
    assert_eq!((absent.columns, absent.rows), (hidden.columns, hidden.rows), "a session was shown a database it may not open");

    // Granted by name: that one, and neither its neighbour nor its home.
    must(&admin, &tad(), (7, 1), "GRANT READ ON GRAPH 7/1 DATABASE HARBOR TO clerks");
    assert_eq!(
        shown(&rita, (7, 1), "SHOW DATABASES"),
        ["harbor", "neo4j", "system"],
        "a grant on a database does not hold there"
    );
    let number = served.databases().find(Realm(7), Namespace(1), "harbor").expect("listed").number;
    must(&admin, &tad(), (7, 1), "REVOKE READ ON GRAPH 7/1 FROM clerks");
    let policy = SessionPolicy::compile(&rita, &admin.policy().load(), 2_000).expect("a policy");
    assert!(policy.may_read_ns(Realm(7), number), "a grant on a database does not hold there");
    assert!(!policy.may_read_ns(Realm(7), Namespace(1)), "a grant on a database holds on its home");

    // What lists the grant names the database, and never its number.
    let listed = format!("{:?}", must(&admin, &tad(), (7, 1), "SHOW PRIVILEGES ON GRAPH 7/1 DATABASE harbor").rows);
    assert!(listed.contains("graph 7/1 database harbor"), "a listing does not name the database: {listed}");
    assert!(!listed.contains(&number.0.to_string()), "a listing gives a database's number: {listed}");

    let nobodys = told(&admin, &tad(), (7, 1), "GRANT READ ON GRAPH 7/1 DATABASE orchard TO clerks");
    assert_eq!(nobodys.map(|t| t.0).as_deref(), Some(NOT_FOUND), "a grant on a database there is not was taken");
}

/// The server's shared corpora have no databases. A grant that names one there
/// is refused by whoever may grant the corpus, and is never taken for a grant
/// on the whole of it.
#[test]
fn a_shared_corpus_has_no_database_to_grant() {
    let store = Store::new();
    let (admin, _) = administration(&store);
    let sec = principal("sec", &[], &["security_admin"]);
    must(&admin, &sec, (7, 1), "CREATE ROLE readers");
    let grants = |admin: &Administration| must(admin, &sec, (7, 1), "SHOW PRIVILEGES").rows;
    let before = grants(&admin);
    let answer = told(&admin, &sec, (7, 1), "GRANT READ ON GRAPH 0/9 DATABASE harbor TO readers");
    assert_eq!(answer.map(|t| t.0).as_deref(), Some(NOT_FOUND), "a grant on a corpus's database is one on the corpus");
    assert_eq!(grants(&admin), before, "a grant on a corpus's database is one on the corpus");
    must(&admin, &sec, (7, 1), "GRANT READ ON GRAPH 0/9 TO readers");
    let answer = told(&admin, &sec, (7, 1), "REVOKE READ ON GRAPH 0/9 DATABASE harbor FROM readers");
    assert_eq!(answer.map(|t| t.0).as_deref(), Some(NOT_FOUND), "a grant on a corpus's database is one on the corpus");
    assert_ne!(grants(&admin), before, "the control: the corpus itself is granted");
    must(&admin, &sec, (7, 1), "REVOKE READ ON GRAPH 0/9 FROM readers");
    assert_eq!(grants(&admin), before, "the control: and taken back");
}

/// A grant that gives a database's number is answered as one that gives a
/// number nothing is under: whoever may grant nothing there is refused in the
/// same words, and whoever may is told the same of both.
#[test]
fn a_grant_by_number_tells_nobody_what_is_under_it() {
    let store = Store::new();
    let (admin, served) = administration(&store);
    must(&admin, &tad(), (7, 1), "CREATE DATABASE harbor");
    must(&admin, &tad(), (7, 1), "CREATE ROLE clerks FOR REALM 7");
    let number = served.databases().find(Realm(7), Namespace(1), "harbor").expect("listed").number.0;
    let nothing = if number == FIRST_NUMBER { number + 1 } else { number - 1 };
    let rita = principal("rita", &[7], &["clerks"]);
    let boss = principal("boss", &[8], &["tenant_admin:8"]);
    for (who, home, may) in [(rita, (7, 1), false), (boss, (8, 1), false), (tad(), (7, 1), true)] {
        let by = |n: u32| {
            let answer = run(&admin, &who, home, &format!("GRANT READ ON GRAPH 7/{n} TO clerks"));
            answer.map(|r| (r.columns, r.rows)).map_err(|e| (e.code, e.message.replace(&n.to_string(), "#")))
        };
        let of_one = by(number);
        assert_eq!(of_one.is_ok(), may, "{of_one:?}");
        assert_eq!(of_one, by(nothing), "a grant tells that a number is a database's");
    }
}

#[test]
fn a_name_is_taken_once_and_a_namespace_has_so_many() {
    let store = Store::new();
    let (admin, served) = administration(&store);
    must(&admin, &tad(), (7, 1), "CREATE DATABASE harbor");
    let code = |src: &str| told(&admin, &tad(), (7, 1), src).map(|t| t.0);
    assert_eq!(code("CREATE DATABASE HARBOR").as_deref(), Some("Neo.ClientError.Database.ExistingDatabaseFound"));
    let id = |served: &Served| served.databases().find(Realm(7), Namespace(1), "harbor").map(|d| (d.number, d.id));
    let was = id(&served);
    must(&admin, &tad(), (7, 1), "CREATE DATABASE harbor IF NOT EXISTS");
    // Over one that exists it waits for a second principal, as a drop does.
    let asked = must(&admin, &tad(), (7, 1), "CREATE OR REPLACE DATABASE harbor");
    assert_eq!(asked.columns[0], "request", "{asked:?}");
    let told = format!("{:?}", asked.rows);
    assert!(told.contains("run CREATE DATABASE"), "whoever asked is not told that none is made in its place: {told}");
    assert_eq!(id(&served), was, "a database that exists was replaced on one principal's word");
    for no_name in ["CREATE DATABASE neo4j", "CREATE DATABASE `har bor`"] {
        assert_eq!(code(no_name).as_deref(), Some("Neo.ClientError.Statement.SemanticError"), "{no_name}");
    }

    for i in 1..MOST {
        must(&admin, &tad(), (7, 1), &format!("CREATE DATABASE depot{i}"));
    }
    assert_eq!(
        code("CREATE DATABASE quarry").as_deref(),
        Some("Neo.ClientError.Database.DatabaseLimitReached"),
        "a namespace took more databases than its bound"
    );
    must(&admin, &tad(), (7, 2), "CREATE DATABASE quarry");

    // A session bound to no graph says which namespace it means.
    let trail = Trail::default();
    let of_none = run_on(&trail, &admin, &tad(), None, "CREATE DATABASE meadow").expect_err("of no namespace");
    assert!(of_none.message.contains("bound to no graph"), "{}", of_none.message);
    assert!(run_on(&trail, &admin, &tad(), None, "CREATE DATABASE meadow ON GRAPH 7/2").is_ok());
    // And a namespace the server does not serve has none.
    let nowhere = run_on(&trail, &admin, &tad(), None, "CREATE DATABASE meadow ON GRAPH 7/9").expect_err("no namespace of its");
    assert!(nowhere.message.contains("is no tenant's namespace this server serves"), "{}", nowhere.message);
}

#[test]
fn one_is_on_the_record_before_it_is_made() {
    let store = Store::new();
    let (admin, served) = administration(&store);
    let trail = Trail::default();
    run_on(&trail, &admin, &tad(), Some((7, 1)), "CREATE DATABASE harbor").expect("made");
    let taken = trail.taken.lock().expect("the trail").join("\n");
    let id = served.databases().find(Realm(7), Namespace(1), "harbor").expect("listed").identity();
    assert!(taken.contains("CREATE DATABASE") && taken.contains(&format!("graph 7/1 databaseID {id}")), "{taken}");
    assert!(!taken.contains("harbor"), "the record holds a database's name: {taken}");

    let full = Trail {
        full: true,
        ..Trail::default()
    };
    let off = run_on(&full, &admin, &tad(), Some((7, 1)), "CREATE DATABASE quarry").expect_err("off the record");
    assert_eq!(off.code, "Neo.TransientError.General.AuditUnavailable", "{}", off.message);
    assert!(
        served.databases().find(Realm(7), Namespace(1), "quarry").is_none(),
        "a database was made that is not on the record"
    );
    let after = Databases::default();
    after.read(&store, None).expect("read");
    assert!(after.find(Realm(7), Namespace(1), "harbor").is_some(), "what was made is not in the store");
    assert!(after.find(Realm(7), Namespace(1), "quarry").is_none(), "a database was made that is not on the record");
    run_on(&trail, &admin, &tad(), Some((7, 1)), "CREATE DATABASE quarry").expect("the control: on the record it is made");
}

// ─── Where nobody logs on ───────────────────────────────────────────────────

struct InProcess {
    c: Connection,
    replies: Vec<u8>,
}

impl InProcess {
    fn send(&mut self, tag: u8, fields: Vec<Pack>) {
        let mut payload = Vec::new();
        engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
        let mut out = (payload.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        self.write_all(&out).expect("send");
    }

    /// The next message: its tag, and its first field.
    fn next(&mut self) -> (u8, Option<Value>) {
        let mut payload = Vec::new();
        loop {
            let mut h = [0u8; 2];
            self.read_exact(&mut h).expect("chunk header");
            let size = u16::from_be_bytes(h) as usize;
            if size == 0 {
                if payload.is_empty() {
                    continue;
                }
                let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                    panic!("an undecodable message");
                };
                return (tag, fields.into_iter().next().and_then(|f| f.into_value().ok()));
            }
            let mut chunk = vec![0u8; size];
            self.read_exact(&mut chunk).expect("chunk");
            payload.extend_from_slice(&chunk);
        }
    }

    /// The first value of each record `q` answers; a refusal fails the test.
    fn ask(&mut self, q: &str) -> Vec<Value> {
        let none = || Pack::Value(Value::Map(Default::default()));
        self.send(0x10, vec![Pack::Value(Value::Str(q.into())), none(), none()]);
        self.send(0x3F, vec![Pack::Value(Value::Map([("n".to_string(), Value::Int(-1))].into_iter().collect()))]);
        let (tag, said) = self.next();
        assert_eq!(tag, 0x70, "{q}: {said:?}");
        let mut out = Vec::new();
        loop {
            match self.next() {
                (0x71, Some(Value::List(row))) => out.push(row[0].clone()),
                (tag, said) => {
                    assert_eq!(tag, 0x70, "{q}: {said:?}");
                    return out;
                }
            }
        }
    }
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

/// An embedding with no security configuration: it makes one, lists it, and
/// has it after a start over the same store.
#[test]
fn where_nobody_logs_on_anybody_may() {
    engram_bolt::server::serve_databases_for_test(true);
    let store = Store::new();
    for start in ["the first start", "the next start"] {
        let of = store.clone();
        let host = Host::start(move || (of, Realm(1), Namespace(1)), ServerConfig::default(), HostOptions::default())
            .expect("the host boots");
        let mut s = InProcess {
            c: host.connect().expect("an in-process connection"),
            replies: Vec::new(),
        };
        s.write_all(&[
            0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ])
        .expect("handshake");
        let mut version = [0u8; 4];
        s.read_exact(&mut version).expect("version");
        for tag in [0x01, 0x6A] {
            s.send(tag, vec![Pack::Value(Value::Map(Default::default()))]);
            assert_eq!(s.next().0, 0x70, "{start}");
        }
        s.ask("CREATE DATABASE harbor IF NOT EXISTS");
        let listed: Vec<String> = s
            .ask("SHOW DATABASES")
            .iter()
            .map(|v| match v {
                Value::Str(name) => name.to_string(),
                other => panic!("a name is a string, not {other:?}"),
            })
            .collect();
        assert_eq!(listed, ["harbor", "neo4j", "system"], "a database made where nobody logs on is not listed ({start})");
        // What it makes is hidden like any other: no number opens it.
        let list = Databases::default();
        list.read(&store, None).expect("read");
        let number = list.find(Realm(1), Namespace(1), "harbor").expect("in the store").number;
        assert!(number.0 >= FIRST_NUMBER, "{start}");
        let _ = host.shutdown(Duration::from_secs(10));
    }
}
