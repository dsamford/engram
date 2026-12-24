#![allow(clippy::disallowed_methods)]
//! A file export goes out only with its audit record (the security plan's
//! NEW-11: every export is audited as a data access, and the trail fails
//! closed).
//!
//! The file is written, and made durable under its name, before the
//! statement returns; its record is taken after. A trail that refuses the
//! record — full, or the session's share of it spent — used to fail the
//! statement and leave the file, possibly in the clear, in the export
//! directory with nothing on the record. Now the file goes with the refused
//! record. And what the server says of a file beside its record — a cleartext
//! file under the production profile is a weakened default — reaches the
//! record.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use engram_audit::AuditEvent;
use engram_authz::{
    Action, AuthError, AuthMethod, Authenticator, Credentials, Effect, Grant, LoginThrottle, PolicySnapshot,
    Principal, PrincipalParts, Resource, ThrottleConfig,
};
use engram_bolt::{
    AuditRefused, AuditSink, AuditTicket, BookmarkKey, BoltServer, Decoder, GraphResolver, Pack, ResolveError,
    SessionSecurity,
};
use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId};
use engram_cypher::{Value, parse_statement};
use engram_graph::Graph;
use engram_graph::export::{ExportFile, ExportSink, ExportWriter, ExportWritten};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const REALM: Realm = Realm(1);
const NS: Namespace = Namespace(1);

/// What the sink says of each file beside its record.
const NOTE: &str = "a weakened default under profile = \"production\": the graph's data in the clear";

/// `u`, password `pw`, holding role `r`.
struct One;

impl Authenticator for One {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        matches!(c, Credentials::Basic { .. })
    }
    fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        match *c {
            Credentials::Basic { principal: "u", password: "pw" } => Ok(Principal::new(PrincipalParts {
                subject: "u".into(),
                issuer: "local".into(),
                realms: [REALM].into_iter().collect(),
                roles: ["r".to_string()].into_iter().collect(),
                authenticated_at_ms: now_ms,
                method: Some(AuthMethod::Local),
                ..PrincipalParts::default()
            })),
            _ => Err(AuthError::Unauthenticated),
        }
    }
}

/// Takes every record — every export's refused while `refusing`.
#[derive(Default)]
struct Trail {
    refusing: AtomicBool,
    taken: Mutex<Vec<AuditEvent>>,
}

impl AuditSink for Trail {
    fn record(&self, _: u64, _: Realm, _: Option<&Principal>, e: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        if matches!(e, AuditEvent::Export(_)) && self.refusing.load(Ordering::Relaxed) {
            return Err(AuditRefused);
        }
        self.taken.lock().expect("lock").push(e);
        Ok(None)
    }
}

/// A server's export directory: each file written, in the clear, by the
/// name the call gives, and said to be a weakened default.
struct Directory(PathBuf);

struct Written {
    out: std::fs::File,
    path: PathBuf,
}

impl ExportSink for Directory {
    fn create(&self, file: &ExportFile<'_>) -> Result<Box<dyn ExportWriter>, String> {
        let path = self.0.join(file.name);
        let out = std::fs::OpenOptions::new().write(true).create_new(true).open(&path).map_err(|e| e.to_string())?;
        Ok(Box::new(Written { out, path }))
    }
}

impl ExportWriter for Written {
    fn record(&mut self, json: &[u8]) -> Result<(), String> {
        self.out.write_all(json).and_then(|()| self.out.write_all(b"\n")).map_err(|e| e.to_string())
    }
    fn finish(self: Box<Self>, _rows: u64) -> Result<ExportWritten, String> {
        self.out.sync_all().map_err(|e| e.to_string())?;
        Ok(ExportWritten { path: self.path.display().to_string(), key: None, note: Some(NOTE.into()) })
    }
    fn abandon(self: Box<Self>) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// [`Directory`], with another session committing a person to the graph as
/// its first file is opened: a commit landing while an export runs.
struct Landing {
    dir: PathBuf,
    graph: std::sync::Weak<Graph>,
    landed: AtomicBool,
}

impl ExportSink for Landing {
    fn create(&self, file: &ExportFile<'_>) -> Result<Box<dyn ExportWriter>, String> {
        if !self.landed.swap(true, Ordering::SeqCst) {
            let graph = self.graph.upgrade().expect("the graph");
            // On a thread of its own: the export's holds the transaction.
            std::thread::scope(|s| {
                s.spawn(|| {
                    let q = parse_statement("CREATE (:Person {name: 'cat'})").expect("parses");
                    engram_graph::run_query(&graph, &q, BTreeMap::new()).expect("the commit lands");
                })
                .join()
                .expect("the commit");
            });
        }
        Directory(self.dir.clone()).create(file)
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("engram-bolt-export-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Scratch(d)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A graph of two people, exported into `dir`, and a session of `u`, who
/// may read the graph and export it.
fn rig(dir: &Path) -> (Arc<Trail>, BoltServer) {
    rig_seeded(dir, "CREATE (:Person {name: 'ann'}), (:Person {name: 'bob'})")
}

/// [`rig`], over the graph `seed` makes.
fn rig_seeded(dir: &Path, seed: &str) -> (Arc<Trail>, BoltServer) {
    let dir = dir.to_path_buf();
    rig_with(seed, move |_| Arc::new(Directory(dir)))
}

/// [`rig_seeded`], its files written by the sink `sink` makes for its graph.
fn rig_with(seed: &str, sink: impl FnOnce(&Arc<Graph>) -> Arc<dyn ExportSink>) -> (Arc<Trail>, BoltServer) {
    let graph = Arc::new(Graph::new(Store::new(), REALM, NS));
    let seed = parse_statement(seed).expect("seed parses");
    engram_graph::run_query(&graph, &seed, BTreeMap::new()).expect("seeded");
    graph.set_export_sink(Some(sink(&graph)));

    let mut snap = PolicySnapshot::new();
    snap.declare_role("r", None).expect("role");
    for action in [Action::Read, Action::Export] {
        snap.grant(Grant::new("r", Effect::Allow, action, Resource::Namespace(REALM, NS)).expect("grant"))
            .expect("granted");
    }
    let policy = Arc::new(snap);
    let trail = Arc::new(Trail::default());
    let rng = DeterministicKeyRng::from_seed(31);
    let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &rng).expect("key");
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(One),
        policy: Arc::new(move || Arc::clone(&policy)),
        clock: Arc::new(|| 1_000_000),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::clone(&trail) as Arc<dyn AuditSink>,
        bookmarks: Arc::new(BookmarkKey::new(&dek)),
        max_token_lifetime_ms: None,
        default_namespace: NS,
        admin: None,
        admin_step_up: true,
        prepare: None,
        keys_unavailable: None,
        limits: None,
        certificate_revoked: None,
    });
    let g = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
        if (r, n) == (REALM, NS) { Ok(Arc::clone(&g)) } else { Err(ResolveError::NotServed) }
    });
    let mut s = BoltServer::routed(resolver, graph);
    s.set_security(security);
    s.set_peer_addr("10.0.0.7".into());
    s.feed(&V54).expect("handshake");
    assert_eq!(replies(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello"))[0].0, 0x70, "HELLO");
    let r = replies(
        &s.feed(&msg(0x6A, vec![map(&[("scheme", st("basic")), ("principal", st("u")), ("credentials", st("pw"))])]))
            .expect("logon"),
    );
    assert_eq!(r[0].0, 0x70, "u logs on: {r:?}");
    (trail, s)
}

const V54: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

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

fn st(v: &str) -> Value {
    Value::Str(v.into())
}

/// `(tag, fields)` per reply message.
fn replies(bytes: &[u8]) -> Vec<(u8, Vec<Value>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                out.push((tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect()));
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

fn code(fields: &[Value]) -> String {
    match fields.first() {
        Some(Value::Map(m)) => match m.get("code") {
            Some(Value::Str(c)) => c.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// RUN and PULL `q`, pipelined as a driver sends them: every reply.
fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Value>)> {
    let mut b = msg(0x10, vec![Pack::Value(st(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    replies(&s.feed(&b).expect("run"))
}

const EXPORT: &str = "CALL engram.export.file('Person', 'people.jsonl', {cleartext: true}) YIELD rows RETURN rows";

#[test]
fn a_file_export_whose_record_is_refused_leaves_no_file() {
    let d = Scratch::new("refused");
    let (trail, mut s) = rig(&d.0);
    trail.refusing.store(true, Ordering::Relaxed);
    let r = run(&mut s, EXPORT);
    assert_eq!(r[0].0, 0x7F, "the statement fails: {r:?}");
    assert_eq!(code(&r[0].1), engram_bolt::AUDIT_UNAVAILABLE, "as the trail's unavailability: {r:?}");
    assert!(
        !d.0.join("people.jsonl").exists(),
        "a file export whose record the trail refused was left in the export directory, with nothing on the \
         record"
    );
    // Once the trail takes records again, the same export is written, and
    // recorded.
    assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset"))[0].0, 0x70, "RESET");
    trail.refusing.store(false, Ordering::Relaxed);
    let r = run(&mut s, EXPORT);
    assert_eq!(r[1], (0x71, vec![Value::List(vec![Value::Int(2)].into())]), "{r:?}");
    assert!(d.0.join("people.jsonl").exists(), "the export taken on the record was not left in place");
}

#[test]
fn what_the_server_says_of_a_file_export_is_on_its_record() {
    let d = Scratch::new("note");
    let (trail, mut s) = rig(&d.0);
    let r = run(&mut s, EXPORT);
    assert_eq!(r[0].0, 0x70, "{r:?}");
    let taken = trail.taken.lock().expect("lock");
    let to: Vec<&str> = taken
        .iter()
        .filter_map(|e| match e {
            AuditEvent::Export(x) => Some(x.to.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(to.len(), 1, "one export, one record: {to:?}");
    assert!(to[0].contains("cleartext file") && to[0].contains("people.jsonl"), "{to:?}");
    assert!(to[0].contains("weakened"), "the record of a weakened default does not say so: {to:?}");
}

/// What an export took is named on its record so that no two kinds of
/// export share a name: a relationship type as a pattern names one,
/// `[:PAID]`, and a label as it is — or, holding a character a type is
/// written with, in backquotes. A node export of the label `[:PAID]` is not
/// recorded as a relationship export of `PAID`, and a label `PAID` is a
/// third name.
#[test]
fn a_label_written_as_a_relationship_type_is_not_recorded_as_one() {
    let d = Scratch::new("subject");
    let (trail, mut s) = rig_seeded(&d.0, "CREATE (:`[:PAID]` {name: 'ann'})-[:PAID]->(:Person {name: 'bob'})");
    for q in [
        "CALL engram.export.nodes('[:PAID]') YIELD id RETURN count(id)",
        "CALL engram.export.relationships('PAID') YIELD id RETURN count(id)",
        "CALL engram.export.nodes('PAID') YIELD id RETURN count(id)",
    ] {
        let r = run(&mut s, q);
        assert_eq!(r[0].0, 0x70, "{q}: {r:?}");
    }
    let taken = trail.taken.lock().expect("lock");
    let named: Vec<&str> = taken
        .iter()
        .filter_map(|e| match e {
            AuditEvent::Export(x) => Some(x.label.0.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        named,
        ["`[:PAID]`", "[:PAID]", "PAID"],
        "a node export and a relationship export share a name on the record"
    );
}

/// A file export in a transaction that has written nothing reads the
/// transaction's snapshot (L-1088), and is written once. Read on the graph,
/// then read again at the snapshot because a commit landed while it ran, it
/// wrote its file twice: the second was refused as a file already there,
/// and the first was left with nothing on the record. It reads the view at
/// the snapshot from the start: one file, of the people the transaction
/// sees, and one record.
#[test]
fn a_file_export_in_a_transaction_that_has_written_nothing_is_written_once_from_its_snapshot() {
    let d = Scratch::new("snapshot");
    let dir = d.0.clone();
    let (trail, mut s) = rig_with("CREATE (:Person {name: 'ann'}), (:Person {name: 'bob'})", move |g| {
        Arc::new(Landing { dir, graph: Arc::downgrade(g), landed: AtomicBool::new(false) })
    });
    let begun = replies(&s.feed(&msg(0x11, vec![map(&[])])).expect("begin"));
    assert_eq!(begun[0].0, 0x70, "BEGIN: {begun:?}");
    let r = run(&mut s, EXPORT);
    assert_eq!(r[0].0, 0x70, "the export, a commit landing while it ran: {r:?}");
    assert_eq!(r[1], (0x71, vec![Value::List(vec![Value::Int(2)].into())]), "the people the transaction sees: {r:?}");
    let committed = replies(&s.feed(&msg(0x12, vec![])).expect("commit"));
    assert_eq!(committed[0].0, 0x70, "COMMIT: {committed:?}");
    let written = std::fs::read_to_string(d.0.join("people.jsonl")).expect("the file");
    assert_eq!(written.lines().count(), 2, "the file holds what the transaction sees: {written}");
    let taken = trail.taken.lock().expect("lock");
    let exports = taken.iter().filter(|e| matches!(e, AuditEvent::Export(_))).count();
    assert_eq!(exports, 1, "one file, one record");
}
