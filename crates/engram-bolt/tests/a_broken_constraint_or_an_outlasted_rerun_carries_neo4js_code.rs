//! The RUN path's two Neo4j codes the remediation plan's A1 left for the
//! rebase, because the security milestone's M1 was rewriting that path:
//!
//! * a write a constraint refuses is `Neo.ClientError.Schema.ConstraintValidationFailed`
//!   (on RUN, and at COMMIT), and `CREATE CONSTRAINT` over data that already
//!   breaks it is `…ConstraintCreationFailed`. Both used to arrive as
//!   `Neo.ClientError.Statement.ExecutionFailed`, which an application cannot
//!   tell from any other failure;
//! * a schema statement of an explicit transaction that its COMMIT cannot
//!   apply is refused at the COMMIT, and nothing of the transaction stands: a
//!   constraint the COMMIT cannot build over the data is
//!   `Neo.DatabaseError.Schema.ConstraintCreationFailed` (ledger L-2370), and
//!   a statement the COMMIT cannot apply otherwise is
//!   `Neo.ClientError.Transaction.TransactionCommitFailed`, in exact words a
//!   client may match on;
//! * an autocommit statement whose conflicts outlast its re-runs is
//!   `Neo.TransientError.Transaction.Outdated`, the class every driver
//!   retries. It used to be `ExecutionFailed` too, so the one failure that is
//!   safe to retry was the one a driver gave up on.
//!
//! The conflict is made deterministic with the MERGE race hook: between the
//! MERGE's empty match and its create, another thread commits the node the
//! MERGE is about to create, and precision locking makes the MERGE's commit
//! conflict. With no re-runs allowed the statement must fail retryably and
//! publish nothing; with the default it must re-run and converge.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnPhase, Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const FAILURE: u8 = 0x7F;
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;
const RESET: u8 = 0x0F;

/// The 6.x driver's handshake: manifest v1, then the pick of 6.0.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, // magic
    0x00, 0x00, 0x01, 0xFF, // manifest v1
    0x00, 0x08, 0x08, 0x05, // 5.8 back to 5.0
    0x00, 0x02, 0x04, 0x04, // 4.4 back to 4.2
    0x00, 0x00, 0x00, 0x03, // 3.0
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn empty_map() -> Pack {
    Pack::Value(Value::Map(BTreeMap::new()))
}

/// Every reply in `bytes`, as (tag, fields).
fn replies(bytes: &[u8]) -> Vec<(u8, Vec<Pack>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes(bytes[at..at + 2].try_into().expect("2")) as usize;
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                let mut d = Decoder::new(&payload);
                let Pack::Struct { tag, fields } = d.decode().expect("reply decodes") else {
                    panic!("reply was not a structure");
                };
                out.push((tag, fields));
                payload.clear();
            }
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

fn session(g: &Arc<Graph>) -> BoltServer {
    let mut s = BoltServer::shared(Arc::clone(g));
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    for tag in [HELLO, LOGON] {
        let r = replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"));
        assert_eq!(r[0].0, SUCCESS, "{tag:#x} succeeds: {r:?}");
    }
    s
}

fn ctl(s: &mut BoltServer, tag: u8) -> Vec<(u8, Vec<Pack>)> {
    replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"))
}

fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Pack>)> {
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(pull))]));
    replies(&s.feed(&bytes).expect("run+pull"))
}

fn ok(r: &[(u8, Vec<Pack>)], what: &str) {
    assert!(r.iter().all(|(t, _)| *t == SUCCESS || *t == RECORD), "{what}: {r:?}");
}

fn str_at<'a>(m: &'a BTreeMap<String, Value>, k: &str) -> &'a str {
    match m.get(k) {
        Some(Value::Str(s)) => s,
        other => panic!("`{k}` is not a string: {other:?}"),
    }
}

/// The first FAILURE in `r`: its code, its classification and its message.
fn failure(r: &[(u8, Vec<Pack>)], what: &str) -> (String, String, String) {
    let (_, fields) = r.iter().find(|(t, _)| *t == FAILURE).unwrap_or_else(|| panic!("{what} must fail: {r:?}"));
    let Some(Pack::Value(Value::Map(m))) = fields.first() else {
        panic!("a FAILURE carries a metadata map");
    };
    assert_eq!(str_at(m, "neo4j_code"), str_at(m, "code"), "one code under both names");
    let Some(Value::Map(diag)) = m.get("diagnostic_record") else {
        panic!("a 6.0 FAILURE carries a diagnostic record: {m:?}");
    };
    (
        str_at(m, "code").to_string(),
        str_at(diag, "_classification").to_string(),
        str_at(m, "message").to_string(),
    )
}

fn count(s: &mut BoltServer, q: &str) -> i64 {
    let r = run(s, q);
    let (_, fields) = r.iter().find(|(t, _)| *t == RECORD).unwrap_or_else(|| panic!("a record: {r:?}"));
    let Some(Pack::Value(Value::List(row))) = fields.first() else {
        panic!("a record row");
    };
    match row[0] {
        Value::Int(n) => n,
        ref other => panic!("{other:?}"),
    }
}

fn graph() -> Arc<Graph> {
    Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)))
}

#[test]
fn a_write_a_unique_constraint_refuses_is_constraint_validation_failed_on_run() {
    let g = graph();
    let mut s = session(&g);
    ok(&run(&mut s, "CREATE CONSTRAINT u FOR (p:Person) REQUIRE p.email IS UNIQUE"), "constraint");
    ok(&run(&mut s, "CREATE (:Person {email: 'a@x'})"), "first");

    let r = run(&mut s, "CREATE (:Person {email: 'a@x'})");
    let (code, class, message) = failure(&r, "the duplicate");
    assert_eq!(code, "Neo.ClientError.Schema.ConstraintValidationFailed");
    assert_eq!(class, "CLIENT_ERROR");
    assert!(message.contains("Person") && message.contains("email"), "names the constraint: {message}");
    ok(&ctl(&mut s, RESET), "RESET");
    assert_eq!(count(&mut s, "MATCH (p:Person) RETURN count(p)"), 1, "nothing was written");
}

#[test]
fn a_duplicate_inside_an_explicit_transaction_carries_the_same_code() {
    let g = graph();
    let mut s = session(&g);
    ok(&run(&mut s, "CREATE CONSTRAINT u FOR (p:Person) REQUIRE p.email IS UNIQUE"), "constraint");
    ok(&run(&mut s, "CREATE (:Person {email: 'a@x'})"), "first");

    ok(&ctl(&mut s, BEGIN), "BEGIN");
    // Refused where the engine meets it — on RUN or at COMMIT — with the same
    // code either way.
    let r = run(&mut s, "CREATE (:Person {email: 'a@x'})");
    let r = if r.iter().any(|(t, _)| *t == FAILURE) { r } else { ctl(&mut s, COMMIT) };
    let (code, _, _) = failure(&r, "the duplicate in a transaction");
    assert_eq!(code, "Neo.ClientError.Schema.ConstraintValidationFailed");
    ok(&ctl(&mut s, RESET), "RESET");
    assert_eq!(count(&mut s, "MATCH (p:Person) RETURN count(p)"), 1, "nothing was published");
}

#[test]
fn a_constraint_over_data_that_breaks_it_is_constraint_creation_failed() {
    let g = graph();
    let mut s = session(&g);
    ok(&run(&mut s, "CREATE (:Person {email: 'a@x'}), (:Person {email: 'a@x'})"), "two alike");
    let r = run(&mut s, "CREATE CONSTRAINT u FOR (p:Person) REQUIRE p.email IS UNIQUE");
    let (code, class, _) = failure(&r, "the constraint");
    assert_eq!(code, "Neo.ClientError.Schema.ConstraintCreationFailed");
    assert_eq!(class, "CLIENT_ERROR");
}

/// In an explicit transaction a constraint is built at the COMMIT (ledger
/// L-2370): over data that breaks it, its RUN succeeds and its COMMIT is
/// refused with Neo4j's database error, and no constraint stands.
#[test]
fn a_constraint_its_commit_cannot_build_over_the_data_is_a_database_error_at_the_commit() {
    let g = graph();
    let mut s = session(&g);
    ok(&run(&mut s, "CREATE (:A {k: 1}), (:A {k: 1})"), "two alike");
    ok(&ctl(&mut s, BEGIN), "BEGIN");
    ok(&run(&mut s, "CREATE CONSTRAINT c FOR (n:A) REQUIRE n.k IS UNIQUE"), "the constraint, at its RUN");
    let (code, class, message) = failure(&ctl(&mut s, COMMIT), "the COMMIT that builds the constraint");
    assert_eq!(code, "Neo.DatabaseError.Schema.ConstraintCreationFailed", "{message}");
    assert_eq!(class, "DATABASE_ERROR", "{message}");
    ok(&ctl(&mut s, RESET), "RESET");
    assert_eq!(
        count(&mut s, "SHOW CONSTRAINTS YIELD name WHERE name = 'c' RETURN count(*)"),
        0,
        "a constraint stands after its COMMIT was refused"
    );
    assert_eq!(count(&mut s, "MATCH (n:A) RETURN count(n)"), 2, "the data stands");
}

/// The words a schema COMMIT that could not apply its statement is refused
/// in (crates/engram-bolt/src/server.rs, `schema_commit_failure`'s
/// SchemaConflict arm). A client may match on this exact text, so it is
/// held word for word.
const SCHEMA_NOT_APPLIED: &str =
    "a schema statement of the transaction could not be applied at its commit, and nothing of the transaction was published";

/// A graph of realm 7 on a store sealed at rest, and the ring holding the
/// realm's key: a graph whose properties may be encrypted.
fn sealed_graph() -> (Arc<Graph>, Arc<KeyRing>) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()) as Arc<dyn engram_crypto::KeyTable>,
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    ring.provision(Realm(7), 1).expect("the realm's key");
    (Arc::new(Graph::new(store, Realm(7), Namespace(1))), ring)
}

/// A constraint whose property is encrypted between its RUN and its COMMIT
/// cannot be applied at the COMMIT: no index or constraint is declared over
/// an encrypted property. The COMMIT reaches the SchemaConflict arm, and is
/// refused with its code and in its exact words; nothing of the transaction
/// stands.
#[test]
fn a_schema_statement_its_commit_cannot_apply_is_refused_in_its_exact_words() {
    let (g, ring) = sealed_graph();
    let mut s = session(&g);
    ok(&ctl(&mut s, BEGIN), "BEGIN");
    ok(&run(&mut s, "CREATE CONSTRAINT c FOR (n:A) REQUIRE n.k IS UNIQUE"), "the constraint, at its RUN");
    let mut encrypting = ColumnCatalog::default();
    let key = ring.create_column_key(Realm(7), 1).expect("k's column key");
    encrypting.columns.insert(
        "k".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Pending },
    );
    g.set_columns(encrypting).expect("k encrypted, before the COMMIT");

    let (code, class, message) = failure(&ctl(&mut s, COMMIT), "the COMMIT of a constraint over an encrypted property");
    assert_eq!(code, "Neo.ClientError.Transaction.TransactionCommitFailed", "{message}");
    assert_eq!(class, "CLIENT_ERROR", "{message}");
    let (said, why) = message.split_once(": ").unwrap_or_else(|| panic!("the refusal names no cause: {message}"));
    assert_eq!(said, SCHEMA_NOT_APPLIED, "the refusal's exact words changed");
    assert!(why.contains("`k` is encrypted"), "the fixture: the COMMIT was refused for another cause: {message}");
    ok(&ctl(&mut s, RESET), "RESET");
    assert_eq!(
        count(&mut s, "SHOW CONSTRAINTS YIELD name WHERE name = 'c' RETURN count(*)"),
        0,
        "a constraint stands after its COMMIT was refused"
    );
}

/// Arm the race: the next MERGE that finds nothing lets another thread commit
/// `(:P {k})` before it creates.
fn competitor(g: &Arc<Graph>, k: i64) {
    let other = Arc::clone(g);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let other = Arc::clone(&other);
        std::thread::scope(|s| {
            s.spawn(move || {
                let stmt = parse_any(&format!("CREATE (:P {{k: {k}}})")).expect("parses");
                run_stmt(&other, &stmt, BTreeMap::new()).expect("the competitor commits");
            });
        });
    })));
}

fn raced_graph() -> Arc<Graph> {
    let g = graph();
    // The label and property minted, so the MERGE's predicate can register.
    let stmt = parse_any("CREATE (:P {k: 0})").expect("parses");
    run_stmt(&g, &stmt, BTreeMap::new()).expect("seed");
    g.set_precision_locking(true);
    g
}

#[test]
fn an_autocommit_statement_that_loses_every_rerun_is_told_to_retry_and_published_nothing() {
    let g = raced_graph();
    assert!(g.serialisable_autocommit_enabled(), "the default this test is about");
    g.set_autocommit_retry_limit(0);
    let mut s = session(&g);
    competitor(&g, 1);

    let r = run(&mut s, "MERGE (n:P {k: 1})");
    let (code, class, message) = failure(&r, "the MERGE that lost its only attempt");
    assert_eq!(code, "Neo.TransientError.Transaction.Outdated");
    assert_eq!(class, "TRANSIENT_ERROR");
    assert!(message.contains("retry"), "{message}");

    ok(&ctl(&mut s, RESET), "RESET");
    assert_eq!(count(&mut s, "MATCH (n:P {k: 1}) RETURN count(n)"), 1, "only the competitor's node");

    // What a driver does next: the same statement again, which now matches.
    ok(&run(&mut s, "MERGE (n:P {k: 1})"), "the retry");
    assert_eq!(count(&mut s, "MATCH (n:P {k: 1}) RETURN count(n)"), 1, "still one");
}

#[test]
fn with_its_reruns_an_autocommit_statement_converges_on_its_own() {
    let g = raced_graph();
    assert_eq!(g.autocommit_retry_limit(), engram_graph::AUTOCOMMIT_RETRIES_DEFAULT);
    let mut s = session(&g);
    competitor(&g, 1);
    ok(&run(&mut s, "MERGE (n:P {k: 1})"), "re-run on the winner's node");
    assert_eq!(count(&mut s, "MATCH (n:P {k: 1}) RETURN count(n)"), 1, "one node, not two");
}

/// A `CREATE CONSTRAINT` or `CREATE INDEX` whose rule, an equivalent one or
/// its name stands (ledger L-2376) carries Neo4j's own Schema code, at the
/// RUN, in autocommit and in an explicit transaction alike; under `IF NOT
/// EXISTS` an equivalent rule under another name is nothing, and so is the
/// application's boot over a catalogue restored as a loaded server's.
#[test]
fn a_schema_create_whose_rule_stands_carries_neo4js_schema_code_at_its_run() {
    let g = graph();
    let mut s = session(&g);
    ok(&run(&mut s, "CREATE CONSTRAINT a FOR (n:L) REQUIRE n.p IS UNIQUE"), "the constraint");

    let r = run(&mut s, "CREATE CONSTRAINT b FOR (n:L) REQUIRE n.p IS UNIQUE");
    let (code, class, message) = failure(&r, "an equivalent constraint under another name");
    assert_eq!(code, "Neo.ClientError.Schema.ConstraintAlreadyExists");
    assert_eq!(class, "CLIENT_ERROR");
    assert!(message.contains("Constraint already exists"), "{message}");
    ok(&ctl(&mut s, RESET), "RESET");
    ok(&run(&mut s, "CREATE CONSTRAINT b IF NOT EXISTS FOR (n:L) REQUIRE n.p IS UNIQUE"), "nothing");

    // In a transaction: refused at its RUN, as Neo4j refuses it.
    ok(&ctl(&mut s, BEGIN), "BEGIN");
    let r = run(&mut s, "CREATE INDEX i FOR (n:L) ON (n.p)");
    let (code, _, message) = failure(&r, "a range index over the constraint's schema, at its RUN");
    assert_eq!(code, "Neo.ClientError.Schema.ConstraintAlreadyExists");
    assert!(message.contains("so an index is already created that matches this"), "{message}");
    ok(&ctl(&mut s, RESET), "RESET");

    ok(&ctl(&mut s, BEGIN), "BEGIN");
    let r = run(&mut s, "CREATE INDEX a IF NOT EXISTS FOR (n:M) ON (n.q)");
    ok(&r, "the name a constraint's: nothing under IF NOT EXISTS");
    let r = run(&mut s, "CREATE INDEX a FOR (n:M) ON (n.q)");
    let (code, _, _) = failure(&r, "the name a constraint's");
    assert_eq!(code, "Neo.ClientError.Schema.ConstraintWithNameAlreadyExists");
    ok(&ctl(&mut s, RESET), "RESET");

    // An application's boot over a catalogue restored as a loaded server's.
    ok(&run(&mut s, "CREATE INDEX pollen_agent_id FOR (a:Pollen) ON (a.cedar_burl)"), "its index row");
    ok(&run(&mut s, "CREATE CONSTRAINT pollen_agent_id FOR (a:Pollen) REQUIRE a.cedar_burl IS UNIQUE"), "its rule");
    ok(&ctl(&mut s, BEGIN), "BEGIN");
    ok(
        &run(&mut s, "CREATE CONSTRAINT pollen_id IF NOT EXISTS FOR (a:Pollen) REQUIRE a.cedar_burl IS UNIQUE"),
        "an application's statement",
    );
    ok(&ctl(&mut s, COMMIT), "its COMMIT, as nothing");
}

/// A create whose equivalent another session commits between its RUN and
/// its COMMIT is refused at the COMMIT with the same Schema code its RUN
/// would have had, and nothing of its transaction stands.
#[test]
fn a_commit_that_finds_an_equivalent_made_meanwhile_carries_the_same_code() {
    let g = graph();
    let mut ours = session(&g);
    let mut theirs = session(&g);
    ok(&ctl(&mut ours, BEGIN), "BEGIN");
    ok(&run(&mut ours, "CREATE INDEX b FOR (n:Q) ON (n.p)"), "decided at its RUN: made");
    ok(&run(&mut theirs, "CREATE INDEX a FOR (n:Q) ON (n.p)"), "the equivalent, committed");
    let r = ctl(&mut ours, COMMIT);
    let (code, class, _) = failure(&r, "the COMMIT that decides again");
    assert_eq!(code, "Neo.ClientError.Schema.IndexAlreadyExists");
    assert_eq!(class, "CLIENT_ERROR");
    ok(&ctl(&mut ours, RESET), "RESET");
    assert_eq!(count(&mut ours, "SHOW INDEXES YIELD name WHERE name = 'b' RETURN count(*)"), 0, "nothing of it");
}
