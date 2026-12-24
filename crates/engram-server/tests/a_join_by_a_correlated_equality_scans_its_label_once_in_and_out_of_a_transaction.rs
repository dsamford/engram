#![allow(clippy::disallowed_methods)]
//! A clause joined to the rows before it by a correlated equality scans its
//! label once, in autocommit and in an explicit transaction alike (ledger
//! L-2519).
//!
//! The statement: each driving id binds `a` by a declared key and walks
//! `(a)-[:LINK]->(m)`; an independent `MATCH (f:Far)` is joined to those rows
//! by `f.key = m.key` and filtered by `f.state IN [..]`, a declared key. The
//! write ties each `f` it finds to its `a` with a MERGE. Answered by one scan
//! of `Far`, each row looked up in it, the statement costs the label once;
//! answered by walking `Far` for every row, it costs the label's size for
//! every row. A client replaying units of work as explicit transactions runs
//! each statement after the unit's earlier writes, so a transaction's
//! statement takes the plan an autocommit statement takes wherever the
//! transaction's earlier writes touched nothing the scan reads: `Far`'s
//! membership, and `key` and `state` on a node of `Far`. A node of another
//! label, a relationship to a `Far` and a property of a `Far` the statement
//! does not read are such writes. A `Far`'s `key` set in the transaction is
//! not: the statement then walks `Far` for each row, and ties what the same
//! statement ties in autocommit after the same write with the scan switched
//! off. A `Far` another session commits between the statement and its
//! COMMIT that a row answered from the scan matches refuses the COMMIT, as
//! it refuses the walk's; in autocommit the server runs the statement
//! again, and the second run ties that `Far` too.
//!
//! Each form runs under PROFILE, its decisions read from the profile's root:
//! "materialising clause kept one scan of its start's label for its rows"
//! is the one scan, and "seed walked its label" counts the walks (the one
//! scan is itself one). Every form's figures are printed before any is
//! asserted, so one run says what each form did.
//!
//! The server serves TLS with authentication off, as every server test's
//! does. The tests hold one lock, so one statement's counters are its own.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use engram_bolt::client::failure_code;
use engram_bolt::counters::AUTOCOMMIT_RERUNS;
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::{Client, pki};

#[path = "support/served.rs"]
mod served;

use served::{Served, serve_until_dropped};

const SCANNED_ONCE: &str = "interp.materialising clause kept one scan of its start's label for its rows";
const WALKED: &str = "interp.seed walked its label";
const OUTDATED: &str = "Neo.TransientError.Transaction.Outdated";

/// The rows before the join: twenty `Src` ids, each with its twenty `Mid`s.
const DRIVE: &str = "UNWIND $ids AS id MATCH (a:Src {id: id}) WHERE a.gone IS NULL MATCH (a)-[:LINK]->(m:Mid)";
const JOIN: &str = "MATCH (f:Far) WHERE f.key = m.key AND f.state IN ['s1', 's2']";

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A server with the clause's scan on, or off as `--no-writer-clause-scan`
/// turns it off: each row is then tested from the label's columns by itself.
fn start(writer_clause_scan: bool) -> Served {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        writer_clause_scan,
        ..engram_server::ServerConfig::default()
    };
    serve_until_dropped(|| (Store::new(), Realm(1), Namespace(1)), cfg)
}

fn connect(served: &Served) -> Client {
    for _ in 0..100 {
        if let Ok(c) = engram_test_tls::connect(served.addr) {
            return c;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the server never became reachable");
}

/// `Far`: 10,000 nodes, 7,000 in `s1`, 1,500 in `s2` and 1,500 in `s3`; one
/// in a hundred carries a key, `k0` to `k99`, and `k0` to `k84` are in `s1`
/// or `s2`. `Src`: 1,000 nodes, each linked to twenty `Mid`s, whose keys run
/// `k0` to `k499`. A declared key on `Src(id)` and on `Far(state)`; none on
/// `Far(key)`. And one `Aside`, linked to nothing.
fn seed(c: &mut Client) {
    for q in [
        "UNWIND range(0, 9999) AS i CREATE (:Far {id: i, \
         state: CASE WHEN i < 7000 THEN 's1' WHEN i < 8500 THEN 's2' ELSE 's3' END, \
         key: CASE WHEN i % 100 = 0 THEN 'k' + toString(i / 100) ELSE null END})",
        "UNWIND range(0, 999) AS i CREATE (a:Src {id: i}) WITH a, i UNWIND range(0, 19) AS j \
         CREATE (a)-[:LINK]->(:Mid {id: 20 * i + j, key: 'k' + toString((20 * i + j) % 500)})",
        "CREATE (:Aside {id: 2})",
        "CREATE INDEX src_id FOR (a:Src) ON (a.id)",
        "CREATE INDEX far_state FOR (f:Far) ON (f.state)",
    ] {
        c.query(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    }
}

/// The driving ids, and the pairs they find: a `Mid` whose key is `k0` to
/// `k84` meets exactly one `Far` in `s1` or `s2`.
fn driving() -> (Value, i64) {
    let ids: Vec<i64> = (0..20).map(|n| n * 37).collect();
    let pairs = ids.iter().flat_map(|a| (0..20).map(move |j| (20 * a + j) % 500)).filter(|k| *k < 85).count();
    let pairs = i64::try_from(pairs).expect("a small count");
    assert!(pairs > 0 && pairs < 400, "the join keeps some rows and drops others: {pairs}");
    (Value::List(ids.into_iter().map(Value::Int).collect::<Vec<_>>().into()), pairs)
}

/// The write, its ties marked with `origin`.
fn write(origin: &str) -> String {
    format!("{DRIVE} {JOIN} MERGE (a)<-[t:TIED {{origin: '{origin}'}}]-(f) SET t.mark = 1")
}

struct Ran {
    form: &'static str,
    rows: Vec<Value>,
    took: Duration,
    counters: BTreeMap<String, u64>,
}

impl Ran {
    fn n(&self, name: &str) -> u64 {
        self.counters.get(name).copied().unwrap_or(0)
    }

    fn say(&self) {
        eprintln!(
            "[join] {}: {:.1} ms; scanned once {}, walked {}",
            self.form,
            self.took.as_secs_f64() * 1000.0,
            self.n(SCANNED_ONCE),
            self.n(WALKED)
        );
        for (name, n) in &self.counters {
            eprintln!("[join]     {name}: {n}");
        }
    }
}

/// The decisions on the profile's root: `name: n; name: n`.
fn decisions(profile: &Value) -> BTreeMap<String, u64> {
    let Value::Map(root) = profile else { panic!("a profile is a map, not {profile:?}") };
    let Some(Value::Map(args)) = root.get("args") else { panic!("no `args` on the profile's root: {root:?}") };
    let mut out = BTreeMap::new();
    if let Some(Value::Str(said)) = args.get("Ran") {
        for part in said.split("; ") {
            let (name, n) = part.rsplit_once(": ").unwrap_or_else(|| panic!("a decision without a count: {part}"));
            out.insert(name.to_string(), n.parse().unwrap_or_else(|_| panic!("a count that is not one: {part}")));
        }
    }
    out
}

/// How a form runs its statement.
#[derive(Clone, Copy, PartialEq)]
enum In {
    Autocommit,
    /// Its own transaction, the statement the first.
    Transaction,
    /// Its own transaction, after an earlier write of the transaction's own.
    TransactionAfter(&'static str),
}

/// Run `q` under PROFILE, as `how` says.
fn profiled(c: &mut Client, form: &'static str, q: &str, ids: &Value, how: In) -> Ran {
    let params = BTreeMap::from([("ids".to_string(), ids.clone())]);
    let in_tx = how != In::Autocommit;
    if in_tx {
        c.begin().expect("BEGIN");
    }
    if let In::TransactionAfter(earlier) = how {
        c.query(earlier).unwrap_or_else(|e| panic!("{form}: its earlier write: {e}"));
    }
    let t = Instant::now();
    let rows = c.query_with(&format!("PROFILE {q}"), params).unwrap_or_else(|e| panic!("{form}: {e}"));
    let took = t.elapsed();
    let profile = c.last_summary().get("profile").unwrap_or_else(|| panic!("{form}: no profile")).clone();
    if in_tx {
        c.commit().unwrap_or_else(|e| panic!("{form}: COMMIT: {e}"));
    }
    Ran { form, rows, took, counters: decisions(&profile) }
}

fn count(c: &mut Client, q: &str) -> i64 {
    match c.query(q).unwrap_or_else(|e| panic!("{q}: {e}")).as_slice() {
        [Value::List(cols)] => match cols.first() {
            Some(Value::Int(n)) => *n,
            other => panic!("{q}: a count that is not an integer: {other:?}"),
        },
        other => panic!("{q}: not one row: {other:?}"),
    }
}

/// The pairs the write from `origin` tied, as `[f.id, a.id]` rows in order.
fn tied(c: &mut Client, origin: &str) -> Vec<Value> {
    let q = format!("MATCH (f:Far)-[:TIED {{origin: '{origin}'}}]->(a:Src) RETURN f.id, a.id ORDER BY f.id, a.id");
    c.query(&q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// THE WRITE SCANS ITS JOINED LABEL ONCE IN A TRANSACTION AS IN AUTOCOMMIT:
/// first in its transaction, and after an earlier write of the
/// transaction's own that touches nothing the scan reads: a node of another
/// label, a relationship made to an existing `Far`, or a property of a `Far`
/// the statement does not read.
#[test]
fn the_write_scans_its_joined_label_once_in_a_transaction_as_in_autocommit() {
    let _serial = serial();
    let served = start(true);
    let mut c = connect(&served);
    seed(&mut c);
    let (ids, pairs) = driving();
    let forms = [
        ("auto", profiled(&mut c, "the write, autocommit", &write("auto"), &ids, In::Autocommit)),
        ("tx", profiled(&mut c, "the write, in a transaction", &write("tx"), &ids, In::Transaction)),
        (
            "txw",
            profiled(
                &mut c,
                "the write, in a transaction after a node of another label",
                &write("txw"),
                &ids,
                In::TransactionAfter("CREATE (:Aside {id: 1})"),
            ),
        ),
        (
            "txr",
            profiled(
                &mut c,
                "the write, in a transaction after a relationship to a Far",
                &write("txr"),
                &ids,
                In::TransactionAfter("MATCH (f:Far {id: 7}), (x:Aside {id: 2}) CREATE (f)-[:NOTE]->(x)"),
            ),
        ),
        (
            "txp",
            profiled(
                &mut c,
                "the write, in a transaction after a Far's property it does not read",
                &write("txp"),
                &ids,
                In::TransactionAfter("MATCH (f:Far {id: 7}) SET f.note = 'unread'"),
            ),
        ),
    ];
    for (_, ran) in &forms {
        ran.say();
    }
    for (origin, ran) in &forms {
        let tied = count(&mut c, &format!("MATCH (:Far)-[t:TIED {{origin: '{origin}'}}]->(:Src) RETURN count(t)"));
        assert_eq!(tied, pairs, "{}: the write tied every pair once", ran.form);
        assert!(ran.rows.is_empty(), "{}: a write with no RETURN answered rows", ran.form);
        assert_eq!(ran.n(SCANNED_ONCE), 1, "{}: one scan of Far for its rows", ran.form);
        assert!(ran.n(WALKED) <= 1, "{}: Far walked {} times, not once", ran.form, ran.n(WALKED));
    }
    let noted = count(&mut c, "MATCH (:Far {id: 7})-[r:NOTE]->(:Aside) RETURN count(r)");
    assert_eq!(noted, 1, "the earlier relationship committed with its transaction");
    let unread = count(&mut c, "MATCH (f:Far {note: 'unread'}) RETURN count(f)");
    assert_eq!(unread, 1, "the earlier property committed with its transaction");
}

/// A WRITE TO WHAT THE SCAN READS, EARLIER IN THE TRANSACTION, WALKS THE
/// LABEL FOR EACH ROW, AND TIES WHAT THE PER-ROW TEST TIES. The transaction
/// gives a keyless `Far` of `s1` the key `k3` and moves `k5` off the `Far`
/// that held it, which the label's columns hold neither of, and the
/// statement's rows see both. It keeps no scan and walks `Far` once a row.
/// The oracle is a server with the scan switched off, the same seed and the
/// same write committed, and the statement run in autocommit: each of its
/// rows is tested from the label's columns by itself. The two tie the same
/// pairs.
#[test]
fn a_write_to_what_the_scan_reads_walks_the_label_and_ties_what_the_per_row_test_ties() {
    let _serial = serial();
    let earlier = "MATCH (f:Far) WHERE f.id IN [1, 500] SET f.key = CASE f.id WHEN 1 THEN 'k3' ELSE 'k999' END";
    // One driving id: twenty rows, whose keys are `k0` to `k19`.
    let ids = Value::List(vec![Value::Int(0)].into());

    let subject = start(true);
    let mut c = connect(&subject);
    seed(&mut c);
    let ran = profiled(
        &mut c,
        "the write, in a transaction after a Far's key",
        &write("touched"),
        &ids,
        In::TransactionAfter(earlier),
    );

    let oracle = start(false);
    let mut o = connect(&oracle);
    seed(&mut o);
    o.query(earlier).unwrap_or_else(|e| panic!("the oracle's earlier write: {e}"));
    let per_row = profiled(&mut o, "the write, autocommit, each row tested by itself", &write("touched"), &ids, In::Autocommit);

    ran.say();
    per_row.say();
    assert_eq!(ran.n(SCANNED_ONCE), 0, "{}: a scan was kept over a key the transaction set", ran.form);
    assert!(ran.n(WALKED) >= 20, "{}: Far walked {} times, not once a row", ran.form, ran.n(WALKED));
    assert_eq!(per_row.n(SCANNED_ONCE), 0, "the premise: the oracle keeps no scan");
    let (got, want) = (tied(&mut c, "touched"), tied(&mut o, "touched"));
    assert_eq!(got, want, "the transaction's write tied other pairs than the per-row test's");
    let pair = |f: i64| Value::List(vec![Value::Int(f), Value::Int(0)].into());
    assert!(got.contains(&pair(1)), "the Far given `k3` in the transaction was tied: {got:?}");
    assert!(!got.contains(&pair(500)), "the Far whose `k5` the transaction moved was tied: {got:?}");
    assert!(got.contains(&pair(300)), "a Far the transaction left alone was not tied: {got:?}");
}

/// A `Far` ANOTHER SESSION COMMITS MEANWHILE THAT A ROW ANSWERED FROM THE
/// SCAN MATCHES REFUSES THE COMMIT with `Outdated` (ledger L-2521), first in
/// the transaction and after a write of another label's. The driving ids
/// are `Src` 0, whose rows' keys are `k0` to `k19`, and `Src` 37, whose
/// rows' keys `k240` to `k259` no `Far` holds: the first row walks `Far`
/// and builds the scan, and the rows of `Src` 37 are each a lookup in it.
/// Between the statement and its COMMIT another session commits a `Far` in
/// `s1` keyed `k245`, which one of those rows would have matched. An
/// autocommit statement so raced is run again by the server
/// (`an_autocommit_write_a_concurrent_far_refuses_is_run_again_and_ties_it`),
/// and its refusal is held by the engine's own test of the read set
/// (`a_row_answered_from_a_clauses_scan_registers_what_the_walk_registers`).
#[test]
fn a_far_committed_meanwhile_that_a_scanned_row_matches_refuses_the_commit() {
    let _serial = serial();
    let served = start(true);
    let mut c = connect(&served);
    let mut other = connect(&served);
    seed(&mut c);
    let ids = Value::List(vec![Value::Int(0), Value::Int(37)].into());
    let params = BTreeMap::from([("ids".to_string(), ids)]);
    for (form, earlier, phantom) in [
        ("first in its transaction", None, 20_000),
        ("after a node of another label", Some("CREATE (:Aside {id: 1})"), 20_001),
    ] {
        c.begin().expect("BEGIN");
        if let Some(earlier) = earlier {
            c.query(earlier).unwrap_or_else(|e| panic!("{form}: its earlier write: {e}"));
        }
        c.query_with(&format!("PROFILE {}", write("raced")), params.clone()).unwrap_or_else(|e| panic!("{form}: {e}"));
        let profile = c.last_summary().get("profile").unwrap_or_else(|| panic!("{form}: no profile")).clone();
        let scanned = decisions(&profile).get(SCANNED_ONCE).copied().unwrap_or(0);
        other
            .query(&format!("CREATE (:Far {{id: {phantom}, state: 's1', key: 'k245'}})"))
            .unwrap_or_else(|e| panic!("{form}: the other session's Far: {e}"));
        let e = c.commit().expect_err("the COMMIT is refused");
        assert_eq!(failure_code(&e), Some(OUTDATED), "{form}: {e}");
        assert_eq!(scanned, 1, "{form}: the premise, one scan of Far for its rows");
    }
    let published = count(&mut c, "MATCH (:Far)-[t:TIED {origin: 'raced'}]->(:Src) RETURN count(t)");
    assert_eq!(published, 0, "nothing the refused transactions wrote was published");
}

/// AN AUTOCOMMIT WRITE SO RACED IS RUN AGAIN, AND TIES THE `Far` THE RACE
/// MADE (ledger L-2521). The server runs an autocommit statement that can
/// write in a transaction of its own and runs it again where its commit is
/// refused. The race is put inside that commit, where no client could time
/// it: the engine's hook (`Graph::set_predicates_built_hook_for_test`), armed
/// on the server's graph just before the statement, runs in the next commit
/// of the graph after its predicates are built and before they are tested,
/// and commits from another thread a `Far` in `s1` keyed `k246`, which a row
/// of `Src` 37 answered from the scan asks for. Nothing else commits on the
/// graph meanwhile: the one client waits on the statement. The commit is
/// refused, the statement runs again
/// (`engram_bolt_autocommit_reruns_total` moves), the client is answered
/// with no failure, and the pairs tied are those of the second run: `Src`
/// 0's twenty, and the new `Far`'s to `Src` 37.
#[test]
fn an_autocommit_write_a_concurrent_far_refuses_is_run_again_and_ties_it() {
    const PHANTOM: &str = "CREATE (:Far {id: 20002, state: 's1', key: 'k246'})";
    let _serial = serial();
    let served = start(true);
    let mut c = connect(&served);
    seed(&mut c);
    let graph = served
        .host
        .graphs()
        .into_iter()
        .find(|g| g.realm() == Realm(1) && g.namespace() == Namespace(1))
        .expect("the session's graph is held open");
    let raced = Arc::new(AtomicBool::new(false));
    let saw = Arc::clone(&raced);
    graph.set_predicates_built_hook_for_test(Some(Arc::new(move |g: &Graph| {
        std::thread::scope(|s| {
            s.spawn(|| {
                let stmt = parse_any(PHANTOM).unwrap_or_else(|e| panic!("parse {PHANTOM}: {e}"));
                run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{PHANTOM}: {e}"));
            });
        });
        saw.store(true, Relaxed);
    })));
    let ids = Value::List(vec![Value::Int(0), Value::Int(37)].into());
    let params = BTreeMap::from([("ids".to_string(), ids)]);
    let before = AUTOCOMMIT_RERUNS.load(Relaxed);
    let rows = c.query_with(&write("rerun"), params).unwrap_or_else(|e| panic!("the autocommit write: {e}"));
    let reruns = AUTOCOMMIT_RERUNS.load(Relaxed) - before;
    assert!(rows.is_empty(), "a write with no RETURN answered rows");
    assert!(raced.load(Relaxed), "the premise: the race ran inside a commit");
    assert!(reruns >= 1, "the refused autocommit statement was not run again");
    assert_eq!(count(&mut c, "MATCH (f:Far {id: 20002}) RETURN count(f)"), 1, "the race's Far committed");
    let got = tied(&mut c, "rerun");
    let pair = |f: i64, a: i64| Value::List(vec![Value::Int(f), Value::Int(a)].into());
    assert!(got.contains(&pair(20_002, 37)), "the second run tied the race's Far: {got:?}");
    assert_eq!(got.len(), 21, "Src 0's twenty pairs and the race's one, each once: {got:?}");
}
