#![allow(clippy::disallowed_methods)]
//! A property encrypted over data already there (remediation plan H13): the
//! catalogue, not a stored value's tag, decides who reads it while its
//! backfill runs, however the backfill is interrupted; the backfill loses no
//! write that races it; and a transaction open across the change leaves no
//! plaintext value behind.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphError, QueryResult, RunError, run_query};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, Store};

const R: Realm = Realm(7);
const NS: Namespace = Namespace(1);

fn store() -> Store {
    store_over(Arc::new(MemoryKeyTable::new()))
}

/// [`store`], its keys in `table`, which the test may take offline.
fn store_over(table: Arc<MemoryKeyTable>) -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            table,
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ))
}

fn ring(s: &Store) -> Arc<KeyRing> {
    Arc::clone(s.at_rest().expect("at rest").ring())
}

fn grants(decrypt: &[&str]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: BTreeSet::new(),
    }
}

fn as_session(g: &Graph, gr: &ColumnGrants, q: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(gr, || run_query(g, &stmt, BTreeMap::new())).expect("keys").0
}

fn ok(g: &Graph, gr: &ColumnGrants, q: &str) -> Vec<Vec<Value>> {
    as_session(g, gr, q).unwrap_or_else(|e| panic!("{q}: {e}")).rows
}

/// `salary` encrypted under `key`, in `state`.
fn salary(key: KeyId, state: ColumnPhase) -> ColumnCatalog {
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "salary".into(),
        ColumnDef {
            mode: Mode::Randomized,
            keys: vec![key],
            audit_reads: false,
            state,
        },
    );
    cat
}

/// A graph of `n` nodes `(:P {id, name, salary})`, written before anything
/// is encrypted, and a column key for it.
fn populated(n: usize) -> (Graph, Store, KeyId) {
    let s = store();
    let g = Graph::new(s.clone(), R, NS);
    let r = ring(&s);
    r.provision(R, 1).expect("tenant key");
    for i in 0..n {
        let props: BTreeMap<String, Value> = [
            ("id".to_string(), Value::Int(i as i64)),
            ("name".to_string(), Value::Str(format!("p{i}"))),
            ("salary".to_string(), Value::Str(format!("salarymarker-{i}"))),
        ]
        .into_iter()
        .collect();
        g.create_node(&["P".to_string()], &props).expect("create");
    }
    let k = r.create_column_key(R, 1).expect("column key");
    (g, s, k)
}

/// Every salary, or the property's very name, anywhere in `v`.
fn salaries_in(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Str(s) if s.contains("salarymarker") => {
            out.insert(s.clone());
        }
        Value::List(items) => items.iter().for_each(|i| salaries_in(i, out)),
        Value::Map(m) => {
            for (k, x) in m.iter() {
                if k == "salary" {
                    out.insert("the key `salary`".into());
                }
                salaries_in(x, out);
            }
        }
        Value::Node { props, .. } => {
            for (k, x) in props.iter() {
                if k == "salary" {
                    out.insert("the key `salary`".into());
                }
                salaries_in(x, out);
            }
        }
        _ => {}
    }
}

/// What a session holding `gr` reads of the salaries through every shape
/// that reads a whole node, which the statement check lets through: it names
/// no encrypted property. A property read off the map a whole node became is
/// a read of the property (remediation plan M24): refused by name to a
/// session without DECRYPT on it, which so reads nothing, rather than read as
/// missing.
fn read_through_whole_nodes(g: &Graph, gr: &ColumnGrants) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    for q in [
        "MATCH (n:P) RETURN n",
        "MATCH (n:P) RETURN properties(n)",
        "MATCH (n:P) WITH properties(n) AS m RETURN m.salary",
        "MATCH (n:P) RETURN keys(n)",
        "MATCH (n:P) RETURN n {.*}",
    ] {
        let rows = match as_session(g, gr, q) {
            Ok(r) => r.rows,
            Err(RunError::Forbidden(m)) if q.contains("m.salary") && !gr.decrypt.contains("salary") && m.contains("`salary`") && m.contains("DECRYPT") => {
                Vec::new()
            }
            Err(e) => panic!("{q}: {e}"),
        };
        for row in rows {
            for v in &row {
                salaries_in(v, &mut seen);
            }
        }
    }
    seen
}

fn assert_withheld(g: &Graph, when: &str) {
    let seen = read_through_whole_nodes(g, &grants(&[]));
    assert!(seen.is_empty(), "{when}: a session without DECRYPT read {} of the salaries: {:?}", seen.len(), seen.iter().take(3).collect::<Vec<_>>());
}

/// The salaries a DECRYPT session reads, by name.
fn salaries(g: &Graph) -> BTreeSet<String> {
    ok(g, &grants(&["salary"]), "MATCH (n:P) RETURN n.salary")
        .into_iter()
        .filter_map(|r| match &r[0] {
            Value::Str(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

/// Whether `needle` is in any node row's bytes.
fn on_disk(s: &Store, needle: &str) -> bool {
    s.scan(&KeyPrefix {
        realm: R,
        namespace: NS,
        kind: Kind::NODE,
        partition: Partition(0),
    })
    .iter()
    .any(|(_, v)| v.windows(needle.len()).any(|w| w == needle.as_bytes()))
}

#[test]
fn a_session_without_decrypt_never_reads_a_value_not_yet_backfilled() {
    const N: usize = 600;
    let (g, s, k) = populated(N);
    let pending = salary(k, ColumnPhase::Pending);
    g.set_columns(pending.clone()).expect("columns");
    assert_eq!(g.plaintext_count("salary").expect("counted"), N as u64, "nothing is rewritten yet");
    assert_withheld(&g, "before the backfill");

    // The backfill, killed part of the way through.
    let crashed = engram_observe::with_crash_at("columns.between_backfilled_rows", || g.encrypt_existing("salary"));
    assert!(crashed.is_err(), "the crash point fired");
    let left = g.plaintext_count("salary").expect("counted");
    assert!(left > 0 && left < N as u64, "part of the column is rewritten: {left} still plaintext");
    assert_withheld(&g, "after the crash");

    // The restart: a graph over the same store, and the catalogue installed
    // as a boot installs it — still Pending.
    drop(g);
    let g = Graph::new(s.clone(), R, NS);
    g.set_columns(pending).expect("columns");
    assert_eq!(g.plaintext_count("salary").expect("counted"), left);
    assert_withheld(&g, "after the restart");
    let all: BTreeSet<String> = (0..N).map(|i| format!("salarymarker-{i}")).collect();
    // The control on the same shapes: they do reach the property, so the
    // withholding above is not an empty answer.
    let seen = read_through_whole_nodes(&g, &grants(&["salary"]));
    assert!(all.iter().all(|m| seen.contains(m)), "the control: a DECRYPT session reads every salary through whole nodes");
    assert_eq!(salaries(&g), all, "a DECRYPT session reads every value, rewritten or not");

    // The boot resumes the backfill, and it finishes.
    g.encrypt_existing("salary").expect("resumed");
    assert_eq!(g.plaintext_count("salary").expect("counted"), 0);
    assert!(!on_disk(&s, "salarymarker"), "no plaintext value is left in a record");
    assert_eq!(g.column_catalog().columns["salary"].state, ColumnPhase::Active, "the column is active");
    assert_withheld(&g, "once active");
    assert_eq!(salaries(&g), all);
}

#[test]
fn a_transaction_open_across_encrypt_leaves_no_plaintext_value() {
    let (g, s, k) = populated(20);
    let none = grants(&[]);
    let write = "CREATE (:P {id: 99, name: 'late', salary: 'salarymarker-late'})";
    // A session's transaction, opened before the property is encrypted,
    // writes it — in the clear, as the catalogue then said.
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || as_session(&g, &none, write));
    r.expect("the write is buffered");

    // ENCRYPT, while that transaction is open: installed, backfilled.
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    g.encrypt_existing("salary").expect("backfill");

    // The transaction commits after it. Either it is refused and its retry
    // encrypts, or it lands encrypted; never in the clear.
    match g.commit_owned(txn) {
        Ok(()) => {}
        Err(GraphError::TxnConflict) => {
            let txn = g.open_txn();
            let (txn, r) = g.with_txn(txn, || as_session(&g, &none, write));
            r.expect("the retry is buffered");
            g.commit_owned(txn).expect("the retry commits");
        }
        Err(e) => panic!("the commit failed: {e}"),
    }
    assert_eq!(g.plaintext_count("salary").expect("counted"), 0, "no value of an encrypted property is plaintext on disk");
    assert!(!on_disk(&s, "salarymarker-late"), "the late write is in no record in the clear");
    assert!(salaries(&g).contains("salarymarker-late"), "and it was written");
    assert_withheld(&g, "after the late commit");
}

/// Every blind-index row of graph 7/1.
fn blind_rows(s: &Store) -> usize {
    s.scan(&KeyPrefix {
        realm: R,
        namespace: NS,
        kind: Kind::PROTECTED_INDEX_ENTRY,
        partition: Partition(0),
    })
    .len()
}

#[test]
fn a_transaction_open_across_a_shred_leaves_no_blind_row() {
    let (g, s, k) = populated(10);
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "name".into(),
        ColumnDef {
            mode: Mode::Searchable,
            keys: vec![k],
            audit_reads: false,
            state: ColumnPhase::Pending,
        },
    );
    g.set_columns(cat.clone()).expect("columns");
    g.encrypt_existing("name").expect("backfill");
    assert_eq!(blind_rows(&s), 10, "the control: one blind row per SEARCHABLE value");

    // A session's transaction writes the column while it is still active:
    // a blind row, buffered.
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || as_session(&g, &grants(&[]), "CREATE (:P {id: 99, name: 'late'})"));
    r.expect("the write is buffered");

    // DROP COLUMN KEY … CASCADE, while it is open: the key destroyed, the
    // column installed shredded, the writers settled, the blind rows deleted.
    ring(&s).destroy(k, 2).expect("destroy the column key");
    let shredded = cat.columns.get_mut("name").expect("name");
    shredded.state = ColumnPhase::Shredded;
    shredded.keys.clear();
    g.set_columns(cat).expect("columns");
    g.settle_column_writers().expect("settled");
    let deleted = g.shred_blind_rows_with(&["name".to_string()], &mut |_| Ok(())).expect("shred");
    assert_eq!(deleted, 10);

    // The late commit would add a blind row the shred never saw.
    match g.commit_owned(txn) {
        Err(GraphError::TxnConflict) => {}
        other => panic!("a transaction open across the shred committed: {other:?}"),
    }
    assert_eq!(blind_rows(&s), 0, "no blind row of a shredded column is left");
}

/// A graph of `n` nodes whose `salary` is encrypted and backfilled.
fn encrypted(n: usize) -> (Graph, Store, KeyId) {
    let (g, s, k) = populated(n);
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    g.encrypt_existing("salary").expect("backfill");
    assert_eq!(g.plaintext_count("salary").expect("counted"), 0, "the control: every value is encrypted");
    (g, s, k)
}

#[test]
fn a_backfill_stops_when_its_property_is_decrypted_meanwhile() {
    const N: usize = 600;
    let (g, _s, k) = populated(N);
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    // The backfill, stopped after its first batch.
    let crashed = engram_observe::with_crash_at("columns.between_backfilled_rows", || g.encrypt_existing("salary"));
    assert!(crashed.is_err(), "the crash point fired");
    let left = g.plaintext_count("salary").expect("counted");
    assert!(left > 0 && left < N as u64, "part of the column is rewritten: {left} still plaintext");

    // It runs again, and before its next batch DECRYPT FORCE lands: the
    // property leaves the catalogue, and what was encrypted is decrypted.
    let def = salary(k, ColumnPhase::Pending).columns["salary"].clone();
    g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &Graph| {
        g.set_columns(ColumnCatalog::default()).expect("the property leaves the catalogue");
        g.decrypt_existing("salary", &def).expect("decrypted");
    })));
    let r = g.encrypt_existing("salary");
    // Sealed now, a value opens for no one: its property is in no catalogue.
    assert_eq!(g.plaintext_count("salary").expect("counted"), N as u64, "no value is sealed under a column that is gone");
    let everyone: BTreeSet<String> = ok(&g, &grants(&[]), "MATCH (n:P) RETURN n.salary")
        .into_iter()
        .filter_map(|r| match &r[0] {
            Value::Str(s) => Some(s.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(everyone.len(), N, "every value reads in the clear, as DECRYPT FORCE promised");
    let e = r.expect_err("the backfill stopped rather than report success over a property it no longer encrypts");
    assert!(e.to_string().contains("`salary`") && e.to_string().contains("so the rewrite stopped"), "{e}");
}

#[test]
fn a_forced_decrypt_stops_when_its_property_is_encrypted_again_meanwhile() {
    const N: usize = 600;
    let (g, _s, k) = encrypted(N);
    let def = salary(k, ColumnPhase::Active).columns["salary"].clone();
    // DECRYPT FORCE: the property leaves the catalogue, then its values are
    // rewritten. Before the rewrite's first batch, ENCRYPT lands again, and
    // finishes: the column is active.
    g.set_columns(ColumnCatalog::default()).expect("the property leaves the catalogue");
    g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &Graph| {
        g.set_columns(salary(k, ColumnPhase::Pending)).expect("encrypted again");
        g.encrypt_existing("salary").expect("its backfill");
    })));
    let r = g.decrypt_existing("salary", &def);
    assert_eq!(g.column_catalog().columns["salary"].state, ColumnPhase::Active);
    assert_eq!(g.plaintext_count("salary").expect("counted"), 0, "an active column holds no value in the clear");
    assert_withheld(&g, "encrypted again");
    assert_eq!(salaries(&g).len(), N, "and every value opens for DECRYPT");
    let e = r.expect_err("the forced decrypt stopped");
    assert!(e.to_string().contains("`salary`") && e.to_string().contains("so the rewrite stopped"), "{e}");
}

#[test]
fn a_backfill_follows_a_rotation_and_stops_for_a_key_of_its_own() {
    const N: usize = 600;
    // A rotation lands before a batch: the backfill goes on, sealing under
    // the newest generation, and finishes.
    let (g, s, k) = populated(N);
    let k2 = ring(&s).create_column_key(R, 1).expect("the next generation");
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &Graph| {
        let mut rotated = salary(k, ColumnPhase::Pending);
        rotated.columns.get_mut("salary").expect("salary").keys.push(k2);
        g.set_columns(rotated).expect("rotated");
    })));
    g.encrypt_existing("salary").expect("a rotation does not stop the backfill");
    assert_eq!(g.plaintext_count("salary").expect("counted"), 0);
    assert_eq!(g.column_catalog().columns["salary"].state, ColumnPhase::Active);
    assert_eq!(salaries(&g).len(), N, "every value opens");

    // Shredded and encrypted afresh under another key before a batch: that
    // column has a backfill of its own, and this one stops rather than mark
    // it active over values it never rewrote.
    let (g, s, k) = populated(N);
    let fresh = ring(&s).create_column_key(R, 1).expect("another key");
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &Graph| {
        g.set_columns(salary(fresh, ColumnPhase::Pending)).expect("encrypted afresh");
    })));
    let e = g.encrypt_existing("salary").expect_err("the backfill of a column that is gone stopped");
    assert!(e.to_string().contains("`salary`") && e.to_string().contains("so the rewrite stopped"), "{e}");
    assert_eq!(g.column_catalog().columns["salary"].state, ColumnPhase::Pending, "not marked active");
    assert_withheld(&g, "encrypted afresh");
    g.encrypt_existing("salary").expect("the new column's own backfill");
    assert_eq!(g.plaintext_count("salary").expect("counted"), 0);
    assert_eq!(salaries(&g).len(), N);
}

#[test]
fn a_forced_decrypt_is_seen_by_an_index_built_over_the_property_meanwhile() {
    const N: usize = 50;
    let (g, _s, k) = encrypted(N);
    let def = salary(k, ColumnPhase::Active).columns["salary"].clone();
    // DECRYPT FORCE takes the property out of the catalogue first; a query
    // meanwhile builds an index over it, reading every still-encrypted value
    // as absent.
    g.set_columns(ColumnCatalog::default()).expect("the property leaves the catalogue");
    let before = g.ensure_range_index_for_test("salary", None).expect("an index over a plain property");
    assert_eq!(before.len(), 0, "the control: nothing is plaintext yet");
    assert_eq!(g.decrypt_existing("salary", &def).expect("decrypted"), N as u64);
    let after = g.ensure_range_index_for_test("salary", None).expect("the index");
    assert_eq!(after.len(), N, "the index holds every value the decrypt put back");
    assert_eq!(
        ok(&g, &grants(&[]), "MATCH (n:P) WHERE n.salary >= 'salarymarker-' RETURN count(n)"),
        vec![vec![Value::Int(N as i64)]],
        "and a range over it finds every one"
    );
}

#[test]
fn a_backfill_loses_no_concurrent_write() {
    const N: usize = 3000;
    let (g, _s, k) = populated(N);
    let ids = g.nodes_by_label(Some("P")).expect("ids");
    assert_eq!(ids.len(), N);
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    std::thread::scope(|sc| {
        let backfill = sc.spawn(|| g.encrypt_existing("salary"));
        // Once the backfill is under way, write another property of every
        // node, from the end it reaches last: a session's statements, each
        // its own transaction, retried on a conflict as the server does.
        while g.plaintext_count("salary").expect("counted") == N as u64 && !backfill.is_finished() {
            std::thread::yield_now();
        }
        for id in ids.iter().rev() {
            let mut attempts = 0;
            loop {
                let txn = g.open_txn();
                let (txn, r) = g.with_txn(txn, || g.set_prop(true, *id, "touched", &Value::Bool(true)));
                r.expect("the write is buffered");
                match g.commit_owned(txn) {
                    Ok(()) => break,
                    Err(GraphError::TxnConflict) if attempts < 10_000 => attempts += 1,
                    Err(e) => panic!("node {id}: {e}"),
                }
            }
        }
        backfill.join().expect("the backfill does not panic").expect("the backfill finishes");
    });
    assert_eq!(
        ok(&g, &grants(&[]), "MATCH (n:P) WHERE n.touched RETURN count(n)"),
        vec![vec![Value::Int(N as i64)]],
        "every write that raced the backfill is still there"
    );
    assert_eq!(g.plaintext_count("salary").expect("counted"), 0, "and every value is encrypted");
    assert_eq!(salaries(&g).len(), N, "and opens to what was written");
}

/// A backfill finishes while a hot set of the rows of the batch it is on is
/// written without pause (the NEW-7 follow-up's hypothesis): a batch that
/// loses to concurrent writes 64 times in a row stops the rewrite, and
/// clients writing a few rows of one batch over and over — a hot set of
/// nodes — might make it lose every time. The writers here write the first
/// batch's first rows, each write its own transaction, for as long as the
/// backfill runs; a [`a_backfill_loses_no_concurrent_write`] spreads its
/// writers over the whole column instead.
#[test]
fn a_backfill_finishes_while_a_hot_set_of_its_rows_is_written_without_pause() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    const N: usize = 600;
    const HOT: usize = 8;
    const WRITERS: usize = 4;
    let (g, _s, k) = populated(N);
    let mut ids = g.nodes_by_label(Some("P")).expect("ids");
    ids.sort_unstable();
    let hot: Vec<u64> = ids[..HOT].to_vec();
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    let (stop, written) = (AtomicBool::new(false), AtomicU64::new(0));
    let backfilled = std::thread::scope(|sc| {
        for w in 0..WRITERS {
            let (g, hot, stop, written) = (&g, &hot, &stop, &written);
            sc.spawn(move || {
                let mut i = w;
                while !stop.load(Ordering::Acquire) {
                    let id = hot[i % HOT];
                    let txn = g.open_txn();
                    let (txn, r) = g.with_txn(txn, || g.set_prop(true, id, "touched", &Value::Int(i as i64)));
                    r.expect("the write is buffered");
                    if g.commit_owned(txn).is_ok() {
                        written.fetch_add(1, Ordering::Relaxed);
                    }
                    i += WRITERS;
                }
            });
        }
        let r = g.encrypt_existing("salary");
        stop.store(true, Ordering::Release);
        r
    });
    assert!(written.load(Ordering::Relaxed) > 0, "the control: the hot rows were written");
    backfilled.unwrap_or_else(|e| {
        panic!(
            "a backfill stopped while {WRITERS} writers wrote {HOT} rows of its first batch: {e} ({} writes)",
            written.load(Ordering::Relaxed)
        )
    });
    assert_eq!(g.plaintext_count("salary").expect("counted"), 0, "every value is encrypted");
    assert_eq!(salaries(&g).len(), N, "and opens to what was written");
}

/// `salary` encrypted over `n` nodes under a column key rotated once since,
/// so a reseal retires its first generation: the graph, its store, the first
/// generation, and the ids, ascending — the column's order, so the first is
/// the first row of the first batch.
fn resealable(n: usize) -> (Graph, Store, KeyId, Vec<u64>) {
    let (g, s, first) = populated(n);
    g.set_columns(salary(first, ColumnPhase::Pending)).expect("columns");
    g.encrypt_existing("salary").expect("backfill");
    let second = ring(&s).create_column_key(R, 2).expect("its second generation");
    let mut cat = salary(first, ColumnPhase::Active);
    cat.columns.get_mut("salary").expect("salary").keys.push(second);
    g.set_columns(cat).expect("rotated");
    let mut ids = g.nodes_by_label(Some("P")).expect("ids");
    ids.sort_unstable();
    (g, s, first, ids)
}

/// Write node `id` once, in a transaction of its own, landing.
fn touch(g: &Graph, id: u64, i: u64) {
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || g.set_prop(true, id, "touched", &Value::Int(i as i64)));
    r.expect("the write is buffered");
    g.commit_owned(txn).expect("the write lands");
}

/// `salary` as [`salary`] makes it, active, under `keys`, oldest first: the
/// catalogue a rotation installs.
fn salary_under(keys: &[KeyId]) -> ColumnCatalog {
    let mut cat = salary(keys[0], ColumnPhase::Active);
    cat.columns.get_mut("salary").expect("salary").keys = keys.to_vec();
    cat
}

/// The write a late transaction buffers: a salary, sealed as it is buffered,
/// under the generation the catalogue then names last.
const LATE: &str = "CREATE (:P {id: 99, name: 'late', salary: 'salarymarker-late'})";

/// A transaction open across a plain `ROTATE COLUMN KEY` that wrote the
/// column is refused at commit (ledger L-1850): the value it buffered is
/// sealed under the generation before, which a later reseal retires, and its
/// retry seals under the new one. The rotation names a newer generation
/// after the first, so the rules a write is sealed by are the last
/// generation's; compared at the oldest, they never moved at a rotation and
/// the transaction committed. Only the server's suite caught that.
#[test]
fn a_write_open_across_a_column_key_rotation_is_refused_at_commit() {
    let (g, s, first) = encrypted(5);
    let none = grants(&[]);
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || as_session(&g, &none, LATE));
    r.expect("the write is buffered");

    // ROTATE COLUMN KEY, while it is open: a second generation, named last.
    let second = ring(&s).create_column_key(R, 2).expect("its second generation");
    g.set_columns(salary_under(&[first, second])).expect("rotated");

    match g.commit_owned(txn) {
        Err(GraphError::TxnConflict) => {}
        other => panic!("a write open across a column key rotation committed under the generation before it: {other:?}"),
    }
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || as_session(&g, &none, LATE));
    r.expect("the retry is buffered");
    g.commit_owned(txn).expect("the retry commits");
    assert_eq!(g.sealed_count_under("salary", &[first]).expect("counted"), 5, "only the values written before the rotation are under the first generation");
    assert_eq!(g.sealed_count_under("salary", &[second]).expect("counted"), 1, "the retry sealed under the new generation");
    assert!(salaries(&g).contains("salarymarker-late"), "and it opens to what was written");
}

/// A transaction open across the start of a reseal's new generation that
/// wrote the column is refused at commit (ledger L-1850): the reseal moves
/// every value under the generations before to the new one and then
/// destroys them, so a value committed under one of them after the reseal
/// had passed would be lost with it. A key rotated once already keeps its
/// first generation first throughout, so only the last generation says the
/// rules moved.
#[test]
fn a_write_open_across_a_reseals_new_generation_is_refused_at_commit() {
    let (g, s, first, _) = resealable(5);
    let second = *g.column_catalog().columns["salary"].keys.last().expect("its second generation");
    let none = grants(&[]);
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || as_session(&g, &none, LATE));
    r.expect("the write is buffered");

    // ROTATE COLUMN KEY … RESEAL, while it is open: its own generation named
    // last, and every value under the two before rewritten under it.
    let third = ring(&s).create_column_key(R, 3).expect("the reseal's generation");
    g.set_columns(salary_under(&[first, second, third])).expect("the reseal's generation installed");
    g.reseal_existing("salary", &[first, second], &mut |_, _| Ok(())).expect("resealed");

    match g.commit_owned(txn) {
        Err(GraphError::TxnConflict) => {}
        other => panic!("a write open across a reseal's new generation committed under a generation the reseal retires: {other:?}"),
    }
    assert_eq!(
        g.sealed_count_under("salary", &[first, second]).expect("counted"),
        0,
        "nothing is left under the generations the reseal destroys"
    );
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || as_session(&g, &none, LATE));
    r.expect("the retry is buffered");
    g.commit_owned(txn).expect("the retry commits");
    assert_eq!(g.sealed_count_under("salary", &[third]).expect("counted"), 6, "the retry sealed under the reseal's generation");
}

/// A row that loses every attempt to writes holds up only itself (the NEW-7
/// follow-up, reviewed): a batch that keeps losing is split down to single
/// rows, and a single row that lost its 64 attempts stopped the whole
/// rewrite there, every row after it left unrewritten for that run. It is
/// left to the next pass instead, and the rows after it are rewritten; here
/// its writes stop once the first pass is over, and the reseal finishes. The
/// writes land inside each attempt — between its reads and its commit — from
/// the reseal's own record of its progress, which runs there.
#[test]
fn a_row_that_keeps_losing_to_writes_is_left_to_the_next_pass_and_holds_up_no_other() {
    const N: usize = 600;
    let (g, _s, first, ids) = resealable(N);
    let hot = ids[0];
    let mut lost = 0u64;
    let resealed = g.reseal_existing("salary", &[first], &mut |_, done| {
        // Each attempt's running count: under N through the first pass,
        // which rewrites every row but the hot one at most.
        if done < N as u64 {
            lost += 1;
            touch(&g, hot, lost);
        }
        Ok(())
    });
    assert!(lost >= 64, "the control: the hot row lost {lost} attempts");
    assert_eq!(
        resealed.unwrap_or_else(|e| panic!("a reseal stopped at a row written in every attempt of its first pass: {e}")),
        N as u64,
        "every value was resealed"
    );
    assert_eq!(g.sealed_count_under("salary", &[first]).expect("counted"), 0, "nothing is left under the generation retired");
    assert_eq!(salaries(&g).len(), N, "and every value opens to what was written");
}

/// A row written in every attempt of every pass still stops the rewrite —
/// the statement fails, and running it again finishes it — but only once
/// every other row is rewritten: before, the rewrite stopped at it, the rows
/// after it untouched.
#[test]
fn a_row_that_never_lands_stops_the_rewrite_only_once_the_rest_is_rewritten() {
    const N: usize = 600;
    let (g, _s, first, ids) = resealable(N);
    let hot = ids[0];
    let mut lost = 0u64;
    let stopped = g.reseal_existing("salary", &[first], &mut |_, _| {
        lost += 1;
        touch(&g, hot, lost);
        Ok(())
    });
    assert!(
        matches!(stopped, Err(GraphError::TxnConflict)),
        "the control: a row written in every attempt never landed: {stopped:?}"
    );
    assert_eq!(
        g.sealed_count_under("salary", &[first]).expect("counted"),
        1,
        "a row that never landed held up the rows around it"
    );
    assert_eq!(
        g.reseal_existing("salary", &[first], &mut |_, _| Ok(())).expect("run again, unwritten"),
        1,
        "running the reseal again rewrote what was left"
    );
    assert_eq!(g.sealed_count_under("salary", &[first]).expect("counted"), 0, "nothing is left under the generation retired");
}

#[test]
fn a_shredded_property_refuses_a_write_through_every_path_and_reads_as_absent() {
    let (g, s, k) = populated(5);
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    g.encrypt_existing("salary").expect("backfill");
    ring(&s).destroy(k, 2).expect("destroy the column key");
    let mut shredded = salary(k, ColumnPhase::Shredded);
    shredded.columns.get_mut("salary").expect("salary").keys.clear();
    g.set_columns(shredded).expect("columns");
    let payroll = grants(&["salary"]);
    let named = |e: &str| e.contains("`salary`") && e.contains("destroyed");
    let (plain, _, _) = populated(5);
    for q in [
        "CREATE (:P {id: 50, salary: 'salarymarker-after'})",
        "MATCH (n:P {id: 1}) SET n.salary = 'salarymarker-after'",
        "MATCH (n:P {id: 1}) SET n += {salary: 'salarymarker-after'}",
        "MERGE (n:P {id: 51}) ON CREATE SET n.salary = 'salarymarker-after'",
    ] {
        match as_session(&g, &payroll, q) {
            Err(e) => assert!(named(&e.to_string()), "{q}: refused, but not by name: {e}"),
            Ok(r) => panic!("{q} was answered: {:?}", r.rows),
        }
        // THE CONTROL: the same where the property is not encrypted.
        ok(&plain, &payroll, q);
    }
    let mut params = BTreeMap::new();
    params.insert(
        "p".to_string(),
        Value::Map([("salary".to_string(), Value::Str("salarymarker-after".into()))].into_iter().collect()),
    );
    let stmt = parse_statement("MATCH (n:P {id: 2}) SET n += $p").expect("parses");
    match g.with_columns(&payroll, || run_query(&g, &stmt, params)).expect("keys").0 {
        Err(e) => assert!(named(&e.to_string()), "a parameter map: refused, but not by name: {e}"),
        Ok(r) => panic!("a parameter map was answered: {:?}", r.rows),
    }
    let id = g.nodes_by_label(Some("P")).expect("ids")[0];
    match g.set_prop(true, id, "salary", &Value::Str("salarymarker-after".into())) {
        Err(e) => assert!(named(&e.to_string()), "the engine's own write: refused, but not by name: {e}"),
        Ok(()) => panic!("the engine wrote a shredded property"),
    }
    assert!(!on_disk(&s, "salarymarker-after"), "nothing was written in the clear");
    assert!(salaries(&g).is_empty(), "the values open for no one, DECRYPT or not");
    assert_withheld(&g, "shredded");
    assert_eq!(ok(&g, &payroll, "MATCH (n:P) RETURN count(n)"), vec![vec![Value::Int(5)]], "the rows remain");
    ok(&g, &payroll, "MATCH (n:P {id: 3}) REMOVE n.salary");
    ok(&g, &payroll, "MATCH (n:P {id: 3}) SET n.name = 'renamed'");
}

/// A property whose column key a drop destroyed before it recorded the
/// property shredded — a `DROP COLUMN KEY … CASCADE` a stop interrupted, the
/// graph installed from a catalogue that still holds the key until the next
/// start finishes the drop — refuses a write by name, as a shredded property
/// does: not as keys being unavailable, which a client retries and an
/// operator chases, for a key gone for good. Nothing is written, in the
/// clear or sealed, and the rest of the row is written as ever.
#[test]
fn a_write_to_a_property_whose_interrupted_drop_is_unfinished_is_refused_as_shredded() {
    let (g, s, k) = populated(5);
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    g.encrypt_existing("salary").expect("backfill");
    g.set_columns(salary(k, ColumnPhase::Active)).expect("columns");
    // The drop destroyed the key and stopped: the graph's columns are as the
    // catalogue still records them.
    ring(&s).destroy(k, 2).expect("destroy the column key");
    let payroll = grants(&["salary"]);
    let named = |e: &str| e.contains("`salary`") && e.contains("destroyed") && !e.starts_with("unavailable");
    let (plain, _, _) = populated(5);
    for q in [
        "CREATE (:P {id: 50, salary: 'salarymarker-after'})",
        "MATCH (n:P {id: 1}) SET n.salary = 'salarymarker-after'",
        "MATCH (n:P {id: 1}) SET n += {salary: 'salarymarker-after'}",
        "MERGE (n:P {id: 51}) ON CREATE SET n.salary = 'salarymarker-after'",
    ] {
        match as_session(&g, &payroll, q) {
            Err(e) => assert!(named(&e.to_string()), "{q}: refused, but not as a shredded property: {e}"),
            Ok(r) => panic!("{q} was answered: {:?}", r.rows),
        }
        // THE CONTROL: the same where the property is not encrypted.
        ok(&plain, &payroll, q);
    }
    let id = g.nodes_by_label(Some("P")).expect("ids")[0];
    match g.set_prop(true, id, "salary", &Value::Str("salarymarker-after".into())) {
        Err(e) => assert!(named(&e.to_string()), "the engine's own write: refused, but not as a shredded property: {e}"),
        Ok(()) => panic!("the engine wrote a property whose key is destroyed"),
    }
    assert!(!on_disk(&s, "salarymarker-after"), "nothing was written in the clear");
    ok(&g, &payroll, "MATCH (n:P {id: 3}) SET n.name = 'renamed'");
}

/// The other side of the refusal above: a property whose column key is live
/// but cannot be produced now (the key table does not answer) refuses a
/// write as keys being unavailable. The client retries that, and the outage
/// ends. It is never refused as a shredded property is, which would tell the
/// client the property was dropped for good. Once the table answers again,
/// the same write is sealed under the key.
#[test]
fn a_write_to_a_property_whose_live_key_cannot_be_produced_is_refused_as_keys_unavailable() {
    let table = Arc::new(MemoryKeyTable::new());
    let s = store_over(Arc::clone(&table));
    let g = Graph::new(s.clone(), R, NS);
    let r = ring(&s);
    r.provision(R, 1).expect("tenant key");
    let props: BTreeMap<String, Value> = [("id".to_string(), Value::Int(1)), ("name".to_string(), Value::Str("p1".into()))]
        .into_iter()
        .collect();
    g.create_node(&["P".to_string()], &props).expect("create");
    let k = r.create_column_key(R, 1).expect("column key");
    // Installed afresh, so no sealer for the key is held: the first write
    // must ask the key ring for it.
    g.set_columns(salary(k, ColumnPhase::Active)).expect("columns");
    table.set_offline(true);
    let writer = grants(&[]);
    for q in [
        "CREATE (:P {id: 50, salary: 'salarymarker-during'})",
        "MATCH (n:P {id: 1}) SET n.salary = 'salarymarker-during'",
    ] {
        match as_session(&g, &writer, q) {
            Err(e) => {
                let e = e.to_string();
                assert!(
                    e.starts_with("unavailable") && !e.contains("DROP COLUMN KEY"),
                    "{q}: a live key the table could not produce was not refused as keys being unavailable: {e}"
                );
            }
            Ok(r) => panic!("{q} was answered while its key could not be produced: {:?}", r.rows),
        }
    }
    assert!(!on_disk(&s, "salarymarker-during"), "nothing was written in the clear");
    table.set_offline(false);
    ok(&g, &writer, "MATCH (n:P {id: 1}) SET n.salary = 'salarymarker-after'");
    assert_eq!(g.plaintext_count("salary").expect("counted"), 0, "the write was sealed once the key could be produced");
}

#[test]
fn a_search_is_refused_by_name_until_its_backfill_finishes() {
    let (g, s, _) = populated(40);
    let k = ring(&s).create_column_key(R, 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "name".into(),
        ColumnDef {
            mode: Mode::Searchable,
            keys: vec![k],
            audit_reads: false,
            state: ColumnPhase::Pending,
        },
    );
    g.set_columns(cat).expect("columns");
    let support = ColumnGrants {
        decrypt: BTreeSet::new(),
        search: ["name".to_string()].into_iter().collect(),
    };
    // Pending, its blind index holds none of the values written before: an
    // answer from it would be short, so there is none.
    match as_session(&g, &support, "MATCH (n:P {name: 'p7'}) RETURN n.id") {
        Err(e) => assert!(e.to_string().contains("`name`") && e.to_string().contains("backfill"), "{e}"),
        Ok(r) => panic!("a pending column answered a search: {:?}", r.rows),
    }
    g.encrypt_existing("name").expect("backfill");
    assert_eq!(ok(&g, &support, "MATCH (n:P {name: 'p7'}) RETURN n.id"), vec![vec![Value::Int(7)]], "once active it answers");
}

/// One of a property's counts, over a graph.
type Count<'a> = dyn Fn(&Graph) -> Result<u64, GraphError> + 'a;

/// How many reads of a property's column the store served in `t`.
fn column_reads(t: &engram_observe::Trace) -> u64 {
    t.counters().get("store.column scans").copied().unwrap_or(0)
}

/// A count of a property's values, and a rewrite's look for what it has
/// left, read the flag of the work they run for — the database's stop for
/// the `backfill-resume` thread, a statement's for an administrative
/// statement — before each part of the column they read (ledger L-1682).
/// They read the whole column first, so on a large graph a stop that landed
/// during one was waited out before the close could join the thread. A
/// count refused is not "none left": it is refused as cancelled.
#[test]
fn a_column_count_under_a_set_flag_is_refused_and_reads_none_of_the_column() {
    const N: usize = 300;
    let (g, _s, k) = populated(N);
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let counts: [(&str, &Count<'_>); 3] = [
        ("plaintext_count", &|g| g.plaintext_count("salary")),
        ("sealed_count", &|g| g.sealed_count("salary")),
        ("sealed_count_under", &|g| g.sealed_count_under("salary", &[k])),
    ];
    for (what, count) in counts {
        let (r, t) = engram_observe::with_trace(|| engram_graph::with_cancel(Some(Arc::clone(&stop)), || count(&g)));
        assert!(matches!(r, Err(GraphError::Cancelled)), "{what} under a set flag read the column on to its end: {r:?}");
        assert_eq!(column_reads(&t), 0, "{what} under a set flag read the column");
    }
    // The control: with no flag set, every value is counted.
    let clear = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let n = engram_graph::with_cancel(Some(clear), || g.plaintext_count("salary")).expect("counted");
    assert_eq!(n, N as u64, "the control: every value is counted");
}

/// A rewrite told to stop during its last batch — the batch under way
/// commits — is stopped before it reads the column again for the next pass,
/// rather than read it to its end, as it did, and answer that it finished
/// (ledger L-1682). What the batch committed stands.
#[test]
fn a_rewrite_told_to_stop_during_a_batch_reads_no_more_of_the_column() {
    const N: usize = 200; // one batch
    let (g, _s, k) = populated(N);
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let set = Arc::clone(&stop);
    g.set_column_rewrite_hook_for_test(Some(Arc::new(move |_: &Graph| {
        set.store(true, std::sync::atomic::Ordering::SeqCst);
    })));
    let r = engram_graph::with_cancel(Some(Arc::clone(&stop)), || g.encrypt_existing("salary"));
    assert!(
        matches!(r, Err(GraphError::Cancelled)),
        "a backfill told to stop during its batch read the column again and answered: {r:?}"
    );
    assert_eq!(g.plaintext_count("salary").expect("counted"), 0, "what the batch under way committed stands");
}

/// An `ENCRYPT`'s backfill owes its graph's purge before its first batch
/// commits and asks for it at its end. One cancelled between batches — its
/// statement's timeout, its client's reset — returned before the ask, and its
/// graph stayed owed for the life of the process: no purge was asked for the
/// plaintext its committed batches replaced, and every later compaction
/// retired the graph's superseded versions against its full watermark,
/// refusing its change feed's window and every tenant's point-in-time reads
/// inside it (ledger L-1863's re-review). The backfill asks on its way out,
/// and once the next pass has served it nothing is owed.
#[test]
fn an_encrypt_backfill_cancelled_between_batches_leaves_no_graph_owed_after_the_next_pass() {
    const N: usize = 600; // three batches
    let (g, s, k) = populated(N);
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    let _ = s.take_history_purge();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let set = Arc::clone(&stop);
    g.set_column_rewrite_hook_for_test(Some(Arc::new(move |_: &Graph| {
        set.store(true, std::sync::atomic::Ordering::SeqCst);
    })));
    let r = engram_graph::with_cancel(Some(Arc::clone(&stop)), || g.encrypt_existing("salary"));
    assert!(matches!(r, Err(GraphError::Cancelled)), "the premise: the backfill was cancelled: {r:?}");
    let left = g.plaintext_count("salary").expect("counted");
    assert!(left > 0 && left < N as u64, "the premise: the backfill stopped between batches, {left} of {N} left");
    assert!(
        s.take_history_purge(),
        "an ENCRYPT's backfill cancelled after a batch committed asked no purge of the plaintext that batch replaced"
    );
    let pass = s.history_purge_pass();
    s.seal();
    s.compact_all();
    s.history_purge_done(pass);
    // Nothing is owed: a compaction under the change feed's window keeps the
    // graph's before-images in it.
    let before = s.now_ts();
    let window = s.log_len();
    ok(&g, &grants(&[]), "MATCH (n:P) WHERE n.id < 10 SET n.name = 'renamed'");
    s.truncate_log_below(window);
    s.seal();
    s.compact_all();
    assert!(
        s.before_images_retired_below(R, NS) <= before,
        "the graph of a cancelled backfill is still owed a purge after the pass that served it: a compaction retired \
         its before-images in the change feed's window, up to {} past {before}",
        s.before_images_retired_below(R, NS)
    );
    assert!(
        s.view_floor() <= before,
        "the graph of a cancelled backfill is still owed a purge after the pass that served it: a compaction lifted \
         every tenant's point-in-time floor to {} past {before}",
        s.view_floor()
    );
}

/// A column read a part of the id space at a time counts every value once,
/// across the parts' bounds, and a rewrite over it reaches every value.
#[test]
fn a_column_read_in_parts_counts_and_rewrites_every_value_once() {
    const N: usize = 40_000;
    let s = store();
    let g = Graph::new(s.clone(), R, NS);
    ring(&s).provision(R, 1).expect("tenant key");
    ok(&g, &grants(&[]), &format!("UNWIND range(0, {}) AS i CREATE (:P {{id: i, salary: 'salarymarker-' + toString(i)}})", N - 1));
    let k = ring(&s).create_column_key(R, 1).expect("column key");
    g.set_columns(salary(k, ColumnPhase::Pending)).expect("columns");
    let (n, t) = engram_observe::with_trace(|| g.plaintext_count("salary"));
    assert_eq!(n.expect("counted"), N as u64, "a value was missed or counted twice across the parts' bounds");
    assert!(column_reads(&t) > 2, "the premise: the column was read in more than one part a family: {:?}", t.counters());
    g.encrypt_existing("salary").expect("backfill");
    assert_eq!(g.plaintext_count("salary").expect("counted"), 0, "the rewrite missed a value across the parts' bounds");
    assert_eq!(g.sealed_count("salary").expect("counted"), N as u64);
}
