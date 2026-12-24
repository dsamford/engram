#![allow(clippy::disallowed_methods)]
//! A statement opens encrypted values with the keys of the column key
//! generations its catalogue named as it began, fetched once so no read waits
//! on a custodian, and statements read committed row by row. So a statement
//! whose catalogue a change has since moved past — a `ROTATE COLUMN KEY`, by
//! hand or by `column_rotation_days`, with a writer committing under the new
//! generation; a reseal rewriting values into it; an `ENCRYPT` of a property
//! the statement's catalogue did not encrypt — read the values it could not
//! open as absent, to a session holding `DECRYPT`: `n.secret IS NULL`
//! matched, aggregates dropped them, and a read-only statement, which no
//! commit validates, answered as though they were not there (ledger L-1899).
//! The change feed refuses this case (L-1803); ordinary reads did not. Such a
//! statement is now refused as one to run again, and the statement run again
//! reads every value.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphError, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// A graph of realm 7 over a store sealed at rest, with `salary` encrypted
/// when `encrypted`, and its ring and catalogue.
fn graph(encrypted: bool) -> (Graph, Arc<KeyRing>, ColumnCatalog) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    if encrypted {
        let key = ring.create_column_key(Realm(7), 1).expect("column key");
        cat.columns.insert(
            "salary".to_string(),
            ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
        );
    }
    g.set_columns(cat.clone()).expect("columns");
    (g, ring, cat)
}

fn grants(decrypt: &[&str]) -> ColumnGrants {
    ColumnGrants { decrypt: decrypt.iter().map(|s| s.to_string()).collect(), search: Default::default() }
}

/// `q`'s rows, run inside the statement already open on this thread.
fn rows(g: &Graph, q: &str) -> Rows {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    run_query(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

/// `q`, a statement of its own run by a session holding `gr`.
fn statement(g: &Graph, gr: &ColumnGrants, q: &str) -> Vec<Vec<Value>> {
    g.with_columns(gr, || rows(g, q)).expect("keys").0.unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// The salaries `ann`, `bob` and `cy` hold, as the DECRYPT holder's reads
/// must answer them, and the one person whose salary is absent.
const SALARIES: &str = "MATCH (n:P) RETURN n.name, n.salary ORDER BY n.name";
const ABSENT: &str = "MATCH (n:P) WHERE n.salary IS NULL RETURN n.name";

/// A read's rows, or why it was refused.
type Rows = Result<Vec<Vec<Value>>, RunError>;

/// What a statement of two reads answered, with its column report, or why
/// it was refused.
type Answered = Result<((Rows, Rows), engram_graph::ColumnReport), GraphError>;

/// What a DECRYPT holder's statement that began before the change answered:
/// refused as one to run again, wherever the refusal surfaced — or the
/// salaries as they are, `cy`'s absent and no other. Never a salary read as
/// absent.
fn refused_or_answered_whole(out: Answered, what: &str) {
    let refused = |e: &RunError| matches!(e, RunError::Graph(GraphError::ColumnsChanged));
    let ((salaries, absent), _) = match out {
        Err(GraphError::ColumnsChanged) => return,
        Err(e) => panic!("{what}: the statement was refused as another failure: {e:?}"),
        Ok(out) => out,
    };
    match salaries {
        Err(e) => assert!(refused(&e), "{what}: the read was refused as another failure: {e:?}"),
        Ok(r) => assert_eq!(
            r,
            vec![
                vec![Value::Str("ann".into()), Value::Int(100)],
                vec![Value::Str("bob".into()), Value::Int(200)],
                vec![Value::Str("cy".into()), Value::Null],
            ],
            "{what}: a DECRYPT holder's statement read a salary as absent"
        ),
    }
    match absent {
        Err(e) => assert!(refused(&e), "{what}: the read was refused as another failure: {e:?}"),
        Ok(r) => assert_eq!(
            r,
            vec![vec![Value::Str("cy".into())]],
            "{what}: `n.salary IS NULL` matched a person whose salary the statement could not open"
        ),
    }
}

/// A `ROTATE COLUMN KEY` lands after a DECRYPT holder's statement began, and
/// a writer commits `bob`'s salary under the new generation before the
/// statement reads it.
#[test]
fn a_value_sealed_under_a_generation_named_since_the_statement_began_is_never_read_as_absent() {
    let (g, ring, cat) = graph(true);
    let none = grants(&[]);
    statement(&g, &none, "CREATE (:P {name: 'ann', salary: 100}), (:P {name: 'cy'})");
    let mut rotated = cat.clone();
    let next = ring.create_column_key(Realm(7), 1).expect("the next generation");
    rotated.columns.get_mut("salary").expect("salary").keys.push(next);
    let sighted = grants(&["salary"]);
    let out = g.with_columns(&sighted, || {
        g.set_columns(rotated.clone()).expect("rotated");
        statement(&g, &none, "CREATE (:P {name: 'bob', salary: 200})");
        (rows(&g, SALARIES), rows(&g, ABSENT))
    });
    refused_or_answered_whole(out, "a rotation since the statement began");
    // The statement run again reads every value.
    assert_eq!(
        statement(&g, &sighted, ABSENT),
        vec![vec![Value::Str("cy".into())]],
        "the statement run again read a salary as absent"
    );
}

/// The salaries as a statement that names no encrypted property reads them:
/// from each person's whole map of properties, which withholds what the
/// statement may not open as it decodes.
const SALARIES_UNNAMED: &str = "MATCH (n:P) RETURN n.name, properties(n) AS p ORDER BY n.name";

/// [`SALARIES_UNNAMED`]'s rows as [`SALARIES`] gives them.
fn salaries_of(r: Rows) -> Rows {
    r.map(|rows| {
        rows.into_iter()
            .map(|row| {
                let salary = match &row[1] {
                    Value::Map(m) => m.get("salary").cloned().unwrap_or(Value::Null),
                    other => panic!("{other:?}"),
                };
                vec![row[0].clone(), salary]
            })
            .collect()
    })
}

/// An `ENCRYPT` of a property the statement's catalogue did not encrypt —
/// `salary` here, with `bob`'s already sealed by its backfill and `ann`'s
/// still plaintext and pending, which `DECRYPT` reads in full — installed
/// after a DECRYPT holder's statement began: with another property encrypted
/// before, and with none, where the statement began with no catalogue at all.
/// A statement that names the property was refused as one whose session
/// holds no `DECRYPT` on it, which no retry was told would answer; one that
/// reads it unnamed, in a node's map, read it as absent.
#[test]
fn a_property_encrypted_since_the_statement_began_is_never_read_as_absent() {
    for already in [true, false] {
        let what = if already { "another property encrypted before" } else { "no catalogue at the start" };
        let (g, ring, mut cat) = graph(false);
        if already {
            let key = ring.create_column_key(Realm(7), 1).expect("note's column key");
            cat.columns.insert(
                "note".to_string(),
                ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
            );
            g.set_columns(cat.clone()).expect("note encrypted");
        }
        let none = grants(&[]);
        statement(&g, &none, "CREATE (:P {name: 'ann', salary: 100}), (:P {name: 'cy'})");
        let mut encrypting = cat.clone();
        let key = ring.create_column_key(Realm(7), 1).expect("salary's column key");
        encrypting.columns.insert(
            "salary".to_string(),
            ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Pending },
        );
        let sighted = grants(&["salary", "note"]);
        let out = g.with_columns(&sighted, || {
            g.set_columns(encrypting.clone()).expect("salary encrypted");
            statement(&g, &none, "CREATE (:P {name: 'bob', salary: 200})");
            (salaries_of(rows(&g, SALARIES_UNNAMED)), rows(&g, ABSENT))
        });
        refused_or_answered_whole(out, what);
        assert_eq!(
            statement(&g, &sighted, ABSENT),
            vec![vec![Value::Str("cy".into())]],
            "{what}: the statement run again read a salary as absent"
        );
    }
}

/// The people whose salaries a writer seals under a read, each with the
/// salary it writes again.
type Sealed = &'static [(&'static str, i64)];

/// One read an `ENCRYPT` lands in after its look at the catalogue.
struct Case {
    /// Which read.
    what: &'static str,
    /// The people the graph holds.
    people: &'static str,
    /// Whose salaries are sealed under the read.
    sealed: Sealed,
    /// The read.
    query: &'static str,
    /// What it answers when it reads every salary.
    whole: Vec<Vec<Value>>,
}

/// Where a statement's read has looked at the catalogue and not yet read the
/// store — a column scan's or gather's one look before it reads every row, a
/// projected node's before its record — `salary` is encrypted, and `names`'
/// salaries are written again by another session, sealed, before the read
/// reaches them: as an `ENCRYPT`'s install and its backfill, or a writer,
/// land in production. Returns whether the hook ran.
fn encrypt_under_the_read(ring: &KeyRing, cat: &ColumnCatalog, names: Sealed) -> Arc<std::sync::atomic::AtomicBool> {
    let mut encrypting = cat.clone();
    let key = ring.create_column_key(Realm(7), 1).expect("salary's column key");
    encrypting.columns.insert(
        "salary".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Pending },
    );
    let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ran2 = Arc::clone(&ran);
    engram_graph::set_statement_read_race_hook_for_test(Some(Box::new(move |g: &Graph| {
        ran2.store(true, std::sync::atomic::Ordering::SeqCst);
        g.set_columns(encrypting).expect("salary encrypted");
        std::thread::scope(|s| {
            s.spawn(|| {
                for (name, salary) in names {
                    statement(g, &grants(&[]), &format!("MATCH (n:P {{name: '{name}'}}) SET n.salary = {salary}"));
                }
            })
            .join()
            .expect("the writer");
        });
    })));
    ran
}

/// An `ENCRYPT` of `salary` installed after a DECRYPT holder's read looked at
/// the catalogue, and rows the read had not reached yet sealed — by the
/// backfill, or a writer — before it reached them. The look said `salary` was
/// no encrypted property; each sealed row then opened for no reader, since
/// the statement's catalogue did not name the property, and was read as
/// absent: no look came after it to refuse the statement, as a column scan
/// looks once, before every row, and a projected node once, before its
/// record. An aggregate dropped the value, and a lone person's salary read as
/// null (ledger L-1899, its re-review). The statement is refused as one to
/// run again, and the statement run again reads every value.
#[test]
fn a_property_encrypted_after_a_read_looked_at_the_catalogue_is_never_read_as_absent() {
    let cases = [
        Case {
            what: "a column scan",
            people: "CREATE (:P {name: 'ann', salary: 100}), (:P {name: 'bob', salary: 200}), (:P {name: 'cy'})",
            sealed: &[("bob", 200)],
            query: "MATCH (n:P) RETURN avg(n.salary) AS a",
            whole: vec![vec![Value::Float(150.0)]],
        },
        Case {
            what: "a projected node",
            people: "CREATE (:P {name: 'ann', salary: 100})",
            sealed: &[("ann", 100)],
            query: "MATCH (n:P) RETURN n.salary",
            whole: vec![vec![Value::Int(100)]],
        },
    ];
    for Case { what, people, sealed, query: q, whole } in cases {
        let (g, ring, cat) = graph(false);
        statement(&g, &grants(&[]), people);
        let sighted = grants(&["salary"]);
        let ran = encrypt_under_the_read(&ring, &cat, sealed);
        let out = g.with_columns(&sighted, || rows(&g, q));
        engram_graph::set_statement_read_race_hook_for_test(None);
        assert!(ran.load(std::sync::atomic::Ordering::SeqCst), "{what}: the fixture: the ENCRYPT did not land in the read");
        match out {
            Err(GraphError::ColumnsChanged) | Ok((Err(RunError::Graph(GraphError::ColumnsChanged)), _)) => {}
            Ok((Ok(r), _)) => assert_eq!(
                r, whole,
                "{what}: a DECRYPT holder's statement read a value sealed under a property encrypted after its read \
                 looked at the catalogue as absent"
            ),
            Err(e) => panic!("{what}: the statement was refused as another failure: {e:?}"),
            Ok((Err(e), _)) => panic!("{what}: the read was refused as another failure: {e:?}"),
        }
        assert_eq!(statement(&g, &sighted, q), whole, "{what}: the statement run again read a salary as absent");
    }
}

/// A graph of realm 7 with `note` encrypted under a column key made first —
/// a key other properties may share, as `ENCRYPT ... WITH KEY hr_pii` shares
/// one — and `salary` under a key made after it, so a generation newer than
/// the first key's: the graph, its ring, the catalogue, and the shared key.
fn graph_with_a_shared_older_key() -> (Graph, Arc<KeyRing>, ColumnCatalog, engram_crypto::KeyId) {
    let (g, ring, mut cat) = graph(false);
    let shared = ring.create_column_key(Realm(7), 1).expect("the shared column key");
    let own = ring.create_column_key(Realm(7), 1).expect("salary's column key");
    assert!(shared.epoch < own.epoch, "the premise: the shared key's generation is the older");
    cat.columns.insert(
        "note".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![shared], audit_reads: false, state: ColumnPhase::Active },
    );
    cat.columns.insert(
        "salary".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![own], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat.clone()).expect("columns");
    (g, ring, cat, shared)
}

/// A shred destroys `salary`'s key and leaves its values sealed under it,
/// where they read as absent; and "a shredded property may be encrypted
/// afresh, under any key" — here the shared key, whose generation is older.
/// A value under the destroyed generation is then newer than every one the
/// catalogue names for the property, and a statement that met one was taken
/// for one begun before a rotation: refused as one to run again, and refused
/// again at every run, for good. It reads as absent, and the statement is
/// answered.
#[test]
fn a_value_left_under_a_shredded_key_reads_as_absent_once_its_property_is_encrypted_again_under_an_older_key() {
    let (g, ring, cat, shared) = graph_with_a_shared_older_key();
    let none = grants(&[]);
    statement(&g, &none, "CREATE (:P {name: 'ann', salary: 100}), (:P {name: 'cy'})");
    let own = cat.columns["salary"].keys[0];
    ring.destroy_ids(&[own], 2).expect("salary's key destroyed by the shred");
    let mut shredded = cat.clone();
    shredded.columns.get_mut("salary").expect("salary").state = ColumnPhase::Shredded;
    g.set_columns(shredded).expect("shredded");
    let mut again = cat.clone();
    again.columns.insert(
        "salary".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![shared], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(again).expect("salary encrypted again under the shared key");
    let sighted = grants(&["salary", "note"]);
    let read = |q: &str| g.with_columns(&sighted, || rows(&g, q)).map(|(r, _)| r);
    match read(SALARIES) {
        Ok(Ok(r)) => assert_eq!(
            r,
            vec![vec![Value::Str("ann".into()), Value::Null], vec![Value::Str("cy".into()), Value::Null]],
            "a value under the shredded key read as other than absent"
        ),
        other => panic!(
            "a DECRYPT holder's statement that met a value under the shredded key was refused, as one to run again \
             that no run answers: {other:?}"
        ),
    }
}

/// A `DECRYPT FORCE` of `salary` and an `ENCRYPT` of it again under the
/// shared key land after a DECRYPT holder's statement began, and a writer
/// commits `bob`'s salary under the shared key's generation, which is older
/// than the one the statement's catalogue names for the property. The
/// statement held no key for it and read it as absent: being older, it was
/// taken for a generation the property had left. The forced decrypt has put
/// `ann`'s salary back in the clear, and the `ENCRYPT`'s backfill has not
/// reached it.
#[test]
fn a_property_encrypted_again_under_an_older_key_since_the_statement_began_is_never_read_as_absent() {
    let (g, _ring, cat, shared) = graph_with_a_shared_older_key();
    let none = grants(&[]);
    statement(&g, &none, "CREATE (:P {name: 'ann', salary: 100}), (:P {name: 'cy'})");
    let mut decrypted = cat.clone();
    decrypted.columns.remove("salary");
    let mut again = cat.clone();
    again.columns.insert(
        "salary".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![shared], audit_reads: false, state: ColumnPhase::Pending },
    );
    let sighted = grants(&["salary", "note"]);
    let out = g.with_columns(&sighted, || {
        g.set_columns(decrypted.clone()).expect("DECRYPT FORCE");
        statement(&g, &none, "MATCH (n:P {name: 'ann'}) SET n.salary = 100");
        g.set_columns(again.clone()).expect("salary encrypted again under the shared key");
        statement(&g, &none, "CREATE (:P {name: 'bob', salary: 200})");
        (rows(&g, SALARIES), rows(&g, ABSENT))
    });
    refused_or_answered_whole(out, "a DECRYPT FORCE and an ENCRYPT under an older key since the statement began");
    assert_eq!(
        statement(&g, &sighted, ABSENT),
        vec![vec![Value::Str("cy".into())]],
        "the statement run again read a salary as absent"
    );
}
