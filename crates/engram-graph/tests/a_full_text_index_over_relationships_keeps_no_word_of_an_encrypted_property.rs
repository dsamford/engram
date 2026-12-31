//! A FULL-TEXT INDEX OVER RELATIONSHIPS KEEPS NO WORD OF AN ENCRYPTED
//! PROPERTY. It holds the words of what it covers in the clear, in memory and
//! for every session, so once a property is encrypted nothing of it may stay:
//! not in an index that is declared, not in one that was dropped and whose
//! memory a question had put back, not in one whose build the ENCRYPT landed
//! in. None is declared over an encrypted property, none left over one is
//! built or served, and no question is asked that was computed from one.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any};
use engram_graph::{
    ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, FulltextWindow, Graph, RunError, run_stmt,
    set_index_build_race_hook_for_test,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const REALM: Realm = Realm(7);

/// Three relationships with a note and a remark, and an index over the notes.
fn graph() -> (Graph, Arc<KeyRing>) {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store, REALM, Namespace(1));
    ring.provision(REALM, 1).expect("tenant key");
    g.set_columns(ColumnCatalog::default()).expect("no columns yet");
    ok(&g, &[], "CREATE FULLTEXT INDEX notes FOR ()-[r:SENT]-() ON EACH [r.note]");
    ok(
        &g,
        &[],
        "UNWIND range(1, 3) AS k CREATE (:Depot {asks: 'late'})-[:SENT {k: k, note: 'late parcel', remark: 'crate'}]->(:Depot)",
    );
    (g, ring)
}

fn encrypt(g: &Graph, ring: &KeyRing, prop: &str) {
    encrypt_as(g, ring, prop, Mode::Randomized);
}

fn encrypt_as(g: &Graph, ring: &KeyRing, prop: &str, mode: Mode) {
    let mut cat = g.column_catalog();
    let key = ring.create_column_key(REALM, 1).expect("column key");
    cat.columns.insert(
        prop.into(),
        ColumnDef { mode, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("encrypt");
}

/// `q` run by a session that holds DECRYPT on `decrypt`.
fn as_(g: &Graph, decrypt: &[&str], q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let grants = ColumnGrants { decrypt: decrypt.iter().map(|s| s.to_string()).collect(), search: Default::default() };
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(&grants, || run_stmt(g, &stmt, BTreeMap::new())).expect("keys").0.map(|r| r.rows)
}

fn ok(g: &Graph, decrypt: &[&str], q: &str) -> Vec<Vec<Value>> {
    as_(g, decrypt, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

const LATE: &str = "CALL db.index.fulltext.queryRelationships('notes', 'late') YIELD relationship RETURN count(relationship)";

/// `prop`'s words are in no index in memory.
fn nothing_left(g: &Graph, prop: &str, how: &str) {
    assert_eq!(g.index_snapshots_over_for_test(prop), 0, "{how}: an index still holds the words of `{prop}`");
    assert_eq!(g.memory_report().text_indexes, 0, "{how}: the memory report still counts one");
}

#[test]
fn an_encrypt_leaves_nothing_of_a_declared_index_and_it_is_served_to_nobody() {
    let (g, ring) = graph();
    assert_eq!(ok(&g, &[], LATE), [[Value::Int(3)]]);
    assert_eq!(g.index_snapshots_over_for_test("note"), 1, "the fixture: the index is in memory");
    // Another property's ENCRYPT takes nothing.
    encrypt(&g, &ring, "remark");
    assert_eq!(g.index_snapshots_over_for_test("note"), 1, "the ENCRYPT of a property it doesn't cover emptied it");
    encrypt(&g, &ring, "note");
    nothing_left(&g, "note", "a declared index");
    match as_(&g, &[], LATE) {
        Err(RunError::Forbidden(m)) => assert!(m.contains("`note`") && m.contains("DECRYPT"), "{m}"),
        other => panic!("without DECRYPT: {other:?}"),
    }
    match as_(&g, &["note"], LATE) {
        Err(e) => assert!(e.to_string().contains("neither built nor served"), "{e}"),
        Ok(rows) => panic!("served over an encrypted property: {rows:?}"),
    }
    let _ = g.warm();
    nothing_left(&g, "note", "a warm after the ENCRYPT");
}

/// A question that read the definition before a DROP puts the index back into
/// memory after it. No declared index names it then, and only what looks at
/// every index in memory finds it.
#[test]
fn an_encrypt_finds_the_index_that_no_declaration_names_any_more() {
    let (g, ring) = graph();
    set_index_build_race_hook_for_test(Some(Box::new(|g: &Graph| {
        ok(g, &[], "DROP INDEX notes");
    })));
    let hits = g.fulltext_query_relationships("notes", "late", FulltextWindow::default()).expect("its definition was read");
    assert_eq!(hits.len(), 3);
    assert!(g.index_def("notes").expect("reads").is_none(), "the fixture: dropped");
    assert_eq!(g.index_snapshots_over_for_test("note"), 1, "the fixture: and in memory all the same");
    encrypt(&g, &ring, "note");
    nothing_left(&g, "note", "a dropped index a question had put back");
}

#[test]
fn an_encrypt_that_lands_in_a_build_leaves_no_index() {
    let (g, ring) = graph();
    let at_the_look = Arc::clone(&ring);
    set_index_build_race_hook_for_test(Some(Box::new(move |g: &Graph| encrypt(g, &at_the_look, "note"))));
    let _ = g.fulltext_query_relationships("notes", "late", FulltextWindow::default());
    assert!(g.is_encrypted_property("note"), "the fixture: the ENCRYPT landed");
    nothing_left(&g, "note", "a build the ENCRYPT landed in");
}

#[test]
fn a_drop_and_a_shred_leave_nothing_of_it() {
    let (g, _) = graph();
    assert_eq!(ok(&g, &[], LATE), [[Value::Int(3)]]);
    ok(&g, &[], "DROP INDEX notes");
    nothing_left(&g, "note", "a DROP INDEX");
    ok(&g, &[], "CREATE FULLTEXT INDEX notes FOR ()-[r:SENT]-() ON EACH [r.note]");
    assert_eq!(ok(&g, &[], LATE), [[Value::Int(3)]]);
    g.forget_all_cached();
    nothing_left(&g, "note", "a shred of its realm");
}

/// NO QUESTION IS COMPUTED FROM AN ENCRYPTED PROPERTY, over nodes or over relationships, of either mode, whatever the
/// statement does with what is found: what is found is ranked by it. One mode answers an equality to who may decrypt it,
/// and either is given back as it is, so nothing else in these statements is refused: the same by a plain property is
/// answered.
#[test]
fn no_question_is_computed_from_an_encrypted_property_of_either_mode() {
    let (g, ring) = graph();
    ok(&g, &[], "CREATE FULLTEXT INDEX pages FOR (p:Page) ON EACH [p.text]");
    encrypt_as(&g, &ring, "seeks", Mode::Searchable);
    encrypt_as(&g, &ring, "hides", Mode::Randomized);
    let may = ["seeks", "hides"];
    ok(&g, &may, "CREATE (:Page {k: 1, text: 'late parcel'}), (:Desk {plain: 'late', seeks: 'late', hides: 'late'})");
    let mut wrong = Vec::new();
    for (call, found, rows) in
        [("db.index.fulltext.queryNodes('pages'", "node", 1), ("db.index.fulltext.queryRelationships('notes'", "relationship", 3)]
    {
        for tail in [format!("RETURN {found}.k AS k"), format!("RETURN count({found}) AS k"), format!("RETURN {found}.k AS k LIMIT 1")] {
            let by = |property: &str| format!("MATCH (d:Desk) CALL {call}, d.{property}) YIELD {found} {tail}");
            let plain = by("plain");
            let want = if tail.ends_with("AS k") && !tail.contains("count") { rows } else { 1 };
            assert_eq!(ok(&g, &may, &plain).len(), want, "this shows nothing unless a plain question is answered: `{plain}`");
            for property in may {
                let q = by(property);
                match as_(&g, &may, &q) {
                    Ok(rows) => wrong.push(format!("ranked by an encrypted question: `{q}`: {rows:?}")),
                    Err(e) if e.to_string().contains("ranks what it answers by a score computed from its `queryString`") => {}
                    Err(e) => wrong.push(format!("refused, but not for its question: `{q}`: {e}")),
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn none_is_declared_over_an_encrypted_property_and_no_question_is_computed_from_one() {
    let (g, ring) = graph();
    encrypt(&g, &ring, "remark");
    let e = as_(&g, &["remark"], "CREATE FULLTEXT INDEX remarks FOR ()-[r:SENT]-() ON EACH [r.note, r.remark]")
        .expect_err("declared over an encrypted property")
        .to_string();
    assert!(e.contains("`remark` is encrypted"), "{e}");
    assert!(g.index_def("remarks").expect("reads").is_none(), "a refused declaration left its index");
    ok(&g, &["remark"], "CREATE FULLTEXT INDEX remarks FOR ()-[r:SENT]-() ON EACH [r.note, r.reply]");
    // The question is an argument of the call, and the call orders by it.
    encrypt(&g, &ring, "asks");
    ok(&g, &["asks"], "CREATE (:Desk {asks: 'late'})");
    let asked = "MATCH (d:Desk) CALL db.index.fulltext.queryRelationships('notes', d.asks) YIELD relationship RETURN count(relationship)";
    let e = as_(&g, &["asks"], asked).expect_err("a question computed from an encrypted property").to_string();
    assert!(e.contains("ranks what it answers by a score computed from its `queryString`"), "{e}");
    assert_eq!(ok(&g, &["asks"], LATE), [[Value::Int(3)]], "the control: a question from nowhere");
}
