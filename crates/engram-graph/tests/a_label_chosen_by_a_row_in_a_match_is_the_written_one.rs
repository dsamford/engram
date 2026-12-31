#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A label or a type a ROW gives in a MATCH, `UNWIND $kinds AS k MATCH (n:$(k))`, finds for each row what the same
//! MATCH finds with that row's name written: its rows, what a session may see of them, and what a commit is held to.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, index_hints, parse_any, parse_statement};
use engram_graph::explain::describe;
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, last_statement_peak};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphTxn, RunError, Visibility, WriteScope,
    run_query, run_stmt, with_access, with_cancel, with_write_scope,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

type Params = BTreeMap<String, Value>;
type Rows = Vec<Vec<Value>>;

fn text(s: &str) -> Value {
    Value::Str(s.into())
}

fn with(g: &Graph, q: &str, p: Params) -> Result<Rows, String> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, p).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

fn run(g: &Graph, q: &str) -> Result<Rows, String> {
    with(g, q, Params::new())
}

fn ok(g: &Graph, q: &str) -> Rows {
    run(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"))
}

/// Rows in no order, to compare.
fn bag(rows: Rows) -> Vec<String> {
    let mut all: Vec<String> = rows.into_iter().map(|r| format!("{r:?}")).collect();
    all.sort();
    all
}

fn lamps() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(
        &g,
        "CREATE (a:Lamp:Red {k: 1, kind: 'Desk'})-[:NEAR {w: 1}]->(b:Lamp {k: 2, kind: 'Lamp'})-[:OVER {w: 2}]->\
         (:Desk {k: 3, kind: 'Nothing'}), (:Chair:Red {k: 4, kind: 'Red'})",
    );
    g
}

#[test]
fn each_row_finds_what_its_written_name_finds() {
    let g = lamps();
    for (chosen, want) in [
        ("UNWIND ['Lamp', 'Desk', 'Nothing', 'Lamp'] AS l MATCH (n:$(l)) RETURN l, n.k AS k", "UNWIND [['Lamp', 1], ['Lamp', 2], ['Desk', 3], ['Lamp', 1], ['Lamp', 2]] AS r RETURN r[0] AS l, r[1] AS k"),
        ("WITH ['Lamp', 'Red'] AS l MATCH (n:$(l)) RETURN n.k AS k", "RETURN 1 AS k"),
        ("WITH ['Lamp', 'Red'] AS l MATCH (n:$all(l)) RETURN n.k AS k", "RETURN 1 AS k"),
        ("UNWIND [['Desk', 'Red'], [], ['Desk']] AS l MATCH (n:$any(l)) RETURN n.k AS k", "UNWIND [1, 3, 4, 3] AS k RETURN k"),
        ("WITH [] AS l MATCH (n:$(l)) RETURN n.k AS k", "MATCH (n) RETURN n.k AS k"),
        ("UNWIND ['Lamp', 'Red'] AS l MATCH (n:$(l) {k: 1}) WHERE n.k < 5 RETURN l, n.k AS k", "UNWIND ['Lamp', 'Red'] AS l RETURN l, 1 AS k"),
        ("UNWIND ['NEAR', 'OVER', 'NONE'] AS t MATCH (a)-[r:$(t)]->(b) RETURN t, r.w AS w, a.k AS a, b.k AS b", "UNWIND [['NEAR', 1, 1, 2], ['OVER', 2, 2, 3]] AS r RETURN r[0] AS t, r[1] AS w, r[2] AS a, r[3] AS b"),
        ("WITH ['NEAR', 'OVER'] AS t MATCH (a)-[:$any(t)]->(b) RETURN b.k AS k", "UNWIND [2, 3] AS k RETURN k"),
        ("WITH ['NEAR', 'OVER'] AS t MATCH (a)-[:$(t)]->(b) RETURN b.k AS k", "UNWIND [] AS k RETURN k"),
        ("UNWIND ['Desk', 'Nothing'] AS l OPTIONAL MATCH (n:$(l)) RETURN l, n.k AS k", "UNWIND [['Desk', 3], ['Nothing', null]] AS r RETURN r[0] AS l, r[1] AS k"),
        // From what an earlier MATCH found, and on from there.
        ("MATCH (m) MATCH (n:$(m.kind)) RETURN m.k AS m, n.k AS n", "UNWIND [[1, 3], [2, 1], [2, 2], [4, 1], [4, 4]] AS r RETURN r[0] AS m, r[1] AS n"),
        ("MATCH (a:Lamp) MATCH (a)-[:NEAR]->(b:$(a.kind)) RETURN b.k AS k", "UNWIND [] AS k RETURN k"),
        ("UNWIND ['Lamp'] AS l MATCH (a:$(l) {k: 1}) MATCH (a)-->(b:$(l)) RETURN a.k AS a, b.k AS b", "RETURN 1 AS a, 2 AS b"),
        ("UNWIND ['Lamp', 'Desk'] AS l MATCH (n:$(l)) WITH l, count(n) AS c WHERE c > 1 RETURN l, c", "RETURN 'Lamp' AS l, 2 AS c"),
        ("UNWIND ['Lamp', 'Desk'] AS l MATCH (n:$(l)) RETURN n.k AS k ORDER BY k DESC LIMIT 1", "RETURN 3 AS k"),
        ("UNWIND ['Lamp', 'Desk'] AS l CALL (l) { MATCH (n:$(l)) RETURN count(n) AS c } RETURN l, c", "UNWIND [['Lamp', 2], ['Desk', 1]] AS r RETURN r[0] AS l, r[1] AS c"),
        ("WITH 'Desk' AS l MATCH p = (:Lamp {k: 1})-[*1..3]->(:$(l)) RETURN length(p) AS n", "RETURN 2 AS n"),
        ("UNWIND ['Lamp'] AS l MATCH (n:$(l) {k: 2}) RETURN *", "MATCH (n:Lamp {k: 2}) RETURN 'Lamp' AS l, n"),
        // A MATCH that names nothing is still a row for each thing it finds.
        ("UNWIND ['Lamp', 'Nothing', 'Desk'] AS l MATCH (:$(l)) RETURN count(*) AS c", "RETURN 3 AS c"),
        ("MATCH (:$(CASE WHEN rand() < 2 THEN 'Lamp' ELSE 'Desk' END)) RETURN count(*) AS c", "RETURN 2 AS c"),
        // And an OPTIONAL one that finds nothing goes on once.
        ("UNWIND ['Nothing', 'Lamp'] AS l OPTIONAL MATCH (:$(l)) RETURN l, count(*) AS c", "UNWIND [['Nothing', 1], ['Lamp', 2]] AS r RETURN r[0] AS l, r[1] AS c"),
        ("OPTIONAL MATCH (:$(CASE WHEN rand() < 2 THEN 'Nothing' ELSE 'Desk' END)) RETURN count(*) AS c", "RETURN 1 AS c"),
        // Two that ask for one of several, neither named: two nodes, not one.
        ("WITH ['Desk', 'Red'] AS l MATCH (:$any(l)) MATCH (:$any(l)) RETURN count(*) AS c", "RETURN 9 AS c"),
        ("MATCH (:$any(['Desk', 'Red'])) MATCH (:$any(['Desk', 'Red'])) RETURN count(*) AS c", "RETURN 9 AS c"),
    ] {
        assert_eq!(run(&g, chosen).map(bag), Ok(bag(ok(&g, want))), "`{chosen}`");
    }
    // It sees what the statement wrote before it, and what it finds is written to and deleted.
    ok(&g, "CREATE (:Fresh {k: 7}) WITH 'Fresh' AS l MATCH (n:$(l)) SET n.k = 8");
    assert_eq!(ok(&g, "MATCH (n:Fresh) RETURN n.k AS k"), [[Value::Int(8)]]);
    ok(&g, "UNWIND ['Fresh', 'Chair'] AS l MATCH (n:$(l)) DETACH DELETE n");
    assert_eq!(ok(&g, "MATCH (n) RETURN count(n) AS n"), [[Value::Int(3)]]);
}

#[test]
fn what_gives_no_name_is_refused() {
    let g = lamps();
    for (q, says) in [
        ("UNWIND [null] AS l MATCH (n:$(l)) RETURN n", "must not be null"),
        ("UNWIND [''] AS l MATCH (n:$(l)) RETURN n", "must not be the empty string"),
        ("UNWIND [7] AS l MATCH (n:$(l)) RETURN n", "must be a string"),
        ("WITH [] AS t MATCH ()-[r:$(t)]->() RETURN r", "exactly one name"),
        // From a name the same MATCH binds: it is not there yet.
        ("MATCH (a:Lamp)-->(b:$(a.kind)) RETURN b", "a"),
    ] {
        let said = run(&g, q).expect_err(q);
        assert!(said.contains(says), "`{q}`: {said}");
    }
    // A hint for a label its pattern does not write names none of the pattern's: a server refuses it by name.
    let hints = index_hints("UNWIND ['Lamp'] AS l MATCH (n:$(l)) USING INDEX n:Lamp(k) WHERE n.k = 1 RETURN n");
    assert!(hints.len() == 1 && !hints[0].on_pattern, "{hints:?}");
}

/// Small graphs by a seed, each statement for a list of names against the same one written for each of them.
#[test]
fn over_random_graphs_it_is_the_written_one() {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut draw = |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % n
    };
    let (labels, types) = (["A", "B", "C", "None"], ["R", "S", "Never"]);
    for round in 0..24 {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        for k in 0..12 {
            let held: String = labels[..3].iter().filter(|_| draw(2) == 0).map(|l| format!(":{l}")).collect();
            ok(&g, &format!("CREATE (n{held} {{k: {k}, v: {}}})", draw(4)));
        }
        for _ in 0..16 {
            let (a, b, t) = (draw(12), draw(12), types[draw(2) as usize]);
            ok(&g, &format!("MATCH (a {{k: {a}}}), (b {{k: {b}}}) CREATE (a)-[:{t} {{w: {}}}]->(b)", draw(3)));
        }
        if round % 2 == 0 {
            ok(&g, "CREATE INDEX a_v FOR (n:A) ON (n.v)");
            ok(&g, "CREATE INDEX b_v FOR (n:B) ON (n.v)");
        }
        for (q, names) in [
            ("MATCH (n:$(x)) RETURN x, n.k AS k", &labels[..]),
            ("MATCH (n:$(x) {v: 1}) RETURN x, n.k AS k", &labels[..]),
            ("MATCH (n:$(x)) WHERE n.v > 1 RETURN x, n.k AS k", &labels[..]),
            ("MATCH (n:$(x)) WHERE n.v = 2 AND (n)-->(:B) RETURN x, n.k AS k", &labels[..]),
            ("OPTIONAL MATCH (n:$(x) {v: 3}) RETURN x, n.k AS k", &labels[..]),
            ("MATCH (n:$(x))-[r]->(m) RETURN x, n.k AS k, r.w AS w, m.k AS m", &labels[..]),
            ("MATCH (m:A)-[r]->(n:$(x)) RETURN x, n.k AS k, r.w AS w, m.k AS m", &labels[..]),
            ("MATCH (n:$(x)) MATCH (n)-->(m:$(x)) RETURN x, n.k AS k, m.k AS m", &labels[..]),
            ("MATCH (n:$(x)) RETURN x, count(n) AS k, collect(n.v) = [] AS none", &labels[..]),
            ("MATCH (:$(x))-->() RETURN x, count(*) AS k", &labels[..]),
            ("MATCH (a)-[r:$(x)]->(b) RETURN x, a.k AS k, r.w AS w, b.k AS b", &types[..]),
            ("MATCH (a:A)-[:$(x)*1..2]->(b) RETURN x, a.k AS k, b.k AS b", &types[..]),
            ("MATCH (a {k: 1}) OPTIONAL MATCH (a)<-[r:$(x)]-(b:B) RETURN x, r.w AS w, b.k AS b", &types[..]),
        ] {
            let list = names.iter().map(|n| format!("'{n}'")).collect::<Vec<_>>().join(", ");
            let by_row = bag(ok(&g, &format!("UNWIND [{list}] AS x {q}")));
            let written = names.iter().flat_map(|n| ok(&g, &format!("WITH '{n}' AS x {}", q.replace("$(x)", n)))).collect();
            assert_eq!(by_row, bag(written), "round {round}: `{q}`");
        }
    }
}

// ─── What a session may ────────────────────────────────────────────────────

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|x| x.to_string()).collect()
}

/// A SESSION THAT SEES SOME LABELS OR TYPES IS REFUSED BEFORE ANYTHING RUNS, in the same words whatever is there: no
/// name is told from one that is not there by trying it.
#[test]
fn a_restricted_session_learns_nothing_by_trying_names() {
    let (full, bare) = (lamps(), Graph::new(Store::new(), Realm(1), Namespace(1)));
    ok(&bare, "CREATE (:Chair)");
    let scope = |labels: Visibility, types: Visibility| {
        Some(Arc::new(AccessScope { labels, types, denied_props: BTreeSet::new() }))
    };
    let hides = |x: &str| Visibility { only: None, hidden: set(&[x]) };
    let only = |x: &str| Visibility { only: Some(set(&[x])), hidden: BTreeSet::new() };
    for sees in [
        scope(hides("Desk"), Visibility::all()),
        scope(only("Chair"), Visibility::all()),
        scope(Visibility::all(), hides("OVER")),
        scope(Visibility::all(), only("NEAR")),
    ] {
        for q in ["UNWIND [$l] AS l MATCH (n:$(l)) RETURN n.k AS k", "UNWIND [$l] AS l OPTIONAL MATCH ()-[r:$(l)]->() RETURN count(r) AS k", "UNWIND [] AS l MATCH (n:$(l)) RETURN n"] {
            let mut said = BTreeSet::new();
            for g in [&full, &bare] {
                for name in ["Desk", "OVER", "Chair", "Nowhere"] {
                    let p = Params::from([("l".to_string(), text(name))]);
                    with(g, q, p.clone()).unwrap_or_else(|e| panic!("this shows nothing, refused to who sees everything: `{q}`, {name}: {e:?}"));
                    said.insert(with_access(sees.clone(), || with(g, q, p)).expect_err(q));
                }
            }
            assert!(said.len() == 1 && said.iter().all(|s| s.contains("Forbidden")), "`{q}`: {said:?}");
        }
    }
    // One that is denied a property alone sees every label, and never the property.
    let denied = Some(Arc::new(AccessScope { labels: Visibility::all(), types: Visibility::all(), denied_props: set(&["k"]) }));
    let seen = with_access(denied.clone(), || run(&full, "UNWIND ['Desk'] AS l MATCH (n:$(l)) RETURN n.k AS k, n.kind AS d"));
    let written = with_access(denied.clone(), || run(&full, "MATCH (n:Desk) RETURN n.k AS k, n.kind AS d"));
    assert_eq!(seen, written);
    let seen = with_access(denied.clone(), || run(&full, "UNWIND ['Desk'] AS l MATCH (n:$(l) {k: 3}) RETURN count(n) AS c"));
    let written = with_access(denied, || run(&full, "MATCH (n:Desk {k: 3}) RETURN count(n) AS c"));
    assert_eq!(seen.is_ok(), written.is_ok(), "{seen:?} and written {written:?}");
    if written.is_ok() {
        assert_eq!(seen, written);
    }
}

/// The right to delete is asked of what the node IS, however it was found.
#[test]
fn a_node_found_by_a_rows_label_is_deleted_only_with_the_right_to_it() {
    let g = lamps();
    let scope = Some(Arc::new(WriteScope {
        labels: Visibility { only: None, hidden: set(&["Desk"]) },
        types: Visibility::all(),
        denied_props: BTreeSet::new(),
        may_delete: true,
    }));
    for q in ["UNWIND ['Desk'] AS l MATCH (n:$(l)) DETACH DELETE n", "MATCH (n:Desk) DETACH DELETE n"] {
        with_write_scope(scope.clone(), || run(&g, q)).expect_err(q);
        assert_eq!(ok(&g, "MATCH (n:Desk) RETURN count(n) AS n"), [[Value::Int(1)]], "`{q}`");
    }
    with_write_scope(scope, || run(&g, "UNWIND ['Chair'] AS l MATCH (n:$(l)) DELETE n")).expect("a chair");
}

/// AN EQUALITY ON AN ENCRYPTED PROPERTY finds what it finds beside a written label, for who may search by it, and is
/// refused as there to who may not: it never finds nothing without a word.
#[test]
fn an_encrypted_property_is_searched_beside_a_rows_label() {
    let rng = Arc::new(SystemKeyRng::new());
    let store = Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut catalogue = ColumnCatalog::default();
    let code = ColumnDef { mode: Mode::Searchable, keys: vec![key], audit_reads: false, state: ColumnPhase::Active };
    catalogue.columns.insert("code".to_string(), code);
    g.set_columns(catalogue).expect("columns");
    let may = |on: &[&str]| ColumnGrants {
        decrypt: on.iter().map(|s| s.to_string()).collect(),
        search: on.iter().map(|s| s.to_string()).collect(),
    };
    let held = |gr: &ColumnGrants, q: &str| {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        g.with_columns(gr, || run_query(&g, &stmt, Params::new())).expect("keys").0.map(|r| r.rows).map_err(|e| format!("{e:?}"))
    };
    held(&may(&[]), "CREATE (:Card {k: 1, code: 'gold'}), (:Card {k: 2, code: 'tin'})").expect("seed");
    for tail in ["{code: 'gold'}) RETURN n.k AS k", ") WHERE n.code = 'gold' RETURN n.k AS k", ") RETURN n.code AS k ORDER BY n.k"] {
        let (chosen, written) = (format!("UNWIND ['Card'] AS l MATCH (n:$(l) {tail}"), format!("MATCH (n:Card {tail}"));
        let all = held(&may(&["code"]), &written);
        assert!(all.as_ref().is_ok_and(|r| !r.is_empty()), "`{written}`: {all:?}");
        assert_eq!(held(&may(&["code"]), &chosen), all, "`{chosen}`");
        assert_eq!(held(&may(&[]), &chosen).is_err(), held(&may(&[]), &written).is_err(), "`{chosen}` without the right");
    }
}

// ─── What a commit is held to ──────────────────────────────────────────────

fn run_in(g: &Graph, txn: GraphTxn, q: &str) -> GraphTxn {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
    let (txn, r) = g.with_txn(txn, || run_query(g, &stmt, Params::new()));
    r.unwrap_or_else(|e| panic!("run {q}: {e:?}"));
    txn
}

/// Whether one that ran `look` commits after another has committed `make`.
fn commits_after(look: &str, make: &str) -> bool {
    let store = Store::new();
    let graph_on = || {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        g.set_precision_locking(true);
        g
    };
    let (one, other) = (graph_on(), graph_on());
    let txn = run_in(&one, one.open_txn(), "CREATE (:Hub), (:Known {k: 2})-[:KNOWN]->(:Known {k: 3})");
    one.commit_owned(txn).expect("seed");
    let mine = run_in(&one, one.open_txn(), look);
    let theirs = run_in(&other, other.open_txn(), make);
    other.commit_owned(theirs).expect("the first to commit");
    one.commit_owned(mine).is_ok()
}

/// A LOOK THAT FOUND NOTHING is held as the written one is: for a label in use, and for one nobody has used.
#[test]
fn a_look_by_a_rows_name_is_held_as_a_written_one() {
    for name in ["Known", "Fresh"] {
        for (find, make) in [
            ("(n:{} {k: 1})", format!("CREATE (:{name} {{k: 1}})")),
            ("(n:{})", format!("CREATE (:{name} {{k: 9}})")),
            ("(n:{} {k: 3 - 2})", format!("CREATE (:{name} {{k: 1}})")),
            ("(n:Hub)-[:{}]->()", format!("MATCH (h:Hub) CREATE (h)-[:{name}]->(h)")),
        ] {
            let then = "WITH count(n) AS c CREATE (:Seen {c: c})";
            let written = format!("MATCH {} {then}", find.replace("{}", name));
            let chosen = format!("UNWIND ['{name}'] AS l MATCH {} {then}", find.replace("{}", "$(l)"));
            let among = format!("UNWIND ['Other', '{name}', 'Third'] AS l MATCH {} {then}", find.replace("{}", "$(l)"));
            assert!(!commits_after(&written, &make), "this shows nothing unless the written one is refused: `{written}`");
            assert!(!commits_after(&chosen, &make), "`{chosen}` committed over `{make}`");
            assert!(!commits_after(&among, &make), "`{among}` committed over `{make}`");
        }
    }
    // Rows of one name, each with a value of its own: what any of them looked for is held. Every form is asked before
    // anything is said.
    let then = "WITH count(n) AS c CREATE (:Seen {c: c})";
    let rows = "UNWIND [7, 8, 9] AS k WITH {l: 'Known', t: 'KNOWN', k: k, ks: [k, 100 + k]} AS r";
    let node = "CREATE (:Known {k: #})";
    let mut wrong = Vec::new();
    for (find, make) in [
        ("(n:NAME {k: r.k})", node),
        ("(n:NAME {k: r.k + 0})", node),
        ("(n:NAME) WHERE n.k = r.k", node),
        ("(n:NAME) WHERE n.k = r.k + 0 AND n.z IS NULL", node),
        ("(n:NAME) WHERE n.k IN [r.k, 0 - r.k]", node),
        ("(n:NAME) WHERE n.k IN r.ks", node),
        ("(n:NAME {k: r.k}) WHERE n.z IS NULL", node),
        // One value for every row, and one that is found: 2 is there, and another is made.
        ("(n:NAME) WHERE n.k IN [7, 8, 9]", node),
        ("(n:NAME) WHERE n.k = 2", "CREATE (:Known {k: 2})"),
        ("(n:NAME) WHERE n.k = r.k - 5", "CREATE (:Known {k: # - 5})"),
        // A relationship whose type the row gives: its start's WHERE, and its own.
        ("(n:Hub)-[:TYPE]->() WHERE n.k = r.k", "CREATE (:Hub {k: #})-[:KNOWN]->(:Far)"),
        ("(n:Hub)-[e:TYPE]->() WHERE e.k = r.k", "MATCH (h:Hub) CREATE (h)-[:KNOWN {k: #}]->(h)"),
        ("(n:Hub)-[:TYPE {k: r.k}]->()", "MATCH (h:Hub) CREATE (h)-[:KNOWN {k: #}]->(h)"),
    ] {
        for k in ["7", "8", "9"] {
            let make = make.replace('#', k);
            for clause in ["MATCH", "OPTIONAL MATCH"] {
                let written = format!("{rows} {clause} {} {then}", find.replace("NAME", "Known").replace("TYPE", "KNOWN"));
                let chosen = format!("{rows} {clause} {} {then}", find.replace("NAME", "$(r.l)").replace("TYPE", "$(r.t)"));
                if commits_after(&written, &make) {
                    wrong.push(format!("shows nothing, the written one commits over `{make}`: `{written}`"));
                }
                if commits_after(&chosen, &make) {
                    wrong.push(format!("committed over `{make}`: `{chosen}`"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // A value that is drawn is another for every node: none is worked out ahead of them and held.
    for k in [0, 1, 2] {
        let (find, make) = ("WHERE n.k = toInteger(rand() * 3)", format!("CREATE (:Known {{k: {k}}})"));
        for name in ["Known", "$(r.l)"] {
            let q = format!("{rows} MATCH (n:{name}) {find} {then}");
            assert!(commits_after(&q, &make), "a drawn value was held: `{q}` over `{make}`");
        }
    }
    // Names that change and change back: the first is held still, and so is the one between.
    let back = format!("UNWIND ['Known', 'Fresh', 'Known'] AS l MATCH (n:$(l) {{k: 1}}) {then}");
    for name in ["Known", "Fresh"] {
        let make = format!("CREATE (:{name} {{k: 1}})");
        assert!(!commits_after(&back, &make), "`{back}` committed over `{make}`");
    }
    let chosen = "UNWIND ['Known'] AS l MATCH (n:$(l) {k: 1}) WITH count(n) AS c CREATE (:Seen {c: c})";
    assert!(commits_after(chosen, "CREATE (:Elsewhere {k: 1})"), "a node of another label is no matter of it");
}

// ─── What it costs, and what is told ───────────────────────────────────────

/// TEN THOUSAND NAMES LEAVE THE STATEMENT'S MEMORY WHERE TEN DO, and store none.
#[test]
fn many_names_are_held_one_at_a_time() {
    let was = (MEMORY_MAX_MB.swap(1000, Relaxed), STATEMENT_POOL.swap(1 << 30, Relaxed));
    let g = lamps();
    let peak = |names: u32| {
        let q = format!("UNWIND range(1, 10000) AS i WITH 'Name' + toString(10000 + i % {names}) AS l OPTIONAL MATCH (n:$(l) {{k: 1}}) RETURN count(n) AS c");
        assert_eq!(ok(&g, &q), [[Value::Int(0)]]);
        last_statement_peak()
    };
    let (few, many) = (peak(10), peak(10_000));
    MEMORY_MAX_MB.store(was.0, Relaxed);
    STATEMENT_POOL.store(was.1, Relaxed);
    assert!(few > 0, "nothing was metered");
    assert!(many <= few + few / 4 + 65_536, "ten names took {few} bytes, and ten thousand {many}");
    assert_eq!(ok(&g, "CALL db.labels() YIELD label RETURN count(label) AS n"), [[Value::Int(4)]]);
}

#[test]
fn a_stop_is_heard_between_two_rows() {
    let g = lamps();
    let stop = Arc::new(AtomicBool::new(false));
    let stmt = parse_statement("UNWIND range(1, 5000000) AS i MATCH (n:$('A' + toString(i % 3))) RETURN count(n) AS c").expect("parses");
    std::thread::scope(|s| {
        let flag = Arc::clone(&stop);
        s.spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            flag.store(true, Relaxed);
        });
        let began = std::time::Instant::now();
        let said = with_cancel(Some(Arc::clone(&stop)), || run_query(&g, &stmt, Params::new()));
        assert!(matches!(said, Err(RunError::Cancelled | RunError::Graph(engram_graph::GraphError::Cancelled))), "{:?}", said.map(|r| r.rows));
        assert!(began.elapsed() < std::time::Duration::from_secs(10), "{:?}", began.elapsed());
    });
}

#[test]
fn a_plan_shows_the_name_as_it_was_written() {
    let g = lamps();
    let stmt = parse_any("UNWIND ['Lamp'] AS l MATCH (n:$(l))-->(:$any([l])) RETURN n").expect("parses");
    let told = format!("{:?}", describe(&g, &stmt, &Params::new()).expect("a plan"));
    assert!(told.contains("$(l)") && told.contains("$any("), "{told}");
    assert!(!told.contains(":Lamp") && !told.contains("\\0"), "{told}");
}
