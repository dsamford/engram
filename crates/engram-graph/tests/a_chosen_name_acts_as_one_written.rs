#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A label, a type or a property name chosen at run time does what the same
//! name written does: in what is found and made, in what a session may, in
//! what is encrypted, under a constraint and at a commit. And a name is one
//! name, whatever it holds.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::explain::{PlanOperator, describe};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphTxn, RunError, Visibility, WriteScope,
    run_query, run_stmt, with_access, with_cancel, with_write_scope,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

type Params = BTreeMap<String, Value>;

fn text(s: &str) -> Value {
    Value::Str(s.into())
}

fn list(items: &[&str]) -> Value {
    Value::List(items.iter().map(|s| text(s)).collect::<Vec<_>>().into())
}

fn params(entries: &[(&str, Value)]) -> Params {
    entries.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn with(g: &Graph, q: &str, p: Params) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, p).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    with(g, q, Params::new())
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"))
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(
        &g,
        "CREATE (a:Lamp:Red {k: 1})-[:NEAR {w: 1}]->(b:Lamp {k: 2})-[:OVER {w: 2}]->(:Desk {k: 3}), (:Chair:Red {k: 4})",
    );
    g
}

/// Every node with its labels and properties, and every relationship.
fn all(g: &Graph) -> (Vec<Vec<Value>>, Vec<Vec<Value>>) {
    (
        ok(g, "MATCH (n) UNWIND labels(n) + [''] AS l WITH n, l ORDER BY l WITH n, collect(l) AS ls RETURN ls, properties(n) AS p ORDER BY reduce(s = '', l IN ls | s + l + ' '), n.k"),
        ok(g, "MATCH (a)-[r]->(b) RETURN type(r) AS t, properties(r) AS p, a.k AS a, b.k AS b ORDER BY t, a, b"),
    )
}

#[test]
fn a_match_finds_what_the_written_one_finds() {
    let g = graph();
    for (chosen, p, written) in [
        ("MATCH (n:$($l)) RETURN n.k AS k ORDER BY k", text("Lamp"), "MATCH (n:Lamp) RETURN n.k AS k ORDER BY k"),
        ("MATCH (n:$($l)) RETURN n.k AS k ORDER BY k", list(&["Lamp", "Red"]), "MATCH (n:Lamp:Red) RETURN n.k AS k ORDER BY k"),
        ("MATCH (n:$any($l)) RETURN n.k AS k ORDER BY k", list(&["Desk", "Red"]), "MATCH (n:Desk|Red) RETURN n.k AS k ORDER BY k"),
        ("MATCH (:$any($l)) RETURN count(*) AS k", list(&["Desk", "Red"]), "MATCH (:Desk|Red) RETURN count(*) AS k"),
        ("MATCH (n:$any($l)) RETURN n.k AS k", list(&[]), "UNWIND [] AS k RETURN k"),
        // An empty list asks for no label: every node, as Neo4j has it.
        ("MATCH (n:$($l)) RETURN n.k AS k ORDER BY k", list(&[]), "MATCH (n) RETURN n.k AS k ORDER BY k"),
        ("MATCH (n:$($l)) RETURN count(n) AS k", text("Lamp"), "MATCH (n:Lamp) RETURN count(n) AS k"),
        ("MATCH (n:$($l) {k: 1}) RETURN n.k AS k", text("Lamp"), "MATCH (n:Lamp {k: 1}) RETURN n.k AS k"),
        ("MATCH (n:$($l)) RETURN n.k AS k", text("Nothing"), "MATCH (n:Nothing) RETURN n.k AS k"),
        ("MATCH (a)-[r:$($l)]->(b) RETURN a.k AS k, b.k AS j", text("NEAR"), "MATCH (a)-[r:NEAR]->(b) RETURN a.k AS k, b.k AS j"),
        ("MATCH (a)-[r:$($l)]->(b) RETURN a.k AS k", list(&["NEAR", "OVER"]), "UNWIND [] AS k RETURN k"),
        ("MATCH (a)-[r:$any($l)]->(b) RETURN a.k AS k ORDER BY k", list(&["NEAR", "OVER"]), "MATCH (a)-[r:NEAR|OVER]->(b) RETURN a.k AS k ORDER BY k"),
        ("MATCH (a {k: 1})-[:$any($l)]->{1,2}(b) RETURN b.k AS k ORDER BY k", list(&["NEAR", "OVER"]), "MATCH (a {k: 1})-[:NEAR|OVER]->{1,2}(b) RETURN b.k AS k ORDER BY k"),
        ("MATCH (d:Desk) OPTIONAL MATCH (n:$($l)) RETURN d.k AS d, n.k AS k", text("Nothing"), "MATCH (d:Desk) RETURN d.k AS d, null AS k"),
        ("CALL { MATCH (n:$($l)) RETURN n.k AS k UNION MATCH (n:Desk) RETURN n.k AS k } RETURN k ORDER BY k", text("Chair"), "UNWIND [3, 4] AS k RETURN k"),
        ("MATCH p = shortestPath((a:Lamp {k: 1})-[:$any($l)*1..4]->(b:Desk)) RETURN length(p) AS k", list(&["NEAR", "OVER"]), "RETURN 2 AS k"),
    ] {
        assert_eq!(with(&g, chosen, params(&[("l", p.clone())])), Ok(ok(&g, written)), "`{chosen}` with {p:?}");
    }
}

/// ONE TEXT, ANOTHER NAME: each run answers for its own, whatever is
/// remembered of the text.
#[test]
fn one_text_answers_for_each_name() {
    let g = graph();
    let q = "MATCH (n:$($l)) WITH n RETURN n.k AS k, COUNT { (n)-->() } AS c, [(n)-->(m) | m.k] AS ms ORDER BY k";
    for _ in 0..4 {
        for l in ["Lamp", "Desk", "Red", "Chair", "Nothing"] {
            let written = q.replace("$($l)", l);
            assert_eq!(with(&g, q, params(&[("l", text(l))])), Ok(ok(&g, &written)), "{l}");
        }
    }
}

/// What a chosen name makes, changes and takes away, from a parameter and from
/// a row, is what the written one does.
#[test]
fn a_write_does_what_the_written_one_does() {
    for (chosen, written) in [
        ("UNWIND $rows AS r CREATE (:$(r.l) {k: r.k})", "CREATE (:Vase {k: 10}), (:Bowl:Red {k: 11}), ({k: 12})"),
        ("UNWIND $rows AS r MATCH (d:Desk) CREATE (d)-[:$(r.t) {w: r.k}]->(:New {k: r.k})", "MATCH (d:Desk) CREATE (d)-[:NEAR {w: 10}]->(:New {k: 10}), (d)-[:UNDER {w: 11}]->(:New {k: 11}), (d)-[:UNDER {w: 12}]->(:New {k: 12})"),
        ("UNWIND $rows AS r MERGE (n:$(r.l) {k: r.k}) SET n.seen = true", "CREATE (:Vase {k: 10, seen: true}), (:Bowl:Red {k: 11, seen: true}), ({k: 12, seen: true})"),
        ("UNWIND $rows + $rows AS r MERGE (n:$(r.l) {k: r.k}) ON MATCH SET n[r.p] = r.k", "CREATE (:Vase {k: 10, a: 10}), (:Bowl:Red {k: 11, b: 11}), ({k: 12, b: 12})"),
        ("UNWIND $rows AS r MATCH (d:Desk) MERGE (d)-[:$(r.t)]->(x:New {k: 1})", "MATCH (d:Desk) CREATE (d)-[:NEAR]->(:New {k: 1}), (d)-[:UNDER]->(:New {k: 1})"),
        ("UNWIND $rows AS r MATCH (d:Desk) SET d[r.p] = r.k, d:$(r.l)", "MATCH (d:Desk) SET d.a = 10, d.b = 12, d:Vase:Bowl:Red"),
        ("UNWIND [{l: 'Red', p: 'k'}] AS r MATCH (n:Lamp:Red) REMOVE n:$(r.l), n[r.p]", "MATCH (n:Lamp:Red) REMOVE n:Red, n.k"),
        ("MATCH (n:$($l)) SET n[$p] = 5", "MATCH (n:Lamp) SET n.a = 5"),
        ("MATCH (n:$($l)) DETACH DELETE n", "MATCH (n:Lamp) DETACH DELETE n"),
        ("FOREACH (r IN $rows | CREATE (:$(r.l) {k: r.k}))", "CREATE (:Vase {k: 10}), (:Bowl:Red {k: 11}), ({k: 12})"),
        ("FOREACH (r IN $rows | MERGE (n:$($l) {k: r.k}) SET n[r.p] = 1)", "CREATE (:Lamp {k: 10, a: 1}), (:Lamp {k: 11, b: 1}), (:Lamp {k: 12, b: 1})"),
        ("UNWIND $rows AS r CALL (r) { CREATE (n:$(r.l) {k: r.k}) RETURN n } SET n.x = 1", "CREATE (:Vase {k: 10, x: 1}), (:Bowl:Red {k: 11, x: 1}), ({k: 12, x: 1})"),
        // A later row reads what an earlier one wrote.
        ("MATCH (d:Desk) UNWIND $rows AS r SET d[r.p] = coalesce(d.a, 0) + 1", "MATCH (d:Desk) SET d.a = 1, d.b = 2"),
    ] {
        let row = |l: Value, t: &str, p: &str, k: i64| Value::Map(params(&[("l", l), ("t", text(t)), ("p", text(p)), ("k", Value::Int(k))]));
        let rows = Value::List(vec![row(text("Vase"), "NEAR", "a", 10), row(list(&["Bowl", "Red"]), "UNDER", "b", 11), row(list(&[]), "UNDER", "b", 12)].into());
        let p = params(&[("rows", rows), ("l", text("Lamp")), ("p", text("a"))]);
        let (by_name, by_hand) = (graph(), graph());
        with(&by_name, chosen, p).unwrap_or_else(|e| panic!("`{chosen}`: {e}"));
        ok(&by_hand, written);
        assert_eq!(all(&by_name), all(&by_hand), "`{chosen}`");
    }
}

/// What the clause leaves is there for the clauses after it, under its names.
#[test]
fn the_clauses_after_it_have_what_it_bound() {
    let g = graph();
    let q = "UNWIND [{l: 'Vase', k: 20}, {l: 'Bowl', k: 21}] AS r CREATE (n:$(r.l) {k: r.k})-[t:OF]->(m:Pane) SET n.x = r.k \
             RETURN r.k AS k, labels(n) AS l, n.x AS x, type(t) AS t, labels(m) AS m ORDER BY k";
    let want = "UNWIND [[20, ['Vase']], [21, ['Bowl']]] AS r RETURN r[0] AS k, r[1] AS l, r[0] AS x, 'OF' AS t, ['Pane'] AS m";
    assert_eq!(run(&g, q), Ok(ok(&g, want)));
    assert_eq!(run(&g, "MATCH (d:Desk) SET d['colour'] = 'oak' RETURN d.colour AS c"), Ok(vec![vec![text("oak")]]));
    // No row, no write, and the columns are there.
    assert_eq!(run(&g, "UNWIND [] AS r CREATE (n:$(r.l)) RETURN count(n) AS c"), Ok(vec![vec![Value::Int(0)]]));
    assert_eq!(run(&g, "UNWIND [] AS r CREATE (n:$(r.l)) RETURN n"), Ok(vec![]));
}

/// What a LATER row wrote is in what an EARLIER row goes on with: the clauses after it see the whole clause's writes in
/// every row, as after the written one. Of a property set and taken away, of a label, and of a relationship.
#[test]
fn every_row_goes_on_with_what_a_later_row_wrote() {
    let after = |q: &str| {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        ok(&g, "CREATE (:P {x: 0, y: 0})-[:R {x: 0}]->(:Q)");
        ok(&g, q)
    };
    let int = |i: i64| vec![Value::Int(i)];
    for (by_name, by_hand) in [
        (
            "MATCH (a:P) UNWIND [1, 2, 3] AS i WITH a, i, 'x' AS k SET a[k] = i RETURN a.x AS x",
            "MATCH (a:P) UNWIND [1, 2, 3] AS i WITH a, i, 'x' AS k SET a.x = i RETURN a.x AS x",
        ),
        (
            "MATCH (:P)-[r:R]->(:Q) UNWIND [1, 2, 3] AS i WITH r, i, 'x' AS k SET r[k] = i RETURN r.x AS x",
            "MATCH (:P)-[r:R]->(:Q) UNWIND [1, 2, 3] AS i WITH r, i, 'x' AS k SET r.x = i RETURN r.x AS x",
        ),
    ] {
        assert_eq!(after(by_hand), [int(3), int(3), int(3)], "this shows nothing unless every row of the written clause says three: `{by_hand}`");
        assert_eq!(after(by_name), after(by_hand), "a later row's write is missing from an earlier row: `{by_name}`");
    }
    // Each row its own name, which no one written clause does: every row has them all.
    for (q, want) in [
        ("MATCH (a:P) UNWIND ['One', 'Two'] AS l SET a:$(l) RETURN size(labels(a)) AS n", 3),
        ("MATCH (a:P) UNWIND ['x', 'y'] AS k REMOVE a[k] RETURN size(keys(a)) AS n", 0),
    ] {
        assert_eq!(after(q), [int(want), int(want)], "a later row's write is missing from an earlier row: `{q}`");
    }
}

/// ONE STRANGE NAME AND NOTHING MORE.
/// What a list holds is as an earlier row left it: each of three rows counts
/// one node up by what the list, which the rows share, says of it. The rows go
/// on with the list, and it is the written clause's answer.
#[test]
fn a_list_the_rows_share_is_read_as_an_earlier_row_left_it() {
    let up = |set: &str| {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        ok(&g, "CREATE (:P {x: 0})");
        let rows = ok(
            &g,
            &format!(
                "MATCH (a:P) WITH a, collect(a) AS ns UNWIND [1, 2, 3] AS i WITH a, ns, i, 'x' AS k {set} = head(ns).x + 1 \
                 RETURN i, size(ns) AS n ORDER BY i"
            ),
        );
        (rows, ok(&g, "MATCH (a:P) RETURN a.x AS x"))
    };
    let written = up("SET a.x");
    assert_eq!(written.1, vec![vec![Value::Int(3)]], "this shows nothing unless the written clause counts to three");
    assert_eq!(up("SET a[k]"), written);
}

#[test]
fn a_name_is_never_read_as_text() {
    let strange = [
        "with space", "back`tick", "``", "A|B", ":A|B", "Lamp:Red", ") DELETE n //", "}) DETACH DELETE n //", "$x", "'", "\"", "\\", "\u{0}any0at0",
        "Lamp) RETURN n UNION MATCH (n", "ÄÖ", "🙂",
    ];
    for name in strange {
        let g = graph();
        let before = ok(&g, "MATCH (n) RETURN count(n) AS n")[0][0].clone();
        for q in ["CREATE (n:$($l) {k: 1})-[:$($l)]->(n)", "UNWIND [$l] AS l MERGE (n:$(l) {k: 1}) SET n[l] = 7"] {
            with(&g, q, params(&[("l", text(name))])).unwrap_or_else(|e| panic!("{name:?}, `{q}`: {e}"));
        }
        let got = with(&g, "MATCH (n:$($l))-[r:$($l)]->() RETURN labels(n) AS l, type(r) AS t, n[$l] AS v", params(&[("l", text(name))]));
        assert_eq!(got, Ok(vec![vec![list(&[name]), text(name), Value::Int(7)]]), "{name:?}");
        assert_eq!(ok(&g, "MATCH (n) RETURN count(n) AS n")[0][0], Value::Int(5), "{name:?}: one node more than {before:?}");
        assert_eq!(ok(&g, "MATCH (n:Lamp) RETURN count(n) AS n"), vec![vec![Value::Int(2)]], "{name:?}");
    }
}

#[test]
fn what_is_no_name_is_refused_and_nothing_is_written() {
    for (q, p, says) in [
        ("CREATE (:$($l))", Value::Null, "must not be null"),
        ("CREATE (:$($l))", text(""), "must not be the empty string"),
        ("CREATE (:$($l))", Value::Int(4711), "must be a string"),
        ("CREATE (:$($l))", Value::List(vec![text("A"), Value::Null].into()), "must not be null"),
        ("MATCH (a:Desk) CREATE (a)-[:$($l)]->(a)", list(&[]), "exactly one name"),
        ("MATCH (a:Desk) CREATE (a)-[:$($l)]->(a)", list(&["A", "B"]), "exactly one name"),
        ("MATCH (a)-[:$($l)]->(b) DELETE a", list(&[]), "exactly one name"),
        ("MATCH (a:Desk) SET a[$l] = 1", Value::Null, "must not be null"),
        ("MATCH (a:Desk) SET a[$l] = 1", list(&["x"]), "must be a string"),
        ("MATCH (n:$($l)) DETACH DELETE n", Value::Null, "must not be null"),
        // The second row's: what the first one wrote goes with it.
        ("UNWIND ['Vase', $l] AS l CREATE (:$(l))", Value::Null, "must not be null"),
        ("UNWIND ['Vase', $l] AS l MERGE (:$(l) {k: 1})", Value::Int(4711), "must be a string"),
        ("UNWIND ['a', $l] AS p MATCH (d:Desk) SET d[p] = 1", text(""), "must not be the empty string"),
    ] {
        let g = graph();
        let before = all(&g);
        let stmt = parse_statement(q).expect("parses");
        let txn = g.open_txn();
        let (txn, said) = g.with_txn(txn, || run_query(&g, &stmt, params(&[("l", p.clone())])));
        drop(txn);
        let says_it = said.map(|r| r.rows).expect_err(q).to_string();
        assert!(says_it.contains(says) && !says_it.contains("4711"), "`{q}` with {p:?}: {says_it}");
        assert_eq!(all(&g), before, "`{q}` with {p:?} left something");
    }
}

/// A name that is drawn is drawn for each row, also where it reads none.
#[test]
fn a_drawn_name_is_each_rows_own() {
    let g = graph();
    ok(&g, "UNWIND range(1, 40) AS i CREATE (:$('R' + toString(toInteger(rand() * 1000000))):Drawn)");
    let rows = ok(&g, "MATCH (n:Drawn) UNWIND labels(n) AS l RETURN count(DISTINCT l) AS n");
    let Value::Int(n) = rows[0][0] else { panic!("a count") };
    assert!(n > 20, "forty draws gave {} names", n - 1);
}

// ─── Constraints ───────────────────────────────────────────────────────────

#[test]
fn a_constraint_holds_for_a_chosen_name() {
    let fresh = || {
        let g = graph();
        ok(&g, "CREATE CONSTRAINT desk_k FOR (d:Desk) REQUIRE d.k IS UNIQUE");
        ok(&g, "CREATE CONSTRAINT vase_x FOR (v:Vase) REQUIRE v.x IS NOT NULL");
        g
    };
    for (chosen, written) in [
        ("UNWIND ['Desk'] AS l CREATE (:$(l) {k: 3})", "CREATE (:Desk {k: 3})"),
        ("UNWIND ['k'] AS p CREATE (d:Desk {k: 9}) SET d[p] = 3", "CREATE (d:Desk {k: 9}) SET d.k = 3"),
        ("UNWIND ['Desk'] AS l CREATE (d:Other {k: 3}) SET d:$(l)", "CREATE (d:Other {k: 3}) SET d:Desk"),
        ("UNWIND ['Vase'] AS l CREATE (:$(l) {k: 1})", "CREATE (:Vase {k: 1})"),
        ("UNWIND ['x'] AS p CREATE (v:Vase {x: 1}) REMOVE v[p]", "CREATE (v:Vase {x: 1}) REMOVE v.x"),
        ("UNWIND ['Vase'] AS l CREATE (v:Other) SET v:$(l)", "CREATE (v:Other) SET v:Vase"),
    ] {
        let (a, b) = (run(&fresh(), chosen), run(&fresh(), written));
        assert!(b.is_err(), "`{written}` breaks the rule");
        assert_eq!(a, b, "`{chosen}`");
    }
    // And a MERGE by a chosen label finds the one that is there.
    let g = fresh();
    ok(&g, "UNWIND ['Desk', 'Desk'] AS l MERGE (d:$(l) {k: 3})");
    assert_eq!(ok(&g, "MATCH (d:Desk) RETURN count(d) AS n"), vec![vec![Value::Int(1)]]);
}

// ─── A session's rights ────────────────────────────────────────────────────

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|x| x.to_string()).collect()
}

#[test]
fn a_hidden_name_is_as_one_that_is_not_there() {
    let g = graph();
    let sees = Some(Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: set(&["Desk"]) },
        types: Visibility { only: None, hidden: set(&["OVER"]) },
        denied_props: BTreeSet::new(),
    }));
    let seen = |q: &str, l: Value| with_access(sees.clone(), || with(&g, q, params(&[("l", l)])));
    for q in ["MATCH (n:$($l)) RETURN n.k AS k", "MATCH (n:$($l)) RETURN count(n) AS k", "MATCH (n:$any($l)) RETURN n.k AS k", "MATCH (a)-[r:$($l)]->() RETURN type(r) AS k"] {
        for hidden in ["Desk", "OVER"] {
            assert_eq!(seen(q, text(hidden)), seen(q, text("Nowhere")), "`{q}` tells {hidden} from a name that is not there");
        }
    }
    assert_eq!(seen("MATCH (n:$any($l)) RETURN n.k AS k", list(&["Desk", "Chair"])), Ok(vec![vec![Value::Int(4)]]));
    // What it makes it must be able to see: by a parameter as written, and by
    // a row not at all.
    for (q, l) in [("CREATE (:$($l))", "Desk"), ("MATCH (a:Chair) CREATE (a)-[:$($l)]->(a)", "OVER"), ("MATCH (a:Chair) SET a:$($l)", "Desk")] {
        let written = with_access(sees.clone(), || run(&g, &q.replace("$($l)", l)));
        assert!(written.is_err(), "`{q}` written with {l}");
        assert_eq!(seen(q, text(l)), written, "`{q}`");
    }
    for q in ["UNWIND [$l] AS l CREATE (:$(l))", "UNWIND [$l] AS l MATCH (a:Chair) SET a:$(l)", "UNWIND [$l] AS l MATCH (a:Chair) CREATE (a)-[:$(l)]->(a)"] {
        let says = seen(q, text("Vase")).expect_err(q);
        assert!(says.contains("Forbidden"), "`{q}`: {says}");
    }
}

#[test]
fn a_denied_property_neither_gives_a_name_nor_is_named() {
    let g = graph();
    let denied = Some(Arc::new(AccessScope { labels: Visibility::all(), types: Visibility::all(), denied_props: set(&["k"]) }));
    for (q, p) in [
        ("MATCH (d:Desk) CREATE (:$(toString(d.k)))", "x"),
        ("MATCH (d:Desk) SET d[toString(d.k)] = 1", "x"),
        ("MATCH (d:Desk) SET d[$l] = 1", "k"),
        ("MATCH (d:Desk) REMOVE d[$l]", "k"),
        ("UNWIND [$l] AS l MATCH (d:Desk) SET d[l] = 1", "k"),
        ("UNWIND [$l] AS l MATCH (d:Desk) REMOVE d[l]", "k"),
        // Refused before the row is asked: no row is there to ask.
        ("MATCH (d:Nothing) CREATE (:$(toString(d.k)))", "x"),
    ] {
        // Who is denied nothing is answered.
        with(&graph(), q, params(&[("l", text(p))])).unwrap_or_else(|e| panic!("this shows nothing: `{q}`: {e:?}"));
        let before = all(&g);
        let says = with_access(denied.clone(), || with(&g, q, params(&[("l", text(p))]))).expect_err(q);
        assert!(says.contains("Forbidden"), "`{q}`: {says}");
        assert_eq!(all(&g), before, "`{q}`");
    }
    assert!(with_access(denied, || with(&g, "MATCH (d:Desk) SET d[$l] = 1", params(&[("l", text("other"))]))).is_ok());
}

/// The right to write is asked for the name that came out, before it is stored.
#[test]
fn a_write_right_is_asked_of_the_name() {
    let hide = |xs: &[&str]| Visibility { only: None, hidden: set(xs) };
    let scope = || Some(Arc::new(WriteScope { labels: hide(&["Vault"]), types: hide(&["LEADS"]), denied_props: set(&["seal"]), may_delete: true }));
    for q in [
        "UNWIND ['Fresh', 'Vault'] AS x CREATE (:$(x))",
        "UNWIND ['Vault'] AS x MERGE (:$(x) {k: 1})",
        "UNWIND ['Vault'] AS x MATCH (d:Desk) SET d:$(x)",
        "UNWIND ['LEADS'] AS x MATCH (d:Desk) CREATE (d)-[:$(x)]->(d)",
        "UNWIND ['LEADS'] AS x MATCH (d:Desk) MERGE (d)-[:$(x)]->(d)",
        "UNWIND ['seal'] AS x MATCH (d:Desk) SET d[x] = 1",
        "UNWIND ['seal'] AS x MATCH (d:Desk) REMOVE d[x]",
        // APOC's procedures that write are these clauses.
        "CALL apoc.create.node(['Vault'], {}) YIELD node RETURN node",
        "UNWIND ['Vault'] AS x CALL apoc.merge.node([x], {k: 1}) YIELD node RETURN node",
        "MATCH (d:Desk) CALL apoc.create.addLabels(d, ['Vault']) YIELD node RETURN node",
        "MATCH (d:Desk) CALL apoc.create.relationship(d, 'LEADS', {}, d) YIELD rel RETURN rel",
        "MATCH (d:Desk) CALL apoc.merge.relationship(d, 'LEADS', {}, {}, d) YIELD rel RETURN rel",
        "CALL apoc.create.node(['Desk'], {seal: 1}) YIELD node RETURN node",
    ] {
        with(&graph(), q, Params::new()).unwrap_or_else(|e| panic!("this shows nothing, refused to who may write everything: `{q}`: {e:?}"));
        let g = graph();
        let stmt = parse_statement(q).expect("parses");
        let said = with_write_scope(scope(), || run_query(&g, &stmt, Params::new())).map(|r| r.rows);
        let says = said.expect_err(q).to_string();
        for hidden in ["Vault", "LEADS", "seal"] {
            let known = with(&g, "CALL db.labels() YIELD label AS x RETURN x UNION CALL db.relationshipTypes() YIELD relationshipType AS x RETURN x UNION CALL db.propertyKeys() YIELD propertyKey AS x RETURN x", Params::new())
                .expect("the names");
            assert!(!known.contains(&vec![text(hidden)]), "`{q}` stored {hidden} and then refused it: {says}");
        }
    }
}

// ─── Encrypted properties ──────────────────────────────────────────────────

fn sealed() -> Graph {
    sealed_in().1
}

fn sealed_in() -> (Store, Graph) {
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
    catalogue.columns.insert(
        "code".to_string(),
        ColumnDef { mode: Mode::Searchable, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(catalogue).expect("columns");
    held_to(&g, &grants(&[], &[]), "CREATE (:Card {k: 1, code: 'gold'})", Params::new()).expect("seed");
    (store, g)
}

fn grants(decrypt: &[&str], search: &[&str]) -> ColumnGrants {
    ColumnGrants { decrypt: decrypt.iter().map(|s| s.to_string()).collect(), search: search.iter().map(|s| s.to_string()).collect() }
}

fn held_to(g: &Graph, gr: &ColumnGrants, q: &str, p: Params) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(gr, || run_query(g, &stmt, p)).expect("keys").0.map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

#[test]
fn an_encrypted_value_gives_no_name_to_anybody() {
    let g = sealed();
    for gr in [grants(&[], &[]), grants(&["code"], &["code"])] {
        for q in [
            "MATCH (c:Card) CREATE (:$(c.code))",
            "MATCH (c:Card) WITH c.code AS x CREATE (:$(x))",
            "MATCH (c:Card) SET c:$(c.code + '!')",
            "MATCH (c:Card) SET c[c.code] = 1",
            "MATCH (c:Card) MERGE (c)-[:$(c.code)]->(c)",
            "MATCH (c:Card) REMOVE c[c.code]",
        ] {
            // What is refused is the encrypted value: the same by a plain one is answered.
            let plain = q.replace("c.code", "toString(c.k)");
            held_to(&sealed(), &grants(&["code"], &["code"]), &plain, Params::new()).unwrap_or_else(|e| panic!("this shows nothing: `{plain}`: {e}"));
            let says = held_to(&g, &gr, q, Params::new()).expect_err(q);
            assert!(says.contains("`code`") && !says.contains("gold"), "`{q}`: {says}");
        }
    }
}

#[test]
fn an_encrypted_property_is_named_as_a_map_names_it() {
    let g = sealed();
    let all = grants(&["code"], &["code"]);
    let none = grants(&[], &[]);
    // Written by its chosen name it is encrypted, as by its own.
    for q in ["MATCH (c:Card) SET c[$p] = 'tin'", "UNWIND [$p] AS p MATCH (c:Card) SET c[p] = 'tin'"] {
        held_to(&g, &all, q, params(&[("p", text("code"))])).unwrap_or_else(|e| panic!("`{q}`: {e}"));
        assert_eq!(held_to(&g, &all, "MATCH (c:Card) RETURN c.code AS v", Params::new()), Ok(vec![vec![text("tin")]]), "`{q}`");
        held_to(&g, &none, "MATCH (c:Card) RETURN c.code AS v", Params::new()).expect_err("it is encrypted still");
        held_to(&g, &all, "MATCH (c:Card) SET c.code = 'gold'", Params::new()).expect("again");
    }
    // A value computed from it goes into no property a row names, whatever the
    // name turns out to be.
    for q in ["UNWIND ['copy'] AS p MATCH (c:Card) SET c[p] = c.code", "UNWIND ['copy'] AS p MATCH (c:Card) MERGE (x:Copy) ON CREATE SET x[p] = c.code"] {
        let plain = q.replace("= c.code", "= 'plain'");
        held_to(&sealed(), &all, &plain, Params::new()).unwrap_or_else(|e| panic!("this shows nothing: `{plain}`: {e}"));
        let says = held_to(&g, &all, q, Params::new()).expect_err(q);
        assert!(says.contains("`code`"), "`{q}`: {says}");
    }
    let says = held_to(&g, &all, "MATCH (c:Card) SET c[$p] = c.code", params(&[("p", text("copy"))])).expect_err("as written");
    assert!(says.contains("`code`"), "{says}");
    // And nobody who may not read it takes it away unknowingly.
    for q in ["MATCH (c:Card) REMOVE c[$p]", "UNWIND [$p] AS p MATCH (c:Card) REMOVE c[p]"] {
        let written = held_to(&g, &none, "MATCH (c:Card) REMOVE c.code", Params::new());
        assert_eq!(held_to(&g, &none, q, params(&[("p", text("code"))])).is_err(), written.is_err() || q.starts_with("UNWIND"), "`{q}`");
    }
}

/// Whether `what` stands in the clear in any node's record.
fn lies_open(store: &Store, what: &str) -> bool {
    let nodes = engram_key::KeyPrefix { realm: Realm(7), namespace: Namespace(1), kind: engram_key::Kind::NODE, partition: engram_key::Partition(0) };
    (0..1_000u64).any(|id| {
        store.get(&nodes, &id.to_be_bytes()).is_some_and(|b| b.as_slice().windows(what.len()).any(|w| w == what.as_bytes()))
    })
}

/// WRITING OVER an encrypted property asks no right to read it, by its own
/// name or by a chosen one, and what is written lies encrypted. The control:
/// what is no encrypted property's lies in the clear.
#[test]
fn an_encrypted_property_is_written_over_by_either_name() {
    let (store, g) = sealed_in();
    let none = grants(&[], &[]);
    let forms = [
        ("written", "MATCH (c:Card) SET c.code = $v"),
        ("from a parameter", "MATCH (c:Card) SET c[$p] = $v"),
        ("from a row", "UNWIND [$p] AS p MATCH (c:Card) SET c[p] = $v"),
        ("from a map", "MATCH (c:Card) SET c += $m"),
    ];
    for (i, (how, q)) in forms.iter().enumerate() {
        let v = format!("sesame-{i}");
        let p = params(&[("p", text("code")), ("v", text(&v)), ("m", Value::Map(params(&[("code", text(&v))])))]);
        held_to(&g, &none, q, p).unwrap_or_else(|e| panic!("{how}: {e}"));
        assert!(!lies_open(&store, &v), "{how}: the value lies in the clear");
        assert_eq!(held_to(&g, &grants(&["code"], &[]), "MATCH (c:Card) RETURN c.code AS v", Params::new()), Ok(vec![vec![text(&v)]]), "{how}");
    }
    held_to(&g, &none, "UNWIND ['open'] AS p MATCH (c:Card) SET c[p] = 'sesame-open'", Params::new()).expect("an ordinary one");
    assert!(lies_open(&store, "sesame-open"), "this shows nothing unless an ordinary value is seen");
}

/// Its key destroyed, no form writes it: it would lie in the clear.
#[test]
fn a_property_whose_key_is_gone_is_written_by_no_name() {
    let (store, g) = sealed_in();
    let mut catalogue = g.column_catalog();
    catalogue.columns.get_mut("code").expect("the column").state = ColumnPhase::Shredded;
    g.set_columns(catalogue).expect("shredded");
    g.settle_column_writers().expect("settled");
    let p = || params(&[("p", text("code")), ("m", Value::Map(params(&[("code", text("sesame"))])))]);
    for q in [
        "MATCH (c:Card) SET c.code = 'sesame'",
        "MATCH (c:Card) SET c[$p] = 'sesame'",
        "UNWIND [$p] AS p MATCH (c:Card) SET c[p] = 'sesame'",
        "MATCH (c:Card) SET c += $m",
    ] {
        held_to(&sealed(), &grants(&["code"], &["code"]), q, p()).unwrap_or_else(|e| panic!("this shows nothing, refused with its key as well: `{q}`: {e}"));
        let says = held_to(&g, &grants(&["code"], &["code"]), q, p()).expect_err(q);
        assert!(says.contains("code") && !says.contains("sesame"), "`{q}`: {says}");
        assert!(!lies_open(&store, "sesame"), "`{q}`");
    }
}

// ─── What a commit is held to ──────────────────────────────────────────────

fn run_in(g: &Graph, txn: GraphTxn, q: &str, p: Params) -> GraphTxn {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
    let (txn, r) = g.with_txn(txn, || run_query(g, &stmt, p));
    r.unwrap_or_else(|e| panic!("run {q}: {e:?}"));
    txn
}

/// Whether two transactions that each ran `q` with `name` both commit.
fn both_commit(q: &str, name: &str, seed: &str) -> bool {
    let store = Store::new();
    let graph_on = || {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        g.set_precision_locking(true);
        g
    };
    let (one, other) = (graph_on(), graph_on());
    let txn = run_in(&one, one.open_txn(), seed, Params::new());
    one.commit_owned(txn).expect("seed");
    let p = || params(&[("l", text(name))]);
    let mine = run_in(&one, one.open_txn(), q, p());
    let theirs = run_in(&other, other.open_txn(), q, p());
    other.commit_owned(theirs).expect("the first to commit");
    one.commit_owned(mine).is_ok()
}

/// Two sessions that each look for the first node of a name, find none and
/// make it leave one: whether the name is known, new, from a parameter or
/// from a row.
#[test]
fn a_look_by_a_chosen_name_is_held() {
    for q in [
        "MERGE (n:$($l) {k: 1})",
        "UNWIND [$l] AS l MERGE (n:$(l) {k: 1})",
        "UNWIND ['Other', $l] AS l MERGE (n:$(l) {k: 1})",
        "OPTIONAL MATCH (n:$($l) {k: 1}) WITH n WHERE n IS NULL CREATE (:$($l) {k: 1})",
        "OPTIONAL MATCH (n:$($l) {k: 1}) WITH n WHERE n IS NULL UNWIND [$l] AS l CREATE (:$(l) {k: 1})",
        "MATCH (h:Hub) MERGE (h)-[:$($l)]->(:End {k: 1})",
        "UNWIND [$l] AS l MATCH (h:Hub) MERGE (h)-[:$(l)]->(h)",
    ] {
        for (name, seed) in [("Fresh", "CREATE (:Hub)"), ("Known", "CREATE (:Hub), (:Known {k: 2})-[:Known]->(:Known {k: 3})")] {
            assert!(!both_commit(q, name, seed), "`{q}`: two of {name}");
        }
    }
    assert!(both_commit("CREATE (:$($l) {k: 1})", "Fresh", "CREATE (:Hub)"), "one that looks for nothing");
}

// ─── Bounds, and what is told outside ──────────────────────────────────────

#[test]
fn new_names_of_one_statement_are_bounded() {
    let g = graph();
    let names = || ok(&g, "CALL db.labels() YIELD label RETURN count(label) AS n")[0][0].clone();
    let before = names();
    let says = run(&g, "UNWIND range(1, 5000) AS i CREATE (:$('L' + toString(i)))").expect_err("too many");
    assert!(says.contains("may add 1000 new"), "{says}");
    let (Value::Int(b), Value::Int(a)) = (before, names()) else { panic!("counts") };
    assert!(a - b <= 1000, "{} names were added", a - b);
    // The same names again are no new ones, and neither are written ones.
    ok(&g, "UNWIND range(1, 900) AS i CREATE (:$('M' + toString(i)))");
    ok(&g, "UNWIND range(1, 900) AS i UNWIND [1, 2] AS again CREATE (:$('M' + toString(i)))");
    let many: Vec<String> = (0..1200).map(|i| format!("p{i}: 1")).collect();
    ok(&g, &format!("CREATE (:Wide {{{}}})", many.join(", ")));
}

/// TEN THOUSAND NAMES THROUGH ONE TEXT: a look by a name that is not there
/// stores none, and what is kept of a statement is not kept a name.
#[test]
fn ten_thousand_names_leave_nothing_behind() {
    let g = graph();
    let kept = || ok(&g, "CALL db.labels() YIELD label AS x RETURN count(x) AS n UNION ALL CALL db.relationshipTypes() YIELD relationshipType AS x RETURN count(x) AS n");
    let before = kept();
    let q = parse_statement("MATCH (n:$($l)) RETURN count(n) AS n, COUNT { (:Lamp)-->() } AS c").expect("parses");
    let rel = parse_statement("MATCH (a:Lamp)-[r:$($l)]->() RETURN count(r) AS n").expect("parses");
    for i in 0..10_000 {
        let p = || params(&[("l", text(&format!("Name{i}")))]);
        // The second count is what the rows are grouped by, and there is none.
        assert!(run_query(&g, &q, p()).expect("answered").rows.is_empty());
        if i % 10 == 0 {
            assert_eq!(run_query(&g, &rel, p()).expect("answered").rows, vec![vec![Value::Int(0)]]);
        }
    }
    assert_eq!(kept(), before);
}

/// What a row's own copy of its clause costs: two names in turn, so that no
/// row finds the last one's made. Told, and held to nothing but its answer.
#[test]
fn a_hundred_thousand_rows_of_names_in_turn() {
    for (how, q) in [
        ("one name written", "UNWIND range(1, 100000) AS i CREATE (:A {k: i})"),
        ("one name of a literal", "UNWIND range(1, 100000) AS i CREATE (:$('A') {k: i})"),
        ("one name of every row", "UNWIND range(1, 100000) AS i WITH i, 'A' AS l CREATE (:$(l) {k: i})"),
        ("two names in turn", "UNWIND range(1, 100000) AS i WITH i, ['A', 'B'][i % 2] AS l CREATE (:$(l) {k: i})"),
    ] {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let began = std::time::Instant::now();
        ok(&g, q);
        eprintln!("100,000 rows, {how}: {:?}", began.elapsed());
        assert_eq!(ok(&g, "MATCH (n) RETURN count(n) AS n"), vec![vec![Value::Int(100_000)]], "{how}");
    }
}

fn told(op: &PlanOperator, out: &mut String) {
    out.push_str(&format!("{op:?}\n"));
}

/// A PLAN NAMES NO VALUE OF A PARAMETER: it shows the name as it was written.
#[test]
fn a_plan_shows_the_open_form() {
    let g = graph();
    for q in ["MATCH (n:$($l)) RETURN n", "MATCH (a)-[:$any($l)]->(b) RETURN b", "CREATE (:$($l))", "MATCH (d:Desk) SET d[$l] = 1", "UNWIND [$l] AS x MERGE (:$(x) {k: 1})", "MATCH (d:Desk) REMOVE d:$($l)"] {
        let stmt = parse_any(q).expect("parses");
        let mut out = String::new();
        for name in ["Sesame", "Lamp"] {
            let plan = describe(&g, &stmt, &params(&[("l", text(name))])).unwrap_or_else(|e| panic!("`{q}`: {e}"));
            let mut one = String::new();
            told(&plan.root, &mut one);
            assert!(!one.contains("Sesame"), "`{q}` tells the name: {one}");
            assert!(one.contains("$l") || one.contains("$(x)"), "`{q}` shows the open form: {one}");
            if out.is_empty() {
                out = one;
            } else {
                assert_eq!(out, one, "`{q}`: one plan whatever the name");
            }
        }
    }
}

/// A stop ends it between two rows, and leaves nothing of either.
#[test]
fn a_stop_ends_it_between_rows() {
    let g = graph();
    let before = all(&g);
    let stop = Arc::new(AtomicBool::new(false));
    let stmt = parse_statement("UNWIND range(1, 2000000) AS i MERGE (:$('A' + toString(i % 3)) {k: i})").expect("parses");
    std::thread::scope(|s| {
        let flag = Arc::clone(&stop);
        s.spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        let txn = g.open_txn();
        let began = std::time::Instant::now();
        let (txn, said) = g.with_txn(txn, || with_cancel(Some(Arc::clone(&stop)), || run_query(&g, &stmt, Params::new())));
        assert!(matches!(said, Err(RunError::Cancelled | RunError::Graph(engram_graph::GraphError::Cancelled))), "{:?}", said.map(|r| r.rows));
        assert!(began.elapsed() < std::time::Duration::from_secs(10), "{:?}", began.elapsed());
        drop(txn);
    });
    assert_eq!(all(&g), before);
}
