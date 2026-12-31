#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `COLLECT { … }`, and `UNION` inside `COUNT { … }`: what they answer, what a
//! session that sees part of a graph is told, what a commit is held to, and
//! what they may hold in memory.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak, statement_bytes};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphTxn, RunError, Visibility, run_query,
    run_stmt, with_access, with_cancel,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

/// `q` answers what `want` does.
#[track_caller]
fn same(g: &Graph, q: &str, want: &str) {
    let want = run(g, want).unwrap_or_else(|e| panic!("`{want}`: {e}"));
    assert_eq!(run(g, q), Ok(want), "`{q}`");
}

/// Three people, their pets, and one pet's toy: the graph of Neo4j's own page.
fn pets() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE (:Swede:Person {name: 'Ann', age: 36})-[:HAS_DOG {since: 2016}]->(:Dog {name: 'Ann'}), \
         (pete:Person {name: 'Pete', nickname: 'P', age: 35}), \
         (tim:Person {name: 'Tim', nickname: 'T', age: 25})-[:HAS_CAT {since: 2019}]->(:Cat {name: 'Mitt'}), \
         (pete)-[:HAS_DOG {since: 2010}]->(:Dog {name: 'Fido'})-[:HAS_TOY]->(:Toy {name: 'Banana'}), \
         (pete)-[:HAS_DOG {since: 2018}]->(:Dog {name: 'Ozzy'})",
    )
    .expect("seed");
    g
}

const DOGS: &str = "COLLECT { MATCH (p)-[:HAS_DOG]->(d:Dog) RETURN d.name ORDER BY d.name }";

#[test]
fn it_gives_the_list_of_its_rows() {
    let g = pets();
    same(
        &g,
        &format!("MATCH (p:Person) RETURN p.name AS n, {DOGS} AS dogs ORDER BY n"),
        "UNWIND [['Ann', ['Ann']], ['Pete', ['Fido', 'Ozzy']], ['Tim', []]] AS r RETURN r[0] AS n, r[1] AS dogs",
    );
    // Nulls stay, which `collect()` drops.
    same(
        &g,
        "RETURN COLLECT { MATCH (p:Person) RETURN p.nickname ORDER BY p.nickname } AS v",
        "RETURN ['P', 'T', null] AS v",
    );
    same(&g, "RETURN COLLECT { MATCH (n:Nothing) RETURN n } AS v", "RETURN [] AS v");
    same(&g, "RETURN COLLECT { UNWIND range(1, 9) AS x RETURN x ORDER BY x DESC SKIP 2 LIMIT 3 } AS v", "RETURN [7, 6, 5] AS v");
    same(&g, "RETURN COLLECT { UNWIND [1, 1, 2] AS x RETURN DISTINCT x } AS v", "RETURN [1, 2] AS v");
    same(&g, "RETURN COLLECT { UNWIND [1, 2] AS x RETURN COLLECT { UNWIND [x, 9] AS y RETURN x * y } } AS v", "RETURN [[1, 9], [4, 18]] AS v");
    same(
        &g,
        "MATCH (p:Person {name: 'Pete'}) RETURN COLLECT { MATCH (p)-[:HAS_DOG]->(d) MATCH (d)-[:HAS_TOY]->(t) RETURN t.name } AS v",
        "RETURN ['Banana'] AS v",
    );
    // An aggregate inside is the body's own.
    same(&g, "MATCH (p:Person) RETURN count(*) AS n, COLLECT { MATCH (d:Dog) RETURN count(d) } AS v", "RETURN 3 AS n, [3] AS v");
}

#[test]
fn it_stands_wherever_an_expression_does() {
    let g = pets();
    same(&g, "MATCH (p:Person) WHERE 'Ozzy' IN COLLECT { MATCH (p)-[:HAS_DOG]->(d) RETURN d.name } RETURN p.name AS n", "RETURN 'Pete' AS n");
    same(
        &g,
        &format!("MATCH (p:Person) RETURN CASE {DOGS} WHEN [] THEN 'none' ELSE p.name END AS v ORDER BY v"),
        "UNWIND ['Ann', 'Pete', 'none'] AS v RETURN v",
    );
    same(
        &g,
        &format!("MATCH (p:Person) RETURN {DOGS} AS dogs, avg(p.age) AS age ORDER BY dogs"),
        "UNWIND [[[], 25.0], [['Ann'], 36.0], [['Fido', 'Ozzy'], 35.0]] AS r RETURN r[0] AS dogs, r[1] AS age",
    );
    same(&g, &format!("MATCH (p:Person) RETURN p.name AS n ORDER BY size({DOGS}) DESC, n"), "UNWIND ['Pete', 'Ann', 'Tim'] AS n RETURN n");
    same(&g, &format!("MATCH (p:Person) WITH p, {DOGS} AS dogs WHERE size(dogs) = 2 UNWIND dogs AS d RETURN d ORDER BY d"), "UNWIND ['Fido', 'Ozzy'] AS d RETURN d");
    same(&g, &format!("MATCH (p:Person) RETURN sum(size({DOGS})) AS n"), "RETURN 3 AS n");
    same(&g, &format!("MATCH (p:Person {{name: 'Pete'}}) SET p.dogs = {DOGS} RETURN p.dogs AS v"), "RETURN ['Fido', 'Ozzy'] AS v");
    same(&g, "MATCH (p:Person {name: 'Pete'}) RETURN p.dogs AS v", "RETURN ['Fido', 'Ozzy'] AS v");
    // Its own names stay inside, and a variable of its name is still one.
    assert!(run(&g, "MATCH (p:Person) WITH p, COLLECT { MATCH (p)-->(d) RETURN d } AS v RETURN d").is_err());
    same(&g, "WITH {name: 'x', a: 1} AS collect RETURN collect {.name, match: 2} AS v", "RETURN {name: 'x', match: 2} AS v");
}

/// UNION tells equal rows apart by nothing, wherever they come from; UNION ALL
/// keeps each. A null is a value like another there.
#[test]
fn a_union_inside() {
    let g = pets();
    let pets = |head: &str, word: &str| {
        format!(
            "MATCH (p:Person) RETURN p.name AS n, {head} {{ MATCH (p)-[:HAS_DOG]->(d) RETURN d.name AS x {word} \
             MATCH (p)-[:HAS_CAT]->(c) RETURN c.name AS x }} AS v ORDER BY n"
        )
    };
    for word in ["UNION", "UNION ALL"] {
        same(&g, &pets("COUNT", word), "UNWIND [['Ann', 1], ['Pete', 2], ['Tim', 1]] AS r RETURN r[0] AS n, r[1] AS v");
    }
    for (word, list, count) in [("UNION", "[1, 2, null, 3]", 4), ("UNION ALL", "[1, 2, 1, null, 2, 3, null]", 7)] {
        let body = format!("UNWIND [1, 2, 1, null] AS x RETURN x {word} UNWIND [2, 3, null] AS x RETURN x");
        same(&g, &format!("RETURN COLLECT {{ {body} }} AS v"), &format!("RETURN {list} AS v"));
        same(&g, &format!("RETURN COUNT {{ {body} }} AS v"), &format!("RETURN {count} AS v"));
    }
    // Several columns: the rows are told apart, and not the first of each.
    same(
        &g,
        "RETURN COUNT { UNWIND [[1, 1], [1, 2]] AS r RETURN r[0] AS a, r[1] AS b UNION UNWIND [[1, 2], [2, 2]] AS r RETURN r[0] AS a, r[1] AS b } AS v",
        "RETURN 3 AS v",
    );
    // `1` and `1.0` are one row, as in a statement's UNION.
    same(&g, "RETURN COUNT { RETURN 1 AS x UNION RETURN 1.0 AS x } AS v", "CALL { RETURN 1 AS x UNION RETURN 1.0 AS x } RETURN count(*) AS v");
}

/// The outer node is there with everything the body reads of it, whatever
/// road bound it, and each row draws for itself.
#[test]
fn it_reads_what_it_names_of_the_row() {
    let g = pets();
    let want = "UNWIND [['Ann', [36]], ['Pete', [35]], ['Tim', [25]]] AS r RETURN r[0] AS n, r[1] AS v";
    for q in [
        "MATCH (p:Person) RETURN p.name AS n, COLLECT { RETURN p.age } AS v ORDER BY n",
        "MATCH (p:Person) WITH p ORDER BY p.name LIMIT 10 RETURN p.name AS n, COLLECT { WITH p AS q RETURN q.age } AS v ORDER BY n",
        "MATCH (p:Person) UNWIND [1] AS one RETURN p.name AS n, COLLECT { MATCH (q:Person {age: p.age}) RETURN q.age } AS v ORDER BY n",
        "MATCH (p:Person) WITH p, count(*) AS c RETURN p.name AS n, COLLECT { RETURN p.age UNION RETURN p.age } AS v ORDER BY n",
        "MATCH (p:Person) WITH DISTINCT p RETURN p.name AS n, COLLECT { WITH * RETURN p.age } AS v ORDER BY n",
    ] {
        same(&g, q, want);
    }
    let out = run(&g, "UNWIND range(1, 50) AS i RETURN COUNT { RETURN rand() AS x UNION RETURN 2.0 AS x } AS n, COLLECT { RETURN rand() }[0] AS r").expect("answered");
    let told: BTreeSet<String> = out.iter().map(|r| format!("{:?}", r[1])).collect();
    assert_eq!(told.len(), 50, "a draw for each row");
}

// ─── A session that sees part of the graph ─────────────────────────────────

#[test]
fn a_hidden_node_is_in_no_list_and_a_denied_property_is_refused() {
    let g = pets();
    let set = |xs: &[&str]| -> BTreeSet<String> { xs.iter().map(|x| x.to_string()).collect() };
    let scope = |hidden: &[&str], denied: &[&str]| {
        Some(Arc::new(AccessScope {
            labels: Visibility { only: None, hidden: set(hidden) },
            types: Visibility::all(),
            denied_props: set(denied),
        }))
    };
    let as_seen = |s: &Option<Arc<AccessScope>>, q: &str| with_access(s.clone(), || run(&g, q));
    let no_dogs = scope(&["Dog"], &[]);
    for q in [
        "RETURN COLLECT { MATCH (d:Dog) RETURN d.name } AS v",
        "RETURN COLLECT { MATCH (:Person)-[:HAS_DOG]->(d) RETURN d.name } AS v",
        "RETURN COLLECT { MATCH (n) WHERE n:Dog RETURN n } AS v",
        "RETURN COLLECT { RETURN 1 AS x LIMIT 0 UNION MATCH (d:Dog) RETURN 1 AS x } AS v",
    ] {
        assert_eq!(as_seen(&no_dogs, q), Ok(vec![vec![Value::List(Vec::new().into())]]), "`{q}`");
        assert_ne!(run(&g, q), Ok(vec![vec![Value::List(Vec::new().into())]]), "`{q}` shows it to who may see it");
    }
    assert_eq!(
        as_seen(&no_dogs, "RETURN COUNT { MATCH (d:Dog) RETURN d.name AS x UNION MATCH (c:Cat) RETURN c.name AS x } AS v"),
        Ok(vec![vec![Value::Int(1)]])
    );
    // Refused in the last RETURN as well, in any arm.
    let no_names = scope(&[], &["name"]);
    for q in [
        "RETURN COLLECT { MATCH (d:Dog) RETURN d.name } AS v",
        "RETURN COLLECT { MATCH (d:Dog) RETURN 1 AS x UNION MATCH (d:Dog) RETURN d.name AS x } AS v",
        "RETURN COLLECT { MATCH (d:Dog) WHERE d.name = 'Fido' RETURN 1 } AS v",
        "MATCH (d:Dog) RETURN COLLECT { RETURN d.name } AS v",
        "RETURN COUNT { MATCH (d:Dog) RETURN d.name AS x UNION RETURN 1 AS x } AS v",
    ] {
        run(&g, q).unwrap_or_else(|e| panic!("this shows nothing, refused to who may see it: `{q}`: {e:?}"));
        let says = as_seen(&no_names, q).expect_err(q);
        assert!(says.contains("Forbidden"), "`{q}`: {says}");
        assert!(!says.contains("Fido") && !says.contains("Ozzy"), "`{q}` tells a value: {says}");
    }
    let q = "MATCH (p:Person) RETURN COLLECT { MATCH (p)-[r:HAS_DOG]->() RETURN r.since ORDER BY r.since } AS v ORDER BY size(v) DESC LIMIT 1";
    assert_eq!(as_seen(&no_names, q), run(&g, q));
}

/// Two members and a chief, `code` encrypted so that equality can be asked and
/// `pay` so that nothing can.
fn staff() -> Graph {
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
    let mut catalogue = ColumnCatalog::default();
    for (name, mode) in [("pay", Mode::Randomized), ("code", Mode::Searchable)] {
        let key = ring.create_column_key(Realm(7), 1).expect("column key");
        catalogue.columns.insert(
            name.to_string(),
            ColumnDef { mode, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
        );
    }
    g.set_columns(catalogue).expect("columns");
    held_to(
        &g,
        &grants(&[], &[]),
        "CREATE (c:Chief {name: 'c', code: 'x', pay: 9})-[:LEADS]->(:Member {name: 'm', code: 'x', pay: 1}), \
         (c)-[:LEADS]->(:Member {name: 'n', code: 'y', pay: 2})",
    )
    .expect("seed");
    g
}

fn grants(decrypt: &[&str], search: &[&str]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: search.iter().map(|s| s.to_string()).collect(),
    }
}

fn held_to(g: &Graph, gr: &ColumnGrants, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(gr, || run_query(g, &stmt, BTreeMap::new()))
        .expect("keys")
        .0
        .map(|r| r.rows)
        .map_err(|e| format!("{e:?}"))
}

/// Over encrypted properties a COLLECT is judged as the comprehension that
/// reads the same: answered where that is, refused where that is, whatever the
/// statement then does with the list.
#[test]
fn an_encrypted_value_stays_one_through_the_list() {
    let g = staff();
    let (mut answered, mut refused) = (0, 0);
    for (session, gr) in [
        ("no right", grants(&[], &[])),
        ("the right to search", grants(&[], &["code"])),
        ("the right to decrypt", grants(&["code", "pay"], &["code"])),
    ] {
        for value in ["m.name", "m.code", "m.pay", "[m.code]", "{k: m.pay}", "m.code + '!'"] {
            for after in [
                "RETURN X AS v",
                "RETURN size(X) AS v",
                "WITH c, X AS l RETURN l[0] AS v",
                "WITH c, X AS l RETURN size(l) AS v",
                "WITH c, X AS l WHERE c.code IN l RETURN c.name AS v",
                "WITH c, X AS l UNWIND l AS v WITH v WHERE v = 'x' RETURN count(*) AS v",
                "WITH c, X AS l RETURN l = ['x', 'y'] AS v",
                "WITH X AS l RETURN DISTINCT l AS v",
                "SET c.copy = X RETURN 1 AS v",
                "SET c.name = toString(size(X)) RETURN 1 AS v",
                "CREATE (:Log {what: X[0]}) RETURN 1 AS v",
                "WITH c, X AS l WHERE l[0] = c.name SET c.copy = c.name RETURN 1 AS v",
            ] {
                let with = |list: &str| {
                    let after = after.replace('X', list);
                    held_to(&g, &gr, &format!("MATCH (c:Chief) {after}")).map(|mut r| {
                        for v in r.iter_mut().flatten() {
                            if let Value::List(items) = v {
                                let mut sorted = items.to_vec();
                                sorted.sort_by_key(|v| format!("{v:?}"));
                                *v = Value::List(sorted.into());
                            }
                        }
                        r
                    })
                };
                let comprehension = with(&format!("[(c)-[:LEADS]->(m) | {value}]"));
                let collected = with(&format!("COLLECT {{ MATCH (c)-[:LEADS]->(m) RETURN {value} }}"));
                match &comprehension {
                    Ok(_) => answered += 1,
                    Err(_) => refused += 1,
                }
                assert_eq!(collected.is_ok(), comprehension.is_ok(), "{session}, {value}, {after}: {collected:?} against {comprehension:?}");
                if !after.contains("l[0]") {
                    assert_eq!(collected.ok(), comprehension.ok(), "{session}, {value}, {after}");
                }
            }
        }
    }
    assert!(answered > 20 && refused > 20, "both must be met: {answered} answered, {refused} refused");
}

/// A property of the row read INSIDE the list, and held equal to an encrypted
/// value, is that value from there on: writing it elsewhere is refused.
///
/// Of the property whose equality is answered to who may open it: the
/// comparison is taken, so what refuses is the write alone. In the last two
/// the one it is written from stands nowhere but in the list.
#[test]
fn a_name_read_inside_is_held_to_what_the_list_is_compared_with() {
    let g = staff();
    let all = grants(&["code", "pay"], &["code"]);
    for (held, written) in [
        ("MATCH (c:Chief) WHERE COLLECT { RETURN c.name }[0] = c.code", "c"),
        ("MATCH (c:Chief) WHERE c.code = COLLECT { RETURN c.name AS x UNION ALL RETURN 1 AS x }[0]", "c"),
        ("MATCH (c:Chief), (m:Member) WHERE COLLECT { RETURN m.name }[0] = c.code", "m"),
        ("MATCH (c:Chief), (m:Member) WHERE c.code IN COLLECT { WITH m AS w RETURN w.name AS x UNION ALL RETURN 1 AS x }", "m"),
    ] {
        for taken in [format!("{held} RETURN 1 AS v"), format!("{held} SET {written}.copy = 1 RETURN 1 AS v")] {
            held_to(&g, &all, &taken).unwrap_or_else(|e| panic!("this shows nothing unless the comparison is taken: `{taken}`: {e}"));
        }
        let q = format!("{held} SET {written}.copy = {written}.name RETURN 1 AS v");
        let says = held_to(&g, &all, &q).map(|_| ()).expect_err(&format!("the name IS the code there: `{q}`"));
        assert!(says.contains("`code`"), "`{q}`: {says}");
    }
    // Of the other property no equality is answered to anybody: the comparison is refused, whatever comes after.
    for q in [
        "MATCH (c:Chief) WHERE COLLECT { RETURN c.name }[0] = c.pay RETURN 1 AS v",
        "MATCH (c:Chief) WHERE COLLECT { RETURN c.name }[0] = c.pay SET c.copy = c.name RETURN 1 AS v",
    ] {
        let says = held_to(&g, &all, q).expect_err("an equality of the pay");
        assert!(says.contains("`pay`"), "`{q}`: {says}");
    }
    held_to(&g, &all, "MATCH (c:Chief) WHERE COLLECT { RETURN c.name }[0] = 'c' SET c.copy = c.name RETURN 1 AS v").expect("nothing encrypted is in it");
}

/// AN AUDITED READ leaves the record by either road: as many values of each
/// property, and of what else a road opened.
#[test]
fn an_audited_read_is_told_as_a_comprehensions_is() {
    let g = staff();
    let mut catalogue = g.column_catalog();
    for def in catalogue.columns.values_mut() {
        def.audit_reads = true;
    }
    g.set_columns(catalogue).expect("audited");
    let all = grants(&["code", "pay"], &["code"]);
    let told = |q: &str| {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        let (rows, report) = g.with_columns(&all, || run_query(&g, &stmt, BTreeMap::new())).expect("keys");
        rows.unwrap_or_else(|e| panic!("`{q}`: {e}"));
        report.decrypted
    };
    for value in ["m.pay", "m.code", "[m.pay, m.code]", "m.name"] {
        let comprehension = told(&format!("MATCH (c:Chief) RETURN [(c)-[:LEADS]->(m) | {value}] AS v"));
        assert_eq!(comprehension.is_empty(), value == "m.name", "`{value}` by a comprehension: {comprehension:?}");
        let collected = told(&format!("MATCH (c:Chief) RETURN COLLECT {{ MATCH (c)-[:LEADS]->(m) RETURN {value} }} AS v"));
        // A body is a query of its own, which reads a name of the row whole: what it opened of the chief is told too,
        // and nothing it opened is left out.
        for (property, n) in &comprehension {
            assert!(collected.get(property) >= Some(n), "`{value}` by a COLLECT: {collected:?} against {comprehension:?}");
        }
        let from_nothing = told(&format!("RETURN COLLECT {{ MATCH (:Chief)-[:LEADS]->(m) RETURN {value} }} AS v"));
        for (property, n) in &comprehension {
            assert!(from_nothing.get(property) >= Some(n), "`{value}` by a COLLECT that names nothing of the row: {from_nothing:?}");
        }
        let union = told(&format!("RETURN COLLECT {{ MATCH (:Chief)-[:LEADS]->(m) RETURN {value} AS x UNION ALL RETURN null AS x }} AS v"));
        for (property, n) in &comprehension {
            assert!(union.get(property) >= Some(n), "`{value}` by an arm of a UNION ALL: {union:?}");
        }
    }
}

/// Telling two rows apart is a use of their values, which a UNION makes and a
/// UNION ALL does not.
#[test]
fn a_union_of_encrypted_values_is_a_use_of_them() {
    let g = staff();
    let none = grants(&[], &[]);
    let all = grants(&["code", "pay"], &["code"]);
    for head in ["COLLECT", "COUNT"] {
        // The mode that answers which are equal, to who may open them; the other, to nobody; with a name or without.
        for (property, name) in [("code", " AS x"), ("pay", " AS x"), ("code", ""), ("pay", "")] {
            let of = |v: &str| if name.is_empty() { format!("n.{property}") } else { format!("{v}.{property}{name}") };
            let (m, c) = if name.is_empty() { ("n", "n") } else { ("m", "c") };
            let q = format!("RETURN size([{head} {{ MATCH ({m}:Member) RETURN {} UNION MATCH ({c}:Chief) RETURN {} }}]) AS v", of(m), of(c));
            let answered = held_to(&g, &all, &q);
            assert_eq!(answered.is_ok(), property == "code", "`{q}`: {answered:?}");
            let plain = q.replace(&format!(".{property}"), ".name");
            held_to(&g, &none, &plain).unwrap_or_else(|e| panic!("this shows nothing, refused of a plain value too: `{plain}`: {e}"));
            let says = held_to(&g, &none, &q).expect_err(&q);
            assert!(says.contains(&format!("`{property}`")), "`{q}`: {says}");
        }
    }
    // How many rows there are says nothing of them.
    let q = "RETURN COUNT { MATCH (m:Member) RETURN m.name AS x UNION MATCH (c:Chief) RETURN c.name AS x } AS v";
    assert_eq!(held_to(&g, &none, q), Ok(vec![vec![Value::Int(3)]]));
    // What kept them does.
    let q = "RETURN COUNT { MATCH (m:Member) WHERE m.pay > 1 RETURN m.name AS x UNION RETURN 'c' AS x } AS v";
    held_to(&g, &none, q).expect_err("a comparison of an encrypted property");
}

/// NO UPDATE runs from a condition, whatever built the statement: the parser
/// refuses one, and so does the engine.
#[test]
fn an_update_inside_a_condition_is_refused_by_the_engine_too() {
    use engram_cypher::{Clause, Expr, Query};
    let g = pets();
    let Query::Single(writes) = parse_statement("CREATE (n:Made) RETURN n.x AS x").expect("parses") else {
        panic!("a query")
    };
    for arm in [0, 1] {
        let src = "MATCH (p:Person) WHERE COUNT { RETURN 1 AS x UNION RETURN 2 AS x } RETURN p.name AS n";
        let mut stmt = parse_statement(src).expect("parses");
        let Query::Single(q) = &mut stmt else { panic!("a query") };
        let Clause::Match { where_: Some(Expr::RowsSub(body)), .. } = &mut q.clauses[0] else { panic!("its WHERE") };
        let Query::Union { arms, .. } = &mut body.query else { panic!("a union") };
        arms[arm] = writes.clone();
        let says = run_query(&g, &stmt, BTreeMap::new()).map(|r| r.rows).expect_err("an update in a WHERE").to_string();
        assert!(says.contains("InvalidClauseComposition"), "refused as what it is: {says}");
        assert_eq!(run(&g, "MATCH (n:Made) RETURN count(*) AS n"), Ok(vec![vec![Value::Int(0)]]), "nothing was made");
    }
}

// ─── What a commit is held to ──────────────────────────────────────────────

fn graph_on(store: &Store) -> Graph {
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    g
}

fn run_in(g: &Graph, txn: GraphTxn, src: &str) -> GraphTxn {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    txn
}

/// Whether a transaction that ran `reads` and wrote commits after `meanwhile`
/// was committed by another.
fn commits(reads: &str, meanwhile: &str) -> bool {
    let store = Store::new();
    let (one, other) = (graph_on(&store), graph_on(&store));
    for q in ["CREATE (:Hub {k: 1}), (:Hub {k: 2}), (:Leaf {k: 1}), (:Total {v: 0})", "MATCH (h:Hub {k: 1}), (l:Leaf) CREATE (h)-[:T]->(l)"] {
        let txn = run_in(&one, one.open_txn(), q);
        one.commit_owned(txn).expect("seed");
    }
    let txn = run_in(&one, one.open_txn(), reads);
    let txn = run_in(&one, txn, "MATCH (t:Total) SET t.v = 1");
    let theirs = run_in(&other, other.open_txn(), meanwhile);
    other.commit_owned(theirs).expect("the other commits first");
    one.commit_owned(txn).is_ok()
}

#[test]
fn what_it_looked_for_and_walked_is_held_as_a_call_bodys_is() {
    for (body, meanwhile) in [
        // Nothing there, and the first one made.
        ("MATCH (n:Leaf {k: 7}) RETURN n.k AS x", "CREATE (:Leaf {k: 7})"),
        ("MATCH (n:Leaf {k: 1}) RETURN n.k AS x", "CREATE (:Leaf {k: 1})"),
        // A new relationship at a node it walked from, with and without one.
        ("MATCH (h:Hub {k: 1})-[:T]->(l) RETURN l.k AS x", "MATCH (h:Hub {k: 1}) CREATE (h)-[:T]->(:Leaf {k: 8})"),
        ("MATCH (h:Hub {k: 2})-[:T]->(l) RETURN l.k AS x", "MATCH (h:Hub {k: 2}) CREATE (h)-[:T]->(:Leaf {k: 8})"),
        // A change of what it read.
        ("MATCH (h:Hub {k: 1})-[:T]->(l) RETURN l.k AS x", "MATCH (l:Leaf {k: 1}) SET l.k = 5"),
    ] {
        for q in [
            format!("RETURN COLLECT {{ {body} }} AS v"),
            format!("RETURN COLLECT {{ RETURN 0 AS x UNION {body} }} AS v"),
            format!("RETURN COLLECT {{ {body} UNION ALL RETURN 0 AS x }} AS v"),
            format!("RETURN COUNT {{ RETURN 0 AS x UNION {body} }} AS v"),
            format!("RETURN COUNT {{ {body} UNION RETURN 0 AS x }} AS v"),
        ] {
            assert!(!commits(&q, meanwhile), "`{q}` was committed past `{meanwhile}`");
            assert!(commits(&q, "CREATE (:Other {k: 7})"), "`{q}` was refused for what it never looked for");
        }
    }
}

// ─── Memory, the row budget, a stop ────────────────────────────────────────

const MIB: u64 = 1024 * 1024;

/// The pool is the process's.
static PROCESS: Mutex<()> = Mutex::new(());

fn within<R>(share: u64, f: impl FnOnce() -> R) -> R {
    struct Back((u64, u64, u64));
    impl Drop for Back {
        fn drop(&mut self) {
            MEMORY_MAX_MB.store(self.0.0, Relaxed);
            STATEMENT_POOL.store(self.0.1, Relaxed);
            STATEMENT_SHARE_FLOOR.store(self.0.2, Relaxed);
        }
    }
    let _held = PROCESS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let swap = |a: &AtomicU64, v: u64| a.swap(v, Relaxed);
    let _back = Back((swap(&MEMORY_MAX_MB, 1000), swap(&STATEMENT_POOL, share), swap(&STATEMENT_SHARE_FLOOR, share)));
    f()
}

/// 400 nodes of 4 KB each, whose lists would hold some 30 MB unrefused.
fn wide() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 400) AS i CREATE (:W {i: i, t: reduce(s = toString(i) + '-', x IN range(1, 10) | s + s)})").expect("seed");
    g
}

/// `q` as a server runs it, on the statement's meter, which `run` has none of.
fn metered(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

/// What a statement was charged is given back. The count is the process's, and the tests beside this one run
/// statements too, each for a moment: so this waits for a moment with none, and no longer than ten seconds.
#[track_caller]
fn given_back(q: &str) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while statement_bytes() != 0 {
        assert!(std::time::Instant::now() < until, "`{q}`: {} bytes of its charge are not given back", statement_bytes());
        std::thread::yield_now();
    }
}

/// REFUSED AS IT GROWS: what the statement held at its most is under twice its
/// share, where unrefused it holds many times that.
#[track_caller]
fn refused_in_time(g: &Graph, q: &str) {
    const SHARE: u64 = 8 * MIB;
    within(SHARE, || {
        let said = metered(g, q);
        assert!(matches!(said, Err(RunError::StatementMemory { .. })), "`{q}`: {:?}", said.map(|r| r.len()));
        let peak = last_statement_peak();
        assert!((SHARE..2 * SHARE).contains(&peak), "`{q}`: held {peak} bytes at its most");
        given_back(q);
    });
}

#[test]
fn one_list_past_the_share_is_refused() {
    let g = wide();
    // Text, and nodes, whose properties are what they hold.
    refused_in_time(&g, "RETURN COLLECT { MATCH (w:W) UNWIND range(1, 20) AS x RETURN w.t + toString(x) } AS v");
    refused_in_time(&g, "RETURN COLLECT { MATCH (w:W) UNWIND range(1, 20) AS x RETURN w } AS v");
    refused_in_time(&g, "RETURN COLLECT { MATCH (w:W) UNWIND range(1, 20) AS x RETURN {t: w.t + toString(x)} AS y UNION ALL RETURN 1 AS y } AS v");
}

/// MANY LISTS, EACH FAR UNDER THE SHARE: a list stays charged once it is made,
/// on the streaming road, the one that makes every row first, and in a WITH.
#[test]
fn many_lists_past_the_share_are_refused_while_they_are_made() {
    let g = wide();
    let list = "COLLECT { MATCH (w:W) WHERE w.i <= 40 RETURN w.t + toString(i) }";
    refused_in_time(&g, &format!("UNWIND range(1, 300) AS i RETURN {list} AS v"));
    refused_in_time(&g, &format!("UNWIND range(1, 300) AS i WITH i, {list} AS v RETURN *"));
    refused_in_time(&g, &format!("UNWIND range(1, 300) AS i WITH i, {list} AS v RETURN i, v ORDER BY i DESC"));
    // Nodes: what they hold is their properties.
    let nodes = "COLLECT { MATCH (w:W) WHERE w.i <= 40 RETURN w }";
    refused_in_time(&g, &format!("UNWIND range(1, 300) AS i WITH i, {nodes} AS v RETURN *"));
    let columns: Vec<String> = (0..100).map(|c| format!("{list} AS v{c}")).collect();
    refused_in_time(&g, &format!("WITH 1 AS i RETURN {}", columns.join(", ")));
}

/// The rows a UNION remembers to tell the next apart: each arm's are well
/// within the share, some 600 KB of texts beside the nodes they are made of,
/// and are let go of when it is through. Of 24 arms what is remembered is some
/// 14 MB.
#[test]
fn the_rows_a_union_met_are_charged() {
    let g = wide();
    let arms: Vec<String> =
        (0..24).map(|a| format!("MATCH (w:W) WHERE w.i <= 100 UNWIND [1, 2] AS x RETURN w.t + '{a}' + toString(x) AS y")).collect();
    within(8 * MIB, || {
        let one = format!("RETURN COUNT {{ {} UNION RETURN 'a' AS y }} AS v", arms[0]);
        assert_eq!(metered(&g, &one).expect("within the share"), vec![vec![Value::Int(201)]]);
        let all = format!("RETURN COUNT {{ {} }} AS v", arms.join(" UNION "));
        let said = metered(&g, &all);
        assert!(matches!(said, Err(RunError::StatementMemory { .. })), "what a UNION met is counted nowhere: {said:?}");
    });
}

#[test]
fn a_list_within_the_share_is_answered_and_given_back() {
    let g = wide();
    within(64 * MIB, || {
        for _ in 0..3 {
            let q = "UNWIND range(1, 20) AS i RETURN size(COLLECT { MATCH (w:W) RETURN w }) AS v";
            let out = metered(&g, q).expect("answered");
            assert_eq!(out, vec![vec![Value::Int(400)]; 20]);
            assert!(last_statement_peak() < 16 * MIB, "each row's list is let go of: {}", last_statement_peak());
            given_back(q);
        }
    });
}

/// The row budget bounds the list, whichever arm the value past it is from.
#[test]
fn the_row_budget_ends_a_long_list() {
    let g = wide();
    g.set_row_budget(Some(1_000));
    let (half, whole) = ("UNWIND range(1, 600) AS x RETURN x", "UNWIND range(1, 2000) AS x RETURN x");
    same(&g, &format!("RETURN size(COLLECT {{ {half} }}) AS n"), "RETURN 600 AS n");
    for q in [format!("COLLECT {{ {whole} }}"), format!("COLLECT {{ {half} UNION ALL {half} }}"), format!("COUNT {{ {whole} UNION RETURN 1 AS x }}")] {
        assert!(run(&g, &format!("RETURN {q} AS v")).is_err(), "`{q}` passed the budget");
    }
}

/// A stop ends it inside its body, which has no end of its own here.
#[test]
fn a_stop_ends_a_long_body() {
    let g = wide();
    let stop = Arc::new(AtomicBool::new(false));
    let q = "RETURN COLLECT { MATCH (a:W), (b:W), (c:W) WHERE a.i + b.i + c.i < 0 RETURN 1 UNION RETURN 1 } AS v";
    let stmt = parse_any(&q.replace("RETURN 1", "RETURN 1 AS x")).expect("parses");
    std::thread::scope(|s| {
        let flag = Arc::clone(&stop);
        s.spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            flag.store(true, Relaxed);
        });
        let began = std::time::Instant::now();
        let said = with_cancel(Some(Arc::clone(&stop)), || run_stmt(&g, &stmt, BTreeMap::new()));
        assert!(matches!(said, Err(RunError::Cancelled | RunError::Eval(engram_cypher::EvalError::Cancelled))), "{:?}", said.map(|r| r.rows));
        assert!(began.elapsed() < std::time::Duration::from_secs(5), "{:?}", began.elapsed());
    });
}
