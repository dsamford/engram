//! An entry sought by a key, a value and its owner is given to its owner and to
//! no other, however the owner is asked for and wherever the statement is
//! walked from (ledger L-2732). `.. WITH p, m MATCH (n:L)-[:R1]->(:C {k: m.c})
//! WHERE n.a = 'x' AND n.u = m.u AND EXISTS { MATCH (p)-[:R2]->(n) }`: two
//! owners here have entries of one `:C` and one `u`, so a test that isn't
//! asked hands out another's. Every answer is worked out by hand.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

/// The statement's rows of integers and nulls, in one order.
fn rows(g: &Graph, q: &str) -> Result<Vec<Vec<Option<i64>>>, String> {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let r = run_query(g, &parsed, BTreeMap::new()).map_err(|e| format!("{e:?}"))?;
    let int = |v: &Value| match v {
        Value::Int(i) => Some(*i),
        Value::Null => None,
        other => panic!("`{q}` answered {other:?}"),
    };
    let mut out: Vec<Vec<Option<i64>>> = r.rows.iter().map(|r| r.iter().map(int).collect()).collect();
    out.sort();
    Ok(out)
}

/// Whose an entry is, as statements ask it: the pattern from either end, bare,
/// in an `exists( )` and in both kinds of `EXISTS { }`.
const OWNED: [&str; 7] = [
    "EXISTS { MATCH (p)-[:R2]->(n) }",
    "EXISTS { (p)-[:R2]->(n) }",
    "exists((p)-[:R2]->(n))",
    "(p)-[:R2]->(n)",
    "EXISTS { MATCH (n)<-[:R2]-(p) }",
    "(n)<-[:R2]-(p)",
    "EXISTS { (n)<-[:R2]-(:P {k: p.k}) }",
];

/// The statement in use past its `WITH p, m`: `{T}` the test of the owner.
const ENTRIES: &str = "MATCH (n:L)-[:R1]->(:C {k: m.c}) \
                       WHERE n.a = 'x' AND n.u = m.u AND n.k > 0 AND n.k < 1000 AND {T}";

/// Owners 1, 2 and 3 (`:P`), what is asked for 1 to 3 (`:M`, each a `c` and a
/// `u`), and entries (`:L`). Of the entries for `M` 1, all with `a` 'x', `u` 5
/// and the `:C` 7: 10 is owner 1's, 11 owner 2's, 17 both's and 16 nobody's.
/// For `M` 2, by the `:C` 8, 14 is owner 1's and 15 owner 2's; for `M` 3, by
/// the `u` 6, 13 is owner 1's. 12 is owner 1's with another `a`, 18 by another
/// `:C`. `R4` is a second way to have one: owner 2 has 10 by it, owner 1 has 16.
/// A hundred more are owner 3's.
fn owners(keys: &[&str]) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let node = |label: &str, props: &[(&str, Value)]| {
        let m: BTreeMap<String, Value> = props.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
        g.create_node(&[label.to_string()], &m).expect("node")
    };
    let rel = |a: u64, t: &str, b: u64| g.create_rel(a, t, b, &BTreeMap::new()).expect("relationship");
    let i = Value::Int;
    let p: Vec<u64> = (1..=3).map(|k| node("P", &[("k", i(k))])).collect();
    for (k, c, u) in [(1, 7, 5), (2, 8, 5), (3, 7, 6)] {
        node("M", &[("k", i(k)), ("c", i(c)), ("u", i(u))]);
    }
    let c: BTreeMap<i64, u64> = (7..=9).map(|k| (k, node("C", &[("k", i(k))]))).collect();
    let entry = |k: i64, a: &str, u: i64, by: i64, of: &[usize]| {
        let n = node("L", &[("k", i(k)), ("a", Value::Str(a.into())), ("u", i(u))]);
        rel(n, "R1", c[&by]);
        for o in of {
            rel(p[*o - 1], "R2", n);
        }
        n
    };
    let ten = entry(10, "x", 5, 7, &[1]);
    entry(11, "x", 5, 7, &[2]);
    entry(12, "y", 5, 7, &[1]);
    entry(13, "x", 6, 7, &[1]);
    entry(14, "x", 5, 8, &[1]);
    entry(15, "x", 5, 8, &[2]);
    let sixteen = entry(16, "x", 5, 7, &[]);
    entry(17, "x", 5, 7, &[1, 2]);
    entry(18, "x", 5, 9, &[1]);
    for k in 100..200 {
        entry(k, "z", 0, 9, &[3]);
    }
    rel(p[1], "R4", ten);
    rel(p[0], "R4", sixteen);
    for (label, key) in [("P", "k"), ("M", "k")].into_iter().chain(keys.iter().filter_map(|k| k.split_once('.'))) {
        let q = format!("CREATE INDEX {}_{key} FOR (x:{label}) ON (x.{key})", label.to_lowercase());
        run_stmt(&g, &parse_any(&q).expect("parse"), BTreeMap::new()).expect("the index");
    }
    g
}

type Asked = (String, String, Vec<Vec<Option<i64>>>);

fn of(rows: &[&[i64]]) -> Vec<Vec<Option<i64>>> {
    rows.iter().map(|r| r.iter().map(|v| Some(*v)).collect()).collect()
}

/// Each way to ask it and its rows worked out by hand, sorted.
fn asked() -> Vec<Asked> {
    let one = |p: i64, m: i64| format!("MATCH (p:P {{k: {p}}}) MATCH (m:M {{k: {m}}}) WITH p, m ");
    let each = "UNWIND [1, 2, 3] AS i MATCH (p:P {k: i}) WITH p MATCH (m:M {k: 1}) WITH p, m ";
    let every = "UNWIND [1, 2] AS i UNWIND [1, 2, 3] AS j MATCH (p:P {k: i}) MATCH (m:M {k: j}) WITH p, m ";
    let mut out: Vec<Asked> = Vec::new();
    let by_a_key: [(i64, i64, &[&[i64]]); 7] = [
        (1, 1, &[&[10], &[17]]),
        (2, 1, &[&[11], &[17]]),
        (3, 1, &[]),
        (1, 2, &[&[14]]),
        (2, 2, &[&[15]]),
        (1, 3, &[&[13]]),
        (2, 3, &[]),
    ];
    for test in OWNED {
        let entries = ENTRIES.replace("{T}", test);
        let mut ask = |what: &str, q: String, want: &[&[i64]]| out.push((format!("{what}, {test}"), q, of(want)));
        for (p, m, want) in by_a_key {
            ask("one owner by a key", format!("{}{entries} RETURN n.k AS k", one(p, m)), want);
            ask("under a LIMIT", format!("{}{entries} RETURN n.k AS k LIMIT 100", one(p, m)), want);
            ask("in an order", format!("{}{entries} RETURN n.k AS k ORDER BY n.k DESC LIMIT 5", one(p, m)), want);
            ask("distinct", format!("{}{entries} RETURN DISTINCT n.k AS k", one(p, m)), want);
            ask("collected", format!("{}{entries} WITH collect(n.k) AS l UNWIND l AS k RETURN k", one(p, m)), want);
            ask("counted", format!("{}{entries} RETURN count(n) AS n", one(p, m)), &[&[want.len() as i64]]);
        }
        ask("several owners", format!("{each}{entries} RETURN p.k AS p, n.k AS k"), &[&[1, 10], &[1, 17], &[2, 11], &[2, 17]]);
        ask("several owners, counted", format!("{each}{entries} RETURN p.k AS p, count(n) AS n"), &[&[1, 2], &[2, 2]]);
        ask(
            "several owners, several asked for",
            format!("{every}{entries} RETURN p.k AS p, m.k AS m, n.k AS k"),
            &[&[1, 1, 10], &[1, 1, 17], &[1, 2, 14], &[1, 3, 13], &[2, 1, 11], &[2, 1, 17], &[2, 2, 15]],
        );
        // Counted past a WITH that keeps the entry's `:C` and lets the owner go.
        let from_its_c = format!(
            "{}MATCH (c:C {{k: m.c}}) WITH p, c MATCH (c)<-[:R1]-(n) WHERE {test} WITH c, count(n) AS n RETURN n",
            one(2, 2)
        );
        ask("counted where the owner is let go of", from_its_c, &[&[1]]);
        ask(
            "optional, of one with none",
            format!("{}OPTIONAL {entries} RETURN m.k AS m, count(n) AS n", one(3, 1)),
            &[&[1, 0]],
        );
    }
    let by_a_test: [(&str, &str, &[i64], &[i64]); 6] = [
        ("either of two", "(EXISTS { MATCH (p)-[:R2]->(n) } OR EXISTS { MATCH (p)-[:R4]->(n) })", &[10, 16, 17], &[10, 11, 17]),
        ("either of two, bare", "((p)-[:R2]->(n) OR (p)-[:R4]->(n))", &[10, 16, 17], &[10, 11, 17]),
        ("both of two", "EXISTS { (p)-[:R2]->(n) } AND EXISTS { (p)-[:R4]->(n) }", &[], &[]),
        ("not the owner's", "NOT EXISTS { (p)-[:R2]->(n) }", &[11, 16], &[10, 16]),
        ("not the owner's, bare", "NOT (p)-[:R2]->(n)", &[11, 16], &[10, 16]),
        ("no test, the control", "true", &[10, 11, 16, 17], &[10, 11, 16, 17]),
    ];
    for (what, test, first, second) in by_a_test {
        let entries = ENTRIES.replace("{T}", test);
        for (p, want) in [(1, first), (2, second)] {
            let want = want.iter().map(|k| vec![Some(*k)]).collect();
            out.push((format!("{what}, owner {p}"), format!("{}{entries} RETURN n.k AS k", one(p, 1)), want));
        }
    }
    // The owner by a key of the pattern's own, which can find the entry.
    let by_its_key: [(i64, &[&[i64]]); 2] = [(1, &[&[10], &[17]]), (2, &[&[11], &[17]])];
    for (p, want) in by_its_key {
        let mine = format!("EXISTS {{ (n)<-[:R2]-(:P {{k: {p}}}) }}");
        let q = format!("MATCH (m:M {{k: 1}}) WITH m {} RETURN n.k AS k", ENTRIES.replace("{T}", &mine));
        out.push((format!("by the owner's own key, owner {p}"), q, of(want)));
    }
    out
}

/// The keys of the entries and of what they point at, each declared or not.
fn every_choice_of_keys() -> Vec<Vec<&'static str>> {
    (0..8u8)
        .map(|n| ["L.a", "L.u", "C.k"].into_iter().enumerate().filter(|(i, _)| (n >> i) & 1 == 1).map(|(_, k)| k).collect())
        .collect()
}

/// `g` with the columnar roads or without, on one thread or on several.
fn as_set(g: &Graph, columnar: bool, workers: bool) {
    g.set_columnar_scans(columnar);
    g.set_parallel_min_rows(if workers { 2 } else { 256 });
    g.set_exec(workers.then(|| Arc::new(TestExec(4)) as Arc<dyn engram_graph::ScopedExec>));
}

#[test]
fn an_owner_reads_its_own_entries() {
    let asked = asked();
    for keys in every_choice_of_keys() {
        let g = owners(&keys);
        for (columnar, workers) in [(true, false), (false, false), (true, true), (false, true)] {
            as_set(&g, columnar, workers);
            for (what, q, want) in &asked {
                assert_eq!(
                    rows(&g, q).as_ref(),
                    Ok(want),
                    "{what}; keys {keys:?}, columnar {columnar}, workers {workers}: `{q}`"
                );
            }
        }
    }
}

/// A LIMIT under the entries there are keeps the owner's, whichever.
#[test]
fn a_small_limit_keeps_the_owners() {
    for keys in every_choice_of_keys() {
        let g = owners(&keys);
        for (columnar, workers) in [(true, false), (false, false), (true, true), (false, true)] {
            as_set(&g, columnar, workers);
            for test in OWNED {
                for (p, mine) in [(1, [10, 17]), (2, [11, 17])] {
                    let q = format!(
                        "MATCH (p:P {{k: {p}}}) MATCH (m:M {{k: 1}}) WITH p, m {} RETURN n.k AS k LIMIT 1",
                        ENTRIES.replace("{T}", test)
                    );
                    let got = rows(&g, &q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
                    assert!(
                        matches!(got.as_slice(), [row] if matches!(row.as_slice(), [Some(k)] if mine.contains(k))),
                        "{got:?}; keys {keys:?}, columnar {columnar}, workers {workers}: `{q}`"
                    );
                }
            }
        }
    }
}

/// A write takes the owner's entries and no other, by what is stored after it.
#[test]
fn an_owner_writes_its_own_entries() {
    let own = "MATCH (p:P {k: 2}) MATCH (m:M {k: 1}) WITH p, m ";
    let both = "UNWIND [1, 2] AS i MATCH (p:P {k: i}) WITH p MATCH (m:M {k: 1}) WITH p, m ";
    let either = "(EXISTS { MATCH (p)-[:R2]->(n) } OR EXISTS { MATCH (p)-[:R4]->(n) })";
    let mut writes: Vec<(&str, &str, Vec<i64>)> = Vec::new();
    for test in OWNED {
        writes.push((own, test, vec![11, 17]));
        writes.push((both, test, vec![10, 11, 17]));
    }
    writes.push((own, either, vec![10, 11, 17]));
    writes.push((own, "NOT EXISTS { (p)-[:R2]->(n) }", vec![10, 16]));
    for keys in every_choice_of_keys() {
        for columnar in [true, false] {
            for (before, test, want) in &writes {
                let g = owners(&keys);
                as_set(&g, columnar, false);
                let q = format!("{before}{} SET n.seen = 1", ENTRIES.replace("{T}", test));
                assert_eq!(rows(&g, &q), Ok(vec![]), "`{q}`");
                let seen = rows(&g, "MATCH (n:L) WHERE n.seen = 1 RETURN n.k AS k");
                let want: Vec<Vec<Option<i64>>> = want.iter().map(|k| vec![Some(*k)]).collect();
                assert_eq!(seen, Ok(want), "keys {keys:?}, columnar {columnar}: `{q}`");
            }
        }
    }
}
