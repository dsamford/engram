//! A statement refused as its columns are first read is refused once they are held, and with the same words; one that
//! answers, answers the same. Conditions that raise are put before and behind others that hide them, or that are false
//! of every node, and each statement is asked cold, and then until its columns are held, by every road that judges a
//! label's nodes over held columns.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Result<Vec<Vec<Value>>, String>;

const REEDS: i64 = 4_300;

/// What tells that a road judged over the columns the cache holds.
const OVER_HELD: [&str; 4] = [
    "interp.columnar projection predicate evaluated column-at-a-time",
    "interp.columnar aggregate counted over cached columns",
    "interp.seed column filter evaluated column-at-a-time",
    "interp.columnar stage predicate evaluated column-at-a-time",
];

const ROADS: [(&str, &str); 6] = [
    ("a projection", "MATCH (e:Reed) WHERE {} RETURN e.k AS k ORDER BY k"),
    ("its own columns", "MATCH (e:Reed) WHERE {} RETURN e.n AS n, e.t AS t ORDER BY n, t LIMIT 40"),
    ("a count", "MATCH (e:Reed) WHERE {} RETURN count(e) AS c"),
    ("groups", "MATCH (e:Reed) WHERE {} RETURN e.n AS n, count(e.p) AS c ORDER BY n"),
    ("a filter", "MATCH (e:Reed), (o:One) WHERE {} AND e.n >= o.n RETURN e.k AS k ORDER BY k"),
    ("a stage", "MATCH (e:Reed) WHERE {} WITH e ORDER BY e.k DESC LIMIT 20 RETURN e.k AS k"),
];

/// False of every reed, false of some, and unknown.
const OTHERS: [&str; 8] = [
    "e.n < 0",
    "e.n > 50",
    "(e.n < 0 AND e.k > 7)",
    "e.n < 5",
    "NOT e.n IN [0, 3, 6]",
    "(null OR e.n < 0)",
    "(null AND e.n > 50)",
    "e.p IS NULL",
];
/// Raised whatever a reed holds, though another condition is false of it.
const OF_THE_STATEMENT: [&str; 6] = [
    "1",
    "'a'",
    "(e.n > 100 OR 2)",
    "NOT 3",
    "e.p = $nobody_gave",
    "coalesce(e.q, $nobody_gave) = 1",
];
/// Raised for some reeds, and hidden where another condition is false of them; the last for none.
const OF_A_VALUE: [&str; 4] = [
    "e.t",
    "(e.t OR e.n > 8)",
    "toString(e.q) >= 'b'",
    "CASE WHEN e.n > 100 THEN $nobody_gave ELSE true END",
];

fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for k in 0..REEDS {
        let mut props = BTreeMap::from([
            ("k".to_string(), Value::Int(k)),
            ("n".to_string(), Value::Int(k % 10)),
            // Three hold a number, and their `n` is 0, 3 and 6.
            ("t".to_string(), if k % 1_433 == 700 { Value::Int(1) } else { Value::Bool(k % 3 == 0) }),
        ]);
        if k % 4 > 0 {
            props.insert("p".to_string(), Value::Int(k % 5));
        }
        if k % 7 > 0 {
            let q = if k % 1_400 == 900 { Value::List(vec![Value::Int(1)].into()) } else { Value::Str("bc".into()) };
            props.insert("q".to_string(), q);
        }
        g.create_node(&["Reed".to_string()], &props).expect("a reed");
    }
    g.create_node(&["One".to_string()], &BTreeMap::from([("n".to_string(), Value::Int(0))])).expect("a node");
    g.set_columnar_scans(true);
    g
}

fn ask(g: &Graph, q: &str) -> (Rows, BTreeMap<String, u64>) {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &parsed, BTreeMap::new()));
    (r.map(|r| r.rows).map_err(|e| format!("{e:?}")), c)
}

/// Every column let go of.
fn cold(g: &Graph) {
    g.set_prop_column_budget(0);
    g.set_prop_column_budget(1 << 30);
}

#[test]
fn a_refusal_doesnt_depend_on_what_the_cache_holds() {
    let g = estate();
    let mut every: Vec<(String, bool)> = Vec::new();
    for other in OTHERS {
        for (raise, of_the_statement) in [(OF_THE_STATEMENT.as_slice(), true), (OF_A_VALUE.as_slice(), false)] {
            for raising in raise {
                every.push((format!("{other} AND {raising}"), of_the_statement));
                every.push((format!("{raising} AND {other}"), of_the_statement));
            }
        }
    }
    let (mut refused, mut answered, mut lost, mut over_held) = (0, 0, 0, 0);
    // Each of them by two of the roads, in turn, so that each road has every kind.
    for (at, (conditions, of_the_statement)) in every.iter().enumerate() {
        for (road, statement) in [ROADS[at % 6], ROADS[(at / 6 + at + 3) % 6]] {
            let q = statement.replace("{}", conditions);
            cold(&g);
            let (first, _) = ask(&g, &q);
            for again in 1..=2 {
                let (warm, c) = ask(&g, &q);
                assert_eq!(warm, first, "{road}, asked again with its columns held, {again}: `{q}`");
                over_held += usize::from(OVER_HELD.iter().any(|name| c.contains_key(*name)) && again == 2);
            }
            // By the columns of the others alone, that a statement before it left: the first asking of this one.
            cold(&g);
            let warmed = statement.replace("{}", "coalesce(e.n, 0) < 0 AND coalesce(e.t, 0) = 7 AND e.p IS NULL AND coalesce(e.q, 0) = 7 AND coalesce(e.p, 0) = 9");
            for _ in 0..2 {
                ask(&g, &warmed).0.unwrap_or_else(|e| panic!("`{warmed}`: {e}"));
            }
            assert_eq!(ask(&g, &q).0, first, "{road}, its columns held by another statement: `{q}`");
            match first {
                Err(_) => {
                    refused += 1;
                    // What was answered once its columns were held: refused by a condition of the statement, behind one
                    // that is false of every reed.
                    lost += usize::from(*of_the_statement && ["e.n < 0", "e.n > 50"].iter().any(|f| conditions.contains(f)));
                }
                Ok(_) => answered += 1,
            }
        }
    }
    let told = format!("refused both ways {refused}, answered both ways {answered}, refused behind a false {lost}, over held columns {over_held}");
    println!("{told}");
    assert!(refused > 100 && answered > 30 && lost > 40 && over_held > 15, "the premise: {told}");
}
