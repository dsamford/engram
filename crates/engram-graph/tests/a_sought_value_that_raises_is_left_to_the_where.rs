//! A value a statement seeks by, where it raises, is left to the WHERE
//! (ledger L-2289).
//!
//! A seek computes the value it seeks by before any row is judged. `MATCH
//! (c:Company) WHERE c.legalName = 'none' AND c.sector = 10 / $zero` has a
//! conjunct that is False of every row, which by the AND's rule (ledger
//! L-2251) hides the other's division by zero: the statement answers no
//! row. The seek let the error out, and which statements it refused
//! followed the store and the statement's spelling, not its meaning: with
//! `sector` declared, in either order of the conjuncts; with nothing
//! declared, only where the raising equality was written first; under the
//! seek floor, on one lane of two.
//!
//! Neo4j 5.26.27 refuses such a statement where its planner seeks by an
//! index on the property (the library session's measurement, 2026-11-12:
//! a NodeIndexSeek under a Filter, the sought value computed first). That
//! is its plan's order, not its AND's rule, and it is said in the book as a
//! difference. Here a seek is a choice of road and never a new failure.
//!
//! Every statement is asked on eight graphs: a label under the seek floor
//! and one over it; the sought properties declared or not; the columnar
//! scans on or off.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn answer(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, String> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let params = BTreeMap::from([("zero".to_string(), Value::Int(0))]);
    run_query(g, &q, params).map(|r| r.rows).map_err(|e| e.to_string())
}

/// `members` companies, `k` from 1: `sector` is `k % 7`, `legalName` is
/// `name<k>`. With `declared`, range indexes on `sector`, `k` and
/// `legalName`.
fn estate(members: i64, declared: bool, columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let load = format!(
        "UNWIND range(1, {members}) AS i CREATE (:Company {{k: i, sector: i % 7, legalName: 'name' + toString(i)}})"
    );
    answer(&g, &load).unwrap_or_else(|e| panic!("{load}: {e}"));
    if declared {
        for ddl in [
            "CREATE INDEX company_sector FOR (n:Company) ON (n.sector)",
            "CREATE INDEX company_k FOR (n:Company) ON (n.k)",
            "CREATE INDEX company_name FOR (n:Company) ON (n.legalName)",
        ] {
            run_stmt(&g, &parse_any(ddl).unwrap_or_else(|e| panic!("parse {ddl}: {e}")), BTreeMap::new())
                .unwrap_or_else(|e| panic!("{ddl}: {e:?}"));
        }
    }
    g.set_columnar_scans(columnar);
    g
}

/// The eight graphs, each named.
fn estates() -> Vec<(String, Graph)> {
    let mut out = Vec::new();
    for members in [100i64, 2_000] {
        for declared in [false, true] {
            for columnar in [true, false] {
                out.push((
                    format!("{members} members, declared {declared}, columnar {columnar}"),
                    estate(members, declared, columnar),
                ));
            }
        }
    }
    out
}

/// A conjunct that is False of every company, beside a sought value that
/// raises: an equality, either way round; an IN; a list predicate in the
/// guard's place; a range and a prefix.
const HIDDEN: [&str; 9] = [
    "false AND n.sector = 10 / $zero",
    "n.sector = 10 / $zero AND false",
    "n.legalName = 'no-such-value-zz' AND n.sector = 10 / $zero",
    "n.sector = 10 / $zero AND n.legalName = 'no-such-value-zz'",
    "n.legalName = 'no-such-value-zz' AND n.sector IN [10 / $zero]",
    "any(x IN [] WHERE n.legalName = x) AND n.sector = 10 / $zero",
    "n.legalName = 'no-such-value-zz' AND n.k > 10 / $zero",
    "n.k > 10 / $zero AND n.legalName = 'no-such-value-zz'",
    "n.sector = 10 / $zero AND n.legalName STARTS WITH 'no-such-prefix-zz'",
];

/// The statements a predicate is asked through.
const FORMS: [(&str, &str, &str); 3] = [
    ("count", "MATCH (n:Company) WHERE {P} RETURN count(n) AS c", "[[Int(0)]]"),
    ("projection", "MATCH (n:Company) WHERE {P} RETURN n.k AS k ORDER BY k", "[]"),
    ("write", "MATCH (n:Company) WHERE {P} SET n.seen = true RETURN count(n) AS c", "[[Int(0)]]"),
];

/// HIDDEN BY A CONJUNCT THAT IS FALSE, ON EVERY GRAPH: no row, and no
/// error. FAILING FIRST: refused with a division by zero where the sought
/// key was declared, where the raising equality stood first, and on the
/// columnar lane under the seek floor.
#[test]
fn a_sought_value_that_raises_beside_a_false_conjunct_answers_no_row() {
    for (which, g) in estates() {
        for p in HIDDEN {
            for (form, statement, want) in FORMS {
                let q = statement.replace("{P}", p);
                // Twice: the second asking finds what the first built.
                for asking in 1..=2 {
                    let got = answer(&g, &q).map(|rows| format!("{rows:?}"));
                    assert_eq!(got, Ok(want.to_string()), "{which}, {form}, `{p}`, asking {asking}");
                }
            }
        }
    }
}

/// WHERE NO CONJUNCT IS FALSE OF A ROW IT STILL RAISES, ON EVERY GRAPH:
/// alone, and beside a conjunct that is true of one company.
#[test]
fn a_sought_value_that_raises_where_nothing_hides_it_still_raises() {
    for (which, g) in estates() {
        for p in [
            "n.sector = 10 / $zero",
            "n.sector IN [10 / $zero]",
            "n.k > 10 / $zero",
            "n.legalName = 'name7' AND n.sector = 10 / $zero",
            "n.sector = 10 / $zero AND n.legalName = 'name7'",
            "n.legalName = 'name7' AND n.k > 10 / $zero",
        ] {
            for (form, statement, _) in FORMS {
                let q = statement.replace("{P}", p);
                let got = answer(&g, &q);
                assert!(
                    matches!(&got, Err(e) if e.contains("division by zero")),
                    "{which}, {form}, `{p}`: {got:?}"
                );
            }
        }
    }
}

/// THE SEEK IS STILL TAKEN WHERE ITS VALUE DOES NOT RAISE: the same shapes
/// with a zero that is not one answer by their keys.
#[test]
fn a_sought_value_that_does_not_raise_is_sought_as_before() {
    for (which, g) in estates() {
        let q = parse_statement("MATCH (n:Company) WHERE n.legalName = 'name7' AND n.sector = 14 / $two RETURN n.k AS k")
            .expect("parse");
        let params = BTreeMap::from([("two".to_string(), Value::Int(2))]);
        let rows = run_query(&g, &q, params).unwrap_or_else(|e| panic!("{which}: {e:?}")).rows;
        // Company 7's sector is 7 % 7 = 0, and 14 / 2 is 7: no row.
        assert_eq!(rows, Vec::<Vec<Value>>::new(), "{which}");
        let q = parse_statement("MATCH (n:Company) WHERE n.legalName = 'name8' AND n.sector = 2 / $two RETURN n.k AS k")
            .expect("parse");
        let params = BTreeMap::from([("two".to_string(), Value::Int(2))]);
        let rows = run_query(&g, &q, params).unwrap_or_else(|e| panic!("{which}: {e:?}")).rows;
        // Company 8's sector is 1, and 2 / 2 is 1.
        assert_eq!(rows, [[Value::Int(8)]], "{which}");
    }
}
