//! A SET COUNTED STRAIGHT BEHIND ITS WITH: `MATCH .. WITH DISTINCT a RETURN count(a)` goes by the road that
//! takes the same with another WITH between, over whatever names; the shapes near it give the general plan's
//! rows, or are refused as it refuses them.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::parse_any;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const TAKEN: &str = "interp.pipeline a carried set aggregated in its RETURN";

fn answer(g: &Graph, src: &str) -> Result<Vec<String>, String> {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).map(|r| r.rows.iter().map(|row| format!("{row:?}")).collect()).map_err(|e| e.to_string())
}

/// `src`, held to the general plan's; and whether the columns answered it.
fn asked(g: &Graph, src: &str) -> (Result<Vec<String>, String>, bool) {
    g.set_columnar_scans(false);
    let general = answer(g, src);
    g.set_columnar_scans(true);
    let (rows, c) = engram_observe::with_counters(|| answer(g, src));
    assert_eq!(rows.is_err(), general.is_err(), "refused by one road alone: `{src}`: {rows:?} and {general:?}");
    if rows.is_ok() {
        assert_eq!(rows, general, "not the general plan's: `{src}`");
    }
    (rows, c.get(TAKEN).copied().unwrap_or(0) > 0)
}

/// Twelve who know the next, the one after it and, some, one twice; each of one of three crews.
fn a_ring(who: &str, knows: &str) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for src in [
        format!("UNWIND range(0, 11) AS i CREATE (:{who} {{no: i, crew: i % 3}})"),
        format!("UNWIND range(0, 11) AS i UNWIND [1, 2] AS d MATCH (a:{who} {{no: i}}), (b:{who} {{no: (i + d) % 12}}) CREATE (a)-[:{knows}]->(b)"),
        format!("MATCH (a:{who} {{no: 1}}), (b:{who} {{no: 2}}) CREATE (b)-[:{knows}]->(a)"),
    ] {
        answer(&g, &src).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    }
    g
}

#[test]
fn a_set_aggregated_in_its_return_takes_the_columns_whatever_its_names() {
    for (who, knows) in [("Person", "KNOWS"), ("Sailor", "BERTHS_BESIDE")] {
        let g = a_ring(who, knows);
        let within = format!("MATCH (a:{who} {{no: 0}})-[:{knows}*1..2]-(b:{who}) WHERE a <> b WITH DISTINCT b");
        let next = format!("MATCH (a:{who})-[:{knows}]-(b:{who}) WHERE a.no < 3 WITH DISTINCT b");
        for returned in [
            "count(b) AS n",
            "count(*) AS n",
            "b.crew AS crew, count(b) AS n ORDER BY n DESC, crew",
            "b.crew AS crew, sum(b.no) AS s, min(b.no) AS low ORDER BY crew SKIP 1 LIMIT 1",
        ] {
            for behind in [&within, &next] {
                let src = format!("{behind} RETURN {returned}");
                assert!(asked(&g, &src).1, "the general plan walked it: `{src}`");
            }
        }
        let (rows, _) = asked(&g, &format!("{within} RETURN count(b) AS n"));
        assert_eq!(rows, Ok(vec!["[Int(8)]".to_string()]), "each within two steps once");
    }
}

#[test]
fn the_shapes_near_it_are_answered_as_the_general_plan_answers_them() {
    let g = a_ring("Person", "KNOWS");
    let first = "MATCH (a:Person)-[:KNOWS]-(b:Person) WHERE a.no < 3";
    for src in [
        format!("{first} WITH b RETURN count(b) AS n"),
        format!("{first} WITH DISTINCT b WHERE b.no > 2 RETURN count(b) AS n"),
        format!("{first} WITH DISTINCT b ORDER BY b.no LIMIT 2 RETURN count(b) AS n"),
        format!("{first} WITH DISTINCT b.crew AS c RETURN count(c) AS n"),
        format!("{first} WITH DISTINCT b AS other RETURN count(other) AS n"),
        format!("{first} WITH DISTINCT * RETURN count(b) AS n"),
        "MATCH (b:Person) WITH DISTINCT b RETURN count(b) AS n".to_string(),
        format!("{first} WITH DISTINCT b RETURN count(b) AS n, a.no AS gone"),
    ] {
        let (_, taken) = asked(&g, &src);
        assert!(!taken, "taken by a road that isn't for it: `{src}`");
    }
}
