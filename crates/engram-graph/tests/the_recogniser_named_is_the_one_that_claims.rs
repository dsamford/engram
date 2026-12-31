//! The recogniser EXPLAIN names for a statement is the one that claims it
//! (ledger L-2195): `may_claim` reads each recogniser's shape without running
//! anything, and each recogniser counts its claim, one counter a recogniser.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CLAIMED: &str = "interp.recogniser claimed: ";

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

/// The claims a statement counted.
fn claimed(g: &Graph, src: &str) -> BTreeSet<String> {
    let (_, trace) = engram_observe::with_trace(|| rows(g, src));
    trace
        .counters()
        .iter()
        .filter(|(k, n)| k.starts_with(CLAIMED) && **n > 0)
        .map(|(k, _)| k.clone())
        .collect()
}

fn named(g: &Graph, src: &str) -> Option<&'static str> {
    engram_graph::interp::may_claim_for_test(g, src).unwrap_or_else(|e| panic!("name `{src}`: {e}"))
}

/// 2,000 people with declared keys, 50 robots, a hundred KNOWS and fifty
/// OWNS relationships.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(&g, "CREATE INDEX person_pid FOR (n:Person) ON (n.pid)");
    ddl(&g, "CREATE INDEX person_team FOR (n:Person) ON (n.team)");
    rows(
        &g,
        "UNWIND range(0, 1999) AS i CREATE (:Person {pid: i, team: i % 100, name: 'p' + toString(i)})",
    );
    rows(&g, "UNWIND range(0, 49) AS i CREATE (:Robot {rid: i})");
    rows(
        &g,
        "UNWIND range(0, 99) AS i MATCH (a:Person {pid: i}), (b:Person {pid: i + 1}) \
         CREATE (a)-[:KNOWS {since: i}]->(b)",
    );
    rows(
        &g,
        "UNWIND range(0, 49) AS i MATCH (a:Person {pid: i}), (r:Robot {rid: i}) CREATE (a)-[:WADES_IN]->(r)",
    );
    g
}

const COUNT: &str = "a count from the label's statistics";
const HISTOGRAM: &str = "a relationship type histogram";
const AGGREGATE: &str = "a columnar aggregate";
const PROJECTION: &str = "a columnar projection";
const PIPELINE: &str = "the columnar pipeline";
const PAGE: &str = "a page in its index's order";

/// A statement each, the recogniser that claims it (`None`: the general
/// path). The vectorized recognisers and the columnar hop aggregate sit
/// behind the pipeline in the cascade: every shape here they recognise the
/// pipeline claims first, and the names hold that.
const BATTERY: &[(&str, Option<&str>)] = &[
    ("MATCH (n:Person) RETURN count(n)", Some(COUNT)),
    ("MATCH (n:Person) RETURN count(*)", Some(COUNT)),
    ("MATCH (a:Person)-[:KNOWS]->(b:Person) RETURN count(*)", Some(COUNT)),
    ("MATCH ()-[r]->() WITH type(r) AS t, count(*) AS n RETURN t, n ORDER BY t", Some(HISTOGRAM)),
    ("MATCH (n:Person) RETURN sum(n.pid) AS s", Some(AGGREGATE)),
    ("MATCH (n:Person) WHERE n.team = 3 RETURN count(n)", Some(AGGREGATE)),
    ("MATCH (n:Person) RETURN n.team AS t, count(*) AS c ORDER BY t LIMIT 3", Some(AGGREGATE)),
    ("MATCH (n:Person) WHERE n.pid < 5 RETURN n.name ORDER BY n.name", Some(PROJECTION)),
    ("MATCH (n:Person) RETURN n.pid ORDER BY n.name LIMIT 3", Some(PROJECTION)),
    // By a declared key, whose index the corpus's own MATCHes have made.
    ("MATCH (n:Person) RETURN n.name ORDER BY n.pid LIMIT 3", Some(PAGE)),
    ("MATCH (n:Person {pid: 3}) RETURN n.name", Some(PROJECTION)),
    // Two hops: past what the statistics count, though the count's shape.
    ("MATCH (a:Person)-[:KNOWS]->(b:Person)-[:WADES_IN]->(r:Robot) RETURN count(*)", Some(PIPELINE)),
    // The vectorized hop filter count's shape.
    ("MATCH (a:Person)-[:KNOWS]->(b:Person) WHERE b.team = 3 RETURN count(*)", Some(PIPELINE)),
    // The columnar hop aggregate's.
    ("MATCH (a:Person)-[:KNOWS]->(b:Person) RETURN a.team AS t, count(b) AS c ORDER BY t LIMIT 3", Some(PIPELINE)),
    // The vectorized hop top-k's.
    ("MATCH (a:Person)-[:KNOWS]->(b:Person) RETURN b.pid ORDER BY b.pid LIMIT 3", Some(PIPELINE)),
    ("MATCH (a:Person)-[:KNOWS]->(b:Person) RETURN a.pid, b.pid ORDER BY a.pid LIMIT 3", Some(PIPELINE)),
    ("MATCH (a:Person {pid: 3})-[:KNOWS]->(b:Person) RETURN b.pid", Some(PIPELINE)),
    ("MATCH (a:Person) OPTIONAL MATCH (a)-[:WADES_IN]->(r:Robot) RETURN a.pid, r.rid ORDER BY a.pid LIMIT 3", Some(PIPELINE)),
    ("MATCH (a:Person {pid: 3})-[:KNOWS*1..2]->(b:Person) RETURN count(DISTINCT b)", Some(PIPELINE)),
    // Two MATCH clauses, offered again fused into one.
    ("MATCH (a:Person) MATCH (a)-[:WADES_IN]->(r:Robot) RETURN count(*)", Some(PIPELINE)),
    ("MATCH (a:Person)-[:KNOWS]->(b:Person) RETURN 1 LIMIT 1", Some(PIPELINE)),
    ("UNWIND [1, 2, 3] AS x MATCH (a:Person {pid: x})-[:KNOWS]->(b:Person) RETURN b.pid ORDER BY b.pid LIMIT 2", None),
];

#[test]
fn the_recogniser_named_for_each_statement_is_the_one_that_claims_it() {
    let g = corpus();
    let mut wrong = Vec::new();
    for (src, want) in BATTERY {
        let want: Option<String> = want.map(|w| format!("{CLAIMED}{w}"));
        let name = named(&g, src).map(str::to_string);
        let fired = claimed(&g, src);
        let fired_one: Option<String> = match fired.len() {
            0 => None,
            1 => fired.iter().next().cloned(),
            _ => {
                wrong.push(format!("`{src}`: claimed more than once: {fired:?}"));
                continue;
            }
        };
        if name != want || fired_one != want {
            wrong.push(format!("`{src}`: want {want:?}, named {name:?}, claimed {fired_one:?}"));
        }
    }
    assert!(wrong.is_empty(), "named and claimed differ:\n{}", wrong.join("\n"));
}

/// And a page read from an index, which reads no column.
#[test]
fn with_the_columnar_lane_off_only_the_statistics_claim() {
    let g = corpus();
    g.set_columnar_scans(false);
    let mut wrong = Vec::new();
    for (src, want) in BATTERY {
        let want = want
            .filter(|w| *w == COUNT || *w == HISTOGRAM || *w == PAGE)
            .map(|w| format!("{CLAIMED}{w}"));
        let name = named(&g, src).map(str::to_string);
        let fired: BTreeSet<String> = claimed(&g, src);
        if name != want || fired != want.iter().cloned().collect::<BTreeSet<_>>() {
            wrong.push(format!("`{src}`: want {want:?}, named {name:?}, claimed {fired:?}"));
        }
    }
    g.set_columnar_scans(true);
    assert!(wrong.is_empty(), "named and claimed differ:\n{}", wrong.join("\n"));
}
