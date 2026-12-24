//! Every way a pattern's start is answered counts one kind (ledger L-2195):
//! the seed sites of each lane count the anchor they adopt, one counter a
//! kind, so PROFILE's per-kind wins and EXPLAIN's described anchors are the
//! same names. One statement per kind on the general lane (the columnar
//! lane off), and the seeks again with the columnar lane on; and each kind
//! counted is one the statement's described attempts list
//! (`anchor_attempts`), the first of them the one that answered.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const EMPTY: &str = "interp.a start whose map holds a null matched nothing unread";
const NO_MEMBER: &str = "interp.seed answered empty: a label it requires holds no node";
const MARKER: &str = "interp.seed answered from a constraint's markers";
const DECLARED: &str = "interp.seed answered by a declared index";
const MOST_SELECTIVE: &str = "interp.seed answered by the most selective declared index";
const UNDECLARED: &str = "interp.seed answered by an undeclared key's index";
const BY_ID: &str = "interp.seed looked its start up by its id";
const TRIGRAM: &str = "interp.seed answered by a trigram index";
const EXISTS_END: &str = "interp.seed answered from an existence probe's end";
const RELS: &str = "interp.seed drove from the relationship partition";
const LABEL: &str = "interp.seed walked its label";
const ALL_NODES: &str = "interp.seed walked every node";

const KINDS: [&str; 12] = [
    EMPTY, NO_MEMBER, MARKER, DECLARED, MOST_SELECTIVE, UNDECLARED, BY_ID, TRIGRAM, EXISTS_END, RELS, LABEL,
    ALL_NODES,
];

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

/// The kinds a statement counted, and its rows.
fn kinds_of(g: &Graph, src: &str) -> (BTreeSet<&'static str>, Vec<Vec<Value>>) {
    let (r, trace) = engram_observe::with_trace(|| rows(g, src));
    let c = trace.counters();
    let fired = KINDS
        .iter()
        .copied()
        .filter(|k| c.get(*k).copied().unwrap_or(0) > 0)
        .collect();
    (fired, r)
}

/// 2,000 people (past the seek's 512-member floor) with two declared keys, a
/// uniqueness constraint, a trigram index and an undeclared key; 50 robots,
/// their key declared (an existence probe's end must be); a hundred KNOWS and
/// fifty OWNS relationships.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(&g, "CREATE INDEX person_pid FOR (n:Person) ON (n.pid)");
    ddl(&g, "CREATE INDEX person_team FOR (n:Person) ON (n.team)");
    ddl(&g, "CREATE CONSTRAINT person_email FOR (n:Person) REQUIRE n.email IS UNIQUE");
    ddl(&g, "CREATE TRIGRAM INDEX person_bio FOR (n:Person) ON (n.bio)");
    ddl(&g, "CREATE INDEX robot_rid FOR (n:Robot) ON (n.rid)");
    rows(
        &g,
        "UNWIND range(0, 1999) AS i CREATE (:Person {pid: i, team: i % 100, email: 'e' + toString(i), \
         name: 'p' + toString(i), bio: 'writes about topic' + toString(i)})",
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

/// One statement a kind, the kinds it counts, and the rows it answers.
const BATTERY: [(&str, &[&str], usize); 13] = [
    ("MATCH (n:Person {pid: 7}) RETURN n.name", &[DECLARED], 1),
    ("MATCH (n:Person) WHERE n.pid = 7 RETURN n.name", &[DECLARED], 1),
    ("MATCH (n:Person {pid: 7, team: 7}) RETURN n.name", &[MOST_SELECTIVE], 1),
    ("MATCH (n:Person {email: 'e7'}) RETURN n.name", &[MARKER], 1),
    ("MATCH (n:Person {name: 'p7'}) RETURN n.pid", &[UNDECLARED], 1),
    ("MATCH (n:Person) WHERE n.bio =~ '.*topic77.*' RETURN n.pid", &[TRIGRAM], 11),
    ("MATCH (n:Person) WHERE n.name ENDS WITH '77' RETURN n.pid", &[LABEL], 20),
    ("MATCH (n) WHERE n.rid > 40 RETURN n.rid", &[ALL_NODES], 9),
    ("MATCH (n) WHERE id(n) = 3 RETURN n.pid", &[BY_ID], 1),
    ("MATCH ()-[r:KNOWS]->() RETURN r.since", &[RELS], 100),
    ("MATCH (n:Ghost {x: 1}) RETURN n", &[NO_MEMBER], 0),
    // The probe's own walk counts its start: the robot, by its declared key.
    ("MATCH (n:Person) WHERE EXISTS { (n)-[:WADES_IN]->(:Robot {rid: 3}) } RETURN n.pid", &[EXISTS_END, DECLARED], 1),
    // A writing statement's match is the materialising seed's.
    ("OPTIONAL MATCH (n:Person {pid: null}) CREATE (:Log {found: n IS NULL})", &[EMPTY], 0),
];

#[test]
fn each_start_on_the_general_lane_counts_the_kind_that_answered_it() {
    let g = corpus();
    g.set_columnar_scans(false);
    let mut wrong = Vec::new();
    for (src, want, n) in BATTERY {
        let (fired, r) = kinds_of(&g, src);
        assert_eq!(r.len(), n, "`{src}` answers {n} row(s): {r:?}");
        let want: BTreeSet<&str> = want.iter().copied().collect();
        if fired != want {
            wrong.push(format!("`{src}`: want {want:?}, counted {fired:?}"));
        }
    }
    assert!(wrong.is_empty(), "kinds counted wrong:\n{}", wrong.join("\n"));
}

/// Seeks the columnar lane answers, the kind each counts, and its rows.
const COLUMNAR: [(&str, &str, usize); 5] = [
    ("MATCH (n:Person) WHERE n.pid = 7 RETURN count(n)", DECLARED, 1),
    ("MATCH (n:Person) WHERE n.pid = 7 AND n.team = 7 RETURN n.name", MOST_SELECTIVE, 1),
    ("MATCH (n:Person) WHERE n.email = 'e7' RETURN n.name", MARKER, 1),
    ("MATCH (n:Person) WHERE n.bio =~ '.*topic77.*' RETURN count(n)", TRIGRAM, 1),
    // A null in the map is an equality no node holds: answered empty, the
    // label unread.
    ("OPTIONAL MATCH (n:Person {pid: null}) RETURN n", EMPTY, 1),
];

#[test]
fn a_seek_on_the_columnar_lane_counts_the_same_kind() {
    let g = corpus();
    let mut wrong = Vec::new();
    for (src, want, n) in COLUMNAR {
        let (fired, r) = kinds_of(&g, src);
        assert_eq!(r.len(), n, "`{src}` answers {n} row(s): {r:?}");
        if fired != BTreeSet::from([want]) {
            wrong.push(format!("`{src}`: want {{{want}}}, counted {fired:?}"));
        }
    }
    assert!(wrong.is_empty(), "kinds counted wrong:\n{}", wrong.join("\n"));
}

/// The attempts the statement's paths are described by, their kinds'
/// counters, a list per path.
fn described(g: &Graph, src: &str) -> Vec<Vec<&'static str>> {
    engram_graph::interp::anchor_attempts_for_test(g, src, &BTreeMap::new())
        .unwrap_or_else(|e| panic!("describe `{src}`: {e}"))
}

#[test]
fn each_kind_counted_is_one_the_statement_describes_and_the_first_described_answers() {
    let g = corpus();
    let mut shapes: Vec<(&str, &str)> = BATTERY.iter().map(|(s, w, _)| (*s, w[0])).collect();
    shapes.extend(COLUMNAR.iter().map(|(s, w, _)| (*s, *w)));
    let mut wrong = Vec::new();
    for columnar in [false, true] {
        g.set_columnar_scans(columnar);
        for (src, first) in &shapes {
            let listed = described(&g, src);
            let all: BTreeSet<&str> = listed.iter().flatten().copied().collect();
            let (fired, _) = kinds_of(&g, src);
            if !fired.is_subset(&all) {
                wrong.push(format!(
                    "columnar {columnar}: `{src}` counted {fired:?}, not all described in {listed:?}"
                ));
            }
            if listed.first().and_then(|p| p.first()) != Some(first) {
                wrong.push(format!(
                    "columnar {columnar}: `{src}` described {listed:?}, its first attempt not {first}"
                ));
            }
        }
    }
    g.set_columnar_scans(true);
    assert!(wrong.is_empty(), "described and counted differ:\n{}", wrong.join("\n"));
}
