//! Repeated parts and selectors as they are written, over a small railway: its stations
//! and links are the ones Neo4j's manual shows its shortest paths by, and each answer
//! below can be read off the links by hand.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str, params: &[(&str, Value)]) -> Result<Vec<Vec<Value>>, String> {
    let q = parse_statement(src).map_err(|e| format!("{src}: {e}"))?;
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    run_query(g, &q, params).map(|r| r.rows).map_err(|e| e.to_string())
}

fn railway() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE (aco:Station {name: 'ASC'}), (bmv:Station {name: 'BMV'}), (cnm:Station {name: 'CNM'}), \
         (dtw:Station {name: 'DTW'}), (hby:Station {name: 'HBY'}), (psh:Station {name: 'PSH'}), \
         (wof:Station {name: 'WOF'}), (wop:Station {name: 'WOP'}), (wos:Station {name: 'WOS'}), \
         (aco)-[:LINK {distance: 7.25}]->(cnm), (aco)-[:LINK {distance: 11.29}]->(wop), \
         (aco)-[:LINK {distance: 14.75}]->(wos), (bmv)-[:LINK {distance: 31.14}]->(cnm), \
         (bmv)-[:LINK {distance: 6.16}]->(dtw), (bmv)-[:LINK {distance: 12.6}]->(wop), \
         (dtw)-[:LINK {distance: 5.64}]->(hby), (dtw)-[:LINK {distance: 6.03}]->(wof), \
         (dtw)-[:LINK {distance: 5.76}]->(wos), (psh)-[:LINK {distance: 4.16}]->(wop), \
         (wop)-[:LINK {distance: 3.71}]->(wos), (wof)-[:LINK {distance: 0.65}]->(wos)",
        &[],
    )
    .expect("made");
    g
}

/// The first column's values as text, sorted.
fn told(g: &Graph, src: &str, params: &[(&str, Value)]) -> Vec<String> {
    let rows = run(g, src, params).unwrap_or_else(|e| panic!("{src}: {e}"));
    let mut out: Vec<String> = rows
        .iter()
        .map(|r| match &r[0] {
            Value::Str(s) => s.to_string(),
            Value::Int(i) => i.to_string(),
            other => panic!("{src}: {other:?}"),
        })
        .collect();
    out.sort();
    out
}

const ROUTE: &str = "reduce(s = '', n IN nodes(p) | s + ' ' + n.name) AS route";

/// The shortest ways from WOS to BMV: two of two links, three of three.
#[test]
fn a_selector_takes_the_shortest_ways() {
    let g = railway();
    let ends = "(a:Station {name: 'WOS'})-[:LINK]-+(b:Station {name: 'BMV'})";
    let two = [" WOS DTW BMV", " WOS WOP BMV"];
    let three = [" WOS ASC CNM BMV", " WOS ASC WOP BMV", " WOS WOF DTW BMV"];
    let of = |selector: &str| told(&g, &format!("MATCH p = {selector} {ends} RETURN {ROUTE}"), &[]);
    let one = of("SHORTEST 1");
    assert!(one.len() == 1 && two.contains(&one[0].as_str()), "{one:?}");
    assert_eq!(of("ANY SHORTEST"), one, "the same one again");
    assert_eq!(of("ALL SHORTEST"), two);
    let mut five = [two.to_vec(), three.to_vec()].concat();
    five.sort_unstable();
    assert_eq!(of("SHORTEST 2 GROUPS"), five);
    let lengths = |src: &str, k: i64| told(&g, src, &[("k", Value::Int(k))]);
    let by_k = format!("MATCH p = SHORTEST $k {ends} RETURN length(p) AS n");
    assert_eq!(lengths(&by_k, 4), ["2", "2", "3", "3"]);
    let none = run(&g, &by_k, &[("k", Value::Int(0))]).expect_err("no number of paths");
    assert!(none.contains("positive number"), "{none}");
}

/// A condition outside is asked of what was taken and replaces nothing; inside the
/// brackets it is asked of what may be.
#[test]
fn a_condition_outside_keeps_and_one_inside_allows() {
    let g = railway();
    let path = "(a:Station {name: 'WOS'})-[:LINK]-+(b:Station {name: 'BMV'})";
    let outside = format!("MATCH p = SHORTEST 1 {path} WHERE length(p) > 2 RETURN length(p) AS n");
    assert_eq!(told(&g, &outside, &[]), Vec::<String>::new());
    let inside = format!("MATCH p = SHORTEST 1 ({path} WHERE length(p) > 2) RETURN length(p) AS n");
    assert_eq!(told(&g, &inside, &[]), ["3"]);
    // One path for each pair of a first and a last node.
    let pairs = "MATCH p = SHORTEST 1 (a:Station)-[:LINK]-+(b:Station) \
                 WHERE a.name IN ['ASC', 'PSH'] AND b.name IN ['HBY', 'WOF'] \
                 RETURN a.name + b.name + toString(length(p)) AS way";
    assert_eq!(told(&g, pairs, &[]), ["ASCHBY3", "ASCWOF2", "PSHHBY4", "PSHWOF3"]);
}

/// A repeated part: its condition is asked of each repetition, and outside its names are
/// lists.
#[test]
fn a_part_is_repeated_and_its_names_are_lists() {
    let g = railway();
    let near = "(a:Station {name: 'PSH'}) ((x)-[r:LINK]-(y) WHERE r.distance < 5){1,3} (b)";
    let names = "reduce(s = b.name, n IN y | s + ' ' + n.name) AS names";
    assert_eq!(told(&g, &format!("MATCH {near} RETURN {names}"), &[]), ["WOF WOP WOS WOF", "WOP WOP", "WOS WOP WOS"]);
    let sizes = format!("MATCH {near} RETURN size(x) * 100 + size(r) * 10 + size(y) AS n");
    assert_eq!(told(&g, &sizes, &[]), ["111", "222", "333"]);
    let none = "MATCH (a:Station {name: 'HBY'}) OPTIONAL MATCH (a) ((x)-[r:LINK]-(y) WHERE r.distance < 5)+ (b) \
                RETURN CASE WHEN x IS NULL AND b IS NULL THEN 'nothing' ELSE 'found' END AS x";
    assert_eq!(told(&g, none, &[]), ["nothing"]);
}

/// In a subquery's braces and in a CALL, and beside another path of its MATCH.
#[test]
fn it_answers_in_a_subquery_and_beside_a_path() {
    let g = railway();
    let near = "((x)-[r:LINK]-(y) WHERE r.distance < 5)+";
    let exists = format!("MATCH (a:Station) WHERE EXISTS {{ (a) {near} }} RETURN a.name AS name");
    assert_eq!(told(&g, &exists, &[]), ["PSH", "WOF", "WOP", "WOS"]);
    let count = format!("MATCH (a:Station {{name: 'PSH'}}) RETURN COUNT {{ (a) {near} (b) }} AS n");
    assert_eq!(told(&g, &count, &[]), ["3"]);
    let call = "MATCH (a:Station {name: 'WOS'}) CALL { WITH a MATCH p = ALL SHORTEST (a)-[:LINK]-+(b {name: 'BMV'}) \
                RETURN count(p) AS n } RETURN n";
    assert_eq!(told(&g, call, &[]), ["2"]);
    // A relationship stands once among the paths of a MATCH.
    let beside = "MATCH (a {name: 'PSH'})-[:LINK]-(m), (m) ((x)-[r:LINK]-(y) WHERE r.distance < 5)+ (b) \
                  RETURN b.name AS name";
    assert_eq!(told(&g, beside, &[]), ["WOF", "WOS"]);
}

/// Rows of names and numbers, one text each, in the order answered.
fn lines(g: &Graph, src: &str) -> Vec<String> {
    let rows = run(g, src, &[]).unwrap_or_else(|e| panic!("{src}: {e}"));
    let one = |v: &Value| match v {
        Value::Str(s) => s.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        other => panic!("{src}: {other:?}"),
    };
    let of = |v: &Value| match v {
        Value::List(all) => all.iter().map(one).collect::<Vec<_>>().join(" "),
        v => one(v),
    };
    rows.iter().map(|r| r.iter().map(of).collect::<Vec<_>>().join(" ")).collect()
}

/// THE MANUAL'S TABLES of how many a selector takes: five paths of the two shortest
/// lengths, and of eight lengths asked for the seven there are.
#[test]
fn the_manuals_table_of_counts_and_groups() {
    let g = railway();
    let ends = "(a:Station {name: 'WOS'})-[:LINK]-+(b:Station {name: 'BMV'})";
    let five = format!("MATCH p = SHORTEST 5 {ends} RETURN [n IN nodes(p) | n.name] AS stops");
    let mut got = lines(&g, &five);
    got.sort();
    assert_eq!(got, ["WOS ASC CNM BMV", "WOS ASC WOP BMV", "WOS DTW BMV", "WOS WOF DTW BMV", "WOS WOP BMV"]);
    let groups = format!("MATCH p = SHORTEST 8 GROUPS {ends} RETURN length(p) AS n, count(*) AS paths ORDER BY n");
    assert_eq!(lines(&g, &groups), ["2 2", "3 3", "4 1", "5 4", "6 8", "7 10", "8 6"]);
    let each = "MATCH p = SHORTEST 2 GROUPS (a:Station)-[:LINK]-+(b:Station) \
                WHERE a.name IN ['DTW', 'HBY'] AND b.name IN ['ASC', 'CNM'] \
                RETURN a.name AS a, b.name AS b, length(p) AS n, count(*) AS paths ORDER BY a, b, n";
    assert_eq!(
        lines(&g, each),
        ["DTW ASC 2 1", "DTW ASC 3 4", "DTW CNM 2 1", "DTW CNM 3 1", "HBY ASC 3 1", "HBY ASC 4 4", "HBY CNM 3 1", "HBY CNM 4 1"]
    );
}

/// THE MANUAL'S CONDITIONS: on each relationship, on a repeated part's node, around the
/// whole path, and the MATCH's own, which comes after the choice.
#[test]
fn the_manuals_conditions_before_and_after_a_choice() {
    let g = railway();
    let short = "MATCH ANY (a:Station {name: 'PSH'})-[l:LINK WHERE l.distance < 10]-+(b:Station {name: 'BMV'}) \
                 RETURN [r IN l | r.distance] AS distances";
    assert_eq!(lines(&g, short), ["4.16 3.71 5.76 6.16"]);
    let (from, to) = ("(a:Station {name: 'HBY'})", "(b:Station {name: 'CNM'})");
    let not_bmv = "none(m IN n WHERE m.name = 'BMV')";
    for (what, path, by) in [
        ("the shortest", format!("{from} (()--(n))+ {to}"), vec!["DTW BMV CNM"]),
        ("the MATCH's WHERE", format!("{from} (()--(n))+ {to} WHERE {not_bmv}"), vec![]),
        ("the node's own", format!("{from} (()--(n:Station WHERE n.name <> 'BMV'))+ {to}"), vec!["DTW WOS ASC CNM"]),
        ("the part's", format!("{from} (()--(n:Station) WHERE n.name <> 'BMV')+ {to}"), vec!["DTW WOS ASC CNM"]),
        ("around the whole", format!("({from} (()--(n))+ {to} WHERE {not_bmv})"), vec!["DTW WOS ASC CNM"]),
    ] {
        let got = lines(&g, &format!("MATCH SHORTEST 1 {path} RETURN [m IN n | m.name] AS stops"));
        assert_eq!(got, by, "{what}");
    }
}

/// THE MANUAL'S TABLE OF EVERY OTHER STATION, one row each. HBY hangs from the rest by one
/// link, so no way leads back to it and it has no row; WOS lies on a ring and has one, by
/// three links.
#[test]
fn the_manuals_table_of_one_way_to_each() {
    let g = railway();
    let by_name = "RETURN b.name AS name, length(p) AS n ORDER BY n, name";
    let from = "(a:Station {name: 'HBY'})--+(b:Station)";
    assert_eq!(
        lines(&g, &format!("MATCH p = SHORTEST 1 {from} {by_name}")),
        ["DTW 1", "BMV 2", "WOF 2", "WOS 2", "ASC 3", "CNM 3", "WOP 3", "PSH 4"]
    );
    assert_eq!(
        lines(&g, &format!("MATCH p = SHORTEST 1 {from} WHERE length(p) % 2 = 0 {by_name}")),
        ["BMV 2", "WOF 2", "WOS 2", "PSH 4"]
    );
    assert_eq!(
        lines(&g, &format!("MATCH p = SHORTEST 1 ({from} WHERE length(p) % 2 = 0) {by_name}")),
        ["BMV 2", "WOF 2", "WOS 2", "ASC 4", "CNM 4", "DTW 4", "PSH 4", "WOP 4"]
    );
    let back = "MATCH p = SHORTEST 1 (a:Station {name: 'WOS'})--+(b:Station) WHERE a.name = b.name RETURN length(p) AS n";
    assert_eq!(lines(&g, back), ["3"]);
}

/// THREE FORMS THE MANUAL ALLOWS: a part whose subquery repeats, `ALL` beside another path,
/// and two parts side by side, where the last node of one is the first of the next.
#[test]
fn a_repeating_subquery_all_beside_a_path_and_two_parts_side_by_side() {
    let of = |src: &str| {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        run(&g, src, &[]).expect("made");
        g
    };
    let g = of("CREATE (a1:A {k: 1}), (a2:A {k: 2, p: 30}), (e:End {k: 3, p: 30}), (x:X {k: 4}), \
                (a1)-[:R]->(a2)-[:R]->(e), (a1)-[:S]->(:Mid)-[:S]->(x), (a2)-[:S]->(x)");
    let inside = "MATCH ((n:A)-[:R]->({p: 30}) WHERE EXISTS { (n)-->+(:X) }){2,3} RETURN [m IN n | m.k] AS k";
    assert_eq!(lines(&g, inside), ["1 2"]);

    let g = of("CREATE (n:A {k: 1})-[:R]->(:B {k: 2})-[:R]->(:B {k: 3}), (n)-[:S]->(:X), (:Y)-[:S]->(n)");
    let beside = "MATCH ALL (n:A) (()-->(m:B))+, (:X)--(n)--(:Y) RETURN size(m) AS n ORDER BY n";
    assert_eq!(lines(&g, beside), ["1", "2"]);

    let g = of("CREATE (:A:B {k: 0})-[:R]->(m:A:B {k: 1})-[:R]->(l:B:X {k: 2}), \
                (l)<-[:R]-(:Y:X {k: 3})<-[:R]-(:Y {k: 4}), (m)<-[:R]-(:Y {k: 5})");
    let two = "MATCH ((:A)-[:R]->(b:B)){2} ((:X)<--(y:Y)){1,2} \
               RETURN [n IN b | n.k] AS b, [n IN y | n.k] AS y ORDER BY size(y)";
    assert_eq!(lines(&g, two), ["1 2 3", "1 2 3 4"]);
}

/// A PROPERTY OF A REPEATED NAME outside its part is one of a list, and an error.
#[test]
fn a_property_of_a_list_of_nodes_is_an_error() {
    let g = railway();
    let e = run(&g, "MATCH ((x:Station)-[r:LINK]->(z)){2,3} WHERE z.p > x.p RETURN 1 AS one", &[]).expect_err("a list");
    assert!(e.contains("property access"), "{e}");
}
