//! A `MATCH` of repeated paths is read whole by everything that walks a statement's
//! tree: what it holds, what it reads, what it does and what its types are.

use std::collections::BTreeMap;

use engram_cypher::reads::Reads;
use engram_cypher::stmt::{MatchPaths, PathGroup, PathMatch, PathSelector, PathSight, PathStep};
use engram_cypher::{
    Clause, Expr, NodePattern, Query, RelDir, RelPattern, ShowTail, SingleQuery, StatementCache, Stmt, parse_any,
    parse_expression, typecheck,
};

fn e(src: &str) -> Expr {
    parse_expression(src).unwrap_or_else(|err| panic!("{src}: {err}"))
}

fn node(var: &str, map: Option<&str>) -> NodePattern {
    NodePattern { var: Some(var.to_string()), labels: vec!["Item".to_string()], props: map.map(e) }
}

fn rel(var: &str, map: Option<&str>) -> RelPattern {
    RelPattern {
        var: Some(var.to_string()),
        types: vec!["NEXT".to_string()],
        dir: RelDir::Out,
        props: map.map(e),
        length: None,
        each: None,
    }
}

/// `MATCH SHORTEST $c (a {k: $a})-[f {k: $f}]->(m {k: $m})
/// ((x {k: $x})-[r {k: $r}]->(y {k: $y}) WHERE x.k < $g)+ (b {k: $b})`, a condition of the
/// path's own by `$p` and one of the clause's by `$w`: a parameter in each place that
/// holds an expression.
fn full() -> MatchPaths {
    let group = PathGroup {
        start: node("x", Some("{k: $x}")),
        hops: vec![(rel("r", Some("{k: $r}")), node("y", Some("{k: $y}")))],
        min: 1,
        max: None,
        where_: Some(e("x.k < $g")),
    };
    let path = PathMatch {
        var: Some("p".to_string()),
        selector: Some(PathSelector::Paths(e("$c"))),
        mode: Default::default(),
        start: node("a", Some("{k: $a}")),
        steps: vec![
            (PathStep::Hop(rel("f", Some("{k: $f}"))), node("m", Some("{k: $m}"))),
            (PathStep::Group(Box::new(group)), node("b", Some("{k: $b}"))),
        ],
        where_: Some(e("a.k < $p")),
    };
    MatchPaths { optional: false, paths: vec![path], where_: Some(e("b.k < $w")), seen: None }
}

const PLACES: [&str; 11] = ["a", "b", "c", "f", "g", "m", "p", "r", "w", "x", "y"];

fn query(m: MatchPaths, after: &str) -> Query {
    let mut clauses = vec![Clause::MatchPaths(Box::new(m))];
    let Ok(Stmt::Query(Query::Single(rest))) = parse_any(after) else {
        panic!("{after}");
    };
    clauses.extend(rest.clauses);
    Query::Single(SingleQuery { clauses })
}

fn group_of(m: &mut MatchPaths) -> &mut PathGroup {
    match &mut m.paths[0].steps[1].0 {
        PathStep::Group(g) => g,
        PathStep::Hop(_) => panic!("the second step is the repeated part"),
    }
}

/// EVERY PLACE is read, and one path is one pattern.
#[test]
fn what_it_reads_is_read_in_every_place() {
    let read = Reads::of_query(&query(full(), "RETURN 1 AS one"));
    let named: Vec<&str> = read.params.iter().map(String::as_str).collect();
    assert_eq!(named, PLACES, "the parameters named");
    assert_eq!(read.paths, 1, "the patterns held");
    let mut m = full();
    assert_eq!(m.exprs().len(), PLACES.len(), "every expression the statement wrote");
    let inside = |m: &MatchPaths| m.exprs().iter().filter(|(_, g)| g.is_some()).count();
    assert_eq!(inside(&m), 4, "three maps and a condition of the repeated part");
    m.seen = Some(PathSight { node: Some(("n".to_string(), e("n.k < $s"))), rel: None });
    assert!(Reads::of_query(&query(m, "RETURN 1 AS one")).params.contains("s"), "what a session may see");
}

/// WHAT IT HOLDS is counted in every place: a longer text in any holds more.
#[test]
fn what_it_holds_is_counted_in_every_place() {
    let long = || Some(e(&format!("$k{}", "k".repeat(4_000))));
    let size = |m: MatchPaths| StatementCache::query_bytes(&query(m, "RETURN 1 AS one"));
    let plain = size(full());
    let grown = |what: &str, change: &dyn Fn(&mut MatchPaths)| {
        let mut m = full();
        change(&mut m);
        let got = size(m);
        assert!(got > plain + 3_000, "{what}: {got} bytes beside {plain}");
    };
    grown("the clause's condition", &|m| m.where_ = long());
    grown("the path's own", &|m| m.paths[0].where_ = long());
    grown("the selector's count", &|m| m.paths[0].selector = long().map(PathSelector::Lengths));
    grown("the first node's map", &|m| m.paths[0].start.props = long());
    grown("a later node's map", &|m| m.paths[0].steps[1].1.props = long());
    grown("the repeated part's condition", &|m| group_of(m).where_ = long());
    grown("the repeated part's first node", &|m| group_of(m).start.props = long());
    grown("the repeated part's relationship", &|m| group_of(m).hops[0].0.props = long());
    grown("what a session may see", &|m| {
        m.seen = long().map(|e| PathSight { node: None, rel: Some(("r".to_string(), e)) });
    });
}

/// IT READS and writes nothing, and what it calls is known, a repeated part's calls as
/// any other's.
#[test]
fn what_it_does_is_told_from_every_place() {
    let mut m = full();
    assert!(!query(m.clone(), "RETURN 1 AS one").may_write(), "it reads");
    assert!(query(m.clone(), "CREATE (n)").may_write(), "beside a write");
    assert!(!Clause::MatchPaths(Box::new(m.clone())).draws(), "it draws nothing");
    group_of(&mut m).where_ = Some(e("rand() < 0.5"));
    m.where_ = Some(e("toupper(b.k) = 'A'"));
    let clause = Clause::MatchPaths(Box::new(m));
    let effects = clause.effects();
    assert!(effects.functions.contains("rand") && effects.functions.contains("toupper"), "{:?}", effects.functions);
    assert!(!effects.writes && !effects.deletes, "it writes nothing");
    assert!(clause.draws(), "a repeated part's condition draws");
}

/// ITS TYPES: a repeated part's name is a node or a relationship in it, and a list
/// outside.
#[test]
fn a_repeated_parts_name_is_a_list_outside_it() {
    let verdict = |inside: &str, outside: &str| {
        let mut m = full();
        group_of(&mut m).where_ = Some(e(inside));
        m.where_ = Some(e(outside));
        let q = Stmt::Query(query(m, "RETURN 1 AS one"));
        typecheck::check(&q, &BTreeMap::new())
    };
    let ok = "x.k < y.k";
    assert_eq!(verdict(ok, "size(x) > 1"), Ok(()), "a list outside");
    assert_eq!(verdict("type(r) = 'NEXT'", "size(r) > 1"), Ok(()), "a relationship inside");
    assert!(verdict("type(x) = 'NEXT'", "size(x) > 1").is_err(), "a node inside has no type");
    assert!(verdict(ok, "type(r) = 'NEXT'").is_err(), "a list outside has no type");
    assert!(verdict(ok, ok).is_err(), "a list outside has no property");
}

/// A LISTING'S TAIL reads nothing of the graph, and so not by it.
#[test]
fn a_listings_tail_refuses_it() {
    let tail = ShowTail { rest: vec![Clause::MatchPaths(Box::new(full()))], ..ShowTail::default() };
    assert!(tail.refusal().is_some(), "a tail that reads the graph");
}
