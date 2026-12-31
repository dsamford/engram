//! `MATCH (a) ((x)-[r:R]->(y) WHERE …){2,5} (b)` and `MATCH SHORTEST 2 (a)-[:R]->+(b)`:
//! what is read, what of it is the `MATCH` it always was, what is refused and by which
//! words, and that nothing else is read another way for it.

use engram_cypher::stmt::{MatchPaths, PathGroup, PathSelector, PathStep};
use engram_cypher::{Clause, Expr, NodePattern, Query, SubqueryBody, VarLength, parse_expression, parse_statement};

fn clauses(src: &str) -> Vec<Clause> {
    match parse_statement(src).unwrap_or_else(|e| panic!("`{src}`: {e}")) {
        Query::Single(q) => q.clauses,
        Query::Union { .. } => panic!("one arm: `{src}`"),
    }
}

/// The clause of `MATCH {src} RETURN 1`.
fn paths(src: &str) -> MatchPaths {
    match clauses(&format!("MATCH {src} RETURN 1 AS one")).remove(0) {
        Clause::MatchPaths(m) => *m,
        other => panic!("`{src}` is another clause: {other:?}"),
    }
}

fn group(m: &MatchPaths, at: usize) -> &PathGroup {
    match &m.paths[0].steps[at].0 {
        PathStep::Group(g) => g,
        PathStep::Hop(r) => panic!("a relationship: {r:?}"),
    }
}

fn e(src: &str) -> Expr {
    parse_expression(src).unwrap_or_else(|err| panic!("`{src}`: {err}"))
}

fn nothing() -> NodePattern {
    NodePattern { var: None, labels: Vec::new(), props: None }
}

fn var(n: &NodePattern) -> Option<&str> {
    n.var.as_deref()
}

/// A REPEATED PART keeps its names, its bounds and its condition; beside it stand its
/// nodes, or one that says nothing where none is written.
#[test]
fn a_part_in_brackets_is_repeated_within_its_bounds() {
    let m = paths("(a:A) ((x)-[r:R]->(y {k: 1})<-[s]-(z) WHERE x.v < z.v){2,5} (b)");
    assert_eq!((var(&m.paths[0].start), var(&m.paths[0].steps[0].1)), (Some("a"), Some("b")));
    let g = group(&m, 0);
    assert_eq!(g.names().map(String::as_str).collect::<Vec<_>>(), ["x", "r", "y", "s", "z"]);
    assert_eq!((g.min, g.max, g.where_.as_ref()), (2, Some(5), Some(&e("x.v < z.v"))));
    for (quantifier, bounds) in
        [("{3}", (3, Some(3))), ("{,4}", (0, Some(4))), ("{2,}", (2, None)), ("{,}", (0, None)), ("+", (1, None)), ("*", (0, None))]
    {
        let m = paths(&format!("(a) ((x)-->(y)){quantifier} (b)"));
        let g = group(&m, 0);
        assert_eq!((g.min, g.max), bounds, "{quantifier}");
    }
    // At either end of a path, and one after another.
    let m = paths("((x)-->(y))+ ((z)<--(w))*");
    assert_eq!((&m.paths[0].start, m.paths[0].steps.len()), (&nothing(), 2));
    assert!(m.paths[0].steps.iter().all(|(_, n)| *n == nothing()));
    // What a node of it asks of its labels is asked with its condition.
    let m = paths("(a) ((x:A|B)-->(y) WHERE y.v = 1){2} (b)");
    assert_eq!(group(&m, 0).where_, Some(e("(x:A OR x:B) AND y.v = 1")));
    // And of the nodes beside it with the path's own.
    let m = paths("(a:A|B) ((x)-->(y))+ (b WHERE b.v = 1) WHERE a.v = 2");
    assert_eq!(m.paths[0].where_, Some(e("(a:A OR a:B) AND b.v = 1")));
    assert_eq!(m.where_, Some(e("a.v = 2")));
    // Several paths in one MATCH, one of which repeats.
    assert_eq!(paths("(a)-->(b), p = (b) ((x)-->(y))+ (c)").paths.len(), 2);
}

/// EACH SELECTOR as how many paths, or of how many lengths, it takes.
#[test]
fn a_selector_says_how_many_it_takes() {
    let one = || Expr::Int(1);
    let k = || Expr::Param("k".to_string());
    for (words, selector) in [
        ("SHORTEST 2", PathSelector::Paths(Expr::Int(2))),
        ("shortest $k paths", PathSelector::Paths(k())),
        ("SHORTEST 1 PATH", PathSelector::Paths(one())),
        ("SHORTEST 2 GROUPS", PathSelector::Lengths(Expr::Int(2))),
        ("SHORTEST $k PATHS GROUPS", PathSelector::Lengths(k())),
        ("SHORTEST GROUP", PathSelector::Lengths(one())),
        ("ALL SHORTEST", PathSelector::Lengths(one())),
        ("ALL SHORTEST PATHS", PathSelector::Lengths(one())),
        ("ANY SHORTEST", PathSelector::Paths(one())),
        ("ANY", PathSelector::Paths(one())),
        ("ANY 3 PATHS", PathSelector::Paths(Expr::Int(3))),
    ] {
        let m = paths(&format!("p = {words} (a)-[r:R]->+(b)"));
        assert_eq!(m.paths[0].selector.as_ref(), Some(&selector), "{words}");
        assert_eq!(m.paths[0].var.as_deref(), Some("p"), "{words}");
        let PathStep::Hop(r) = &m.paths[0].steps[0].0 else { panic!("{words}: a relationship of a length") };
        assert_eq!(r.length, Some(VarLength { min: Some(1), max: None }), "{words}");
    }
    // A condition inside decides what may be taken, one outside what of it is kept.
    let m = paths("p = SHORTEST 1 ((a)-->+(b) WHERE length(p) > 1) WHERE b.v = 1");
    let asked = (&m.paths[0].where_, &m.where_);
    assert_eq!(asked, (&Some(e("length(p) > 1")), &Some(e("b.v = 1"))), "the condition inside and the one outside");
    // One on each relationship is asked as each is walked.
    let m = paths("ANY SHORTEST (a)-[r:R WHERE r.w > 1]->{,4}(b)");
    let g = group(&m, 0);
    assert_eq!((g.min, g.max, g.where_.as_ref()), (0, Some(4), Some(&e("r.w > 1"))));
    assert_eq!((&g.start, &g.hops[0].1), (&nothing(), &nothing()));
    let m = clauses("OPTIONAL MATCH ANY (a)-->+(b) RETURN 1 AS one");
    assert!(matches!(&m[0], Clause::MatchPaths(m) if m.optional), "optional");
}

/// WHAT NEEDS NO CLAUSE OF ITS OWN is the MATCH it would be written as.
#[test]
fn what_nothing_new_is_asked_of_is_a_match() {
    for (new, old) in [
        ("(a) (()-[r:R]->()){2,4} (b)", "(a)-[r:R]->{2,4}(b)"),
        ("p = (()<-[:R]-())+", "p = ()<-[:R]-+()"),
        ("ALL (a)-[r:R]->+(b)", "(a)-[r:R]->+(b)"),
        ("ALL PATHS (a)-->(b), (c)", "(a)-->(b), (c)"),
        ("DIFFERENT RELATIONSHIPS (a)-->(b), (b)-->(c)", "(a)-->(b), (b)-->(c)"),
        ("((a:A)-->(b) WHERE a.v = 1) WHERE b.v = 2", "(a:A)-->(b) WHERE a.v = 1 AND b.v = 2"),
    ] {
        assert_eq!(clauses(&format!("MATCH {new} RETURN *")), clauses(&format!("MATCH {old} RETURN *")), "`{new}`");
    }
}

/// THE WORDS ARE NAMES where names stand, as they were.
#[test]
fn no_word_of_it_is_taken_from_the_names() {
    for src in [
        "MATCH any = (a)-->(b) RETURN any",
        "MATCH shortest = (a), different = (b) RETURN shortest, different",
        "MATCH (shortest:Any {trail: 1})-[walk:PATHS]->(groups) RETURN shortest.any AS acyclic",
        "MATCH (a) WHERE any(x IN a.xs WHERE x > 1) RETURN all(x IN a.xs WHERE x > 1) AS x",
        "MATCH p = shortestPath((a)-[*]->(b)) RETURN p",
        "MATCH (a) WHERE ((a)-->(:B)) AND (a.v = 1) RETURN a",
        "MATCH (a), p = allShortestPaths((a)-[*]->(b)) RETURN p",
    ] {
        for c in clauses(src) {
            assert!(!matches!(c, Clause::MatchPaths(_)), "`{src}`: {c:?}");
        }
    }
}

/// IN THE BRACES of an EXISTS and a COUNT it is the MATCH of a whole query.
#[test]
fn a_subquerys_braces_hold_one() {
    let whole = |src: &str| match clauses(&format!("MATCH (a) WHERE {src} RETURN a")).remove(0) {
        Clause::Match { where_: Some(w), .. } => w,
        other => panic!("{other:?}"),
    };
    for inner in ["(a) ((x)-->(y))+ (b) WHERE b.v = 1", "SHORTEST 1 (a)-->+(b)"] {
        let Expr::ExistsSub(body) = whole(&format!("EXISTS {{ {inner} }}")) else { panic!("{inner}") };
        let SubqueryBody::Query(q) = *body else { panic!("{inner}: a query") };
        assert_eq!(q.clauses.len(), 1, "{inner}");
        assert_eq!(q.clauses, clauses(&format!("MATCH {inner} RETURN 1 AS one"))[..1], "{inner}");
        assert_eq!(
            whole(&format!("COUNT {{ {inner} }} > 1")),
            whole(&format!("COUNT {{ MATCH {inner} }} > 1")),
            "{inner}"
        );
    }
}

/// EVERY REFUSAL says what it wants.
#[test]
fn what_is_not_read_is_refused_by_name() {
    for (src, words) in [

        ("MATCH SHORTEST (a)-->+(b)", "how many paths after SHORTEST"),
        ("MATCH SHORTEST 0 (a)-->+(b)", "a number of paths above 0"),
        ("MATCH ANY 0 (a)-->+(b)", "a number of paths above 0"),
        ("MATCH SHORTEST 1 (a)-->+(b), (c)", "one path in a MATCH that chooses"),
        ("MATCH SHORTEST 1 shortestPath((a)-[*]->(b))", "no shortestPath()"),
        ("MATCH (a) ((x) ((y)-->(z))+ (w))+ (b)", "no repeated part inside a repeated part"),
        ("MATCH (a) (((x)-->(y))+)+ (b)", "no repeated part inside a repeated part"),
        ("MATCH (a) ((x)-->+(y))+ (b)", "without a `*` or a quantifier"),
        ("MATCH (a) ((x)-[*2]->(y))+ (b)", "without a `*` or a quantifier"),
        ("MATCH (:A) (()-[:R]->+()){2,3} (:B)", "without a `*` or a quantifier"),
        ("MATCH (a) ((x))+ (b)", "a relationship inside a repeated part"),
        ("MATCH (a) ((x)(y))+ (b)", "a relationship between two nodes"),
        ("MATCH (a) (p = (x)-->(y))+ (b)", "none inside its brackets"),
        ("MATCH (a) ((x)-->(y)) (b)", "a quantifier"),
        ("MATCH (a)-->((x)-->(y))+", "a node between a relationship and a repeated part"),
        ("MATCH ((x)-->(y))+-->(b)", "a node between a relationship and a repeated part"),
        ("MATCH (a) ((x)-->(y))+ (b) (c)", "between two nodes"),
        ("MATCH (a) ((x)-->(y)){3,1} (b)", "no less than its lower"),
        ("CREATE (a) ((x)-->(y)){2} (b)", ""),
        ("CREATE ((x)-->(y)){2}", "CREATE or MERGE"),
        ("MERGE ((x)-[:R]->(y)){2}", "CREATE or MERGE"),
        ("MATCH (a) WHERE (a) ((x)-->(y))+ (b)", ""),
    ] {
        match parse_statement(&format!("{src} RETURN 1 AS one")) {
            Ok(q) => panic!("`{src}` parses: {q:?}"),
            Err(e) => assert!(e.to_string().contains(words), "`{src}`: {e}"),
        }
    }
}
