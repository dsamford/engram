//! Everything that reads a clause, asked of a `MATCH` of repeated paths, which is put
//! together here as the tree it is: what a statement may write, what a session may see
//! of it, and how it may run.

use std::sync::Arc;

use engram_cypher::Stmt;
use engram_cypher::stmt::{PathGroup, PathSelector, Search, SearchKind};
use engram_key::{Namespace, Realm};
use engram_store::Store;

use super::*;
use crate::access::{AccessScope, Visibility, with_access};

fn clauses(src: &str) -> Vec<Clause> {
    match engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}")) {
        Query::Single(q) => q.clauses,
        Query::Union { .. } => panic!("one arm: {src}"),
    }
}

/// `src`, a path as a `MATCH` writes it.
pub(super) fn path(src: &str) -> PathPattern {
    match clauses(&format!("MATCH {src} RETURN 1 AS one")).remove(0) {
        Clause::Match { mut pattern, .. } => pattern.paths.remove(0),
        other => panic!("{other:?}"),
    }
}

pub(super) fn cond(src: &str) -> Option<Expr> {
    if src.is_empty() {
        return None;
    }
    match clauses(&format!("MATCH (zz) WHERE {src} RETURN 1 AS one")).remove(0) {
        Clause::Match { where_, .. } => where_,
        other => panic!("{other:?}"),
    }
}

/// `src` repeated once or more, asked `where_`.
pub(super) fn group(src: &str, where_: &str) -> PathStep {
    let p = path(src);
    PathStep::Group(Box::new(PathGroup { start: p.start, hops: p.hops, min: 1, max: None, where_: cond(where_) }))
}

/// `start (repeated WHERE inside)+ end WHERE outside`.
pub(super) fn repeated(start: &str, repeated: (&str, &str), end: &str, outside: &str) -> MatchPaths {
    let path = PathMatch {
        var: None,
        selector: None,
        mode: Default::default(),
        start: path(start).start,
        steps: vec![(group(repeated.0, repeated.1), path(end).start)],
        where_: None,
    };
    MatchPaths { optional: false, paths: vec![path], where_: cond(outside), seen: None }
}

/// `(a:Item) ((x)-[r:NEXT]->(y))+ (b)`.
fn plain() -> MatchPaths {
    repeated("(a:Item)", ("(x)-[r:NEXT]->(y)", ""), "(b)", "")
}

/// [`plain`], asked `inside` in its repeated part and `outside` of its paths.
fn asked(inside: &str, outside: &str) -> MatchPaths {
    repeated("(a:Item)", ("(x)-[r:NEXT]->(y)", inside), "(b)", outside)
}

/// The clauses of `before`, the clause, those of `after`.
pub(super) fn single(before: &str, m: MatchPaths, after: &str) -> SingleQuery {
    let mut all = Vec::new();
    if !before.is_empty() {
        all = clauses(&format!("{before} RETURN 1 AS one"));
        all.pop();
    }
    all.push(Clause::MatchPaths(Box::new(m)));
    if !after.is_empty() {
        all.extend(clauses(after));
    }
    SingleQuery { clauses: all }
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let made = engram_cypher::parse_statement("CREATE (:Item {k: 0})-[:NEXT]->(:Item {k: 1})").expect("parses");
    run_query(&g, &made, BTreeMap::new()).expect("made");
    g
}

/// No refusal: the statement is answered.
const ANSWERED: &str = "";

/// Each statement is refused with words that hold `words`, or answered.
fn refusals(cases: Vec<(&str, SingleQuery, &str)>) {
    let g = graph();
    for (what, q, words) in cases {
        match run_query(&g, &Query::Single(q), BTreeMap::new()) {
            Ok(r) => assert!(words == ANSWERED, "{what}: refused with nothing, not with `{words}`: {:?}", r.rows),
            Err(e) => {
                let got = e.to_string();
                assert!(words != ANSWERED && got.contains(words), "{what}: refused with `{got}`, not with `{words}`");
            }
        }
    }
}

/// A CALL whose body is `m` and gives `k`.
fn called(m: MatchPaths, tail: &str) -> Clause {
    let query = Box::new(Query::Single(single("", m, tail)));
    Clause::CallSubquery { query, batches: None, imports: Vec::new(), optional: false }
}

/// IT ANSWERS WHEREVER IT STANDS, and nothing takes it for another clause: at the top,
/// optional, chosen among, in a CALL that a stream may take whole, two CALLs deep, and in
/// an EXISTS and a COUNT, which are given the RETURN they lack.
#[test]
fn it_answers_wherever_it_stands() {
    let ends = "RETURN b.k AS k";
    let optional = MatchPaths { optional: true, ..plain() };
    let mut chosen = plain();
    chosen.paths[0].selector = Some(PathSelector::Paths(Expr::Int(1)));
    let after_call = |c: Clause| {
        let mut all = vec![c];
        all.extend(clauses("RETURN k"));
        SingleQuery { clauses: all }
    };
    let deep = Clause::CallSubquery {
        query: Box::new(Query::Single(after_call(called(plain(), ends)))),
        batches: None,
        imports: Vec::new(),
        optional: false,
    };
    let asks = |exists: bool| {
        let body = Box::new(SubqueryBody::Query(single("", plain(), "")));
        let asked = if exists {
            Expr::ExistsSub(body)
        } else {
            Expr::Bin(BinOp::Gt, Box::new(Expr::CountSub(body)), Box::new(Expr::Int(0)))
        };
        let mut all = clauses("MATCH (n:Item) RETURN n.k AS k");
        if let Clause::Match { where_, .. } = &mut all[0] {
            *where_ = Some(asked);
        }
        SingleQuery { clauses: all }
    };
    let g = graph();
    for (what, q, wants) in [
        ("at the top", single("", plain(), ends), vec![1]),
        ("after a MATCH", single("MATCH (n:Item)", plain(), ends), vec![1, 1]),
        ("optional", single("", optional, ends), vec![1]),
        ("chosen among", single("", chosen, ends), vec![1]),
        ("the last CALL", after_call(called(plain(), ends)), vec![1]),
        ("two CALLs deep", after_call(deep), vec![1]),
        ("in an EXISTS", asks(true), vec![0, 1]),
        ("in a COUNT", asks(false), vec![0, 1]),
    ] {
        let rows = match run_query(&g, &Query::Single(q), BTreeMap::new()) {
            Ok(r) => r.rows,
            Err(e) => panic!("{what}: refused with `{e}`"),
        };
        let mut got: Vec<Value> = rows.into_iter().map(|mut r| r.remove(0)).collect();
        got.sort_by_key(|v| format!("{v:?}"));
        assert_eq!(got, wants.into_iter().map(Value::Int).collect::<Vec<_>>(), "{what}");
    }
}

/// A STATEMENT THAT ENDS IN IT names nothing to answer with, as one that ends in a MATCH.
#[test]
fn a_statement_may_not_end_in_it() {
    refusals(vec![("alone", single("", plain(), ""), "cannot conclude with MATCH")]);
}

/// ITS NAMES: a repeated part's are its own, and what the part asks reads them and those
/// bound before.
#[test]
fn a_repeated_parts_names_are_its_own() {
    let end = "RETURN 1 AS one";
    let of = |start: &str, inner: &str, last: &str| repeated(start, (inner, ""), last, "");
    let two = |second: &str| {
        let mut m = plain();
        m.paths[0].steps.push((group(second, ""), path("(c)").start));
        m
    };
    let named = |v: &str| {
        let mut m = plain();
        m.paths[0].var = Some(v.to_string());
        m
    };
    let by_a_parameter = {
        let mut m = plain();
        if let PathStep::Group(g) = &mut m.paths[0].steps[0].0 {
            g.start.props = Some(Expr::Param("p".to_string()));
        }
        m
    };
    let chosen_of_two = {
        let mut m = plain();
        m.paths[0].selector = Some(PathSelector::Paths(Expr::Int(1)));
        m.paths.extend(repeated("(c)", ("(z)-[s]->(w)", ""), "(d)", "").paths);
        m
    };
    let alone = "`x` is a name of a repeated part";
    refusals(vec![
        ("a start's name inside", single("", of("(x)", "(x)-[r]->(y)", "(b)"), end), alone),
        ("an end's name inside", single("", of("(a)", "(x)-[r]->(y)", "(x)"), end), alone),
        ("bound before", single("MATCH (x)", plain(), end), alone),
        ("bound by a CALL before", single("CALL { MATCH (x) RETURN x }", plain(), end), alone),
        ("in two parts", single("", two("(x)-[s]->(z)"), end), alone),
        ("twice in one part", single("", of("(a)", "(x)-[r]->(x)", "(b)"), end), ANSWERED),
        ("a relationship twice", single("", of("(a)", "(x)-[r]->(y)-[r]->(z)", "(b)"), end), "`r` is traversed twice"),
        ("a path's name twice", single("", named("a"), end), "`a` already bound"),
        ("a path's name of before", single("MATCH (p)", named("p"), end), "`p` already bound"),
        ("a path's own name", single("", named("p"), end), ANSWERED),
        ("reads a node beside it", single("", asked("x.k < b.k", ""), end), "reads `b`"),
        ("reads one beside it in an EXISTS", single("", asked("EXISTS { (x)-->(b) }", ""), end), "reads `b`"),
        ("by a whole query", single("", asked("EXISTS { MATCH (x)-->(b) RETURN b }", ""), end), "reads `b`"),
        ("by one of every name", single("", asked("EXISTS { MATCH (x)-->(b) RETURN * }", ""), end), "cannot all be told"),
        ("by a query of its own", single("", asked("EXISTS { MATCH (x)-->(z) RETURN z }", ""), end), ANSWERED),
        ("reads a node bound before", single("MATCH (b)", asked("x.k < b.k", ""), end), ANSWERED),
        ("a map by a parameter", single("", by_a_parameter, end), "InvalidParameterUse"),
        ("two paths to choose among", single("", chosen_of_two, end), "holds one path"),
    ]);
}

/// IN A SUBQUERY, whose names no check goes through before it runs, a repeated part that
/// takes a name of the row around it is refused as it is met.
#[test]
fn a_name_of_the_row_around_a_subquery_is_no_repeated_parts() {
    let mut all = clauses("MATCH (x:Item) RETURN x.k AS k");
    if let Clause::Match { where_, .. } = &mut all[0] {
        *where_ = Some(Expr::ExistsSub(Box::new(SubqueryBody::Query(single("", plain(), "")))));
    }
    refusals(vec![("in an EXISTS", SingleQuery { clauses: all }, "`x` is a name of a repeated part")]);
}

/// WHAT IT ASKS is held to what every WHERE is, a repeated part's by the names as they
/// are in it.
#[test]
fn what_it_asks_is_held_to_what_a_where_is() {
    let end = "RETURN 1 AS one";
    let inside = |w: &str| single("", asked(w, ""), end);
    let outside = |w: &str| single("", asked("", w), end);
    let mapped = |map: &str| single("", repeated("(a:Item)", (&format!("(x {map})-[r]->(y)"), ""), "(b)", ""), end);
    // Put together here: the parser refuses it before.
    let writes = || {
        let body = SingleQuery { clauses: clauses("MATCH (q:Item) SET q.v = 1 RETURN 1 AS one") };
        Some(Expr::ExistsSub(Box::new(SubqueryBody::Query(body))))
    };
    let mut writes_inside = plain();
    if let PathStep::Group(g) = &mut writes_inside.paths[0].steps[0].0 {
        g.where_ = writes();
    }
    let writes_outside = MatchPaths { where_: writes(), ..plain() };
    refusals(vec![
        ("no name", inside("x.k < nosuch.k"), "`nosuch` not defined"),
        ("no name outside", outside("nosuch.k = 1"), "`nosuch` not defined"),
        ("no name in a map", mapped("{k: nosuch.k}"), "`nosuch` not defined"),
        ("no name in a pattern", inside("(x)-->(nosuch)"), "`nosuch` not defined"),
        ("a node is no predicate", inside("x"), "not a boolean predicate"),
        ("a list outside", outside("size(x) > 1"), ANSWERED),
        ("a node has no type", inside("type(x) = 'NEXT'"), "takes a relationship"),
        ("a relationship has one", inside("type(r) = 'NEXT'"), ANSWERED),
        ("no function", inside("nosuch(x)"), "UnknownFunction"),
        ("an aggregate", inside("count(x) > 1"), "an aggregate is not allowed in WHERE"),
        ("an aggregate outside", outside("count(a) > 1"), "an aggregate is not allowed in WHERE"),
        ("an EXISTS that writes", single("", writes_inside, end), "a read-only subquery may not contain an update clause"),
        ("one outside", single("", writes_outside, end), "a read-only subquery may not contain an update clause"),
    ]);
}

/// WHAT IT BINDS is known to the clauses after it, a repeated part's names as lists.
#[test]
fn the_clauses_after_it_know_what_it_binds() {
    let mut path_named = plain();
    path_named.paths[0].var = Some("p".to_string());
    refusals(vec![
        ("each name", single("", path_named.clone(), "RETURN p, a, x, r, y, b"), ANSWERED),
        ("another", single("", plain(), "RETURN c"), "`c` not defined"),
        ("a list as a node", single("", plain(), "MATCH (x) RETURN x"), "`x` is used as both a value and a node"),
        ("a path as a list", single("", path_named, "RETURN size(p) AS n"), "not a path"),
        ("a MERGE of a bound node", single("", plain(), "MERGE (b) RETURN b"), "`b` is already bound"),
    ]);
}

/// A NAME A LATER WHERE'S SUBQUERY READS is carried to it past a WITH, both one this
/// clause binds and one a subquery that holds this clause reads.
#[test]
fn a_with_carries_the_names_a_subquery_reads() {
    let carried = |q: &SingleQuery, at: usize| -> Vec<String> {
        let hoisted = hoist_with_where(q).expect("the WITH carries a name");
        match &hoisted.clauses[at] {
            Clause::With { proj, .. } => proj.items.iter().map(|i| column_name(&i.expr, 0)).collect(),
            other => panic!("{other:?}"),
        }
    };
    let bound_by_it = single("", plain(), "WITH b WHERE EXISTS { (a)-->() } RETURN b");
    assert_eq!(carried(&bound_by_it, 1), ["b", "a"], "a name the clause binds");
    let mut read_by_it = SingleQuery { clauses: clauses("MATCH (a:Item), (c) WITH c WHERE true RETURN c") };
    if let Clause::With { where_, .. } = &mut read_by_it.clauses[1] {
        *where_ = Some(Expr::ExistsSub(Box::new(SubqueryBody::Query(single("", plain(), "")))));
    }
    assert_eq!(carried(&read_by_it, 1), ["c", "a"], "a name the clause reads");
}

/// THE GATE OF THE STREAM. Nothing behind it knows a clause but these, so it holds for
/// one of every kind: the list is made by a match without a catch-all, and a kind added
/// to the language does not build until it stands here.
#[test]
fn no_clause_streams_but_those_a_stage_knows() {
    let proj = || match clauses("RETURN 1 AS one").remove(0) {
        Clause::Return { proj } => proj,
        other => panic!("{other:?}"),
    };
    let pattern = || Pattern { paths: vec![path("(n)")] };
    let reads = || Box::new(Query::Single(SingleQuery { clauses: clauses("RETURN 1 AS one") }));
    let search = || Search {
        optional: false,
        on_relationships: false,
        var: "n".to_string(),
        kind: SearchKind::Vector,
        index: "i".to_string(),
        query: Expr::Null,
        filters: Vec::new(),
        skip: None,
        limit: Expr::Int(1),
        score: None,
        post: None,
    };
    let after = |c: &Clause| -> Option<Clause> {
        Some(match c {
            Clause::Match { .. } => Clause::Unwind { expr: Expr::List(Vec::new()), alias: "u".to_string() },
            Clause::Unwind { .. } => Clause::With { proj: proj(), where_: None },
            Clause::With { .. } => Clause::Return { proj: proj() },
            Clause::Return { .. } => Clause::Create { pattern: pattern() },
            Clause::Create { .. } => {
                Clause::Merge { path: path("(n)"), on_create: Vec::new(), on_match: Vec::new() }
            }
            Clause::Merge { .. } => Clause::Set { items: Vec::new() },
            Clause::Set { .. } => Clause::Remove { items: Vec::new() },
            Clause::Remove { .. } => Clause::Delete { detach: false, exprs: Vec::new() },
            Clause::Delete { .. } => {
                Clause::Foreach { var: "f".to_string(), source: Expr::List(Vec::new()), updates: Vec::new() }
            }
            Clause::Foreach { .. } => Clause::Use { namespace: 1 },
            Clause::Use { .. } => Clause::Finish,
            Clause::Finish => Clause::CallSubquery {
                query: reads(),
                batches: None,
                imports: Vec::new(),
                optional: false,
            },
            Clause::CallSubquery { .. } => Clause::Search(Box::new(search())),
            Clause::Search(_) => Clause::CallProcedure {
                name: "db.labels".to_string(),
                args: Vec::new(),
                yields: Vec::new(),
                where_: None,
            },
            Clause::CallProcedure { .. } => Clause::MatchPaths(Box::new(plain())),
            Clause::MatchPaths(_) => Clause::Named(Box::new(engram_cypher::NamedClause {
                clause: Clause::Create { pattern: pattern() },
                places: Vec::new(),
                called: None,
            })),
            Clause::Named(_) => return None,
        })
    };
    let mut at = Some(Clause::Match { optional: false, pattern: pattern(), where_: None });
    let mut kinds = 0;
    while let Some(c) = at {
        let known = matches!(
            c,
            Clause::Match { .. }
                | Clause::Unwind { .. }
                | Clause::With { .. }
                | Clause::Return { .. }
                | Clause::CallSubquery { .. }
        );
        let q = SingleQuery { clauses: vec![c.clone(), Clause::Return { proj: proj() }] };
        assert_eq!(streamable(&q), known, "whether a stage takes {c:?}");
        kinds += 1;
        at = after(&c);
    }
    assert_eq!(kinds, 17, "one of every kind");
    // Cut off before it: what stands before runs as a stream of its own.
    let cut = single("MATCH (n:Item) WITH n", plain(), "RETURN b");
    assert_eq!(streamable_prefix_end(&cut), Some(1), "the WITH before it");
}

/// A DRAW anywhere in it is seen: by the statement, and by the lanes, which leave it.
#[test]
fn a_draw_in_it_is_seen_wherever_it_stands() {
    let mut own = plain();
    own.paths[0].where_ = cond("rand() < 0.5");
    let mut count = plain();
    count.paths[0].selector = cond("rand() < 0.5").map(PathSelector::Lengths);
    let cases = [
        ("a repeated part's condition", asked("rand() < 0.5", "")),
        ("a repeated part's map", repeated("(a)", ("(x {k: rand()})-[r]->(y)", ""), "(b)", "")),
        ("a node's map", repeated("(a {k: rand()})", ("(x)-[r]->(y)", ""), "(b)", "")),
        ("the path's own condition", own),
        ("the clause's condition", asked("", "rand() < 0.5")),
        ("a selector's count", count),
    ];
    assert!(!single("", plain(), "RETURN b").draws(), "one that draws nothing");
    for (what, m) in cases {
        let q = single("", m, "RETURN b");
        assert!(q.draws(), "{what}: the statement draws");
        assert!(!crate::draws::lanes_draw_as_written(&q), "{what}: no lane takes it");
    }
}

/// A SESSION THAT MAY NOT SEE ALL has what it may see asked as the paths are walked, and
/// a property it may not read refused by name wherever the clause asks one.
#[test]
fn what_a_session_may_see_goes_into_the_walk() {
    let g = graph();
    let under = |scope: AccessScope, m: MatchPaths| {
        with_access(Some(Arc::new(scope)), || {
            crate::access::enforce(&g, &Query::Single(single("", m, "RETURN b")))
        })
    };
    let hides = |label: &[&str], ty: &[&str]| {
        let all = |names: &[&str]| Visibility { only: None, hidden: names.iter().map(|n| n.to_string()).collect() };
        AccessScope { labels: all(label), types: all(ty), ..AccessScope::default() }
    };
    let seen = |scope: AccessScope| match under(scope, plain()).expect("held").expect("a scope") {
        Query::Single(q) => match &q.clauses[0] {
            Clause::MatchPaths(m) => m.seen.clone(),
            other => panic!("{other:?}"),
        },
        Query::Union { .. } => panic!("one arm"),
    };
    // A scope that restricts nothing is none, and the statement runs as it was written.
    assert!(under(hides(&[], &[]), plain()).expect("held").is_none(), "a scope that hides nothing");
    let denies = || AccessScope { denied_props: ["pay".to_string()].into_iter().collect(), ..AccessScope::default() };
    assert!(seen(denies()).is_none(), "a scope that denies a property hides no node and no relationship");
    let label = seen(hides(&["Shut"], &[])).expect("a hidden label is asked of every node");
    let (v, asks) = label.node.expect("a hidden label is asked of every node");
    assert!(label.rel.is_none(), "and of no relationship");
    let hidden = Expr::HasLabels { of: Box::new(Expr::Var(v)), labels: vec!["Shut".to_string()] };
    assert_eq!(asks, Expr::Not(Box::new(hidden)), "none of its label");
    let ty = seen(hides(&[], &["SHUT"])).expect("a hidden type is asked of every relationship");
    assert!(ty.rel.is_some() && ty.node.is_none(), "a hidden type is asked of every relationship");
    let mut own = plain();
    own.paths[0].where_ = cond("a.pay > 1");
    let map = |start: &str, inner: &str| repeated(start, (inner, ""), "(b)", "");
    for (what, m) in [
        ("a repeated part's condition", asked("x.pay > 1", "")),
        ("a repeated part's map", map("(a)", "(x)-[r {pay: 1}]->(y)")),
        ("a node's map", map("(a {pay: 1})", "(x)-[r]->(y)")),
        ("the path's own condition", own),
        ("the clause's condition", asked("", "any(n IN x WHERE n.pay > 1)")),
    ] {
        match under(denies(), m) {
            Err(RunError::Forbidden(e)) => assert!(e.contains("`pay`"), "{what}: {e}"),
            other => panic!("{what}: a denied property was not refused: {other:?}"),
        }
    }
}

/// A NODE READ FROM ANOTHER NAMESPACE begins no path here, as it begins none of a MATCH.
#[test]
fn a_node_of_another_namespace_is_refused_in_it() {
    let g = graph();
    let elsewhere = "CALL { USE NAMESPACE 5 MATCH (n) RETURN n }";
    let of = |start: &str, inside: &str| repeated(start, ("(x)-[r]->(y)", inside), "(b)", "");
    for (what, m, refused) in [
        ("its start", of("(n)", ""), true),
        ("inside its condition", of("(a)", "EXISTS { (n)-->(x) }"), true),
        ("nowhere", of("(a)", ""), false),
    ] {
        let q = Query::Single(single(elsewhere, m, "RETURN b"));
        assert_eq!(crate::federation::check(&g, &q).is_err(), refused, "{what}");
    }
}

/// THE PLAN names it, and says of a statement that writes that it reads as well.
#[test]
fn a_plan_names_it_and_says_it_reads() {
    let g = graph();
    let described = |m: MatchPaths, after: &str| {
        let stmt = Stmt::Query(Query::Single(single("", m, after)));
        crate::explain::describe(&g, &stmt, &BTreeMap::new()).expect("described")
    };
    let writes = described(plain(), "SET b.v = 1");
    assert_eq!(writes.kind, crate::explain::StatementKind::ReadWrite, "it reads and writes");
    let shown = format!("{:?}", described(asked("x.k < y.k", ""), "RETURN b").root);
    for words in ["Repeat(Trail)", "(a:Item) ((x)-[r:NEXT]->(y) WHERE ", "){1,} (b)"] {
        assert!(shown.contains(words), "the plan says {words}: {shown}");
    }
    let mut chosen = plain();
    chosen.paths[0].selector = Some(PathSelector::Lengths(Expr::Int(2)));
    let shown = format!("{:?}", described(chosen, "RETURN b").root);
    for words in ["StatefulShortestPath", "SHORTEST 2 GROUPS (a:Item)"] {
        assert!(shown.contains(words), "the plan says {words}: {shown}");
    }
}
