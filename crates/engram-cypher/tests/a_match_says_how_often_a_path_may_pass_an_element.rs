//! `MATCH REPEATABLE ELEMENTS …` and the path modes `WALK`, `TRAIL` and `ACYCLIC`: what is
//! read of them, what of it is the `MATCH` it always was, and what is refused by which
//! words.

use engram_cypher::stmt::{MatchPaths, PathMode, PathSelector};
use engram_cypher::{Clause, Expr, Query, SubqueryBody, parse_statement};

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

/// EACH FORM with the mode it gives each of its paths and how many it takes, the filler
/// words and the letters' case making no difference.
#[test]
fn each_form_is_read_as_its_mode() {
    let one = || Expr::Int(1);
    for (src, mode, selector) in [
        ("REPEATABLE ELEMENTS (a)-->(b)", PathMode::Walk, None),
        ("repeatable element (a)-->(b), (b)-->(c)", PathMode::Walk, None),
        ("REPEATABLE ELEMENT BINDINGS WALK PATHS (a)-[:R]->{1,3}(b)", PathMode::Walk, None),
        (
            "REPEATABLE ELEMENTS p = SHORTEST 2 WALK PATHS GROUPS (a)-->{,4}(b)",
            PathMode::Walk,
            Some(PathSelector::Lengths(Expr::Int(2))),
        ),
        ("REPEATABLE ELEMENTS (a) ((x)-->(y)){2} (b)", PathMode::Walk, None),
        ("ACYCLIC (a)-->(b)", PathMode::Acyclic, None),
        ("DIFFERENT RELATIONSHIPS p = ACYCLIC PATH (a)-->+(b)", PathMode::Acyclic, None),
        ("ALL SHORTEST acyclic PATHS (a)-->+(b)", PathMode::Acyclic, Some(PathSelector::Lengths(one()))),
        ("ANY SHORTEST ACYCLIC (a)-->+(b)", PathMode::Acyclic, Some(PathSelector::Paths(one()))),
        ("ANY 2 ACYCLIC (a)-->+(b)", PathMode::Acyclic, Some(PathSelector::Paths(Expr::Int(2)))),
        ("ALL ACYCLIC (a)-->+(b)", PathMode::Acyclic, None),
        ("SHORTEST 1 TRAIL (a)-->+(b)", PathMode::Trail, Some(PathSelector::Paths(one()))),
        ("DIFFERENT RELATIONSHIPS ANY WALK (a)-->+(b)", PathMode::Trail, Some(PathSelector::Paths(one()))),
    ] {
        let m = paths(src);
        for p in &m.paths {
            assert_eq!((p.mode, p.selector.as_ref()), (mode, selector.as_ref()), "`{src}` is read as its mode");
        }
    }
    let optional = clauses("OPTIONAL MATCH REPEATABLE ELEMENTS (a)-->(b) RETURN 1 AS one");
    assert!(matches!(&optional[0], Clause::MatchPaths(m) if m.optional), "optional");
    // The other paths of the MATCH keep the rule there is without a word.
    let modes: Vec<PathMode> = paths("ACYCLIC (a)-->+(b), (c)-->(d)").paths.iter().map(|p| p.mode).collect();
    assert_eq!(modes, [PathMode::Acyclic, PathMode::Trail]);
}

/// A WORD THAT SAYS WHAT A MATCH DOES ANYWAY changes nothing: `TRAIL`, and a `WALK` whose
/// relationships must differ.
#[test]
fn what_says_the_rule_there_is_is_the_match_it_was() {
    for (new, old) in [
        ("TRAIL (a)-->(b), (c)", "(a)-->(b), (c)"),
        ("WALK (a)-[r:R]->+(b)", "(a)-[r:R]->+(b)"),
        ("DIFFERENT RELATIONSHIPS WALK (a)-->(b), WALK (b)-->(c)", "(a)-->(b), (b)-->(c)"),
        ("p = ALL TRAIL PATHS (a)-->{2}(b)", "p = (a)-->{2}(b)"),
        ("TRAIL (a) ((x)-->(y))+ (b)", "(a) ((x)-->(y))+ (b)"),
    ] {
        let read = |src: &str| clauses(&format!("MATCH {src} RETURN *"));
        assert_eq!(read(new), read(old), "`{new}`");
    }
}

/// THE WORDS ARE NAMES where names stand.
#[test]
fn no_word_of_it_is_taken_from_the_names() {
    for src in [
        "MATCH walk = (a)-->(b), simple = (b) RETURN walk, simple",
        "MATCH (repeatable:Elements {acyclic: 1})-[trail:WALK]->(simple) RETURN repeatable.walk AS element",
    ] {
        assert!(matches!(clauses(src)[0], Clause::Match { .. }), "`{src}`");
    }
    for name in ["repeatable", "different", "walk", "simple"] {
        let m = paths(&format!("{name} = (a) ((x)-->(y))+ (b)"));
        assert_eq!((m.paths[0].var.as_deref(), m.paths[0].mode), (Some(name), PathMode::Trail), "a path's name");
    }
}

/// IN THE BRACES of an EXISTS and a COUNT it is the MATCH of a whole query.
#[test]
fn a_subquerys_braces_hold_one() {
    for inner in ["REPEATABLE ELEMENTS (a)-->(b)<--(c)", "ACYCLIC (a)-->+(b)"] {
        for of in ["EXISTS", "COUNT"] {
            let src = format!("MATCH (a) WHERE {of} {{ {inner} }} = 1 RETURN a");
            let Clause::Match { where_: Some(Expr::Bin(_, body, _)), .. } = clauses(&src).remove(0) else {
                panic!("{src}")
            };
            let (Expr::ExistsSub(body) | Expr::CountSub(body)) = *body else { panic!("{src}: a subquery") };
            let SubqueryBody::Query(q) = *body else { panic!("{src}: a query") };
            assert_eq!(q.clauses, clauses(&format!("MATCH {inner} RETURN 1 AS one"))[..1], "{src}");
        }
    }
}

/// EVERY REFUSAL says what it wants, a walk that has no end first among them.
#[test]
fn what_is_not_read_is_refused_by_name() {
    const NO_END: &str = "an upper bound for each repetition";
    for (src, words) in [
        ("REPEATABLE ELEMENTS (a)-->+(b)", NO_END),
        ("REPEATABLE ELEMENTS (a)-->{2,}(b)", NO_END),
        ("REPEATABLE ELEMENTS (a) ((x)-->(y))* (b)", NO_END),
        ("REPEATABLE ELEMENTS (a)-[r WHERE r.w > 1]->*(b)", NO_END),
        ("REPEATABLE ELEMENTS (a)-->{1,2}(b)-->+(c)", NO_END),
        ("REPEATABLE ELEMENTS (a)-->(b), (b)-->+(c)", NO_END),
        ("REPEATABLE ELEMENTS SHORTEST 1 (a)-->+(b)", NO_END),
        ("REPEATABLE ELEMENTS ALL SHORTEST WALK ((a)-->+(b) WHERE a.v = 1)", NO_END),
        ("REPEATABLE ELEMENTS TRAIL (a)-->{1,2}(b)", "WALK, the one path mode"),
        ("REPEATABLE ELEMENTS ACYCLIC (a)-->(b)", "WALK, the one path mode"),
        ("REPEATABLE (a)-->(b)", "ELEMENTS after REPEATABLE"),
        ("REPEATABLE RELATIONSHIPS (a)-->(b)", "ELEMENTS after REPEATABLE"),
        ("ACYCLIC (a)-->(b), TRAIL (b)-->(c)", "one path mode for all the paths"),
        ("WALK (a)-->(b), TRAIL (b)-->(c)", "one path mode for all the paths"),
        ("ACYCLIC (a)-[*1..3]->(b)", "not a `*` inside it"),
        ("TRAIL (a)-[:R*]->(b)", "not a `*` inside it"),
        ("REPEATABLE ELEMENTS (a)-[:R*1..3]->(b)", "not a `*` inside it"),
        ("SIMPLE (a)-->(b)", "SIMPLE is not supported"),
        ("ANY SHORTEST SIMPLE (a)-->+(b)", "SIMPLE is not supported"),
        ("REPEATABLE ELEMENTS (a) ((x) ((y)-->(z)){2} (w)){2} (b)", "no repeated part inside a repeated part"),
        ("REPEATABLE ELEMENTS SHORTEST 1 (a)-->{1,2}(b), (c)", "one path in a MATCH that chooses"),
        ("SHORTEST ACYCLIC (a)-->+(b)", "how many paths after SHORTEST"),
        ("WALK TRAIL (a)-->(b)", ""),
    ] {
        match parse_statement(&format!("MATCH {src} RETURN 1 AS one")) {
            Ok(q) => panic!("`{src}` parses: {q:?}"),
            Err(e) => assert!(e.to_string().contains(words), "`{src}`: {e}"),
        }
    }
}
