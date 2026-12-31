//! `$( … )` for a label, a type or a property name: where one is read, what the
//! clause that holds it is, how a name is put in, and what is refused.

use engram_cypher::reads::Reads;
use engram_cypher::stmt::named::names_given;
use engram_cypher::{
    Clause, NameAt, NamedClause, NoName, Query, SetOf, TokenKind, Value, Which, parameter_names, parse_statement, tokenize,
};

fn clauses(src: &str) -> Vec<Clause> {
    match parse_statement(src).unwrap_or_else(|e| panic!("`{src}`: {e}")) {
        Query::Single(q) => q.clauses,
        other => panic!("`{src}` is {other:?}"),
    }
}

fn named(src: &str) -> NamedClause {
    match clauses(src).remove(0) {
        Clause::Named(n) => *n,
        other => panic!("`{src}` begins with {other:?}"),
    }
}

fn refused(src: &str) -> String {
    match parse_statement(src) {
        Ok(s) => panic!("`{src}` is read as {s:?}"),
        Err(e) => e.to_string(),
    }
}

/// `src` with each of its names given as `names`, in order, is `written`.
#[track_caller]
fn filled(src: &str, names: &[&[&str]], written: &str) {
    let mut n = named(src);
    let places = std::mem::take(&mut n.places);
    assert_eq!(places.len(), names.len(), "`{src}`");
    for (p, names) in places.iter().zip(names) {
        let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        n.put_in(p, &names).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    }
    assert_eq!(n.clause, clauses(written).remove(0), "`{src}`");
}

#[test]
fn a_name_put_in_gives_the_clause_written_with_it() {
    for (src, names, written) in [
        ("MATCH (n:$($l)) RETURN n", &[&["A"][..]][..], "MATCH (n:A) RETURN n"),
        ("MATCH (n:$all($l)) RETURN n", &[&["A", "B"]], "MATCH (n:A:B) RETURN n"),
        ("MATCH (n:A:$($l)) RETURN n", &[&["B"]], "MATCH (n:A:B) RETURN n"),
        ("MATCH (n:$($l) {k: 1}) WHERE n.x = 2 RETURN n", &[&["A"]], "MATCH (n:A {k: 1}) WHERE n.x = 2 RETURN n"),
        ("MATCH (n:$($l)) RETURN n", &[&[]], "MATCH (n) RETURN n"),
        ("MATCH (n:$($l)) RETURN n", &[&["A", "A"]], "MATCH (n:A) RETURN n"),
        ("MATCH (n:$any($l)) RETURN n", &[&["A", "B"]], "MATCH (n) WHERE n:A OR n:B RETURN n"),
        ("MATCH (n:$any($l)) WHERE n.x = 2 RETURN n", &[&["A", "B"]], "MATCH (n) WHERE n.x = 2 AND (n:A OR n:B) RETURN n"),
        ("MATCH (n:$any($l)) RETURN n", &[&["A"]], "MATCH (n:A) RETURN n"),
        ("MATCH (n:$any($l)) RETURN n", &[&[]], "MATCH (n) WHERE false RETURN n"),
        ("MATCH (a)-[r:$($t)]->(b) RETURN r", &[&["T"]], "MATCH (a)-[r:T]->(b) RETURN r"),
        ("MATCH (a)-[r:$any($t)]->(b) RETURN r", &[&["T", "U"]], "MATCH (a)-[r:T|U]->(b) RETURN r"),
        ("MATCH (a)-[:$($t)]->{1,3}(b) RETURN b", &[&["T"]], "MATCH (a)-[:T]->{1,3}(b) RETURN b"),
        ("MATCH (a)-[:$($t)*1..3]->(b) RETURN b", &[&["T"]], "MATCH (a)-[:T*1..3]->(b) RETURN b"),
        ("OPTIONAL MATCH (n:$($l)) RETURN n", &[&["A"]], "OPTIONAL MATCH (n:A) RETURN n"),
        ("MATCH (x), (a)-->(b:$($l))-[:$($t)]->(c:$($m)) RETURN c", &[&["B"], &["T"], &["C"]], "MATCH (x), (a)-->(b:B)-[:T]->(c:C) RETURN c"),
        ("CREATE (n:$(row.kind) {k: row.k})", &[&["A"]], "CREATE (n:A {k: row.k})"),
        ("CREATE (n:$(row.kinds))", &[&[]], "CREATE (n)"),
        ("CREATE (a)-[:$(row.t) {w: 1}]->(b)", &[&["T"]], "CREATE (a)-[:T {w: 1}]->(b)"),
        ("MERGE (n:$(row.kind) {k: row.k})", &[&["A"]], "MERGE (n:A {k: row.k})"),
        ("MERGE (a)-[:$(row.t)]->(b:$(row.l))", &[&["T"], &["B"]], "MERGE (a)-[:T]->(b:B)"),
        ("SET n:$(row.kind)", &[&["A", "B"]], "SET n:A:B"),
        ("SET n.x = 1, n:B:$(row.kind)", &[&["A"]], "SET n.x = 1, n:B:A"),
        ("SET n[row.key] = 1", &[&["p"]], "SET n.p = 1"),
        ("SET n[$k] = n.x + 1, n[$j] = 2", &[&["p"], &["q"]], "SET n.p = n.x + 1, n.q = 2"),
        ("REMOVE n:$(row.kind)", &[&["A"]], "REMOVE n:A"),
        ("REMOVE n.x, n[$k]", &[&["p"]], "REMOVE n.x, n.p"),
        ("MERGE (n:A) ON CREATE SET n[$k] = 1 ON MATCH SET n:$($l)", &[&["p"], &["B"]], "MERGE (n:A) ON CREATE SET n.p = 1 ON MATCH SET n:B"),
        ("MERGE (n:A) ON CREATE SET n.x = 1 ON CREATE SET n[$k] = 1", &[&["p"]], "MERGE (n:A) ON CREATE SET n.x = 1 ON CREATE SET n.p = 1"),
    ] {
        filled(src, names, written);
    }
}

/// A NAME IS ONE NAME, whatever stands in it.
#[test]
fn a_name_goes_into_the_tree_as_it_is() {
    for name in ["a b", "A|B", "A:B", "A`B", "``", "$x", ") DELETE n //", "}) RETURN 1 //", "'", "\"", "\\", "\n", "\u{0}any0at0", "Ünïcode", "🙂"] {
        for (src, put) in [("MATCH (n:$($l)) RETURN n", 0), ("CREATE (n:$(r.l))", 1), ("MATCH (n:$any($l)) RETURN n", 2)] {
            let mut n = named(src);
            let p = n.places.remove(0);
            n.put_in(&p, &[name.to_string()]).expect("a name");
            let pattern = match &n.clause {
                Clause::Match { pattern, where_: None, .. } | Clause::Create { pattern } => pattern,
                other => panic!("{put}: {other:?}"),
            };
            assert_eq!(pattern.paths[0].start.labels, [name], "`{src}`");
            assert_eq!((pattern.paths.len(), pattern.paths[0].hops.len()), (1, 0), "`{src}`");
        }
    }
}

#[test]
fn what_a_value_gives_as_names() {
    let label = NameAt::Label { path: 0, node: 0 };
    let kind = NameAt::Type { path: 0, hop: 0 };
    let key = NameAt::SetKey(SetOf::Set, 0);
    let text = |s: &str| Value::Str(s.into());
    let list = |vs: &[Value]| Value::List(vs.to_vec().into());
    assert_eq!(names_given(label, &text("A")), Ok(vec!["A".to_string()]));
    assert_eq!(names_given(label, &list(&[text("A"), text("B")])), Ok(vec!["A".to_string(), "B".to_string()]));
    assert_eq!(names_given(label, &list(&[])), Ok(Vec::new()));
    assert_eq!(names_given(key, &text("p")), Ok(vec!["p".to_string()]));
    for (at, v, why) in [
        (label, Value::Null, NoName::Null("a label")),
        (label, list(&[text("A"), Value::Null]), NoName::Null("a label")),
        (label, text(""), NoName::Empty("a label")),
        (kind, list(&[text("")]), NoName::Empty("a relationship type")),
        (key, text(""), NoName::Empty("a property name")),
        (key, Value::Null, NoName::Null("a property name")),
    ] {
        assert_eq!(names_given(at, &v), Err(why), "{v:?}");
    }
    // And no refusal tells the value.
    for (at, v) in [(label, Value::Int(4711)), (kind, list(&[Value::Int(4711)])), (key, list(&[text("sesame")])), (label, list(&[list(&[text("sesame")])]))] {
        let words = names_given(at, &v).expect_err("no name").to_string();
        assert!(words.contains("must be a string") && !words.contains("4711") && !words.contains("sesame"), "{words}");
    }
}

/// A relationship has one type: none of two asked together, any of two, and
/// none given is none made.
#[test]
fn a_type_is_one() {
    let two = ["T".to_string(), "U".to_string()];
    let put = |src: &str, names: &[String]| {
        let mut n = named(src);
        let p = n.places.remove(0);
        n.put_in(&p, names).map(|()| n.clause)
    };
    let both = put("MATCH (a)-[:$($t)]->(b) RETURN b", &two).expect("asked");
    assert!(matches!(both, Clause::Match { where_: Some(engram_cypher::Expr::Bool(false)), .. }), "{both:?}");
    for src in ["CREATE (a)-[:$(r.t)]->(b)", "MERGE (a)-[:$(r.t)]->(b)"] {
        assert_eq!(put(src, &two), Err(NoName::NotOne("a relationship type")), "`{src}`");
        assert_eq!(put(src, &[]), Err(NoName::NotOne("a relationship type")), "`{src}`");
    }
    for src in ["MATCH (a)-[:$($t)]->(b) RETURN b", "MATCH (a)-[:$any($t)]->(b) RETURN b"] {
        assert_eq!(put(src, &[]), Err(NoName::NotOne("a relationship type")), "`{src}`");
    }
    assert_eq!(put("SET n[$k] = 1", &two), Err(NoName::NotOne("a property name")));
}

#[test]
fn where_none_may_be_chosen_it_is_refused_by_name() {
    for (src, says) in [
        // Read as a pattern on trial first, and then as the arithmetic it isn't: refused, by where that ends.
        ("MATCH (n) WHERE (n)-->(:$($l)) RETURN n", "expected an expression"),
        ("MATCH (n) RETURN [(n)-[:$($t)]->(m) | m.x] AS v", "expected"),
        ("MATCH ((a:$($l))-->(b)){1,2} RETURN a", "one that repeats a part"),
        ("MATCH ANY SHORTEST (a:$($l))-->+(b) RETURN a", "one that repeats a part"),
        ("MATCH (n) WHERE EXISTS { (n)-->(:$($l)) } RETURN n", "written out"),
        ("MATCH (n) WHERE EXISTS { MATCH (n)-->(:$($l)) } RETURN n", "written out inside EXISTS, COUNT or COLLECT"),
        ("RETURN COLLECT { MATCH (n:$($l)) RETURN n.x } AS v", "written out inside EXISTS, COUNT or COLLECT"),
        ("MATCH (n:$($l)|B) RETURN n", "no `&` or `|`"),
        ("MATCH (n:$($l)&B) RETURN n", "no `&` or `|`"),
        ("MATCH (n:B:$($l)|C) RETURN n", "no `&` or `|`"),
        ("CREATE (n:$any(r.l))", "`$any( … )` asks for one of several"),
        ("SET n:$any(r.l)", "`$any( … )` asks for one of several"),
        ("CREATE (n:$(COUNT { (a)-->() }))", "no subquery and no pattern"),
        ("SET n[COLLECT { RETURN 'a' }[0]] = 1", "no subquery and no pattern"),
    ] {
        let words = refused(src);
        assert!(words.contains(says), "`{src}`: {words}");
    }
    // `$x` is a parameter and stands for no name; `$` alone is nothing.
    for src in ["MATCH (n:$l) RETURN n", "MATCH (n:$) RETURN n", "MATCH (n:$ (l)) RETURN n", "MATCH (n:$()) RETURN n", "MATCH (n:$all) RETURN n"] {
        refused(src);
    }
}

/// `$all` and `$any` are parameters everywhere else, and `$(` hides none that
/// follows.
#[test]
fn parameters_are_read_as_they_were() {
    parse_statement("RETURN $all AS a, $any AS b, $all + ($any) AS c").expect("parameters");
    let src = "MATCH (n:$($l) {k: $k}) WHERE n.x IN $any RETURN n";
    assert_eq!(parameter_names(src).collect::<Vec<_>>(), ["l", "k", "any"]);
    let kinds: Vec<TokenKind> = tokenize("$($l)").expect("tokens").into_iter().map(|t| t.kind).collect();
    assert_eq!(kinds[..4], [TokenKind::Dollar, TokenKind::LParen, TokenKind::Param("l".into()), TokenKind::RParen]);
}

/// What the clause does is what it does with its names in, and what gives them
/// is read with the rest.
#[test]
fn the_clause_is_seen_for_what_it_does() {
    for (src, writes) in [
        ("MATCH (n:$($l)) RETURN n", false),
        ("CREATE (n:$($l))", true),
        ("MATCH (n) SET n[$l] = 1", true),
        ("CALL { MATCH (n:$($l)) RETURN n } RETURN n", false),
        ("CALL { CREATE (n:$($l)) RETURN n } RETURN n", true),
        ("UNWIND $rows AS r CREATE (n:$(r.l)) FINISH", true),
    ] {
        let s = parse_statement(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
        assert_eq!((s.may_write(), s.effects().writes), (writes, writes), "`{src}`");
    }
    let s = parse_statement("UNWIND [1] AS x CREATE (n:$(toUpper($l) + toString(rand())) {k: $k})").expect("parses");
    let q = &s;
    assert_eq!(Reads::of_query(q).params.iter().map(String::as_str).collect::<Vec<_>>(), ["k", "l"]);
    assert!(s.effects().functions.contains("toupper"));
    assert!(q.arms()[0].draws());
    let n = named("MATCH (n:$any($l)) RETURN n");
    assert_eq!((n.places[0].which, n.places[0].at), (Which::Any, NameAt::Label { path: 0, node: 0 }));
}
