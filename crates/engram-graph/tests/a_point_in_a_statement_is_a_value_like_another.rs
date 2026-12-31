//! A POINT in a statement: compared, grouped, ordered, told by its type and written as text. A
//! list that holds one beside anything else is refused as a property, with nothing written.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{PointValue, Srid, Value, VectorValue, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

fn p(srid: Srid, c: &[f64]) -> Value {
    Value::Point(PointValue::new(srid, c).expect("a point"))
}

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// `a`, `b` and `c` are three points of one plane, `a2` another copy of `a`, `w` one of the
/// Earth at `a`'s numbers; `v` a vector.
fn ask(g: &Graph, src: &str) -> Result<Rows, String> {
    let params: BTreeMap<String, Value> = [
        ("a", p(Srid::Cartesian, &[1.5, 2.0])),
        ("a2", p(Srid::Cartesian, &[1.5, 2.0])),
        ("b", p(Srid::Cartesian, &[1.5, 3.0])),
        ("c", p(Srid::Cartesian, &[-4.0, 9.0])),
        ("w", p(Srid::Wgs84, &[1.5, 2.0])),
        ("v", Value::Vector(std::sync::Arc::new(VectorValue::F32(vec![1.5, 2.0])))),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_query(g, &q, params));
    match r {
        Ok(r) => g.commit_owned(txn).map(|()| r.rows).map_err(|e| e.to_string()),
        Err(e) => {
            g.rollback_owned(txn);
            Err(e.to_string())
        }
    }
}

fn one(src: &str) -> Value {
    let rows = ask(&graph(), src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    assert_eq!((rows.len(), rows[0].len()), (1, 1), "{src}");
    rows[0][0].clone()
}

#[test]
fn it_is_equal_to_its_like_and_ordered_against_nothing() {
    let (yes, no) = (Value::Bool(true), Value::Bool(false));
    for (e, is) in [
        ("$a = $a2", &yes),
        ("$a = $b", &no),
        ("$a = $w", &no),
        ("$a <> $w", &yes),
        ("$a = [1.5, 2.0]", &no),
        ("$a = null", &Value::Null),
        ("$a < $b", &Value::Null),
        ("$a > $b", &Value::Null),
        ("$a2 IN [$b, $a]", &yes),
        ("$w IN [$b, $a]", &no),
        ("[$a, 1] = [$a2, 1]", &yes),
        ("{at: $a} = {at: $a2}", &yes),
        ("$a IS NULL", &no),
        ("$a IS :: POINT", &yes),
        ("$a IS :: LIST<FLOAT>", &no),
        ("$a IS :: PROPERTY VALUE", &yes),
        ("1 IS :: POINT", &no),
    ] {
        assert_eq!(one(&format!("RETURN {e} AS r")), *is, "{e}");
    }
}

#[test]
fn it_is_told_by_its_type_and_written_as_text() {
    for (e, is) in [
        ("valueType($a)", "POINT NOT NULL"),
        ("valueType([$a, $w])", "LIST<POINT NOT NULL> NOT NULL"),
        ("toString($w)", "point({srid:4326, x:1.5, y:2.0})"),
        ("toStringOrNull($a)", "point({srid:7203, x:1.5, y:2.0})"),
        ("apoc.convert.toJson($w)", r#"{"crs":"wgs-84","height":null,"latitude":2.0,"longitude":1.5}"#),
    ] {
        assert_eq!(one(&format!("RETURN {e} AS r")), Value::Str(is.into()), "{e}");
    }
    for e in ["$a + 1", "toInteger($a)", "size($a)"] {
        let r = ask(&graph(), &format!("RETURN {e} AS r"));
        let refused = r.err().unwrap_or_else(|| panic!("`{e}` was answered"));
        assert!(refused.contains("point") && !refused.contains("1.5"), "`{e}`: {refused}");
    }
}

#[test]
fn equal_points_are_one_group_and_the_order_of_all_is_total() {
    let (a, b, c, w) = (
        p(Srid::Cartesian, &[1.5, 2.0]),
        p(Srid::Cartesian, &[1.5, 3.0]),
        p(Srid::Cartesian, &[-4.0, 9.0]),
        p(Srid::Wgs84, &[1.5, 2.0]),
    );
    let g = graph();
    let all = "UNWIND [$b, $a, $w, $c, $a2] AS x";
    assert_eq!(one(&format!("{all} RETURN count(DISTINCT x) AS n")), Value::Int(4), "two equal points are two, or two others one");
    let counted = ask(&g, &format!("{all} RETURN x, count(*) AS n ORDER BY x")).expect("answered");
    let row = |x: &Value, n: i64| vec![x.clone(), Value::Int(n)];
    assert_eq!(counted, [row(&w, 1), row(&c, 1), row(&a, 2), row(&b, 1)], "by the system, then x, then y");
    let united = ask(&g, "RETURN $a AS x UNION RETURN $a2 AS x UNION RETURN $w AS x").expect("answered");
    assert_eq!(united.len(), 2, "{united:?}");
    let ends = ask(&g, &format!("{all} RETURN min(x) AS lo, max(x) AS hi")).expect("answered");
    assert_eq!(ends, [vec![w, b]]);
    // Between the temporal values and the vectors, whichever way.
    let mixed = "UNWIND [$v, $a, date('2026-01-02'), duration('P1D')] AS x WITH x ORDER BY x";
    let types = |src: String| -> Vec<String> {
        let rows = ask(&g, &src).unwrap_or_else(|e| panic!("{src}: {e}"));
        rows.iter()
            .map(|r| match &r[0] {
                Value::Str(s) => s.chars().take_while(char::is_ascii_alphabetic).collect(),
                other => panic!("{other:?}"),
            })
            .collect()
    };
    let up = types(format!("{mixed} RETURN valueType(x) AS t"));
    let mut down = types(format!("{mixed} DESC RETURN valueType(x) AS t"));
    down.reverse();
    assert_eq!(up, down, "the order down is not the order up turned round");
    let at = up.iter().position(|t| t == "POINT").expect("the point");
    assert!((1..3).contains(&at), "{up:?}");
    let mut beside = [up[at - 1].as_str(), up[at + 1].as_str()];
    beside.sort_unstable();
    assert_eq!(beside, ["DURATION", "VECTOR"], "{up:?}");
}

/// A LIST THAT HOLDS ONE HOLDS NOTHING ELSE, and all of one system: any other is refused with
/// nothing written and no coordinate told.
#[test]
fn it_is_refused_in_a_list_of_other_things_with_nothing_written() {
    for src in [
        "CREATE (n:Place {at: [1.5, $a]})",
        "CREATE (n:Place) SET n.at = [$a, 1.5]",
        "CREATE (n:Place) SET n.at = [$a, date('2026-01-02')]",
        "CREATE (n:Place) SET n.at = [date('2026-01-02'), $a]",
        "CREATE (n:Place) SET n.at = [$a, null]",
        "CREATE (n:Place) SET n.at = [$a, [$b]]",
        "CREATE (n:Place) SET n += {name: 'x', at: [$a, $w]}",
        "CREATE (:Place)-[:NEAR {at: [$a, $w]}]->(:Place)",
        "UNWIND [1, 2] AS i CREATE (n:Place {i: i}) SET n.at = CASE i WHEN 2 THEN [$a, 'x'] ELSE null END",
    ] {
        let g = graph();
        let refused = ask(&g, src).err().unwrap_or_else(|| panic!("a list of a point and something else was stored: {src}"));
        assert!(refused.contains("point"), "{src}: {refused}");
        assert!(!refused.contains("1.5"), "a refusal tells a coordinate: {src}: {refused}");
        assert_eq!(ask(&g, "MATCH (n) RETURN count(n) AS n").expect("read"), [vec![Value::Int(0)]], "{src}: something was written");
    }
}

/// `point()`, a point's own words, `point.distance()` and `point.withinBBox()`, in a statement:
/// as an answer, over rows, in a WHERE and in an ORDER BY.
#[test]
fn a_statement_makes_points_and_measures_between_them() {
    let f = Value::Float;
    for (e, is) in [
        ("point({x: 1.5, y: 2})", p(Srid::Cartesian, &[1.5, 2.0])),
        ("point({longitude: 1.5, latitude: 2}) = $w", Value::Bool(true)),
        ("point({x: 1.5, y: 2, crs: 'wgs-84'}) = $a", Value::Bool(false)),
        ("point(null)", Value::Null),
        ("point({x: null, y: 2})", Value::Null),
        ("point({x: null})", Value::Null),
        ("point({X: 1.5, y: 2}) = $a", Value::Bool(true)),
        ("point.distance(point({x: 1.7e308, y: 0}), point({x: -1.7e308, y: 0}))", f(f64::INFINITY)),
        ("point.distance(point({x: 1e200, y: 0}), point({x: 0, y: 0}))", f(f64::INFINITY)),
        ("point.distance(point({x: 0.1, y: 0.1}), point({x: 0, y: 0}))", f(0.141_421_356_237_309_53)),
        ("$a.x", f(1.5)),
        ("$w.latitude", f(2.0)),
        ("$a.latitude", Value::Null),
        ("point({x: 1, y: 2, z: 3}).z", f(3.0)),
        ("$w.crs + '/' + toString($w.srid)", Value::Str("wgs-84/4326".into())),
        ("point.distance(point({x: 0, y: 0}), point({x: 3, y: 4}))", f(5.0)),
        ("point.distance($a, $w)", Value::Null),
        ("point.distance($a, null)", Value::Null),
        ("point.withinBBox($a, $a, $b)", Value::Bool(true)),
        ("point.withinBBox($c, $a, $b)", Value::Bool(false)),
        ("point.withinBBox($w, $a, $b)", Value::Null),
        ("point.withinBBox($a, null, $b)", Value::Null),
        // Of what is no point, whichever it is and of whatever kind.
        ("point.distance($a, toString(77))", Value::Null),
        ("point.distance($v, $a)", Value::Null),
        ("point.distance($a, [1.5, 2.0])", Value::Null),
        ("point.withinBBox(7 + 7, $a, $b)", Value::Null),
        ("point.withinBBox($a, $a, {x: 9})", Value::Null),
        ("point.distance($a, $a.x) IS NULL", Value::Bool(true)),
    ] {
        assert_eq!(one(&format!("RETURN {e} AS r")), is, "{e}");
    }
    let g = graph();
    ask(&g, "UNWIND range(1, 40) AS i CREATE (:Place {i: i, x: i, y: 0})").expect("written");
    let far = "point.distance(point({x: n.x, y: n.y}), point({x: 10, y: 0}))";
    for (src, is) in [
        (format!("MATCH (n:Place) WHERE {far} <= 1 RETURN n.i AS i ORDER BY i"), vec![9, 10, 11]),
        (format!("MATCH (n:Place) RETURN n.i AS i ORDER BY {far}, i LIMIT 3"), vec![10, 9, 11]),
        (format!("MATCH (n:Place) WITH n, {far} AS d WHERE d > 29 RETURN n.i AS i"), vec![40]),
        ("MATCH (n:Place) WITH n.i AS i, point({x: n.x, y: n.y}) AS p WHERE p.x = 7 RETURN i".into(), vec![7]),
        (
            "MATCH (n:Place) WHERE point.withinBBox(point({x: n.x, y: n.y}), point({x: 38, y: 0}), point({x: 50, y: 1})) \
             RETURN n.i AS i ORDER BY i"
                .into(),
            vec![38, 39, 40],
        ),
        // A node without the coordinates makes no point, and has no distance.
        (format!("CREATE (:Place {{i: 41}}) WITH 1 AS one MATCH (n:Place) WHERE {far} >= 0 RETURN count(n) AS i"), vec![40]),
    ] {
        let rows = ask(&g, &src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
        let is: Rows = is.into_iter().map(|i| vec![Value::Int(i)]).collect();
        assert_eq!(rows, is, "{src}");
    }
}

/// WHAT IS NONE IS REFUSED, by the key or the kind, and never with the value.
#[test]
fn what_makes_no_point_or_measures_none_is_refused_in_words() {
    for (e, says) in [
        ("point({x: 77})", "`y`"),
        ("point({x: '77', y: 1})", "`x`"),
        ("point({longitude: 1, latitude: 77.5 + 77})", "`latitude`"),
        ("point({x: 77, y: 1, crs: 'nowhere77'})", "`crs`"),
        ("point.distance($a)", "2 argument(s)"),
        ("point.withinBBox($a, $b)", "3 argument(s)"),
        ("point({x: 77, X: 77, y: 1})", "`x`"),
    ] {
        let said = ask(&graph(), &format!("RETURN {e} AS r")).err().unwrap_or_else(|| panic!("`{e}` was answered"));
        assert!(said.contains(says), "`{e}`: {said}");
        assert!(!said.contains("77") && !said.contains("1.7"), "`{e}`: a refusal tells the value: {said}");
    }
}
