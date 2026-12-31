//! A DECLARED POINT INDEX gives a statement that asks for the nodes near a place, in a box or at one
//! point the rows the walk of the label gives, in their order: on the Earth and on a plane, for two
//! systems beside each other, across the 180th meridian, alone and in a longer pattern, where nothing
//! is near, before and after writes, in a transaction at its snapshot; and to a session what it may see.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, ReclaimRung, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;
type Counts = BTreeMap<String, u64>;

const SOUGHT: &str = "interp.nodes sought by a point index";
const READ: &str = "interp.nodes read that a point index named";
const SHOPS: u64 = 4_000;

fn tried(g: &Graph, src: &str) -> Result<Rows, String> {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn run(g: &Graph, src: &str) -> Rows {
    tried(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

/// How the points of a graph are written: that of the `i`th shop, that of a place `x` and `y` from the
/// middle of them, and how far a shop is that is near.
struct Form {
    name: &'static str,
    of_a_shop: &'static str,
    at: fn(f64, f64) -> String,
    near: f64,
}

/// Where the `i`th shop is, from nought to one and in no order.
const X: &str = "toFloat(i * 7919 % 2003) / 2003 - 0.5";
const Y: &str = "toFloat(i * 104729 % 2011) / 2011 - 0.5";

const FORMS: [Form; 4] = [
    Form {
        name: "on the Earth",
        of_a_shop: "point({longitude: 4.35 + (X) / 5, latitude: 50.85 + (Y) / 5})",
        at: |x, y| format!("point({{longitude: {:?}, latitude: {:?}}})", 4.35 + x / 5.0, 50.85 + y / 5.0),
        near: 1_500.0,
    },
    Form {
        name: "across the 180th meridian",
        of_a_shop: "point({longitude: 180.0 + (X) / 5, latitude: -16.8 + (Y) / 5})",
        at: |x, y| format!("point({{longitude: {:?}, latitude: {:?}}})", 180.0 + x / 5.0, -16.8 + y / 5.0),
        near: 1_500.0,
    },
    Form {
        name: "on a plane",
        of_a_shop: "point({x: (X) * 100, y: (Y) * 100})",
        at: |x, y| format!("point({{x: {:?}, y: {:?}}})", x * 100.0, y * 100.0),
        near: 9.0,
    },
    Form {
        name: "of two systems, one with heights",
        of_a_shop: "CASE i % 3 WHEN 0 THEN point({x: (X) * 100, y: (Y) * 100, z: i % 10}) ELSE point({x: (X) * 100, y: (Y) * 100}) END",
        at: |x, y| format!("point({{x: {:?}, y: {:?}}})", x * 100.0, y * 100.0),
        near: 9.0,
    },
];

/// The shops, each in one of ten towns, a tenth of them `Secret`; and a hundred places that are no shops.
fn shops(form: &Form) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let at = form.of_a_shop.replace('X', X).replace('Y', Y);
    run(&g, "CREATE POINT INDEX FOR (s:Shop) ON (s.at)");
    run(&g, "UNWIND range(0, 9) AS i CREATE (:Town {k: i})");
    run(&g, &format!("UNWIND range(1, {SHOPS}) AS i MATCH (t:Town {{k: i % 10}}) CREATE (:Shop {{k: i, at: {at}}})-[:IN]->(t)"));
    run(&g, "MATCH (s:Shop) WHERE s.k % 10 = 3 SET s:Secret");
    run(&g, &format!("UNWIND range(5001, 5100) AS i CREATE (:Place {{k: i, at: {at}}})"));
    g
}

/// `src` by the index, held to the walk's rows; how often the index was sought and what was read for it.
fn held(g: &Graph, src: &str, when: &str) -> (Rows, u64, u64) {
    let (is, c) = held_counting(g, src, when);
    let n = |c: &Counts, k: &str| c.get(k).copied().unwrap_or(0);
    (is, n(&c, SOUGHT), n(&c, READ))
}

/// [`held`], with all that was counted on the way by the index: a recorder around it sees none of that.
fn held_counting(g: &Graph, src: &str, when: &str) -> (Rows, Counts) {
    g.set_property_seek(false);
    let is = run(g, src);
    g.set_property_seek(true);
    let (got, c) = engram_observe::with_counters(|| run(g, src));
    assert_eq!(got, is, "{when}: the point index answers otherwise than the walk: `{src}`");
    (is, c)
}

/// A question, `C` the middle, `L` and `H` the corners of a box about it, `P` a shop's own point, `F` a
/// place where nothing is, and `R` how far is near; and whether the index is sought for it.
const ASKS: [(&str, bool); 18] = [
    ("MATCH (s:Shop) WHERE point.distance(s.at, C) < R RETURN s.k", true),
    ("MATCH (s:Shop) WHERE point.distance(C, s.at) <= R RETURN s.k, s.at", true),
    ("MATCH (s:Shop) WHERE R > point.distance(s.at, C) AND s.k % 2 = 0 RETURN count(*) AS n, min(s.k) AS least", true),
    ("MATCH (s:Shop) WHERE point.withinBBox(s.at, L, H) RETURN s.k", true),
    ("MATCH (s:Shop) WHERE s.at = P RETURN s.k", true),
    ("MATCH (s:Shop {at: P}) RETURN s.k", true),
    ("MATCH (s:Shop) WHERE point.distance(s.at, C) < R RETURN s.k ORDER BY point.distance(s.at, C), s.k LIMIT 5", true),
    ("MATCH (t:Town)<-[:IN]-(s:Shop) WHERE point.distance(s.at, C) < R RETURN t.k, s.k ORDER BY t.k, s.k", true),
    ("MATCH p = (s:Shop)-[:IN]->(t) WHERE point.withinBBox(s.at, L, H) RETURN s.k, t.k, length(p) ORDER BY s.k", true),
    ("MATCH (s:Shop), (t:Town) WHERE point.distance(s.at, C) < R AND t.k < 2 RETURN s.k, t.k ORDER BY s.k, t.k", true),
    ("MATCH (s:Shop) WHERE point.distance(s.at, C) < R WITH s, s.k % 7 AS seventh RETURN seventh, count(s) AS n ORDER BY seventh", true),
    ("MATCH (s:Shop) WHERE point.distance(s.at, F) < R RETURN s.k", true),
    ("MATCH (s:Shop) WHERE point.distance(s.at, F) < R RETURN count(s) AS n, collect(s.k) AS ks", true),
    ("MATCH (s:Shop) WHERE point.withinBBox(s.at, H, L) RETURN count(s) AS n", true),
    ("MATCH (s:Shop) WHERE point.distance(s.at, C) < R OR s.k = 1 RETURN s.k", false),
    ("MATCH (s:Shop) WHERE NOT point.distance(s.at, C) < R RETURN count(s) AS n", false),
    ("MATCH (t:Town {k: 3})<-[:IN]-(s:Shop) WHERE point.distance(s.at, C) < R RETURN s.k ORDER BY s.k", false),
    ("OPTIONAL MATCH (s:Shop) WHERE point.distance(s.at, C) < R RETURN s.k", false),
];

/// `ask` of a graph of `form`'s.
fn said(ask: &str, form: &Form) -> String {
    let shop = form.of_a_shop.replace('X', X).replace('Y', Y).replace("i ", "77 ");
    ask.replace("C)", &format!("{})", (form.at)(0.0, 0.0)))
        .replace("(C,", &format!("({},", (form.at)(0.0, 0.0)))
        .replace("L, H)", &format!("{}, {})", (form.at)(-0.05, -0.05), (form.at)(0.05, 0.05)))
        .replace("H, L)", &format!("{}, {})", (form.at)(0.05, 0.05), (form.at)(-0.05, -0.05)))
        .replace("= P", &format!("= {shop}"))
        .replace("at: P", &format!("at: {shop}"))
        .replace(", F)", &format!(", {})", (form.at)(20.0, 20.0)))
        .replace(" R ", &format!(" {:?} ", form.near))
}

/// A question whose place an earlier clause gives; for how many of its rows the index is sought.
const LATER: [(&str, u64); 14] = [
    ("WITH (C) AS here MATCH (s:Shop) WHERE point.distance(s.at, here) < R RETURN s.k ORDER BY s.k", 1),
    ("WITH (C) AS here, R AS far MATCH (s:Shop) WHERE point.distance(here, s.at) <= far RETURN s.k, point.distance(s.at, here) AS d ORDER BY s.k", 1),
    ("WITH (C) AS here MATCH (s:Shop)-[:IN]->(t:Town) WHERE point.distance(s.at, here) < R RETURN t.k, count(s) AS n ORDER BY t.k", 1),
    ("WITH (C) AS here MATCH (s:Shop) WHERE point.distance(s.at, here) < R WITH s, here ORDER BY s.k LIMIT 3 RETURN s.k, here", 1),
    ("UNWIND [(C), (E), (F)] AS here MATCH (s:Shop) WHERE point.distance(s.at, here) < R RETURN here, s.k ORDER BY s.k, here.x", 3),
    ("UNWIND [(F), (F)] AS here MATCH (s:Shop) WHERE point.distance(s.at, here) < R RETURN count(s) AS n", 2),
    ("MATCH (h:Shop {k: 77}) MATCH (s:Shop) WHERE point.distance(s.at, h.at) < R RETURN h.k, s.k ORDER BY s.k", 1),
    ("MATCH (h:Shop {k: 77}) WITH h.at AS here MATCH (s:Shop {at: here}) RETURN s.k", 1),
    ("MATCH (h:Place) WITH h ORDER BY h.k LIMIT 5 MATCH (s:Shop) WHERE point.distance(s.at, h.at) < R RETURN h.k, s.k ORDER BY h.k, s.k", 5),
    // One that does not say it leaves few; a node that is bound already; one that may be none.
    ("MATCH (h:Place) WITH h ORDER BY h.k SKIP 98 MATCH (s:Shop) WHERE point.distance(s.at, h.at) < R RETURN h.k, s.k ORDER BY h.k, s.k", 0),
    ("MATCH (s:Shop {k: 77}) WITH s, (C) AS here MATCH (s:Shop) WHERE point.distance(s.at, here) < R RETURN s.k", 0),
    ("MATCH (h:Shop {k: 77}) WITH h MATCH (h)-[:IN]->(t)<-[:IN]-(s:Shop) WHERE point.distance(s.at, h.at) < R RETURN s.k ORDER BY s.k", 0),
    ("WITH (C) AS here OPTIONAL MATCH (s:Shop) WHERE point.distance(s.at, here) < R RETURN count(s) AS n", 0),
    ("UNWIND [(C), null] AS here MATCH (s:Shop) WHERE point.distance(s.at, here) < R RETURN s.k ORDER BY s.k", 0),
];

fn ask_all(g: &Graph, form: &Form, when: &str) {
    let mut found = 0;
    for (ask, by_the_index) in ASKS {
        let (rows, sought, _) = held(g, &said(ask, form), &format!("{}, {when}", form.name));
        assert_eq!(sought > 0, by_the_index, "{}, {when}: whether by the index: `{ask}`", form.name);
        found += rows.len();
    }
    assert!(found > 200, "the premise: {found} rows in all");
    for (ask, rows) in LATER {
        // Its places, written as `said` has them.
        let src = said(&ask.replace("E)", &format!("{})", (form.at)(0.1, 0.1))).replace("F)", &format!("{})", (form.at)(20.0, 20.0))), form);
        let sought = held(g, &src, &format!("{}, {when}, a place given before", form.name)).1;
        assert_eq!(sought, rows, "{}, {when}: for how many rows by the index: `{ask}`", form.name);
    }
}

/// MORE PLACES THAN A FEW are asked as without an index.
#[test]
fn more_places_than_a_few_are_not_sought_one_by_one() {
    let form = &FORMS[2];
    let g = shops(form);
    let near = |places: u64| said(&format!("MATCH (h:Place) WHERE h.k <= {} WITH h MATCH (s:Shop) WHERE point.distance(s.at, h.at) < R RETURN h.k, s.k ORDER BY h.k, s.k", 5_000 + places), form);
    assert_eq!(held(&g, &near(64), "as many as are few").1, 64);
    assert_eq!(held(&g, &near(65), "one more").1, 0);
}

#[test]
fn a_point_index_answers_as_the_walk_does() {
    for form in &FORMS {
        let g = shops(form);
        ask_all(&g, form, "as made");
        let (rows, _, read) = held(&g, &said(ASKS[0].0, form), "as made");
        assert!(read < SHOPS / 8 && read <= 4 * rows.len() as u64 + 64, "{}: {read} read for {} rows", form.name, rows.len());
        let middle = (form.at)(0.0, 0.0);
        for w in [
            format!("MATCH (s:Shop) WHERE s.k % 97 = 0 SET s.at = {middle}").as_str(),
            // Further out than any was as the index was made, and near none.
            format!("MATCH (s:Shop) WHERE s.k % 101 = 0 SET s.at = {}", (form.at)(3.0, -3.0)).as_str(),
            "MATCH (s:Shop) WHERE s.k % 89 = 0 REMOVE s.at",
            "MATCH (s:Shop) WHERE s.k % 83 = 0 DETACH DELETE s",
            "MATCH (p:Place) WHERE p.k % 2 = 0 SET p:Shop",
            "MATCH (s:Shop) WHERE s.k % 79 = 0 REMOVE s:Shop",
            format!("CREATE (:Shop {{k: 9000, at: {middle}}}), (:Shop {{k: 9001}})").as_str(),
        ] {
            run(&g, w);
            held(&g, &said(ASKS[0].0, form), w);
        }
        let further = said("MATCH (s:Shop) WHERE point.distance(s.at, Z) < R RETURN s.k", form).replace("Z)", &format!("{})", (form.at)(3.0, -3.0)));
        assert!(!held(&g, &further, "further out").0.is_empty(), "the premise: some are out there");
        ask_all(&g, form, "written since");
    }
}

/// A POINT AT THE VERY RADIUS is found by `<=` and not by `<`, and the other way round a digit further and
/// a digit less far, by the index as by the walk: where the last digit of its distance is rounded up, where
/// it is rounded down, where the distance is a whole number, and where it is nought and the point another.
#[test]
fn a_point_exactly_at_the_radius_is_found_as_by_the_walk() {
    let g = shops(&FORMS[2]);
    let places: [(&[f64], f64); 9] = [
        (&[3.0, 4.0], 5.0),
        (&[-7.0, 0.0], 7.0),
        (&[0.1, 0.1], 0.141_421_356_237_309_53),
        (&[0.1, -0.4], 0.412_310_562_561_766_1),
        (&[-0.1, 1.5], 1.503_329_637_837_290_7),
        (&[4.0, 0.1], 4.001_249_804_748_512),
        (&[1e-170, 0.0], 0.0),
        (&[2.0, 3.0, 6.0], 7.0),
        (&[0.0, 0.0, -1e-170], 0.0),
    ];
    let at = |c: &[f64]| {
        let named: Vec<String> = ["x", "y", "z"].iter().zip(c).map(|(name, c)| format!("{name}: {c:?}")).collect();
        format!("point({{{}}})", named.join(", "))
    };
    for (k, (place, _)) in (20_000..).zip(places) {
        run(&g, &format!("CREATE (:Shop {{k: {k}, at: {}}})", at(place)));
    }
    for (k, (place, far)) in (20_000_i64..).zip(places) {
        let from = at(&[0.0; 3][..place.len()]);
        assert_eq!(run(&g, &format!("RETURN point.distance({}, {from}) AS d", at(place))), [[Value::Float(far)]], "how far {place:?} is");
        for (op, reach, is) in [("<=", far, true), ("<", far, false), ("<", far.next_up(), true), ("<=", far.next_down(), false)] {
            if reach < 0.0 {
                continue;
            }
            let (rows, sought, _) = held(&g, &format!("MATCH (s:Shop) WHERE point.distance(s.at, {from}) {op} {reach:?} RETURN s.k"), "at the radius");
            assert_eq!(sought, 1, "the premise: by the index, {place:?} {op} {reach:?}");
            assert_eq!(rows.contains(&vec![Value::Int(k)]), is, "whether {place:?} is {op} {reach:?} away");
        }
    }
}

/// WHAT STANDS BEFORE A PLACE THAT IS SOUGHT is run by itself, and nobody can tell: an error of it is the
/// statement's, in a row past the few too, and `*` shows every name there is, over no row as well. It is
/// not cut off where no index will be asked for the rest.
#[test]
fn what_stands_before_a_place_is_run_as_the_statement_has_it() {
    const CUT: &str = "interp.the clauses before a place that is sought were run apart";
    let g = shops(&FORMS[2]);
    let answered = |src: &str| {
        let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
        run_stmt(&g, &s, BTreeMap::new()).map(|r| (r.columns, r.rows)).map_err(|e| e.to_string())
    };
    let near = "MATCH (s:Shop) WHERE point.distance(s.at, here) < 9.0";
    for (before, after, fails, cut) in [
        ("UNWIND [2, 0, 1] AS i WITH point({x: 1 / i, y: 0}) AS here", "RETURN count(s) AS n", true, false),
        ("UNWIND range(1, 100) AS i WITH point({x: 1 / (i - 90), y: 0}) AS here", "RETURN count(s) AS n", true, false),
        ("UNWIND range(1, 100) AS i WITH point({x: i, y: 0}) AS here LIMIT 3", "RETURN count(s) AS n", false, true),
        ("WITH point({x: 0, y: 0}) AS here, 1 AS z, 2 AS a", "RETURN * ORDER BY s.k", false, true),
        ("WITH point({x: 9000, y: 0}) AS here, 1 AS z, 2 AS a", "RETURN *", false, true),
        ("UNWIND [1, 2] AS z WITH z, point({x: 0, y: 0}) AS here", "WITH *, s.k AS k RETURN z, k ORDER BY k, z", false, true),
    ] {
        let src = format!("{before} {near} {after}");
        g.set_property_seek(false);
        let is = answered(&src);
        g.set_property_seek(true);
        let (got, c) = engram_observe::with_counters(|| answered(&src));
        assert_eq!(got, is, "cut before its place, the statement answers otherwise: `{src}`");
        assert_eq!((is.is_err(), c.contains_key(CUT)), (fails, cut), "`{src}`");
    }
    // A label of a hundred is read whole.
    run(&g, "CREATE POINT INDEX FOR (p:Place) ON (p.at)");
    let c = engram_observe::with_counters(|| run(&g, &format!("WITH point({{x: 0, y: 0}}) AS here {near} RETURN count(s) AS n").replace(":Shop", ":Place"))).1;
    assert!(!c.contains_key(CUT), "cut for an index that is not asked");
}

/// A TRANSACTION FINDS WHAT WAS THERE AS IT BEGAN, whatever others have moved since: as a server reads
/// for one, on its graph while that stands and after on its view, by the graph's index.
#[test]
fn a_transaction_finds_what_was_near_as_it_began() {
    let form = &FORMS[0];
    let g = Arc::new(shops(form));
    let ask = said(ASKS[0].0, form);
    let first = held(&g, &ask, "before").0;
    let Some(Value::Int(one)) = first.first().map(|row| row[0].clone()) else { panic!("the premise: something is near: {first:?}") };
    let (txn, at) = g.open_txn_at();
    let (txn, _) = g.with_txn(txn.reading_only(), || held(&g, &ask, "in it, as it began"));
    run(&g, &format!("MATCH (s:Shop) WHERE s.k = {one} SET s.at = {}", (form.at)(20.0, 20.0)));
    run(&g, &format!("MATCH (s:Shop) WHERE s.k = {one} + 1 SET s.at = {}", (form.at)(0.0, 0.0)));
    assert_ne!(held(&g, &ask, "for everybody").0, first, "the premise: they moved");
    let (view, _hold) = g.view_at_snapshot(&at).expect("a view");
    let (txn, (then, sought, _)) = g.with_txn(txn, || held(&view, &ask, "in it, others having moved"));
    g.rollback_owned(txn);
    assert_eq!((then, sought), (first, 1), "a node was missed that was near as the transaction began");
}

/// MANY POINTS COME TO LIE where none was as the index was made, past what its steps are laid over: it is
/// made again, once, and tells them apart.
#[test]
fn an_index_whose_points_went_elsewhere_is_made_again() {
    const BUILT: &str = "graph.point index built";
    let form = &FORMS[2];
    let g = shops(form);
    held(&g, &said(ASKS[0].0, form), "as made");
    run(&g, "UNWIND range(1, 1500) AS i CREATE (:Shop {k: 10000 + i, at: point({x: 1.0e9 + i, y: 1.0e9})})");
    let ask = "MATCH (s:Shop) WHERE point.distance(s.at, point({x: 1.0e9 + 700, y: 1.0e9})) < 50 RETURN s.k";
    let (rows, c) = held_counting(&g, ask, "far away");
    assert_eq!((rows.len(), c.get(SOUGHT)), (99, Some(&1)), "points that came to lie far away are not told apart");
    assert_eq!(c.get(BUILT), Some(&1), "the premise: made again");
    let (_, c) = held_counting(&g, ask, "far away, again");
    assert_eq!((c.get(SOUGHT), c.get(BUILT)), (Some(&1), None), "made again at every question");
    assert_eq!(held(&g, &said(ASKS[0].0, form), "where the first are").1, 1);
}

/// A NODE THAT HAS NO POINT THERE, a text, a number, a list or nothing, is in no index, and what is asked of
/// its distance is null: it is no row of a condition every row has to satisfy, however many of them there
/// are, and it is one where null is asked for or turned into true, for which the index is not sought.
#[test]
fn a_node_with_no_point_is_answered_as_without_an_index() {
    let form = &FORMS[2];
    let g = shops(form);
    let near = "point.distance(s.at, C) < R ";
    let boxed = "point.withinBBox(s.at, L, H)";
    for (write, no_point) in [
        ("MATCH (s:Shop) WHERE s.k <= 2000 AND s.k % 4 = 0 SET s.at = CASE s.k % 3 WHEN 0 THEN 'behind the church' WHEN 1 THEN s.k ELSE [1.5, 2.0] END", 500),
        ("MATCH (s:Shop) WHERE s.k <= 40 AND s.k % 4 = 1 REMOVE s.at", 510),
        ("MATCH (s:Shop) WHERE s.k <= 400 AND s.k % 4 = 0 SET s.at = point({x: 0, y: 0})", 410),
    ] {
        run(&g, write);
        for made_again in [false, true] {
            if made_again {
                g.forget_all_cached();
            }
            for (where_, by_the_index) in [
                (near.to_string(), true),
                (boxed.to_string(), true),
                (format!("s.k % 2 = 0 AND {near}AND {boxed}"), true),
                (format!("{boxed} IS NULL"), false),
                ("point.distance(s.at, C) IS NULL".to_string(), false),
                (format!("coalesce({boxed}, true)"), false),
                ("coalesce(point.distance(s.at, C), 0.0) < R ".to_string(), false),
                (format!("NOT {boxed}"), false),
                (format!("NOT coalesce({boxed}, false)"), false),
                (format!("{boxed} OR s.k = 4"), false),
            ] {
                let src = said(&format!("MATCH (s:Shop) WHERE {where_} RETURN s.k"), form);
                let (rows, sought, _) = held(&g, &src, write);
                assert!(!rows.is_empty(), "the premise: `{src}`");
                assert_eq!(sought > 0, by_the_index, "whether by the index, where null may be an answer: `{src}`");
                if where_.ends_with("IS NULL") {
                    assert_eq!(rows.len(), no_point, "every node with no point is one whose distance is null: `{src}`");
                }
            }
        }
    }
}

/// A SESSION is shown no node it may not see, in no count either; and is given nothing by an index it
/// may not know of.
#[test]
fn a_session_is_given_what_it_may_see() {
    let form = &FORMS[0];
    let g = shops(form);
    let hides = |label: &str| {
        Some(Arc::new(AccessScope { labels: Visibility { only: None, hidden: [label.to_string()].into_iter().collect() }, ..AccessScope::default() }))
    };
    for (ask, _) in &ASKS[..4] {
        // The odd ones, among which every `Secret` is: of the even ones none is hidden.
        let src = said(ask, form).replace("s.k % 2 = 0", "s.k % 2 = 1");
        let all = held(&g, &src, "to all").0;
        let (seen, sought, _) = with_access(hides("Secret"), || held(&g, &src, "to a session"));
        assert_eq!(sought, 1, "the premise: by the index: `{src}`");
        assert_ne!(seen, all, "the premise: something was hidden: `{src}`");
    }
    let (rows, sought, _) = with_access(hides("Shop"), || held(&g, &said(ASKS[0].0, form), "to one who may see no shop"));
    assert_eq!((rows.len(), sought), (0, 0), "sought by an index the session may not know of");
    let denies = Arc::new(AccessScope { denied_props: ["at".to_string()].into_iter().collect(), ..AccessScope::default() });
    let (refused, c) = with_access(Some(denies), || engram_observe::with_counters(|| tried(&g, &said(ASKS[0].0, form))));
    assert!(refused.is_err() && !c.contains_key(SOUGHT), "a property the session may not read was sought: {c:?}");
}

/// IT IS LISTED, made once, dropped, and gone from memory at a DROP and at a shred; and the memory
/// reclaim may let go of it, after which the next question makes it again.
#[test]
fn a_point_index_is_declared_listed_and_let_go_of() {
    let form = &FORMS[0];
    let g = shops(form);
    let listed = || run(&g, "SHOW POINT INDEXES YIELD name, type, entityType, labelsOrTypes, properties RETURN name, type, entityType, labelsOrTypes, properties");
    let text = |s: &str| Value::Str(s.into());
    let one = vec![text("point_Shop_at"), text("POINT"), text("NODE"), Value::List(vec![text("Shop")].into()), Value::List(vec![text("at")].into())];
    assert_eq!(listed(), std::slice::from_ref(&one));
    run(&g, "CREATE POINT INDEX again IF NOT EXISTS FOR (s:Shop) ON (s.at) OPTIONS {indexConfig: {`spatial.cartesian.min`: [-100.0, -100.0]}}");
    assert_eq!(listed(), [one], "an equivalent one was made");
    for wrong in ["{indexConfig: {`spatial.mars.min`: [0, 0]}}", "{indexConfig: {`spatial.wgs-84.min`: [0]}}", "{indexProvider: 'range-1.0'}", "{deep: true}"] {
        assert!(tried(&g, &format!("CREATE POINT INDEX w FOR (s:Shop) ON (s.elsewhere) OPTIONS {wrong}")).is_err(), "taken: {wrong}");
    }
    let over = tried(&g, "CREATE POINT INDEX FOR ()-[r:IN]-() ON (r.at)").expect_err("over relationships");
    assert!(over.contains("POINT index is over nodes"), "{over}");

    let ask = said(ASKS[0].0, form);
    let rows = held(&g, &ask, "made").0;
    let is_held = || g.index_snapshots_over_for_test("at");
    assert_eq!(is_held(), 1);
    engram_graph::RECLAIM_SMALL_FLOOR.store(1_024, std::sync::atomic::Ordering::Relaxed);
    let may_go = g.reclaimable().at(ReclaimRung::DeclaredIndexes);
    let gone = g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX);
    assert_eq!((gone.structures, gone.freed, is_held()), (1, may_go, 0), "the reclaim could not let go of the points");
    let (again, sought, _) = held(&g, &ask, "made again");
    assert_eq!((&again, sought, is_held()), (&rows, 1, 1), "made again by the next question");
    g.forget_all_cached();
    assert_eq!(is_held(), 0, "a shred left the points in memory");
    assert_eq!(held(&g, &ask, "after").0, rows);
    run(&g, "DROP INDEX point_Shop_at");
    assert_eq!((is_held(), held(&g, &ask, "dropped").1), (0, 0), "a dropped index is held, or sought");
}
