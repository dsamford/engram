//! IC11'S SEMIJOIN COMPARES A YEAR AND A NAME AS CYPHER DOES (ledger L-2459).
//!
//! The anchored-endpoint semijoin (`ic11_semijoin.rs`) kept a `WORK_AT` only when its
//! year was an INTEGER below an INTEGER bound, so a year stored as `2010.0` was dropped
//! where Cypher's `2010.0 < 2015` keeps it, and a FLOAT bound declined the fast path.
//! It matched the country by structural equality, under which `42` and `42.0` differ
//! and a null anchor named a country with no name. It now keeps a year whose `<`
//! against the bound is true, matches the country by `=`, and leaves a name two
//! countries answer to the general path, since each of its rows binds one country.
//! Every case is checked against the general multistage path and the interpreter.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

fn node(g: &Graph, label: &str, props: &[(&str, Value)]) -> u64 {
    let mut m = BTreeMap::new();
    for (k, v) in props {
        m.insert((*k).to_string(), v.clone());
    }
    g.create_node(&[label.into()], &m).expect("node")
}
fn rel(g: &Graph, s: u64, t: &str, d: u64) {
    g.create_rel(s, t, d, &BTreeMap::new()).expect("rel");
}
fn work(g: &Graph, s: u64, d: u64, from: Value) {
    let mut m = BTreeMap::new();
    m.insert("workFrom".to_string(), from);
    g.create_rel(s, "WORK_AT", d, &m).expect("work");
}
fn rows(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Rows {
    let q = parse_statement(src).unwrap();
    run_query(g, &q, params.clone()).unwrap().rows
}
fn i(n: i64) -> Value {
    Value::Int(n)
}
fn f(x: f64) -> Value {
    Value::Float(x)
}
fn s(x: &str) -> Value {
    Value::Str(x.into())
}

/// The semijoin's rows, the general path's and the interpreter's.
fn three(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> (Rows, Rows, Rows) {
    g.set_columnar_scans(true);
    g.set_ic11_semijoin(true);
    let sj = rows(g, src, params);
    g.set_ic11_semijoin(false);
    let general = rows(g, src, params);
    g.set_ic11_semijoin(true);
    g.set_columnar_scans(false);
    let interp = rows(g, src, params);
    g.set_columnar_scans(true);
    (sj, general, interp)
}

/// Whether the statement took the semijoin.
fn fired(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> bool {
    g.set_columnar_scans(true);
    g.set_ic11_semijoin(true);
    let (_, trace) = engram_observe::with_trace(|| rows(g, src, params));
    trace
        .counters()
        .get("interp.pipeline ic11 semijoin")
        .copied()
        .unwrap_or(0)
        > 0
}

/// IC11 with the country's name and the bound written in.
fn ic11(name: &str, bound: &str) -> String {
    format!(
        "MATCH (:Person {{id: 10}})-[:KNOWS*1..2]-(friend:Person) \
         WITH DISTINCT friend \
         MATCH (friend)-[w:WORK_AT]->(company:Company)-[:IS_LOCATED_IN]->(:Country {{name: {name}}}) \
         WHERE w.workFrom < {bound} \
         RETURN friend.id AS pid, company.name AS org, w.workFrom AS yr \
         ORDER BY yr ASC, toInteger(pid) ASC, org DESC LIMIT 10"
    )
}

/// One person, a friend, and three companies in one country.
fn graph(country_name: Value) -> (Graph, u64, [u64; 3]) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let p0 = node(&g, "Person", &[("id", i(10))]);
    let p1 = node(&g, "Person", &[("id", i(1))]);
    rel(&g, p0, "KNOWS", p1);
    let c0 = node(&g, "Country", &[("name", country_name)]);
    let mut comps = [0u64; 3];
    for (k, c) in comps.iter_mut().enumerate() {
        *c = node(&g, "Company", &[("name", s(&format!("Comp{k}")))]);
        rel(&g, *c, "IS_LOCATED_IN", c0);
    }
    (g, p1, comps)
}

fn none() -> BTreeMap<String, Value> {
    BTreeMap::new()
}

#[test]
fn a_float_year_below_an_integer_bound_is_kept() {
    let (g, p1, comps) = graph(s("Country0"));
    work(&g, p1, comps[0], f(2010.0)); // a float year: kept by `<`
    work(&g, p1, comps[1], i(2012));
    work(&g, p1, comps[2], f(2015.0)); // equal to the bound: not below it
    let src = ic11("'Country0'", "2015");
    let (sj, general, interp) = three(&g, &src, &none());
    assert_eq!(sj, general, "semijoin vs general");
    assert_eq!(sj, interp, "semijoin vs interpreter");
    assert_eq!(
        sj,
        vec![
            vec![i(1), s("Comp0"), f(2010.0)],
            vec![i(1), s("Comp1"), i(2012)]
        ]
    );
    assert!(
        fired(&g, &src, &none()),
        "an integer bound takes the semijoin"
    );
}

#[test]
fn an_integer_year_below_a_float_bound_is_kept_by_the_semijoin() {
    let (g, p1, comps) = graph(s("Country0"));
    work(&g, p1, comps[0], i(2010));
    work(&g, p1, comps[1], i(2012));
    work(&g, p1, comps[2], i(2013));
    for (bound, want) in [
        (
            "2012.5",
            vec![
                vec![i(1), s("Comp0"), i(2010)],
                vec![i(1), s("Comp1"), i(2012)],
            ],
        ),
        (
            "2013.0",
            vec![
                vec![i(1), s("Comp0"), i(2010)],
                vec![i(1), s("Comp1"), i(2012)],
            ],
        ),
        ("2009.5", vec![]),
    ] {
        let src = ic11("'Country0'", bound);
        let (sj, general, interp) = three(&g, &src, &none());
        assert_eq!(sj, general, "bound {bound}: semijoin vs general");
        assert_eq!(sj, interp, "bound {bound}: semijoin vs interpreter");
        assert_eq!(sj, want, "bound {bound}");
        assert!(
            fired(&g, &src, &none()),
            "bound {bound}: a float bound takes the semijoin"
        );
    }
}

#[test]
fn a_country_named_by_an_integer_is_found_by_its_float_and_the_other_way() {
    for (stored, anchor) in [(i(42), "42.0"), (f(42.0), "42")] {
        let (g, p1, comps) = graph(stored.clone());
        work(&g, p1, comps[0], i(2010));
        let src = ic11(anchor, "2015");
        let (sj, general, interp) = three(&g, &src, &none());
        assert_eq!(sj, general, "{stored:?} by {anchor}: semijoin vs general");
        assert_eq!(
            sj, interp,
            "{stored:?} by {anchor}: semijoin vs interpreter"
        );
        assert_eq!(
            sj,
            vec![vec![i(1), s("Comp0"), i(2010)]],
            "{stored:?} by {anchor}"
        );
        assert!(
            fired(&g, &src, &none()),
            "{stored:?} by {anchor}: the anchor takes the semijoin"
        );
    }
}

#[test]
fn a_null_anchor_names_no_country() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let p0 = node(&g, "Person", &[("id", i(10))]);
    let p1 = node(&g, "Person", &[("id", i(1))]);
    rel(&g, p0, "KNOWS", p1);
    let nameless = node(&g, "Country", &[("code", s("X"))]);
    let comp = node(&g, "Company", &[("name", s("Comp0"))]);
    rel(&g, comp, "IS_LOCATED_IN", nameless);
    work(&g, p1, comp, i(2010));
    let src = ic11("$n", "2015");
    let params = BTreeMap::from([("n".to_string(), Value::Null)]);
    let (sj, general, interp) = three(&g, &src, &params);
    assert_eq!(sj, general, "semijoin vs general");
    assert_eq!(sj, interp, "semijoin vs interpreter");
    assert!(sj.is_empty(), "`name = null` holds for no country: {sj:?}");
}

#[test]
fn two_countries_answering_the_anchor_are_left_to_the_general_path() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let p0 = node(&g, "Person", &[("id", i(10))]);
    let p1 = node(&g, "Person", &[("id", i(1))]);
    rel(&g, p0, "KNOWS", p1);
    let k1 = node(&g, "Country", &[("name", s("Twin")), ("code", s("K1"))]);
    let k2 = node(&g, "Country", &[("name", s("Twin")), ("code", s("K2"))]);
    let a = node(&g, "Company", &[("name", s("CompA"))]);
    let b = node(&g, "Company", &[("name", s("CompB"))]);
    let both = node(&g, "Company", &[("name", s("CompC"))]);
    rel(&g, a, "IS_LOCATED_IN", k1);
    rel(&g, b, "IS_LOCATED_IN", k2);
    rel(&g, both, "IS_LOCATED_IN", k1);
    rel(&g, both, "IS_LOCATED_IN", k2);
    work(&g, p1, a, i(2010));
    work(&g, p1, b, i(2011));
    work(&g, p1, both, i(2012));
    let src = "MATCH (:Person {id: 10})-[:KNOWS*1..2]-(friend:Person) \
        WITH DISTINCT friend \
        MATCH (friend)-[w:WORK_AT]->(company:Company)-[:IS_LOCATED_IN]->(k:Country {name: 'Twin'}) \
        WHERE w.workFrom < 2015 \
        RETURN company.name AS org, k.code AS code, w.workFrom AS yr \
        ORDER BY yr ASC, code ASC LIMIT 10";
    let (sj, general, interp) = three(&g, src, &none());
    assert_eq!(sj, general, "semijoin vs general");
    assert_eq!(sj, interp, "semijoin vs interpreter");
    assert_eq!(
        sj,
        vec![
            vec![s("CompA"), s("K1"), i(2010)],
            vec![s("CompB"), s("K2"), i(2011)],
            vec![s("CompC"), s("K1"), i(2012)],
            vec![s("CompC"), s("K2"), i(2012)],
        ],
        "each row names its company's own country, and a company in both is two rows"
    );
    assert!(
        !fired(&g, src, &none()),
        "two countries answer the anchor: the general path's"
    );
}
