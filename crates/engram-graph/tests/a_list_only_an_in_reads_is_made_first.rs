//! `MATCH .. WITH collect(v.p) AS l MATCH <chain> WHERE x.k IN l ..`: the list is made first,
//! and what follows is run in columns over it, where nothing but an `IN` reads the list. Asked
//! with the switch on, with it off, and by the general plan alone: the rows are the same, over
//! two schemas, and so is which statements are taken.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::explain::{PlanOperator, describe};
use engram_graph::{AccessScope, Graph, Visibility, run_query, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SERVED: &str = "interp.pipeline list prelude served";
const NO_ROAD: &str = "interp.pipeline list prelude left: the pipeline has no road for what follows the list";
const NOT_PLAIN: &str = "interp.pipeline list prelude left: a list holds a value that is no plain one";
const HIDES: &str = "interp.pipeline list prelude left: a null of one condition would hide the error of another";
const FOR_NOTHING: &str = "interp.pipeline list prelude made for nothing: what follows the list declined as it ran";

/// The second schema's names for the first's.
const OTHERS: [(&str, &str); 8] = [
    (":Reed", ":Lantern"),
    (":Pond", ":Attic"),
    (":HOLDS", ":LIT_BY"),
    (":NEAR", ":ABOVE"),
    (".tag", ".shade"),
    ("tag:", "shade:"),
    (".many", ".hours"),
    ("many:", "hours:"),
];

fn renamed(q: &str) -> String {
    OTHERS.iter().fold(q.to_string(), |q, (name, other)| q.replace(name, other))
}

type Rows = Result<Vec<Vec<Value>>, String>;

fn run(g: &Graph, q: &str) -> Rows {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    run_query(g, &parsed, BTreeMap::new()).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

fn empty() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// Six `Reed {id, tag, many}`, some of whose tags are alike, one `Reed` with its id alone, and
/// four `Pond {id, tag}`, each of which holds some, one of them one twice.
fn estate(names: fn(&str) -> String) -> Graph {
    let g = empty();
    for q in [
        "UNWIND range(1, 6) AS i CREATE (:Reed {id: i, tag: i % 4, word: 'w' + toString(i % 4), half: i / 2.0, \
         day: date({year: 2020, month: 1, day: 1 + i % 4}), many: [i, i + 1]}) RETURN 1",
        "CREATE (:Reed {id: 7}) RETURN 1",
        "UNWIND range(1, 4) AS i CREATE (:Pond {id: i, tag: i}) RETURN 1",
        "MATCH (p:Pond), (r:Reed) WHERE (p.id + r.id) % 3 = 0 CREATE (p)-[:HOLDS {n: r.id}]->(r) RETURN 1",
        "MATCH (p:Pond {id: 1}), (r:Reed) WHERE r.id IN [2, 7] CREATE (p)-[:HOLDS {n: 9}]->(r) RETURN 1",
        "MATCH (p:Pond), (r:Reed) WHERE p.id = r.id CREATE (r)-[:NEAR]->(p) RETURN 1",
    ] {
        run(&g, &names(q)).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    g
}

/// `rows` with what each list in them holds put in one order. No clause orders what a `collect`
/// gathers: two roads that come to a group's rows from other ends give it in other orders. The
/// rows themselves, how often each value is in a list and every other value stay as they are.
fn lists_in_one_order(rows: &Rows) -> Rows {
    let put = |v: &Value| match v {
        Value::List(items) => {
            let mut items = items.as_ref().clone();
            items.sort_by_cached_key(|item| format!("{item:?}"));
            Value::List(items.into())
        }
        other => other.clone(),
    };
    rows.clone().map(|rows| rows.iter().map(|row| row.iter().map(put).collect()).collect())
}

/// What `q` answers, held to what it answers with the switch off and by the general plan; and what
/// was counted with the switch on. A list is held as a set of what it holds, each as often.
fn asked(g: &Graph, case: &str, q: &str) -> (Rows, BTreeMap<String, u64>) {
    g.set_columnar_scans(false);
    let general = run(g, q);
    g.set_columnar_scans(true);
    g.set_list_prelude(false);
    let (off, trace) = engram_observe::with_trace(|| run(g, q));
    assert_eq!(off, general, "{case}: with the switch off the rows are apart\n{q}");
    assert!(!trace.counters().contains_key(SERVED), "{case}: a list was made first with the switch off");
    g.set_list_prelude(true);
    let (on, trace) = engram_observe::with_trace(|| run(g, q));
    assert_eq!(lists_in_one_order(&on), lists_in_one_order(&general), "{case}: made first, the rows are apart\n{q}");
    let counters = trace.counters().clone();
    assert!(!counters.contains_key(FOR_NOTHING), "{case}: a list was made for nothing\n{q}");
    (on, counters)
}

/// [`asked`] over both schemas: the same rows, and the same road.
fn both(case: &str, q: &str) -> (Rows, BTreeMap<String, u64>) {
    let (rows, c) = asked(&estate(str::to_string), case, q);
    let other = renamed(q);
    assert_ne!(other, q, "{case}: the premise, that the second schema has other names");
    let (others, d) = asked(&estate(renamed), case, &other);
    assert_eq!(others, rows, "{case}: the names decided the rows");
    for road in [SERVED, NO_ROAD, NOT_PLAIN] {
        assert_eq!(d.contains_key(road), c.contains_key(road), "{case}: the names decided the road: {road}");
    }
    (rows, c)
}

const CHAIN: &str = "MATCH (x:Pond)-[:HOLDS]->(y:Reed)";
const PAGE: &str = "RETURN x.id AS i, y.id AS j ORDER BY i, j LIMIT 50";

#[test]
fn a_list_only_an_in_reads_is_made_first() {
    let l = "MATCH (a:Reed) WHERE a.id < 4 WITH collect(a.tag) AS l";
    for (case, q) in [
        ("an IN", format!("{l} {CHAIN} WHERE y.tag IN l {PAGE}")),
        ("a NOT IN", format!("{l} {CHAIN} WHERE NOT y.tag IN l {PAGE}")),
        ("two conditions", format!("{l} {CHAIN} WHERE y.tag IN l AND x.id > 1 {PAGE}")),
        ("a count", format!("{l} {CHAIN} WHERE y.tag IN l RETURN count(y) AS n")),
        ("a count of each", format!("{l} {CHAIN} WHERE y.tag IN l RETURN x.id AS i, count(y) AS n ORDER BY n DESC, i LIMIT 9")),
        ("each once", format!("MATCH (a:Reed) WITH collect(DISTINCT a.tag) AS l {CHAIN} WHERE x.tag IN l {PAGE}")),
        ("none found", format!("MATCH (a:Reed) WHERE a.id > 99 WITH collect(a.tag) AS l {CHAIN} WHERE NOT y.tag IN l {PAGE}")),
        ("none found, and none asked for", format!("MATCH (a:Reed) WHERE a.id > 99 WITH collect(a.tag) AS l {CHAIN} WHERE y.tag IN l {PAGE}")),
        ("strings", format!("MATCH (a:Reed) WHERE a.id < 3 WITH collect(a.word) AS l {CHAIN} WHERE y.word IN l {PAGE}")),
        ("floats beside integers", format!("MATCH (a:Reed) WITH collect(a.half) AS l {CHAIN} WHERE y.tag IN l {PAGE}")),
        ("dates", format!("MATCH (a:Reed) WHERE a.id < 3 WITH collect(a.day) AS l {CHAIN} WHERE y.day IN l {PAGE}")),
        ("two lists", format!("MATCH (a:Reed) WHERE a.id < 4 WITH collect(a.tag) AS l, collect(a.id) AS m {CHAIN} WHERE y.tag IN l AND NOT y.id IN m {PAGE}")),
        ("a relationship's property", format!("MATCH (:Pond {{id: 1}})-[h:HOLDS]->(:Reed) WITH collect(h.n) AS l {CHAIN} WHERE y.id IN l {PAGE}")),
        ("a walk before it", format!("MATCH (a:Reed)-[:NEAR*0..1]->(b) WHERE a.id = 2 OR b.id = 3 WITH collect(a.tag) AS l {CHAIN} WHERE y.tag IN l {PAGE}")),
    ] {
        let (_, c) = both(case, &q);
        assert!(c.contains_key(SERVED), "{case}: the road left its own shape\n{q}");
    }
}

#[test]
fn a_list_anything_else_reads_is_left_to_the_general_plan() {
    let l = "MATCH (a:Reed) WHERE a.id < 4 WITH collect(a.tag) AS l";
    for (case, q) in [
        ("an IN a longer list", format!("{l} {CHAIN} WHERE y.tag IN l + [0] {PAGE}")),
        ("its size", format!("{l} {CHAIN} WHERE y.tag IN l RETURN x.id AS i, y.id AS j, size(l) AS s ORDER BY i, j LIMIT 50")),
        ("the list itself", format!("{l} {CHAIN} WHERE y.tag IN l RETURN x.id AS i, y.id AS j, l AS s ORDER BY i, j LIMIT 50")),
        ("one of it", format!("{l} {CHAIN} WHERE y.tag = l[0] {PAGE}")),
        ("any of it", format!("{l} {CHAIN} WHERE any(t IN l WHERE t = y.tag) {PAGE}")),
        ("an IN under a name of its own", format!("{l} {CHAIN} WHERE any(t IN [y.tag] WHERE t IN l) {PAGE}")),
        ("a subquery", format!("{l} {CHAIN} WHERE EXISTS {{ MATCH (y)-[:NEAR]->(z) WHERE z.id IN l }} {PAGE}")),
        ("unwound", format!("{l} UNWIND l AS t {CHAIN} WHERE y.tag = t {PAGE}")),
        ("carried on", format!("{l} {CHAIN} WITH l, x, y WHERE y.tag IN l {PAGE}")),
        ("its name written again", format!("{l} {CHAIN} WHERE y.tag IN l RETURN x.id AS i, y.id AS l ORDER BY i, l LIMIT 50")),
        ("a key beside it", format!("MATCH (a:Reed) WHERE a.id = 2 WITH a.id AS k, collect(a.tag) AS l {CHAIN} WHERE y.tag IN l {PAGE}")),
        ("a count beside it", format!("MATCH (a:Reed) WHERE a.id < 4 WITH collect(a.tag) AS l, count(a) AS k {CHAIN} WHERE y.tag IN l AND y.id > k {PAGE}")),
        ("no row of it", format!("{l} LIMIT 0 {CHAIN} WHERE NOT y.tag IN l RETURN count(y) AS n")),
        ("a page of it", format!("{l} LIMIT 1 {CHAIN} WHERE y.tag IN l {PAGE}")),
        ("a condition on it", format!("{l} WHERE size(l) > 1 {CHAIN} WHERE y.tag IN l {PAGE}")),
        ("a list of nodes", format!("MATCH (a:Reed) WHERE a.id < 4 WITH collect(a) AS l {CHAIN} WHERE y IN l {PAGE}")),
        ("a list of what is reckoned", format!("MATCH (a:Reed) WHERE a.id < 4 WITH collect(a.tag + 1) AS l {CHAIN} WHERE y.tag IN l {PAGE}")),
    ] {
        let (_, c) = both(case, &q);
        assert!(!c.contains_key(SERVED), "{case}: the road took a shape that isn't its own\n{q}");
        assert!(!c.contains_key(NOT_PLAIN), "{case}: told by its values, and not by its text\n{q}");
    }
}

/// A NULL BESIDE AN ERROR IS THE ERROR: with a second condition that may raise the list is not
/// made first, for what follows is asked its conditions one by one, and a row the `IN` is null
/// for would leave before the other raised. The general plan answers, or raises.
#[test]
fn a_null_of_an_in_does_not_hide_the_error_beside_it() {
    let l = "MATCH (a:Reed) WHERE a.id < 4 WITH collect(a.tag) AS l";
    for (case, asks, raises) in [
        ("null beside an error", "x.none IN l AND size(y.tag) > 2", true),
        ("an error beside null", "size(y.tag) > 2 AND x.none IN l", true),
        ("a null needle's neighbour", "y.none IN l AND toUpper(x.tag) = 'A'", true),
        ("false beside an error", "x.id IN l AND x.id > 99 AND size(y.tag) > 2", false),
        ("null beside a true", "x.none IN l AND size(y.word) = 2", false),
        ("both true", "y.tag IN l AND size(y.word) = 2", false),
    ] {
        let q = format!("{l} {CHAIN} WHERE {asks} {PAGE}");
        let (rows, c) = both(case, &q);
        assert_eq!(rows.is_err(), raises, "{case}: a null of an IN hid the error beside it\n{q}: {rows:?}");
        assert!(c.contains_key(HIDES) && !c.contains_key(SERVED), "{case}: the list was made first\n{q}: {c:?}");
        let plan = describe(&estate(str::to_string), &parse_any(&q).expect("parses"), &BTreeMap::new()).expect("a plan");
        assert!(!words(&plan.root).contains("the list of its first clause made first"), "{case}: EXPLAIN says that it is\n{q}");
    }
}

/// What no text tells: a property that holds a list makes a list of lists.
#[test]
fn a_list_of_lists_is_told_by_its_values() {
    let q = format!("MATCH (a:Reed) WHERE a.id < 4 WITH collect(a.many) AS l {CHAIN} WHERE y.many IN l {PAGE}");
    let (rows, c) = both("a list of lists", &q);
    assert!(rows.is_ok_and(|r| !r.is_empty()), "the premise: it finds rows");
    assert!(c.contains_key(NOT_PLAIN), "a list of lists was taken for a plain one: {c:?}");
}

/// The list isn't made for a rest the pipeline has no road for: a named path is one.
#[test]
fn a_list_is_not_made_for_a_rest_with_no_road() {
    let q = format!(
        "MATCH (a:Reed) WHERE a.id < 4 WITH collect(a.tag) AS l MATCH p = {} WHERE y.tag IN l \
         RETURN length(p) AS n, x.id AS i, y.id AS j ORDER BY i, j LIMIT 50",
        CHAIN.trim_start_matches("MATCH ")
    );
    let (_, c) = both("a named path", &q);
    assert!(c.contains_key(NO_ROAD), "{c:?}");
}

/// A SESSION THAT MAY NOT SEE A NODE has none of its keys in the list, on the road or off it: a
/// node of no label it may see, and one behind a relationship of a type it may not. A session
/// that sees all has both.
#[test]
fn a_hidden_nodes_key_does_not_stand_in_the_list() {
    let set = |names: &[&str]| names.iter().map(ToString::to_string).collect::<BTreeSet<String>>();
    let only_labels = AccessScope {
        labels: Visibility { only: Some(set(&["Reed", "Pond"])), hidden: BTreeSet::new() },
        ..AccessScope::default()
    };
    let no_near = AccessScope {
        types: Visibility { only: None, hidden: set(&["NEAR"]) },
        ..AccessScope::default()
    };
    let g = empty();
    for q in [
        "CREATE (:Reed {id: 1, tag: 1}), (:Reed {id: 2, tag: 2}), (:Pond {id: 1}) RETURN 1",
        "MATCH (p:Pond), (r:Reed) CREATE (p)-[:HOLDS]->(r) RETURN 1",
        // The keys the lists are made of: 1 is a hidden node's alone, 2 another's.
        "CREATE (:Dark {id: 9, key: 1}), (:Pond {id: 3, key: 2}) RETURN 1",
        "MATCH (p:Pond {id: 1}), (q:Pond {id: 3}), (d:Dark) CREATE (p)-[:HOLDS]->(q), (p)-[:NEAR]->(d) RETURN 1",
    ] {
        run(&g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    let row = |j: i64| vec![Value::Int(1), Value::Int(j)];
    for (case, scope, first) in [
        ("a label not seen", only_labels, "MATCH (a)"),
        ("a type not seen", no_near, "MATCH (:Pond {id: 1})-[t]->(a)"),
    ] {
        let q = format!("{first} WITH collect(a.key) AS l {CHAIN} WHERE y.tag IN l {PAGE}");
        let scope = Arc::new(scope);
        for on in [false, true] {
            g.set_list_prelude(on);
            let (rows, trace) = engram_observe::with_trace(|| with_access(Some(Arc::clone(&scope)), || run(&g, &q)));
            assert_eq!(rows, Ok(vec![row(2)]), "{case}: a hidden node's key stood in the list, made first {on}\n{q}");
            assert_eq!(trace.counters().contains_key(SERVED), on, "{case}: the premise, that the road takes it\n{q}");
            assert_eq!(run(&g, &q), Ok(vec![row(1), row(2)]), "{case}: the premise, that the key is there to be hidden");
        }
    }
}

/// Every operator's words, itself the first.
fn words(op: &PlanOperator) -> String {
    let own = op.details.clone().unwrap_or_default();
    op.children.iter().fold(own, |all, c| all + "\n" + &words(c))
}

#[test]
fn explain_says_that_the_list_is_made_first_and_makes_none() {
    let g = estate(str::to_string);
    let said = |q: &str| {
        let (plan, trace) = engram_observe::with_trace(|| {
            describe(&g, &parse_any(q).expect("parses"), &BTreeMap::new()).unwrap_or_else(|e| panic!("describe `{q}`: {e}"))
        });
        assert!(!trace.counters().contains_key(SERVED), "EXPLAIN made the list");
        words(&plan.root).contains("the columnar pipeline, the list of its first clause made first, decided at execution")
    };
    let l = "MATCH (a:Reed) WHERE a.id < 4 WITH collect(a.tag) AS l";
    let own = format!("{l} {CHAIN} WHERE y.tag IN l {PAGE}");
    assert!(said(&own), "EXPLAIN doesn't say so");
    assert!(!said(&format!("{l} {CHAIN} WHERE y.tag IN l + [0] {PAGE}")), "EXPLAIN says so of a list something else reads");
    g.set_list_prelude(false);
    assert!(!said(&own), "EXPLAIN says so with the switch off");
}

/// Made-up numbers, the same on every run.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }

    fn of<'a>(&mut self, all: &[&'a str]) -> &'a str {
        all[self.below(all.len())]
    }
}

/// Graphs with relationships side by side and to the node itself, and values of every plain kind,
/// some missing: each statement three ways, its rows in one order.
#[test]
fn made_first_the_rows_are_the_general_plans_on_random_graphs() {
    let past = 1i64 << 53;
    let values = [
        Value::Int(1),
        Value::Int(2),
        Value::Float(1.0),
        Value::Float(-0.0),
        Value::Int(0),
        Value::Int(past + 1),
        Value::Float(past as f64),
        Value::Str("1".into()),
        Value::Str("a".into()),
        Value::Bool(true),
        Value::Date(18_262),
    ];
    let labels: [&[&str]; 3] = [&["Reed"], &["Pond"], &["Reed", "Pond"]];
    let mut served = 0;
    for seed in 0..40 {
        let mut r = Numbers(seed * 7_919 + 1);
        let g = empty();
        let mut nodes = Vec::new();
        for i in 0..12 {
            let mut props = BTreeMap::from([("id".to_string(), Value::Int(i))]);
            if let Some(v) = values.get(r.below(values.len() + 3)) {
                props.insert("v".to_string(), v.clone());
            }
            let labels: Vec<String> = labels[r.below(3)].iter().map(ToString::to_string).collect();
            nodes.push(g.create_node(&labels, &props).expect("a node"));
        }
        for _ in 0..30 {
            let (a, b, ty) = (nodes[r.below(12)], nodes[r.below(12)], r.of(&["HOLDS", "NEAR"]));
            g.create_rel(a, ty, b, &BTreeMap::new()).expect("a relationship");
        }
        for _ in 0..12 {
            let first = r.of(&["MATCH (a:Reed)", "MATCH (a:Reed)-[:NEAR]->(b:Pond)", "MATCH (b:Pond)<-[:NEAR*0..2]-(a:Reed)"]);
            let kept = r.of(&["", " WHERE a.id < 6", " WHERE a.v IN [1, 'a']", " WHERE a.id > 99"]);
            let list = r.of(&["collect(a.v)", "collect(DISTINCT a.v)"]);
            let chain = r.of(&["MATCH (x:Pond)-[:HOLDS]->(y:Reed)", "MATCH (x:Reed)-[:HOLDS]-(z)<-[:NEAR]-(y)", "MATCH (x:Pond)-[:NEAR]->(y)"]);
            let asks = r.of(&["y.v IN l", "NOT y.v IN l", "y.v IN l AND x.id > 3", "x.v IN l AND NOT y.v IN l"]);
            let tail = r.of(&[
                "RETURN x.id AS i, y.id AS j ORDER BY i, j LIMIT 900",
                "RETURN y.id AS i, count(x) AS n ORDER BY n DESC, i LIMIT 7",
                "RETURN count(y) AS n",
                "RETURN DISTINCT y.id AS i ORDER BY i LIMIT 900",
                "RETURN x.id AS i, collect(DISTINCT y.id) AS ys, count(y) AS n ORDER BY n DESC, i LIMIT 900",
                "RETURN x.id AS i, collect(y.id) AS ys ORDER BY i LIMIT 900",
            ]);
            let q = format!("{first}{kept} WITH {list} AS l {chain} WHERE {asks} {tail}");
            let (_, c) = asked(&g, &format!("graph {seed}"), &q);
            served += usize::from(c.contains_key(SERVED));
        }
    }
    assert!(served > 200, "the premise: the road took {served} of 480");
}
