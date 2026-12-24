//! A start whose WHERE pins a key and implies one of several labels is sought
//! in each label by what serves the key there: a uniqueness constraint's
//! markers or a declared index; a label with neither is walked alone (ledger
//! L-2712).
//!
//! `MATCH (d) WHERE d.k = $k AND (d:A OR d:B OR ..)` was sought by declared
//! indexes alone (ledger L-2216). A uniqueness constraint declares none, though
//! it is listed among the indexes, so one large label keyed by a constraint had
//! every member of every label read for the one node of the key.
//!
//! Every answer is held to a twin graph that declares nothing, whose labels are
//! walked, in the order it gives them.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::explain::{PlanOperator, describe};
use engram_graph::{Graph, GraphTxn, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SOUGHT: &str = "interp.seed sought the labels its WHERE implies by their declared indexes";
const WALKED: &str = "interp.seed walked the labels its WHERE implies";
const BY_MARKERS: &str = "interp.seed sought one of the labels its WHERE implies by a constraint's markers";
const WALKED_ALONE: &str =
    "interp.seed walked one of the labels its WHERE implies, which has no seek, beside the others' seeks";

type Params = BTreeMap<String, Value>;

fn new_graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

fn ok(g: &Graph, src: &str, p: &Params) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, p.clone()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn key(v: Value) -> Params {
    BTreeMap::from([("k".to_string(), v)])
}

fn text(s: &str) -> Value {
    Value::Str(s.into())
}

/// `A` holds 5 and declares an index; `B` 300, `C` 20,000, each keyed by a
/// constraint; `D` 1,000 and an index; `U` 700 and nothing; `Gone` none. Each
/// node's `k` is its label and its number.
fn labels(declared: bool) -> Graph {
    let g = new_graph();
    if declared {
        declare(&g);
    }
    for (label, n) in [("A", 5), ("B", 300), ("C", 20_000), ("D", 1_000), ("U", 700)] {
        ok(&g, &format!("UNWIND range(1, {n}) AS i CREATE (:{label} {{k: '{label}-' + toString(i), n: i}})"), &Params::new());
    }
    ok(&g, "MATCH (d:C {k: 'C-77'}) CREATE (d)-[:R]->(:P {n: 1})", &Params::new());
    // The declared index past the floor, built once.
    ok(&g, "MATCH (d:D {k: 'D-1'}) RETURN count(d)", &Params::new());
    g
}

fn declare(g: &Graph) {
    ddl(g, "CREATE INDEX a_k FOR (n:A) ON (n.k)");
    ddl(g, "CREATE CONSTRAINT b_k FOR (n:B) REQUIRE n.k IS UNIQUE");
    ddl(g, "CREATE CONSTRAINT c_k FOR (n:C) REQUIRE n.k IS UNIQUE");
    ddl(g, "CREATE INDEX d_k FOR (n:D) ON (n.k)");
}

const FIVE: &str = "MATCH (d) WHERE d.k = $k AND (d:A OR d:B OR d:C OR d:D OR d:Gone) \
                    OPTIONAL MATCH (d)-[:R]->(p:P) RETURN labels(d), d.n, p.n";
const FIVE_OF_A_LIST: &str = "MATCH (d) WHERE d.k IN $ks AND (d:A OR d:B OR d:C OR d:D OR d:Gone) \
                              OPTIONAL MATCH (d)-[:R]->(p:P) RETURN labels(d), d.n, p.n";

/// A HANDFUL OF RECORDS IS READ, AND NOT THE LARGE LABEL'S 20,000.
#[test]
fn a_constraints_label_among_several_is_sought_by_its_markers() {
    let (g, twin) = (labels(true), labels(false));
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        for k in ["C-77", "B-9", "A-2", "D-500", "none"] {
            let p = key(text(k));
            let (rows, trace) = engram_observe::with_trace(|| ok(&g, FIVE, &p));
            let c = trace.counters();
            assert_eq!(rows, ok(&twin, FIVE, &p), "{k}, columnar {columnar}");
            let gets = count(c, "store.gets");
            assert!(gets <= 60, "{k}, columnar {columnar}: the labels' members were read: {gets} store gets: {c:#?}");
            assert_eq!((count(c, SOUGHT), count(c, WALKED)), (1, 0), "{k}, columnar {columnar}: {c:#?}");
            assert_eq!(count(c, BY_MARKERS), 2, "{k}, columnar {columnar}: {c:#?}");
        }
        let p = BTreeMap::from([(
            "ks".to_string(),
            Value::List(vec![text("C-9"), text("D-3"), text("C-8"), text("none")].into()),
        )]);
        let (rows, trace) = engram_observe::with_trace(|| ok(&g, FIVE_OF_A_LIST, &p));
        let c = trace.counters();
        assert_eq!(rows, ok(&twin, FIVE_OF_A_LIST, &p), "a list, columnar {columnar}");
        assert_eq!(rows.len(), 3, "a list, columnar {columnar}");
        assert!(count(c, "store.gets") <= 80, "a list, columnar {columnar}: {c:#?}");
        assert_eq!(count(c, BY_MARKERS), 2, "a list, columnar {columnar}: {c:#?}");
    }
}

/// Any of the five labels of [`five_constraints`].
const OF_ANY: &str = "(d:A OR d:B OR d:C OR d:D OR d:E)";

/// Five labels past the floor a label is sought at (512 nodes), each keyed by a uniqueness
/// constraint and none by an index; the last has a node with an `R`. Nothing has read them.
fn five_constraints() -> Graph {
    let g = new_graph();
    for (label, n) in [("A", 600), ("B", 600), ("C", 600), ("D", 600), ("E", 6_000)] {
        ddl(&g, &format!("CREATE CONSTRAINT {}_k FOR (n:{label}) REQUIRE n.k IS UNIQUE", label.to_lowercase()));
        ok(&g, &format!("UNWIND range(1, {n}) AS i CREATE (:{label} {{k: '{label}-' + toString(i), n: i}})"), &Params::new());
    }
    ok(&g, "CREATE (:E {k: 'E-tied', n: 9000})-[:R]->(:P {n: 1, k: 'P-1'})", &Params::new());
    g
}

/// FIVE CONSTRAINTS AND NO INDEX: the one node of a key is found by the markers of each label,
/// however the statement is put; no index is built and no column read, by its first run too.
#[test]
fn five_labels_with_constraints_alone_are_each_sought_by_their_markers() {
    const COLUMNAR: &str = "interp.columnar scan sought the labels its WHERE implies, a label at a time";
    let n = Value::Int;
    let tail = "OPTIONAL MATCH (d)-[:R]->(p:P) RETURN d.n, p.n";
    let all = Value::Map(BTreeMap::from([("k".to_string(), text("E-tied")), ("n".to_string(), n(9000))]));
    for (case, src, right) in [
        (
            "all it holds, under its own name, its labels and what it is tied to",
            "MATCH (d) WHERE d.k = $k AND (d:A OR d:B OR d:C OR d:D OR d:E) OPTIONAL MATCH (d)-[:R]->(p:P) \
             RETURN properties(d) AS d, labels(d) AS l, p.k AS q"
                .to_string(),
            vec![all, Value::List(vec![text("E")].into()), text("P-1")],
        ),
        ("the labels first", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k {tail}"), vec![n(9000), n(1)]),
        ("the key first", format!("MATCH (d) WHERE d.k = $k AND {OF_ANY} {tail}"), vec![n(9000), n(1)]),
        ("the key in a map", format!("MATCH (d {{k: $k}}) WHERE {OF_ANY} {tail}"), vec![n(9000), n(1)]),
        ("a second condition", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k AND d.n > 5 {tail}"), vec![n(9000), n(1)]),
        (
            "a label nobody has",
            format!("MATCH (d) WHERE (d:A OR d:B OR d:C OR d:D OR d:E OR d:Gone) AND d.k = $k {tail}"),
            vec![n(9000), n(1)],
        ),
        ("a hop", format!("MATCH (d)-[:R]->(p:P) WHERE {OF_ANY} AND d.k = $k RETURN d.n, p.n"), vec![n(9000), n(1)]),
        ("a hop after a WITH", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k WITH d MATCH (d)-[:R]->(p) RETURN d.n, p.n"), vec![n(9000), n(1)]),
        ("its labels", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k RETURN labels(d)[0], d.n"), vec![text("E"), n(9000)]),
        ("a count", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k RETURN count(d), count(*)"), vec![n(1), n(1)]),
    ] {
        // A graph of its own: nothing is held for it from the case before.
        let g = five_constraints();
        for turn in ["the first run", "the second run"] {
            let (rows, trace) = engram_observe::with_trace(|| ok(&g, &src, &key(text("E-tied"))));
            let c = trace.counters();
            assert_eq!(rows, vec![right.clone()], "{case}, {turn}\n{src}");
            assert_eq!(count(c, SOUGHT) + count(c, COLUMNAR), 1, "{case}, {turn}: the labels were not sought: {c:#?}");
            assert_eq!(count(c, WALKED) + count(c, WALKED_ALONE), 0, "{case}, {turn}: a label was walked: {c:#?}");
            assert_eq!(count(c, "graph.range index builds"), 0, "{case}, {turn}: an index was built: {c:#?}");
            assert_eq!(count(c, "graph.column entries gathered"), 0, "{case}, {turn}: a column was gathered: {c:#?}");
            assert!(count(c, "store.gets") <= 80, "{case}, {turn}: {} store gets: {c:#?}", count(c, "store.gets"));
        }
    }
}

/// Nodes that hold a key alone, with two of the labels, one of three that hold one key, and with
/// none of the labels.
fn of_several_labels(g: &Graph) {
    for src in [
        "CREATE (:A:B {k: 'two', n: 9001}) RETURN 1",
        "CREATE (:A {k: 'three', n: 9002}), (:C {k: 'three', n: 9003}), (:E {k: 'three', n: 9004}) RETURN 1",
        "CREATE (:Other {k: 'three', n: 9005}), (:Other {k: 'other', n: 9006}) RETURN 1",
    ] {
        ok(g, src, &Params::new());
    }
}

/// ONE CLAUSE THAT RETURNS THE NODE OR ITS PROPERTIES is sought too, on either lane, by its first
/// run and by its second: each node once, whichever of the labels it has.
#[test]
fn one_clause_that_returns_properties_is_sought_in_each_label() {
    const COLUMNAR: &str = "interp.columnar scan sought the labels its WHERE implies, a label at a time";
    let keys: [(&str, &[i64]); 6] = [
        ("E-tied", &[9000]),
        ("two", &[9001]),
        ("three", &[9002, 9003, 9004]),
        ("other", &[]),
        ("nobody", &[]),
        ("B-600", &[600]),
    ];
    for (case, src, most) in [
        ("properties", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k RETURN d.n, d.k"), 9),
        ("the key first", format!("MATCH (d) WHERE d.k = $k AND {OF_ANY} RETURN d.n"), 9),
        ("the key in a map", format!("MATCH (d {{k: $k}}) WHERE {OF_ANY} RETURN d.n"), 9),
        ("a second condition", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k AND d.n > 5 RETURN d.n"), 9),
        ("a label nobody has", format!("MATCH (d) WHERE (d:Gone OR {OF_ANY}) AND d.k = $k RETURN d.n"), 9),
        ("in order", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k RETURN d.n ORDER BY d.n"), 9),
        ("a page", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k RETURN d.n ORDER BY d.n LIMIT 2"), 2),
        ("any two", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k RETURN d.n LIMIT 2"), 2),
        ("each once", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k RETURN DISTINCT d.n"), 9),
        ("the node", format!("MATCH (d) WHERE {OF_ANY} AND d.k = $k RETURN d"), 9),
    ] {
        // A graph of its own: nothing is held for it from the case before.
        let g = five_constraints();
        of_several_labels(&g);
        for (k, held) in keys {
            for (turn, columnar) in [("the first run", true), ("the second run", true), ("the general plan", false)] {
                g.set_columnar_scans(columnar);
                let (rows, trace) = engram_observe::with_trace(|| ok(&g, &src, &key(text(k))));
                let c = trace.counters();
                let mut found: Vec<i64> = rows
                    .iter()
                    .map(|row| match &row[0] {
                        Value::Int(n) => *n,
                        Value::Node { props, .. } => match props.get("n") {
                            Some(Value::Int(n)) => *n,
                            other => panic!("{case}, {k}, {turn}: a node without its n: {other:?}"),
                        },
                        other => panic!("{case}, {k}, {turn}: {other:?}"),
                    })
                    .collect();
                found.sort_unstable();
                if case == "any two" {
                    assert_eq!(found.len(), held.len().min(2), "{case}, {k}, {turn}: {found:?}");
                    assert!(found.iter().all(|n| held.contains(n)), "{case}, {k}, {turn}: {found:?}");
                } else {
                    assert_eq!(found, held[..held.len().min(most)], "{case}, {k}, {turn}: not the nodes that hold the key");
                }
                let sought = if columnar { count(c, COLUMNAR) } else { count(c, SOUGHT) };
                assert_eq!(sought, 1, "{case}, {k}, {turn}: the labels were read whole and not sought: {c:#?}");
                assert_eq!(count(c, "graph.range index builds"), 0, "{case}, {k}, {turn}: an index was built: {c:#?}");
                assert_eq!(count(c, "graph.column entries gathered"), 0, "{case}, {k}, {turn}: a column was gathered: {c:#?}");
                assert!(count(c, "store.gets") <= 80, "{case}, {k}, {turn}: {} store gets: {c:#?}", count(c, "store.gets"));
            }
        }
    }
}

/// ONE CLAUSE, whatever serves the key in each label: a constraint, an index or neither, a label
/// under the floor and one nobody has. The rows are the walk's.
#[test]
fn one_clause_answers_as_the_walk_whatever_serves_the_key() {
    let (g, twin) = (labels(true), labels(false));
    twin.set_columnar_scans(false);
    for of in ["d:A OR d:B OR d:C OR d:D OR d:Gone", "d:C OR d:U OR d:D", "d:U OR d:A"] {
        for returns in ["d.n, d.k", "d.n ORDER BY d.n DESC LIMIT 3", "DISTINCT d.k", "d"] {
            let src = format!("MATCH (d) WHERE ({of}) AND d.k = $k RETURN {returns}");
            for k in [text("C-77"), text("B-9"), text("A-2"), text("D-500"), text("U-600"), text("none"), Value::Int(5), Value::Null] {
                let p = key(k.clone());
                let right = ok(&twin, &src, &p);
                for columnar in [true, false] {
                    g.set_columnar_scans(columnar);
                    assert_eq!(ok(&g, &src, &p), right, "{k:?}, columnar {columnar}: answers otherwise than the walk\n{src}");
                }
            }
        }
    }
}

const WRITE_X: &str = "MATCH (d) WHERE d.k = $k AND (d:A OR d:B OR d:C OR d:D OR d:E) SET d.x = $v";

/// A WRITE BEGINS THE SAME WAY, and is sought by the markers, with precision locking on as a
/// server has it: what is stored is the key's nodes and no other.
#[test]
fn a_write_to_a_key_under_five_constraints_is_sought_by_their_markers() {
    let g = five_constraints();
    of_several_labels(&g);
    g.set_precision_locking(true);
    for (at, (k, held)) in [("E-tied", vec![9000]), ("two", vec![9001]), ("three", vec![9002, 9003, 9004]), ("other", vec![])]
        .into_iter()
        .enumerate()
    {
        let v = Value::Int(at as i64);
        let p = BTreeMap::from([("k".to_string(), text(k)), ("v".to_string(), v.clone())]);
        let (_, trace) = engram_observe::with_trace(|| ok(&g, WRITE_X, &p));
        let c = trace.counters();
        assert_eq!((count(c, SOUGHT), count(c, WALKED), count(c, WALKED_ALONE)), (1, 0, 0), "{k}: {c:#?}");
        assert_eq!(count(c, BY_MARKERS), 5, "{k}: a label was not sought by its markers: {c:#?}");
        assert!(count(c, "store.gets") <= 120, "{k}: {} store gets: {c:#?}", count(c, "store.gets"));
        let stored = ok(&g, "MATCH (d) WHERE d.x = $v RETURN d.n ORDER BY d.n", &BTreeMap::from([("v".to_string(), v)]));
        let held: Vec<Vec<Value>> = held.into_iter().map(|n| vec![Value::Int(n)]).collect();
        assert_eq!(stored, held, "{k}: another node was written, or none");
    }
}

/// WHAT SUCH A WRITE HAS READ is the key in each label, not the labels' members: a rival that
/// makes a node of the key refuses its commit, and one that writes to another member doesn't.
#[test]
fn a_write_to_a_key_under_five_constraints_is_refused_for_the_key_alone() {
    for (rival, let_through) in [
        ("CREATE (:E {k: 'made-meanwhile'})", false),
        ("MATCH (d:B {k: 'B-5'}) SET d.k = 'made-meanwhile'", false),
        ("MATCH (d:E {k: 'E-5'}) SET d.n = 0 - 1", true),
        ("CREATE (:Other {k: 'made-meanwhile'})", true),
    ] {
        let g = five_constraints();
        g.set_precision_locking(true);
        let p = BTreeMap::from([("k".to_string(), text("made-meanwhile")), ("v".to_string(), Value::Int(1))]);
        let (txn, _, _) = run_in(&g, g.open_txn(), WRITE_X, &p);
        ok(&g, rival, &Params::new());
        let (txn, _, _) = run_in(&g, txn, "CREATE (:Audit {n: 0})", &Params::new());
        assert_eq!(g.commit_owned(txn).is_ok(), let_through, "`{rival}`: let through or refused for what it had not read");
    }
}

/// A LABEL WITH NO SEEK IS WALKED ALONE, the others sought.
#[test]
fn a_label_with_no_seek_is_walked_alone() {
    let (g, twin) = (labels(true), labels(false));
    let src = "MATCH (d) WHERE d.k = $k AND (d:C OR d:U OR d:D) OPTIONAL MATCH (d)-[:R]->(p:P) RETURN labels(d), d.n, p.n";
    for k in ["C-77", "U-600", "D-5", "none"] {
        let p = key(text(k));
        let (rows, trace) = engram_observe::with_trace(|| ok(&g, src, &p));
        let c = trace.counters();
        assert_eq!(rows, ok(&twin, src, &p), "{k}: a label with no seek answers otherwise than its walk");
        assert_eq!(
            (count(c, SOUGHT), count(c, WALKED), count(c, WALKED_ALONE)),
            (1, 0, 1),
            "{k}: one label with no seek had them all walked: {c:#?}"
        );
        assert!(count(c, "store.gets") <= 800, "{k}: {c:#?}");
    }
}

/// xorshift: the same graph and predicates on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// A node's own key: a whole number, a fraction or a text.
fn own_key(i: u64) -> Value {
    match i % 3 {
        0 => Value::Int(i64::try_from(i).expect("small")),
        1 => text(&i.to_string()),
        _ => Value::Float(i as f64 + 0.5),
    }
}

const NODES: u64 = 2_400;

/// Nodes of any of `A`, `B`, `C`, `D` and `U`, several labels at once. A node of
/// a constrained label holds its own key; any other may hold another's, or none.
fn random_graph(seed: u64, declared: bool) -> Graph {
    let g = new_graph();
    if declared {
        declare(&g);
    }
    let mut r = Rng(seed);
    for i in 0..NODES {
        let mut of: Vec<String> = Vec::new();
        for (label, in_a_hundred) in [("A", 3), ("B", 8), ("C", 45), ("D", 40), ("U", 40)] {
            if r.below(100) < in_a_hundred {
                of.push(label.to_string());
            }
        }
        let mut props = BTreeMap::from([
            ("n".to_string(), Value::Int(i64::try_from(i).expect("small"))),
            ("w".to_string(), Value::Int(i64::try_from(r.below(3)).expect("small"))),
        ]);
        let other = r.below(NODES);
        if of.iter().any(|l| l == "B" || l == "C") {
            props.insert("k".to_string(), own_key(i));
        } else if r.below(10) > 0 {
            props.insert("k".to_string(), own_key(other));
        }
        g.create_node(&of, &props).expect("a node");
    }
    g
}

/// THE ANSWERS, AND THEIR ORDER, ARE THE WALK'S: random graphs, keys of every
/// type (a null, a number for a text, `1.0` for `1`), lists, a label nobody has,
/// nodes of two labels, and WHEREs that imply no label.
#[test]
fn random_predicates_answer_as_the_walk() {
    let tail = " OPTIONAL MATCH (d)-[:R]->(p:P) RETURN d.n, labels(d), p.n";
    let wheres = [
        "d.k = $k AND (d:A OR d:B OR d:C OR d:D OR d:Gone)",
        "d.k IN $ks AND (d:A OR d:B OR d:C OR d:D)",
        "(d:A OR (d:C OR d:U)) AND d.k = $k",
        "d.k IN $ks AND (d:U OR d:C) AND d.w = 1",
        "d.k = $k AND ((d:A AND d.w > 0) OR d:C:D)",
        "d.k = $k AND (d:A OR d.w = 1)",
        "d.k = $k AND NOT (d:A OR d:B)",
        "d.k = $k AND d.w = 2 AND (d:C OR d:D)",
        "(d.k = $k OR d.k = 6) AND (d:C OR d:D)",
        "d:Gone OR d:Never",
    ];
    let (mut rows_seen, mut sought) = (0, 0);
    for seed in [0x9E37_79B9, 0x51ED_270B, 0x0DDB_1A5E] {
        let (g, twin) = (random_graph(seed, true), random_graph(seed, false));
        let mut r = Rng(seed ^ 0xABCD);
        for round in 0..12 {
            g.set_columnar_scans(round % 2 == 0);
            let at = r.below(NODES);
            let k = match r.below(8) {
                0 => Value::Null,
                1 => Value::Float((at - at % 3) as f64),
                2 => Value::Int(i64::try_from(at).expect("small")),
                3 => Value::Bool(true),
                _ => own_key(at),
            };
            let ks: Vec<Value> = (0..r.below(5)).map(|_| own_key(r.below(NODES))).chain([k.clone()]).collect();
            let p = BTreeMap::from([("k".to_string(), k), ("ks".to_string(), Value::List(ks.into()))]);
            for w in wheres {
                let src = format!("MATCH (d) WHERE {w}{tail}");
                let (rows, trace) = engram_observe::with_trace(|| ok(&g, &src, &p));
                assert_eq!(rows, ok(&twin, &src, &p), "seed {seed:#x} {w} {p:?}: answers otherwise than the walk");
                rows_seen += rows.len();
                sought += count(trace.counters(), BY_MARKERS);
            }
        }
    }
    assert!(rows_seen > 50 && sought > 50, "the premise: {rows_seen} rows, {sought} labels sought by markers");
}

const WRITE: &str = "MATCH (d) WHERE d.k = $k AND (d:A OR d:B OR d:C OR d:D OR d:Gone) SET d.seen = 1 RETURN d.n";
const DELETE: &str = "MATCH (d) WHERE d.k = $k AND (d:A OR d:B OR d:C OR d:D OR d:Gone) DETACH DELETE d";
const MERGE: &str = "MATCH (d) WHERE d.k = $k AND (d:A OR d:B OR d:C OR d:D OR d:Gone) \
                     MERGE (d)-[:R]->(p:P {n: 9}) RETURN d.n, p.n";

fn left(g: &Graph) -> Vec<Vec<Value>> {
    ok(
        g,
        "MATCH (d) WHERE d.seen = 1 OR EXISTS { (d)-[:R]->(:P) } RETURN labels(d), d.k, d.seen ORDER BY d.k",
        &Params::new(),
    )
    .into_iter()
    .chain(ok(g, "MATCH (d) RETURN count(d)", &Params::new()))
    .collect()
}

/// A WRITE BEHIND THE START writes what it wrote.
#[test]
fn a_write_behind_the_start_writes_what_the_walk_wrote() {
    for precision in [true, false] {
        let (g, twin) = (labels(true), labels(false));
        g.set_precision_locking(precision);
        twin.set_precision_locking(precision);
        for src in [WRITE, MERGE, DELETE] {
            for k in ["C-77", "B-9", "A-2", "D-500", "none"] {
                let p = key(text(k));
                assert_eq!(ok(&g, src, &p), ok(&twin, src, &p), "{src} {k}, precision {precision}");
            }
            assert_eq!(left(&g), left(&twin), "{src}, precision {precision}");
        }
    }
}

fn run_in(g: &Graph, txn: GraphTxn, src: &str, p: &Params) -> (GraphTxn, Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let ((txn, rows), trace) = engram_observe::with_trace(|| g.with_txn(txn, || ok(g, src, p)));
    (txn, rows, trace.counters().clone())
}

/// One transaction finds no node of the key by `read`, a rival commits `write`,
/// and the first writes and commits: whether it was let through, and what its
/// read was counted at.
fn beside_a_rival(declared: bool, precision: bool, read: &str, write: &str) -> (bool, BTreeMap<String, u64>) {
    let g = labels(declared);
    g.set_precision_locking(precision);
    let p = key(text("made-meanwhile"));
    let (txn, rows, c) = run_in(&g, g.open_txn(), read, &p);
    assert_eq!(rows.len(), 0, "the premise: no node has the key yet");
    ok(&g, write, &Params::new());
    let (txn, _, _) = run_in(&g, txn, "CREATE (:Audit {n: 0})", &Params::new());
    (g.commit_owned(txn).is_ok(), c)
}

/// A RIVAL THAT MAKES A NODE MATCH REFUSES THE COMMIT, by creating it, by giving
/// it the key or by giving it the label, whichever way its label was sought.
#[test]
fn a_rival_that_makes_a_node_match_refuses_the_commit() {
    let read = "MATCH (d) WHERE d.k = $k AND (d:A OR d:B OR d:C OR d:D OR d:U OR d:Gone) \
                OPTIONAL MATCH (d)-[:R]->(p:P) RETURN d.n, p.n";
    for write in [
        "CREATE (:C {k: 'made-meanwhile'})",
        "MATCH (d:C {k: 'C-5'}) SET d.k = 'made-meanwhile'",
        "MATCH (d:B {k: 'B-5'}) SET d.k = 'made-meanwhile'",
        "MATCH (d:A {k: 'A-5'}) SET d.k = 'made-meanwhile'",
        "MATCH (d:D {k: 'D-5'}) SET d.k = 'made-meanwhile'",
        "MATCH (d:U) WHERE d.k = 'U-5' SET d.k = 'made-meanwhile'",
        "CREATE (d:Other {k: 'made-meanwhile'}) SET d:C",
        "CREATE (:Gone {k: 'made-meanwhile'})",
    ] {
        let (committed, c) = beside_a_rival(true, true, read, write);
        assert_eq!((count(&c, SOUGHT), count(&c, WALKED_ALONE)), (1, 1), "the premise: each label was sought: {c:#?}");
        assert!(!committed, "`{write}` did not refuse the commit of a transaction that had found no such node");
    }
    let (committed, _) = beside_a_rival(true, true, read, "CREATE (:Other {k: 'made-meanwhile'})");
    assert!(committed, "a node of no label named refused the commit");
}

/// WHERE NO PREDICATE IS REGISTERED (precision locking off, in a transaction
/// that can write) the labels are walked as they were, and the commit's fate is
/// the walk's.
#[test]
fn where_nothing_is_registered_the_labels_are_walked() {
    let read = "MATCH (d) WHERE d.k = $k AND (d:C OR d:D) OPTIONAL MATCH (d)-[:R]->(p:P) RETURN d.n, p.n";
    let write = "MATCH (d:D {k: 'D-5'}) SET d.k = 'made-meanwhile'";
    let (committed, c) = beside_a_rival(true, false, read, write);
    assert_eq!(
        (count(&c, SOUGHT), count(&c, WALKED)),
        (0, 1),
        "sought in a transaction whose commit has only the walk's reads to go by: {c:#?}"
    );
    assert_eq!(committed, beside_a_rival(false, false, read, write).0, "the commit's fate is not the walk's");
}

/// A TRANSACTION FINDS WHAT IT HAS ITSELF WRITTEN.
#[test]
fn a_transaction_finds_its_own_writes() {
    for precision in [true, false] {
        let g = labels(true);
        g.set_precision_locking(precision);
        let none = Params::new();
        let (txn, _, _) = run_in(&g, g.open_txn(), "MATCH (d:C {k: 'C-5'}) SET d.k = 'mine'", &none);
        let (txn, _, _) = run_in(&g, txn, "CREATE (:D {k: 'mine', n: 5000})", &none);
        let (txn, _, _) = run_in(&g, txn, "MATCH (d:C {k: 'C-6'}) DETACH DELETE d", &none);
        let mut txn = txn;
        for (k, found) in [("mine", vec![5, 5000]), ("C-5", vec![]), ("C-6", vec![]), ("C-7", vec![7])] {
            let (back, rows, _) = run_in(&g, txn, FIVE, &key(text(k)));
            txn = back;
            let n: Vec<Value> = rows.into_iter().map(|row| row[1].clone()).collect();
            assert_eq!(n, found.into_iter().map(Value::Int).collect::<Vec<_>>(), "{k}, precision {precision}");
        }
        g.rollback_owned(txn);
    }
}

fn said(op: &PlanOperator, out: &mut String) {
    out.push_str(&format!("{} {}\n", op.operator, op.details.as_deref().unwrap_or("")));
    for c in &op.children {
        said(c, out);
    }
}

/// EXPLAIN NAMES THE SEEKS, and writes the predicate it filters by as it is.
#[test]
fn explain_names_each_labels_seek_and_the_predicate() {
    let g = labels(true);
    let plan = |src: &str| {
        let p = key(text("C-77"));
        let mut out = String::new();
        said(&describe(&g, &parse_any(src).expect("parse"), &p).expect("EXPLAIN").root, &mut out);
        out
    };
    let five = plan(FIVE);
    for named in ["constraint b_k", "constraint c_k", "RANGE INDEX d_k"] {
        assert!(five.contains(named), "{named} is not named: {five}");
    }
    assert!(
        five.contains("AND (d:A OR d:B OR d:C OR d:D OR d:Gone)"),
        "the predicate is written without its parentheses: {five}"
    );
    let not = plan("MATCH (d:C) WHERE NOT (d.n = 1 OR d.n = 2) AND (d.n = 3 XOR d.n = 4) RETURN d.n");
    assert!(not.contains("NOT (d.n = 1 OR d.n = 2) AND (d.n = 3 XOR d.n = 4)"), "{not}");
    let plain = plan("MATCH (d:C) WHERE d.n = 1 AND d.w = 2 OR d.n = 3 RETURN d.n");
    assert!(plain.contains("d.n = 1 AND d.w = 2 OR d.n = 3"), "{plain}");
}
