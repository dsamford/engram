//! EVERY ALGORITHM THE CATALOGUE NAMES ANSWERS IN PROCESS, IN EVERY MODE IT
//! HAS, BY A STATEMENT AND BY THE TYPED CALL ALIKE, AND WITH THE ENGINE'S OWN
//! ANSWER.
//!
//! The list below says how each is called. It is held to the catalogue the
//! database itself lists (`SHOW PROCEDURES`), both ways: an algorithm or a mode
//! that is new there and not called here fails this file by name, and so does
//! one called here that is gone.
//!
//! The same graph is made twice, in a database opened by the library and in a
//! bare engine with nothing around it, and each call is made of both. Node ids
//! may differ between the two, so what an id stands for is compared, by the
//! node's `k`. What an algorithm ought to answer is the engine's tests' to say;
//! this file says that nothing between a program and the engine changes it.

use std::collections::{BTreeMap, BTreeSet};

use engram::{Database, Options, Param, Params, Row, Session};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// A value of a configuration, for a statement's text and for the typed call.
#[derive(Clone)]
enum V {
    Text(&'static str),
    Texts(&'static [&'static str]),
    Int(i64),
    Pairs(&'static [(&'static str, &'static str)]),
    /// The id of the node with this `k`.
    Node(i64),
}

type Config = Vec<(&'static str, V)>;

/// Two triangles joined by a path to a third, weighted, over places.
const NODES: i64 = 12;
const EDGES: [(i64, i64); 14] = [
    (0, 1), (1, 2), (2, 0), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (7, 5), (7, 8), (8, 9), (9, 10), (10, 11), (11, 9),
];

const FOUR: &[&str] = &["stream", "stats", "mutate", "write"];
const STREAM: &[&str] = &["stream"];

fn over_all() -> Config {
    vec![("nodeLabels", V::Texts(&["N"])), ("relationshipTypes", V::Texts(&["R"]))]
}

fn over_all_and(more: &[(&'static str, V)]) -> Config {
    let mut config = over_all();
    config.extend(more.iter().cloned());
    config
}

fn route() -> [(&'static str, V); 3] {
    [("relationshipWeightProperty", V::Text("w")), ("sourceNode", V::Node(0)), ("targetNode", V::Node(8))]
}

/// Each algorithm, the modes it has, and how it is called: more than once where
/// what a program is most likely to say changes the road it takes.
fn algorithms() -> Vec<(&'static str, &'static [&'static str], Vec<Config>)> {
    let undirected = ("orientation", V::Text("UNDIRECTED"));
    let reverse = ("orientation", V::Text("REVERSE"));
    let weighted = ("relationshipWeightProperty", V::Text("w"));
    let from = ("sourceNode", V::Node(0));
    let both = || vec![over_all(), over_all_and(&[undirected.clone(), weighted.clone()])];
    let either_way = || vec![over_all(), over_all_and(std::slice::from_ref(&undirected))];
    let mut astar = route().to_vec();
    astar.extend([("latitudeProperty", V::Text("lat")), ("longitudeProperty", V::Text("lon"))]);
    let mut routes = route().to_vec();
    routes.push(("k", V::Int(2)));
    vec![
        ("pageRank", FOUR, both()),
        ("articleRank", FOUR, both()),
        ("eigenvector", FOUR, both()),
        ("degree", FOUR, vec![over_all(), over_all_and(&[reverse, weighted.clone()])]),
        ("closeness", FOUR, either_way()),
        ("betweenness", FOUR, either_way()),
        ("wcc", FOUR, vec![over_all()]),
        ("scc", FOUR, vec![over_all()]),
        ("bfs", FOUR, vec![over_all_and(std::slice::from_ref(&from))]),
        ("sssp", FOUR, vec![over_all_and(std::slice::from_ref(&from)), over_all_and(&[from, weighted.clone()])]),
        ("triangleCount", FOUR, either_way()),
        ("localClusteringCoefficient", FOUR, either_way()),
        ("labelPropagation", FOUR, either_way()),
        ("louvain", FOUR, both()),
        ("astar", STREAM, vec![over_all_and(&astar)]),
        ("kShortestPaths", STREAM, vec![over_all_and(&routes)]),
        ("nodeSimilarity", FOUR, vec![over_all_and(&[undirected, ("topK", V::Int(3))])]),
        (
            "knn",
            FOUR,
            vec![vec![
                ("nodeLabels", V::Texts(&["N"])),
                ("nodeProperties", V::Pairs(&[("lat", "DEFAULT"), ("place", "COSINE")])),
                ("topK", V::Int(2)),
            ]],
        ),
    ]
}

/// The algorithms' procedures that are no algorithm: called by the last tests.
const BESIDE: [&str; 5] = [
    "engram.algo.project",
    "engram.algo.result.list",
    "engram.algo.result.stream",
    "engram.algo.result.pairs",
    "engram.algo.result.drop",
];

/// Where a statement is run: the library's session, or a bare engine.
trait Runs {
    fn rows(&mut self, text: &str) -> (Vec<String>, Vec<Vec<Value>>);
}

impl Runs for Session {
    fn rows(&mut self, text: &str) -> (Vec<String>, Vec<Vec<Value>>) {
        taken(self.run(text, ()).unwrap_or_else(|e| panic!("in process, `{text}`: {e}")).into_result_set())
    }
}

impl Runs for Graph {
    fn rows(&mut self, text: &str) -> (Vec<String>, Vec<Vec<Value>>) {
        let stmt = parse_any(text).unwrap_or_else(|e| panic!("parse `{text}`: {e}"));
        let r = run_stmt(self, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("the engine, `{text}`: {e}"));
        (r.columns, r.rows)
    }
}

fn taken(set: engram::ResultSet) -> (Vec<String>, Vec<Vec<Value>>) {
    let columns = set.columns().to_vec();
    let rows = set
        .into_rows()
        .map(|r| Row::into_values(r).into_iter().map(engram::Value::into_engine).collect())
        .collect();
    (columns, rows)
}

fn make(on: &mut dyn Runs) {
    on.rows(&format!(
        "UNWIND range(0, {}) AS k CREATE (:N {{k: k, lat: k * 0.001, lon: (k % 3) * 0.001, \
         place: [1.0 + k % 4, 2.0 + k % 5]}})",
        NODES - 1
    ));
    for (a, b) in EDGES {
        on.rows(&format!("MATCH (a:N {{k: {a}}}), (b:N {{k: {b}}}) CREATE (a)-[:R {{w: {}.5}}]->(b)", 1 + (a + b) % 4));
    }
}

/// Which `k` each node id stands for.
fn ids(on: &mut dyn Runs) -> BTreeMap<i64, i64> {
    let (_, rows) = on.rows("MATCH (n:N) RETURN id(n), n.k");
    rows.iter()
        .map(|r| match (&r[0], &r[1]) {
            (Value::Int(id), Value::Int(k)) => (*id, *k),
            other => panic!("an id and a k: {other:?}"),
        })
        .collect()
}

fn in_text(config: &Config, ids: &BTreeMap<i64, i64>) -> String {
    let quoted = |s: &str| format!("'{s}'");
    let of = |v: &V| match v {
        V::Text(s) => quoted(s),
        V::Texts(all) => format!("[{}]", all.iter().map(|s| quoted(s)).collect::<Vec<_>>().join(", ")),
        V::Int(n) => n.to_string(),
        V::Pairs(all) => {
            format!("{{{}}}", all.iter().map(|(k, v)| format!("{k}: {}", quoted(v))).collect::<Vec<_>>().join(", "))
        }
        V::Node(k) => id_of(*k, ids).to_string(),
    };
    format!("{{{}}}", config.iter().map(|(k, v)| format!("{k}: {}", of(v))).collect::<Vec<_>>().join(", "))
}

fn as_params(config: &Config, ids: &BTreeMap<i64, i64>) -> Params {
    let mut params = Params::new();
    for (key, v) in config {
        let v = match v {
            V::Text(s) => Param::from(*s),
            V::Texts(all) => Param::List(all.iter().map(|s| Param::from(*s)).collect()),
            V::Int(n) => Param::Int(*n),
            V::Pairs(all) => Param::Map(all.iter().map(|(k, v)| ((*k).to_string(), Param::from(*v))).collect()),
            V::Node(k) => Param::Int(id_of(*k, ids)),
        };
        params.set(*key, v);
    }
    params
}

fn id_of(k: i64, ids: &BTreeMap<i64, i64>) -> i64 {
    ids.iter().find(|(_, of)| **of == k).map(|(id, _)| *id).expect("a node of the graph")
}

/// An answer with its ids told as the `k` they stand for, and without what is a
/// point in the store's time or a whole node.
fn told(columns: &[String], rows: &[Vec<Value>], ids: &BTreeMap<i64, i64>) -> Vec<Vec<(String, Value)>> {
    let named = |v: &Value| match v {
        Value::Int(id) => Value::Int(ids.get(id).copied().unwrap_or(*id)),
        other => other.clone(),
    };
    let mut out: Vec<Vec<(String, Value)>> = rows
        .iter()
        .map(|row| {
            columns
                .iter()
                .zip(row)
                .filter(|(c, _)| !matches!(c.as_str(), "asOf" | "committedAt" | "node" | "bytes"))
                .map(|(c, v)| {
                    let v = match (c.as_str(), v) {
                        ("nodeId" | "node1" | "node2" | "sourceNode" | "targetNode" | "componentId" | "communityId", v) => named(v),
                        ("nodeIds", Value::List(all)) => Value::List(all.iter().map(named).collect::<Vec<_>>().into()),
                        (_, v) => v.clone(),
                    };
                    (c.clone(), v)
                })
                .collect()
        })
        .collect();
    // By what the rows are of, which every answer has once.
    out.sort_by_key(|row| {
        let of = |c: &str| row.iter().find(|(name, _)| name == c).map(|(_, v)| format!("{v:?}"));
        (of("nodeId"), of("node1"), of("node2"), of("index"), of("k"))
    });
    out
}

/// Whether two answers are one, their floats to a part in a thousand million:
/// a sum is taken in another order where it is taken by several threads.
fn alike(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Float(x), Value::Float(y)) => x == y || (x - y).abs() <= 1e-9 * x.abs().max(y.abs()).max(1.0),
        (Value::List(x), Value::List(y)) => x.len() == y.len() && x.iter().zip(y.iter()).all(|(a, b)| alike(a, b)),
        (Value::Map(x), Value::Map(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|((k, a), (l, b))| k == l && alike(a, b))
        }
        _ => a == b,
    }
}

fn same(what: &str, got: &[Vec<(String, Value)>], want: &[Vec<(String, Value)>]) {
    let one = got.len() == want.len()
        && got.iter().zip(want).all(|(g, w)| {
            g.len() == w.len() && g.iter().zip(w).all(|((c, a), (d, b))| c == d && alike(a, b))
        });
    assert!(one, "{what}: another answer than the engine's\n got {got:?}\nwant {want:?}");
}

fn both() -> (Database, Graph) {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    make(&mut db.session().expect("a session"));
    let mut engine = Graph::new(Store::new(), Realm(1), Namespace(1));
    make(&mut engine);
    (db, engine)
}

/// What a call of `mode` says of where it keeps its answer, and what is read
/// afterwards for it.
fn kept_under(algorithm: &str, mode: &str, n: usize) -> (Config, Option<String>) {
    let pairs = matches!(algorithm, "nodeSimilarity" | "knn");
    // A name of its own for each call, so that no answer is an earlier one's.
    let leaked = |name: String| -> &'static str { Box::leak(name.into_boxed_str()) };
    let key = leaked(format!("kept{n}"));
    match mode {
        "mutate" if pairs => (
            vec![("mutateKey", V::Text(key))],
            Some(format!("CALL engram.algo.result.pairs({{mutateKey: '{key}'}})")),
        ),
        "mutate" => (
            vec![("mutateKey", V::Text(key))],
            Some(format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}})")),
        ),
        "write" if pairs => {
            let of = leaked(format!("NEAR{n}"));
            (
                vec![("writeRelationshipType", V::Text(of)), ("writeProperty", V::Text(key))],
                Some(format!("MATCH (a)-[r:{of}]->(b) RETURN a.k AS k, b.k AS index, r.{key} AS value")),
            )
        }
        "write" => {
            let read = if matches!(algorithm, "wcc" | "scc" | "labelPropagation" | "louvain") {
                // A component is named by one of its nodes: by which others
                // share the name, whatever the name.
                format!("MATCH (n:N), (m:N) WHERE n.{key} = m.{key} RETURN n.k AS k, m.k AS index")
            } else {
                format!("MATCH (n:N) RETURN n.k AS k, n.{key} AS value")
            };
            (vec![("writeProperty", V::Text(key))], Some(read))
        }
        _ => (Vec::new(), None),
    }
}

#[test]
fn every_algorithm_in_every_mode_answers_as_the_engine_does() {
    let (db, mut engine) = both();
    let mut s = db.session().expect("a session");
    let (here, there) = (ids(&mut s), ids(&mut engine));
    let mut n = 0;
    let mut called = BTreeSet::new();
    for (algorithm, modes, configs) in algorithms() {
        for config in &configs {
            for mode in modes {
                // By a statement, and by the typed call, each into places of
                // its own.
                for typed in [false, true] {
                    n += 1;
                    let (more, read) = kept_under(algorithm, mode, n);
                    let mut config = config.clone();
                    config.extend(more);
                    let name = format!("engram.algo.{algorithm}.{mode}");
                    let what = format!("{name}({}), {}", in_text(&config, &here), if typed { "the typed call" } else { "a statement" });
                    let (columns, rows) = if typed {
                        let answered = s.graph().algorithm(algorithm, mode, as_params(&config, &here));
                        taken(answered.unwrap_or_else(|e| panic!("{what}: {e}")))
                    } else {
                        s.rows(&format!("CALL {name}({})", in_text(&config, &here)))
                    };
                    called.insert((name.clone(), typed));
                    let (wanted, want) = engine.rows(&format!("CALL {name}({})", in_text(&config, &there)));
                    assert_eq!(columns, wanted, "{what}: other columns than the engine's");
                    assert!(!rows.is_empty(), "{what}: no row");
                    same(&what, &told(&columns, &rows, &here), &told(&wanted, &want, &there));
                    if let Some(read) = read {
                        let (columns, rows) = s.rows(&read);
                        let (wanted, want) = engine.rows(&read);
                        assert!(!rows.is_empty(), "{what}: nothing of what it kept is read back");
                        // A node without the property is a row all the same.
                        let value = columns.iter().position(|c| c == "value");
                        assert!(
                            value.is_none_or(|at| rows.iter().any(|row| row[at] != Value::Null)),
                            "{what}: no value of what it kept is read back"
                        );
                        // What `mutate` kept of a component is its name, an id.
                        let names = matches!(algorithm, "wcc" | "scc" | "labelPropagation" | "louvain") && *mode == "mutate";
                        let as_ids = |columns: &[String]| -> Vec<String> {
                            columns.iter().map(|c| if names && c == "value" { "componentId".to_string() } else { c.clone() }).collect()
                        };
                        same(
                            &format!("{what}, read back"),
                            &told(&as_ids(&columns), &rows, &here),
                            &told(&as_ids(&wanted), &want, &there),
                        );
                    }
                }
            }
        }
    }
    // What was called, and not what the list says is.
    let every: BTreeSet<(String, bool)> = in_the_catalogue(&mut s)
        .into_iter()
        .filter(|name| !BESIDE.contains(&name.as_str()))
        .flat_map(|name| [(name.clone(), false), (name, true)])
        .collect();
    assert_eq!(called, every, "what was called, by a statement and by the typed call, is not the catalogue");
    drop(s);
    db.close().expect("the database closes");
}

/// The algorithms' procedures, as the open database lists them.
fn in_the_catalogue(s: &mut Session) -> BTreeSet<String> {
    s.rows("SHOW PROCEDURES YIELD name")
        .1
        .into_iter()
        .filter_map(|r| match &r[0] {
            Value::Str(name) if name.starts_with("engram.algo.") => Some(name.clone()),
            _ => None,
        })
        .collect()
}

/// A cheapest route costs what the distance to its end is: two algorithms that
/// say one thing, so that the list above can't be wrong of both alike.
#[test]
fn a_route_costs_what_the_distance_to_its_end_is() {
    let (db, _) = both();
    let mut s = db.session().expect("a session");
    let here = ids(&mut s);
    let to = here.iter().find(|(_, k)| **k == 8).map(|(id, _)| *id).expect("the node");
    let of = |algorithm: &str| {
        let all = algorithms();
        let (.., configs) = all.iter().find(|(name, ..)| *name == algorithm).expect("it is on the list");
        in_text(configs.last().expect("a configuration"), &here)
    };
    let mut cost = |text: String| match s.rows(&text).1.remove(0).remove(0) {
        Value::Float(x) => x,
        other => panic!("{text}: {other:?}"),
    };
    let far = cost(format!("CALL engram.algo.sssp.stream({}) YIELD nodeId, distance WHERE nodeId = {to} RETURN distance", of("sssp")));
    let by_place = cost(format!("CALL engram.algo.astar.stream({}) YIELD totalCost RETURN totalCost", of("astar")));
    let cheapest = cost(format!(
        "CALL engram.algo.kShortestPaths.stream({}) YIELD index, totalCost RETURN totalCost ORDER BY index LIMIT 1",
        of("kShortestPaths")
    ));
    assert!(far > 0.0 && (far - by_place).abs() < 1e-9 && (far - cheapest).abs() < 1e-9, "{far} {by_place} {cheapest}");
    db.close().expect("the database closes");
}

#[test]
fn the_list_is_the_catalogues() {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    let mut s = db.session().expect("a session");
    let listed = in_the_catalogue(&mut s);
    let called: BTreeSet<String> = algorithms()
        .iter()
        .flat_map(|(algorithm, modes, _)| modes.iter().map(move |mode| format!("engram.algo.{algorithm}.{mode}")))
        .chain(BESIDE.iter().map(|name| (*name).to_string()))
        .collect();
    let new: Vec<&String> = listed.difference(&called).collect();
    let gone: Vec<&String> = called.difference(&listed).collect();
    assert!(new.is_empty(), "in the catalogue, and called in process by no test: {new:?}");
    assert!(gone.is_empty(), "called here, and not in the catalogue: {gone:?}");
    let this = include_str!("every_algorithm_of_the_catalogue_answers_in_process_as_the_engine_does.rs");
    for name in BESIDE {
        assert!(this.contains(&format!("{name}(")), "{name} is on the list beside, and no test here calls it");
    }
    drop(s);
    db.close().expect("the database closes");
}

#[test]
fn a_projection_from_rows_and_the_kept_results_answer_in_process() {
    let (db, mut engine) = both();
    let mut s = db.session().expect("a session");
    let (here, there) = (ids(&mut s), ids(&mut engine));
    let from_rows = "MATCH (a:N)-[r:R]->(b:N) \
         WITH collect({source: id(a), target: id(b), weight: r.w}) AS edges \
         CALL engram.algo.project({name: 'by_rows', nodeLabels: ['N'], edges: edges, orientation: 'UNDIRECTED'}) \
         YIELD projection, nodeCount, relationshipCount \
         CALL engram.algo.degree.stream({projection: projection}) YIELD nodeId, degree \
         RETURN nodeId, degree, nodeCount, relationshipCount";
    let (columns, rows) = s.rows(from_rows);
    let (wanted, want) = engine.rows(from_rows);
    assert_eq!(rows.len() as i64, NODES);
    same("a projection built from rows", &told(&columns, &rows, &here), &told(&wanted, &want, &there));

    s.rows("CALL engram.algo.wcc.mutate({nodeLabels: ['N'], relationshipTypes: ['R'], mutateKey: 'parts'})");
    let listed = "CALL engram.algo.result.list() YIELD mutateKey, algorithm, nodeCount, stale, kept \
                  RETURN mutateKey, algorithm CONTAINS 'wcc', nodeCount, stale, kept";
    let row = |stale: bool| {
        vec![
            Value::Str("parts".into()),
            Value::Bool(true),
            Value::Int(NODES),
            Value::Bool(stale),
            Value::Bool(false),
        ]
    };
    assert_eq!(s.rows(listed).1, [row(false)]);
    s.rows("CREATE (:N {k: 99})");
    assert_eq!(s.rows(listed).1, [row(true)], "a result is told to be older than its graph");
    let read = s.graph().call("engram.algo.result.stream", vec![Param::Map([("mutateKey".to_string(), Param::from("parts"))].into())]);
    assert_eq!(read.expect("read by the typed call").into_rows().count() as i64, NODES);
    let dropped = s.rows("CALL engram.algo.result.drop({mutateKey: 'parts'}) YIELD mutateKey, dropped RETURN mutateKey, dropped");
    assert_eq!(dropped.1, [[Value::Str("parts".into()), Value::Bool(true)]]);
    assert!(s.rows(listed).1.is_empty());
    drop(s);
    db.close().expect("the database closes");
}
