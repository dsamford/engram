//! A READ MAKES NO NAME (ledger L-2771).
//!
//! A label, a relationship type or a property is known by a token, made where
//! something is first written with the name: three durable writes, and the
//! name is in the dictionary for good. A read that names one nothing carries
//! finds nothing, and writes nothing: it looks the name up. The walk that
//! reads whole relationships, for a path, a list of them or a test of their
//! properties, made the types its pattern named, so a client that may only
//! read could grow the dictionary and the log a name at a time.
//!
//! Held here: reads of every kind over names nothing carries leave the log
//! and the dictionary as they were, whatever the transaction they run in, and
//! answer as if the unknown type were not in the pattern; a write makes its
//! names; a transaction that read a type before it was made is refused where
//! another makes a relationship its walk would have taken; and the functions
//! of the crate that may make a name are a list.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The rows of `src`, in the statement's own transaction or in none.
fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// The rows of `src` in `txn`, left open.
fn rows_in(g: &Graph, txn: GraphTxn, src: &str) -> (GraphTxn, Vec<Vec<Value>>) {
    g.with_txn(txn, || rows(g, src))
}

/// Four `P`s in a line of `KNOWN`s, `i` from 1 to 4.
fn graph() -> (Store, Graph) {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    rows(&g, "CREATE (:P {i: 1})-[:KNOWN {w: 1}]->(:P {i: 2})-[:KNOWN {w: 1}]->(:P {i: 3})-[:KNOWN {w: 1}]->(:P {i: 4})");
    g.set_precision_locking(true);
    (store, g)
}

/// Reads that name what nothing carries, each beside what it is to answer
/// as: the same read without the unknown name, or `None` for no row.
const READS: &[(&str, Option<&str>)] = &[
    // The walk of whole relationships: a path, a list, a property test, a
    // bound end, a shortest path.
    (
        "MATCH p = (a:P {i: 1})-[:KNOWN|Never*0..3]-(b) RETURN length(p) ORDER BY length(p) LIMIT 3",
        Some("MATCH p = (a:P {i: 1})-[:KNOWN*0..3]-(b) RETURN length(p) ORDER BY length(p) LIMIT 3"),
    ),
    (
        "MATCH (a:P {i: 1})-[r:KNOWN|Never*1..2]->(b) WHERE all(x IN r WHERE x.w IS NOT NULL) RETURN b.i ORDER BY b.i",
        Some("MATCH (a:P {i: 1})-[r:KNOWN*1..2]->(b) WHERE all(x IN r WHERE x.w IS NOT NULL) RETURN b.i ORDER BY b.i"),
    ),
    ("MATCH p = (a:P {i: 1})-[:Never|NeverEither*1..2]-(b) RETURN length(p)", None),
    ("MATCH (a:P {i: 1})-[r:Never*1..2]->(b) RETURN size(r)", None),
    (
        "MATCH p = (a:P {i: 1})-[:Never*0..2]-(b) RETURN length(p), b.i",
        Some("MATCH (b:P {i: 1}) RETURN 0, b.i"),
    ),
    ("MATCH (a:P {i: 1})-[r:Never {w: 1}]->(b) RETURN r", None),
    ("MATCH (a:P {i: 1})-[r:KNOWN {neverheld: 1}]->(b) RETURN r", None),
    ("MATCH p = (a:P {i: 1})-[:Never]->(b) RETURN p", None),
    ("MATCH (a:P {i: 1}), (b:P {i: 2}) MATCH p = (a)-[r:Never {w: 1}]->(b) RETURN p", None),
    ("MATCH p = shortestPath((a:P {i: 1})-[:Never*1..3]-(b:P {i: 3})) RETURN length(p)", None),
    (
        "MATCH p = allShortestPaths((a:P {i: 1})-[:KNOWN|Never*1..3]-(b:P {i: 3})) RETURN length(p)",
        Some("MATCH p = allShortestPaths((a:P {i: 1})-[:KNOWN*1..3]-(b:P {i: 3})) RETURN length(p)"),
    ),
    // Within a row.
    (
        "MATCH (a:P {i: 1}) RETURN [p = (a)-[:KNOWN|Never*1..2]->() | length(p)]",
        Some("MATCH (a:P {i: 1}) RETURN [p = (a)-[:KNOWN*1..2]->() | length(p)]"),
    ),
    (
        "MATCH (a:P {i: 1}) WHERE NOT EXISTS { MATCH q = (a)-[:Never*1..2]->() } RETURN a.i",
        Some("MATCH (a:P {i: 1}) RETURN a.i"),
    ),
    (
        "MATCH (a:P {i: 1}) RETURN COUNT { (a)-[:Never]->() }",
        Some("MATCH (a:P {i: 1}) RETURN 0"),
    ),
    (
        "MATCH (a:P {i: 1}) OPTIONAL MATCH p = (a)-[r:Never*1..2]->(b) RETURN a.i, p",
        Some("MATCH (a:P {i: 1}) RETURN a.i, null"),
    ),
    // Labels and properties.
    ("MATCH (n:Nowhere) RETURN n", None),
    ("MATCH (n:Nowhere) RETURN n LIMIT 1", None),
    ("MATCH (n:Nowhere {neverheld: 1}) RETURN n", None),
    ("MATCH (n:P) WHERE n.neverheld = 1 RETURN n", None),
    (
        "MATCH (n:P {i: 1}) RETURN n.neverheld, n:Nowhere",
        Some("MATCH (n:P {i: 1}) RETURN null, false"),
    ),
    ("MATCH (a:P)-[:KNOWN]->(b:Nowhere) RETURN b", None),
    ("MATCH ()-[r:Never]->() RETURN r", None),
    ("MATCH ()-[r:Never]->() RETURN count(r)", Some("RETURN 0")),
    ("MATCH (a:P)-[:Never]->(b) RETURN a, b", None),
];

/// Every name above that nothing carries, by its family.
fn made(g: &Graph) -> Vec<&'static str> {
    let types = ["Never", "NeverEither"].into_iter().filter(|t| g.type_token_peek(t).is_some());
    let labels = ["Nowhere"].into_iter().filter(|l| g.label_token_peek(l).is_some());
    let props = ["neverheld"].into_iter().filter(|p| g.prop_token_peek(p).is_some());
    types.chain(labels).chain(props).collect()
}

/// The transaction a read runs in.
#[derive(Debug, Clone, Copy)]
enum Session {
    /// None: a statement that only reads, run on its own.
    Alone,
    /// One opened in read access mode, as a client that may only read has.
    ReadingOnly,
    /// One that may write.
    MayWrite,
}

#[test]
fn a_read_of_names_nothing_carries_leaves_the_dictionary_and_the_log_alone() {
    let mut wrong = Vec::new();
    for columnar in [true, false] {
        for session in [Session::Alone, Session::ReadingOnly, Session::MayWrite] {
            for (read, as_if) in READS {
                // One graph a read: a name a wrong one made would be there
                // for the next.
                let (store, g) = graph();
                g.set_columnar_scans(columnar);
                let before = store.log_len();
                let got = match session {
                    Session::Alone => rows(&g, read),
                    Session::ReadingOnly | Session::MayWrite => {
                        let txn = g.open_txn();
                        let txn = if matches!(session, Session::ReadingOnly) { txn.reading_only() } else { txn };
                        let (txn, got) = rows_in(&g, txn, read);
                        g.commit_owned(txn).unwrap_or_else(|e| panic!("`{read}`: its commit: {e}"));
                        got
                    }
                };
                let written = store.log_len() - before;
                // Asked of the store, by a graph that kept nothing.
                let made = made(&Graph::new(store.clone(), Realm(1), Namespace(1)));
                if written > 0 || !made.is_empty() {
                    wrong.push(format!("{session:?}, columnar {columnar}: `{read}`: {written} record(s), made {made:?}"));
                }
                let expected = as_if.map_or_else(Vec::new, |s| rows(&g, s));
                assert_eq!(got, expected, "{session:?}, columnar {columnar}: `{read}`");
            }
        }
    }
    assert!(wrong.is_empty(), "a read wrote to the store:\n{}", wrong.join("\n"));
}

/// The same asked of the graph, without a statement: an unknown type alone
/// finds nothing, not everything, and an empty list finds nothing.
#[test]
fn a_nodes_relationships_of_an_unknown_type_are_none() {
    use engram_graph::Dir;
    let (store, g) = graph();
    let Value::Int(id) = rows(&g, "MATCH (a:P {i: 2}) RETURN id(a)")[0][0] else { panic!("an id") };
    let id = id as u64;
    let before = store.log_len();
    let names = |ts: &[&str]| ts.iter().map(|t| t.to_string()).collect::<Vec<_>>();
    for (types, n) in [
        (Some(names(&["Never"])), 0),
        (Some(names(&["Never", "NeverEither"])), 0),
        (Some(names(&[])), 0),
        (Some(names(&["KNOWN", "Never"])), 2),
        (None, 2),
    ] {
        assert_eq!(g.rels_of(id, Dir::Both, types.as_deref()).expect("read").len(), n, "{types:?}");
        assert_eq!(g.incident_rel_ids(id, Dir::Both, types.as_deref()).expect("read").len(), n, "{types:?}");
    }
    assert_eq!((store.log_len(), made(&g)), (before, Vec::new()), "a read wrote to the store");
}

/// The control: what is written is named, whatever its statement read first.
#[test]
fn a_write_makes_the_names_it_writes() {
    let (store, g) = graph();
    let before = store.log_len();
    rows(&g, "MATCH p = (a:P {i: 1})-[:KNOWN|NeverEither*1..2]->(b) WITH a, b LIMIT 1 CREATE (a)-[:Never]->(b)");
    rows(&g, "CREATE (:Nowhere {neverheld: 1})");
    assert!(store.log_len() > before);
    let again = Graph::new(store.clone(), Realm(1), Namespace(1));
    assert_eq!(made(&again), ["Never", "Nowhere", "neverheld"], "what was written, and not what was only read");
    assert_eq!(rows(&again, "MATCH p = ()-[:Never*1..2]->() RETURN length(p)"), [[Value::Int(1)]]);
}

/// A TYPE MADE MEANWHILE IS SEEN. The walk leaves the type without a token,
/// and what it read is recorded by the name: a transaction that wrote on what
/// it found is refused where another's relationship, the type's first, is one
/// its walk would have taken, and is not for one it would not.
///
/// A walk that must take a step of a type nothing carries reads no node's
/// relationships: it asks whether there is one of the type at all, and that is
/// what it read. So the type's first refuses it wherever it is made, as
/// `a_hop_over_a_type_with_no_live_relationship_records_the_type` holds of a hop.
#[test]
fn a_walk_over_a_type_made_meanwhile_refuses_its_commit() {
    let make = |from: i64, to: i64, t: &str| format!("MATCH (a:P {{i: {from}}}), (b:P {{i: {to}}}) CREATE (a)-[:{t}]->(b)");
    for (walk, other, refused) in [
        ("MATCH p = (a:P {i: 1})-[:Never*1..2]->(b) RETURN p", make(1, 4, "Never"), true),
        ("MATCH p = (a:P {i: 1})-[:KNOWN|Never*1..3]->(b) RETURN p", make(1, 4, "Never"), true),
        // From a node the walk went on from.
        ("MATCH p = (a:P {i: 1})-[:KNOWN|Never*1..3]->(b) RETURN p", make(3, 1, "Never"), true),
        ("MATCH p = (a:P {i: 1})-[:KNOWN|Never]->(b) RETURN p", make(1, 4, "Never"), true),
        // Another type, and a node the walk never went on from.
        ("MATCH p = (a:P {i: 1})-[:KNOWN|Never*1..3]->(b) RETURN p", make(1, 4, "NeverEither"), false),
        ("MATCH p = (a:P {i: 1})-[:KNOWN|Never]->(b) RETURN p", make(3, 4, "Never"), false),
        // By a type nothing carries alone: the whole type was read.
        ("MATCH p = (a:P {i: 1})-[:Never*1..2]->(b) RETURN p", make(3, 4, "Never"), true),
        ("MATCH p = (a:P {i: 1})-[:Never*1..2]->(b) RETURN p", make(3, 4, "NeverEither"), false),
    ] {
        let (_, g) = graph();
        let (txn, _) = rows_in(&g, g.open_txn(), walk);
        let (txn, _) = rows_in(&g, txn, "CREATE (:Kept)");
        rows(&g, &other);
        let got = match g.commit_owned(txn) {
            Ok(()) => false,
            Err(GraphError::TxnConflict) => true,
            Err(e) => panic!("`{walk}`: {e}"),
        };
        assert_eq!(got, refused, "`{walk}` beside `{other}`");
    }
}

/// (file under `src`, function, its calls of `Graph::token`, what it writes
/// with the name). Each is reached by a write alone.
const MAKERS: &[(&str, &str, usize, &str)] = &[
    ("columns.rs", "set_columns", 1, "a declared encrypted property, installed by an administrator or at the start"),
    ("lib.rs", "add_labels", 1, "the labels a node is given"),
    ("lib.rs", "create_node", 2, "a new node's labels and properties"),
    ("lib.rs", "create_rel", 2, "a new relationship's type and properties"),
    ("lib.rs", "delete_rel", 1, "the type of the relationship it deletes, which has a token"),
    ("lib.rs", "rel_target", 1, "the type of the relationship a write is asked about, which has a token"),
    ("lib.rs", "remove_labels", 1, "the labels a node loses"),
    ("lib.rs", "set_prop_counted", 1, "the property a write sets or removes"),
    ("lib.rs", "set_props", 1, "the properties a write sets or removes"),
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("the sources").flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The function a line opens, by rustfmt's layout: a method at four spaces,
/// or a function at none.
fn fn_opened(line: &str) -> Option<&str> {
    let line = line.strip_prefix("    ").unwrap_or(line);
    let rest = match line.strip_prefix("pub") {
        Some(r) => r.strip_prefix('(').and_then(|r| r.split_once(')')).map_or(r, |(_, r)| r).strip_prefix(' ')?,
        None => line,
    };
    let rest = rest.strip_prefix("fn ")?;
    let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_')?;
    Some(&rest[..end])
}

/// THE FUNCTIONS THAT MAY MAKE A NAME ARE A LIST. A caller of `Graph::token`
/// that is not on it, or calls it more or less often than it says, fails: read
/// it first, and ask whether a read can reach it. One that can takes
/// `type_token_peek`, `label_token_peek` or `prop_token_peek`.
#[test]
fn only_the_listed_functions_make_a_name() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src, &mut files);
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    for path in files {
        let file = path.strip_prefix(&src).expect("under src").to_string_lossy().replace('\\', "/");
        let text = std::fs::read_to_string(&path).expect("a source");
        let mut within = String::new();
        for line in text.lines() {
            if let Some(name) = fn_opened(line) {
                within = name.to_string();
            }
            let code = line.split("//").next().unwrap_or(line);
            // By a family's name, or with its arguments on the lines below.
            let calls = code.matches(".token(\"").count() + usize::from(code.trim_end().ends_with(".token("));
            if calls > 0 {
                *found.entry((file.clone(), within.clone())).or_default() += calls;
            }
        }
    }
    let listed: BTreeMap<(String, String), usize> =
        MAKERS.iter().map(|(file, name, n, _)| ((file.to_string(), name.to_string()), *n)).collect();
    assert_eq!(found, listed, "the functions that make a name are not those listed in MAKERS");
}
