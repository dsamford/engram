//! A path whose start has no label is walked from its labelled far end, not
//! from every node (ledger L-2236).
//!
//! An application reads an entity's code references whatever the entity is:
//! `MATCH (e {id: $entityId})-[r:BEFRIENDS|TETHERS]->(c:Obsidian)
//! RETURN ... ORDER BY c.createdAt DESC`. `e` has no label, so only the
//! partition's index of `id` could seed it. On a loaded server that index is over
//! 9.5M nodes and is not built: the statement walked every node of the
//! partition, 30 s a run until the replay reset it, to reach 783 `Obsidian`
//! nodes. Neo4j scans the label at the far end and walks back.
//!
//! Held here: the statement is answered from the far end on both lanes and
//! walks no node of the partition for its start; every answer is what the
//! same statement answers with the start's label written out, which never
//! takes this path; and the far end is not taken where it is not the small
//! one (a large label, many relationships of the hop's types, a hop of no
//! type).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const REACHED: &str = "interp.a start with no label was reached from its labelled end";
const EVERY_NODE: &str = "interp.seed walked every node";

fn run(g: &Graph, src: &str, id: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let params = BTreeMap::from([("id".to_string(), Value::Str(id.to_string()))]);
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, params));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 20,000 `Thing`s, the partition; 50 `Obsidian`s, which 100 things reach by
/// `BEFRIENDS` and 10 by `TETHERS`; 100 `NEXT` between things;
/// and 5 `Tag`s under 5,000 `TAGGED`.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let setup = |src: &str| {
        run(&g, src, "");
    };
    setup("UNWIND range(0, 19999) AS i CREATE (:Thing {id: 't-' + toString(i), k: i})");
    setup("UNWIND range(0, 49) AS i CREATE (:Obsidian {k: i, createdAt: 1000 + i})");
    setup("UNWIND range(0, 4) AS i CREATE (:Tag {k: i})");
    setup("MATCH (t:Thing) WHERE t.k < 100 MATCH (c:Obsidian {k: t.k % 50}) CREATE (t)-[:BEFRIENDS]->(c)");
    setup("MATCH (t:Thing) WHERE t.k < 10 MATCH (c:Obsidian {k: t.k + 20}) CREATE (t)-[:TETHERS]->(c)");
    setup("MATCH (t:Thing) WHERE t.k < 100 MATCH (u:Thing {k: t.k + 1}) CREATE (t)-[:NEXT]->(u)");
    setup("MATCH (t:Thing) WHERE t.k % 4 = 0 MATCH (g:Tag {k: t.k % 5}) CREATE (t)-[:TAGGED]->(g)");
    g
}

/// The statement with `(e {id: $id})` as its start, and with `(e:Thing {id:
/// $id})`, which names the label and is seeded from it.
fn pair(rest: &str) -> (String, String) {
    (format!("MATCH (e {{id: $id}}){rest}"), format!("MATCH (e:Thing {{id: $id}}){rest}"))
}

/// An application's read, on the lane a statement that reads takes.
#[test]
fn a_read_from_a_start_with_no_label_is_answered_from_its_labelled_end() {
    let g = estate();
    let (bare, labelled) = pair(
        "-[r:BEFRIENDS | TETHERS]->(c:Obsidian) RETURN c.k AS k, type(r) AS edge ORDER BY c.createdAt DESC",
    );
    // Every statement with the bare start first: the twin that names the
    // label may build the partition's index of `id`, after which the bare
    // start is seeded from that index and nothing here applies.
    let ids = [("t-7", 2), ("t-57", 1), ("t-150", 0), ("nobody", 0)];
    let mut answers = Vec::new();
    for (id, rows) in ids {
        let (got, c) = run(&g, &bare, id);
        assert_eq!(got.len(), rows, "{id}: {got:?}");
        assert_eq!(count(&c, REACHED), 1, "{id}: {c:#?}");
        assert_eq!(count(&c, EVERY_NODE), 0, "{id}: {c:#?}");
        answers.push(got);
    }
    assert_eq!(answers[0], [
        vec![Value::Int(27), Value::Str("TETHERS".into())],
        vec![Value::Int(7), Value::Str("BEFRIENDS".into())]
    ]);
    // Either way round the arrow, and with none.
    let arrows = [
        "<-[r:BEFRIENDS]-(c:Obsidian) RETURN c.k ORDER BY c.k",
        "-[r:BEFRIENDS]-(c:Obsidian) RETURN c.k ORDER BY c.k",
    ];
    let mut turned = Vec::new();
    for rest in arrows {
        let (got, c) = run(&g, &pair(rest).0, "t-7");
        assert_eq!(count(&c, REACHED), 1, "{rest}: {c:#?}");
        turned.push(got);
    }
    assert_eq!(turned[1], [vec![Value::Int(7)]]);

    // Then what each answers with the start's label written out.
    for ((id, _), got) in ids.iter().zip(&answers) {
        let (want, wc) = run(&g, &labelled, id);
        assert_eq!(*got, want, "{id}");
        assert_eq!(count(&wc, REACHED), 0, "a start with its label is seeded from it: {wc:#?}");
    }
    for (rest, got) in arrows.iter().zip(&turned) {
        assert_eq!(*got, run(&g, &pair(rest).1, "t-7").0, "{rest}");
    }
}

/// The same start in a statement that writes, which takes another matcher.
#[test]
fn a_write_from_a_start_with_no_label_is_matched_from_its_labelled_end() {
    let g = estate();
    let (got, c) = run(
        &g,
        "MATCH (e {id: $id})-[r:BEFRIENDS]->(c:Obsidian) SET c.seen = e.k RETURN count(c)",
        "t-57",
    );
    assert_eq!(got, [vec![Value::Int(1)]]);
    assert_eq!(count(&c, REACHED), 1, "{c:#?}");
    assert_eq!(count(&c, EVERY_NODE), 0, "{c:#?}");
    let (seen, _) = run(&g, "MATCH (c:Obsidian) WHERE c.seen IS NOT NULL RETURN c.k, c.seen", "");
    assert_eq!(seen, [vec![Value::Int(7), Value::Int(57)]]);
}

/// The far end is taken only where it is the small one.
#[test]
fn the_far_end_is_not_taken_where_it_is_not_the_small_one() {
    let g = estate();
    let cases = [
        ("a far label that is the partition", "-[:NEXT]->(c:Thing) RETURN c.k ORDER BY c.k", "t-7"),
        ("relationships past a sixteenth of the partition", "-[:TAGGED]->(c:Tag) RETURN c.k ORDER BY c.k", "t-8"),
        ("a hop of no type", "-[r]->(c:Obsidian) RETURN c.k ORDER BY c.k", "t-7"),
        ("an end with no label", "-[:BEFRIENDS]->(c) RETURN c.k ORDER BY c.k", "t-7"),
        ("two hops", "-[:NEXT]->(:Thing)-[:BEFRIENDS]->(c:Obsidian) RETURN c.k ORDER BY c.k", "t-7"),
    ];
    // The bare starts first, as above: none of these is decided by an index
    // a labelled twin built.
    let mut answers = Vec::new();
    for (what, rest, id) in cases {
        let (got, c) = run(&g, &pair(rest).0, id);
        assert_eq!(count(&c, REACHED), 0, "{what}: {c:#?}");
        answers.push(got);
    }
    for ((what, rest, id), got) in cases.iter().zip(&answers) {
        let (want, _) = run(&g, &pair(rest).1, id);
        assert!(!want.is_empty(), "{what}: the case answers nothing");
        assert_eq!(*got, want, "{what}");
    }
}

/// THE PATH, ONCE TURNED, ASKS FOR NO INDEX OF THE START'S KEY. Turned to its
/// labelled end, the path has a far end with no label that offers a key, and
/// the rule that turns a path to an index-servable end would probe that key:
/// with no label, the partition's index, whose probe asks for its build
/// where it is not held. That build is the walk of every node the turn was
/// made to avoid. The probe is capped at a sixty-fourth of the start's label
/// and is not made under a cap of nothing, so the estate above (50 `Obsidian`)
/// never reaches it; here the far label holds 128. Twice in a row: no index
/// is built or asked for, on either lane.
#[test]
fn a_path_turned_to_its_labelled_end_asks_for_no_index_of_the_starts_key() {
    const BUILDS: &str = "graph.range index builds";
    const DECLINED: &str = "graph.a partition-wide range index build declined in this room was not tried again";
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for src in [
        "UNWIND range(0, 19999) AS i CREATE (:Thing {id: 't-' + toString(i), k: i})",
        "UNWIND range(0, 127) AS i CREATE (:Ref {k: i})",
        "MATCH (t:Thing) WHERE t.k < 200 MATCH (c:Ref {k: t.k % 128}) CREATE (t)-[:POINTS_AT]->(c)",
    ] {
        run(&g, src, "");
    }
    let read = "MATCH (e {id: $id})-[r:POINTS_AT]->(c:Ref) RETURN c.k ORDER BY c.k";
    let write = "MATCH (e {id: $id})-[r:POINTS_AT]->(c:Ref) SET c.seen = e.k RETURN c.k";
    for pass in ["first", "second"] {
        for (lane, src) in [("read", read), ("write", write)] {
            let (got, c) = run(&g, src, "t-150");
            assert_eq!(got, [vec![Value::Int(22)]], "{pass} {lane}");
            assert_eq!(count(&c, REACHED), 1, "{pass} {lane}: {c:#?}");
            assert_eq!(count(&c, EVERY_NODE), 0, "{pass} {lane}: {c:#?}");
            assert_eq!(count(&c, BUILDS), 0, "{pass} {lane}: an index was built: {c:#?}");
            assert_eq!(count(&c, DECLINED), 0, "{pass} {lane}: an index's build was asked for: {c:#?}");
        }
    }
}

/// Whatever seeds the start once its key has been sought with no hop (the
/// partition's index of it, where one was built), the answer is the same.
#[test]
fn the_answer_stands_whichever_way_the_start_is_found_afterwards() {
    let g = estate();
    let (alone, _) = run(&g, "MATCH (e {id: $id}) RETURN e.k", "t-7");
    assert_eq!(alone, [vec![Value::Int(7)]]);
    let (bare, labelled) = pair("-[r:BEFRIENDS | TETHERS]->(c:Obsidian) RETURN c.k ORDER BY c.k");
    for id in ["t-7", "t-57", "nobody"] {
        assert_eq!(run(&g, &bare, id).0, run(&g, &labelled, id).0, "{id}");
    }
}
