//! The algorithms that compare nodes, called from a session of the embedded
//! library by the names the catalogue gives them: which readers are alike by the
//! books they borrowed, in each mode, and what `mutate` kept, read back.

use engram::{Database, Options, Row, Session, Value};

fn answer(s: &mut Session, text: &str) -> Vec<Vec<Value>> {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

/// Ada and Ben share one book of three, and Cy none with either.
#[test]
fn alike_nodes_answer_in_every_mode() {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    let mut s = db.session().expect("a session");
    answer(
        &mut s,
        "CREATE (x:Book), (y:Book), (z:Book), (w:Book), \
                (a:Reader {name: 'Ada'})-[:BORROWED]->(x), (a)-[:BORROWED]->(y), \
                (b:Reader {name: 'Ben'})-[:BORROWED]->(y), (b)-[:BORROWED]->(z), \
                (:Reader {name: 'Cy'})-[:BORROWED]->(w)",
    );
    let of = "nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED'], topK: 5";
    let named =
        "MATCH (p), (q) WHERE id(p) = node1 AND id(q) = node2 RETURN p.name, q.name, similarity ORDER BY p.name";
    let check = |rows: Vec<Vec<Value>>| {
        assert_eq!(rows.len(), 2, "each of the two is alike to the other: {rows:?}");
        for (row, names) in rows.iter().zip([["Ada", "Ben"], ["Ben", "Ada"]]) {
            assert_eq!([row[0].as_str(), row[1].as_str()], names.map(Some), "{rows:?}");
            assert_eq!(row[2].as_float(), Some(1.0 / 3.0), "{rows:?}");
        }
    };
    let yielded = "YIELD node1, node2, similarity";
    check(answer(&mut s, &format!("CALL engram.algo.nodeSimilarity.stream({{{of}}}) {yielded} {named}")));
    let stats = answer(
        &mut s,
        &format!(
            "CALL engram.algo.nodeSimilarity.stats({{{of}}}) YIELD nodesCompared, similarityPairs \
             RETURN nodesCompared, similarityPairs"
        ),
    );
    assert_eq!((stats[0][0].as_int(), stats[0][1].as_int()), (Some(3), Some(2)), "{stats:?}");
    let kept = answer(&mut s, &format!("CALL engram.algo.nodeSimilarity.mutate({{{of}, mutateKey: 'alike'}})"));
    assert_eq!((kept.len(), kept[0][0].as_str()), (1, Some("alike")), "{kept:?}");
    check(answer(&mut s, &format!("CALL engram.algo.result.pairs({{mutateKey: 'alike'}}) {yielded} {named}")));
    db.close().expect("the database closes");
}
