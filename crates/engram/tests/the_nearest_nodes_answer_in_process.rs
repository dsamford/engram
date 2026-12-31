//! `engram.algo.knn`, called from a session of the embedded library by the names
//! the catalogue gives it: the nodes nearest to each by a number and a vector, in
//! each mode, and what `mutate` kept, read back.

use engram::{Database, Options, Row, Session, Value};

fn answer(s: &mut Session, text: &str) -> Vec<Vec<Value>> {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

/// Ada and Ben are of one age and one taste, Cy of another, and Di of none.
#[test]
fn the_nearest_nodes_answer_in_every_mode() {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    let mut s = db.session().expect("a session");
    answer(
        &mut s,
        "CREATE (:Reader {name: 'Ada', age: 30, taste: [1.0, 0.0]}), (:Reader {name: 'Ben', age: 30, taste: [2.0, 0.0]}), \
                (:Reader {name: 'Cy', age: 31, taste: [0.0, 1.0]}), (:Reader {name: 'Di'})",
    );
    let of = "nodeLabels: ['Reader'], nodeProperties: {age: 'DEFAULT', taste: 'COSINE'}, topK: 1";
    let named = "YIELD node1, node2, similarity MATCH (p), (q) WHERE id(p) = node1 AND id(q) = node2 \
                 RETURN p.name, q.name, similarity ORDER BY p.name";
    let check = |rows: Vec<Vec<Value>>| {
        let got: Vec<_> = rows.iter().map(|r| (r[0].as_str(), r[1].as_str(), r[2].as_float())).collect();
        let want = [("Ada", "Ben", 1.0), ("Ben", "Ada", 1.0), ("Cy", "Ada", 0.25)];
        assert_eq!(got, want.map(|(p, q, s)| (Some(p), Some(q), Some(s))));
    };
    check(answer(&mut s, &format!("CALL engram.algo.knn.stream({{{of}}}) {named}")));
    let stats = answer(
        &mut s,
        &format!(
            "CALL engram.algo.knn.stats({{{of}}}) YIELD nodesCompared, nodesLeftOut, similarityPairs \
             RETURN nodesCompared, nodesLeftOut, similarityPairs"
        ),
    );
    let counts: Vec<_> = stats[0].iter().map(Value::as_int).collect();
    assert_eq!(counts, [Some(3), Some(1), Some(3)], "{stats:?}");
    let kept = answer(&mut s, &format!("CALL engram.algo.knn.mutate({{{of}, mutateKey: 'near'}})"));
    assert_eq!((kept.len(), kept[0][0].as_str()), (1, Some("near")), "{kept:?}");
    check(answer(&mut s, &format!("CALL engram.algo.result.pairs({{mutateKey: 'near'}}) {named}")));
    db.close().expect("the database closes");
}
