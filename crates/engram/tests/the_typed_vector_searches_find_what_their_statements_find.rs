//! THE TYPED VECTOR SEARCHES among some of the nodes and over relationships give
//! what the statements they stand for give.

use std::collections::BTreeMap;

use engram::{Database, Error, Options, Param, Params, ResultSet, Session};

/// The `n` of what each row holds first, in the rows' order.
fn numbers(found: Result<ResultSet, Error>) -> Vec<i64> {
    found
        .expect("found")
        .into_rows()
        .map(|r| {
            let v = r.into_values();
            let first = v[0].view();
            let n = match (first.as_node(), first.as_relationship()) {
                (Some(node), _) => node.get("n"),
                (_, Some(rel)) => rel.get("n"),
                _ => None,
            };
            n.and_then(|n| n.as_int()).expect("a number")
        })
        .collect()
}

fn run(s: &mut Session, text: &str) {
    s.run(text, ()).unwrap_or_else(|e| panic!("`{text}`: {e}"));
}

#[test]
fn a_search_among_some_and_one_over_relationships() {
    let db = Database::open(Options::in_memory().workers(1)).expect("a database opens");
    let mut s = db.session().expect("a session");
    run(&mut s, "CREATE VECTOR INDEX tastes FOR (d:Dish) ON d.taste WITH [d.warm]");
    run(&mut s, "CREATE VECTOR INDEX pairings FOR ()-[r:GOES_WITH]-() ON r.taste");
    // Each a little further from [1, 0] than the one before.
    run(
        &mut s,
        "UNWIND range(0, 9) AS i CREATE (:Dish {n: i, warm: i % 2 = 1, taste: [1.0, i * 0.1]})-[:GOES_WITH {n: i, taste: [1.0, i * 0.1]}]->(:Drink)",
    );
    let at = vec![1.0f32, 0.0];
    assert_eq!(numbers(s.graph().vector_search("tastes", at.clone(), 3)), [0, 1, 2]);
    let warm = Param::Map(BTreeMap::from([("warm".to_string(), Param::from(true))]));
    assert_eq!(
        numbers(s.graph().vector_search_within("tastes", at.clone(), 3, Params::new().with("filter", warm))),
        [1, 3, 5],
        "the nearest are not looked for among those that pass"
    );
    assert_eq!(numbers(s.graph().vector_search_within("tastes", at.clone(), 2, Params::new())), [0, 1], "without an option it is another search");
    assert_eq!(numbers(s.graph().vector_search_within("tastes", at.clone(), 2, Params::new().with("exact", true))), [0, 1], "an exact search finds others");
    assert_eq!(numbers(s.graph().vector_search_within("tastes", at.clone(), 2, Params::new().with("efSearch", 64i64))), [0, 1]);
    let refused = s.graph().vector_search_within("tastes", at.clone(), 2, Params::new().with("efSearch", 0i64)).expect_err("no width");
    assert!(refused.to_string().contains("efSearch is 1 to 3200"), "{refused}");
    let refused = s.graph().vector_search_within("tastes", at.clone(), 2, Params::new().with("fliter", true)).expect_err("a misspelt option");
    assert!(refused.to_string().contains("`fliter`"), "{refused}");
    assert_eq!(numbers(s.graph().vector_search_relationships("pairings", at, 3)), [0, 1, 2]);
    drop(s);
    db.close().expect("closed");
}
