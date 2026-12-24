//! A hop's known ends are carried back to the hop before it (ledger L-2316).
//!
//! An application's for-you story ranking asks, of every article a story holds,
//! `(art)-[:GROWS_NEAR]->(mi:Cobble)<-[:HAS_INTEREST]-(:Lupin
//! {userId: $userId})`. The second hop ends at the user's one profile; the
//! interests the profile holds are the only ends the first hop can complete
//! at, so they are its end set, and a mention of any other interest is
//! skipped before its frame.
//!
//! Held here: the ranking's join answers what the list of the user's
//! interests answers, carried once and most mentions skipped before their
//! frame; a profile that also holds Topic nodes the articles mention gives the
//! `(mi:Cobble)` end none of them (the carried set proves the label); a hop
//! of variable length before is not carried and answers as before; a commit
//! between two statements is seen by the second.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CARRIED: &str = "interp.hop's ends carried back from the known ends of the hop after it";
const BEFORE_ITS_FRAME: &str = "interp.expansion skipped a peer outside the resolved end set before its frame";

fn counted(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, p.clone()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 500 interests and 40 topics; 400 articles with eight GROWS_NEAR
/// each to interests and one to a topic; three profiles of thirty
/// HAS_INTEREST each to interests and ten to topics; an index on the
/// profile's `userId`.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    for q in [
        "UNWIND range(0, 499) AS k CREATE (:Cobble {id: k, weight: toFloat(k % 7)})",
        "UNWIND range(0, 39) AS k CREATE (:Plover {id: 1000 + k, weight: 100.0})",
        "MATCH (i:Cobble) WITH collect(i) AS ints UNWIND range(0, 399) AS a CREATE (art:Basin {cedarWhorl: a}) \
         WITH ints, art, a UNWIND range(0, 7) AS j WITH ints[(a * 7 + j * 13) % 500] AS mi, art CREATE (art)-[:GROWS_NEAR]->(mi)",
        "MATCH (t:Plover) WITH collect(t) AS ts MATCH (art:Basin) WITH ts[art.cedarWhorl % 40] AS t, art CREATE (art)-[:GROWS_NEAR]->(t)",
        "MATCH (i:Cobble) WITH collect(i) AS ints UNWIND range(1, 3) AS u CREATE (p:Lupin {userId: 'u-' + toString(u)}) \
         WITH ints, p, u UNWIND range(0, 29) AS j WITH ints[(u * 31 + j * 17) % 500] AS mi, p CREATE (p)-[:HAS_INTEREST]->(mi)",
        "MATCH (t:Plover) WITH collect(t) AS ts MATCH (p:Lupin) UNWIND range(0, 9) AS j WITH ts[j * 3] AS t, p CREATE (p)-[:HAS_INTEREST]->(t)",
    ] {
        counted(&g, q, &none);
    }
    let index = parse_any("CREATE INDEX lupin_userid FOR (u:Lupin) ON (u.userId)").expect("parse the index");
    run_stmt(&g, &index, BTreeMap::new()).expect("the index");
    g
}

fn user(u: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([("u".to_string(), Value::Str(u.to_string()))])
}

/// What the ranking's join should answer, from the list of the user's
/// interests: no known end set in it.
const ORACLE: &str = "MATCH (pr:Lupin {userId: $u})-[:HAS_INTEREST]->(m:Cobble) WITH collect(id(m)) AS mine \
    MATCH (art:Basin) OPTIONAL MATCH (art)-[:GROWS_NEAR]->(mi:Cobble) WHERE id(mi) IN mine \
    RETURN art.cedarWhorl AS a, count(mi) AS n, sum(mi.weight) AS w ORDER BY a";

/// THE RANKING'S JOIN: the oracle's rows, the user's interests carried back
/// once, most mentions skipped before their frame, and the topics the user
/// also holds, which no `(mi:Cobble)` end may take, left out.
#[test]
fn the_rankings_join_carries_the_users_interests_back_to_the_mentions() {
    let g = estate();
    for u in ["u-1", "u-2"] {
        let p = user(u);
        let (want, _) = counted(&g, ORACLE, &p);
        assert!(want.iter().any(|r| r[1] != Value::Int(0)), "the premise: some article mentions {u}'s interests");
        for hop in [
            "(art)-[:GROWS_NEAR]->(mi:Cobble)<-[:HAS_INTEREST]-(:Lupin {userId: $u})",
            "(art)-[:GROWS_NEAR]->(mi:Cobble)-[:HAS_INTEREST]-(:Lupin {userId: $u})",
        ] {
            let src = format!(
                "MATCH (art:Basin) OPTIONAL MATCH {hop} RETURN art.cedarWhorl AS a, count(mi) AS n, sum(mi.weight) AS w ORDER BY a"
            );
            let (rows, c) = counted(&g, &src, &p);
            assert_eq!(rows, want, "{src}");
            assert_eq!(count(&c, CARRIED), 1, "{src}: {c:#?}");
            assert!(count(&c, BEFORE_ITS_FRAME) >= 2_500, "{src}: {} mentions skipped before their frame", count(&c, BEFORE_ITS_FRAME));
        }
        // The same join with no label on the interest takes the topics too.
        let (rows, _) = counted(
            &g,
            "MATCH (art:Basin) OPTIONAL MATCH (art)-[:GROWS_NEAR]->(mi)<-[:HAS_INTEREST]-(:Lupin {userId: $u}) \
             RETURN art.cedarWhorl AS a, count(mi) AS n, sum(mi.weight) AS w ORDER BY a",
            &p,
        );
        let (want_any, _) = counted(
            &g,
            "MATCH (pr:Lupin {userId: $u})-[:HAS_INTEREST]->(m) WITH collect(id(m)) AS mine \
             MATCH (art:Basin) OPTIONAL MATCH (art)-[:GROWS_NEAR]->(mi) WHERE id(mi) IN mine \
             RETURN art.cedarWhorl AS a, count(mi) AS n, sum(mi.weight) AS w ORDER BY a",
            &p,
        );
        assert_eq!(rows, want_any);
        assert_ne!(want_any, want, "the premise: the user's topics are mentioned");
    }
}

/// A HOP OF VARIABLE LENGTH BEFORE is not carried, and answers as before.
#[test]
fn a_hop_of_variable_length_before_is_not_carried() {
    let g = estate();
    let p = user("u-3");
    let (want, _) = counted(&g, ORACLE, &p);
    let (rows, c) = counted(
        &g,
        "MATCH (art:Basin) OPTIONAL MATCH (art)-[:GROWS_NEAR*1..1]->(mi:Cobble)<-[:HAS_INTEREST]-(:Lupin {userId: $u}) \
         RETURN art.cedarWhorl AS a, count(mi) AS n, sum(mi.weight) AS w ORDER BY a",
        &p,
    );
    assert_eq!(rows, want);
    assert_eq!(count(&c, CARRIED), 0, "{c:#?}");
}

/// A COMMIT BETWEEN TWO STATEMENTS is seen by the second: an interest the
/// profile takes up is reached through the article that mentions it.
#[test]
fn a_commit_between_two_statements_is_seen_by_the_second() {
    let g = estate();
    let p = user("u-1");
    let src = "MATCH (art:Basin {cedarWhorl: 0}) OPTIONAL MATCH (art)-[:GROWS_NEAR]->(mi:Cobble)<-[:HAS_INTEREST]-(:Lupin {userId: $u}) \
               RETURN count(mi) AS n, collect(mi.id) AS ids";
    let (before, _) = counted(&g, src, &p);
    // Article 0 mentions interest 0 ((0 * 7 + 0 * 13) % 500); u-1 holds (31 + 17j) % 500, never 0.
    counted(&g, "MATCH (pr:Lupin {userId: 'u-1'}), (mi:Cobble {id: 0}) MERGE (pr)-[:HAS_INTEREST]->(mi)", &p);
    let (after, _) = counted(&g, src, &p);
    let n = |rows: &Vec<Vec<Value>>| match &rows[0][0] {
        Value::Int(n) => *n,
        v => panic!("{v:?}"),
    };
    assert_eq!(n(&after), n(&before) + 1, "before {before:?}, after {after:?}");
}
