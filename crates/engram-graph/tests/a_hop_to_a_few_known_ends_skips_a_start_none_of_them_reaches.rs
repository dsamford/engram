//! A hop to a few known ends skips a start none of them reaches (ledger
//! L-2313).
//!
//! An application's for-you story ranking asks of every interest a story's
//! articles mention `(mi:Cobble)<-[:HAS_INTEREST]-(:Lupin {userId:
//! $userId})`: the far end resolves to the user's one profile, and every
//! interest read its edges to it, though the user holds a few of thousands.
//! The near nodes the known ends reach by the hop turned round are read once
//! a statement, and a start not among them completes nowhere.
//!
//! Held here: the ranking's join, the hop written from the profile's side,
//! undirected, and with its relationship bound and read, each answers what
//! the same question asked through a list of the user's interests answers
//! (no known end set in it), and skips the starts it should; a commit between
//! two statements is seen by the second.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SKIPPED: &str = "interp.hop to a known end set skipped a start none of its ends reaches";
const READ: &str = "interp.hop to a known end set read the near nodes its ends reach";
/// Ledger L-2316: the ranking's forms carry the near set back to the hop
/// before, which skips the mention of an interest outside it before its frame.
const BEFORE_ITS_FRAME: &str = "interp.expansion skipped a peer outside the resolved end set before its frame";

fn counted(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, p.clone()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 500 interests; 400 articles with eight GROWS_NEAR each; three
/// profiles of thirty HAS_INTEREST each, `since` on each; an index on the
/// profile's `userId`.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    for q in [
        "UNWIND range(0, 499) AS k CREATE (:Cobble {id: k, weight: toFloat(k % 7)})",
        "MATCH (i:Cobble) WITH collect(i) AS ints UNWIND range(0, 399) AS a CREATE (art:Basin {cedarWhorl: a}) \
         WITH ints, art, a UNWIND range(0, 7) AS j WITH ints[(a * 7 + j * 13) % 500] AS mi, art CREATE (art)-[:GROWS_NEAR]->(mi)",
        "MATCH (i:Cobble) WITH collect(i) AS ints UNWIND range(1, 3) AS u CREATE (p:Lupin {userId: 'u-' + toString(u)}) \
         WITH ints, p, u UNWIND range(0, 29) AS j WITH ints[(u * 31 + j * 17) % 500] AS mi, p, j CREATE (p)-[:HAS_INTEREST {since: j}]->(mi)",
    ] {
        counted(&g, q, &none);
    }
    // A loaded server declares it (lupin_userid_idx): the profile's map is a
    // seek, and the hop's far end a known end set.
    let index = parse_any("CREATE INDEX lupin_userid FOR (u:Lupin) ON (u.userId)").expect("parse the index");
    run_stmt(&g, &index, BTreeMap::new()).expect("the index");
    g
}

fn user(u: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([("u".to_string(), Value::Str(u.to_string()))])
}

/// THE RANKING'S JOIN, and the hop spelled three other ways: each answers
/// what the list of the user's interests answers, the near set read once and
/// most starts skipped.
#[test]
fn the_hop_to_the_users_profile_answers_as_the_list_of_its_interests() {
    let g = estate();
    let p = user("u-2");
    let oracle = "MATCH (pr:Lupin {userId: $u})-[:HAS_INTEREST]->(m) WITH collect(id(m)) AS mine \
                  MATCH (art:Basin) OPTIONAL MATCH (art)-[:GROWS_NEAR]->(mi:Cobble) WHERE id(mi) IN mine \
                  RETURN art.cedarWhorl AS a, count(mi) AS n, sum(mi.weight) AS w ORDER BY a";
    let (want, _) = counted(&g, oracle, &p);
    assert!(want.iter().any(|r| r[1] != Value::Int(0)), "the premise: some article mentions the user's interests");
    for hop in [
        "(art)-[:GROWS_NEAR]->(mi:Cobble)<-[:HAS_INTEREST]-(:Lupin {userId: $u})",
        "(art)-[:GROWS_NEAR]->(mi:Cobble)-[:HAS_INTEREST]-(:Lupin {userId: $u})",
        "(art)-[:GROWS_NEAR]->(mi:Cobble)<-[r:HAS_INTEREST]-(:Lupin {userId: $u}) WHERE r.since >= 0",
    ] {
        let src = format!(
            "MATCH (art:Basin) OPTIONAL MATCH {hop} RETURN art.cedarWhorl AS a, count(mi) AS n, sum(mi.weight) AS w ORDER BY a"
        );
        let (rows, c) = counted(&g, &src, &p);
        assert_eq!(rows, want, "{src}");
        assert_eq!(count(&c, READ), 1, "{src}: {c:#?}");
        let skipped = count(&c, SKIPPED) + count(&c, BEFORE_ITS_FRAME);
        assert!(skipped >= 2_500, "{src}: {skipped} starts skipped of 3,200");
    }
    // From the interests: who holds each, counted.
    let src = "MATCH (mi:Cobble) OPTIONAL MATCH (mi)<-[:HAS_INTEREST]-(pr:Lupin {userId: $u}) RETURN mi.id AS i, count(pr) AS n ORDER BY i";
    let (rows, c) = counted(&g, src, &p);
    let (want, _) = counted(
        &g,
        "MATCH (pr:Lupin {userId: $u})-[:HAS_INTEREST]->(m) WITH collect(id(m)) AS mine \
         MATCH (mi:Cobble) RETURN mi.id AS i, CASE WHEN id(mi) IN mine THEN 1 ELSE 0 END AS n ORDER BY i",
        &p,
    );
    assert_eq!(rows, want);
    assert!(count(&c, SKIPPED) >= 400, "{c:#?}");
}

/// A COMMIT BETWEEN TWO STATEMENTS is seen by the second: an interest the
/// profile takes up is reached at once.
#[test]
fn a_commit_between_two_statements_is_seen_by_the_second() {
    let g = estate();
    let p = user("u-1");
    let src = "MATCH (mi:Cobble {id: 499}) OPTIONAL MATCH (mi)<-[:HAS_INTEREST]-(pr:Lupin {userId: $u}) RETURN count(pr) AS n";
    let held = |g: &Graph| counted(g, src, &p).0;
    let before = held(&g);
    counted(&g, "MATCH (pr:Lupin {userId: 'u-1'}), (mi:Cobble {id: 499}) MERGE (pr)-[:HAS_INTEREST {since: 99}]->(mi)", &p);
    let after = held(&g);
    assert_eq!(before, [vec![Value::Int(0)]], "the premise: u-1 did not hold interest 499");
    assert_eq!(after, [vec![Value::Int(1)]]);
}
