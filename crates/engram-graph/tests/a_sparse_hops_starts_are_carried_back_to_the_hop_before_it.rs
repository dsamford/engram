//! A hop over a sparse type carries the nodes it leaves from back to the hop
//! before it (ledger L-2319).
//!
//! An application's exposure projector walks `(img)-[:BURROWS_IN]->(p:Magpie)
//! -[af:RIPPLES_TO]->(c:Cowslip)`: an image contains about 1,190 packages and the
//! graph holds 895 RIPPLES_TO, so nearly every package was framed and bound to
//! find none. The nodes a sparse type leaves from are the only ends the hop
//! before it can complete at.
//!
//! Held here: the projector's walk and a hop over an incoming sparse type each
//! answer what the same walk with the sparse hop written as a variable-length
//! one answers (never carried), carried once with most packages skipped before
//! their frame; a dense type is not carried; in a transaction the answers hold;
//! a commit between two statements is seen by the second.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CARRIED: &str = "interp.hop's ends carried back from the nodes a sparse type leaves from";
const BEFORE_ITS_FRAME: &str = "interp.expansion skipped a peer outside the resolved end set before its frame";

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 60 images of 400 packages each (24,000 CONTAINS, a dense type) over 2,000
/// packages; 30 packages RIPPLES_TO a CVE; 12 Fix nodes FIXES a package (an
/// incoming sparse type from the package's side).
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(0, 59) AS i CREATE (:Img {n: i})",
        "UNWIND range(0, 1999) AS k CREATE (:Magpie {id: k})",
        "UNWIND range(0, 99) AS c CREATE (:Cowslip {id: c})",
        "MATCH (p:Magpie) WITH collect(p) AS pkgs MATCH (i:Img) UNWIND range(0, 399) AS j WITH pkgs[(i.n * 37 + j * 5) % 2000] AS p, i CREATE (i)-[:BURROWS_IN]->(p)",
        "MATCH (c:Cowslip) WITH collect(c) AS cves UNWIND range(0, 29) AS q MATCH (p:Magpie {id: q * 66}) WITH p, q, cves[q % 100] AS cv CREATE (p)-[:RIPPLES_TO {severity: q % 4}]->(cv)",
        "UNWIND range(0, 11) AS f MATCH (p:Magpie {id: f * 155}) CREATE (:Fix {f: f})-[:FIXES]->(p)",
    ] {
        counted(&g, q);
    }
    g
}

/// The answer as rows of (image, package, other end), sorted.
fn rows(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    counted(g, src)
}

/// THE PROJECTOR'S WALK, and a hop over an incoming sparse type: the answer
/// with the sparse hop written variable-length, carried once, most packages
/// skipped before their frame; and the dense type is not carried.
#[test]
fn a_sparse_hop_carries_its_starts_back() {
    let g = estate();
    for (src, oracle) in [
        (
            "MATCH (i:Img)-[:BURROWS_IN]->(p:Magpie)-[af:RIPPLES_TO]->(c:Cowslip) RETURN i.n AS i, p.id AS p, c.id AS c, af.severity AS s ORDER BY i, p, c",
            "MATCH (i:Img)-[:BURROWS_IN]->(p:Magpie)-[afs:RIPPLES_TO*1..1]->(c:Cowslip) RETURN i.n AS i, p.id AS p, c.id AS c, afs[0].severity AS s ORDER BY i, p, c",
        ),
        (
            "MATCH (i:Img)-[:BURROWS_IN]->(p:Magpie)<-[:FIXES]-(f:Fix) RETURN i.n AS i, p.id AS p, f.f AS f ORDER BY i, p, f",
            "MATCH (i:Img)-[:BURROWS_IN]->(p:Magpie)<-[:FIXES*1..1]-(f:Fix) RETURN i.n AS i, p.id AS p, f.f AS f ORDER BY i, p, f",
        ),
    ] {
        let (want, oc) = rows(&g, oracle);
        let (got, c) = rows(&g, src);
        assert!(!want.is_empty(), "the premise: {oracle} finds rows");
        assert_eq!(got, want, "{src}");
        assert_eq!(count(&c, CARRIED), 1, "{src}: {c:#?}");
        assert!(count(&c, BEFORE_ITS_FRAME) >= 20_000, "{src}: {} skipped before their frame", count(&c, BEFORE_ITS_FRAME));
        assert_eq!(count(&oc, CARRIED), 0, "{oracle}");
    }
    // CONTAINS holds 24,000: a hop over it carries nothing back.
    let (_, c) = rows(&g, "MATCH (f:Fix)-[:FIXES]->(p:Magpie)<-[:BURROWS_IN]-(i:Img) RETURN count(*) AS n");
    assert_eq!(count(&c, CARRIED), 0, "{c:#?}");
}

/// IN A TRANSACTION the walk answers the same before a write; and a COMMIT
/// that affects a package between two statements is seen by the second.
#[test]
fn a_transaction_and_a_commit_are_answered_as_the_store_stands() {
    let g = estate();
    let src = "MATCH (i:Img)-[:BURROWS_IN]->(p:Magpie)-[:RIPPLES_TO]->(c:Cowslip) RETURN count(*) AS n, count(DISTINCT p) AS ps";
    let oracle = "MATCH (i:Img)-[:BURROWS_IN]->(p:Magpie)-[:RIPPLES_TO*1..1]->(c:Cowslip) RETURN count(*) AS n, count(DISTINCT p) AS ps";
    let (before, _) = rows(&g, src);
    assert_eq!(before, rows(&g, oracle).0);
    g.begin_txn().expect("begin");
    let (inside, _) = rows(&g, src);
    assert_eq!(inside, before, "in a transaction that has not written");
    counted(&g, "MATCH (i:Img)-[:BURROWS_IN]->(p:Magpie)-[:RIPPLES_TO]->(c:Cowslip) WITH i, count(*) AS n SET i.affected = n");
    g.commit_txn().expect("commit");
    // A package every image contains? Take one image's first package and affect it.
    counted(&g, "MATCH (:Img {n: 0})-[:BURROWS_IN]->(p:Magpie) WITH p ORDER BY p.id LIMIT 1 MATCH (c:Cowslip {id: 99}) CREATE (p)-[:RIPPLES_TO {severity: 9}]->(c)");
    let (after, _) = rows(&g, src);
    assert_eq!(after, rows(&g, oracle).0, "the commit's RIPPLES_TO is seen");
    assert_ne!(after, before, "the premise: the new RIPPLES_TO changes the answer");
}
