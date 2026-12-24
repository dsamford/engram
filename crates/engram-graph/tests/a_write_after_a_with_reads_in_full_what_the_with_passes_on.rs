//! A clause after a WITH that reads whatever it can name (a CALL, a FOREACH)
//! reads in full what the WITH passes on, and nothing the WITH dropped
//! (ledger L-2232). A MERGE was such a clause until it named what it reads
//! (ledger L-2337, a_merge_between_bound_nodes_reads_them_by_identity), and a
//! CREATE until it did (ledger L-2522): the projection below, and each CREATE
//! after a WITH, is checked by the values it writes.
//!
//! The demand walk answers such a clause with "everything", and that was
//! carried back through the WITH before it: every variable of the MATCH
//! before the WITH was bound whole, the ones no later clause can name among
//! them. An application's exposure projection is the shape: `MATCH
//! (a:Garnet)-[:WINTERS_IN]->(i:Sycamore) WHERE … WITH DISTINCT a
//! LIMIT n MATCH (a)-[:WINTERS_IN]->(img)-[:BURROWS_IN]->(p:Magpie)
//! -[af:RIPPLES_TO]->(c:Cowslip) WITH a, c, collect(DISTINCT p.id) …, max(CASE
//! af.severity …) … MERGE (a)-[v:OVERLOOKS]->(c) SET …` read every image
//! of its first MATCH, and every image, package and RIPPLES_TO relationship
//! of its second, in full.
//!
//! A demand that is too narrow reads null where a value is, so every
//! statement here is checked by the VALUES it wrote.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const HELD: &str = "interp.a later clause's demand of everything was held to what its WITH passes on";
const NODES_IN_FULL: &str = "graph.nodes materialised in full";
const RELS_IN_FULL: &str = "graph.rels materialised in full";

const ASSETS: i64 = 40;

fn ok(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (rows, trace) = engram_observe::with_trace(|| ok(g, src));
    (rows, trace.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn list(v: Vec<Value>) -> Value {
    Value::List(v.into())
}

/// Forty assets, each running one image that holds one package affected by
/// one of five CVEs: asset `k` runs image `k`, which holds package `p<k>`,
/// affected (`high` for an even `k`, `low` for an odd one, fixed in `1.<k>`)
/// by CVE `k % 5`. Every node carries 400 bytes nothing reads.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let q = parse_statement(
        "UNWIND range(1, 40) AS i MATCH (c:C {id: i % 5}) \
         CREATE (:A {k: i, org: 'org-' + toString(i % 3), blob: $blob})-[:RUNS]->(:I {d: i, scanned: 1, blob: $blob})\
         -[:HAS]->(:P {id: 'p' + toString(i), blob: $blob})\
         -[:AFF {sev: CASE i % 2 WHEN 0 THEN 'high' ELSE 'low' END, fixed: '1.' + toString(i), note: $blob}]->(c)",
    )
    .expect("parse");
    ok(&g, "UNWIND range(0, 4) AS j CREATE (:C {id: j, blob: 'c'})");
    run_query(&g, &q, BTreeMap::from([("blob".to_string(), Value::Str("x".repeat(400)))])).expect("the estate");
    g
}

/// The exposure projection, as an application writes it, over ten assets.
const PROJECTION: &str = "MATCH (a:A)-[:RUNS]->(i:I) \
     WHERE a.gone IS NULL AND i.scanned IS NOT NULL \
     WITH DISTINCT a LIMIT 10 \
     MATCH (a)-[:RUNS]->(img:I)-[:HAS]->(p:P)-[af:AFF]->(c:C) \
     WITH a, c, collect(DISTINCT p.id) AS via, collect(DISTINCT img.d) AS imgs, \
          max(CASE af.sev WHEN 'high' THEN 3 WHEN 'low' THEN 1 ELSE 0 END) AS rank, head(collect(af.fixed)) AS fixed \
     MERGE (a)-[v:VULN]->(c) \
     SET v.org = a.org, v.via = via, v.imgs = imgs, v.rank = rank, v.fixed = fixed \
     WITH a, count(v) AS written \
     SET a.edges = written \
     RETURN count(a) AS assets, sum(written) AS edges";

/// THE PROJECTION WRITES WHAT IT READ: every value of every edge, whichever
/// ten assets its LIMIT kept.
#[test]
fn the_projection_writes_every_value_it_read() {
    let g = estate();
    let (rows, c) = traced(&g, PROJECTION);
    assert_eq!(rows, [vec![Value::Int(10), Value::Int(10)]]);
    assert_eq!(count(&c, HELD), 0, "a MERGE names what it reads: no clause demands everything: {c:#?}");
    let written = ok(
        &g,
        "MATCH (a:A)-[v:VULN]->(c:C) RETURN a.k, c.id, v.org, v.via, v.imgs, v.rank, v.fixed, a.edges, a.org, size(a.blob) \
         ORDER BY a.k",
    );
    assert_eq!(written.len(), 10);
    for row in &written {
        let Value::Int(k) = row[0] else { panic!("no k: {row:?}") };
        let want = vec![
            Value::Int(k),
            Value::Int(k % 5),
            s(&format!("org-{}", k % 3)),
            list(vec![s(&format!("p{k}"))]),
            list(vec![Value::Int(k)]),
            Value::Int(if k % 2 == 0 { 3 } else { 1 }),
            s(&format!("1.{k}")),
            Value::Int(1),
            s(&format!("org-{}", k % 3)),
            Value::Int(400),
        ];
        assert_eq!(row, &want, "asset {k}");
    }
}

/// WHAT THE WITH DROPS IS NOT READ IN FULL: the images of the first MATCH,
/// and the images, packages and RIPPLES_TO relationships of the second, are
/// bound to what the clauses up to their WITH read of them. The write after
/// the WITH is a FOREACH, which the demand walk does not see through.
#[test]
fn what_a_with_drops_is_not_read_in_full_for_the_write_after_it() {
    let g = estate();
    let (rows, c) = traced(
        &g,
        "MATCH (a:A)-[:RUNS]->(i:I) \
         WHERE a.gone IS NULL AND i.scanned IS NOT NULL \
         WITH DISTINCT a LIMIT 10 \
         MATCH (a)-[:RUNS]->(img:I)-[:HAS]->(p:P)-[af:AFF]->(c:C) \
         WITH a, c, collect(DISTINCT p.id) AS via, max(CASE af.sev WHEN 'high' THEN 3 ELSE 1 END) AS rank \
         FOREACH (_ IN [1] | CREATE (a)-[:VULN {rank: rank, via: via[0]}]->(c)) \
         RETURN count(*) AS edges",
    );
    assert_eq!(rows, [vec![Value::Int(10)]]);
    assert!(count(&c, HELD) > 0, "{c:#?}");
    // In full: at most the forty assets the first WITH passes on, the ten
    // CVEs the second does, and what the FOREACH reads of the ten rows it
    // writes. Not the forty images of the first MATCH, nor the ten images
    // and ten packages of the second: 140 with them.
    let nodes = count(&c, NODES_IN_FULL);
    assert!(nodes <= (ASSETS as u64) + 10 + 30, "{nodes} nodes materialised in full: {c:#?}");
    // The ten RIPPLES_TO relationships are read for `sev` alone.
    assert!(count(&c, RELS_IN_FULL) <= 10, "{} relationships in full: {c:#?}", count(&c, RELS_IN_FULL));
    let written = ok(&g, "MATCH (a:A)-[v:VULN]->(c:C) RETURN a.k, c.id, v.rank, v.via ORDER BY a.k");
    assert_eq!(written.len(), 10);
    for row in &written {
        let Value::Int(k) = row[0] else { panic!("no k: {row:?}") };
        assert_eq!(
            row,
            &vec![Value::Int(k), Value::Int(k % 5), Value::Int(if k % 2 == 0 { 3 } else { 1 }), s(&format!("p{k}"))],
            "asset {k}"
        );
    }
}

/// The values a write after a WITH reads, for each way a WITH passes a
/// variable on or drops it.
#[test]
fn a_write_after_a_with_reads_every_value_of_what_the_with_passes_on() {
    let all = |g: &Graph, label: &str, ret: &str| ok(g, &format!("MATCH (o:{label}) RETURN {ret} ORDER BY o.k"));
    // Passed on bare beside a computed value: the asset whole, the image for
    // one property.
    let g = estate();
    ok(&g, "MATCH (a:A)-[:RUNS]->(i:I) WITH a, i.d AS d CREATE (:Out {k: a.k, org: a.org, blob: size(a.blob), d: d})");
    let rows = all(&g, "Out", "o.k, o.org, o.blob, o.d");
    assert_eq!(rows.len(), ASSETS as usize);
    for (n, row) in rows.iter().enumerate() {
        let k = n as i64 + 1;
        assert_eq!(row, &vec![Value::Int(k), s(&format!("org-{}", k % 3)), Value::Int(400), Value::Int(k)]);
    }
    // Under another name, and a second variable passed on whole.
    let g = estate();
    ok(
        &g,
        "MATCH (a:A)-[:RUNS]->(i:I) WITH a AS b, i CREATE (:Out {k: b.k, org: b.org, s: i.scanned, blob: size(i.blob)})",
    );
    for (n, row) in all(&g, "Out", "o.k, o.org, o.s, o.blob").iter().enumerate() {
        let k = n as i64 + 1;
        assert_eq!(row, &vec![Value::Int(k), s(&format!("org-{}", k % 3)), Value::Int(1), Value::Int(400)]);
    }
    // Gathered into a list a FOREACH walks.
    let g = estate();
    ok(
        &g,
        "MATCH (a:A)-[:RUNS]->(i:I) WITH a, collect(i) AS images \
         FOREACH (x IN images | CREATE (:Out {k: a.k, d: x.d, blob: size(x.blob)}))",
    );
    for (n, row) in all(&g, "Out", "o.k, o.d, o.blob").iter().enumerate() {
        let k = n as i64 + 1;
        assert_eq!(row, &vec![Value::Int(k), Value::Int(k), Value::Int(400)]);
    }
    // Dropped, and read by the WITH's own ORDER BY.
    let g = estate();
    ok(&g, "MATCH (a:A)-[:RUNS]->(i:I) WITH a ORDER BY i.d DESC LIMIT 3 CREATE (:Out {k: a.k, org: a.org})");
    assert_eq!(
        all(&g, "Out", "o.k, o.org"),
        [
            vec![Value::Int(38), s("org-2")],
            vec![Value::Int(39), s("org-0")],
            vec![Value::Int(40), s("org-1")],
        ]
    );
    // Through two WITHs: the second drops the image for one property.
    let g = estate();
    ok(&g, "MATCH (a:A)-[:RUNS]->(i:I) WITH a, i WITH a, i.d AS d CREATE (:Out {k: a.k, d: d, org: a.org})");
    for (n, row) in all(&g, "Out", "o.k, o.d, o.org").iter().enumerate() {
        let k = n as i64 + 1;
        assert_eq!(row, &vec![Value::Int(k), Value::Int(k), s(&format!("org-{}", k % 3))]);
    }
    // A CALL after the WITH, which the walk does not see through either.
    let g = estate();
    let rows = ok(
        &g,
        "MATCH (a:A)-[:RUNS]->(i:I) WITH a, i.d AS d CALL { WITH a RETURN a.org AS o, size(a.blob) AS b } \
         RETURN a.k, d, o, b ORDER BY a.k LIMIT 3",
    );
    assert_eq!(
        rows,
        [
            vec![Value::Int(1), Value::Int(1), s("org-1"), Value::Int(400)],
            vec![Value::Int(2), Value::Int(2), s("org-2"), Value::Int(400)],
            vec![Value::Int(3), Value::Int(3), s("org-0"), Value::Int(400)],
        ]
    );
    // A name the WITH dropped, bound again after it: the new binding's.
    let g = estate();
    ok(
        &g,
        "MATCH (a:A)-[:RUNS]->(i:I) WHERE a.k <= 3 WITH a MATCH (i:I {d: a.k + 10}) \
         CREATE (:Out {k: a.k, d: i.d, s: i.scanned, blob: size(i.blob)})",
    );
    assert_eq!(
        all(&g, "Out", "o.k, o.d, o.s, o.blob"),
        [
            vec![Value::Int(1), Value::Int(11), Value::Int(1), Value::Int(400)],
            vec![Value::Int(2), Value::Int(12), Value::Int(1), Value::Int(400)],
            vec![Value::Int(3), Value::Int(13), Value::Int(1), Value::Int(400)],
        ]
    );
    // WITH * passes everything on.
    let g = estate();
    ok(&g, "MATCH (a:A)-[:RUNS]->(i:I) WITH * CREATE (:Out {k: a.k, d: i.d, blob: size(i.blob) + size(a.blob)})");
    for (n, row) in all(&g, "Out", "o.k, o.d, o.blob").iter().enumerate() {
        let k = n as i64 + 1;
        assert_eq!(row, &vec![Value::Int(k), Value::Int(k), Value::Int(800)]);
    }
}
