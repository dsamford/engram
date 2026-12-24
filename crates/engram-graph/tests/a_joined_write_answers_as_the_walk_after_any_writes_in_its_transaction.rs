//! A JOINED WRITE AND A JOINED READ ANSWER AS THE WALK AFTER ANY WRITES IN
//! THEIR TRANSACTION (ledger L-2519).
//!
//! A writing clause keeps one scan of its start's label, read from the
//! label's columns, in a transaction that has written wherever the writes
//! touched nothing the scan reads. A differential, seeded and deterministic:
//! each of 256 cases opens a transaction, makes a short random sequence of
//! writes (creates, sets and removes of properties, deletes, labels added
//! and removed, relationships made and deleted, DETACH DELETE) on `Far`,
//! `Mid` and `Aside`, among them writes that touch a `Far` only by a
//! relationship or by a property the join does not read, then runs the
//! joined write and the joined read and rolls back. The same case runs on a
//! graph with the columns on and one with them off
//! (`Graph::set_columnar_scans(false)`), which walks the label for every
//! row. The read's rows and the pairs the write tied, read back in the
//! transaction, are the same on both in every case. The cases keep the
//! scan past writes in some cases and decline it in others, and both are
//! asserted, so the differential covers both arms.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, QueryResult, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CASES: u64 = 256;

const KEPT: &str = "interp.materialising clause kept one scan of its start's label for its rows";
const KEPT_PAST_WRITES: &str =
    "interp.materialising clause kept one scan of its start's label past its transaction's writes: they touched none of what it reads";

const JOIN: &str = "MATCH (s:Src)-[:LINK]->(m:Mid) MATCH (f:Far) WHERE f.key = m.key AND f.state IN ['s1', 's2']";

fn counted(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")), c)
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    counted(g, src).0.rows
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Eighty `Far`s (ids 0 to 79), their keys `k0` to `k11` or none, their
/// states `s1` to `s3`; twelve `Aside`s (ids 100 to 111) carrying a key and
/// a state as a `Far` does, the even ones noted by a `Far`; six `Src`s (ids
/// 200 to 205), each linked to three of eighteen `Mid`s (ids 300 to 317),
/// whose keys are `k0` to `k14`.
fn graph(columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(0, 79) AS i CREATE (:Far {id: i, key: CASE WHEN i % 7 = 0 THEN null ELSE 'k' + toString(i % 12) END, \
         state: ['s1', 's2', 's3'][i % 3], note: 0})",
        "UNWIND range(100, 111) AS i CREATE (:Aside {id: i, key: 'k' + toString(i % 12), state: ['s1', 's2', 's3'][i % 3]})",
        "MATCH (a:Aside) WHERE a.id % 2 = 0 MATCH (f:Far {id: a.id - 100}) CREATE (f)-[:NOTE {w: 1}]->(a)",
        "UNWIND range(200, 205) AS i CREATE (:Src {id: i})",
        "UNWIND range(300, 317) AS i MATCH (s:Src {id: 200 + (i - 300) / 3}) CREATE (s)-[:LINK]->(:Mid {id: i, key: 'k' + toString(i % 15)})",
    ] {
        run(&g, q);
    }
    g.set_precision_locking(true);
    g.set_columnar_scans(columnar);
    g
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// One random write. `fresh` is an id no node holds.
fn write(rng: &mut Rng, fresh: u64) -> String {
    let far = rng.below(84);
    let aside = 100 + rng.below(12);
    let mid = 300 + rng.below(18);
    let src = 200 + rng.below(6);
    let key = rng.below(15);
    let state = ["s1", "s2", "s3"][rng.below(3) as usize];
    match rng.below(23) {
        0 => format!("CREATE (:Far {{id: {fresh}, key: 'k{key}', state: '{state}'}})"),
        1 => format!("MATCH (f:Far {{id: {far}}}) SET f.key = 'k{key}'"),
        2 => format!("MATCH (f:Far {{id: {far}}}) SET f.state = '{state}'"),
        3 => format!("MATCH (f:Far {{id: {far}}}) REMOVE f.key"),
        4 => format!("MATCH (f:Far {{id: {far}}}) DETACH DELETE f"),
        5 => format!("MATCH (f:Far {{id: {far}}}) REMOVE f:Far"),
        6 => format!("MATCH (a:Aside {{id: {aside}}}) SET a:Far"),
        // A Far touched by a relationship alone.
        7 => format!("MATCH (f:Far {{id: {far}}}), (a:Aside {{id: {aside}}}) CREATE (f)-[:NOTE {{w: 2}}]->(a)"),
        8 => format!("MATCH (:Far {{id: {far}}})-[n:NOTE]->() DELETE n"),
        9 => format!("MATCH (:Far)-[n:NOTE]->(:Aside {{id: {aside}}}) SET n.w = {key}"),
        // A Far's property the join does not read.
        10 => format!("MATCH (f:Far {{id: {far}}}) SET f.note = {key}"),
        11 => format!("MATCH (f:Far {{id: {far}}}) REMOVE f.note"),
        12 => format!("MATCH (m:Mid {{id: {mid}}}) SET m.key = 'k{key}'"),
        13 => format!("MATCH (s:Src {{id: {src}}}) CREATE (s)-[:LINK]->(:Mid {{id: {fresh}, key: 'k{key}'}})"),
        14 => format!("MATCH (:Src)-[l:LINK]->(:Mid {{id: {mid}}}) DELETE l"),
        15 => format!("MATCH (m:Mid {{id: {mid}}}) DETACH DELETE m"),
        16 => format!("CREATE (:Aside {{id: {fresh}, key: 'k{key}', state: '{state}'}})"),
        17 => format!("MATCH (a:Aside {{id: {aside}}}) SET a.key = 'k{key}', a.state = '{state}'"),
        18 => format!("MATCH (a:Aside {{id: {aside}}}) DETACH DELETE a"),
        // A Far's properties written through a whole map, and a key set to
        // null: the join's property changed by a write that names it in a
        // map, or drops it without naming it.
        19 => format!("MATCH (f:Far {{id: {far}}}) SET f = {{id: {far}, state: '{state}'}}"),
        20 => format!("MATCH (f:Far {{id: {far}}}) SET f += {{key: 'k{key}'}}"),
        21 => format!("MATCH (f:Far {{id: {far}}}) SET f.key = null"),
        _ =>format!("MATCH (f:Far {{id: {far}}}), (s:Src {{id: {src}}}) CREATE (s)-[:LINK]->(m:Mid {{id: {fresh}, key: f.key}})"),
    }
}

/// What one case answered on `g`: the read's rows, the pairs the write tied,
/// and what the write counted.
struct Answer {
    read: Vec<Vec<Value>>,
    tied: Vec<Vec<Value>>,
    counted: BTreeMap<String, u64>,
}

/// Run `writes`, the joined write and the joined read in one transaction on
/// `g`, and roll it back.
fn case(g: &Graph, writes: &[String]) -> Answer {
    g.begin_txn().expect("begin");
    for w in writes {
        run(g, w);
    }
    let (_, counted) = counted(g, &format!("{JOIN} MERGE (s)<-[t:TIED]-(f) SET t.mark = 1"));
    let read = run(g, &format!("{JOIN} RETURN s.id AS s, m.id AS m, f.id AS f ORDER BY s, m, f"));
    let tied = run(g, "MATCH (f)-[:TIED]->(s:Src) RETURN f.id AS f, s.id AS s ORDER BY f, s");
    g.rollback_txn();
    Answer { read, tied, counted }
}

#[test]
fn a_joined_write_and_read_answer_as_the_walk_after_any_writes() {
    let (subject, oracle) = (graph(true), graph(false));
    let mut rng = Rng(0x2519_d1f0_5eed_0001);
    let (mut kept_past_writes, mut declined_past_writes, mut tied_some) = (0u64, 0u64, 0u64);
    for n in 0..CASES {
        let writes: Vec<String> = (0..rng.below(5)).map(|j| write(&mut rng, 1000 + 10 * n + j)).collect();
        let got = case(&subject, &writes);
        let want = case(&oracle, &writes);
        assert_eq!(got.read, want.read, "case {n}, after {writes:#?}: the read answered apart");
        assert_eq!(got.tied, want.tied, "case {n}, after {writes:#?}: the write tied other pairs");
        assert_eq!(count(&want.counted, KEPT), 0, "case {n}: the premise, no scan with the columns off");
        // A write that matched nothing leaves the transaction unwritten, and
        // its scan kept as outside one: neither arm.
        if count(&got.counted, KEPT_PAST_WRITES) > 0 {
            kept_past_writes += 1;
        } else if count(&got.counted, KEPT) == 0 {
            declined_past_writes += 1;
        }
        if !got.tied.is_empty() {
            tied_some += 1;
        }
    }
    eprintln!("[differential] scans kept past writes {kept_past_writes}, declined {declined_past_writes}, tied some {tied_some}");
    assert!(kept_past_writes >= 16, "too few cases kept the scan past writes: {kept_past_writes}");
    assert!(declined_past_writes >= 16, "too few cases declined it: {declined_past_writes}");
    assert!(tied_some >= CASES / 2, "too few cases tied anything: {tied_some}");
}
