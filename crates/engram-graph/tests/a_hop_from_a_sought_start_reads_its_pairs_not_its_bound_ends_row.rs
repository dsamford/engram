//! A writing statement's hop whose one end its row binds, and whose other a
//! seek names, is driven from the named nodes where they are fewer than the
//! bound node's relationships on the hop's side (ledger L-2635).
//!
//! `MATCH (f:F) WHERE f.k IS NOT NULL AND f.s IN ['x', 'y'] MATCH (c:C {key:
//! f.k}) MATCH (a:A)-[:V]->(c) WHERE a.id IN $ids AND a.gone IS NULL MERGE
//! (a)<-[h:H {p: ..}]-(f) SET …` ran each MATCH through the per-row matcher,
//! which every writing statement takes. Its third MATCH has `c` bound, so the
//! matcher turned the path to `c` and walked all of `c`'s incoming `V` for
//! each of its 426 rows, reading every node it reached: 20.4 million
//! relationships, 324 s, where Neo4j took 9. The other orientation, a bound
//! start and an end its map names, `(b)-[:V]->(x:X {id: …})` 80 to 100 times
//! in subqueries, walked each `b`'s 2,700 relationships for one node: 5.4 s
//! against 0.19. Now the named nodes drive the hop: each one's relationships
//! to the bound node are read from the end with fewer, and only a node with
//! one there is read.
//!
//! Held here, at reduced sizes:
//! - the counts on each road, beside each other: the records the MATCHes
//!   read, the pairs probed, and what the MERGEs read; the answers and the
//!   relationships made the same;
//! - the subqueries' arm, a bound node of 2,700 relationships and one end
//!   its map or its WHERE names, ninety hops a statement, each way round, the
//!   values from an UNWIND row or from the statement's parameters;
//! - the line, by numbers: a bound node of at most 256 relationships keeps
//!   the walk with nothing asked; a seek naming as many nodes as it holds
//!   keeps it with nothing registered; one naming one fewer is taken;
//! - a pair is read from the end with fewer of the type on its side;
//! - with precision locking on, each way the answer could change before the
//!   commit refuses it, on both roads and both orientations, and on both
//!   sides of the transaction's cap on pairs, past which a row is recorded
//!   wide, as the walk records it; a key changed away and back around the
//!   read;
//! - the records each road leaves its commit, and a row past the cap held
//!   whole by the wide record, none in part by its pairs;
//! - a random differential: the same multiset of rows on both roads, with
//!   parallel relationships, duplicate ids, nulls and duplicates in the list,
//!   a loop on a bound node of many relationships, each direction and none,
//!   both orientations, and the transaction's own writes; ids as floats,
//!   strings and NaN; a label gained or lost in the transaction; two types;
//!   a uniqueness constraint in place of an index; a table on one side only;
//! - one relationship never matched by two hops of a clause, named or not,
//!   with parallel relationships whose pairs do come out.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Dir, Graph, GraphError, GraphTxn, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const TURNED: &str = "interp.path driven from its bound end";
const SOUGHT: &str = "interp.a hop was driven from the node its seek names: fewer than the bound node's relationships";
const FROM_BOUND_START: &str = "interp.a hop from a bound start was driven from the end its map or WHERE seeks";
const KEPT: &str = "interp.a hop kept to its bound node: the seek names no fewer nodes than it holds relationships";
const PROBED: &str = "interp.a sought node's pairs with the bound node probed";
const FOUND: &str = "interp.a sought node's relationships to the bound node found";
const FROM_THE_BOUND: &str = "interp.a sought node's pair was read from the bound node: the sought node's side holds more";
/// Every record read, whole or projected.
const GETS: &str = "store.gets";
const MERGE_SMALLER: &str = "interp.merge between bound nodes probed from the smaller end";
const BY_SEARCH: &str = "graph.edge entries by binary search";
const PAIR_ROWS: &str = "graph.edge probe read the pair's rows";
const FULL: &str = "graph.nodes materialised in full";
const PROJECTED: &str = "graph.projected node materialisations";
const WIDE: &str = "interp.a sought node's row was recorded wide: its pairs passed the transaction's cap";
const WHOLE_AT_COMMIT: &str = "graph.a commit checked hop ranges read whole or to one end";
const NARROWED_AT_COMMIT: &str = "graph.a commit checked hop ranges narrowed to their ends' patterns";

/// The write, its shape as it ran.
const WRITE: &str = "MATCH (f:F) WHERE f.k IS NOT NULL AND f.s IN ['x', 'y'] \
     MATCH (c:C {key: f.k}) \
     MATCH (a:A)-[:V]->(c) WHERE a.id IN $ids AND a.gone IS NULL \
     MERGE (a)<-[h:H {p: f.i}]-(f) SET h.n = 1, h.m = 2 \
     RETURN f.i AS f, c.key AS c, a.id AS a";

/// Its MATCHes alone, in a statement that writes, so the per-row matcher
/// runs them as it runs the write's: what the MERGEs read is the difference.
const MATCHES: &str = "MATCH (f:F) WHERE f.k IS NOT NULL AND f.s IN ['x', 'y'] \
     MATCH (c:C {key: f.k}) \
     MATCH (a:A)-[:V]->(c) WHERE a.id IN $ids AND a.gone IS NULL \
     SET f.seen = true \
     RETURN f.i AS f, c.key AS c, a.id AS a";

/// The relationships the write made.
const MADE: &str = "MATCH (f:F)-[h:H]->(a:A) RETURN f.i AS f, a.id AS a, h.p AS p, h.n AS n ORDER BY f, a";

/// One statement outside any transaction: its rows and its counters. What
/// makes an estate, reads one, and another's write, committed at once.
fn run(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &stmt, params));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

/// One writing statement in a transaction of its own, run as an autocommit
/// statement and committed, as the server runs one: its rows and what the
/// statement counted. The road is a writing transaction's.
fn write(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (rows, c, _) = write_counted(g, src, params);
    (rows, c)
}

/// What one statement and its commit counted.
type Written = (Vec<Vec<Value>>, BTreeMap<String, u64>, BTreeMap<String, u64>);

/// [`write`], with what its commit counted: the records it checked.
fn write_counted(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Written {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let ((txn, r), c) =
        engram_observe::with_counters(|| g.with_autocommit_txn(g.open_txn(), || run_stmt(g, &stmt, params)));
    let rows = r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows;
    let (done, at_commit) = engram_observe::with_counters(|| g.commit_owned(txn));
    done.unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
    (rows, c, at_commit)
}

fn list(values: &[Value]) -> Value {
    Value::List(values.to_vec().into())
}

fn ids(values: &[Value]) -> BTreeMap<String, Value> {
    BTreeMap::from([("ids".to_string(), list(values))])
}

fn ints(range: impl Iterator<Item = i64>) -> Vec<Value> {
    range.map(Value::Int).collect()
}

/// The nodes a statement read, whole or projected. The records an index's
/// build reads on the statement's first seek are not among them, as they are
/// among the store's gets.
fn node_reads(c: &BTreeMap<String, u64>) -> u64 {
    count(c, FULL) + count(c, PROJECTED)
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Rows as a multiset: no order was promised, and the roads differ in it.
fn sorted(rows: Vec<Vec<Value>>) -> Vec<String> {
    let mut out: Vec<String> = rows.into_iter().map(|r| format!("{r:?}")).collect();
    out.sort();
    out
}

fn the_id(g: &Graph, src: &str) -> u64 {
    let (rows, _) = run(g, src, BTreeMap::new());
    match rows.first().and_then(|r| r.first()) {
        Some(Value::Int(id)) => *id as u64,
        other => panic!("{src}: {other:?}"),
    }
}

/// The hub's row of `estate(hub, named, _, wide)`.
fn hub_row(hub: usize, named: i64, wide: bool) -> usize {
    hub + (0..named).filter(|i| i % 3 == 0).count() + usize::from(wide)
}

/// The estate: one `C {key: 'hub'}` with `hub` incoming `V` from as many
/// `A`s (ids 100,000 on), twenty-nine `C {key: 'c<j>'}` with a few each,
/// and `named` `A`s (ids 0 on), every seventh `gone`: each third to the hub,
/// the rest to `c<id % 29>`. With `wide`, `A {id: 60}` with 2,000 `V` to a
/// `Sink` and one to the hub. Ten thousand `A`s more with no relationship
/// (ids 500,000 on), so the label is large enough to be sought. `F`s:
/// `to_hub` with `k: 'hub'`, one for each other `C`, one with `s: 'z'` and
/// one with no `k`. `A.id` and `C.key` declared; the `V` tables built, so the
/// ends' rows are known.
fn estate(hub: usize, named: i64, to_hub: i64, wide: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    for q in ["CREATE INDEX a_id FOR (a:A) ON (a.id)", "CREATE INDEX c_key FOR (c:C) ON (c.key)"] {
        run(&g, q, none.clone());
    }
    let c_of = |key: String| BTreeMap::from([("key".to_string(), Value::Str(key))]);
    let hub_id = g.create_node(&["C".to_string()], &c_of("hub".into())).expect("the hub");
    let mut others = Vec::new();
    for j in 0..29 {
        others.push(g.create_node(&["C".to_string()], &c_of(format!("c{j}"))).expect("a C"));
    }
    let a_label = ["A".to_string()];
    let a_of = |id: i64| BTreeMap::from([("id".to_string(), Value::Int(id))]);
    for i in 0..hub {
        let a = g.create_node(&a_label, &a_of(100_000 + i as i64)).expect("an A to the hub");
        g.create_rel(a, "V", hub_id, &none).expect("V");
    }
    for i in 0..named {
        let mut m = a_of(i);
        if i % 7 == 0 {
            m.insert("gone".to_string(), Value::Bool(true));
        }
        let a = g.create_node(&a_label, &m).expect("a named A");
        let to = if i % 3 == 0 { hub_id } else { others[(i % 29) as usize] };
        g.create_rel(a, "V", to, &none).expect("V");
        for (j, other) in others.iter().enumerate().take(5) {
            if (i as usize + j).is_multiple_of(29) {
                g.create_rel(a, "V", *other, &none).expect("V");
            }
        }
    }
    if wide {
        let w = g.create_node(&a_label, &a_of(60)).expect("the wide A");
        let sink = g.create_node(&["Sink".to_string()], &none).expect("a sink");
        for _ in 0..2_000 {
            g.create_rel(w, "V", sink, &none).expect("V");
        }
        g.create_rel(w, "V", hub_id, &none).expect("V");
    }
    for i in 0..10_000 {
        g.create_node(&a_label, &a_of(500_000 + i)).expect("a spare A");
    }
    let f_of = |i: i64, k: Option<String>, s: &str| {
        let mut m = BTreeMap::from([("i".to_string(), Value::Int(i)), ("s".to_string(), Value::Str(s.into()))]);
        if let Some(k) = k {
            m.insert("k".to_string(), Value::Str(k));
        }
        m
    };
    let f_label = ["F".to_string()];
    for i in 0..to_hub {
        g.create_node(&f_label, &f_of(i, Some("hub".into()), if i % 2 == 0 { "x" } else { "y" })).expect("an F");
    }
    for j in 0..29 {
        g.create_node(&f_label, &f_of(1_000 + j, Some(format!("c{j}")), "x")).expect("an F");
    }
    g.create_node(&f_label, &f_of(2_000, Some("hub".into()), "z")).expect("an F refused by s");
    g.create_node(&f_label, &f_of(2_001, None, "x")).expect("an F with no k");
    // The first probe admits a table, and one read of a side builds it.
    g.set_degree_table_after(0);
    let t = g.type_tokens_peek(&["V".to_string()]);
    assert_eq!(g.adjacent_slim(hub_id, Dir::In, &t).len(), hub_row(hub, named, wide), "the hub's row");
    let _ = g.adjacent_slim(others[0], Dir::Out, &t);
    g
}

/// THE COUNTS, BESIDE EACH OTHER. Five rows name the hub of 20,000 and
/// twenty-nine name ends of a few; the list names fifty. Walked, each row
/// naming the hub reads its 20,000 relationships' nodes; sought, it probes
/// fifty pairs and reads the nodes with a relationship there. What the
/// MERGEs read is the write's records less its MATCHes'. The answers and the
/// relationships made are the same.
#[test]
fn the_counts_on_each_road_beside_each_other() {
    let names = ids(&ints(0..50));
    let mut seen = Vec::new();
    let mut reads = Vec::new();
    for on in [false, true] {
        let read = |src: &str| {
            let g = estate(20_000, 50, 5, false);
            g.set_columnar_scans(false);
            g.set_precision_locking(true);
            g.set_bound_end_seek(on);
            let (rows, c, at_commit) = write_counted(&g, src, names.clone());
            (g, rows, c, at_commit)
        };
        let (_, hop_rows, hop, _) = read(MATCHES);
        let (g, rows, c, at_commit) = read(WRITE);
        let (made, _) = run(&g, MADE, BTreeMap::new());
        println!(
            "bound_end_seek {on}: rows {}; the MATCHes: walked {}, sought {}, pairs probed {}, relationships found {}, \
             records read {}; the MERGEs: {} of them, records read {} (the write's {} less the MATCHes'), probed from \
             the smaller end {}, by binary search {}, by the pair's rows {}; relationships made {}; at the commit, \
             ranges read whole or to one end {}, ranges narrowed to their ends' patterns {}",
            rows.len(),
            count(&hop, TURNED),
            count(&hop, SOUGHT),
            count(&hop, PROBED),
            count(&hop, FOUND),
            count(&hop, GETS),
            rows.len(),
            count(&c, GETS).saturating_sub(count(&hop, GETS)),
            count(&c, GETS),
            count(&c, MERGE_SMALLER),
            count(&c, BY_SEARCH),
            count(&c, PAIR_ROWS),
            made.len(),
            count(&at_commit, WHOLE_AT_COMMIT),
            count(&at_commit, NARROWED_AT_COMMIT)
        );
        assert_eq!(sorted(hop_rows), sorted(rows.clone()), "bound_end_seek {on}: the MATCHes' rows are the write's");
        if on {
            assert_eq!(count(&hop, SOUGHT), 5, "each row naming the hub sought its start: {hop:#?}");
            assert_eq!(count(&hop, PROBED), 5 * 50, "fifty pairs a row naming the hub: {hop:#?}");
            assert_eq!(count(&hop, FOUND), 5 * 17, "seventeen named nodes have a V to the hub: {hop:#?}");
        } else {
            assert_eq!(count(&hop, SOUGHT), 0, "bound_end_seek off sought its start: {hop:#?}");
        }
        reads.push(node_reads(&hop));
        seen.push((sorted(rows), made));
    }
    // THE NODES READ, BY THE PLAN. Both roads read the same nodes but for
    // the five rows naming the hub: the F walk, the C seeks, the 29 small
    // rows' walks and the SET's reads are the same. Each of those five rows
    // reads, walked, the node at the far end of each of the hub's 20,017 V
    // (20,000 unnamed `A`s and the 17 named ones with a V to it, every third
    // id of 0 to 49), and, sought, those 17 alone: 20,000 a row fewer. The
    // store's gets are not compared: the sought road's first seek builds
    // `A.id`'s index, reading every `A`'s record once.
    assert_eq!(
        reads[0].saturating_sub(reads[1]),
        5 * 20_000,
        "nodes read: walked {}, sought {}",
        reads[0],
        reads[1]
    );
    assert!(!seen[0].0.is_empty(), "the write matched nothing");
    assert_eq!(seen[0].0, seen[1].0, "the rows of the two roads");
    assert_eq!(seen[0].1, seen[1].1, "the relationships the two roads made");
}

/// THE LINE, BY NUMBERS. A hub of 217 relationships keeps the walk and asks
/// nothing. A hub of 500: a list naming 500 nodes keeps it, counted, with
/// nothing registered; one naming 499 is sought.
#[test]
fn the_walk_is_kept_by_the_numbers_and_left_by_them() {
    let g = estate(200, 50, 1, false);
    assert_eq!(hub_row(200, 50, false), 217);
    let (_, c) = write(&g, WRITE, ids(&ints(0..50)));
    assert_eq!((count(&c, SOUGHT), count(&c, KEPT)), (0, 0), "a hub of 217 asked its start's seek: {c:#?}");
    assert!(count(&c, TURNED) >= 1, "{c:#?}");
    let g = estate(300, 600, 1, false);
    assert_eq!(hub_row(300, 600, false), 500);
    let (_, c) = write(&g, WRITE, ids(&ints(0..500)));
    assert_eq!((count(&c, SOUGHT), count(&c, KEPT)), (0, 1), "500 named beside a hub of 500: {c:#?}");
    let (_, c) = write(&g, WRITE, ids(&ints(0..499)));
    assert_eq!((count(&c, SOUGHT), count(&c, KEPT)), (1, 0), "499 named beside a hub of 500: {c:#?}");
}

/// A PAIR IS READ FROM THE END WITH FEWER. `A {id: 60}` holds 2,001 `V`
/// on its side, the hub 318 on its own: its pair is read from the hub; the
/// other named nodes', each with a few, from their own side.
#[test]
fn a_pair_is_read_from_the_end_with_fewer() {
    let g = estate(300, 50, 1, true);
    assert_eq!(hub_row(300, 50, true), 318);
    let (rows, c) = write(&g, WRITE, ids(&ints(0..61)));
    assert_eq!(count(&c, SOUGHT), 1, "{c:#?}");
    assert_eq!(count(&c, FROM_THE_BOUND), 1, "the wide node's pair was not read from the hub: {c:#?}");
    assert!(rows.iter().any(|r| r.get(2) == Some(&Value::Int(60))), "the wide node's row: {rows:?}");
}

/// The subqueries' estate: `B {id: 1}` with a `V` to each of 2,700 `X`s
/// (ids 0 to 2,699) and a `W` from each; `B {id: 2}` with a `V` to 200 of
/// them. `B.id` declared, and `X.id` declared or, `constrained`, unique by a
/// constraint instead, whose markers the seek reads; the tables of both
/// types built.
fn subqueries_estate(constrained: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let x_key = if constrained {
        "CREATE CONSTRAINT x_id FOR (x:X) REQUIRE x.id IS UNIQUE"
    } else {
        "CREATE INDEX x_id FOR (x:X) ON (x.id)"
    };
    for q in [x_key, "CREATE INDEX b_id FOR (b:B) ON (b.id)"] {
        run(&g, q, none.clone());
    }
    let id_of = |id: i64| BTreeMap::from([("id".to_string(), Value::Int(id))]);
    let b1 = g.create_node(&["B".to_string()], &id_of(1)).expect("b 1");
    let b2 = g.create_node(&["B".to_string()], &id_of(2)).expect("b 2");
    for i in 0..2_700 {
        let x = g.create_node(&["X".to_string()], &id_of(i)).expect("an X");
        g.create_rel(b1, "V", x, &none).expect("V");
        g.create_rel(x, "W", b1, &none).expect("W");
        if i < 200 {
            g.create_rel(b2, "V", x, &none).expect("V");
        }
    }
    g.set_degree_table_after(0);
    for ty in ["V", "W"] {
        let t = g.type_tokens_peek(&[ty.to_string()]);
        let _ = g.adjacent_slim(b1, Dir::Out, &t);
        let _ = g.adjacent_slim(b1, Dir::In, &t);
    }
    g
}

/// Eighty-nine ids among the 2,700, and one no `X` holds.
fn ninety() -> Vec<Value> {
    let mut out = ints((0..89).map(|i| i * 29 + 3));
    out.push(Value::Int(9_999));
    out
}

/// The subqueries' shapes: from an UNWIND row by a map, each way round; by
/// the WHERE, each way round; and ninety subqueries whose maps read the
/// statement's parameters.
/// A subqueries' shape: the statement, its parameters, and how many times it
/// reads each written end again after its SET: once where what follows reads
/// more of it than its identity (`RETURN x.id`), never where it only counts
/// it (`RETURN count(x)`) (`read_what_was_written`).
type SubqueryShape = (String, BTreeMap<String, Value>, u64);

fn subquery_shapes() -> Vec<SubqueryShape> {
    let by_row = |b: i64| BTreeMap::from([("b".to_string(), Value::Int(b)), ("xs".to_string(), list(&ninety()))]);
    let unwound = |hop: &str| {
        format!(
            "MATCH (b:B {{id: $b}}) UNWIND $xs AS xid \
             CALL {{ WITH b, xid MATCH {hop} SET x.seen = coalesce(x.seen, 0) + 1 RETURN x.id AS got }} \
             RETURN got"
        )
    };
    let mut out = Vec::new();
    for b in [1, 2] {
        out.push((unwound("(b)-[:V]->(x:X {id: xid})"), by_row(b), 1));
        out.push((unwound("(b)<-[:W]-(x:X {id: xid})"), by_row(b), 1));
        out.push((unwound("(b)-[:V]->(x:X) WHERE x.id = xid"), by_row(b), 1));
        out.push((unwound("(b)<-[:W]-(x:X) WHERE x.id = xid"), by_row(b), 1));
    }
    let mut params = BTreeMap::from([("b".to_string(), Value::Int(1))]);
    let mut src = String::from("MATCH (b:B {id: $b}) ");
    let mut cols = Vec::new();
    for (i, x) in ninety().into_iter().enumerate() {
        params.insert(format!("x{i}"), x);
        src.push_str(&format!(
            "CALL {{ WITH b MATCH (b)-[:V]->(x:X {{id: $x{i}}}) SET x.seen = coalesce(x.seen, 0) + 1 RETURN count(x) AS n{i} }} "
        ));
        cols.push(format!("n{i}"));
    }
    src.push_str(&format!("RETURN {}", cols.join(", ")));
    out.push((src, params, 0));
    out
}

/// THE SUBQUERIES' ARM. Ninety hops a statement from `B {id: 1}`, of 2,700
/// relationships, each to an end its map or its WHERE names, are each
/// driven from that end: eighty-nine pairs probed and one seek that named
/// nothing, the same rows and the same writes as the walk's. From
/// `B {id: 2}`, of 200, nothing is asked. The same with `X.id` unique by a
/// constraint and no index: the seek reads the constraint's markers, which
/// answer no owner, not no answer, for the id no `X` holds.
#[test]
fn ninety_hops_in_subqueries_each_seek_their_end() {
    let written = "MATCH (x:X) WHERE x.seen IS NOT NULL RETURN x.id AS x, x.seen AS n ORDER BY x";
    for constrained in [false, true] {
    for (src, params, again) in subquery_shapes() {
        let from_the_hub = params.get("b") == Some(&Value::Int(1));
        let mut seen = Vec::new();
        for on in [false, true] {
            let g = subqueries_estate(constrained);
            g.set_columnar_scans(false);
            g.set_bound_end_seek(on);
            let (rows, c) = write(&g, &src, params.clone());
            let (state, _) = run(&g, written, BTreeMap::new());
            println!(
                "bound_end_seek {on}, from B {}: rows {}, sought {}, from a bound start {}, pairs probed {}, \
                 records read {}: {}",
                if from_the_hub { 1 } else { 2 },
                rows.len(),
                count(&c, SOUGHT),
                count(&c, FROM_BOUND_START),
                count(&c, PROBED),
                count(&c, GETS),
                &src[..src.len().min(140)]
            );
            // THE NODES READ, BY THE PLAN, per shape: `b` once, by its
            // statement's first MATCH; each of the 89 ends an id names, read
            // once by the hop, a projected read; under the constraint, read
            // before that by the markers' seek, which reads the owner it
            // names; and read again after the SET `again` times, once where
            // the shape returns `x.id`, never where it returns `count(x)`. The
            // id no `X` holds reads nothing: its seek names no node. The
            // store's gets are not compared: the first seek builds `X.id`'s
            // index, reading 2,700 records.
            let markers = if constrained { 89 } else { 0 };
            let want = 1 + 89 + markers + 89 * again;
            if on && from_the_hub && constrained {
                assert_eq!(count(&c, SOUGHT), 90, "{src}: each hop sought its end by the markers: {c:#?}");
                assert_eq!(count(&c, PROBED), 89, "{src}: one pair a named end that is there: {c:#?}");
                assert_eq!(node_reads(&c), want, "{src}: the nodes read: {c:#?}");
            } else if on && from_the_hub {
                assert_eq!(count(&c, SOUGHT), 90, "{src}: each hop sought its end: {c:#?}");
                assert_eq!(count(&c, FROM_BOUND_START), 90, "{src}: {c:#?}");
                assert_eq!(count(&c, PROBED), 89, "{src}: one pair a named end that is there: {c:#?}");
                assert_eq!(node_reads(&c), want, "{src}: the nodes read: {c:#?}");
            } else {
                assert_eq!((count(&c, SOUGHT), count(&c, KEPT)), (0, 0), "{src}: {c:#?}");
            }
            if from_the_hub {
                assert_eq!(state.len(), 89, "{src}: bound_end_seek {on}: the ends written");
            }
            seen.push((sorted(rows), state));
        }
        assert_eq!(seen[0], seen[1], "{src}: the rows and the writes of the two roads, constrained {constrained}");
    }
    }
}

/// Another's write, committed at once.
fn another_writes(g: &Graph, src: &str) {
    let _ = run(g, src, BTreeMap::new());
}

/// `src` in a transaction of its own, run as an autocommit statement, then
/// `writer` committed beside it, then its commit: whether it was refused,
/// and what `src` counted.
fn beside(g: &Graph, src: &str, params: BTreeMap<String, Value>, writer: &str) -> (bool, BTreeMap<String, u64>) {
    let stmt = parse_any(src).expect("parse");
    let txn: GraphTxn = g.open_txn();
    let ((txn, r), c) = engram_observe::with_counters(|| g.with_autocommit_txn(txn, || run_stmt(g, &stmt, params)));
    r.unwrap_or_else(|e| panic!("{src}: {e:?}"));
    another_writes(g, writer);
    let refused = match g.commit_owned(txn) {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    };
    (refused, c)
}

/// The estate of the phantoms. The hub with 300 `V` from unnamed `A`s, and
/// the named ids 7 to 11: `A 7` with none, `A 9` with one and `gone`, `Z 10`
/// with one, `A 11` with one; no node holds 8; six hundred `A`s more with no
/// relationship. One `F` naming the hub. And `B {id: 1}` with a `V` to each
/// of 300 `X`s (ids 0 on), and `X {id: 9000}` with none. Precision locking
/// on; the cap on pairs `cap`, or the default.
fn phantoms(on: bool, cap: Option<usize>) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "CREATE INDEX a_id FOR (a:A) ON (a.id)",
        "CREATE INDEX c_key FOR (c:C) ON (c.key)",
        "CREATE INDEX x_id FOR (x:X) ON (x.id)",
        "CREATE (:C {key: 'hub'})",
        "UNWIND range(1000, 1299) AS i MATCH (c:C {key: 'hub'}) CREATE (:A {id: i})-[:V]->(c)",
        "UNWIND range(50000, 50599) AS i CREATE (:A {id: i})",
        "CREATE (:A {id: 7})",
        "MATCH (c:C {key: 'hub'}) CREATE (:A {id: 9, gone: true})-[:V]->(c)",
        "MATCH (c:C {key: 'hub'}) CREATE (:Z {id: 10})-[:V]->(c)",
        "MATCH (c:C {key: 'hub'}) CREATE (:A {id: 11})-[:V]->(c)",
        "CREATE (:F {i: 1, k: 'hub', s: 'x'})",
        "CREATE (:B {id: 1})",
        "UNWIND range(0, 299) AS i MATCH (b:B {id: 1}) CREATE (b)-[:V]->(:X {id: i})",
        "CREATE (:X {id: 9000})",
    ] {
        run(&g, q, BTreeMap::new());
    }
    g.set_degree_table_after(0);
    let t = g.type_tokens_peek(&["V".to_string()]);
    let hub = the_id(&g, "MATCH (c:C {key: 'hub'}) RETURN id(c) AS c");
    let b = the_id(&g, "MATCH (b:B {id: 1}) RETURN id(b) AS b");
    assert_eq!(g.adjacent_slim(hub, Dir::In, &t).len(), 303, "the hub's side");
    assert_eq!(g.adjacent_slim(b, Dir::Out, &t).len(), 300, "b's side");
    g.set_precision_locking(true);
    g.set_bound_end_seek(on);
    if let Some(cap) = cap {
        g.set_sought_pairs_cap_for_test(cap);
    }
    g
}

/// The second orientation's write: a bound start, an end its map names. It
/// writes only where it finds the end: where it finds none, its transaction
/// wrote nothing, and its commit is not validated (L-2641,
/// [`a_transaction_that_found_nothing_and_wrote_nothing_commits_on_either_road`]).
const FROM_B: &str = "MATCH (b:B {id: 1}) CALL { WITH b MATCH (b)-[:V]->(x:X {id: $x}) SET b.n = 1 \
     RETURN x.id AS got } RETURN got";

/// The second orientation's write, writing before it seeks, so that its
/// commit is validated whatever it finds.
const FROM_B_WRITING: &str = "MATCH (b:B {id: 1}) CALL { WITH b SET b.n = 1 WITH b MATCH (b)-[:V]->(x:X {id: $x}) \
     RETURN x.id AS got } RETURN got";

/// The first orientation's write, writing before it seeks, so that its
/// commit is validated whatever it finds.
const WRITE_FIRST: &str = "MATCH (c:C {key: 'hub'}) SET c.touched = true WITH c \
     MATCH (a:A)-[:V]->(c) WHERE a.id IN $ids AND a.gone IS NULL RETURN a.id AS a";

/// One way the answer could change: what it is (and the record of the
/// sought road that holds it), the write, its parameters, the writer, and
/// whether the seek names a node, so that a row has pairs to record.
type Change = (&'static str, &'static str, BTreeMap<String, Value>, &'static str, bool);

/// Each way the answer could change before the commit. The canaries take
/// each record away.
fn changes() -> Vec<Change> {
    let named = ids(&ints(7..12));
    let x = |v: i64| BTreeMap::from([("x".to_string(), Value::Int(v))]);
    vec![
        (
            "a relationship made between a named node and the end (the pair's range, absent)",
            WRITE,
            named.clone(),
            "MATCH (a:A {id: 7}), (c:C {key: 'hub'}) CREATE (a)-[:V]->(c)",
            true,
        ),
        (
            "a node made with a named id and a relationship to the end (the seek's predicate)",
            WRITE,
            named.clone(),
            "MATCH (c:C {key: 'hub'}) CREATE (:A {id: 8})-[:V]->(c)",
            true,
        ),
        ("a named node that loses `gone` (what the WHERE read of it)", WRITE, named.clone(), "MATCH (a:A {id: 9}) REMOVE a.gone", true),
        ("a node with a named id that gains the label (the seek's predicate)", WRITE, named.clone(), "MATCH (z:Z {id: 10}) SET z:A", true),
        (
            "a relationship deleted between a named node and the end (the pair's range, present)",
            WRITE,
            named,
            "MATCH (a:A {id: 11})-[v:V]->(:C {key: 'hub'}) DELETE v",
            true,
        ),
        (
            "an end made with the map's id and a relationship from the bound start (the map's predicate)",
            FROM_B_WRITING,
            x(5_000),
            "MATCH (b:B {id: 1}) CREATE (b)-[:V]->(:X {id: 5000})",
            false,
        ),
        (
            "a relationship made between the bound start and the end its map names (the pair's range, absent)",
            FROM_B_WRITING,
            x(9_000),
            "MATCH (b:B {id: 1}), (x:X {id: 9000}) CREATE (b)-[:V]->(x)",
            true,
        ),
        (
            "a relationship deleted between the bound start and the end its map names (the pair's range, present)",
            FROM_B_WRITING,
            x(5),
            "MATCH (:B {id: 1})-[v:V]->(:X {id: 5}) DELETE v",
            true,
        ),
    ]
}

/// EACH WAY THE ANSWER COULD CHANGE REFUSES THE COMMIT, ON BOTH ROADS AND
/// BOTH ORIENTATIONS, with precision locking on, as the server has it; and
/// past the transaction's cap on pairs, lowered to none, where the row is
/// recorded wide, as the walk records it.
#[test]
fn each_way_the_answer_could_change_before_the_commit_refuses_it() {
    for (what, src, params, writer, named) in changes() {
        for (on, cap) in [(false, None), (true, None), (true, Some(0))] {
            let g = phantoms(on, cap);
            let (refused, c) = beside(&g, src, params.clone(), writer);
            assert_eq!(count(&c, SOUGHT), u64::from(on), "{what}: bound_end_seek {on}: {c:#?}");
            assert_eq!(
                count(&c, WIDE),
                u64::from(cap.is_some() && named),
                "{what}: past the cap the row was not recorded wide: {c:#?}"
            );
            assert!(refused, "{what}: committed beside it, bound_end_seek {on}, cap {cap:?}");
        }
    }
    // The control: a change nothing either road read commits on both.
    for (src, params) in [(WRITE, ids(&ints(7..12))), (FROM_B_WRITING, BTreeMap::from([("x".to_string(), Value::Int(5))]))] {
        for on in [false, true] {
            let g = phantoms(on, None);
            let (refused, _) = beside(&g, src, params.clone(), "CREATE (:Elsewhere {id: 1})");
            assert!(!refused, "a change of nothing read refused the write, bound_end_seek {on}: {src}");
        }
    }
}

/// A xorshift: the same rounds on every run.
struct Rng(u64);

impl Rng {
    fn step(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.step() % n
    }
}

/// A random estate: ends `C {key: 'e<j>'}`, the first with 300 to 700
/// incoming `V`, some twice over between a pair, and the rest a few each
/// way; 120 `A`s with ids from 0 to 89, so some twice, some `gone`, and
/// 1,200 more with no relationship; a node that is an `A {id: 5}` and a
/// `C {key: 'loop'}` with a loop and 300 incoming `V`; `F`s naming the ends.
/// The same for the same seed.
fn random_estate(seed: u64) -> Graph {
    let mut rng = Rng(seed);
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    for q in ["CREATE INDEX a_id FOR (a:A) ON (a.id)", "CREATE INDEX c_key FOR (c:C) ON (c.key)"] {
        run(&g, q, none.clone());
    }
    let key = |k: String| BTreeMap::from([("key".to_string(), Value::Str(k))]);
    let ends: Vec<u64> =
        (0..6).map(|j| g.create_node(&["C".to_string()], &key(format!("e{j}"))).expect("an end")).collect();
    let mut a_ids = Vec::new();
    for i in 0..120u64 {
        let mut m =
            BTreeMap::from([("id".to_string(), Value::Int((i % 90) as i64)), ("u".to_string(), Value::Int(i as i64))]);
        if rng.below(6) == 0 {
            m.insert("gone".to_string(), Value::Bool(true));
        }
        a_ids.push(g.create_node(&["A".to_string()], &m).expect("an A"));
    }
    for i in 0..1_200i64 {
        let m = BTreeMap::from([("id".to_string(), Value::Int(10_000 + i)), ("u".to_string(), Value::Int(10_000 + i))]);
        g.create_node(&["A".to_string()], &m).expect("a spare A");
    }
    let mut both_props = key("loop".into());
    both_props.insert("id".to_string(), Value::Int(5));
    both_props.insert("u".to_string(), Value::Int(999));
    let both = g.create_node(&["A".to_string(), "C".to_string()], &both_props).expect("an A and a C");
    g.create_rel(both, "V", both, &none).expect("a loop");
    for _ in 0..300 {
        let a = a_ids[rng.below(a_ids.len() as u64) as usize];
        g.create_rel(a, "V", both, &none).expect("V to the loop's node");
    }
    let hub_fan = 300 + rng.below(400);
    for _ in 0..hub_fan {
        let a = a_ids[rng.below(a_ids.len() as u64) as usize];
        g.create_rel(a, "V", ends[0], &none).expect("V to the hub");
        if rng.below(10) == 0 {
            g.create_rel(a, "V", ends[0], &none).expect("V to the hub twice over");
        }
    }
    for _ in 0..200 {
        let a = a_ids[rng.below(a_ids.len() as u64) as usize];
        let e = ends[1 + rng.below(5) as usize];
        if rng.below(5) == 0 {
            g.create_rel(e, "V", a, &none).expect("V the other way");
        } else {
            g.create_rel(a, "V", e, &none).expect("V");
            if rng.below(4) == 0 {
                g.create_rel(a, "V", e, &none).expect("V twice over");
            }
        }
    }
    for i in 0..12i64 {
        let k = match i {
            0..4 => "e0".to_string(),
            10 | 11 => "loop".to_string(),
            _ => format!("e{}", i % 6),
        };
        let m = BTreeMap::from([
            ("i".to_string(), Value::Int(i)),
            ("k".to_string(), Value::Str(k)),
            ("s".to_string(), Value::Str("x".into())),
        ]);
        g.create_node(&["F".to_string()], &m).expect("an F");
    }
    g.set_degree_table_after(0);
    let t = g.type_tokens_peek(&["V".to_string()]);
    for side in [Dir::In, Dir::Out] {
        let _ = g.adjacent_slim(ends[0], side, &t);
    }
    g
}

/// The shapes the differential runs: the sought node the start and the end,
/// each way round and with no direction, by the WHERE's list and by a map.
const SHAPES: [&str; 8] = [
    "MATCH (f:F) WHERE f.s IN ['x', 'y'] MATCH (c:C {key: f.k}) MATCH (a:A)-[v:V]->(c) \
     WHERE a.id IN $ids AND a.gone IS NULL SET f.seen = true RETURN f.i AS f, c.key AS c, a.u AS a, id(v) AS v",
    "MATCH (f:F) WHERE f.s IN ['x', 'y'] MATCH (c:C {key: f.k}) MATCH (a:A)<-[v:V]-(c) \
     WHERE a.id IN $ids AND a.gone IS NULL SET f.seen = true RETURN f.i AS f, c.key AS c, a.u AS a, id(v) AS v",
    "MATCH (f:F) WHERE f.s IN ['x', 'y'] MATCH (c:C {key: f.k}) MATCH (a:A)-[v:V]-(c) \
     WHERE a.id IN $ids AND a.gone IS NULL SET f.seen = true RETURN f.i AS f, c.key AS c, a.u AS a, id(v) AS v",
    "MATCH (f:F) WHERE f.s IN ['x', 'y'] MATCH (c:C {key: f.k}) MATCH (c)<-[v:V]-(a:A) \
     WHERE a.id IN $ids AND a.gone IS NULL SET f.seen = true RETURN f.i AS f, c.key AS c, a.u AS a, id(v) AS v",
    "MATCH (f:F) WHERE f.s IN ['x', 'y'] MATCH (c:C {key: f.k}) MATCH (c)-[v:V]->(a:A) \
     WHERE a.id IN $ids AND a.gone IS NULL SET f.seen = true RETURN f.i AS f, c.key AS c, a.u AS a, id(v) AS v",
    "MATCH (f:F) WHERE f.s IN ['x', 'y'] MATCH (c:C {key: f.k}) MATCH (c)-[v:V]-(a:A) \
     WHERE a.id IN $ids AND a.gone IS NULL SET f.seen = true RETURN f.i AS f, c.key AS c, a.u AS a, id(v) AS v",
    "MATCH (f:F) WHERE f.s IN ['x', 'y'] MATCH (c:C {key: f.k}) UNWIND $ids AS i \
     MATCH (c)<-[v:V]-(a:A {id: i}) WHERE a.gone IS NULL SET f.seen = true RETURN f.i AS f, c.key AS c, a.u AS a, id(v) AS v",
    "MATCH (f:F) WHERE f.s IN ['x', 'y'] MATCH (c:C {key: f.k}) UNWIND $ids AS i \
     MATCH (a:A {id: i})-[v:V]-(c) SET f.seen = true RETURN f.i AS f, c.key AS c, a.u AS a, id(v) AS v",
];

/// THE SAME ROWS ON BOTH ROADS, AS A MULTISET (no order was promised: the
/// walk gives the bound node's adjacency order, the seek its candidates').
/// Random estates and lists: duplicates, a null in some, the loop's id in
/// some, relationships twice over, both orientations, each direction and
/// none; and a round in a transaction that first makes a named node and a
/// relationship each way to the hub of its own.
#[test]
fn both_roads_answer_the_same_rows() {
    let mut sought = 0u64;
    let mut kept = 0u64;
    for seed in 1..=12u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut names: Vec<Value> = (0..1 + rng.below(30)).map(|_| Value::Int(rng.below(95) as i64)).collect();
        if seed % 4 == 0 {
            names.push(Value::Null);
        }
        if seed % 3 == 0 {
            names.push(Value::Int(5));
        }
        let own = seed % 5 == 0;
        if own {
            names.push(Value::Int(3));
        }
        for shape in SHAPES {
            let mut answers = Vec::new();
            for on in [false, true] {
                let g = random_estate(seed);
                g.set_bound_end_seek(on);
                let (rows, c) = if own {
                    let made = parse_any(
                        "MATCH (c:C {key: 'e0'}) CREATE (:A {id: 3, u: 777})-[:V]->(c), (c)-[:V]->(:A {id: 3, u: 778})",
                    )
                    .expect("parse");
                    let (txn, r) = g.with_txn(g.open_txn(), || run_stmt(&g, &made, BTreeMap::new()));
                    r.expect("the transaction's own writes");
                    let stmt = parse_any(shape).expect("parse");
                    let ((txn, r), c) =
                        engram_observe::with_counters(|| g.with_txn(txn, || run_stmt(&g, &stmt, ids(&names))));
                    let rows = r.unwrap_or_else(|e| panic!("seed {seed}: {e:?}")).rows;
                    drop(txn);
                    (rows, c)
                } else {
                    write(&g, shape, ids(&names))
                };
                if on {
                    sought += count(&c, SOUGHT);
                    kept += count(&c, KEPT);
                }
                answers.push(sorted(rows));
            }
            assert_eq!(answers[0], answers[1], "seed {seed}, list {names:?}, own writes {own}: {shape}");
        }
    }
    println!("the differential sought {sought} times and kept the walk by the numbers {kept} times");
    assert!(sought >= 12, "the differential sought {sought} times: it tested too little");
    assert!(kept >= 1, "no list named the loop's node beside it: the loop was not tested");
}

/// Four hubs `h0` to `h3`, each with 300 `V` from unnamed `A`s; `A`s 0 to
/// 49, each with a `V` to hub `id % 5` but those with `id % 5 = 4`, which
/// have none; six hundred `A`s more; an `F` naming each hub. Precision
/// locking on; the cap on pairs `cap`, or the default.
fn four_hubs(on: bool, cap: Option<usize>) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "CREATE INDEX a_id FOR (a:A) ON (a.id)",
        "CREATE INDEX c_key FOR (c:C) ON (c.key)",
        "UNWIND range(0, 3) AS k CREATE (:C {key: 'h' + toString(k)})",
        "UNWIND range(0, 3) AS k MATCH (c:C {key: 'h' + toString(k)}) UNWIND range(0, 299) AS i \
         CREATE (:A {id: 100000 + k * 1000 + i})-[:V]->(c)",
        "UNWIND range(0, 49) AS i CREATE (:A {id: i})",
        "MATCH (a:A) WHERE a.id < 50 AND a.id % 5 < 4 MATCH (c:C {key: 'h' + toString(a.id % 5)}) CREATE (a)-[:V]->(c)",
        "UNWIND range(50000, 50599) AS i CREATE (:A {id: i})",
        "UNWIND range(0, 3) AS k CREATE (:F {i: k, k: 'h' + toString(k), s: 'x'})",
    ] {
        run(&g, q, BTreeMap::new());
    }
    g.set_degree_table_after(0);
    let v = g.type_tokens_peek(&["V".to_string()]);
    for k in 0..4 {
        let hub = the_id(&g, &format!("MATCH (c:C {{key: 'h{k}'}}) RETURN id(c) AS c"));
        assert_eq!(g.adjacent_slim(hub, Dir::In, &v).len(), 310, "hub {k}'s side");
    }
    let a0 = the_id(&g, "MATCH (a:A {id: 0}) RETURN id(a) AS a");
    let _ = g.adjacent_slim(a0, Dir::Out, &v);
    g.set_precision_locking(true);
    g.set_bound_end_seek(on);
    if let Some(cap) = cap {
        g.set_sought_pairs_cap_for_test(cap);
    }
    g
}

/// A ROW WHOSE PAIRS PASS THE CAP IS RECORDED WIDE, AND NONE IN PART. Four
/// rows, each naming its own hub and fifty pairs, under a cap of 120: two
/// rows record their pairs, the third would pass the cap and records its
/// hub's range instead, and so does the fourth. At the commit, a hundred
/// pairs fewer than under the default cap and two hubs' ranges more; the
/// same rows on every road; and a relationship made between a named node and
/// any hub after the read refuses the commit, its row held by its pairs or
/// wide.
#[test]
fn a_row_whose_pairs_pass_the_cap_is_recorded_wide() {
    let names = ids(&ints(0..50));
    let roads = [(false, None), (true, None), (true, Some(120))];
    let mut seen = Vec::new();
    let mut at_commit = Vec::new();
    for (on, cap) in roads {
        let g = four_hubs(on, cap);
        let (rows, c, done) = write_counted(&g, WRITE, names.clone());
        println!(
            "bound_end_seek {on}, cap {cap:?}: rows {}, sought {}, recorded wide {}; at the commit, ranges read whole \
             or to one end {}, ranges narrowed to their ends' patterns {}",
            rows.len(),
            count(&c, SOUGHT),
            count(&c, WIDE),
            count(&done, WHOLE_AT_COMMIT),
            count(&done, NARROWED_AT_COMMIT)
        );
        assert_eq!(count(&c, SOUGHT), if on { 4 } else { 0 }, "bound_end_seek {on}, cap {cap:?}: {c:#?}");
        assert_eq!(count(&c, WIDE), if cap.is_some() { 2 } else { 0 }, "cap {cap:?}: the rows recorded wide: {c:#?}");
        seen.push(sorted(rows));
        at_commit.push((count(&done, WHOLE_AT_COMMIT), count(&done, NARROWED_AT_COMMIT)));
    }
    assert!(!seen[0].is_empty(), "the write matched nothing");
    assert_eq!(seen[0], seen[1], "the rows of the walk and the seek");
    assert_eq!(seen[0], seen[2], "the rows of the walk and the seek past the cap");
    assert_eq!(
        at_commit[1].0.saturating_sub(at_commit[2].0),
        100,
        "past the cap two rows' fifty pairs each were left out, and no more or fewer: {at_commit:?}"
    );
    assert_eq!(
        at_commit[2].1.saturating_sub(at_commit[1].1),
        2,
        "past the cap the two rows' hubs were recorded wide, each once: {at_commit:?}"
    );
    for k in 0..4 {
        for (on, cap) in roads {
            let g = four_hubs(on, cap);
            let writer = format!("MATCH (a:A {{id: 4}}), (c:C {{key: 'h{k}'}}) CREATE (a)-[:V]->(c)");
            let (refused, _) = beside(&g, WRITE, names.clone(), &writer);
            assert!(refused, "a relationship made to hub {k}: committed beside it, bound_end_seek {on}, cap {cap:?}");
        }
    }
}

/// `src` in a transaction of its own as [`beside`] runs it, with `before`
/// committed by another after the transaction began and before `src` ran,
/// and `after` after it: whether its commit was refused.
fn around(g: &Graph, src: &str, params: BTreeMap<String, Value>, before: &[&str], after: &[&str]) -> bool {
    let stmt = parse_any(src).expect("parse");
    let txn: GraphTxn = g.open_txn();
    for w in before {
        another_writes(g, w);
    }
    let (txn, r) = g.with_autocommit_txn(txn, || run_stmt(g, &stmt, params));
    r.unwrap_or_else(|e| panic!("{src}: {e:?}"));
    for w in after {
        another_writes(g, w);
    }
    match g.commit_owned(txn) {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    }
}

/// One arm of a key changed around a read: its name, the write, its
/// parameters, and the writes committed before and after it.
type AroundArm<'a> = (&'a str, &'a str, &'a BTreeMap<String, Value>, &'a [&'a str], &'a [&'a str]);

/// A KEY CHANGED AWAY AND BACK AROUND THE READ REFUSES THE COMMIT of a
/// transaction that writes, on both roads. A named node's id changed away
/// before the statement reads and back after it, or both after it: on the
/// sought road the seek's predicate and the node's read hold it; on the walk,
/// the read of the node the walk reached from the bound one.
#[test]
fn a_key_changed_away_and_back_around_the_read_refuses_the_commit() {
    let away_11 = "MATCH (a:A {id: 11}) SET a.id = 99";
    let back_11 = "MATCH (a:A {id: 99}) SET a.id = 11";
    let away_5 = "MATCH (x:X {id: 5}) SET x.id = 5005";
    let back_5 = "MATCH (x:X {id: 5005}) SET x.id = 5";
    let x5 = BTreeMap::from([("x".to_string(), Value::Int(5))]);
    let named = ids(&ints(7..12));
    let arms: [AroundArm<'_>; 4] = [
        ("A 11 away before, back after", WRITE_FIRST, &named, &[away_11], &[back_11]),
        ("A 11 away and back after", WRITE_FIRST, &named, &[], &[away_11, back_11]),
        ("X 5 away before, back after", FROM_B_WRITING, &x5, &[away_5], &[back_5]),
        ("X 5 away and back after", FROM_B_WRITING, &x5, &[], &[away_5, back_5]),
    ];
    for (name, src, params, before, after) in arms {
        for (on, cap) in [(false, None), (true, None), (true, Some(0))] {
            let g = phantoms(on, cap);
            let refused = around(&g, src, params.clone(), before, after);
            assert!(refused, "{name}: committed beside it, bound_end_seek {on}, cap {cap:?}");
        }
    }
}

/// L-2641: A TRANSACTION THAT FOUND NOTHING AND WROTE NOTHING COMMITS, ON
/// EITHER ROAD. `FROM_B` with an id no end holds, and `WRITE` with `A 11`'s
/// id changed away before it reads and back after, find no row and so write
/// nothing, while another transaction makes the end they missed. Each road
/// records what it read (the walk, the bound node's range narrowed to the
/// end's pattern, `note_hop_expansion`; the seek, its predicate and its
/// pairs), but the store answers a commit that wrote nothing at once, without
/// validating it (engram-store `Transaction::commit_reporting_noting`,
/// `writes.is_empty()`), as the book says: "A transaction that writes
/// nothing validates nothing at commit and never aborts". It has a serial
/// order, its own first. A transaction that writes on finding nothing is
/// refused on both roads
/// ([`a_write_on_finding_nothing_is_refused_where_the_answer_changed`]).
#[test]
fn a_transaction_that_found_nothing_and_wrote_nothing_commits_on_either_road() {
    let x5000 = BTreeMap::from([("x".to_string(), Value::Int(5000))]);
    for on in [false, true] {
        let g = phantoms(on, None);
        let (refused, c) = beside(&g, FROM_B, x5000.clone(), "MATCH (b:B {id: 1}) CREATE (b)-[:V]->(:X {id: 5000})");
        assert_eq!(count(&c, SOUGHT), u64::from(on), "bound_end_seek {on}: {c:#?}");
        assert!(!refused, "L-2641: a transaction that wrote nothing was refused, bound_end_seek {on}");
        let g = phantoms(on, None);
        let refused = around(
            &g,
            WRITE,
            ids(&ints(7..12)),
            &["MATCH (a:A {id: 11}) SET a.id = 99"],
            &["MATCH (a:A {id: 99}) SET a.id = 11"],
        );
        assert!(!refused, "L-2641: a transaction that wrote nothing was refused, bound_end_seek {on}");
    }
}

/// A WRITE ON FINDING NOTHING IS REFUSED WHERE THE ANSWER CHANGED, ON BOTH
/// ROADS. Each statement writes only where its `OPTIONAL MATCH` found no
/// end; another transaction then makes the end it missed, joined to the
/// bound node. The walk's record holds it (the bound node's range narrowed to
/// the end's pattern, whose filter reads the far end as committed at the
/// test, `MergeEndFilter`), and the seek's predicate does.
#[test]
fn a_write_on_finding_nothing_is_refused_where_the_answer_changed() {
    let from_b = "MATCH (b:B {id: 1}) OPTIONAL MATCH (b)-[:V]->(x:X {id: $x}) WITH b, x WHERE x IS NULL \
                  SET b.missing = $x RETURN b.missing AS m";
    let into_hub = "MATCH (c:C {key: 'hub'}) OPTIONAL MATCH (a:A)-[:V]->(c) WHERE a.id IN $ids WITH c, a \
                    WHERE a IS NULL SET c.missing = true RETURN c.missing AS m";
    let x5000 = BTreeMap::from([("x".to_string(), Value::Int(5000))]);
    for on in [false, true] {
        let g = phantoms(on, None);
        let (refused, c) = beside(&g, from_b, x5000.clone(), "MATCH (b:B {id: 1}) CREATE (b)-[:V]->(:X {id: 5000})");
        println!("an end missed from the bound start: bound_end_seek {on}: sought {}, refused {refused}", count(&c, SOUGHT));
        assert!(refused, "an end missed from the bound start: committed beside it, bound_end_seek {on}");
        let g = phantoms(on, None);
        let (refused, c) =
            beside(&g, into_hub, ids(&[Value::Int(8)]), "MATCH (c:C {key: 'hub'}) CREATE (:A {id: 8})-[:V]->(c)");
        println!("a start missed beside the hub: bound_end_seek {on}: sought {}, refused {refused}", count(&c, SOUGHT));
        assert!(refused, "a start missed beside the hub: committed beside it, bound_end_seek {on}");
    }
}

/// IDS OF OTHER TYPES ANSWER AS THE WALK: floats equal to an integer id,
/// strings, NaN and nulls in the list, on every shape.
#[test]
fn ids_of_other_types_answer_as_the_walk() {
    let lists: [Vec<Value>; 5] = [
        vec![Value::Float(3.0), Value::Str("3".into()), Value::Float(f64::NAN), Value::Int(7), Value::Float(11.5)],
        (0..20).map(|i| Value::Float(f64::from(i))).collect(),
        vec![Value::Str("5".into()), Value::Str("x".into())],
        vec![Value::Float(f64::NAN)],
        vec![Value::Int(5), Value::Float(5.0), Value::Null],
    ];
    let mut sought = 0u64;
    for names in &lists {
        for shape in SHAPES {
            let mut answers = Vec::new();
            for on in [false, true] {
                let g = random_estate(2);
                g.set_bound_end_seek(on);
                let (rows, c) = write(&g, shape, ids(names));
                if on {
                    sought += count(&c, SOUGHT);
                }
                answers.push(sorted(rows));
            }
            assert_eq!(answers[0], answers[1], "list {names:?}: {shape}");
        }
    }
    println!("ids of other types: sought {sought} times");
}

/// The table a [`duo`] builds before it is read.
#[derive(Clone, Copy, Debug)]
enum Tables {
    /// The bound node's side of `V`: its row is known; the named nodes'
    /// side has none.
    BoundSide,
    /// The named nodes' side of `V` only: the bound node's row is unknown.
    NamedSide,
    /// The bound node's side of `V` and `W` together.
    TwoTypes,
}

/// A hub with 300 `V` and 100 `W` from unnamed `A`s; `A`s 0 to 19, a `V`,
/// a `W`, both or neither to the hub by `id % 4`, every eighth a second
/// `V`; six hundred `A`s more; an `F` naming the hub; `tables`.
fn duo(tables: Tables) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "CREATE INDEX a_id FOR (a:A) ON (a.id)",
        "CREATE INDEX c_key FOR (c:C) ON (c.key)",
        "CREATE (:C {key: 'hub'})",
        "UNWIND range(1000, 1299) AS i MATCH (c:C {key: 'hub'}) CREATE (:A {id: i})-[:V]->(c)",
        "UNWIND range(2000, 2099) AS i MATCH (c:C {key: 'hub'}) CREATE (:A {id: i})-[:W]->(c)",
        "UNWIND range(0, 19) AS i CREATE (:A {id: i})",
        "MATCH (a:A) WHERE a.id < 20 AND a.id % 4 IN [0, 2] MATCH (c:C {key: 'hub'}) CREATE (a)-[:V]->(c)",
        "MATCH (a:A) WHERE a.id < 20 AND a.id % 4 IN [1, 2] MATCH (c:C {key: 'hub'}) CREATE (a)-[:W]->(c)",
        "MATCH (a:A) WHERE a.id < 20 AND a.id % 8 = 0 MATCH (c:C {key: 'hub'}) CREATE (a)-[:V]->(c)",
        "UNWIND range(50000, 50599) AS i CREATE (:A {id: i})",
        "CREATE (:F {i: 1, k: 'hub', s: 'x'})",
    ] {
        run(&g, q, BTreeMap::new());
    }
    g.set_degree_table_after(0);
    let hub = the_id(&g, "MATCH (c:C {key: 'hub'}) RETURN id(c) AS c");
    let a0 = the_id(&g, "MATCH (a:A {id: 0}) RETURN id(a) AS a");
    let v = g.type_tokens_peek(&["V".to_string()]);
    match tables {
        Tables::BoundSide => {
            let _ = g.adjacent_slim(hub, Dir::In, &v);
        }
        Tables::NamedSide => {
            let _ = g.adjacent_slim(a0, Dir::Out, &v);
        }
        Tables::TwoTypes => {
            let vw = g.type_tokens_peek(&["V".to_string(), "W".to_string()]);
            let _ = g.adjacent_slim(hub, Dir::In, &vw);
        }
    }
    g
}

/// TWO TYPES, AND A TABLE ON ONE SIDE ONLY, ANSWER AS THE WALK. With the
/// bound node's side of `V` in a table and none for the named nodes', the
/// pairs are read from the named nodes; with only the named nodes' side,
/// the bound node's row is counted from its keys (ledger L-2683), and the
/// hop is sought all the same; with a table of
/// `V` and `W` together, `[:V|W]` is sought, each way round.
#[test]
fn two_types_and_a_table_on_one_side_answer_as_the_walk() {
    let one = "MATCH (f:F) MATCH (c:C {key: f.k}) MATCH (a:A)-[v:V]->(c) WHERE a.id IN $ids \
               SET f.seen = true RETURN a.id AS a, id(v) AS v";
    let two = "MATCH (f:F) MATCH (c:C {key: f.k}) MATCH (a:A)-[v:V|W]->(c) WHERE a.id IN $ids \
               SET f.seen = true RETURN a.id AS a, type(v) AS t, id(v) AS v";
    let two_from_c = "MATCH (f:F) MATCH (c:C {key: f.k}) MATCH (c)<-[v:V|W]-(a:A) WHERE a.id IN $ids \
                      SET f.seen = true RETURN a.id AS a, type(v) AS t, id(v) AS v";
    for (tables, shape, sought) in [
        (Tables::BoundSide, one, 1),
        (Tables::NamedSide, one, 1),
        (Tables::TwoTypes, two, 1),
        (Tables::TwoTypes, two_from_c, 1),
    ] {
        let mut answers = Vec::new();
        for on in [false, true] {
            let g = duo(tables);
            g.set_bound_end_seek(on);
            let (rows, c) = write(&g, shape, ids(&ints(0..20)));
            if on {
                assert_eq!(count(&c, SOUGHT), sought, "{tables:?}: {shape}: {c:#?}");
            }
            answers.push(sorted(rows));
        }
        assert!(!answers[0].is_empty(), "{tables:?}: {shape}: nothing matched");
        assert_eq!(answers[0], answers[1], "{tables:?}: {shape}");
    }
}

/// A LABEL GAINED OR LOST IN THE TRANSACTION IS SOUGHT AS THE WALK REACHES
/// IT. `Z {id: 10}` given `:A`, and `A {id: 11}` its `:A` taken, by the
/// transaction before the write: the write's rows name 10 and not 11 on
/// both roads.
#[test]
fn a_label_gained_or_lost_in_the_transaction_answers_as_the_walk() {
    let mut answers = Vec::new();
    for on in [false, true] {
        let g = phantoms(on, None);
        let labels = parse_any("MATCH (z:Z {id: 10}) SET z:A WITH z MATCH (a:A {id: 11}) REMOVE a:A").expect("parse");
        let stmt = parse_any(WRITE).expect("parse");
        let (txn, r) = g.with_txn(g.open_txn(), || run_stmt(&g, &labels, BTreeMap::new()));
        r.expect("the transaction's own labels");
        let ((txn, r), c) = engram_observe::with_counters(|| g.with_txn(txn, || run_stmt(&g, &stmt, ids(&ints(7..12)))));
        let rows = r.unwrap_or_else(|e| panic!("the write: {e:?}")).rows;
        drop(txn);
        assert_eq!(count(&c, SOUGHT), u64::from(on), "bound_end_seek {on}: {c:#?}");
        let named: Vec<&Value> = rows.iter().filter_map(|r| r.get(2)).collect();
        assert!(named.contains(&&Value::Int(10)), "bound_end_seek {on}: the label gained: {rows:?}");
        assert!(!named.contains(&&Value::Int(11)), "bound_end_seek {on}: the label lost: {rows:?}");
        answers.push(sorted(rows));
    }
    assert_eq!(answers[0], answers[1], "the rows of the two roads");
}

/// The cap passed inside a row: a cap of 70 leaves the second row 20 pairs
/// of its 50. Rows are recorded whole, by their pairs or wide, so the second
/// row, and those after it, record their hubs' ranges. A relationship made
/// after the read between any hub and a named node the row probes before
/// that point (`A 4`, its fifth candidate) or after it (`A 49`, its last)
/// refuses the commit on every road.
#[test]
fn the_cap_passed_inside_a_row_refuses_a_change_before_and_after_the_crossing() {
    let names = ids(&ints(0..50));
    let g = four_hubs(true, Some(70));
    let (_, c, done) = write_counted(&g, WRITE, names.clone());
    assert_eq!(count(&c, WIDE), 3, "past a cap of 70 the second row and those after it are wide: {c:#?}");
    println!(
        "a cap of 70: recorded wide {}; at the commit, ranges read whole or to one end {}, narrowed {}",
        count(&c, WIDE),
        count(&done, WHOLE_AT_COMMIT),
        count(&done, NARROWED_AT_COMMIT)
    );
    for k in 0..4 {
        for id in [4, 49] {
            for (on, cap) in [(false, None), (true, None), (true, Some(70))] {
                let g = four_hubs(on, cap);
                let writer = format!("MATCH (a:A {{id: {id}}}), (c:C {{key: 'h{k}'}}) CREATE (a)-[:V]->(c)");
                let (refused, _) = beside(&g, WRITE, names.clone(), &writer);
                assert!(refused, "A {id} to hub {k}: committed beside it, bound_end_seek {on}, cap {cap:?}");
            }
        }
    }
}

/// A hub with 300 `V` from unnamed `A`s and a `C {key: 'other'}` with
/// none; `A`s 0 to 9, each with a `V` to the hub and the even ones a second;
/// six hundred `A`s more.
fn parallel(on: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "CREATE INDEX a_id FOR (a:A) ON (a.id)",
        "CREATE INDEX c_key FOR (c:C) ON (c.key)",
        "CREATE (:C {key: 'hub'}), (:C {key: 'other'})",
        "UNWIND range(1000, 1299) AS i MATCH (c:C {key: 'hub'}) CREATE (:A {id: i})-[:V]->(c)",
        "UNWIND range(0, 9) AS i CREATE (:A {id: i})",
        "MATCH (a:A) WHERE a.id < 10 MATCH (c:C {key: 'hub'}) CREATE (a)-[:V]->(c)",
        "MATCH (a:A) WHERE a.id < 10 AND a.id % 2 = 0 MATCH (c:C {key: 'hub'}) CREATE (a)-[:V]->(c)",
        "UNWIND range(50000, 50599) AS i CREATE (:A {id: i})",
    ] {
        run(&g, q, BTreeMap::new());
    }
    g.set_degree_table_after(0);
    let v = g.type_tokens_peek(&["V".to_string()]);
    let hub = the_id(&g, "MATCH (c:C {key: 'hub'}) RETURN id(c) AS c");
    assert_eq!(g.adjacent_slim(hub, Dir::In, &v).len(), 315, "the hub's side");
    let a0 = the_id(&g, "MATCH (a:A {id: 0}) RETURN id(a) AS a");
    let _ = g.adjacent_slim(a0, Dir::Out, &v);
    g.set_bound_end_seek(on);
    g
}

/// ONE RELATIONSHIP IS NEVER MATCHED BY TWO HOPS OF ONE MATCH, on either
/// road. The clause's WHERE carries `r1 <> r2` for each pair of hops in two
/// of its paths whose types can meet, an unnamed one named for it
/// (`enforce_clause_rel_uniqueness`), and the sought road binds each
/// relationship it emits, so the WHERE holds there as on the walk. Fifteen
/// relationships from the named `A`s, five of them a second between the
/// same pair: two paths give the 210 ordered pairs of two different ones,
/// named, unnamed or one of each, pairs of the parallel ones among them;
/// the same pattern twice gives the ten pairs of two parallel ones.
#[test]
fn one_relationship_is_never_matched_by_two_hops_of_a_clause() {
    let both = "MATCH (c:C) WHERE c.key IN ['hub', 'other'] ";
    let shapes: [(&str, usize); 4] = [
        ("MATCH (a:A)-[r1:V]->(c), (b:A)-[r2:V]->(c) WHERE a.id IN $ids AND b.id IN $ids \
          SET c.seen = true RETURN a.id AS a, b.id AS b, id(r1) AS r1, id(r2) AS r2", 210),
        ("MATCH (a:A)-[:V]->(c), (b:A)-[:V]->(c) WHERE a.id IN $ids AND b.id IN $ids \
          SET c.seen = true RETURN a.id AS a, b.id AS b", 210),
        ("MATCH (a:A)-[r1:V]->(c), (b:A)-[:V]->(c) WHERE a.id IN $ids AND b.id IN $ids \
          SET c.seen = true RETURN a.id AS a, b.id AS b, id(r1) AS r1", 210),
        ("MATCH (a:A)-[:V]->(c), (a:A)-[:V]->(c) WHERE a.id IN $ids \
          SET c.seen = true RETURN a.id AS a", 10),
    ];
    for (shape, want) in shapes {
        let src = format!("{both}{shape}");
        let mut answers = Vec::new();
        for on in [false, true] {
            let g = parallel(on);
            let (rows, c) = write(&g, &src, ids(&ints(0..10)));
            println!("bound_end_seek {on}: rows {}, sought {}: {shape}", rows.len(), count(&c, SOUGHT));
            assert_eq!(rows.len(), want, "bound_end_seek {on}: {shape}");
            if on && want == 210 {
                assert!(count(&c, SOUGHT) >= 1, "the road was not taken: {shape}: {c:#?}");
            }
            if rows.first().is_some_and(|r| r.len() == 4) {
                assert!(rows.iter().all(|r| r[2] != r[3]), "bound_end_seek {on}: one relationship matched twice: {rows:?}");
                assert!(rows.iter().any(|r| r[0] == r[1]), "bound_end_seek {on}: no pair of parallel relationships: {rows:?}");
            }
            answers.push(sorted(rows));
        }
        assert_eq!(answers[0], answers[1], "{shape}");
    }
}
