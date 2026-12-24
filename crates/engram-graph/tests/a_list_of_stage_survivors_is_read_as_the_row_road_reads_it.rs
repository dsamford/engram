#![allow(clippy::disallowed_methods)]
//! A survivor of the columnar stage gathered into a list is read as the row
//! road reads it, and holds what the clauses after it read of the list's
//! elements (ledger L-2643). The stage hydrated each survivor whole where the
//! clauses after it gathered it into a list: the rank of a user's open emails
//! (`WITH n ORDER BY … WITH collect(n) AS emails UNWIND range(0, size(emails)
//! - 1) AS idx WITH emails[idx] AS email …`) held every email's body to read
//! one property of each. Now a survivor gathered into a list is hydrated to
//! what is read of the list's elements, where the list is read ONLY in the
//! shapes the stage knows fully — `l[i].p`, an element taken as `l[i] AS x`
//! and read as `x.p`, and `size(l)` — and whole for any other use.
//!
//! The emails here: 600 of 32 KiB for the rank's peak; 200 of a few
//! properties, one large on every third, one missing on every fourth, for the
//! rest. Each statement runs on the stage (columnar scans on) and on the row
//! road (off), and answers the same: every use the stage does not know keeps
//! the whole node, every shape it knows is projected, a write through an
//! element leaves every record as the row road leaves it, and statements put
//! together at random from both kinds of use answer the same.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak, take_last_statement_peak};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1 << 20;

/// The ceiling and the pool are the process's: the tests here run one at a
/// time.
static LOCK: Mutex<()> = Mutex::new(());

/// The rank's MATCH and its first stage, gathered by the tails below.
const PREFIX: &str = "MATCH (n:Alder {nodeType: 'email', userId: $userId}) WHERE n.classified = true WITH n ORDER BY \
                      n.chestnutKnot DESC";

/// The rank's reads: each email's rank returned where the rank writes it.
const RANK_TAIL: &str = "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e, i + 1 AS r RETURN \
                         e.nodeId AS id, r";

const PROJECTED: &str = "interp.columnar stage hydrated a survivor projected to its continuation";
const FROM_COLUMNS: &str = "interp.columnar stage bound a survivor from its label's columns";
const STAGES: &str = "interp.columnar stages";
const IN_FULL: &str = "graph.nodes materialised in full";

/// A ceiling and a pool with a share floor of its size (0: none), put back as
/// it drops.
struct Governed(u64, u64, u64);

impl Governed {
    fn with_pool(pool: u64) -> Governed {
        Governed(
            MEMORY_MAX_MB.swap(4_000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(if pool > 0 { pool } else { 64 * MIB }, Relaxed),
        )
    }
}

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.0, Relaxed);
        STATEMENT_POOL.store(self.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.2, Relaxed);
    }
}

fn params(extra: &[(&str, Value)]) -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("userId".to_string(), Value::Str("u-1".into()));
    for (k, v) in extra {
        p.insert((*k).to_string(), v.clone());
    }
    p
}

/// `emails` emails of one user: a body of `body` bytes each, `a` and `b`, a
/// `big` text of 1 KiB on every third and a few bytes on the rest, and
/// `maybe` on all but every fourth.
fn world(realm: u32, emails: i64, body: usize) -> Graph {
    let g = Graph::new(Store::new(), Realm(realm), Namespace(1));
    let _ungoverned = Governed::with_pool(0);
    let q = format!(
        "UNWIND range(1, {emails}) AS i CREATE (:Alder {{nodeId: 'e-' + toString(i), nodeType: 'email', userId: \
         'u-1', classified: true, actionRequired: true, chestnutKnot: (i * 37) % 601, a: i, b: 'b' + toString(i), \
         big: CASE WHEN i % 3 = 0 THEN $large ELSE 'small' END, maybe: CASE WHEN i % 4 = 0 THEN null ELSE i END, \
         body: $body}})"
    );
    let mut p = BTreeMap::new();
    p.insert("body".to_string(), Value::Str("b".repeat(body)));
    p.insert("large".to_string(), Value::Str("x".repeat(1024)));
    run_stmt(&g, &parse_any(&q).expect("parse the emails"), p).expect("the emails");
    g
}

/// One run of `q` on `g`, on the stage (`columnar`) or the row road, with no
/// pool: what it answered, rows in their order, or the error; and its trace
/// counters.
fn on(g: &Graph, q: &str, p: &BTreeMap<String, Value>, columnar: bool) -> (String, BTreeMap<String, u64>) {
    g.set_columnar_scans(columnar);
    let _ungoverned = Governed::with_pool(0);
    let Ok(stmt) = parse_any(q) else {
        return (format!("not parsed: {q}"), BTreeMap::new());
    };
    let (r, t) = engram_observe::with_trace(|| run_stmt(g, &stmt, p.clone()));
    let told = match r {
        Ok(r) => format!("{:?} {:?}", r.columns, r.rows),
        Err(e) => format!("error {e:?}"),
    };
    (told, t.counters().clone())
}

fn counted(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Survivors the stage hydrated to part of their record.
fn projected(c: &BTreeMap<String, u64>) -> u64 {
    counted(c, PROJECTED) + counted(c, FROM_COLUMNS)
}

/// `q` answered on the stage as on the row road, on the same graph; the
/// stage's counters.
fn as_the_row_road(g: &Graph, q: &str, p: &BTreeMap<String, Value>) -> BTreeMap<String, u64> {
    let (row_road, _) = on(g, q, p, false);
    let (stage, counters) = on(g, q, p, true);
    assert_eq!(stage, row_road, "`{q}` answered other than the row road");
    counters
}

/// THE RANK'S READS HOLD WHAT THEY RANK BY: 600 emails of 32 KiB, about
/// 19 MB whole, under a share of 8 MiB: answered as the row road answers,
/// the stage's survivors each projected and none read whole, the meter's
/// peak within 4 MiB.
#[test]
fn the_rank_reads_are_answered_within_four_mib_their_survivors_projected() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_643, 600, 32 << 10);
    let q = format!("{PREFIX} {RANK_TAIL}");
    let p = params(&[]);
    let (row_road, _) = on(&g, &q, &p, false);
    g.set_columnar_scans(true);
    let stmt = parse_any(&q).expect("parse");
    let (r, peak, t) = {
        let _pool = Governed::with_pool(8 * MIB);
        let _ = take_last_statement_peak();
        let (r, t) = engram_observe::with_trace(|| run_stmt(&g, &stmt, p.clone()));
        (r, last_statement_peak(), t)
    };
    let r = r.unwrap_or_else(|e| panic!("the rank's reads over 600 emails were refused under a share of 8 MiB: {e}"));
    assert_eq!(format!("{:?} {:?}", r.columns, r.rows), row_road, "the rank's reads answered other than the row road");
    let c = t.counters();
    assert!(counted(c, STAGES) >= 1, "the fixture: the rank's reads did not take the stage: {c:?}");
    assert_eq!(projected(c), 600, "the rank's survivors were not each projected: {c:?}");
    assert_eq!(counted(c, IN_FULL), 0, "the rank's reads read emails whole: {c:?}");
    assert!(peak <= 4 * MIB, "the rank's reads held {} MiB by their meter: they held the emails whole", peak / MIB);
}

/// Each shape the stage knows: the rank's, `l[i].p`, a taken element read by
/// property, a missing and a null property, a WHERE and an ORDER BY over
/// them, and the list's length.
const KNOWN: &[&str] = &[
    RANK_TAIL,
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i RETURN l[i].a AS a, l[i].b AS b, i",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e, i AS r RETURN e.big AS big, e.maybe AS m, \
     e.zz AS zz, r",
    "WITH collect(n) AS l RETURN l[0].a AS first, l[size(l) - 1].b AS last, size(l) AS n",
    "WITH collect(n) AS l RETURN size(l) AS n",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e, i AS r WHERE e.a % 2 = 0 RETURN e.b AS b, \
     r ORDER BY r DESC",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e, i AS r RETURN coalesce(e.maybe, -1) AS m, \
     toString(e.a) + e.b AS s, r",
    // Unwound whole, its elements read by property (ledger L-2645).
    "WITH collect(n) AS l UNWIND l AS x RETURN x.a AS a, x.b AS b",
];

/// EVERY SHAPE THE STAGE KNOWS IS PROJECTED, AND ANSWERS AS THE ROW ROAD.
#[test]
fn every_shape_the_stage_knows_is_projected_and_answers_as_the_row_road() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_644, 200, 16);
    let p = params(&[]);
    for tail in KNOWN {
        let q = format!("{PREFIX} {tail}");
        let c = as_the_row_road(&g, &q, &p);
        assert!(projected(&c) > 0, "the fixture: `{q}` was not projected on the stage: {c:?}");
    }
}

/// Each use the stage does not know: the list or an element whole, read by
/// key, for its keys, labels or identity, by `head`, `last`, a slice,
/// `reverse`, a comprehension, a predicate, a reduce, an UNWIND of the list,
/// the list passed on, renamed, concatenated, put in a map or another
/// collect, read by a subquery or a later MATCH, an element passed on or
/// tested for a label, and a DISTINCT or sliced collect.
const UNKNOWN: &[&str] = &[
    "WITH collect(n) AS l RETURN l",
    "WITH collect(n) AS l RETURN l[0] AS first",
    "WITH collect(n) AS l RETURN size(l) AS n, l",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e RETURN e",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e RETURN properties(e) AS p",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e RETURN keys(e) AS k",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e RETURN e {.*} AS m",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e RETURN e {.a, .b} AS m",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e RETURN e[$key] AS v",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e RETURN labels(e) AS ls",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e RETURN elementId(e) AS id",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e WITH e RETURN e.a AS a",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e WHERE e:Alder RETURN e.a AS a",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e, l AS keep RETURN e.a AS a, size(keep) AS n",
    "WITH collect(n) AS l RETURN head(l).a AS h, last(l).b AS t",
    "WITH collect(n) AS l RETURN l[1..3] AS s",
    "WITH collect(n) AS l RETURN reverse(l)[0].a AS r",
    "WITH collect(n) AS l RETURN [x IN l | x.a] AS xs",
    "WITH collect(n) AS l RETURN any(x IN l WHERE x.a = 7) AS hit",
    "WITH collect(n) AS l RETURN reduce(s = 0, x IN l | s + x.a) AS total",
    "WITH collect(n) AS l WITH l AS m RETURN m[0].a AS a",
    "WITH collect(n) AS l WITH l AS m UNWIND range(0, size(m) - 1) AS i RETURN m[i].a AS a",
    "WITH collect(n) AS l WITH l + l AS m RETURN size(m) AS n, m[0].a AS a",
    "WITH collect(n) AS l WITH {xs: l} AS m RETURN m.xs[0].a AS a",
    "WITH collect(n) AS l WITH collect(l) AS ll RETURN ll[0][0].a AS a",
    "WITH collect(n) AS l CALL { WITH l RETURN l[0].a AS f } RETURN f",
    "WITH collect(n) AS l MATCH (x:Alder) WHERE x IN l RETURN count(x) AS c",
    "WITH collect(n) AS l RETURN l[0][$key] AS v",
    "WITH collect(DISTINCT n) AS l UNWIND range(0, size(l) - 1) AS i RETURN l[i].a AS a",
    "WITH collect(n)[..5] AS l UNWIND range(0, size(l) - 1) AS i RETURN l[i].a AS a",
];

/// EVERY USE THE STAGE DOES NOT KNOW KEEPS THE WHOLE NODE, AND ANSWERS AS
/// THE ROW ROAD.
#[test]
fn every_use_the_stage_does_not_know_keeps_the_whole_node_and_answers_as_the_row_road() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_645, 200, 16);
    let p = params(&[("key", Value::Str("b".into()))]);
    for tail in UNKNOWN {
        let q = format!("{PREFIX} {tail}");
        let c = as_the_row_road(&g, &q, &p);
        assert_eq!(projected(&c), 0, "`{q}`, a use the stage does not know, was projected: {c:?}");
    }
}

/// Writes through an element of the list.
const WRITES: &[&str] = &[
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e, i + 1 AS r SET e.acornGirth = r",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i SET l[i].rank2 = i",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e, i AS r SET e += {z: r}",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e, i AS r SET e = {nodeId: e.nodeId, z: r}",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e REMOVE e.a",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e, i AS r WHERE r % 2 = 0 DETACH DELETE e",
    "WITH collect(n) AS l UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e, i AS r MERGE (e)-[:SEEN]->(:Mark {k: r})",
];

/// What `g` holds: every node's labels and properties, and its
/// relationships by type, in an order of their own.
fn dump(g: &Graph) -> String {
    g.set_columnar_scans(false);
    let _ungoverned = Governed::with_pool(0);
    let read = |q: &str| {
        let stmt = parse_any(q).expect("parse the dump");
        run_stmt(g, &stmt, BTreeMap::new()).expect("the dump").rows
    };
    let mut nodes: Vec<String> = read("MATCH (x) RETURN labels(x) AS l, properties(x) AS p")
        .iter()
        .map(|r| format!("{r:?}"))
        .collect();
    nodes.sort_unstable();
    let rels = read("MATCH ()-[r]->() RETURN type(r) AS t, count(*) AS c ORDER BY t");
    format!("{} | {rels:?}", nodes.join("\n"))
}

/// A WRITE THROUGH AN ELEMENT LEAVES EVERY RECORD AS THE ROW ROAD LEAVES IT:
/// each write on two graphs alike, one on the stage and one on the row road;
/// the same answer and the same records after, and where it sets a property,
/// every property each email had still there.
#[test]
fn a_write_through_an_element_leaves_every_record_as_the_row_road_leaves_it() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let p = params(&[]);
    for (k, tail) in WRITES.iter().enumerate() {
        let q = format!("{PREFIX} {tail}");
        let realm = 2_650 + 2 * k as u32;
        let (stage_g, row_g) = (world(realm, 200, 16), world(realm + 1, 200, 16));
        let (stage, _) = on(&stage_g, &q, &p, true);
        let (row_road, _) = on(&row_g, &q, &p, false);
        assert_eq!(stage, row_road, "`{q}` answered other than the row road");
        assert_eq!(dump(&stage_g), dump(&row_g), "`{q}` left the records other than the row road leaves them");
        if tail.contains("SET e.acornGirth") || tail.contains("SET l[i]") || tail.contains("+=") {
            let (lost, _) = on(
                &stage_g,
                "MATCH (x:Alder) WHERE x.body IS NULL OR x.a IS NULL OR x.b IS NULL OR x.big IS NULL OR x.nodeId IS NULL \
                 RETURN count(x) AS lost",
                &BTreeMap::new(),
                false,
            );
            assert_eq!(lost, "[\"lost\"] [[Int(0)]]", "`{q}` lost a property of an email it wrote");
        }
    }
}

/// A small generator of its own, the same sequence on every run.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
        xs[self.below(xs.len())]
    }
}

/// Properties to read: present on every email, large on some, null on some,
/// on none.
const PROPS: &[&str] = &["a", "b", "big", "maybe", "zz", "nodeId", "chestnutKnot"];

/// STATEMENTS PUT TOGETHER AT RANDOM ANSWER AS THE ROW ROAD: four hundred,
/// each a gathering — plain, DISTINCT or sliced — and a tail of one to three
/// uses drawn from those the stage knows and those it does not, over
/// properties drawn at random, present, large, null and missing.
#[test]
fn statements_put_together_at_random_answer_as_the_row_road() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(2_646, 200, 16);
    let mut d = Draw(0x2643_0001_9e37_79b9);
    // `#P` a property drawn, `#N` an index, `#M` an index past it.
    let on_element: &[&str] = &[
        "e.#P", "e.#P", "e.#P", "coalesce(e.#P, 'none')", "size(toString(e.#P))", "toString(e.#P) + 'x'",
        "properties(e)", "keys(e)", "e {.#P}", "e[$key]", "labels(e)", "e", "e.#P IS NULL",
    ];
    let on_list: &[&str] = &[
        "l[#N].#P", "l[#N].#P", "size(l)", "l[#N]", "head(l).#P", "last(l).#P", "[x IN l | x.#P][#N]", "l[#N][$key]",
        "size([x IN l WHERE x.#P IS NOT NULL])", "l[#N..#M]",
    ];
    let on_index: &[&str] = &[
        "l[i].#P", "l[i].#P", "size(l) - i", "l[i]", "l[i][$key]", "properties(l[i])", "coalesce(l[i].#P, 0)",
    ];
    let mut mixed = 0usize;
    for _ in 0..400 {
        let gather = match d.below(20) {
            0 => "WITH collect(DISTINCT n) AS l",
            1 => "WITH collect(n)[..7] AS l",
            _ => "WITH collect(n) AS l",
        };
        let uses = 1 + d.below(3);
        let (skeleton, pool) = match d.below(3) {
            0 => ("UNWIND range(0, size(l) - 1) AS i WITH l[i] AS e, i AS r RETURN r, {} ORDER BY r", on_element),
            1 => ("RETURN {}", on_list),
            _ => ("UNWIND range(0, size(l) - 1) AS i RETURN i, {} ORDER BY i", on_index),
        };
        let mut items: Vec<String> = Vec::new();
        for u in 0..uses {
            let template = d.pick(pool);
            let prop = d.pick(PROPS);
            let n = d.below(6);
            let m = n + 1 + d.below(3);
            let used = template.replace("#P", prop).replace("#N", &n.to_string()).replace("#M", &m.to_string());
            items.push(format!("{used} AS c{u}"));
        }
        let tail = skeleton.replace("{}", &items.join(", "));
        let q = format!("{PREFIX} {gather} {tail}");
        let key = d.pick(PROPS);
        let p = params(&[("key", Value::Str(key.into()))]);
        let c = as_the_row_road(&g, &q, &p);
        if projected(&c) > 0 {
            mixed += 1;
        }
    }
    assert!(mixed > 0, "the fixture: no statement drawn was one the stage projects");
}
