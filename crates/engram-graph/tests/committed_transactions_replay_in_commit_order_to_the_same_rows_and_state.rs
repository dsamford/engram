//! COMMITTED TRANSACTIONS REPLAY IN COMMIT ORDER TO THE SAME ROWS AND STATE
//! (ledger L-2522).
//!
//! A read is validated from the version it read and by what it read, so a
//! transaction commits beside writers that change nothing it read. What that
//! must keep is serializability in commit order: whatever commits, run again
//! one transaction at a time in the order the commits landed, on a graph
//! that starts where this one started, answers every statement with the
//! same rows and leaves the same nodes, labels, properties and
//! relationships.
//!
//! Each seed draws two or three transactions of reads and writes over a
//! small label, and up to two single statements that commit as they run,
//! and interleaves their statements and commits on separate handles of one
//! graph, as a server's sessions do. Each transaction ends by making a node
//! of its own, so each one writes and its commit validates what it read.
//! Precision locking is on, as a server runs; on a third of the seeds the
//! restrictions' cap is nil, so each clause holds its label whole. What is
//! drawn: matched members' changes of a property the statement reads only
//! in what it returns, of one its predicate reads, and of one it never
//! reads; deletes under an anonymous hop and under a counted label; and
//! MERGEs and CREATEs between bound ends beside changes of those ends. One
//! seed in ten runs a hop over a relationship made after its snapshot and
//! deleted before its commit, which must refuse it; one in ten a hop beside
//! one made and deleted wholly after it, which must not. One in ten reads a
//! predicate beside a `SET` moving a member it read out of it, and one in ten
//! beside a `SET` moving a node it never read into it: each must refuse it.
//! A failure prints its seed.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// How many seeds are drawn. A seed runs about 28 statements: eight or nine
/// in the interleaved run, about as many again in the serial one, two graphs
/// of four statements, and two reads of their state. Each is a few
/// milliseconds in a debug build over a graph of a dozen nodes, about 85 ms
/// a seed, so the seeds run in about 17 s.
const SEEDS: u64 = 200;

/// The hop the scripted seeds read: an anonymous one.
const HOP: &str = "MATCH (f:Far {id: $i})-[:LINK]->(g) RETURN g.id AS id ORDER BY id";
/// A relationship made between two bound ends.
const MAKE_LINK: &str = "MATCH (f:Far {id: $i}) MATCH (g:Far {id: $j}) CREATE (f)-[:LINK]->(g)";
/// The relationships from one node to another, deleted.
const UNMAKE_LINK: &str = "MATCH (:Far {id: $i})-[r:LINK]->(:Far {id: $j}) DELETE r";
/// The node each transaction ends by making.
const LOG: &str = "CREATE (:Log {t: $t})";
/// What a delete under a range read refuses a commit as.
const RANGE_DELETE: &str = "store.a range read was refused by a delete of a row it read";
/// The predicate the scripted seeds read: a key's members in one state.
const IN_STATE: &str = "MATCH (f:Far) WHERE f.key = $k AND f.state = 's0' MATCH (a:Aside {id: 1}) SET a.total = a.total + f.id";
/// A member moved out of it.
const OUT_OF_STATE: &str = "MATCH (f:Far {id: $i}) SET f.state = 's9'";
/// A node of another label, which no statement of the label reads, moved into
/// it.
const INTO_STATE: &str = "MATCH (l:Log {t: -1}) SET l:Far, l.key = $k, l.state = 's0'";

/// SplitMix64: a seeded draw with no dependency.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// One statement and its parameters.
#[derive(Clone)]
struct Step {
    src: &'static str,
    params: BTreeMap<String, Value>,
}

fn step(src: &'static str, of: &[(&str, Value)]) -> Step {
    Step {
        src,
        params: of.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    }
}

/// A statement drawn from the reads and writes the transactions are made of.
/// `made` numbers the nodes the draws create. Relationships and the changes
/// beside them are drawn among four nodes, so they meet.
fn draw_step(d: &mut Draw, made: &mut i64) -> Step {
    let id = |d: &mut Draw| Value::Int(d.below(15) as i64);
    let near = |d: &mut Draw| Value::Int(d.below(4) as i64);
    let key = |d: &mut Draw| Value::Int(d.below(4) as i64);
    let state = |d: &mut Draw| Value::Str(format!("s{}", d.below(3)));
    match d.below(15) {
        0 => step("MATCH (f:Far) WHERE f.key = $k SET f.note = f.note + 1", &[("k", key(d))]),
        1 => step("MATCH (f:Far {id: $i}) SET f.key = $k", &[("i", id(d)), ("k", key(d))]),
        // A property no predicate reads, of a node a relationship is made
        // or merged on.
        2 => step("MATCH (f:Far {id: $i}) SET f.state = $s", &[("i", near(d)), ("s", state(d))]),
        3 => step("MATCH (f:Far) WHERE f.key = $k RETURN f.id AS id, f.note AS note ORDER BY id", &[("k", key(d))]),
        4 => {
            let i = 12 + *made;
            *made += 1;
            step("CREATE (:Far {id: $i, key: $k, note: 0, state: 's0'})", &[("i", Value::Int(i)), ("k", key(d))])
        }
        5 => step("MATCH (f:Far {id: $i}) DETACH DELETE f", &[("i", id(d))]),
        6 => step(
            "MATCH (f:Far) WHERE f.key = $k WITH sum(f.note) AS s MATCH (a:Aside {id: 1}) SET a.total = a.total + s",
            &[("k", key(d))],
        ),
        // A count of the label's members: a range a delete refuses.
        7 => step("MATCH (f:Far) RETURN count(f) AS c", &[]),
        8 => step("MATCH (f:Far {id: $i}) MATCH (g:Far {id: $j}) MERGE (f)-[:LINK]->(g)", &[("i", near(d)), ("j", near(d))]),
        // An anonymous hop.
        9 => step(HOP, &[("i", near(d))]),
        // Matched members' change of a property their predicate does not
        // read, which the next reads only in what it returns.
        10 => step("MATCH (f:Far) WHERE f.key = $k SET f.state = $s", &[("k", key(d)), ("s", state(d))]),
        11 => step(
            "MATCH (f:Far) WHERE f.key = $k MATCH (a:Aside {id: 1}) SET a.total = a.total + 1 RETURN f.state AS s ORDER BY s",
            &[("k", key(d))],
        ),
        12 => step(MAKE_LINK, &[("i", near(d)), ("j", near(d))]),
        // A delete under an anonymous hop.
        13 => step("MATCH (:Far {id: $i})-[r:LINK]->() DELETE r", &[("i", near(d))]),
        // A range predicate, whose property step 0 changes on members it
        // keeps true.
        _ => step(
            "MATCH (f:Far) WHERE f.key = $k AND f.note >= 1 MATCH (a:Aside {id: 1}) SET a.total = a.total + f.id",
            &[("k", key(d))],
        ),
    }
}

/// A statement that commits as it runs: a relationship made or deleted, or
/// a property no predicate reads changed, among the four nodes the
/// relationships are drawn among.
fn draw_single(d: &mut Draw) -> Step {
    let near = |d: &mut Draw| Value::Int(d.below(4) as i64);
    match d.below(3) {
        0 => step(MAKE_LINK, &[("i", near(d)), ("j", near(d))]),
        1 => step("MATCH (:Far {id: $i})-[r:LINK]->() DELETE r", &[("i", near(d))]),
        _ => step("MATCH (f:Far {id: $i}) SET f.state = 's9'", &[("i", near(d))]),
    }
}

/// Twelve `Far`s keyed 0 to 3, one `Aside`, one `Log` and one `LINK`, so no
/// draw makes a name.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(0, 11) AS i CREATE (:Far {id: i, key: i % 4, note: 0, state: 's0'})",
        "CREATE (:Aside {id: 1, total: 0})",
        "CREATE (:Log {t: -1})",
        "MATCH (a:Far {id: 0}), (b:Far {id: 1}) CREATE (a)-[:LINK]->(b)",
    ] {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
        run_query(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {q}: {e:?}"));
    }
    g.set_precision_locking(true);
    g
}

/// `step` in `txn` on `g`: the transaction back, and the rows or the error.
fn run_step(g: &Graph, txn: GraphTxn, step: &Step) -> (GraphTxn, Result<Vec<Vec<Value>>, String>) {
    let stmt = parse_statement(step.src).unwrap_or_else(|e| panic!("parse {}: {e}", step.src));
    let (txn, r) = g.with_txn(txn, || run_query(g, &stmt, step.params.clone()));
    (txn, r.map(|q| q.rows).map_err(|e| format!("{e:?}")))
}

/// What `g` holds, each node and relationship as text, sorted.
fn state(g: &Graph) -> Vec<String> {
    let mut out = Vec::new();
    for q in [
        "MATCH (n) RETURN labels(n) AS l, properties(n) AS p",
        "MATCH (a)-[r]->(b) RETURN labels(a) AS la, a.id AS a, type(r) AS t, labels(b) AS lb, b.id AS b, properties(r) AS p",
    ] {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
        for row in run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {q}: {e:?}")).rows {
            out.push(format!("{row:?}"));
        }
    }
    out.sort();
    out
}

/// What a seed runs: each transaction's statements, which of them are
/// single statements that commit as they run, and the transactions its
/// first picks take, the rest drawn.
struct Plan {
    steps: Vec<Vec<Step>>,
    single: Vec<bool>,
    script: Vec<usize>,
    /// For a scripted seed: whether its first transaction must commit.
    commits: Option<bool>,
    /// For a scripted seed: what its first transaction runs beside.
    what: &'static str,
}

/// The seed's plan. One seed in ten (`seed % 10 == 0`): a transaction reads
/// a node, a relationship is made from a node and committed, the
/// transaction's anonymous hop from that node reads it, it is deleted and
/// committed, and the transaction commits: refused, as the hop read the row
/// deleted. One in ten (`5`): the hop reads first, and the relationship is
/// made and deleted after it: the transaction commits. One in ten (`2`): a
/// transaction reads a key's members in one state, a member it read is moved
/// out of the state and committed, and the transaction commits: refused by
/// what it read. One in ten (`7`): as `2`, with a node it never read moved
/// into the state: refused by the predicate. The rest: drawn.
fn plan(seed: u64, d: &mut Draw) -> Plan {
    let log = |t: usize| step(LOG, &[("t", Value::Int(t as i64))]);
    if seed % 10 == 2 || seed % 10 == 7 {
        let k = d.below(4) as i64;
        let read = step(IN_STATE, &[("k", Value::Int(k))]);
        let (moved, what) = if seed % 10 == 2 {
            let member = step(OUT_OF_STATE, &[("i", Value::Int(k + 4 * d.below(3) as i64))]);
            (member, "the predicate's transaction beside a member it read moved out of it")
        } else {
            let node = step(INTO_STATE, &[("k", Value::Int(k))]);
            (node, "the predicate's transaction beside a node it never read moved into it")
        };
        return Plan {
            steps: vec![vec![read, log(0)], vec![moved]],
            single: vec![false, true],
            script: vec![0, 1, 0, 0],
            commits: Some(false),
            what,
        };
    }
    if seed.is_multiple_of(10) || seed % 10 == 5 {
        let (h, x) = (Value::Int(1 + d.below(3) as i64), Value::Int(4 + d.below(4) as i64));
        let hop = step(HOP, &[("i", h.clone())]);
        let make = step(MAKE_LINK, &[("i", h.clone()), ("j", x.clone())]);
        let unmake = step(UNMAKE_LINK, &[("i", h), ("j", x)]);
        return if seed.is_multiple_of(10) {
            Plan {
                steps: vec![vec![step("MATCH (a:Aside {id: 1}) RETURN a.total AS t", &[]), hop, log(0)], vec![make], vec![unmake]],
                single: vec![false, true, true],
                script: vec![0, 1, 0, 2, 0, 0],
                commits: Some(false),
                what: "the hop's transaction beside a relationship it read, deleted",
            }
        } else {
            Plan {
                steps: vec![vec![hop, log(0)], vec![make], vec![unmake]],
                single: vec![false, true, true],
                script: vec![0, 1, 2, 0, 0],
                commits: Some(true),
                what: "the hop's transaction beside a relationship made and deleted after it",
            }
        };
    }
    let mut made = 0i64;
    let n = 2 + d.below(2) as usize;
    let mut steps: Vec<Vec<Step>> = (0..n)
        .map(|t| {
            let mut s: Vec<Step> = (0..1 + d.below(3)).map(|_| draw_step(d, &mut made)).collect();
            s.push(log(t));
            s
        })
        .collect();
    let mut single = vec![false; n];
    for _ in 0..d.below(3) {
        steps.push(vec![draw_single(d)]);
        single.push(true);
    }
    Plan {
        steps,
        single,
        script: Vec::new(),
        commits: None,
        what: "",
    }
}

#[test]
fn committed_transactions_replay_in_commit_order_to_the_same_rows_and_state() {
    let (mut committed, mut refused, mut failed, mut by_delete) = (0u64, 0u64, 0u64, 0u64);
    for seed in 0..SEEDS {
        let mut d = Draw(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) ^ 0x2522);
        let Plan {
            steps: plans,
            single,
            script,
            commits,
            what,
        } = plan(seed, &mut d);
        let n = plans.len();

        // The interleaved run: each transaction on its own handle, its
        // clauses holding their labels whole past a cap of nil on a third of
        // the seeds.
        let g = Arc::new(graph());
        if seed % 3 == 1 {
            g.set_restrictions_cap_for_test(0);
        }
        let handles: Vec<Arc<Graph>> = (0..n).map(|_| Arc::clone(&g)).collect();
        let mut txns: Vec<Option<GraphTxn>> = (0..n).map(|_| None).collect();
        let mut next: Vec<usize> = vec![0; n];
        let mut done: Vec<bool> = vec![false; n];
        let mut outcome: Vec<Option<bool>> = vec![None; n];
        let mut answered: Vec<Vec<Vec<Vec<Value>>>> = vec![Vec::new(); n];
        let mut order: Vec<usize> = Vec::new();
        let mut schedule: Vec<String> = Vec::new();
        let mut picks = 0usize;
        loop {
            let live: Vec<usize> = (0..n).filter(|&t| !done[t]).collect();
            if live.is_empty() {
                break;
            }
            let t = match script.get(picks) {
                Some(&t) => t,
                None => live[d.below(live.len() as u64) as usize],
            };
            picks += 1;
            assert!(!done[t], "seed {seed}: the script picks t{t}, which is done");
            let h = &handles[t];
            let mut txn = txns[t].take().unwrap_or_else(|| h.open_txn());
            if next[t] < plans[t].len() {
                let s = &plans[t][next[t]];
                schedule.push(format!("t{t}: {} {:?}", s.src, s.params));
                let (back, r) = run_step(h, txn, s);
                txn = back;
                next[t] += 1;
                match r {
                    Ok(rows) => answered[t].push(rows),
                    Err(e) => {
                        schedule.push(format!("t{t}: failed: {e}"));
                        h.rollback_owned(txn);
                        done[t] = true;
                        failed += 1;
                        continue;
                    }
                }
                // A single statement commits as it runs.
                if !single[t] {
                    txns[t] = Some(txn);
                    continue;
                }
            }
            schedule.push(format!("t{t}: commit"));
            let (r, c) = engram_observe::with_counters(|| h.commit_owned(txn));
            by_delete += c.get(RANGE_DELETE).copied().unwrap_or(0);
            match r {
                Ok(()) => {
                    order.push(t);
                    committed += 1;
                    outcome[t] = Some(true);
                }
                Err(GraphError::TxnConflict) => {
                    refused += 1;
                    outcome[t] = Some(false);
                }
                Err(e) => panic!("seed {seed}: t{t}'s commit failed otherwise than by a conflict: {e:?}\n{}", schedule.join("\n")),
            }
            done[t] = true;
        }
        if let Some(want) = commits {
            assert_eq!(
                outcome[0],
                Some(want),
                "seed {seed}: {what}\n{}",
                schedule.join("\n")
            );
        }

        // The committed ones, one at a time in commit order.
        let serial = graph();
        for &t in &order {
            let mut txn = serial.open_txn();
            for (i, s) in plans[t].iter().enumerate() {
                let (back, r) = run_step(&serial, txn, s);
                txn = back;
                let rows = r.unwrap_or_else(|e| {
                    panic!("seed {seed}: t{t}'s statement {i} failed in the serial run: {e}\n{}", schedule.join("\n"))
                });
                assert_eq!(
                    rows, answered[t][i],
                    "seed {seed}: t{t}'s statement {i} ({}) answered otherwise in commit order {order:?}\n{}",
                    s.src,
                    schedule.join("\n")
                );
            }
            serial
                .commit_owned(txn)
                .unwrap_or_else(|e| panic!("seed {seed}: t{t} alone was refused: {e:?}"));
        }
        assert_eq!(
            state(&g),
            state(&serial),
            "seed {seed}: the state differs from commit order {order:?}\n{}",
            schedule.join("\n")
        );
    }
    println!(
        "{SEEDS} seeds: {committed} transactions committed, {refused} refused ({by_delete} by a delete under a range), \
         {failed} failed a statement"
    );
    assert!(committed >= SEEDS / 2, "the seeds commit: {committed}");
    assert!(by_delete >= 1, "a delete under a range refused a commit");
}
