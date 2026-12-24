// Real threads: a reordered round's transactions commit each on a thread of
// its own, held in their windows and released in turn.
#![allow(clippy::disallowed_methods)]
//! The property-column cache answers as a walk does under any mix of writes:
//! the differential the commit-time re-stamp waited for (Fix 93, "opt-in
//! until it has a differential of its own"), and the fold rides on it
//! (ledger L-2217).
//!
//! Each round makes a random write — a property set, nulled or removed, a
//! node created or deleted, a label added or removed, a MERGE, a batch, two
//! statements in one transaction, a write to a label no column reads, or a
//! write outside any transaction — to two graphs, one with the cache, the
//! re-stamp and the fold on, one with the cache off, and then asks both four
//! columnar reads. Any column the cache serves stale is an answer apart.
//!
//! The seeds `..._with_steps_out_of_stamp_order_...` add a round kind, a
//! quarter of their rounds (ledger L-2545): two or three transactions, each
//! begun once the one before it is held in its commit window, its rows
//! visible and its step not taken, so each is stamped after the one before;
//! then released so that they take their steps out of the order of their
//! stamps, two in reverse and three in a random order. Each writes one node
//! every transaction of the round writes, and a random write besides, as
//! the plain rounds' writes go. Their nodes are resolved to ids on each
//! graph before the first transaction begins and written by id, so none of
//! them reads the graph while another is held in its window. The graph
//! without the cache applies the ones that committed in stamp order, one
//! after another: the same history. After the last step the four reads are
//! asked, and so are a seek of a declared index, a seek of a key no index is
//! declared over, a seek of a composite index, the label's membership and a
//! relationship population, which those seeds' corpus adds. The first three
//! seeds draw nothing for the kind, so their rounds are as they were.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, GraphError, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

#[path = "support/held_commits.rs"]
mod held_commits;

use held_commits::{
    COMPOSITE, Commit, MEMBERSHIP, POPULATION, RANGE, STEPPED_OUT_OF_ORDER, STRUCTURES, any_of, commit_held_and_step_in,
    count_of, in_txn,
};

const READS: [&str; 4] = [
    "MATCH (a:A) WHERE a.q IS NULL AND coalesce(a.p, 0) >= 3 RETURN count(a) AS n",
    "MATCH (a:A) RETURN sum(a.p) AS s, count(a.q) AS q, count(a.r) AS r",
    "MATCH (a:A) RETURN a.r AS r, count(*) AS n ORDER BY r",
    "MATCH (a:A) RETURN a.i AS i, a.p AS p, a.r AS r ORDER BY i LIMIT 40",
];

const START: i64 = 1_500;

/// The reads of the structures that catch up from a log, after a reordered
/// round, each with the counters a read through it moves; in the order of
/// `STRUCTURES`. `p` is declared, `i` is not (the rounds' map seeks build
/// its label's index), and `(r, q)` is a declared composite.
const STRUCTURE_READS: [(&str, &[&str]); 5] = [
    ("MATCH (a:A) WHERE a.p = 3 RETURN count(a) AS n", &RANGE),
    ("MATCH (a:A) WHERE a.i = 77 RETURN count(a) AS n, sum(a.p) AS p", &RANGE),
    ("MATCH (a:A {r: 'red', q: 'x'}) RETURN count(a) AS n", &COMPOSITE),
    ("MATCH (a:A) RETURN a.i AS i ORDER BY i", &MEMBERSHIP),
    ("MATCH (a)-[l:L]->(b) RETURN count(l) AS n, sum(l.w) AS w", &POPULATION),
];

/// Every order three commits can take their steps in.
const PERMUTATIONS: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];

/// Whether a seed's rounds may commit their transactions with their steps
/// out of stamp order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reorder {
    /// Never, and nothing drawn for it: the first three seeds' rounds.
    Never,
    /// A quarter of the rounds, over a corpus with a declared index, a
    /// declared composite and relationships.
    AQuarter,
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"))
        .rows
}

fn stmt(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"));
}

/// The corpus, and with `extras` a declared index over `p`, a declared
/// composite over `(r, q)` and an `:L` relationship from every tenth `:A`.
fn corpus(cache: bool, extras: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if cache {
        g.set_prop_column_restamp(true);
        g.set_prop_column_fold(true); // fold-lever line
    } else {
        g.set_prop_column_budget(0);
    }
    run(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:A {{i: i, p: CASE WHEN i % 9 = 0 THEN null ELSE i % 5 END, \
             q: CASE WHEN i % 5 = 1 THEN null ELSE 'x' END, r: ['red', 'green', 'blue'][i % 3]}})",
            START - 1
        ),
    );
    run(&g, "UNWIND range(0, 299) AS i CREATE (:B {i: 10000 + i, p: i % 7, r: 'blue'})");
    if extras {
        stmt(&g, "CREATE INDEX a_p FOR (a:A) ON (a.p)");
        stmt(&g, "CREATE INDEX a_r_q FOR (a:A) ON (a.r, a.q)");
        run(&g, "MATCH (a:A) WHERE a.i % 10 = 0 MATCH (b:B {i: 10000 + a.i % 300}) CREATE (a)-[:L {w: a.i}]->(b)");
    }
    g
}

/// A xorshift: the rounds are the same on every run of a seed.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> i64 {
        (self.next() % n) as i64
    }
}

/// One random write: one statement or two, and whether it runs in a
/// transaction of its own, as the server runs every statement.
fn write(rng: &mut Rng, round: i64) -> (Vec<String>, bool) {
    let a = rng.below(START as u64 + 40);
    let b = 10000 + rng.below(300);
    let p = match rng.below(4) {
        0 => "null".to_string(),
        1 => format!("{}.5", rng.below(6)),
        _ => rng.below(7).to_string(),
    };
    let one = match rng.below(14) {
        0 => format!("MATCH (a:A {{i: {a}}}) SET a.p = {p}"),
        1 => format!("MATCH (a:A {{i: {a}}}) REMOVE a.q"),
        2 => format!("MATCH (a:A {{i: {a}}}) SET a.q = 'y'"),
        3 => format!("MATCH (a:A {{i: {a}}}) SET a.r = ['red', 'green', 'blue', 'gold'][{}]", rng.below(4)),
        4 => format!("CREATE (:A {{i: {}, p: {p}, r: 'gold'}})", 20000 + round),
        5 => format!("MATCH (a:A {{i: {a}}}) DETACH DELETE a"),
        6 => format!("MATCH (b:B {{i: {b}}}) SET b:A"),
        7 => format!("MATCH (a:A {{i: {a}}}) REMOVE a:A"),
        8 => format!("MERGE (a:A {{i: {}}}) ON CREATE SET a.p = {p} ON MATCH SET a.p = 1", 30000 + rng.below(20)),
        9 => format!("UNWIND range({a}, {}) AS k MATCH (a:A {{i: k}}) SET a.p = {p}", a + rng.below(30)),
        10 => format!("MATCH (a:A {{i: {a}}}) SET a += {{p: {p}, q: 'z'}}"),
        11 => format!("MATCH (a:A {{i: {a}}}) SET a = {{i: {a}, r: 'gold'}}"),
        12 => format!("CREATE (:Other {{p: {p}}})"),
        _ => format!("MATCH (a:A {{i: {a}}}) FOREACH (x IN [1] | SET a.p = {p})"),
    };
    let mut stmts = vec![one];
    if rng.below(6) == 0 {
        stmts.push(format!("MATCH (a:A {{i: {}}}) SET a.p = {}", rng.below(START as u64), rng.below(5)));
    }
    // About one round in ten runs outside a transaction: the direct path.
    let txn = rng.below(10) != 0 || stmts.len() > 1;
    (stmts, txn)
}

fn apply(g: &Graph, stmts: &[String], txn: bool) {
    if txn {
        g.begin_txn().expect("begin");
        for s in stmts {
            stmt(g, s);
        }
        g.commit_txn().expect("commit");
    } else {
        for s in stmts {
            stmt(g, s);
        }
    }
}

/// A write of a reordered round, its nodes named by `i`. Each is resolved to
/// ids on each graph before any of the round's transactions begins, and
/// written by id, so no transaction reads the graph while another is held in
/// its window: what it writes does not hang on what a read in a window
/// answers.
#[derive(Clone, Debug)]
enum ById {
    /// Set a property of the `:A` node `i`, or remove it with `Null`.
    Set(i64, &'static str, Value),
    /// Give the `:B` node `i` the label `A`.
    Label(i64),
    /// Take the label `A` from the `:A` node `i`.
    Unlabel(i64),
    /// Delete the `:A` node `i` and its relationships.
    Delete(i64),
    /// Create an `:A` node `i` with `p`.
    Create(i64, Value),
    /// Link the `:A` node `i` to the `:B` node `j`, of weight `w`.
    Link(i64, i64, i64),
    /// Delete the `:L` relationships out of the `:A` node `i`.
    Unlink(i64),
}

impl ById {
    /// The `:A` node it names, if any.
    fn a_node(&self) -> Option<i64> {
        match self {
            ById::Set(i, _, _) | ById::Unlabel(i) | ById::Delete(i) | ById::Link(i, _, _) | ById::Unlink(i) => Some(*i),
            ById::Label(_) | ById::Create(_, _) => None,
        }
    }

    /// Whether no other write of its round may name its node: a node
    /// deleted, or relationships deleted, while another transaction writes it
    /// would make that transaction's write fail on one graph's history and
    /// not on the other's.
    fn alone(&self) -> bool {
        matches!(self, ById::Delete(_) | ById::Unlink(_))
    }
}

/// A [`ById`] resolved on one graph.
#[derive(Clone, Debug)]
enum Resolved {
    Set(u64, &'static str, Value),
    Label(u64),
    Unlabel(u64),
    Delete(u64),
    Create(i64, Value),
    Link(u64, u64, i64),
    Unlink(Vec<u64>),
}

const COLOURS: [&str; 4] = ["red", "green", "blue", "gold"];

fn value_p(rng: &mut Rng) -> Value {
    match rng.below(4) {
        0 => Value::Null,
        1 => Value::Float(0.5 + rng.below(6) as f64),
        _ => Value::Int(rng.below(7)),
    }
}

/// One transaction of a reordered round: a write of `shared`'s `p`, which
/// every transaction of the round makes, and a random write as `write` makes
/// them, by id; `made` is the `i` of a node it creates.
fn write_by_id(rng: &mut Rng, shared: i64, made: i64) -> Vec<ById> {
    let mut ops = vec![ById::Set(shared, "p", value_p(rng))];
    let a = rng.below(START as u64 + 40);
    let p = value_p(rng);
    match rng.below(12) {
        0 => ops.push(ById::Set(a, "p", p)),
        1 => ops.push(ById::Set(a, "q", Value::Null)),
        2 => ops.push(ById::Set(a, "q", Value::Str("y".into()))),
        3 => ops.push(ById::Set(a, "r", Value::Str(COLOURS[rng.below(4) as usize].into()))),
        4 => ops.push(ById::Create(made, p)),
        5 => ops.push(ById::Delete(a)),
        6 => ops.push(ById::Label(10000 + rng.below(300))),
        7 => ops.push(ById::Unlabel(a)),
        8 => {
            let to = a + rng.below(30);
            ops.extend((a..=to).map(|k| ById::Set(k, "p", p.clone())));
        }
        9 => ops.extend([ById::Set(a, "p", p), ById::Set(a, "q", Value::Str("z".into()))]),
        10 => ops.push(ById::Link(rng.below(START as u64), 10000 + rng.below(300), rng.below(1000))),
        _ => ops.push(ById::Unlink(10 * rng.below(START as u64 / 10))),
    }
    if rng.below(6) == 0 {
        ops.push(ById::Set(rng.below(START as u64), "p", Value::Int(rng.below(5))));
    }
    ops
}

/// The ids `src`, given `$i`, answers on `g`.
fn ids_of(g: &Graph, src: &str, i: i64) -> Vec<u64> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::from([("i".to_string(), Value::Int(i))]))
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"))
        .rows
        .iter()
        .map(|r| match r.as_slice() {
            [Value::Int(id)] => *id as u64,
            other => panic!("{src}: not an id: {other:?}"),
        })
        .collect()
}

/// `txs` resolved on `g`, which no transaction of the round has written yet.
/// A write whose node is not there is dropped: the graphs hold the same
/// nodes, so it is dropped on both.
fn resolve(g: &Graph, txs: &[Vec<ById>]) -> Vec<Vec<Resolved>> {
    let a = |i: i64| ids_of(g, "MATCH (a:A {i: $i}) RETURN id(a) AS id", i).first().copied();
    let b = |i: i64| ids_of(g, "MATCH (b:B {i: $i}) RETURN id(b) AS id", i).first().copied();
    txs.iter()
        .map(|ops| {
            ops.iter()
                .filter_map(|op| match op {
                    ById::Set(i, k, v) => a(*i).map(|id| Resolved::Set(id, k, v.clone())),
                    ById::Label(i) => b(*i).map(Resolved::Label),
                    ById::Unlabel(i) => a(*i).map(Resolved::Unlabel),
                    ById::Delete(i) => a(*i).map(Resolved::Delete),
                    ById::Create(i, p) => Some(Resolved::Create(*i, p.clone())),
                    ById::Link(i, j, w) => match (a(*i), b(*j)) {
                        (Some(src), Some(dst)) => Some(Resolved::Link(src, dst, *w)),
                        _ => None,
                    },
                    ById::Unlink(i) => {
                        let rels = ids_of(g, "MATCH (a:A {i: $i})-[l:L]->() RETURN id(l) AS id ORDER BY id", *i);
                        (!rels.is_empty()).then_some(Resolved::Unlink(rels))
                    }
                })
                .collect()
        })
        .collect()
}

/// Write `ops` on `g`, in the transaction installed on this thread.
fn write_ids(g: &Graph, ops: &[Resolved]) -> Result<(), GraphError> {
    let label = || vec!["A".to_string()];
    for op in ops {
        match op {
            Resolved::Set(id, k, v) => g.set_prop(true, *id, k, v)?,
            Resolved::Label(id) => g.add_labels(*id, &label())?,
            Resolved::Unlabel(id) => g.remove_labels(*id, &label())?,
            Resolved::Delete(id) => g.delete_node(*id, true)?,
            Resolved::Create(i, p) => {
                let mut props = BTreeMap::from([("i".to_string(), Value::Int(*i)), ("r".to_string(), Value::Str("gold".into()))]);
                if !matches!(p, Value::Null) {
                    props.insert("p".to_string(), p.clone());
                }
                g.create_node(&label(), &props)?;
            }
            Resolved::Link(src, dst, w) => {
                g.create_rel(*src, "L", *dst, &BTreeMap::from([("w".to_string(), Value::Int(*w))]))?;
            }
            Resolved::Unlink(rels) => {
                for r in rels {
                    g.delete_rel(*r)?;
                }
            }
        }
    }
    Ok(())
}

/// What the reordered rounds of a seed did.
#[derive(Default)]
struct Reordered {
    rounds: u64,
    /// The commits counted as stepping after a later-stamped one.
    stepped: u64,
    /// The transactions refused at their commit, applied to neither graph.
    refused: u64,
    /// How many reads of each structure went through it.
    through: BTreeMap<&'static str, u64>,
}

/// One reordered round: two or three transactions, each writing one node
/// every one of them writes and a random write besides, resolved to ids
/// before the first begins and written by id; held, then released out of
/// stamp order; the ones that committed applied to `oracle` in stamp order.
/// Answers the round's writes and the order their steps took.
fn reordered_round(
    g: &Graph,
    oracle: &Graph,
    rng: &mut Rng,
    round: i64,
    rounds: i64,
    tally: &mut Reordered,
) -> (Vec<Vec<ById>>, Vec<usize>) {
    let n: i64 = if rng.below(3) == 0 { 3 } else { 2 };
    let shared = rng.below(START as u64);
    // Its own number for a node it creates, past every plain round's.
    let mut txs: Vec<Vec<ById>> = (0..n).map(|k| write_by_id(rng, shared, 20000 + rounds + round * 3 + k)).collect();
    // A write that must be alone in its round drops out where another names
    // its node.
    let mut named: BTreeMap<i64, usize> = BTreeMap::new();
    for i in txs.iter().flatten().filter_map(ById::a_node) {
        *named.entry(i).or_insert(0) += 1;
    }
    for ops in &mut txs {
        ops.retain(|op| !op.alone() || op.a_node().is_none_or(|i| named[&i] == 1));
    }
    let order: Vec<usize> = if n == 2 { vec![1, 0] } else { PERMUTATIONS[rng.below(6) as usize].to_vec() };
    // Both graphs' ids, read before any transaction of the round begins.
    let mine = resolve(g, &txs);
    let theirs = resolve(oracle, &txs);
    type Held<'a> = Box<dyn Fn(&Graph) -> Result<(), String> + Sync + 'a>;
    let mut commits: Vec<Held<'_>> = Vec::with_capacity(mine.len());
    for ops in &mine {
        commits.push(Box::new(move |g: &Graph| in_txn(g, || write_ids(g, ops))));
    }
    let refs: Vec<Commit<'_>> = commits.iter().map(|c| &**c).collect();
    let held = commit_held_and_step_in(g, &refs, &order, |_, _| {});
    tally.rounds += 1;
    for (k, (ops, h)) in theirs.iter().zip(&held).enumerate() {
        tally.stepped += count_of(&h.counters, STEPPED_OUT_OF_ORDER);
        match &h.outcome {
            Some(Ok(())) => in_txn(oracle, || write_ids(oracle, ops))
                .unwrap_or_else(|e| panic!("round {round}: transaction {k} {:?} on the oracle: {e}", txs[k])),
            Some(Err(e)) if e.starts_with("commit: ") => tally.refused += 1,
            other => panic!("round {round}: transaction {k} {:?} failed before its commit: {other:?}", txs[k]),
        }
    }
    for (name, (read, of)) in STRUCTURES.iter().zip(STRUCTURE_READS) {
        let (got, c) = engram_observe::with_counters(|| run(g, read));
        if any_of(&c, of) > 0 {
            *tally.through.entry(*name).or_insert(0) += 1;
        }
        assert_eq!(got, run(oracle, read), "round {round}, after {txs:?} stepped in the order {order:?}: {name}: `{read}`");
    }
    (txs, order)
}

fn differential(seed: u64, rounds: i64) {
    differential_reordering(seed, rounds, Reorder::Never);
}

fn differential_reordering(seed: u64, rounds: i64, reorder: Reorder) {
    let extras = reorder == Reorder::AQuarter;
    let g = corpus(true, extras);
    let oracle = corpus(false, extras);
    let mut rng = Rng(seed);
    let mut served = 0u64;
    let mut folded = 0u64;
    let mut reordered = Reordered::default();
    for read in READS {
        run(&g, read);
    }
    for round in 0..rounds {
        // Drawn only where the seed reorders, so the first three seeds'
        // rounds are as they were.
        if reorder == Reorder::AQuarter && rng.below(4) == 0 {
            let (txs, order) = reordered_round(&g, &oracle, &mut rng, round, rounds, &mut reordered);
            for read in READS {
                let (got, t) = engram_observe::with_trace(|| run(&g, read));
                let c = t.counters();
                served += c.get("graph.property column served").copied().unwrap_or(0);
                folded += c.get("graph.property column folded its pending delta").copied().unwrap_or(0);
                assert_eq!(
                    got,
                    run(&oracle, read),
                    "seed {seed}, round {round}, after {txs:?} stepped in the order {order:?}: `{read}`"
                );
            }
            continue;
        }
        let (stmts, txn) = write(&mut rng, round);
        apply(&g, &stmts, txn);
        apply(&oracle, &stmts, txn);
        for read in READS {
            let (got, t) = engram_observe::with_trace(|| run(&g, read));
            let c = t.counters();
            served += c.get("graph.property column served").copied().unwrap_or(0);
            folded += c.get("graph.property column folded its pending delta").copied().unwrap_or(0);
            assert_eq!(got, run(&oracle, read), "seed {seed}, round {round}, after {stmts:?} (txn {txn}): `{read}`");
        }
    }
    // The canaries: the cache served, and folded, or nothing was tested.
    assert!(served > rounds as u64, "seed {seed}: the cache served {served} reads");
    assert!(folded > rounds as u64 / 4, "seed {seed}: {folded} folds");
    if reorder == Reorder::AQuarter {
        eprintln!(
            "seed {seed}: {} reordered round(s), {} commit(s) stepped after a later-stamped one, {} refused; reads \
             through each structure {:?}",
            reordered.rounds, reordered.stepped, reordered.refused, reordered.through
        );
        // And the steps were out of stamp order, or the reordering was not
        // tested.
        assert!(
            reordered.stepped > reordered.rounds / 2,
            "seed {seed}: {} commit(s) stepped after a later-stamped one in {} reordered rounds",
            reordered.stepped,
            reordered.rounds
        );
        let never: Vec<&str> =
            STRUCTURES.iter().copied().filter(|s| reordered.through.get(s).copied().unwrap_or(0) == 0).collect();
        assert!(never.is_empty(), "seed {seed}: no read went through {never:?}, so they were not tested");
    }
}

#[test]
fn the_column_cache_answers_as_a_walk_under_random_writes_seed_1() {
    differential(0x9E37_79B9_7F4A_7C15, 400);
}

#[test]
fn the_column_cache_answers_as_a_walk_under_random_writes_seed_2() {
    differential(0xD1B5_4A32_D192_ED03, 400);
}

#[test]
fn the_column_cache_answers_as_a_walk_under_random_writes_seed_3() {
    differential(0x2545_F491_4F6C_DD1D, 400);
}

#[test]
fn the_column_cache_answers_as_a_walk_under_random_writes_with_steps_out_of_stamp_order_seed_1() {
    differential_reordering(0x3C6E_F372_FE94_F82B, 400, Reorder::AQuarter);
}

#[test]
fn the_column_cache_answers_as_a_walk_under_random_writes_with_steps_out_of_stamp_order_seed_2() {
    differential_reordering(0xA54F_F53A_5F1D_36F1, 400, Reorder::AQuarter);
}

#[test]
fn the_column_cache_answers_as_a_walk_under_random_writes_with_steps_out_of_stamp_order_seed_3() {
    differential_reordering(0x510E_527F_ADE6_82D1, 400, Reorder::AQuarter);
}
