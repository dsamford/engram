#![allow(clippy::disallowed_methods)]
//! What encryption at rest costs a STATEMENT (security milestone §8.1, P2):
//! Cypher writes and reads on a graph whose store seals at rest, against one
//! whose store does not — one binary, rounds interleaved, medians with their
//! range. The store-level measurement (`engram-store/tests/at_rest_cost.rs`)
//! isolates the seal; this is what a client pays for it.
//!
//! Ignored by default — a measurement, not a gate:
//!
//! ```text
//! cargo test --release -p engram-graph --test at_rest_statement_cost -- --ignored --nocapture
//! ```
//!
//! # The keyed schema dictionary (P10)
//!
//! On a store that seals at rest, a new graph keys its schema dictionary by a
//! keyed hash of each name (security milestone §12, decision 7). The budget
//! is zero on the hot path: the graph's lock-free name-to-token cache fronts
//! the dictionary, so a name is hashed only when the cache misses it. Two
//! arms, both on a store that seals at rest and both recovered from their
//! log, so they differ in the dictionary alone:
//!
//! - **keyed**: the corpus written on a store that seals, so its dictionary
//!   is keyed;
//! - **plain**: the same corpus written on a store that does not, then opened
//!   by one that seals and opts it in, which keeps a dictionary written
//!   before the keyed form as it was.
//!
//! Arm identity both ways, on a fresh graph's first statement, whose cache
//! misses every name it looks up: the keyed arm hashes names and the plain
//! arm hashes none and says it kept its plaintext dictionary. A label nobody
//! wrote has no token for the cache to hold, so a statement naming one
//! hashes it every time; the measurement prints that too.
//! [`a_warm_keyed_dictionary_hashes_no_name_per_statement`], in the ordinary
//! suite, asserts that and that a warm graph's statements hash no name in
//! either arm; [`what_a_keyed_dictionary_costs_a_name_heavy_statement`] times
//! the warm statement:
//!
//! ```text
//! cargo test --release -p engram-graph --test at_rest_statement_cost -- --ignored --exact \
//!   what_a_keyed_dictionary_costs_a_name_heavy_statement --nocapture
//! ```

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const N: usize = 5_000;
const ROUNDS: usize = 5;

fn at_rest() -> Arc<AtRest> {
    let rng = Arc::new(SystemKeyRng::new());
    AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    )
}

fn run(g: &Graph, q: &str) {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new()).expect("runs");
}

/// Per-statement nanoseconds for N creates, then N point reads.
fn arm(store: Store) -> (f64, f64) {
    let g = Graph::new(store, Realm(1), Namespace(1));
    let t = Instant::now();
    for i in 0..N {
        run(&g, &format!("CREATE (:Person {{id: {i}, name: 'person-{i}', email: 'p{i}@example.com', age: {}}})", i % 90));
    }
    let w = t.elapsed().as_nanos() as f64 / N as f64;
    let t = Instant::now();
    for i in 0..N {
        run(&g, &format!("MATCH (n:Person {{id: {}}}) RETURN n.name, n.email", (i * 7919) % N));
    }
    let r = t.elapsed().as_nanos() as f64 / N as f64;
    (w, r)
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(f64::total_cmp);
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

#[test]
#[ignore]
fn what_encryption_at_rest_costs_a_statement() {
    let ar = at_rest();
    let (mut w_off, mut w_on, mut r_off, mut r_on) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for round in 0..ROUNDS {
        for on in if round % 2 == 0 { [false, true] } else { [true, false] } {
            let (w, r) = arm(if on { Store::with_at_rest(Arc::clone(&ar)) } else { Store::new() });
            if on {
                w_on.push(w);
                r_on.push(r);
            } else {
                w_off.push(w);
                r_off.push(r);
            }
        }
    }
    for (what, off, on) in [("CREATE", w_off, w_on), ("point MATCH", r_off, r_on)] {
        let ((mo, lo, ho), (mn, ln, hn)) = (median(off), median(on));
        println!(
            "{what:<12} off {mo:>8.0} ns [{lo:.0}–{ho:.0}]   on {mn:>8.0} ns [{ln:.0}–{hn:.0}]   delta {:+.1}%",
            (mn / mo - 1.0) * 100.0
        );
    }
}

// ─── The keyed schema dictionary (P10) ──────────────────────────────────────

/// The store's count of schema names a keyed dictionary hashed.
const HASHED: &str = "store.schema names hashed";
/// What a graph says once, when it keeps a dictionary written before the
/// keyed form.
const KEPT_PLAIN: &str = "graph.a plaintext schema dictionary was kept";

/// Fourteen properties of three labels and two relationship types, every one
/// of them named by one statement.
const NAME_HEAVY: &str = "MATCH (a:Person {id: $id})-[k:KNOWS]->(b:Person)-[l:LIKES]->(m:Message) \
     RETURN a.firstName, a.lastName, a.email, a.age, a.city, a.country, b.firstName, b.browser, b.ip, \
     k.since, l.at, m.content, m.lang, m.length";

/// Writes naming what the corpus named, and nothing new.
const WRITES: [&str; 2] = [
    "MATCH (a:Person {id: $id}) SET a.age = $age, a.city = 'moved'",
    "CREATE (:Person:Member {id: $fresh, firstName: 'n', joined: 3})-[:LIKES {at: 0}]->(:Message:Post {id: $fresh, lang: 'fr'})",
];

/// A label the corpus never wrote.
const ABSENT: &str = "MATCH (n:Nobody) RETURN count(n)";

fn params(pairs: &[(&str, i64)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), Value::Int(*v))).collect()
}

fn run_with(g: &Graph, q: &str, p: BTreeMap<String, Value>) {
    std::hint::black_box(run_query(g, &parse_statement(q).expect("parses"), p).expect("runs"));
}

/// `people` people, each KNOWS the next and LIKES a message of its own.
fn corpus(g: &Graph, people: i64) {
    run_stmt(g, &parse_any("CREATE INDEX person_id FOR (p:Person) ON (p.id)").expect("parses"), BTreeMap::new())
        .expect("the index");
    let n = params(&[("n", people)]);
    run_with(
        g,
        "UNWIND range(0, $n - 1) AS i CREATE (:Person:Member {id: i, firstName: 'f', lastName: 'l', email: 'e', \
         age: i % 90, city: 'c', country: 'k', browser: 'b', ip: 'ip', gender: 'g', birthday: 1, joined: 2})",
        n.clone(),
    );
    run_with(
        g,
        "UNWIND range(0, $n - 2) AS i MATCH (a:Person {id: i}), (b:Person {id: i + 1}) CREATE (a)-[:KNOWS {since: i}]->(b)",
        n.clone(),
    );
    run_with(
        g,
        "MATCH (a:Person) CREATE (a)-[:LIKES {at: a.id}]->(:Message:Post {id: a.id, content: 'c', length: 1, lang: 'en'})",
        n,
    );
}

/// A store that seals at rest holding the corpus, recovered from its log: its
/// dictionary keyed (`keyed`), or written by a store that did not seal and
/// kept as it was.
fn dictionary_arm(keyed: bool, people: i64) -> Store {
    let ar = at_rest();
    let written = if keyed { Store::with_at_rest(Arc::clone(&ar)) } else { Store::new() };
    corpus(&Graph::new(written.clone(), Realm(1), Namespace(1)), people);
    ar.set_opting_in(!keyed);
    let recovered = Store::recover_with(&written.log_tail(0), Some(Arc::clone(&ar))).expect("recovers");
    ar.set_opting_in(false);
    recovered
}

/// `q` on `g` under a trace: the names it hashed, and whether its graph said
/// it kept a plaintext dictionary.
fn traced(g: &Graph, q: &str, p: BTreeMap<String, Value>) -> (u64, bool) {
    let ((), t) = engram_observe::with_trace(|| run_with(g, q, p));
    (t.counters().get(HASHED).copied().unwrap_or(0), t.sometimes_hit().contains(KEPT_PLAIN))
}

/// Arm identity on a fresh graph over `store`, both ways: its first
/// statement, which misses every name it looks up, hashes names in the keyed arm and
/// none in the plain arm, which says it kept its plaintext dictionary. Then
/// the statement again, warm, hashes none in either. Answers the graph and
/// the names its first statement hashed.
fn told_apart(keyed: bool, store: &Store) -> (Graph, u64) {
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let (hashed, kept) = traced(&g, NAME_HEAVY, params(&[("id", 1)]));
    let arm = if keyed { "keyed" } else { "plain" };
    if keyed {
        assert!(hashed > 0 && !kept, "the keyed arm's first statement hashed {hashed} names (kept a plaintext dictionary: {kept})");
    } else {
        assert!(hashed == 0 && kept, "the plain arm's first statement hashed {hashed} names (kept a plaintext dictionary: {kept})");
    }
    let (warm, _) = traced(&g, NAME_HEAVY, params(&[("id", 2)]));
    assert_eq!(warm, 0, "the {arm} arm's warm statement hashed {warm} names");
    (g, hashed)
}

/// P10's budget, asserted: a keyed dictionary hashes a name only when the
/// graph's name-to-token cache misses it, and a warm graph's statements —
/// reads and writes naming what it has seen — hash none. The plain arm is
/// the control, hashing nothing at all.
#[test]
fn a_warm_keyed_dictionary_hashes_no_name_per_statement() {
    for keyed in [true, false] {
        let arm = if keyed { "keyed" } else { "plain" };
        let store = dictionary_arm(keyed, 40);
        let (g, _) = told_apart(keyed, &store);
        // The writes' first runs may meet a name the read did not, and hash it.
        run_with(&g, WRITES[0], params(&[("id", 3), ("age", 30)]));
        run_with(&g, WRITES[1], params(&[("fresh", 1_000)]));
        let mut hashed = Vec::new();
        for i in 0..8 {
            hashed.push(traced(&g, NAME_HEAVY, params(&[("id", i % 39)])).0);
            hashed.push(traced(&g, WRITES[0], params(&[("id", i % 39), ("age", i)])).0);
            hashed.push(traced(&g, WRITES[1], params(&[("fresh", 2_000 + i)])).0);
        }
        assert!(hashed.iter().all(|h| *h == 0), "the {arm} arm's warm statements hashed names: {hashed:?}");
    }
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_keyed_dictionary_costs_a_name_heavy_statement() {
    const PEOPLE: i64 = 1_000;
    const STATEMENTS: i64 = 2_000;
    let samples = std::env::var("ENGRAM_MEASURE_SAMPLES").ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(7);
    let mut times = [Vec::new(), Vec::new()];
    let mut cold = [Vec::new(), Vec::new()];
    let mut absent = [Vec::new(), Vec::new()];
    for s in 0..samples {
        // The arms in a rotating order, each sample on a store of its own
        // built the same way before its clock starts.
        for keyed in if s % 2 == 0 { [true, false] } else { [false, true] } {
            let i = usize::from(!keyed);
            let store = dictionary_arm(keyed, PEOPLE);
            let (g, hashed) = told_apart(keyed, &store);
            cold[i].push(hashed);
            let t = Instant::now();
            for j in 0..STATEMENTS {
                run_with(&g, NAME_HEAVY, params(&[("id", (j * 7_919) % (PEOPLE - 1))]));
            }
            times[i].push(t.elapsed().as_nanos() as f64 / STATEMENTS as f64);
            // A label nobody wrote has no token for the cache to hold.
            let (first, _) = traced(&g, ABSENT, BTreeMap::new());
            let (again, _) = traced(&g, ABSENT, BTreeMap::new());
            absent[i].push((first, again));
        }
    }
    println!(
        "{samples} samples per arm, the arms in a rotating order; {PEOPLE} people, {STATEMENTS} warm statements \
         each naming 3 labels, 2 relationship types and 14 properties; medians [range]:"
    );
    let [keyed, plain] = times;
    let ((mk, lk, hk), (mp, lp, hp)) = (median(keyed), median(plain));
    println!(
        "name-heavy MATCH  plain {mp:>8.0} ns [{lp:.0}–{hp:.0}]   keyed {mk:>8.0} ns [{lk:.0}–{hk:.0}]   delta {:+.1}%",
        (mk / mp - 1.0) * 100.0
    );
    println!(
        "names hashed by a fresh graph's first statement: keyed {:?}, plain {:?}; by each warm statement, 0 in both arms",
        cold[0], cold[1]
    );
    println!(
        "names hashed by a statement over a label nobody wrote, (first, again): keyed {:?}, plain {:?}",
        absent[0], absent[1]
    );
}
