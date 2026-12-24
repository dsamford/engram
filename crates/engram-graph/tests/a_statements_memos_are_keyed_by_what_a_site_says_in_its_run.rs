//! A statement's memos are keyed by what a site says, in the run and on the
//! graph it was asked in (ledger L-2428).
//!
//! The interpreter's memos (an EXISTS body's end set, first hop and
//! prefilter, a joined two-MATCH body, a comprehension's answers, a first
//! hop's survivors) were keyed by the address of the syntax node they answer
//! for. `run_single` runs a UNION's arms, a CALL body's invocations and a
//! general EXISTS body's rows on copies it frees as each returns, so a later
//! copy of one body was allocated where an earlier copy of another lay, and
//! was handed the other's answers: two bodies differing only in their WHERE,
//! in a CALL, answered wrongly in 18 runs of 20.
//!
//! Every road is asked here two ways. Twenty plain rounds, where memory reuse
//! decides whether two copies share an address; and once with every site
//! asked at ONE address (`with_one_site_address_for_test`), where a key by
//! address would alias every road on every run. Each answer is held to an
//! oracle computed apart from the engine.
//!
//! - 1: every road, two bodies differing only in their WHERE, in a CALL and
//!   as top-level UNION arms;
//! - 2: a family of UNION arms in a CALL, each `(scope OR owner OR EXISTS P
//!   OR EXISTS Q)`, as written and with P and Q apart, with its three
//!   optional filters;
//! - 3: a CALL body's invocations share one memo;
//! - 4: one text at two sites with different bindings;
//! - 5: runs taking turns on one thread, as a pool's thread helps them;
//! - 6: a CALL body that writes what its own EXISTS or comprehension reads,
//!   in one transaction and in a transaction per row;
//! - 7: another session's commit between two rows leaves a memo answering:
//!   only the run's own commits begin a memo again.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, ScopedExec, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const ROUNDS: usize = 20;

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn props(kv: &[(&str, Value)]) -> BTreeMap<String, Value> {
    kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn ddl(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).expect("parse ddl"), BTreeMap::new()).expect("ddl");
}

/// The rows `src` answers on `g`, and the counters it fired.
fn run(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, p.clone()));
    (r.unwrap_or_else(|e| panic!("{src}: {e}")).rows, c.into_iter().collect())
}

/// As [`run`], with every site asked at one address.
fn run_hooked(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    engram_graph::with_one_site_address_for_test(|| run(g, src, p))
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

fn by_first_int(rows: &mut [Vec<Value>]) {
    rows.sort_by_key(|r| match r.first() {
        Some(Value::Int(k)) => *k,
        _ => i64::MIN,
    });
}

/// Asks `src` of a fresh `estate` once hooked and [`ROUNDS`] times plain,
/// each against `want`, and returns the counters of every run summed.
fn asked_every_way(
    what: &str,
    estate: &dyn Fn() -> Graph,
    src: &str,
    p: &BTreeMap<String, Value>,
    want: &[Vec<Value>],
) -> BTreeMap<String, u64> {
    let mut all: BTreeMap<String, u64> = BTreeMap::new();
    for round in 0..=ROUNDS {
        let g = estate();
        let (mut rows, c) = if round == 0 { run_hooked(&g, src, p) } else { run(&g, src, p) };
        by_first_int(&mut rows);
        let how = if round == 0 { "with every site at one address".to_string() } else { format!("in plain round {round}") };
        assert_eq!(rows, want, "{what}, {how}: an answer that is not the oracle's");
        for (k, v) in c {
            *all.entry(k).or_insert(0) += v;
        }
    }
    all
}

// ---- the harbors: ten, each moored by a ferry that sails to a lantern ----

/// Harbor `n` (0..10) is moored by one ferry, which sails to lantern
/// `c-n`: a body asking for a lantern in `$a` (c-0..c-4) holds of harbors
/// 0..4, one asking for `$b` (c-5..c-9) of 5..9.
fn harbors() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    for i in 0..10i64 {
        let h = g.create_node(&["Harbor".to_string()], &props(&[("n", Value::Int(i))])).expect("harbor");
        let l = g.create_node(&["Lantern".to_string()], &props(&[("code", s(&format!("c-{i}")))])).expect("lantern");
        let f = g.create_node(&["Ferry".to_string()], &BTreeMap::new()).expect("ferry");
        g.create_rel(f, "MOORS", h, &none).expect("moors");
        g.create_rel(f, "SAILS", l, &none).expect("sails");
    }
    ddl(&g, "CREATE INDEX lantern_code FOR (l:Lantern) ON (l.code)");
    g
}

fn codes() -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("a".to_string(), Value::List(Arc::new((0..5).map(|k| s(&format!("c-{k}"))).collect()))),
        ("b".to_string(), Value::List(Arc::new((5..10).map(|k| s(&format!("c-{k}"))).collect()))),
    ])
}

/// Each harbor `x`: whether a body over `$a` holds of it, and one over `$b`.
fn harbors_want() -> Vec<Vec<Value>> {
    (0..10).map(|x| vec![Value::Int(x), Value::Bool(x < 5), Value::Bool(x >= 5)]).collect()
}

/// The pairs of bodies, each differing only in the list its WHERE reads,
/// and the road each pair is answered by.
fn bodies() -> Vec<(&'static str, String, String)> {
    let pair = |road: &'static str, text: &str| (road, text.replace("$x", "$a"), text.replace("$x", "$b"));
    vec![
        // two MATCHes joined at one node: the joined pattern's end set
        pair("joined two-MATCH", "EXISTS { MATCH (f:Ferry)-[:MOORS]->(h) MATCH (f)-[:SAILS]->(l:Lantern) WHERE l.code IN $x }"),
        // the same with a WITH between them: no join, the general body
        pair("general body", "EXISTS { MATCH (f:Ferry)-[:MOORS]->(h) WITH f MATCH (f)-[:SAILS]->(l:Lantern) WHERE l.code IN $x }"),
        // a bare pattern from the bound start
        pair("bare pattern", "EXISTS { (h)<-[:MOORS]-(:Ferry)-[:SAILS]->(l:Lantern) WHERE l.code IN $x }"),
        // one MATCH from the bound start
        pair("single MATCH", "EXISTS { MATCH (h)<-[:MOORS]-(:Ferry)-[:SAILS]->(l:Lantern) WHERE l.code IN $x }"),
        // from an unbound start to the bound end: the end set
        pair("end set, bare pattern", "EXISTS { (l:Lantern)<-[:SAILS]-(:Ferry)-[:MOORS]->(h) WHERE l.code IN $x }"),
        pair("end set, single MATCH", "EXISTS { MATCH (l:Lantern)<-[:SAILS]-(:Ferry)-[:MOORS]->(h) WHERE l.code IN $x }"),
        // one unbound node whose WHERE reads the row: the prefilter
        pair("prefilter", "EXISTS { MATCH (l:Lantern) WHERE l.code IN $x AND (l)<-[:SAILS]-(:Ferry)-[:MOORS]->(h) }"),
        // pattern comprehensions, from either end
        pair("comprehension", "size([(h)<-[:MOORS]-(:Ferry)-[:SAILS]->(l:Lantern) WHERE l.code IN $x | l]) > 0"),
        pair("comprehension, unbound start", "size([(l:Lantern)<-[:SAILS]-(:Ferry)-[:MOORS]->(h) WHERE l.code IN $x | l]) > 0"),
    ]
}

/// (1) EVERY ROAD KEEPS TWO BODIES DIFFERING ONLY IN THEIR WHERE APART, in a
/// CALL (an invocation per harbor, on copies), with each body in a clause
/// of its own, and as the arms of a top-level UNION.
#[test]
fn every_road_keeps_two_bodies_differing_only_in_their_where_apart() {
    let p = codes();
    let want = harbors_want();
    let mut all: BTreeMap<String, u64> = BTreeMap::new();
    for (road, a, b) in bodies() {
        let shapes = [
            format!("MATCH (h:Harbor) RETURN h.n AS x, {a} AS a, {b} AS b"),
            format!(
                "UNWIND range(0, 9) AS x CALL {{ WITH x MATCH (h:Harbor) WHERE h.n = x RETURN {a} AS a, {b} AS b }} \
                 RETURN x, a, b"
            ),
            format!(
                "UNWIND range(0, 9) AS x CALL {{ WITH x MATCH (h:Harbor) WHERE h.n = x WITH h, {a} AS a \
                 RETURN a, {b} AS b }} RETURN x, a, b"
            ),
            format!(
                "UNWIND range(0, 9) AS x CALL {{ WITH x MATCH (h:Harbor) WHERE h.n = x WITH h, {b} AS b \
                 RETURN {a} AS a, b }} RETURN x, a, b"
            ),
        ];
        for src in &shapes {
            for (k, v) in asked_every_way(road, &harbors, src, &p, &want) {
                *all.entry(k).or_insert(0) += v;
            }
        }
        // As arms: one holds the harbors $a's body holds of, the next $b's.
        let arms = format!(
            "MATCH (h:Harbor) WHERE {a} RETURN h.n AS x, true AS a, false AS b \
             UNION MATCH (h:Harbor) WHERE {b} RETURN h.n AS x, false AS a, true AS b"
        );
        let in_call = format!("CALL {{ {arms} }} RETURN x, a, b");
        for src in [&arms, &in_call] {
            for (k, v) in asked_every_way(road, &harbors, src, &p, &want) {
                *all.entry(k).or_insert(0) += v;
            }
        }
    }
    // The roads were taken: a test of keys no memo was read under holds
    // nothing.
    for engaged in [
        "interp.exists body of two MATCHes joined into one path",
        "interp.exists body answered from its end set",
        "interp.exists body's own conjuncts answered from the statement's memo",
    ] {
        assert!(count(&all, engaged) > 0, "no shape took the road `{engaged}`: the test does not ask it");
    }
}

// ---- the crates: a family of visibility arms ----

/// Sixty crates, each stowed in one of six depots and shelved on rack 0;
/// crate 0 links to every crate. Pilot p-0 serves depot 0 (active) and depot
/// 1 (left); guild 0 charters depots 2 and 3, guild 1 depot 4; p-0 serves
/// guild 0 (active) and guild 1 (left). Pilot p-1 serves every depot.
fn crates() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let depots: Vec<u64> =
        (0..6).map(|d| g.create_node(&["Depot".to_string()], &props(&[("d", Value::Int(d))])).expect("depot")).collect();
    let pilots: Vec<u64> = (0..4)
        .map(|p| g.create_node(&["Pilot".to_string()], &props(&[("pid", s(&format!("p-{p}")))])).expect("pilot"))
        .collect();
    let guilds: Vec<u64> =
        (0..2).map(|k| g.create_node(&["Guild".to_string()], &props(&[("gk", Value::Int(k))])).expect("guild")).collect();
    let rack = g.create_node(&["Rack".to_string()], &props(&[("r", Value::Int(0))])).expect("rack");
    let mut first = None;
    for k in 0..60i64 {
        let mut p = props(&[("k", Value::Int(k)), ("ownerId", s(if k % 7 == 0 { "p-0" } else { "p-3" }))]);
        p.insert("scope".to_string(), s(if k % 10 == 9 { "all" } else { "mine" }));
        let w = g.create_node(&["Crate".to_string()], &p).expect("crate");
        g.create_rel(w, "STOWED_IN", depots[(k % 6) as usize], &none).expect("stowed");
        g.create_rel(w, "SHELVED_ON", rack, &none).expect("shelved");
        let from = *first.get_or_insert(w);
        g.create_rel(from, ["LASHES", "TIES", "BINDS"][(k % 3) as usize], w, &none).expect("lashes");
    }
    let state = |st: &str| props(&[("state", s(st))]);
    g.create_rel(pilots[0], "SERVES", depots[0], &state("active")).expect("serves");
    g.create_rel(pilots[0], "SERVES", depots[1], &state("left")).expect("serves");
    g.create_rel(guilds[0], "CHARTERS", depots[2], &none).expect("charters");
    g.create_rel(guilds[0], "CHARTERS", depots[3], &none).expect("charters");
    g.create_rel(guilds[1], "CHARTERS", depots[4], &none).expect("charters");
    g.create_rel(pilots[0], "SERVES", guilds[0], &none).expect("serves");
    g.create_rel(pilots[0], "SERVES", guilds[1], &state("left")).expect("serves");
    for d in &depots {
        g.create_rel(pilots[1], "SERVES", *d, &none).expect("serves");
    }
    g.create_rel(pilots[2], "SERVES", guilds[1], &none).expect("serves");
    ddl(&g, "CREATE INDEX pilot_pid FOR (p:Pilot) ON (p.pid)");
    ddl(&g, "CREATE INDEX crate_k FOR (w:Crate) ON (w.k)");
    g
}

/// Whether crate `k` is visible to p-0 through P (a depot it serves) and
/// through Q (a depot a guild it serves charters).
fn p_and_q(k: i64) -> (bool, bool) {
    let d = k % 6;
    (d == 0, d == 2 || d == 3)
}

/// Whether crate `k` is visible to p-0 by its scope or as its owner.
fn scope_or_owner(k: i64) -> bool {
    k % 10 == 9 || k % 7 == 0
}

const P: &str = "EXISTS { MATCH (w)-[:STOWED_IN]->(:Depot)<-[m:SERVES]-(:Pilot {pid: $me}) \
                 WHERE coalesce(m.state, 'active') = 'active' }";
const Q: &str = "EXISTS { MATCH (w)-[:STOWED_IN]->(:Depot)<-[:CHARTERS]-(:Guild)<-[g:SERVES]-(:Pilot {pid: $me}) \
                 WHERE coalesce(g.state, 'active') = 'active' }";

/// The three optional filters a listing adds to every arm: a depot by its
/// key, a rack the same way, and a crate linking to the row's.
const FILTERS: &str = "EXISTS { (w)-[:STOWED_IN]->(:Depot {d: $d}) } AND EXISTS { (w)-[:SHELVED_ON]->(:Rack {r: $r}) } \
                       AND EXISTS { (:Crate {k: $from})-[:LASHES|TIES|BINDS]->(w) }";

/// (2) A FAMILY OF VISIBILITY ARMS: four UNION arms in a CALL, each `(scope
/// OR owner OR EXISTS P OR EXISTS Q)` as written, and with P and Q in
/// different arms; bare and with the listing's three filters in every arm.
/// As written, an arm that answers one body from the other's memo can only
/// hide a row; apart, it can show one it must not.
#[test]
fn a_family_of_visibility_arms_answers_as_its_oracle() {
    let both = format!("(w.scope = 'all' OR w.ownerId = $me OR {P} OR {Q})");
    let p_only = format!("(w.scope = 'all' OR w.ownerId = $me OR {P})");
    let q_only = format!("(w.scope = 'all' OR w.ownerId = $me OR {Q})");
    for filtered in [false, true] {
        let arm = |lo: i64, hi: i64, pred: &str| {
            let filters = if filtered { format!("{FILTERS} AND ") } else { String::new() };
            format!(
                "MATCH (w:Crate) WHERE w.k >= {lo} AND w.k < {hi} WITH DISTINCT w WHERE {filters}{pred} \
                 RETURN w ORDER BY w.k LIMIT 1000"
            )
        };
        let family = |preds: [&str; 4]| {
            format!(
                "CALL {{ {} UNION {} UNION {} UNION {} }} RETURN w.k AS k ORDER BY k",
                arm(0, 15, preds[0]),
                arm(15, 30, preds[1]),
                arm(30, 45, preds[2]),
                arm(45, 60, preds[3])
            )
        };
        let as_written = family([&both, &both, &both, &both]);
        let apart = family([&p_only, &q_only, &p_only, &q_only]);
        for d in 0..6i64 {
            let p = BTreeMap::from([
                ("me".to_string(), s("p-0")),
                ("d".to_string(), Value::Int(d)),
                ("r".to_string(), Value::Int(0)),
                ("from".to_string(), Value::Int(0)),
            ]);
            // crate 0 links to every crate, itself among them
            let kept = |k: i64| !filtered || k % 6 == d;
            let want = |apart: bool| -> Vec<Vec<Value>> {
                (0..60i64)
                    .filter(|&k| kept(k))
                    .filter(|&k| {
                        let (pk, qk) = p_and_q(k);
                        let through = if !apart { pk || qk } else if (k / 15) % 2 == 0 { pk } else { qk };
                        scope_or_owner(k) || through
                    })
                    .map(|k| vec![Value::Int(k)])
                    .collect()
            };
            asked_every_way("the family as written", &crates, &as_written, &p, &want(false));
            asked_every_way("the family with P and Q apart", &crates, &apart, &p, &want(true));
            if !filtered {
                break; // $d is read only by the filters
            }
        }
    }
}

/// (3) A CALL BODY'S INVOCATIONS SHARE ONE MEMO: one two-MATCH body, asked
/// in eight invocations, each on a copy of the body. Keyed by address, the
/// copies were sites of their own, or another body's; by what it says,
/// the end set is asked once (the matcher's), walked at the second ask and
/// answers the six after it.
#[test]
fn a_call_bodys_invocations_share_one_memo() {
    let src = "UNWIND range(0, 7) AS x CALL { WITH x MATCH (h:Harbor) WHERE h.n = x \
               RETURN EXISTS { MATCH (f:Ferry)-[:MOORS]->(h) MATCH (f)-[:SAILS]->(l:Lantern) WHERE l.code IN $a } AS a } \
               RETURN x, a";
    let want: Vec<Vec<Value>> = (0..8).map(|x| vec![Value::Int(x), Value::Bool(x < 5)]).collect();
    for hooked in [false, true] {
        let g = harbors();
        let (mut rows, c) = if hooked { run_hooked(&g, src, &codes()) } else { run(&g, src, &codes()) };
        by_first_int(&mut rows);
        assert_eq!(rows, want);
        assert_eq!(count(&c, "interp.exists body's end set walked once for the statement"), 1, "{c:?}");
        assert_eq!(count(&c, "interp.exists body answered from its end set"), 6, "{c:?}");
    }
}

/// (4) ONE TEXT AT TWO SITES WITH DIFFERENT BINDINGS: the same two-MATCH body
/// asked where the row binds its end and where it binds its start. The
/// joined pattern is one site, held in both orientations; each row walks
/// from the end it binds. Kept in the first row's orientation, the second
/// site's rows were asked from an end they do not bind.
#[test]
fn one_text_at_two_sites_with_different_bindings() {
    let body = "EXISTS { MATCH (f:Ferry)-[:MOORS]->(h) MATCH (f)-[:SAILS]->(l:Lantern) WHERE l.code IN $a }";
    let src = format!(
        "MATCH (h:Harbor) WITH h.n AS x, {body} AS by_harbor \
         MATCH (l:Lantern {{code: 'c-' + toString(x)}}) WITH x, by_harbor, l \
         RETURN x, by_harbor, {body} AS by_lantern"
    );
    // the second site's `h` is unbound there: any harbor, so a lantern in
    // $a with a ferry holds
    let want: Vec<Vec<Value>> = (0..10).map(|x| vec![Value::Int(x), Value::Bool(x < 5), Value::Bool(x < 5)]).collect();
    asked_every_way("one body at two sites", &harbors, &src, &codes(), &want);
}

/// An executor that runs every morsel on the calling thread as a pool's
/// worker would: its own statement closed, the run carried
/// (`run_as_a_helper_for_test`). The thread outlives every run it helps.
struct OnThisThreadAsAHelper;

impl ScopedExec for OnThisThreadAsAHelper {
    fn width(&self) -> usize {
        4
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        for i in 0..n {
            engram_graph::interp::run_as_a_helper_for_test(f, i);
        }
    }
}

/// (5) RUNS TAKING TURNS ON ONE THREAD, as a pool's thread helps them: one
/// text under two values of its parameter, and one text on two graphs, each
/// run's morsels on the same thread as a helper. A memo a helper keeps for
/// one run is never read in the next.
#[test]
fn runs_taking_turns_on_one_thread_answer_as_their_oracles() {
    let src = "MATCH (h:Harbor) RETURN h.n AS x, \
               size([(h)<-[:MOORS]-(:Ferry)-[:SAILS]->(l:Lantern) WHERE l.code IN $a | l]) AS a";
    let helped = |g: &Graph| {
        g.set_exec(Some(Arc::new(OnThisThreadAsAHelper)));
        g.set_parallel_min_rows(1);
    };
    let want = |codes: std::ops::Range<i64>| -> Vec<Vec<Value>> {
        (0..10).map(|x| vec![Value::Int(x), Value::Int(i64::from(codes.contains(&x)))]).collect()
    };
    let list = |r: std::ops::Range<i64>| {
        BTreeMap::from([("a".to_string(), Value::List(Arc::new(r.map(|k| s(&format!("c-{k}"))).collect())))])
    };
    for hooked in [false, true] {
        let ask = |g: &Graph, p: &BTreeMap<String, Value>| {
            let (mut rows, _) = if hooked { run_hooked(g, src, p) } else { run(g, src, p) };
            by_first_int(&mut rows);
            rows
        };
        // one text, two values of its parameter, one graph
        let g = harbors();
        helped(&g);
        for _ in 0..3 {
            assert_eq!(ask(&g, &list(0..5)), want(0..5), "the first value's run");
            assert_eq!(ask(&g, &list(5..10)), want(5..10), "the second value's run was answered from the first's");
        }
        // one text, one value, two graphs: the second holds no ferry to c-0..c-4
        let h = harbors();
        helped(&h);
        run(&h, "MATCH (f:Ferry)-[s:SAILS]->(l:Lantern) WHERE l.code IN $a DELETE s", &list(0..5));
        for _ in 0..3 {
            assert_eq!(ask(&g, &list(0..5)), want(0..5), "the first graph's run");
            assert_eq!(ask(&h, &list(0..5)), want(0..0), "the second graph's run was answered from the first's");
        }
    }
}

/// (6) A CALL BODY THAT WRITES WHAT ITS OWN EXISTS READS: each invocation
/// asks whether harbor 0's ferry sails on, then stops or starts it. In one
/// transaction, and in a transaction per row, every invocation sees what the
/// one before it wrote: a memo is never read past a write of its run's
/// transaction, nor past a commit of its graph.
#[test]
fn a_call_body_that_writes_what_its_exists_reads_sees_every_write() {
    // every harbor is moored by ferry 0, whose SAILS the body toggles
    let estate = || {
        let g = harbors();
        run(
            &g,
            "MATCH (f:Ferry)-[:SAILS]->(:Lantern {code: 'c-0'}) MATCH (h:Harbor) WHERE h.n > 0 CREATE (f)-[:MOORS]->(h)",
            &BTreeMap::new(),
        );
        g
    };
    let body = "EXISTS { MATCH (h)<-[:MOORS]-(:Ferry)-[s:SAILS]->(:Lantern {code: 'c-0'}) \
                WHERE coalesce(s.state, 'on') = 'on' }";
    let toggle = "MATCH (:Ferry)-[s:SAILS]->(:Lantern {code: 'c-0'}) \
                  SET s.state = CASE coalesce(s.state, 'on') WHEN 'on' THEN 'off' ELSE 'on' END";
    // invocation x sees the state after x toggles: on at even x, off at odd
    let want: Vec<Vec<Value>> = (0..8).map(|x| vec![Value::Int(x), Value::Bool(x % 2 == 0)]).collect();
    for per_row in [false, true] {
        let tail = if per_row { " IN TRANSACTIONS OF 1 ROW" } else { "" };
        let src = format!(
            "UNWIND range(0, 7) AS x CALL {{ WITH x MATCH (h:Harbor) WHERE h.n = x \
             WITH h, {body} AS sails {toggle} RETURN sails }}{tail} RETURN x, sails"
        );
        let what = if per_row { "a transaction per row" } else { "one transaction" };
        asked_every_way(what, &estate, &src, &BTreeMap::new(), &want);
    }
}

/// (6), for a comprehension: each invocation counts the ferries sailing to
/// lantern c-0, then adds one. Its bindings repeat (it reads none), so its
/// answers are memoised: never past a write of its own run.
#[test]
fn a_call_body_that_writes_what_its_comprehension_reads_sees_every_write() {
    let comp = "size([(l:Lantern {code: 'c-0'})<-[:SAILS]-(f:Ferry) | f])";
    let add = "MATCH (l:Lantern {code: 'c-0'}) CREATE (l)<-[:SAILS]-(:Ferry)";
    let want: Vec<Vec<Value>> = (0..10).map(|x| vec![Value::Int(x), Value::Int(x + 1)]).collect();
    for per_row in [false, true] {
        let tail = if per_row { " IN TRANSACTIONS OF 1 ROW" } else { "" };
        let src = format!(
            "UNWIND range(0, 9) AS x CALL {{ WITH x WITH x, {comp} AS ferries {add} RETURN ferries }}{tail} \
             RETURN x, ferries"
        );
        let what = if per_row { "a transaction per row" } else { "one transaction" };
        asked_every_way(what, &harbors, &src, &BTreeMap::new(), &want);
    }
}

/// An executor that runs every morsel on the calling thread as a helper,
/// and before each dispatch's second morsel lets another session commit, on
/// a thread of its own, a write no answer reads.
struct AnotherSessionCommitsBetweenMorsels {
    graph: std::sync::Weak<Graph>,
    commits: std::sync::atomic::AtomicUsize,
}

impl ScopedExec for AnotherSessionCommitsBetweenMorsels {
    fn width(&self) -> usize {
        4
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        for i in 0..n {
            if i == 1 {
                let g = self.graph.upgrade().expect("the graph outlives its statements");
                std::thread::scope(|s| {
                    s.spawn(|| run(&g, "CREATE (:Buoy)", &BTreeMap::new())).join().expect("another session's commit");
                });
                self.commits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            engram_graph::interp::run_as_a_helper_for_test(f, i);
        }
    }
}

/// (7) ANOTHER SESSION'S COMMIT BETWEEN TWO ROWS LEAVES THE MEMO ANSWERING:
/// one ferry moors every harbor, so a first-hop body's remainder is walked
/// for its one peer and every other row is answered from the memo. Another
/// session commits between the statement's morsels. A statement reads
/// committed data, and an answer from earlier in it is still one: only the
/// run's own commits begin a memo again (6), and a memo keyed by the
/// graph's vintage would walk at every commit of anyone's.
#[test]
fn another_sessions_commit_between_rows_leaves_the_memo_answering() {
    let estate = || {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let none = BTreeMap::new();
        let f = g.create_node(&["Ferry".to_string()], &none).expect("ferry");
        let l = g.create_node(&["Lantern".to_string()], &props(&[("code", s("c-0"))])).expect("lantern");
        g.create_rel(f, "SAILS", l, &none).expect("sails");
        for i in 0..10i64 {
            let h = g.create_node(&["Harbor".to_string()], &props(&[("n", Value::Int(i))])).expect("harbor");
            g.create_rel(f, "MOORS", h, &none).expect("moors");
        }
        Arc::new(g)
    };
    let src = "MATCH (h:Harbor) RETURN h.n AS x, \
               EXISTS { (h)<-[:MOORS]-(:Ferry)-[:SAILS]->(l:Lantern) WHERE l.code IN $a } AS a";
    let want: Vec<Vec<Value>> = (0..10).map(|x| vec![Value::Int(x), Value::Bool(true)]).collect();
    let g = estate();
    let exec = Arc::new(AnotherSessionCommitsBetweenMorsels {
        graph: Arc::downgrade(&g),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    g.set_exec(Some(exec.clone()));
    g.set_parallel_min_rows(1);
    let (mut rows, c) = run(&g, src, &codes());
    by_first_int(&mut rows);
    assert_eq!(rows, want);
    let commits = exec.commits.load(std::sync::atomic::Ordering::SeqCst);
    assert!(commits > 0, "the fixture: no other session committed while the statement ran");
    let (buoys, _) = run(&g, "MATCH (b:Buoy) RETURN count(b)", &BTreeMap::new());
    assert_eq!(buoys, vec![vec![Value::Int(i64::try_from(commits).expect("a count"))]], "the fixture: every commit stood");
    assert_eq!(count(&c, "interp.exists remainder evaluated for its first-hop memo"), 1, "{c:?}");
    assert_eq!(count(&c, "interp.exists remainder answered from its first-hop memo"), 9, "{c:?}");
}

// ---- the class, closed in the source ------------------------------------

/// The engine's source file `path` as a serving build compiles it: each
/// test module left out, from its `#[cfg(test)]` at the margin (and any
/// attributes after it) to its closing brace at the margin, wherever in the
/// file it stands. A `#[cfg(test)]` on an item inside served code is no
/// module's, and the code after it is served.
fn served_part_of(path: &str) -> String {
    let full = std::fs::read_to_string(format!("{}/../{path}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("read {path}: {e}"));
    let lines: Vec<&str> = full.lines().collect();
    let mut served = String::with_capacity(full.len());
    let mut i = 0;
    while i < lines.len() {
        if lines[i] == "#[cfg(test)]" {
            let mut j = i + 1;
            while j < lines.len() && lines[j].starts_with("#[") {
                j += 1;
            }
            if j < lines.len() && lines[j].starts_with("mod ") && lines[j].ends_with('{') {
                while j < lines.len() && lines[j] != "}" {
                    j += 1;
                }
                i = j + 1;
                continue;
            }
        }
        served.push_str(lines[i]);
        served.push('\n');
        i += 1;
    }
    served
}

/// Its lines that are code, comments left out.
fn code_lines(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.starts_with("//"))
        .collect()
}

/// NO MEMO OF THE INTERPRETER IS KEYED BY AN ADDRESS, AND NO STATEMENT'S
/// CLOCK IS READ BUT ITS OWN. A memo keyed by an address answered one body
/// from another's copy; one keyed by a clock every statement moves was
/// read across statements on a helper. Each fails here, not in a review:
/// - no `as *const` cast in the interpreter or the federation;
/// - an address only where the thing addressed is alive for as long as the
///   key is (a CALL body's own arms, while the call runs);
/// - the statement counter read only where a run takes its generation, and
///   where a cache notes the newest generation begun;
/// - the thread's last generation read only to find a statement's holder of
///   projections, never as a key.
#[test]
fn no_memo_of_the_interpreter_is_keyed_by_an_address_or_another_statements_clock() {
    let interp = served_part_of("engram-graph/src/interp.rs");
    let federation = served_part_of("engram-graph/src/federation.rs");
    for (name, text) in [("interp.rs", &interp), ("federation.rs", &federation)] {
        for (n, line) in code_lines(text) {
            assert!(!line.contains("as *const"), "{name}:{n} keys by an address: {line}");
        }
    }
    // An address is a pointer's (`std::ptr::from_ref`); a slice of one
    // borrowed value (`std::slice::from_ref`) is none.
    let addressed: Vec<&str> =
        code_lines(&interp).into_iter().filter(|(_, l)| l.contains("ptr::from_ref(")).map(|(_, l)| l).collect();
    assert_eq!(
        addressed,
        vec![
            "Query::Single(q) => vec![std::ptr::from_ref(q) as usize],",
            "Query::Union { arms, .. } => arms.iter().map(|q| std::ptr::from_ref(q) as usize).collect(),",
            "let addr = std::ptr::from_ref(q) as usize;",
        ],
        "an address in the interpreter other than a CALL body's own arms, which live while the call runs"
    );
    assert!(!federation.contains("ptr::from_ref("), "the federation keys by an address");
    let clock: Vec<&str> =
        code_lines(&interp).into_iter().filter(|(_, l)| l.contains("STATEMENT_SEQ")).map(|(_, l)| l).collect();
    assert_eq!(clock.len(), 3, "the statement counter is read beyond its declaration, a run's start and the newest generation: {clock:?}");
    assert!(clock.iter().any(|l| l.starts_with("static STATEMENT_SEQ")));
    assert!(clock.iter().any(|l| l.contains("STATEMENT_SEQ.fetch_add(")));
    assert!(clock.iter().any(|l| l.starts_with("STATEMENT_SEQ.load(")));
    // The eras' counter is taken only for a new era, as a run commits its
    // own, names a site after publishing its own (on its thread or on a
    // worker running part of it), or opens (`next_era`), and never read as
    // a key.
    let eras: Vec<&str> =
        code_lines(&interp).into_iter().filter(|(_, l)| l.contains("ERA_SEQ")).map(|(_, l)| l).collect();
    assert_eq!(eras.len(), 2, "the eras' counter is read beyond its declaration and `next_era`: {eras:?}");
    let begun: Vec<&str> =
        code_lines(&interp).into_iter().filter(|(_, l)| l.contains("next_era()")).map(|(_, l)| l).collect();
    assert_eq!(
        begun,
        vec![
            "fn next_era() -> u64 {",
            "s.3 = next_era();",
            "let run = Run { era: next_era(), ..run };",
            "s.3 = next_era();",
            "s.3 = next_era();",
        ],
        "an era begins other than as a run commits its own, names a site after publishing its own, or opens"
    );
    assert!(!interp.contains("current_statement("), "a clock any statement moves is back");
    let last_generation: Vec<&str> =
        code_lines(&interp).into_iter().filter(|(_, l)| l.contains("statement_gen()")).map(|(_, l)| l).collect();
    assert_eq!(
        last_generation,
        vec!["pub(crate) fn statement_gen() -> u64 {", "match statement_gen() {"],
        "the thread's last generation is read beyond its holder of projections"
    );
    assert!(!federation.contains("statement_gen()"));
}

/// THE PARSER WRITES NO FLOAT `==` CANNOT TELL APART, AND NEITHER DOES
/// ANYONE ELSE. A site's content is compared by `==`, which takes `-0.0`
/// for `0.0` and a NaN for nothing. The lexer reads no sign and refuses an
/// infinite magnitude; past it, two writers put a float into a statement,
/// and each declines both: the end set's start sought by its WHERE's
/// values, and the scalar prelude's literal.
#[test]
fn a_float_is_written_into_a_statement_only_where_it_is_one_equality_can_tell() {
    let mut writers = Vec::new();
    for dir in ["engram-graph/src", "engram-cypher/src"] {
        let root = format!("{}/../{dir}", env!("CARGO_MANIFEST_DIR"));
        let mut stack = vec![std::path::PathBuf::from(&root)];
        while let Some(at) = stack.pop() {
            for entry in std::fs::read_dir(&at).expect("read the source") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let rel = path.strip_prefix(format!("{}/..", env!("CARGO_MANIFEST_DIR"))).map_or_else(
                    |_| path.display().to_string(),
                    |p| p.display().to_string().replace('\\', "/"),
                );
                let text = served_part_of(&rel);
                for (_, line) in code_lines(&text) {
                    let writes = ["=> Expr::Float(", "Some(Expr::Float(", "Ok(Expr::Float("].iter().any(|w| line.contains(w));
                    if writes {
                        writers.push(rel.clone());
                    }
                }
            }
        }
    }
    writers.sort();
    assert_eq!(
        writers,
        vec![
            "engram-cypher/src/parser.rs".to_string(),
            "engram-graph/src/interp.rs".to_string(),
            "engram-graph/src/pipeline.rs".to_string(),
        ],
        "a float is written into a statement somewhere new: it must decline a negative zero and a NaN"
    );
    // The lexer: a minus is a negation of a zero; no digits read as a NaN or
    // an infinity.
    let neg = parse_statement("RETURN -0.0 AS z").expect("parse");
    assert!(format!("{neg:?}").contains("Neg(Float(0.0))"), "-0.0 is no negation of a zero: {neg:?}");
    assert!(parse_statement("RETURN 1e999 AS big").is_err(), "an infinite literal parsed");
}

/// THE WRITERS DECLINE: an end set's start sought by its WHERE's values
/// takes no negative zero (the body is matched per row and answers as the
/// matcher does). A hundred buoys, one at zero and one at 1.5 each marking
/// a pier at a harbor of its own: too many to walk the body from all of
/// them, so a zero asked by its value seeks its start by it, and a negative
/// zero does not. Two hops: a body of one hop to the bound harbor is walked
/// back from it, and takes no end set.
#[test]
fn the_writers_of_a_float_decline_a_negative_zero() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    for (i, v) in [0.0f64, 1.5].into_iter().enumerate() {
        let b = g.create_node(&["Buoy".to_string()], &props(&[("v", Value::Float(v))])).expect("buoy");
        let h = g.create_node(&["Harbor".to_string()], &props(&[("n", Value::Int(i as i64))])).expect("harbor");
        let pier = g.create_node(&["Pier".to_string()], &none).expect("pier");
        g.create_rel(b, "MARKS", pier, &none).expect("marks");
        g.create_rel(pier, "AT", h, &none).expect("at");
    }
    for k in 2..100 {
        g.create_node(&["Buoy".to_string()], &props(&[("v", Value::Float(f64::from(k)))])).expect("buoy");
    }
    g.create_node(&["Harbor".to_string()], &props(&[("n", Value::Int(2))])).expect("harbor");
    ddl(&g, "CREATE INDEX buoy_v FOR (b:Buoy) ON (b.v)");
    // -0.0 = 0.0 in Cypher: the harbor its buoy at zero marks
    let src = "MATCH (h:Harbor) RETURN h.n AS x, EXISTS { MATCH (b:Buoy)-[:MARKS]->(:Pier)-[:AT]->(h) WHERE b.v IN $vs } AS zero";
    let want =
        vec![vec![Value::Int(0), Value::Bool(true)], vec![Value::Int(1), Value::Bool(false)], vec![Value::Int(2), Value::Bool(false)]];
    for (vs, sought) in [(Value::Float(0.0), true), (Value::Float(-0.0), false)] {
        let p = BTreeMap::from([("vs".to_string(), Value::List(Arc::new(vec![vs.clone()])))]);
        let (mut rows, c) = run(&g, src, &p);
        by_first_int(&mut rows);
        assert_eq!(rows, want, "{vs:?}");
        assert_eq!(
            count(&c, "interp.exists body's end set sought its start by its WHERE's values") > 0,
            sought,
            "{vs:?}: {c:?}"
        );
    }
}
