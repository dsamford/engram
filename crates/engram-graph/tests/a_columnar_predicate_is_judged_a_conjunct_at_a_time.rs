//! A predicate judged from a label's property columns is evaluated a
//! conjunct at a time: the cheap, selective conjuncts first, and each later
//! one only over the members no earlier one answered False for (ledger
//! L-2218). And `timestamp()`, the statement's clock, is a constant to that
//! evaluator.
//!
//! An application's chit scan, `MATCH (e:Bramble) WHERE
//! e.cinder_dew IS NOT NULL AND coalesce(e.cinder_spread, 0) <
//! timestamp() AND (e.status = .. OR ..)`, took 777 to 966 ms on a loaded server
//! where Neo4j takes 117: the clock made the whole predicate decline to the
//! per-member walk, and with a literal in its place every conjunct was
//! evaluated over all 672,681 members though the presence test keeps 144.
//!
//! THREE ARMS. The staged evaluation (the default); the predicate whole
//! over every member (`Graph::set_staged_conjuncts(false)`, the server's
//! `--no-staged-conjuncts`); and the per-member walk
//! (`Graph::set_columnar_scans(false)`). Every case is the same statement
//! on all three, asked twice so that the second asking finds its columns
//! kept.

use std::collections::BTreeMap;

use engram_cypher::parse_statement;
use engram_graph::{Graph, QueryResult, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const LATER: &str = "interp.columnar predicate asked a later conjunct of the rows left alive alone";
const PROJECTED: &str = "interp.columnar projection predicate evaluated column-at-a-time";
const COUNTED: &str = "interp.columnar aggregate counted over cached columns";
const FILTERED: &str = "interp.seed column filter evaluated column-at-a-time";

type Counters = BTreeMap<String, u64>;

fn asked(g: &Graph, src: &str) -> (Result<QueryResult, RunError>, Counters) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()))
}

/// The statement asked twice; the second asking's rows (or its error) and
/// counters.
fn warm(g: &Graph, src: &str) -> (String, Counters) {
    let _ = asked(g, src);
    let (r, c) = asked(g, src);
    (
        match r {
            Ok(r) => format!("{:?}", r.rows),
            Err(e) => format!("ERROR {e:?}"),
        },
        c,
    )
}

fn count(c: &Counters, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Nine thousand `:W`, three chunks of the column scan. `status` is one of
/// four; `n` is `k % 100`; `holder` is present on 18 members and `until` on
/// two thirds; `f` is a float; `mixed` holds a string, an integer, a float,
/// a boolean or nothing; `flag` is a boolean, and the INTEGER 1 on the nine
/// members whose `k` is a multiple of 1000 (their `n` is 0 and their
/// `status` is `running`). The clock stands at 50,000.
fn estate(staged: bool, columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_wall_ms(50_000);
    for q in [
        "UNWIND range(1, 9000) AS i CREATE (:W {k: i, status: ['running', 'done', 'failed', 'queued'][i % 4], n: i % 100, \
         holder: CASE WHEN i % 500 = 7 THEN 'p' + toString(i) ELSE null END, \
         until: CASE WHEN i % 500 = 7 THEN i * 10 WHEN i % 3 = 0 THEN null ELSE i END, \
         f: toFloat(i % 50) / 2, \
         mixed: CASE i % 5 WHEN 0 THEN 'text' WHEN 1 THEN i WHEN 2 THEN toFloat(i) WHEN 3 THEN true ELSE null END, \
         flag: CASE WHEN i % 1000 = 0 THEN 1 ELSE (i % 2 = 0) END})",
        "UNWIND range(1, 5) AS i CREATE (:V {k: i, n: i})",
    ] {
        asked(&g, q).0.unwrap_or_else(|e| panic!("{q}: {e:?}"));
    }
    g.set_staged_conjuncts(staged);
    g.set_columnar_scans(columnar);
    g
}

/// The three arms: staged, the predicate whole, and the per-member walk.
fn arms() -> [(&'static str, Graph); 3] {
    [("staged", estate(true, true)), ("whole", estate(false, true)), ("per member", estate(true, false))]
}

/// Predicates no row answers a non-boolean for. Named for what they hold
/// the staging to.
const PREDICATES: [(&str, &str); 11] = [
    // The chit scan's shape: a presence test that keeps 18 of 9,000.
    ("chit", "w.holder IS NOT NULL AND w.until < 60000 AND (w.status = 'running' OR w.status = 'queued')"),
    // The same with the statement's clock, and a call beside it.
    ("clock", "w.holder IS NOT NULL AND coalesce(w.until, 0) < timestamp()"),
    // The first conjunct keeps half of every chunk: the later one is asked
    // of the whole chunk.
    ("half", "w.n < 50 AND w.status = 'running'"),
    // The first conjunct keeps nothing.
    ("none", "w.n > 1000 AND w.status = 'running'"),
    // One OR is one conjunct: nothing is staged.
    ("one or", "w.status = 'running' OR w.n = 3"),
    // A null from the first conjunct (a third of `until` is absent) leaves
    // the row alive and no hit.
    ("unknown first", "w.until < 100 AND w.status = 'done'"),
    ("mixed kinds", "w.mixed = 'text' AND w.n < 10"),
    ("floats", "w.f > 20.0 AND w.holder IS NOT NULL"),
    ("absent", "w.until IS NULL AND w.n = 0"),
    ("a list", "w.n IN [1, 2, 3] AND w.status <> 'done' AND w.k > 5000"),
    ("a negation", "NOT (w.n < 90) AND w.holder IS NULL"),
];

/// The statements a predicate is asked through: a count, a projection, a
/// grouped aggregate, a stage of a WITH chain, and a seed's prefilter
/// beside a conjunct that reads another variable.
const FORMS: [(&str, &str); 5] = [
    ("count", "MATCH (w:W) WHERE {P} RETURN count(w) AS c"),
    ("projection", "MATCH (w:W) WHERE {P} RETURN w.k AS k ORDER BY k"),
    ("grouped", "MATCH (w:W) WHERE {P} RETURN w.status AS s, count(w) AS c, min(w.k) AS least ORDER BY s"),
    ("stage", "MATCH (w:W) WHERE {P} WITH w ORDER BY w.k DESC LIMIT 20 RETURN w.k AS k"),
    ("prefilter", "MATCH (w:W), (v:V {k: 3}) WHERE {P} AND w.n >= v.n RETURN w.k AS k ORDER BY k"),
];

/// Every predicate through every statement answers the same rows on the
/// three arms.
#[test]
fn every_predicate_answers_as_the_per_member_walk_does() {
    let arms = arms();
    for (name, p) in PREDICATES {
        for (form, statement) in FORMS {
            let q = statement.replace("{P}", p);
            let answers: Vec<(String, Counters)> = arms.iter().map(|(_, g)| warm(g, &q)).collect();
            assert!(!answers[2].0.starts_with("ERROR"), "{name}, {form}: {}", answers[2].0);
            assert_eq!(answers[0].0, answers[2].0, "{name}, {form}: staged against the per-member walk");
            assert_eq!(answers[1].0, answers[2].0, "{name}, {form}: the predicate whole against the per-member walk");
            assert_eq!(count(&answers[1].1, LATER), 0, "{name}, {form}: the premise: nothing is staged with the lever off");
            assert_eq!(
                count(&answers[2].1, PROJECTED) + count(&answers[2].1, COUNTED) + count(&answers[2].1, LATER),
                0,
                "{name}, {form}: the premise: the walk judges no column"
            );
        }
    }
}

/// WHERE THE STAGES SHOW. The chit scan's presence test keeps 18 of 9,000,
/// so each later conjunct is asked of the rows left alive alone, in the
/// projection and in the count alike. A first conjunct that keeps half of
/// a chunk has the later one asked of the whole chunk; one that keeps
/// nothing has it asked of nothing; and one OR is not staged at all.
#[test]
fn the_later_conjuncts_are_asked_of_the_rows_left_alive() {
    let g = estate(true, true);
    let of = |name: &str| PREDICATES.iter().find(|(n, _)| *n == name).expect("a predicate").1;
    for (form, lane) in [("MATCH (w:W) WHERE {P} RETURN w.k AS k ORDER BY k", PROJECTED), ("MATCH (w:W) WHERE {P} RETURN count(w) AS c", COUNTED)] {
        let (_, c) = warm(&g, &form.replace("{P}", of("chit")));
        assert_eq!(count(&c, lane), 1, "the premise: judged from the columns: {c:#?}");
        assert!(count(&c, LATER) >= 3, "a later conjunct in each of three chunks: {c:#?}");
        let (_, c) = warm(&g, &form.replace("{P}", of("clock")));
        assert_eq!(count(&c, lane), 1, "the statement's clock does not decline the predicate: {c:#?}");
        assert!(count(&c, LATER) >= 3, "{c:#?}");
        for name in ["half", "none", "one or"] {
            let (_, c) = warm(&g, &form.replace("{P}", of(name)));
            assert_eq!(count(&c, lane), 1, "{name}: the premise: judged from the columns: {c:#?}");
            assert_eq!(count(&c, LATER), 0, "{name}: no later conjunct was asked of gathered rows: {c:#?}");
        }
    }
}

/// THE STATEMENT'S CLOCK is one value for every row, the per-member
/// evaluator's own: the statement answers as it does with the clock's value
/// written in its place. And nothing of one statement's clock is kept for
/// the next: with the clock moved on, a member whose chit has run out
/// meanwhile is found.
#[test]
fn the_statements_clock_is_read_when_the_statement_runs() {
    let by_clock = "MATCH (w:W) WHERE w.holder IS NOT NULL AND w.until < timestamp() RETURN w.k AS k ORDER BY k";
    for (arm, g) in arms() {
        let (now, c) = warm(&g, by_clock);
        let (literal, _) = warm(&g, &by_clock.replace("timestamp()", "50000"));
        assert_eq!(now, literal, "{arm}: the clock at 50,000 against the literal");
        assert_eq!(now.matches("Int(").count(), 10, "{arm}: {now}");
        if arm != "per member" {
            assert_eq!(count(&c, PROJECTED), 1, "{arm}: the premise: judged from the columns: {c:#?}");
        }
        // The clock moves on; the same statement, its columns still kept.
        g.set_wall_ms(60_000);
        let (r, c) = asked(&g, by_clock);
        let later = format!("{:?}", r.expect("the statement runs").rows);
        assert_eq!(later.matches("Int(").count(), 12, "{arm}: two chits ran out between 50,000 and 60,000: {later}");
        assert_eq!(later, warm(&g, &by_clock.replace("timestamp()", "60000")).0, "{arm}: the clock at 60,000 against the literal");
        if arm != "per member" {
            assert_eq!(count(&c, PROJECTED), 1, "{arm}: the second run was judged from the columns too: {c:#?}");
        }
    }
}

/// A BARE LIMIT still stops at its k-th survivor, and the staged scan stops
/// where the whole one does: the same rows on both, each a member the
/// predicate keeps.
#[test]
fn a_limit_still_stops() {
    let (staged, whole) = (estate(true, true), estate(false, true));
    for (name, p) in PREDICATES {
        let all = warm(&staged, &format!("MATCH (w:W) WHERE {p} RETURN w.k AS k ORDER BY k")).0;
        let q = format!("MATCH (w:W) WHERE {p} RETURN w.k AS k LIMIT 7");
        let (a, _) = warm(&staged, &q);
        let (b, _) = warm(&whole, &q);
        assert_eq!(a, b, "{name}: staged against the predicate whole");
        let kept = a.matches("Int(").count();
        assert_eq!(kept, all.matches("Int(").count().min(7), "{name}: {a}");
        for k in a.split("Int(").skip(1).map(|s| s.split(')').next().expect("a number")) {
            assert!(all.contains(&format!("[Int({k})]")), "{name}: {k} is no member the predicate keeps");
        }
    }
}

/// A NON-BOOLEAN ON A ROW STILL ALIVE declines the evaluation, as before,
/// and the per-member walk raises: `flag` is the integer 1 on nine members
/// whose `n` is 0, and `w.n < 50` keeps them. The same error on all three
/// arms, through every statement.
#[test]
fn a_non_boolean_on_a_live_row_raises_as_before() {
    let arms = arms();
    for (form, statement) in FORMS {
        if form == "prefilter" {
            continue; // its seed seeks `w.n >= v.n` and the nine are never met
        }
        let q = statement.replace("{P}", "w.n < 50 AND w.flag");
        let answers: Vec<String> = arms.iter().map(|(_, g)| warm(g, &q).0).collect();
        assert!(answers[2].starts_with("ERROR") && answers[2].contains("AND"), "{form}: {}", answers[2]);
        assert_eq!(answers[0], answers[2], "{form}: staged");
        assert_eq!(answers[1], answers[2], "{form}: the predicate whole");
    }
}

/// A NON-BOOLEAN ON A ROW ANOTHER CONJUNCT ANSWERS FALSE FOR IS NOT SEEN.
/// The nine members whose `flag` is the integer 1 are `running`, and
/// `w.status <> 'running'` answers False for them (an inequality, so no
/// seek names the members for it: every arm meets all nine thousand).
/// Staged, no later conjunct is asked about a row a conjunct answered False
/// for: the statement answers its 2,250 members.
///
/// That is Neo4j's answer: `false AND <a non-boolean>` is false there in
/// either order (5.26.27, constant expressions: `WITH [1, true] AS xs
/// RETURN false AND xs[0]` and `RETURN xs[0] AND false` both answer
/// FALSE). The predicate whole, and the per-member walk, answer the same:
/// the columns decline a predicate that holds a non-boolean and the
/// evaluator, which then judges each member, decides an AND by its false
/// operand whatever the other is (ledger L-2251).
#[test]
fn a_non_boolean_behind_a_false_conjunct_is_not_seen() {
    let [(_, staged), (_, whole), (_, walked)] = arms();
    for (written, n) in [("w.status <> 'running' AND w.flag", 2250), ("w.flag AND w.status <> 'running'", 2250)] {
        let q = format!("MATCH (w:W) WHERE {written} RETURN count(w) AS c");
        let (answer, c) = warm(&staged, &q);
        assert_eq!(answer, format!("[[Int({n})]]"), "{written}: {c:#?}");
        assert_eq!(count(&c, COUNTED), 1, "the premise: judged from the columns: {c:#?}");
        for (arm, g) in [("the predicate whole", &whole), ("the per-member walk", &walked)] {
            let (answer, _) = warm(g, &q);
            assert_eq!(answer, format!("[[Int({n})]]"), "{arm}, {written}");
        }
    }
}

/// A WRITING STATEMENT'S START goes through the same evaluator (ledger
/// L-2232, step 2): the same members are written on the three arms, and
/// staged the chit scan's later conjuncts are asked of the rows left
/// alive. Each arm reads the predicate first, so the write finds the
/// columns kept.
#[test]
fn a_writers_start_is_judged_in_stages_too() {
    for (n, (name, p)) in PREDICATES.iter().enumerate() {
        let mut written: Vec<String> = Vec::new();
        for (arm, g) in arms() {
            warm(&g, &format!("MATCH (w:W) WHERE {p} RETURN w.k AS k ORDER BY k"));
            let (r, c) = asked(&g, &format!("MATCH (w:W) WHERE {p} SET w.hit{n} = 1 RETURN count(w) AS c"));
            let counted = format!("{:?}", r.unwrap_or_else(|e| panic!("{arm}, {name}: {e:?}")).rows);
            let (hit, _) = warm(&g, &format!("MATCH (w:W) WHERE w.hit{n} = 1 RETURN w.k AS k ORDER BY k"));
            if arm == "staged" && *name == "chit" {
                assert_eq!(count(&c, FILTERED), 1, "the premise: the writer's start was judged from the columns: {c:#?}");
                assert!(count(&c, LATER) >= 3, "{c:#?}");
            }
            written.push(format!("{counted} {hit}"));
        }
        assert_eq!(written[0], written[2], "{name}: staged against the per-member walk");
        assert_eq!(written[1], written[2], "{name}: the predicate whole against the per-member walk");
    }
}
