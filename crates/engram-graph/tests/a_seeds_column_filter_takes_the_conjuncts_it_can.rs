//! The seed's column filter takes the conjuncts it can, and leaves the
//! others to the WHERE (ledger L-2284).
//!
//! An application asks whether any bramble still names a workspace
//! directory before it reclaims it: `MATCH (e:Bramble) WHERE
//! e.status IN $live AND any(n IN $needles WHERE coalesce(e.context, '')
//! CONTAINS n OR coalesce(e.results, '') CONTAINS n) RETURN .. LIMIT 1`, and
//! the same for the brambles that failed since a date. `status` has a
//! declared index. On a loaded server (2026-11-12) the live sweep took 5.2 to 5.5 s
//! quiet, and ran to a 30 s reset under load, where its live set
//! is 5,023 brambles holding 42 MB of text, read in 0.1 s: the seed's
//! column filter was every conjunct of the WHERE over the start or nothing,
//! the column evaluator does not take the `any(..)`, and so the whole
//! filter declined, the seek by `status` with it, and all 676,369
//! brambles were bound and judged.
//!
//! Held here: the filter is made of the conjuncts the evaluator takes, so
//! the sweep judges the brambles `status` keeps and no others; every
//! answer is what the same statement answers with that switched off
//! (`Graph::set_seed_filter_by_conjunct(false)`), which judges every
//! member, and every refusal but one, which is pinned (ledger L-2298: a
//! start a taken conjunct is unknown of is not shown to the rest, as a seek
//! does not show it); a seed a LIMIT bounds, whose filter keeps more starts than their
//! columns can be held whole for, reads what the filter kept a member at a
//! time and stops at the limit; and a filter whose conjuncts are all taken,
//! or none, is as it was.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const LEFT: &str = "interp.seed column filter left a conjunct it does not take to the WHERE";
const KEPT_STREAMED: &str =
    "interp.seed driven a member at a time over what its filter kept: its starts' columns are too wide to hold";
const EVERY_MEMBER: &str = "interp.seed driven a member at a time: its filter's columns are too wide to hold";
const IN_TESTED: &str = "cypher.IN tested a held list in place";
const EVALUATED: &str = "cypher.expressions evaluated";
const IN_FULL: &str = "graph.nodes materialised in full";
const PROJECTED: &str = "graph.projected node materialisations";

const LIVE_SWEEP: &str = "MATCH (e:Bramble) WHERE e.status IN $live AND any(n IN $needles WHERE \
                          coalesce(e.context, '') CONTAINS n OR coalesce(e.results, '') CONTAINS n) RETURN \
                          e.chestnut_crest AS id, e.status AS status LIMIT 1";
const FAILED_SWEEP: &str = "MATCH (e:Bramble) WHERE e.status = 'failed' AND toString(coalesce(e.updated_at, \
                            e.started_at, '')) >= $since AND any(n IN $needles WHERE coalesce(e.context, '') CONTAINS \
                            n OR coalesce(e.results, '') CONTAINS n) RETURN e.chestnut_crest AS id, e.status AS status \
                            LIMIT 1";

fn params(needle: &str) -> BTreeMap<String, Value> {
    let list = |xs: &[&str]| Value::List(xs.iter().map(|x| Value::Str((*x).into())).collect::<Vec<_>>().into());
    BTreeMap::from([
        ("live".to_string(), list(&["pending", "running", "paused", "waiting"])),
        ("needles".to_string(), list(&[needle, "another-needle-no-text-holds"])),
        ("since".to_string(), Value::Str("2026-10-20".into())),
    ])
}

fn counted(g: &Graph, src: &str, p: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, p));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The nodes a statement read, whole or by a projection.
fn nodes_read(c: &BTreeMap<String, u64>) -> u64 {
    count(c, IN_FULL) + count(c, PROJECTED)
}

fn with_the_status_index() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let ddl = parse_any("CREATE INDEX bramble_status FOR (e:Bramble) ON (e.status)").expect("parse");
    run_stmt(&g, &ddl, BTreeMap::new()).expect("the index");
    g
}

/// The brambles of the estate shaped as a loaded server's are.
const BRAMBLES: i64 = 12_000;
/// Those `e.status IN $live` keeps: 2,400 running and 12 waiting. More than
/// a seed takes from an index one read at a time (2,048), as on a loaded server,
/// where 5,023 are live: the seed is the label, and the filter narrows it.
const LIVE: u64 = 2_412;
/// Those that failed, and those that failed since the 20th.
const FAILED: u64 = 2_400;
const FAILED_SINCE: u64 = 1_200;

/// Twelve thousand brambles with texts of a few dozen bytes, `status`
/// declared. Of each five, one is running and one failed; twelve are
/// waiting. Each names its own workspace directory in its `context`, and
/// is dated a day of October that turns with its number: a failed one is
/// dated the 13th, the 18th, the 23rd or the 28th.
fn estate() -> Graph {
    let g = with_the_status_index();
    for lo in (0..BRAMBLES).step_by(4_000) {
        let p = BTreeMap::from([("lo".to_string(), Value::Int(lo)), ("hi".to_string(), Value::Int(lo + 3_999))]);
        counted(
            &g,
            "UNWIND range($lo, $hi) AS i CREATE (:Bramble {chestnut_crest: i, status: CASE WHEN i % 1000 = 9 \
             THEN 'waiting' WHEN i % 5 = 2 THEN 'running' WHEN i % 5 = 3 THEN 'failed' ELSE 'completed' END, \
             updated_at: '2026-10-' + toString(10 + i % 20) + 'T00:00:00Z', context: 'run ' + toString(i) + ' in \
             /workspaces/run-' + toString(i) + '/', results: 'result ' + toString(i)})",
            p,
        );
    }
    g
}

/// The estate with the choice switched off: the filter is every conjunct
/// over the start or nothing.
fn oracle() -> Graph {
    let g = estate();
    g.set_seed_filter_by_conjunct(false);
    g
}

/// An application's live sweep judges the brambles `status` keeps. FAILING
/// FIRST is the oracle's arm, which is what main did: a sweep that finds
/// nothing judged every one of the 12,000 brambles.
#[test]
fn the_live_sweep_judges_the_brambles_its_status_keeps() {
    let (subject, oracle) = (estate(), oracle());
    let cases: &[(&str, &str, Option<i64>)] = &[
        ("no text names it", "/workspaces/none/", None),
        ("a running one names it", "/workspaces/run-7002/", Some(7002)),
        ("a waiting one names it", "/workspaces/run-11009/", Some(11009)),
        ("a failed one names it", "/workspaces/run-8013/", None),
        ("a completed one names it", "/workspaces/run-8000/", None),
    ];
    for (what, needle, answer) in cases {
        let (rows, c) = counted(&subject, LIVE_SWEEP, params(needle));
        let want: Vec<Vec<Value>> = answer
            .map(|id| vec![Value::Int(id), Value::Str(if id == 7002 { "running" } else { "waiting" }.into())])
            .into_iter()
            .collect();
        assert_eq!(rows, want, "{what}");
        assert_eq!(count(&c, LEFT), 1, "{what}: {c:#?}");
        assert!(count(&c, IN_TESTED) <= LIVE, "{what}: the WHERE judged {} members: {c:#?}", count(&c, IN_TESTED));
        assert_eq!(count(&c, EVERY_MEMBER) + count(&c, KEPT_STREAMED), 0, "{what}: {c:#?}");

        let (orows, oc) = counted(&oracle, LIVE_SWEEP, params(needle));
        assert_eq!(rows, orows, "{what}");
        assert_eq!(count(&oc, LEFT), 0, "{what}: {oc:#?}");
        if answer.is_none() {
            assert_eq!(
                count(&oc, IN_TESTED),
                BRAMBLES as u64,
                "the premise: {what}: a sweep that finds nothing judges every member: {oc:#?}"
            );
        }
    }
}

/// The sweep of what failed since a date: its two conjuncts over `status`
/// and the dates are the filter, and the texts are judged of what they
/// keep.
#[test]
fn the_failed_sweep_judges_the_brambles_its_status_and_date_keep() {
    let (subject, oracle) = (estate(), oracle());
    let cases: &[(&str, &str, Option<i64>)] = &[
        ("no text names it", "/workspaces/none/", None),
        ("one that failed on the 23rd names it", "/workspaces/run-8013/", Some(8013)),
        ("one that failed on the 13th names it", "/workspaces/run-8003/", None),
        ("a running one names it", "/workspaces/run-7002/", None),
    ];
    for (what, needle, answer) in cases {
        let (rows, c) = counted(&subject, FAILED_SWEEP, params(needle));
        let want: Vec<Vec<Value>> =
            answer.map(|id| vec![Value::Int(id), Value::Str("failed".into())]).into_iter().collect();
        assert_eq!(rows, want, "{what}");
        assert_eq!(count(&c, LEFT), 1, "{what}: {c:#?}");
        // The date judged of those that failed, and the WHERE of those the
        // date keeps.
        assert!(
            count(&c, EVALUATED) <= FAILED + FAILED_SINCE + 8,
            "{what}: {} expressions evaluated: {c:#?}",
            count(&c, EVALUATED)
        );
        assert_eq!(count(&c, EVERY_MEMBER) + count(&c, KEPT_STREAMED), 0, "{what}: {c:#?}");

        let (orows, oc) = counted(&oracle, FAILED_SWEEP, params(needle));
        assert_eq!(rows, orows, "{what}");
        assert_eq!(count(&oc, LEFT), 0, "{what}: {oc:#?}");
        if answer.is_none() {
            assert!(
                count(&oc, EVALUATED) >= BRAMBLES as u64,
                "the premise: {what}: a sweep that finds nothing judges every member: {oc:#?}"
            );
        }
    }
}

/// WHAT THE FILTER KEEPS OF LARGE TEXTS IS READ A MEMBER AT A TIME under a
/// LIMIT. Three thousand brambles with two texts of 16 KiB each, four in
/// five of them running: the filter keeps 2,400, whose texts are 77 MB, past
/// what a seed may bind whole when the column cache keeps nothing. They are
/// read one at a time, each judged as it is read, none held.
#[test]
fn a_limit_bounded_seed_reads_what_its_filter_kept_a_member_at_a_time() {
    let wide = |by_conjunct: bool| {
        let g = with_the_status_index();
        g.set_prop_column_budget(0);
        g.set_seed_filter_by_conjunct(by_conjunct);
        let text = "the quick brown fox jumps over the lazy dog; ".repeat(365);
        assert!(text.len() >= 16 << 10);
        for lo in (0..3_000).step_by(500) {
            let p = BTreeMap::from([
                ("t".to_string(), Value::Str(text.clone())),
                ("lo".to_string(), Value::Int(lo)),
                ("hi".to_string(), Value::Int(lo + 499)),
            ]);
            counted(
                &g,
                "UNWIND range($lo, $hi) AS i CREATE (:Bramble {chestnut_crest: i, status: CASE WHEN i % 5 = 0 \
                 THEN 'completed' ELSE 'running' END, context: $t + toString(i), results: toString(i) + $t})",
                p,
            );
        }
        counted(
            &g,
            "MATCH (e:Bramble {chestnut_crest: 1007}) SET e.context = e.context + ' /workspaces/abc/ '",
            BTreeMap::new(),
        );
        g
    };
    let (subject, oracle) = (wide(true), wide(false));

    let (rows, c) = counted(&subject, LIVE_SWEEP, params("/workspaces/none/"));
    assert_eq!(rows, Vec::<Vec<Value>>::new());
    assert_eq!(count(&c, LEFT), 1, "{c:#?}");
    assert_eq!(count(&c, KEPT_STREAMED), 1, "{c:#?}");
    assert_eq!(count(&c, EVERY_MEMBER), 0, "{c:#?}");
    assert!(nodes_read(&c) <= 2_400, "{} nodes read for the 2,400 the filter kept: {c:#?}", nodes_read(&c));
    let (orows, oc) = counted(&oracle, LIVE_SWEEP, params("/workspaces/none/"));
    assert_eq!(rows, orows);
    assert_eq!(count(&oc, EVERY_MEMBER), 1, "the premise: every member is read a member at a time: {oc:#?}");
    assert!(nodes_read(&oc) >= 3_000, "the premise: {} nodes read: {oc:#?}", nodes_read(&oc));

    let (rows, c) = counted(&subject, LIVE_SWEEP, params("/workspaces/abc/"));
    assert_eq!(rows, [vec![Value::Int(1007), Value::Str("running".into())]]);
    assert_eq!(count(&c, KEPT_STREAMED), 1, "{c:#?}");
    // The drive stops at the window that reaches the limit, and a window is
    // as wide as the executor: no more than what the filter kept, at most.
    assert!(nodes_read(&c) <= 2_400, "{} nodes read for the 2,400 the filter kept: {c:#?}", nodes_read(&c));
    assert_eq!(counted(&oracle, LIVE_SWEEP, params("/workspaces/abc/")).0, rows);
}

/// THE ERRORS ARE THE WHERE'S, with the filter by conjunct and without. An
/// operand that is False hides the other operand's error of value (ledger
/// L-2251), and the filter must refuse a statement exactly where the WHERE
/// does.
///
/// A conjunct LEFT OUT that would raise for a member a taken one rejects: a
/// completed bramble whose `context` is a number, under `e.status IN $live
/// AND any(.. size(e.context) ..)`. The filter drops it by `status`; the
/// WHERE hides `size()` of a number behind the False `status`. Both answer.
///
/// A conjunct TAKEN that raises for a member a left-out one rejects: `any(n
/// IN $needles WHERE j.kind = n) AND 10 / j.d > 5` with a job whose `d` is 0
/// and whose `kind` no needle names. The filter is the division alone; it
/// keeps the member it raises for, and the WHERE, whose `any` is False of
/// it, hides the division. Raised by the filter, the statement would be
/// refused where the WHERE answers it. Both answer; and where the needles
/// DO name that job's kind, both refuse, by the division.
///
/// A VALUE THE FILTER SEEKS BY that raises: `any(n IN $needles WHERE j.kind
/// = n) AND j.at >= toString(10 / $zero)`, `at` declared. The taken
/// conjunct is a range its declared index seeks, and the seek evaluates the
/// division before it reads a member. Where no needle names a job the `any`
/// is False of every one and hides it: the WHERE answers 0. The filter
/// declines and the WHERE decides. Both answer 0; and where a needle names
/// a job, both refuse. (An EQUALITY whose value raises is refused on both
/// arms before this filter is reached: the seed's own seek evaluates it.)
#[test]
fn the_errors_are_the_wheres_on_both_arms() {
    const KEPT_FOR_THE_WHERE: &str =
        "interp.seed column filter kept a member its conjuncts raised for: the WHERE decides it";
    const DECLINED_FOR_THE_WHERE: &str =
        "interp.seed column filter declined for a sought value that raised: the WHERE decides it";
    // A conjunct left out that would raise.
    let sized = "MATCH (e:Bramble) WHERE e.status IN $live AND any(n IN $needles WHERE size(e.context) > \
                 size(n)) RETURN count(e) AS n";
    let odd = "CREATE (:Bramble {chestnut_crest: 99999, status: 'completed', context: 42})";
    let (subject, oracle) = (estate(), oracle());
    for g in [&subject, &oracle] {
        counted(g, odd, BTreeMap::new());
    }
    let (rows, c) = counted(&subject, sized, params("/x/"));
    assert_eq!(rows, [vec![Value::Int(LIVE as i64)]]);
    assert_eq!(count(&c, LEFT), 1, "{c:#?}");
    assert_eq!(counted(&oracle, sized, params("/x/")).0, rows);

    // A conjunct taken that raises. Three thousand jobs of kind a, b or c,
    // `d` 1, 2 or 3, each dated a day of October, `at` declared; and one of
    // kind z whose `d` is 0.
    let guarded = "MATCH (j:Job) WHERE any(n IN $needles WHERE j.kind = n) AND 10 / j.d > 5 RETURN count(j) AS n";
    let jobs = |by_conjunct: bool| {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_seed_filter_by_conjunct(by_conjunct);
        let ddl = parse_any("CREATE INDEX job_at FOR (j:Job) ON (j.at)").expect("parse");
        run_stmt(&g, &ddl, BTreeMap::new()).expect("the index");
        counted(
            &g,
            "UNWIND range(0, 2999) AS i CREATE (:Job {k: i, kind: ['a', 'b', 'c'][i % 3], d: 1 + i % 3 + (i / 3) % 2, \
             at: '2026-10-' + toString(10 + i % 20)})",
            BTreeMap::new(),
        );
        counted(&g, "CREATE (:Job {k: -1, kind: 'z', d: 0, at: '2026-10-09'})", BTreeMap::new());
        g
    };
    let needles = |xs: &[&str]| {
        BTreeMap::from([(
            "needles".to_string(),
            Value::List(xs.iter().map(|x| Value::Str((*x).into())).collect::<Vec<_>>().into()),
        )])
    };
    let (subject, oracle) = (jobs(true), jobs(false));
    // Kind a: i = 0, 3, 6, ..: d is 1 where (i / 3) is even, 2 where it is
    // odd; 10 / 1 > 5 and 10 / 2 is not. Five hundred.
    let (rows, c) = counted(&subject, guarded, needles(&["a", "nobody"]));
    assert_eq!(rows, [vec![Value::Int(500)]]);
    assert_eq!(count(&c, LEFT), 1, "{c:#?}");
    assert_eq!(count(&c, KEPT_FOR_THE_WHERE), 1, "the job whose d is 0 is kept for the WHERE: {c:#?}");
    assert_eq!(counted(&oracle, guarded, needles(&["a", "nobody"])).0, rows);
    // The needles name the job whose d is 0: no conjunct is False of it.
    let q = parse_statement(guarded).expect("parse");
    for (arm, g) in [("by conjunct", &subject), ("every conjunct or nothing", &oracle)] {
        let refused = run_query(g, &q, needles(&["a", "z"]));
        assert!(
            refused.as_ref().is_err_and(|e| e.to_string().to_lowercase().contains("zero")),
            "{arm}: a division by zero no conjunct hides was not raised: {refused:?}"
        );
    }

    // A value the filter seeks by that raises. No needle names a job.
    let sought = "MATCH (j:Job) WHERE any(n IN $needles WHERE j.kind = n) AND j.at >= toString(10 / $zero) RETURN \
                  count(j) AS n";
    let with_zero = |xs: &[&str]| {
        let mut p = needles(xs);
        p.insert("zero".to_string(), Value::Int(0));
        p
    };
    let (rows, c) = counted(&subject, sought, with_zero(&["nobody"]));
    assert_eq!(rows, [vec![Value::Int(0)]]);
    assert_eq!(count(&c, LEFT), 1, "{c:#?}");
    // The sought value raises before any member is read, and is not sought
    // (ledger L-2289): the filter does not decline; its conjunct raises for
    // each member it judges, and each is kept for the WHERE.
    assert_eq!(count(&c, DECLINED_FOR_THE_WHERE), 0, "the filter declined for a value its seek leaves unsought: {c:#?}");
    assert_eq!(count(&c, "interp.a sought value that raised was left to the WHERE"), 1, "{c:#?}");
    assert_eq!(count(&c, KEPT_FOR_THE_WHERE), 3_001, "every job is kept for the WHERE: {c:#?}");
    assert_eq!(counted(&oracle, sought, with_zero(&["nobody"])).0, rows);
    // A needle names the jobs of kind a: no conjunct is False of them.
    let q = parse_statement(sought).expect("parse");
    for (arm, g) in [("by conjunct", &subject), ("every conjunct or nothing", &oracle)] {
        let refused = run_query(g, &q, with_zero(&["a", "nobody"]));
        assert!(
            refused.as_ref().is_err_and(|e| e.to_string().to_lowercase().contains("zero")),
            "{arm}: a division by zero no conjunct hides was not raised: {refused:?}"
        );
    }
}

/// A PRINCIPAL WHO MAY SEE ONLY SOME LABELS is answered alike on both arms:
/// its scope is one more conjunct over the start, taken or left like any
/// other. Every tenth live bramble is also `:Sealed`; a principal from
/// whom that label is hidden is answered the sweep's rows without them, and
/// one who may see `:Sealed` alone is answered only them.
#[test]
fn a_restricted_principal_is_answered_alike_on_both_arms() {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use engram_graph::{AccessScope, Visibility, with_access};

    let names = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<BTreeSet<_>>();
    let scopes = [
        ("the sealed hidden", AccessScope { labels: Visibility { only: None, hidden: names(&["Sealed"]) }, ..AccessScope::default() }),
        (
            "the sealed alone",
            AccessScope {
                labels: Visibility { only: Some(names(&["Sealed"])), hidden: BTreeSet::new() },
                ..AccessScope::default()
            },
        ),
    ];
    let every_row = "MATCH (e:Bramble) WHERE e.status IN $live AND any(n IN $needles WHERE \
                     coalesce(e.context, '') CONTAINS n) RETURN e.chestnut_crest AS id ORDER BY id";
    let (subject, oracle) = (estate(), oracle());
    for g in [&subject, &oracle] {
        counted(g, "MATCH (e:Bramble) WHERE e.status = 'running' AND e.chestnut_crest % 50 = 2 SET e:Sealed", BTreeMap::new());
    }
    let q = parse_statement(every_row).expect("parse");
    // Of the 23 live brambles whose number starts with 70 (702, 707, 7002
    // to 7097, and 7009 that waits), the sealed are 702, 7002 and 7052.
    // What a node of two labels is to a principal who may see one of them
    // is the scope's rule, not this unit's: the second scope is held to the
    // other arm alone.
    for ((what, scope), want) in scopes.into_iter().zip([Some(20usize), None]) {
        let scope = Some(Arc::new(scope));
        let got = with_access(scope.clone(), || run_query(&subject, &q, params("/workspaces/run-70")));
        let walked = with_access(scope, || run_query(&oracle, &q, params("/workspaces/run-70")));
        match (got, walked) {
            (Ok(got), Ok(walked)) => {
                assert_eq!(got.rows, walked.rows, "{what}");
                if let Some(want) = want {
                    assert_eq!(got.rows.len(), want, "{what}: {:?}", got.rows);
                }
            }
            (Err(got), Err(walked)) => assert_eq!(got.to_string(), walked.to_string(), "{what}"),
            (got, walked) => panic!("{what}: one arm answers and the other refuses: {got:?} against {walked:?}"),
        }
    }
}

/// A FILTER WHOSE CONJUNCTS ARE ALL TAKEN, OR NONE, IS AS IT WAS; and the
/// rows of a statement that leaves a conjunct to the WHERE are the rows it
/// gave, with no LIMIT and under an aggregate too.
#[test]
fn what_the_evaluator_takes_whole_or_not_at_all_is_as_it_was() {
    let (subject, oracle) = (estate(), oracle());
    let all_taken = "MATCH (e:Bramble) WHERE e.status IN $live AND e.updated_at >= '2026-10-25' RETURN \
                     e.chestnut_crest AS id ORDER BY id LIMIT 3";
    let none_taken = "MATCH (e:Bramble) WHERE any(n IN $needles WHERE coalesce(e.context, '') CONTAINS n) \
                      RETURN e.chestnut_crest AS id LIMIT 1";
    for (what, src) in [("every conjunct taken", all_taken), ("no conjunct taken", none_taken)] {
        let (rows, c) = counted(&subject, src, params("/workspaces/run-7002/"));
        assert!(!rows.is_empty(), "{what}: the case answers nothing");
        assert_eq!(count(&c, LEFT), 0, "{what}: {c:#?}");
        assert_eq!(counted(&oracle, src, params("/workspaces/run-7002/")).0, rows, "{what}");
    }
    let every_row = "MATCH (e:Bramble) WHERE e.status IN $live AND any(n IN $needles WHERE \
                     coalesce(e.context, '') CONTAINS n) RETURN e.chestnut_crest AS id ORDER BY id";
    let counted_rows = "MATCH (e:Bramble) WHERE e.status IN $live AND any(n IN $needles WHERE \
                        coalesce(e.context, '') CONTAINS n) RETURN count(e) AS n, min(e.chestnut_crest) AS least";
    for (what, src) in [("every row, no LIMIT", every_row), ("an aggregate", counted_rows)] {
        // Every bramble whose number starts with 70 names this prefix.
        let (rows, c) = counted(&subject, src, params("/workspaces/run-70"));
        assert!(!rows.is_empty(), "{what}: the case answers nothing");
        assert_eq!(count(&c, LEFT), 1, "{what}: {c:#?}");
        assert!(count(&c, IN_TESTED) <= LIVE, "{what}: the WHERE judged {} members: {c:#?}", count(&c, IN_TESTED));
        assert_eq!(counted(&oracle, src, params("/workspaces/run-70")).0, rows, "{what}");
    }
    // The running ones of 702, 707 and 7002 to 7097, and 7009 that waits.
    assert_eq!(counted(&subject, every_row, params("/workspaces/run-70")).0.len(), 23);
}

/// A START A TAKEN CONJUNCT IS UNKNOWN OF IS NOT SHOWN TO THE REST (ledger
/// L-2298): the one place the lever's two arms differ, pinned.
///
/// `j.flag = 1 AND any(n IN $needles WHERE 10 / j.d > size(n))`, and a job
/// with no `flag` whose `d` is 0. Asked of that job the WHERE's AND is `null
/// AND <a division by zero>`, and a null hides nothing (ledger L-2251):
/// judging every member, the statement is refused. The filter is `j.flag =
/// 1` alone; it is unknown of that job, which goes no further, and the
/// statement answers the jobs whose flag is 1. That is where a seek stands,
/// on Neo4j too. Neo4j 5.26.27, measured 2026-11-12 (label Company, 13,954
/// members, 11,417 of them with no `sector`, `sector` indexed; the raiser is
/// `any(k IN [1] WHERE 10 / $zero > k)`, `$zero` 0):
///
/// | Statement | The unknown conjunct | Neo4j |
/// |---|---|---|
/// | `n.noSuchProperty = 1 AND <raiser>` | under a label scan's Filter | "/ by zero" |
/// | `<raiser> AND n.noSuchProperty = 1` | the same | "/ by zero" |
/// | `n.sector = 'no-such' AND <raiser>` | sought through the index | 0 |
/// | `n.sector > 'zzzzzz' AND <raiser>` | a range sought through it | 0 |
///
/// So Neo4j's outcome here is its plan's: the members a sought conjunct is
/// unknown of are never shown to the raiser. The filter by conjunct is the
/// seek's side of it, with a declared index or without one.
///
/// Where the job whose `d` is 0 HAS the flag, nothing hides the division on
/// either arm: both refuse.
#[test]
fn a_start_a_taken_conjunct_is_unknown_of_is_not_shown_to_the_rest() {
    let q = "MATCH (j:Job) WHERE j.flag = 1 AND any(n IN $needles WHERE 10 / j.d > size(n)) RETURN count(j) AS n";
    // Three thousand jobs, `flag` 0 or 1 by turns, `d` 1, 2 or 3; and one
    // whose `d` is 0, with the flag or without it.
    let jobs = |by_conjunct: bool, the_odd_one_flagged: bool| {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        g.set_seed_filter_by_conjunct(by_conjunct);
        counted(
            &g,
            "UNWIND range(0, 2999) AS i CREATE (:Job {k: i, flag: i % 2, d: 1 + i % 3})",
            BTreeMap::new(),
        );
        let odd = if the_odd_one_flagged {
            "CREATE (:Job {k: -1, flag: 1, d: 0})"
        } else {
            "CREATE (:Job {k: -1, d: 0})"
        };
        counted(&g, odd, BTreeMap::new());
        g
    };
    let needles = || {
        BTreeMap::from([(
            "needles".to_string(),
            Value::List(vec![Value::Str("a".into())].into()),
        )])
    };
    let parsed = parse_statement(q).expect("parse");
    let refused_by_zero = |arm: &str, g: &Graph| {
        let refused = run_query(g, &parsed, needles());
        assert!(
            refused.as_ref().is_err_and(|e| e.to_string().to_lowercase().contains("zero")),
            "{arm}: the division by zero was not raised: {refused:?}"
        );
    };

    // The odd one has no flag. By conjunct: answered, twice (the second
    // asking reads the columns the first left). Every conjunct or nothing:
    // refused.
    let subject = jobs(true, false);
    for asking in 1..=2 {
        let (rows, c) = counted(&subject, q, needles());
        assert_eq!(rows, [vec![Value::Int(1_500)]], "asking {asking}");
        assert_eq!(count(&c, LEFT), 1, "asking {asking}: {c:#?}");
    }
    refused_by_zero("every conjunct or nothing", &jobs(false, false));

    // The odd one has the flag: no conjunct is unknown or false of it.
    refused_by_zero("by conjunct", &jobs(true, true));
    refused_by_zero("every conjunct or nothing", &jobs(false, true));
}
