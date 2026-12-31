#![allow(clippy::disallowed_methods)]
//! A walk's members are judged by batches over the walk's own columns, where no cached column was lined up with
//! them: the same rows as one member at a time, in the same order, and the same errors, an error behind a condition
//! that is false among them. Held by statements drawn over values of every kind, each asked by batches, one member
//! at a time (the conditions' stages off) and by the general plan; by a column a publishing commit holds back; and
//! in a session that sees part, over an encrypted property, and within a transaction that has written.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::counters::{JUDGED_ONE_AT_A_TIME, PROP_COLUMN_READS_WALKED_WITH_A_COLUMN_HELD as NOT_SERVED};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, Visibility, run_query, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

type Rows = Result<Vec<Vec<Value>>, String>;

const BATCH: &str = "interp.columnar walk judged a batch of its members";
const PATIENCE: Duration = Duration::from_secs(60);
/// More than one batch, the second a short one.
const REEDS: i64 = 4_300;

/// The counters are the process's: one test at a time.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

struct Asked {
    rows: Rows,
    batches: u64,
    /// Members asked one at a time.
    singly: u64,
}

fn ask(g: &Graph, q: &str) -> Asked {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let params = BTreeMap::from([("given".to_string(), Value::Int(4))]);
    let before = JUDGED_ONE_AT_A_TIME.load(SeqCst);
    let (r, c) = engram_observe::with_counters(|| run_query(g, &parsed, params));
    Asked {
        rows: r.map(|r| r.rows).map_err(|e| format!("{e:?}")),
        batches: c.get(BATCH).copied().unwrap_or(0),
        singly: JUDGED_ONE_AT_A_TIME.load(SeqCst) - before,
    }
}

/// `q` by batches and one member at a time, which must be one answer and one error; the first.
fn both(g: &Graph, q: &str) -> Asked {
    let by_batches = ask(g, q);
    g.set_staged_conjuncts(false);
    let one_by_one = ask(g, q);
    g.set_staged_conjuncts(true);
    assert_eq!(one_by_one.batches, 0, "the premise: one at a time: `{q}`");
    assert_eq!(by_batches.rows, one_by_one.rows, "by batches another answer than one at a time: `{q}`");
    by_batches
}

/// [`both`], and the general plan's rows, or an error of its own.
fn all_three(g: &Graph, q: &str) -> Asked {
    let asked = both(g, q);
    g.set_columnar_scans(false);
    let general = ask(g, q).rows;
    g.set_columnar_scans(true);
    assert_eq!(asked.rows.as_ref().ok(), general.as_ref().ok(), "by batches another answer than the general plan's: `{q}`");
    asked
}

struct Numbers(u64);

impl Numbers {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }
}

/// A value of any kind, or none.
fn value(at: usize) -> Option<Value> {
    Some(match at {
        0..=2 => Value::Int(at as i64),
        3 => Value::Float(1.0),
        4 => Value::Float(2.5),
        5 => Value::Str(String::new()),
        6 => Value::Str("a".into()),
        7 => Value::Str("bc".into()),
        8 => Value::Bool(true),
        9 => Value::Date(18_262),
        10 => Value::List(vec![Value::Int(1), Value::Int(2)].into()),
        _ => return None,
    })
}

/// Three reeds have a number for `t`, a boolean for the others; three a list for `p`, and three for `q`: few enough
/// for another condition to be false of each now and then.
fn estate(g: &Graph, r: &mut Numbers) {
    for k in 0..REEDS {
        let mut props = BTreeMap::from([("k".to_string(), Value::Int(k)), ("n".to_string(), Value::Int(k % 10))]);
        for p in ["p", "q"] {
            let is_a_list = k % 1_400 == if p == "p" { 300 } else { 900 };
            let at = if is_a_list { 10 } else { [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 11][r.below(12)] };
            if let Some(v) = value(at) {
                props.insert(p.to_string(), v);
            }
        }
        if r.below(4) > 0 {
            props.insert("s".to_string(), Value::Str(["", "b", "abc", "words"][r.below(4)].into()));
        }
        let t = match r.below(8) {
            _ if k % 1_433 == 700 => Some(Value::Int(1)),
            0 => None,
            at => Some(Value::Bool(at % 2 == 0)),
        };
        props.extend(t.map(|t| ("t".to_string(), t)));
        g.create_node(&["Reed".to_string()], &props).expect("a reed");
    }
    g.create_node(&["One".to_string()], &BTreeMap::from([("n".to_string(), Value::Int(0))])).expect("a node");
}

/// Nothing is kept from one statement to the next, so each reads its columns by a walk.
fn keeping_nothing(g: &Graph) {
    g.set_columnar_scans(true);
    g.set_prop_column_budget(0);
}

/// Conditions that raise for no reed.
const PLAIN: [&str; 18] = [
    "e.n < 7",
    "e.n >= 3",
    "e.n < 1",
    "e.p = 1",
    "e.p > 1",
    "e.p <> 'a'",
    "e.p IN [1, 'a', null]",
    "NOT e.p IN [2, 'bc']",
    "e.s CONTAINS 'b'",
    "NOT coalesce(e.s, '-') CONTAINS 'w'",
    "e.q IS NULL",
    "(e.q IS NOT NULL OR e.n > 6)",
    "e.p < e.q",
    "coalesce(e.q, e.p) <> 'a'",
    "true",
    "(null OR e.n < 8)",
    "$given < e.n",
    "CASE WHEN e.n > 4 THEN e.p = 1 ELSE e.s IS NULL END",
];
/// And that raise for some: no boolean, or a function its argument refuses.
const RAISING: [&str; 6] = [
    "e.t",
    "NOT e.t",
    "(e.t OR e.n > 5)",
    "toString(coalesce(e.q, e.p)) >= 'b'",
    "toInteger(e.p) > 0",
    "(e.n < 4 AND toString(e.q) <> 'a')",
];

/// DRAWN: two to four conditions, plain ones before and behind one that may raise, asked by a projection of columns the
/// conditions read and of others, by one with a LIMIT, and by a filter before another pattern.
#[test]
fn drawn_conditions_give_the_same_rows_and_the_same_errors() {
    let _one = alone();
    let mut r = Numbers(41);
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    estate(&g, &mut r);
    keeping_nothing(&g);
    let raises: BTreeSet<&str> = RAISING
        .into_iter()
        .filter(|c| ask(&g, &format!("MATCH (e:Reed) WHERE {c} RETURN e.k AS k ORDER BY k")).rows.is_err())
        .collect();
    assert!(raises.len() >= 4, "the premise: these raise for some reed: {raises:?}");
    let (mut asked, mut by_batches, mut in_part, mut raised, mut hidden, mut with_rows) = (0, 0, 0, 0, 0, 0);
    for turn in 0..160 {
        let mut conditions: Vec<&str> = (0..1 + r.below(3)).map(|_| PLAIN[r.below(PLAIN.len())]).collect();
        let mut may_raise = false;
        if r.below(3) > 0 {
            let c = RAISING[r.below(RAISING.len())];
            may_raise = raises.contains(c);
            conditions.insert(r.below(conditions.len() + 1), c);
        }
        let all = conditions.join(" AND ");
        let q = match turn % 4 {
            0 => format!("MATCH (e:Reed) WHERE {all} RETURN e.k AS k ORDER BY k"),
            1 => format!("MATCH (e:Reed) WHERE {all} AND e.k >= 0 RETURN e.k AS k, coalesce(e.k, 0) AS c ORDER BY k DESC LIMIT 700"),
            2 => format!("MATCH (e:Reed), (o:One) WHERE {all} AND e.n >= o.n RETURN e.k AS k ORDER BY k"),
            _ => format!("MATCH (e:Reed) WHERE {all} RETURN e.k AS k LIMIT 9"),
        };
        // Which rows a LIMIT with no order gives is each plan's own.
        let a = if turn % 4 == 3 { both(&g, &q) } else { all_three(&g, &q) };
        asked += 1;
        by_batches += usize::from(a.batches > 0);
        in_part += usize::from(a.batches > 0 && a.singly > 0);
        match a.rows {
            Err(_) => raised += 1,
            Ok(rows) => {
                hidden += usize::from(may_raise);
                with_rows += usize::from(!rows.is_empty());
            }
        }
    }
    let told = format!(
        "asked {asked}: by batches {by_batches}, of them in part {in_part}; raised {raised}, an error hidden {hidden}, with rows {with_rows}"
    );
    println!("{told}");
    assert!(by_batches > 60, "judged one at a time: {told}");
    assert!(raised > 10 && hidden > 10 && in_part > 2 && with_rows > 40, "the premise, the hard ones: {told}");
}

/// A CONDITION FAILS FOR THE MEMBERS IT FAILED FOR: `t` is a number for three reeds, whose `n` is 0, 3 and 6. It is told
/// where one of them is still in question, a condition before or behind it true or unknown for it, and hidden where
/// each is false for one of the conditions.
#[test]
fn a_condition_fails_for_the_members_it_failed_for() {
    let _one = alone();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    estate(&g, &mut Numbers(5));
    keeping_nothing(&g);
    for (other, fails) in [
        ("e.n >= 0", true),
        ("NOT e.n IN [0, 3, 6]", false),
        // Two of the three hidden, and one told.
        ("NOT e.n IN [0, 3]", true),
        ("NOT e.n IN [0, 6]", true),
        // Unknown for all three, or false for them.
        ("(null OR e.n > 6)", true),
        ("(null AND e.n > 6)", false),
        ("(null OR e.n < 100) AND NOT e.n IN [0, 3, 6]", false),
    ] {
        for all in [format!("{other} AND e.t"), format!("e.t AND {other}")] {
            let q = format!("MATCH (e:Reed) WHERE {all} RETURN e.k AS k ORDER BY k");
            assert_eq!(ask(&g, &q).rows.is_err(), fails, "failed for other members than one at a time: `{q}`");
            all_three(&g, &q);
        }
    }
}

/// WHAT IS OF THE STATEMENT, and not of a member's value, is raised though the condition before it is false of every
/// member: a literal that is no boolean, a parameter that was not given.
#[test]
fn what_is_of_the_statement_is_hidden_by_no_false() {
    let _one = alone();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    estate(&g, &mut Numbers(7));
    keeping_nothing(&g);
    for (behind, may_answer) in [
        ("1", false),
        ("(e.n > 100 OR 'a')", false),
        ("e.p = $nobody_gave", false),
        ("coalesce(e.q, $nobody_gave) = 1", false),
        // And an error of a value is hidden.
        ("e.t", true),
        ("toString(e.q) = 'a'", true),
    ] {
        let q = format!("MATCH (e:Reed) WHERE e.n < 0 AND {behind} RETURN e.k AS k ORDER BY k");
        let asked = both(&g, &q);
        assert_eq!(asked.rows.is_ok(), may_answer, "`{q}`: {:?}", asked.rows);
    }
    // And each member asked by itself is counted; by batches, none.
    let q = "MATCH (e:Reed) WHERE e.n < 4 AND NOT e.q IS NULL RETURN e.k AS k ORDER BY k";
    assert_eq!(ask(&g, q).singly, 0, "the premise: by batches");
    g.set_staged_conjuncts(false);
    assert_eq!(ask(&g, q).singly, REEDS as u64, "what was asked one at a time was not counted");
}

/// `asking` beside a commit held from before it begins until the cache has once not served a column it holds.
fn beside_a_held_commit<T: Send>(g: &Graph, write: impl FnOnce(&Graph) + Send, asking: impl FnOnce() -> T + Send) -> T {
    let ((there, came), (go, gone)) = (channel::<()>(), channel::<()>());
    let hold = (Mutex::new(there), Mutex::new(gone));
    std::thread::scope(|s| {
        s.spawn(move || {
            g.begin_txn().expect("begin");
            write(g);
            g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
                let _ = hold.0.lock().expect("the sender").send(());
                let _ = hold.1.lock().expect("the receiver").recv_timeout(PATIENCE);
            })));
            g.commit_txn().expect("commit");
        });
        came.recv_timeout(PATIENCE).expect("the commit is held");
        let before = NOT_SERVED.load(SeqCst);
        let asked = s.spawn(asking);
        while NOT_SERVED.load(SeqCst) == before && !asked.is_finished() {
            std::thread::yield_now();
        }
        let _ = go.send(());
        asked.join().expect("the statement")
    })
}

/// ONE COLUMN HELD BACK, every one of them held: the walk is judged by batches from the cache's columns, the commit's
/// write in them.
#[test]
fn a_column_held_back_by_a_commit_has_no_member_asked_by_itself() {
    let _one = alone();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
    // At once by the walk: waiting for the commit it would be given the cached columns.
    g.set_wait_by_price(false);
    estate(&g, &mut Numbers(3));
    let q = "MATCH (e:Reed) WHERE e.n < 2 AND coalesce(e.s, '-') CONTAINS 'b' AND NOT e.q IS NULL RETURN e.k AS k ORDER BY k";
    for _ in 0..3 {
        ask(&g, q).rows.expect("the columns are kept");
    }
    let warm = ask(&g, q);
    assert_eq!((warm.batches, warm.singly), (0, 0), "the premise: judged over the cached columns");
    // A reed the statement did not find, and will.
    let (k, id) = (5i64, g.members_ids(Some("Reed")).expect("members")[5]);
    let found = |rows: &Rows| rows.as_ref().is_ok_and(|rows| rows.contains(&vec![Value::Int(k)]));
    assert!(!found(&warm.rows), "the premise: its `n` is 5");
    let write = |g: &Graph| {
        for (p, v) in [("n", Value::Int(1)), ("s", Value::Str("b".into())), ("q", Value::Int(1))] {
            g.set_prop(true, id, p, &v).expect("the write");
        }
    };
    let held_back = beside_a_held_commit(&g, write, || ask(&g, q));
    assert_eq!(held_back.singly, 0, "members were asked one at a time");
    assert_eq!(held_back.batches, 2, "the premise: by the walk");
    assert!(found(&held_back.rows), "an answer older than a commit that was visible: {:?}", held_back.rows);
    g.set_columnar_scans(false);
    assert_eq!(held_back.rows, ask(&g, q).rows, "by batches another answer than the general plan's");
}

/// A SESSION THAT SEES PART is judged by batches over what it may see, and one denied a property is refused it by name.
#[test]
fn a_restricted_session_is_answered_as_one_at_a_time() {
    let _one = alone();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    estate(&g, &mut Numbers(11));
    keeping_nothing(&g);
    let q = "MATCH (e:Reed) WHERE e.n < 3 AND coalesce(e.s, '-') CONTAINS 'b' RETURN e.k AS k ORDER BY k";
    let every = all_three(&g, q).rows.expect("answered");
    // Every reed of an even number has a second label, which the session may not see.
    let ids = g.members_ids(Some("Reed")).expect("members");
    for id in ids.iter().step_by(2) {
        g.add_labels(*id, &["Dark".to_string()]).expect("a label");
    }
    let set = |names: &[&str]| names.iter().map(ToString::to_string).collect::<BTreeSet<String>>();
    let hidden = AccessScope { labels: Visibility { only: None, hidden: set(&["Dark"]) }, ..AccessScope::default() };
    let seen = with_access(Some(Arc::new(hidden)), || all_three(&g, q)).rows.expect("answered");
    let light: Vec<Vec<Value>> = every.iter().filter(|r| matches!(r[0], Value::Int(k) if k % 2 == 1)).cloned().collect();
    assert!(!light.is_empty() && light.len() < every.len(), "the premise: some are hidden");
    assert_eq!(seen, light, "a hidden reed was answered, or one that isn't left out");
    let denied = AccessScope { denied_props: set(&["s"]), ..AccessScope::default() };
    let refused = with_access(Some(Arc::new(denied)), || all_three(&g, q)).rows;
    assert!(refused.as_ref().is_err_and(|e| e.contains("Forbidden")), "{refused:?}");
}

/// AN ENCRYPTED PROPERTY: refused to a session without its key, and answered alike to one that has it.
#[test]
fn an_encrypted_property_is_answered_as_one_at_a_time() {
    let _one = alone();
    let rng = Arc::new(SystemKeyRng::new());
    let custodian = Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone()));
    let ring = KeyRing::new(custodian, Arc::new(MemoryKeyTable::new()), rng, KeyRingConfig::default());
    let store = Store::with_at_rest(AtRest::new(Arc::new(ring), Arc::new(|| 1)));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("the realm's key");
    let key = ring.create_column_key(Realm(7), 1).expect("the column's key");
    let mut catalog = ColumnCatalog::default();
    let of = ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active };
    catalog.columns.insert("s".to_string(), of);
    g.set_columns(catalog).expect("the catalogue");
    let grants = |names: &[&str]| ColumnGrants {
        decrypt: names.iter().map(ToString::to_string).collect(),
        search: Default::default(),
    };
    g.with_columns(&grants(&[]), || estate(&g, &mut Numbers(13))).expect("keys");
    keeping_nothing(&g);
    let q = "MATCH (e:Reed) WHERE e.n < 3 AND e.s IS NOT NULL AND e.p <> 'a' RETURN e.k AS k, e.s AS s ORDER BY k";
    let with_key = g.with_columns(&grants(&["s"]), || all_three(&g, q)).expect("keys").0.rows;
    assert!(with_key.is_ok_and(|rows| !rows.is_empty()), "the premise: it is answered with the key");
    let without = g.with_columns(&grants(&[]), || all_three(&g, q)).expect("keys").0.rows;
    assert!(without.as_ref().is_err_and(|e| e.contains("Forbidden")), "{without:?}");
}

/// A TRANSACTION'S OWN WRITES are in its answers, and out of them once it is undone.
#[test]
fn a_transactions_own_writes_are_answered() {
    let _one = alone();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    estate(&g, &mut Numbers(17));
    keeping_nothing(&g);
    let q = "MATCH (e:Reed) WHERE e.n > 8 AND coalesce(e.s, '-') = 'its own' RETURN e.k AS k ORDER BY k";
    assert_eq!(all_three(&g, q).rows, Ok(Vec::new()));
    let id = g.members_ids(Some("Reed")).expect("members")[4_200];
    g.begin_txn().expect("begin");
    assert_eq!(all_three(&g, q).rows, Ok(Vec::new()), "before it writes");
    for (p, v) in [("n", Value::Int(9)), ("s", Value::Str("its own".into()))] {
        g.set_prop(true, id, p, &v).expect("the write");
    }
    assert_eq!(all_three(&g, q).rows, Ok(vec![vec![Value::Int(4_200)]]), "its own write");
    g.rollback_txn();
    assert_eq!(all_three(&g, q).rows, Ok(Vec::new()), "once it is undone");
}

/// WITH ITS OWN SWITCH OFF each member is asked by itself, to the same rows and the same errors, by a projection and by
/// a start's filter; and a statement over cached columns is judged in stages all the same.
#[test]
fn with_the_switch_off_each_member_is_asked_by_itself() {
    const LATER: &str = "interp.columnar predicate asked a later conjunct of the rows left alive alone";
    let _one = alone();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    estate(&g, &mut Numbers(11));
    g.set_columnar_scans(true);
    let kept = g.prop_column_budget();
    g.set_prop_column_budget(0);
    for q in [
        "MATCH (e:Reed) WHERE e.n < 4 AND NOT e.q IS NULL RETURN e.k AS k ORDER BY k",
        // Its first condition is the general plan's, and the start's filter takes the others.
        "MATCH (e:Reed) WHERE any(x IN ['none'] WHERE toString(e.k) <> x) AND e.n < 4 AND NOT e.q IS NULL RETURN e.k AS k ORDER BY k",
        // The three whose `t` is no boolean are False by the first.
        "MATCH (e:Reed) WHERE NOT e.n IN [0, 3, 6] AND e.t RETURN e.k AS k ORDER BY k",
    ] {
        let by_batches = ask(&g, q);
        assert!(by_batches.batches > 0, "the premise: by batches: `{q}`");
        g.set_judged_by_batches(false);
        let singly = ask(&g, q);
        g.set_judged_by_batches(true);
        assert_eq!(singly.batches, 0, "judged by batches with the switch off: `{q}`");
        assert!(singly.singly > 0, "no member was asked by itself with the switch off: `{q}`");
        assert_eq!(singly.rows, by_batches.rows, "other rows with the switch off: `{q}`");
    }
    // A `t` that is no boolean and that nothing hides: its batch is not judged, on or off, and its reed raises.
    let raises = "MATCH (e:Reed) WHERE e.n >= 0 AND e.t RETURN e.k AS k ORDER BY k";
    let with_batches = ask(&g, raises);
    g.set_judged_by_batches(false);
    assert!(with_batches.rows.is_err(), "the premise: it raises: `{raises}`");
    assert_eq!(ask(&g, raises).rows, with_batches.rows, "another error with the switch off: `{raises}`");
    g.set_prop_column_budget(kept);
    let q = "MATCH (e:Reed) WHERE e.n < 1 AND NOT e.q IS NULL RETURN e.k AS k ORDER BY k";
    let first = ask(&g, q).rows;
    ask(&g, q).rows.expect("its columns are kept");
    let parsed = parse_statement(q).expect("parses");
    let (over_columns, c) = engram_observe::with_counters(|| run_query(&g, &parsed, BTreeMap::new()));
    assert!(c.get(LATER).copied().unwrap_or(0) > 0, "the stages over cached columns went with the batches: {c:?}");
    assert_eq!(over_columns.map(|r| r.rows).map_err(|e| format!("{e:?}")), first);
}
