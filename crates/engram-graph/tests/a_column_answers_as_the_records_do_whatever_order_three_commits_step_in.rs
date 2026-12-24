// Real threads: three commits, each on a thread of its own, held in their
// windows and released in turn, are the behaviour under test, and the wide
// lane's executor runs scoped workers.
#![allow(clippy::disallowed_methods)]
//! Three commits stamped A < B < C, each writing one member, `x`, and one of
//! its own, take their steps in each of the six orders, and every read
//! answers as the records do (ledger L-2545).
//!
//! A commit's notes go on a cached column at its step, so a column takes them
//! in step order, and a fold keeps each node's newest note by stamp. Each
//! commit is held in its window (`Graph::set_commit_window_hook_for_test`,
//! re-armed for the next commit once the one before has taken it), and each
//! begins once the one before it is held, its rows visible: so stamp order
//! is begin order, and no commit conflicts with the one before it. Then the
//! three are released one at a time in the order a test names.
//!
//! After each step the sum and the count of the members answer as the
//! records do (between the steps, for the commits of properties alone: a
//! held commit's rows are visible before its labels' changes are recorded);
//! while a commit is still held no read folds, since no fold takes notes
//! while a commit of the graph publishes; and after the last step the sum is
//! folded from the notes, `x` holding C's value. Each commit
//! that steps after a later-stamped one is counted
//! (`engram_commits_stepped_out_of_stamp_order_total`), and each that began
//! publishing while another was held is counted beside it.
//!
//! Every other structure that catches up from a log is read after the last
//! step, and answers as the records do: a seek of a declared index, a seek
//! of a key no index is declared over, a seek of a composite index, the
//! label's membership, and a relationship population. Two kinds of commit:
//! one writing properties alone (`code`, `mark` and `name` with `score`),
//! and one that also moves members out of the label and back and makes,
//! deletes and changes relationships.
//!
//! Re-stamp and fold on, the property indexed and not, in every lane.

use std::collections::BTreeMap;
use std::sync::Mutex;

use engram_cypher::Value;
use engram_graph::Graph;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

#[path = "support/held_commits.rs"]
mod held_commits;

use held_commits::{
    BESIDE_ANOTHER, COUNT, Commit, Counters, FOLDED, HeldCommit, LANES, Lane, PASSED_OVER, SERVED, STEPPED_OUT_OF_ORDER, SUM,
    Structures, WRITTEN_KEY, add, commit_held_and_step_in, corpus, count_of, in_lane, in_txn, int, out_of_stamp_order,
    read_structures, records, warm_structures,
};

/// The member every commit writes, the member of each commit's own, and
/// the members the second kind moves out of the label and back.
const X_KEY: usize = WRITTEN_KEY as usize;
const OWN_KEYS: [usize; 3] = [101, 102, 103];
/// Out at A, back at B, out again at C: not a member after the three.
const MOVED_KEY: usize = 50;
/// Out at A, back at C, untouched by B: a member after the three.
const BACK_KEY: usize = 60;
/// The members the second kind's new relationships end at.
const LINK_ENDS: [usize; 2] = [200, 201];

#[derive(Clone, Copy, Debug)]
enum Kind {
    /// `score`, `code`, `mark` and `name` of `x` and of the commit's own
    /// member.
    Props,
    /// Those, and members moved out of the label and back, and
    /// relationships made, deleted and changed.
    PropsLabelsAndLinks,
}

/// What the commit stamped `k`-th (0, 1, 2: A, B, C) writes, in its own
/// transaction; the relationships it makes go into `made`.
fn writes(g: &Graph, k: usize, kind: Kind, ids: &[u64], links: &[u64], made: &Mutex<Vec<u64>>) -> Result<(), String> {
    let n = k as i64 + 1;
    let (x, own) = (ids[X_KEY], ids[OWN_KEYS[k]]);
    let item = ["Item".to_string()];
    in_txn(g, || {
        g.set_prop(true, x, "score", &Value::Int(n))?;
        g.set_prop(true, x, "code", &Value::Int(20_000 + n))?;
        g.set_prop(true, x, "mark", &Value::Int(20_000 + n))?;
        g.set_prop(true, x, "name", &Value::Str(format!("x{n}")))?;
        g.set_prop(true, own, "score", &Value::Int(1_000 + n))?;
        g.set_prop(true, own, "code", &Value::Int(30_000 + n))?;
        g.set_prop(true, own, "mark", &Value::Int(30_000 + n))?;
        g.set_prop(true, own, "name", &Value::Str(format!("o{n}")))?;
        if let Kind::PropsLabelsAndLinks = kind {
            let (moved, back) = (ids[MOVED_KEY], ids[BACK_KEY]);
            match k {
                0 => {
                    g.remove_labels(moved, &item)?;
                    g.remove_labels(back, &item)?;
                    let w = BTreeMap::from([("w".to_string(), Value::Int(5_001))]);
                    let r = g.create_rel(own, "LINK", ids[LINK_ENDS[0]], &w)?;
                    made.lock().expect("made").push(r);
                }
                1 => {
                    g.add_labels(moved, &item)?;
                    g.delete_rel(links[3])?;
                }
                _ => {
                    g.remove_labels(moved, &item)?;
                    g.add_labels(back, &item)?;
                    g.set_prop(false, links[5], "w", &Value::Int(7_003))?;
                    let w = BTreeMap::from([("w".to_string(), Value::Int(5_003))]);
                    let r = g.create_rel(own, "LINK", ids[LINK_ENDS[1]], &w)?;
                    made.lock().expect("made").push(r);
                }
            }
        }
        Ok(())
    })
}

/// One case's outcome.
struct Case {
    took_column: bool,
    failures: Vec<String>,
    /// The counters of the read after the last step.
    last: Counters,
    structures: Structures,
}

fn case(order: [usize; 3], kind: Kind, indexed: bool, lane: Lane) -> Case {
    let at = format!("{order:?}, {kind:?}, {}, {lane:?}", if indexed { "indexed" } else { "not indexed" });
    let mut failures = Vec::new();
    let (g, ids, links) = corpus(true, true, indexed);
    in_lane(&g, lane);

    let recs = records(&g, &ids, &links);
    warm_structures(&g, &recs);
    assert_eq!(int(&g, SUM).0, recs.sum(), "{at}: the sum before the commits, cold");
    let (warm, c) = int(&g, SUM);
    assert_eq!(warm, recs.sum(), "{at}: the sum before the commits, warm");
    let took_column = count_of(&c, SERVED) > 0;

    let made = Mutex::new(Vec::new());
    let commit_a = |g: &Graph| writes(g, 0, kind, &ids, &links, &made);
    let commit_b = |g: &Graph| writes(g, 1, kind, &ids, &links, &made);
    let commit_c = |g: &Graph| writes(g, 2, kind, &ids, &links, &made);
    let mut last = Counters::new();
    let mut gaps = Vec::new();
    let commits: [Commit<'_>; 3] = [&commit_a, &commit_b, &commit_c];
    let held: Vec<HeldCommit> = commit_held_and_step_in(&g, &commits, &order, |j, still| {
        let rels: Vec<u64> = links.iter().copied().chain(made.lock().expect("made").iter().copied()).collect();
        let recs = records(&g, &ids, &rels);
        let (sum, cs) = int(&g, SUM);
        let (count, cc) = int(&g, COUNT);
        // While a commit is held its rows are visible and its labels'
        // changes not yet recorded, so a read may see its properties and
        // not its membership: only the commits of properties alone are held
        // to the records between the steps.
        let judged = still == 0 || matches!(kind, Kind::Props);
        if judged && (sum != recs.sum() || count != recs.count()) {
            gaps.push(format!(
                "after commit {j} stepped, {still} still held: sum {sum} and count {count}, the records {} and {}",
                recs.sum(),
                recs.count()
            ));
        }
        if still > 0 && count_of(&cs, FOLDED) + count_of(&cc, FOLDED) > 0 {
            gaps.push(format!("after commit {j} stepped, {still} still held: a read folded while a commit published"));
        }
        if still == 0 {
            last = cs;
        }
    });
    failures.extend(gaps.into_iter().map(|line| format!("{at}: {line}")));

    for (k, h) in held.iter().enumerate() {
        if !h.committed() {
            failures.push(format!("{at}: setup: commit {k} did not commit: {:?}", h.outcome));
        }
    }
    let stamps: Vec<Option<u64>> = held.iter().map(|h| h.ts).collect();
    if !stamps.iter().all(Option::is_some) || stamps.windows(2).any(|w| w[0] >= w[1]) {
        failures.push(format!("{at}: setup: the commits' stamps are not held in order: {stamps:?}"));
    }
    let stepped_out: u64 = held.iter().map(|h| count_of(&h.counters, STEPPED_OUT_OF_ORDER)).sum();
    if stepped_out != out_of_stamp_order(&order) {
        failures.push(format!(
            "{at}: {stepped_out} commit(s) counted as stepping after a later-stamped one, not {}",
            out_of_stamp_order(&order)
        ));
    }
    for (k, h) in held.iter().enumerate().skip(1) {
        if count_of(&h.counters, BESIDE_ANOTHER) == 0 {
            failures.push(format!("{at}: commit {k} began publishing beside a held commit, uncounted"));
        }
    }

    let rels: Vec<u64> = links.iter().copied().chain(made.lock().expect("made").iter().copied()).collect();
    let recs = records(&g, &ids, &rels);
    let x = recs.nodes.get(&ids[X_KEY]).and_then(|r| r.props.get("score").cloned());
    if x != Some(Value::Int(3)) {
        failures.push(format!("{at}: the record of x holds {x:?}, not C's 3"));
    }
    if let Kind::PropsLabelsAndLinks = kind {
        let member = |key: usize| recs.nodes.get(&ids[key]).is_some_and(|r| r.labels.contains("Item"));
        if member(MOVED_KEY) || !member(BACK_KEY) {
            failures.push(format!("{at}: the records' members are not C's"));
        }
    }
    let own_codes: Vec<i64> = (1..=3).flat_map(|n| [30_000 + n, 10_000 + OWN_KEYS[n as usize - 1] as i64]).collect();
    let moved_codes = [10_000 + MOVED_KEY as i64, 10_000 + BACK_KEY as i64];
    let codes: Vec<i64> =
        [20_001, 20_002, 20_003, 10_000 + X_KEY as i64].into_iter().chain(own_codes).chain(moved_codes).collect();
    let tag_names = [
        ("d", "x1"),
        ("d", "x2"),
        ("d", "x3"),
        ("d", "n7"),
        ("b", "o1"),
        ("c", "o2"),
        ("d", "o3"),
        ("c", "n50"),
        ("a", "n60"),
    ];
    let structures = read_structures(&g, &recs, &codes, &codes, &tag_names);
    failures.extend(structures.apart.iter().map(|a| format!("{at}: after the last step: {a}")));
    Case {
        took_column,
        failures,
        last,
        structures,
    }
}

/// Every case of `order`: each kind of commit, the property indexed and
/// not, in every lane.
fn in_every_lane(order: [usize; 3]) {
    let (mut took, mut folded_last, mut passed_over) = (0usize, 0usize, 0u64);
    let mut failures = Vec::new();
    let mut structures = Structures::default();
    let mut last = Counters::new();
    for kind in [Kind::Props, Kind::PropsLabelsAndLinks] {
        for indexed in [false, true] {
            for lane in LANES {
                let c = case(order, kind, indexed, lane);
                if c.took_column {
                    if let Kind::Props = kind {
                        took += 1;
                        folded_last += usize::from(count_of(&c.last, FOLDED) > 0);
                        passed_over += count_of(&c.last, PASSED_OVER);
                    }
                    add(&mut last, &c.last);
                }
                failures.extend(c.failures);
                structures.add(c.structures);
            }
        }
    }
    eprintln!(
        "{order:?}: {took} case(s) of properties alone served the sum from the column before the commits; the read \
         after the last step folded in {folded_last} of them and passed over {passed_over} older note(s); the \
         structures' reads went through {:?}",
        structures.through
    );
    eprintln!(
        "{order:?}: the reads after the last step moved {:?}",
        last.iter().filter(|(k, _)| k.starts_with("graph.property column")).collect::<BTreeMap<_, _>>()
    );
    assert!(took > 0, "{order:?}: no lane served the sum from the column, so this proves nothing");
    if folded_last == 0 {
        failures.push(format!("{order:?}: no read after the last step folded the commits' notes"));
    }
    // A later-stamped note arrives before an older one exactly when the
    // steps are out of stamp order.
    if (passed_over > 0) != (out_of_stamp_order(&order) > 0) {
        failures.push(format!(
            "{order:?}: the folds passed over {passed_over} older note(s), with {} step(s) out of stamp order",
            out_of_stamp_order(&order)
        ));
    }
    let never = structures.never_through();
    if !never.is_empty() {
        failures.push(format!("{order:?}: no read went through {never:?}, so they were not tested"));
    }
    assert!(failures.is_empty(), "{order:?}: {} failure(s):\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn a_b_c() {
    in_every_lane([0, 1, 2]);
}

#[test]
fn a_c_b() {
    in_every_lane([0, 2, 1]);
}

#[test]
fn b_a_c() {
    in_every_lane([1, 0, 2]);
}

#[test]
fn b_c_a() {
    in_every_lane([1, 2, 0]);
}

#[test]
fn c_a_b() {
    in_every_lane([2, 0, 1]);
}

#[test]
fn c_b_a() {
    in_every_lane([2, 1, 0]);
}
