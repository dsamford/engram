//! TWO AT ONCE over one node, as a server runs them: each in a transaction of its own, both run
//! before either commits. What the second to commit is told, and what it finds when it is run again.
//!
//! - two who each write a node of their own and judge by the other's: one is refused, by whichever
//!   road the other's node was read, with precision locking and without;
//! - who judged by there being none is refused where one was made, under precision locking alone;
//! - errands under a unique tag, each take under a name of its own: taken by one of two takers, made once by
//!   two MERGEs, ended by who holds them alone; new work is lost in no order of a put, a take and an end;
//! - each of these finds its nodes by the constraint's markers, over a label of any size;
//! - a take that names its lane is refused where a due errand is put there, and runs again;
//! - eight takers beside each other take every errand once, and beside two who put, the last work put is done.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;
type Params = BTreeMap<String, Value>;

const BY_MARKERS: &str = "interp.seed answered from a constraint's markers";
const BY_THE_LABEL: &str = "interp.seed walked its label";
const BY_AN_UNDECLARED_INDEX: &str = "interp.seed answered by an undeclared key's index";

fn ask(g: &Graph, src: &str, p: &Params) -> Result<Rows, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, p.clone()).map(|r| r.rows)
}

fn run(g: &Graph, src: &str, p: &Params) -> Rows {
    ask(g, src, p).unwrap_or_else(|e| panic!("run `{src}`: {e:?}"))
}

fn text(s: &str) -> Value {
    Value::Str(s.into())
}

fn params(pairs: &[(&str, Value)]) -> Params {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn is_conflict(e: &RunError) -> bool {
    matches!(e, RunError::Graph(GraphError::TxnConflict))
}

/// Commit what ran: `None` where it was refused as a conflict, as it ran or at its commit.
fn settled<T>(g: &Graph, txn: GraphTxn, ran: Result<T, RunError>) -> Option<T> {
    match ran {
        Ok(what) => match g.commit_owned(txn) {
            Ok(()) => Some(what),
            Err(GraphError::TxnConflict) => None,
            Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
        },
        Err(e) if is_conflict(&e) => {
            g.rollback_owned(txn);
            None
        }
        Err(e) => panic!("the statement failed otherwise than by a conflict: {e:?}"),
    }
}

/// Run `src` as a server runs a statement of its own: again, until its commit stands.
fn autocommit(g: &Graph, src: &str, p: &Params) -> Rows {
    for _ in 0..4_096 {
        let (txn, ran) = g.with_txn(g.open_txn(), || ask(g, src, p));
        if let Some(rows) = settled(g, txn, ran) {
            return rows;
        }
        std::thread::yield_now();
    }
    panic!("`{src}` lost every race");
}

/// `one` and `two` run, neither seeing the other, then committed in that order. The first stands and the second is
/// refused; what each gives, the second when it is run again.
fn beside(g: &Graph, one: (&str, &Params), two: (&str, &Params)) -> (Rows, Rows) {
    let (first, first_ran) = g.with_txn(g.open_txn(), || ask(g, one.0, one.1));
    let (second, second_ran) = g.with_txn(g.open_txn(), || ask(g, two.0, two.1));
    let first = settled(g, first, first_ran).unwrap_or_else(|| panic!("the first to commit was refused: `{}`", one.0));
    assert!(settled(g, second, second_ran).is_none(), "both of two stand: `{}` beside `{}`", one.0, two.0);
    (first, autocommit(g, two.0, two.1))
}

// ─── Each writes its own and reads the other's ──────────────────────────────

/// How keepers are found by their number.
#[derive(Clone, Copy, Debug)]
enum Found {
    Constraint,
    Index,
    Label,
}

/// Keepers 1 and 2 are awake, and `asleep` more are not.
fn keepers(found: Found, asleep: i64, is_precise: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = Params::new();
    match found {
        Found::Constraint => drop(run(&g, "CREATE CONSTRAINT keeper_n FOR (k:Keeper) REQUIRE k.n IS UNIQUE", &none)),
        Found::Index => drop(run(&g, "CREATE INDEX keeper_n FOR (k:Keeper) ON (k.n)", &none)),
        Found::Label => {}
    }
    run(&g, "UNWIND [1, 2] AS n CREATE (:Keeper {n: n, awake: true})", &none);
    run(&g, "UNWIND range(1, $asleep) AS i CREATE (:Keeper {n: 100 + i, awake: false})", &params(&[("asleep", Value::Int(asleep))]));
    // Read twice: what a read keeps is there for the next.
    for _ in 0..2 {
        run(&g, "MATCH (k:Keeper) WHERE k.awake = true RETURN count(k) AS c", &none);
        run(&g, "MATCH (k:Keeper {n: 1}) RETURN k.awake AS awake", &none);
    }
    g.set_precision_locking(is_precise);
    g
}

const GUARD: &str = "MATCH (me:Keeper {n: $mine}) SET me._guard = randomUUID()";
const SLEEP: &str = "MATCH (me:Keeper {n: $mine}) SET me.awake = false";

/// What a keeper judges by before it goes to sleep, and the least it must find.
const JUDGED_BY: [(&str, i64); 4] = [
    ("MATCH (k:Keeper {n: $other}) WHERE k.awake = true RETURN count(k) AS c", 1),
    ("MATCH (k:Keeper {n: $other}) RETURN CASE WHEN k.awake THEN 1 ELSE 0 END AS c", 1),
    ("MATCH (k:Keeper) WHERE k.awake = true RETURN count(k) AS c", 2),
    ("MATCH (k:Keeper) WHERE k.awake = true AND k.n <> $mine RETURN 1 AS c ORDER BY k.n LIMIT 1", 1),
];

/// The keeper goes to sleep where another is awake, in three statements of one transaction: whether it did.
fn turn(g: &Graph, judged_by: (&str, i64), p: &Params) -> Result<bool, RunError> {
    ask(g, GUARD, p)?;
    let found = ask(g, judged_by.0, p)?;
    let others = matches!(found.first().and_then(|r| r.first()), Some(Value::Int(c)) if *c >= judged_by.1);
    if others {
        ask(g, SLEEP, p)?;
    }
    Ok(others)
}

fn keeper(mine: i64) -> Params {
    params(&[("mine", Value::Int(mine)), ("other", Value::Int(3 - mine))])
}

fn awake(g: &Graph) -> Rows {
    run(g, "MATCH (k:Keeper) WHERE k.awake = true RETURN k.n AS n ORDER BY n", &Params::new())
}

/// EACH WRITES A GUARD ON ITS OWN NODE AND JUDGES BY THE OTHER'S: the second to commit is refused, for the first
/// changed what it read; run again it finds the other asleep, and stays.
#[test]
fn of_two_who_judge_by_each_others_node_one_is_refused() {
    for found in [Found::Constraint, Found::Index, Found::Label] {
        for asleep in [3, 700] {
            for is_precise in [true, false] {
                for judged_by in JUDGED_BY {
                    let what = format!("{found:?}, {asleep} asleep, precise {is_precise}, by `{}`", judged_by.0);
                    let g = keepers(found, asleep, is_precise);
                    let (one, two) = (keeper(1), keeper(2));
                    let (first, first_ran) = g.with_txn(g.open_txn(), || turn(&g, judged_by, &one));
                    let (second, second_ran) = g.with_txn(g.open_txn(), || turn(&g, judged_by, &two));
                    assert!(matches!((&first_ran, &second_ran), (Ok(true), Ok(true))), "{what}: the premise: each found the other awake");
                    assert_eq!(settled(&g, first, first_ran), Some(true), "{what}: the first to commit was refused");
                    assert_eq!(settled(&g, second, second_ran), None, "{what}: both went to sleep, each on the other's word");
                    let (again, ran) = g.with_txn(g.open_txn(), || turn(&g, judged_by, &two));
                    assert_eq!(settled(&g, again, ran), Some(false), "{what}: run again it finds nobody else awake");
                    assert_eq!(awake(&g), vec![vec![Value::Int(2)]], "{what}: one is awake");
                }
            }
        }
    }
}

/// THE SAME IN ONE STATEMENT, which a server runs again itself.
#[test]
fn of_two_statements_that_judge_by_each_others_node_one_gives_no_row() {
    let src = "MATCH (me:Keeper {n: $mine}) SET me._guard = randomUUID() WITH me MATCH (k:Keeper {n: $other}) \
               WHERE k.awake = true SET me.awake = false RETURN me.n AS n";
    for found in [Found::Constraint, Found::Index, Found::Label] {
        for asleep in [3, 700] {
            let g = keepers(found, asleep, true);
            let (first, again) = beside(&g, (src, &keeper(1)), (src, &keeper(2)));
            assert_eq!(first, vec![vec![Value::Int(1)]], "{found:?}, {asleep} asleep");
            assert_eq!(again, Rows::new(), "{found:?}, {asleep} asleep: run again it finds the other asleep");
            assert_eq!(awake(&g), vec![vec![Value::Int(2)]], "{found:?}, {asleep} asleep: one is awake");
        }
    }
}

/// WHO JUDGES BY THERE BEING NONE is refused where one was made meanwhile, for precision locking holds what was looked
/// for. Without it, and with no constraint on what is looked for, both stand.
#[test]
fn who_judged_by_there_being_none_is_refused_one_only_under_precision_locking() {
    for is_precise in [true, false] {
        let g = keepers(Found::Constraint, 3, is_precise);
        let p = keeper(1);
        let (txn, ran) = g.with_txn(g.open_txn(), || {
            ask(&g, GUARD, &p)?;
            let none = ask(&g, "MATCH (o:Summons {to: $mine}) RETURN count(o) AS c", &p)?;
            assert_eq!(none, vec![vec![Value::Int(0)]], "the premise: there is none");
            ask(&g, SLEEP, &p)
        });
        autocommit(&g, "CREATE (:Summons {to: $mine})", &p);
        assert_eq!(settled(&g, txn, ran).is_none(), is_precise, "one was made meanwhile, precise {is_precise}");
    }
}

// ─── Errands under a unique tag ─────────────────────────────────────────────

const NOW: &str = "2030-01-01T10:00:00Z";
const AGAIN: &str = "2030-01-01T10:05:00Z";
const LATER: &str = "2030-01-01T10:30:00Z";

const DUE: &str = "MATCH (e:Errand) WHERE e.lane = $lane AND e.after <= $now RETURN e.tag AS tag ORDER BY e.after ASC, tag LIMIT 16";
/// Taken until `$again`, by a take named `$taken`: a name that no other take has.
const TAKE: &str = "UNWIND $tags AS tag MATCH (e:Errand {tag: tag}) WHERE e.after <= $now \
                    SET e.after = $again, e.holder = $taken RETURN e.id AS id, e.work AS work";
/// Ended, where it is held still by the take that did it.
const END: &str = "UNWIND $pieces AS piece MATCH (e:Errand {tag: piece.tag}) WHERE e.holder = piece.taken DELETE e";
/// New work for a tag: nobody holds it from then on, and one that stands is due when it was.
const PUT: &str = "UNWIND $pieces AS piece MERGE (e:Errand {tag: piece.tag}) \
                   ON CREATE SET e.lane = $lane, e.id = piece.id, e.since = $now, e.after = $after \
                   SET e.work = piece.work, e.holder = ''";

/// The controls: a take that names the lane, and a delete that asks for no holder.
const TAKE_NAMING_ITS_LANE: &str = "UNWIND $tags AS tag MATCH (e:Errand {tag: tag}) WHERE e.lane = $lane AND e.after <= $now \
                                    SET e.after = $again RETURN e.id AS id, e.work AS work";
const DROP: &str = "UNWIND $tags AS tag MATCH (e:Errand {tag: tag}) DELETE e";

/// `due` errands of the lane `near`, tagged `t0` on, and `others` of another lane.
fn errands(due: i64, others: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE CONSTRAINT errand_tag FOR (e:Errand) REQUIRE e.tag IS UNIQUE", &Params::new());
    for (lane, first, n) in [("near", "t", due), ("far", "f", others)] {
        let p = params(&[("lane", text(lane)), ("first", text(first)), ("n", Value::Int(n)), ("now", text(NOW))]);
        run(
            &g,
            "UNWIND range(1, $n) AS i WITH i - 1 AS i CREATE (:Errand {tag: $first + toString(i), id: $first + toString(i), \
             lane: $lane, work: 'first', since: $now, after: $now, holder: ''})",
            &p,
        );
    }
    g.set_precision_locking(true);
    g
}

/// A take of `tags` named `taken`, now.
fn taking(tags: &[&str], taken: &str) -> Params {
    let tags = Value::List(tags.iter().map(|t| text(t)).collect::<Vec<_>>().into());
    params(&[("tags", tags), ("lane", text("near")), ("now", text(NOW)), ("again", text(AGAIN)), ("taken", text(taken))])
}

/// The same once the first takes' time is over.
fn taking_later(tags: &[&str], taken: &str) -> Params {
    let mut p = taking(tags, taken);
    p.extend([("now".to_string(), text(AGAIN)), ("again".to_string(), text(LATER))]);
    p
}

/// The end of what the take `taken` took of `tags`.
fn ending(tags: &[&str], taken: &str) -> Params {
    let piece = |t: &&str| Value::Map(params(&[("tag", text(t)), ("taken", text(taken))]));
    params(&[("pieces", Value::List(tags.iter().map(piece).collect::<Vec<_>>().into()))])
}

/// Pieces of `work`, one a tag, each with `id`.
fn pieces(tags: &[&str], id: &str, work: &str) -> Params {
    let piece = |t: &&str| Value::Map(params(&[("tag", text(t)), ("id", text(id)), ("work", text(work))]));
    let pieces = Value::List(tags.iter().map(piece).collect::<Vec<_>>().into());
    params(&[("pieces", pieces), ("lane", text("near")), ("now", text(NOW)), ("after", text(LATER))])
}

/// What is under `tag`: its id, its work, when it is due and who holds it.
fn under(g: &Graph, tag: &str) -> Rows {
    run(g, "MATCH (e:Errand {tag: $tag}) RETURN e.id AS id, e.work AS work, e.after AS after, e.holder AS holder", &params(&[("tag", text(tag))]))
}

/// BY THE CONSTRAINT'S MARKERS, a tag there or not, in a label of a few and of many: no label is walked and no index
/// nobody declared is asked.
#[test]
fn each_finds_its_errands_by_the_constraint_over_a_label_of_any_size() {
    for others in [5, 700] {
        let g = errands(4, others);
        let of = taking(&["t0", "none", "t2"], "one");
        let end = ending(&["t0", "none", "t2"], "one");
        for (src, p) in [(TAKE, &of), (PUT, &pieces(&["t1", "new", "t3"], "n", "second")), (END, &end), (DROP, &of)] {
            let (txn, (ran, c)) = g.with_txn(g.open_txn(), || engram_observe::with_counters(|| ask(&g, src, p)));
            assert!(settled(&g, txn, ran).is_some(), "the premise: nobody is beside it: `{src}`");
            let count = |k: &str| c.get(k).copied().unwrap_or(0);
            assert_eq!(count(BY_MARKERS), 3, "{others} others: not each tag by the markers: `{src}`: {c:#?}");
            assert_eq!((count(BY_THE_LABEL), count(BY_AN_UNDECLARED_INDEX)), (0, 0), "{others} others: `{src}`: {c:#?}");
        }
    }
}

/// TWO TAKERS OF ONE TAG: one row in all, and it is the first's. Of two lists that share a tag the second taker gets
/// the rest. Takers of different tags are not in each other's way.
#[test]
fn an_errand_is_taken_by_one_of_two_takers() {
    let row = |id: &str| vec![text(id), text("first")];
    let held = |id: &str, by: &str| vec![vec![text(id), text("first"), text(AGAIN), text(by)]];
    for others in [5, 700] {
        for (one, two) in [("one", "two"), ("two", "one")] {
            let g = errands(4, others);
            let (first, again) = beside(&g, (TAKE, &taking(&["t0"], one)), (TAKE, &taking(&["t0"], two)));
            assert_eq!((first, again), (vec![row("t0")], Rows::new()), "{others} others: one row in all");
            assert_eq!(under(&g, "t0"), held("t0", one), "{others} others: held by who was given it");
            let (first, again) = beside(&g, (TAKE, &taking(&["t1", "t2"], one)), (TAKE, &taking(&["t2", "t3"], two)));
            assert_eq!((first, again), (vec![row("t1"), row("t2")], vec![row("t3")]), "{others} others: the second gets the rest");
        }
        let g = errands(2, others);
        let (one, two) = (taking(&["t0"], "one"), taking(&["t1"], "two"));
        let (first, first_ran) = g.with_txn(g.open_txn(), || ask(&g, TAKE, &one));
        let (second, second_ran) = g.with_txn(g.open_txn(), || ask(&g, TAKE, &two));
        assert_eq!(settled(&g, first, first_ran), Some(vec![row("t0")]), "{others} others");
        assert_eq!(settled(&g, second, second_ran), Some(vec![row("t1")]), "{others} others: refused for another's tag");
    }
}

/// A TAKE THAT NAMES THE LANE is refused where another puts a due errand in that lane meanwhile, whatever its tag: the
/// lane is an equality of its WHERE, and precision locking holds it. Run again it takes the same. One that asks by the
/// tag and the time alone is not in the way of who adds.
#[test]
fn a_take_that_names_the_lane_is_refused_for_a_due_errand_put_there() {
    for (src, due, is_refused) in [(TAKE_NAMING_ITS_LANE, NOW, true), (TAKE_NAMING_ITS_LANE, LATER, false), (TAKE, NOW, false)] {
        for others in [5, 700] {
            let g = errands(2, others);
            let of = taking(&["t0"], "one");
            let (txn, ran) = g.with_txn(g.open_txn(), || ask(&g, src, &of));
            let mut new = pieces(&["new"], "n", "second");
            new.insert("after".to_string(), text(due));
            autocommit(&g, PUT, &new);
            let what = format!("{others} others, one due {due} put beside `{src}`");
            let took = vec![vec![text("t0"), text("first")]];
            match settled(&g, txn, ran) {
                Some(rows) => assert!(!is_refused && rows == took, "{what}: stands: {rows:?}"),
                None => {
                    assert!(is_refused, "{what}: refused");
                    assert_eq!(autocommit(&g, src, &of), took, "{what}: run again");
                }
            }
        }
    }
}

/// TWO MERGES OF ONE NEW TAG: one errand. The second is refused, and run again it finds the first's: it keeps what the
/// first made it with and gives it its own work. So where the first commits between the second's beginning and its run.
#[test]
fn two_merges_of_one_new_tag_make_one_errand() {
    for others in [5, 700] {
        for is_precise in [true, false] {
            let what = format!("{others} others, precise {is_precise}");
            let g = errands(1, others);
            g.set_precision_locking(is_precise);
            let (one, two) = (pieces(&["new", "one"], "by one", "one's"), pieces(&["new", "two"], "by two", "two's"));
            beside(&g, (PUT, &one), (PUT, &two));
            assert_eq!(under(&g, "new"), vec![vec![text("by one"), text("two's"), text(LATER), text("")]], "{what}");
            assert_eq!((under(&g, "one").len(), under(&g, "two").len()), (1, 1), "{what}: the rest of each stands");

            let begun = g.open_txn();
            autocommit(&g, PUT, &pieces(&["newer"], "by one", "one's"));
            let mine = pieces(&["newer"], "by two", "two's");
            let (txn, ran) = g.with_txn(begun, || ask(&g, PUT, &mine));
            assert!(settled(&g, txn, ran).is_none(), "{what}: a write of an errand newer than its transaction stands");
            autocommit(&g, PUT, &mine);
            assert_eq!(under(&g, "newer"), vec![vec![text("by one"), text("two's"), text(LATER), text("")]], "{what}");
        }
    }
}

/// `t0` and `t1`, taken by the take `one`.
fn taken_by_one() -> Graph {
    let g = errands(2, 5);
    assert_eq!(autocommit(&g, TAKE, &taking(&["t0", "t1"], "one")).len(), 2, "the premise: they are taken");
    g
}

/// TWO ENDS OF ONE TAKE, one asked again for want of an answer: they are gone, and the second finds none.
#[test]
fn two_ends_of_one_errand_leave_none() {
    let g = taken_by_one();
    beside(&g, (END, &ending(&["t0"], "one")), (END, &ending(&["t0", "t1"], "one")));
    assert_eq!((under(&g, "t0").len(), under(&g, "t1").len()), (0, 0));
}

/// A PUT AND THE END OF THE SAME ERRAND: the new work stands in both orders. The end finds that its take holds it no
/// more and deletes nothing; or it had deleted it, and the put makes the errand anew.
#[test]
fn work_put_beside_the_end_of_its_errand_is_kept() {
    let (put, end) = (pieces(&["t0"], "n", "second"), ending(&["t0"], "one"));
    let g = taken_by_one();
    beside(&g, (PUT, &put), (END, &end));
    assert_eq!(under(&g, "t0"), vec![vec![text("t0"), text("second"), text(AGAIN), text("")]], "the put first: it stands, due when it was");
    let g = taken_by_one();
    beside(&g, (END, &end), (PUT, &put));
    assert_eq!(under(&g, "t0"), vec![vec![text("n"), text("second"), text(LATER), text("")]], "the end first: made anew");
}

/// A PUT BESIDE A TAKE: the taker is given the old work, and its end then deletes nothing; or the new, and its end
/// deletes what it did.
#[test]
fn work_put_beside_a_take_is_the_takers_or_outlives_its_end() {
    let (put, take, end) = (pieces(&["t0"], "n", "second"), taking(&["t0"], "one"), ending(&["t0"], "one"));
    let g = errands(1, 5);
    let (took, _) = beside(&g, (TAKE, &take), (PUT, &put));
    assert_eq!(took, vec![vec![text("t0"), text("first")]], "the take first: the old work");
    autocommit(&g, END, &end);
    let stands = vec![vec![text("t0"), text("second"), text(AGAIN), text("")]];
    assert_eq!(under(&g, "t0"), stands, "the end of the old work took the new with it");
    assert_eq!(autocommit(&g, TAKE, &taking_later(&["t0"], "two")), vec![vec![text("t0"), text("second")]], "and it is taken in its turn");
    let g = errands(1, 5);
    let (_, took) = beside(&g, (PUT, &put), (TAKE, &take));
    assert_eq!(took, vec![vec![text("t0"), text("second")]], "the put first: the new work");
    autocommit(&g, END, &end);
    assert_eq!(under(&g, "t0"), Rows::new(), "what was done is ended");
}

/// THE SAME WORK PUT AGAIN BESIDE A TAKE changes nothing of the errand, so neither is refused: it is as if the put had
/// come first, and the taker is given that work.
#[test]
fn the_same_work_put_beside_a_take_is_the_work_taken() {
    for take_first in [true, false] {
        let g = errands(1, 5);
        let (put, take) = (pieces(&["t0"], "n", "first"), taking(&["t0"], "one"));
        let (taking, taken) = g.with_txn(g.open_txn(), || ask(&g, TAKE, &take));
        let (putting, was_put) = g.with_txn(g.open_txn(), || ask(&g, PUT, &put));
        let (took, stands) = if take_first {
            let took = settled(&g, taking, taken);
            (took, settled(&g, putting, was_put).is_some())
        } else {
            let stands = settled(&g, putting, was_put).is_some();
            (settled(&g, taking, taken), stands)
        };
        assert!(stands, "take first {take_first}: a put that changes nothing was refused");
        assert_eq!(took, Some(vec![vec![text("t0"), text("first")]]), "take first {take_first}");
        assert_eq!(under(&g, "t0"), vec![vec![text("t0"), text("first"), text(AGAIN), text("one")]], "take first {take_first}");
    }
}

/// THE END OF A TAKE WHOSE TIME WAS OVER, beside a later take under another name: the later taker's errand stays; or it
/// was ended first, and the later taker is given nothing.
#[test]
fn an_end_leaves_what_a_later_take_holds() {
    let (end, later) = (ending(&["t0"], "one"), taking_later(&["t0"], "two"));
    let g = taken_by_one();
    let (took, _) = beside(&g, (TAKE, &later), (END, &end));
    assert_eq!(took, vec![vec![text("t0"), text("first")]], "the premise: its time was over");
    assert_eq!(under(&g, "t0"), vec![vec![text("t0"), text("first"), text(LATER), text("two")]], "the late end deleted another's errand");
    let g = taken_by_one();
    let (_, took) = beside(&g, (END, &end), (TAKE, &later));
    assert_eq!((took, under(&g, "t0")), (Rows::new(), Rows::new()), "ended first: nothing to take");
}

/// WHY A TAKE'S NAME IS ITS OWN, and not its taker's: of two takes of one name the late end of the first deletes what
/// the second holds, and new work with it.
#[test]
fn two_takes_of_one_name_end_each_others_errand() {
    let g = taken_by_one();
    autocommit(&g, PUT, &pieces(&["t0"], "n", "second"));
    let took = autocommit(&g, TAKE, &taking_later(&["t0"], "one"));
    assert_eq!(took, vec![vec![text("t0"), text("second")]], "the premise: the new work is taken under the old name");
    autocommit(&g, END, &ending(&["t0"], "one"));
    assert_eq!(under(&g, "t0"), Rows::new(), "the end of the first take, come late, left it");
}

/// WHY AN END ASKS WHO HOLDS IT: a delete by the tag alone takes work that came in since, whichever way it is run.
#[test]
fn a_delete_by_the_tag_alone_takes_work_that_came_in_since() {
    let g = taken_by_one();
    beside(&g, (PUT, &pieces(&["t0"], "n", "second")), (DROP, &taking(&["t0"], "one")));
    assert_eq!(under(&g, "t0"), Rows::new(), "the delete, run again, left the new work");
}

/// EIGHT TAKERS ON THREADS OF THEIR OWN, each asking what is due and taking it, until nothing is: every errand is taken
/// once.
#[test]
fn eight_takers_take_every_errand_once() {
    const ERRANDS: usize = 160;
    let g = errands(ERRANDS as i64, 5);
    let taken: Mutex<Vec<Value>> = Mutex::new(Vec::new());
    std::thread::scope(|on| {
        for _ in 0..8 {
            on.spawn(|| {
                loop {
                    let mut p = taking(&[], "one");
                    let due: Vec<Value> = run(&g, DUE, &p).into_iter().flatten().collect();
                    if due.is_empty() {
                        break;
                    }
                    p.insert("tags".to_string(), Value::List(due.into()));
                    let ids = autocommit(&g, TAKE, &p).into_iter().filter_map(|row| row.into_iter().next());
                    taken.lock().expect("the list").extend(ids);
                }
            });
        }
    });
    let mut taken: Vec<String> = taken.into_inner().expect("the list").iter().map(|v| format!("{v:?}")).collect();
    taken.sort();
    let mut all: Vec<String> = (0..ERRANDS).map(|i| format!("{:?}", text(&format!("t{i}")))).collect();
    all.sort();
    assert_eq!(taken, all, "an errand was taken twice, or by nobody");
}

/// EIGHT TAKERS BESIDE TWO WHO PUT, on threads of their own, over errands that are put again and again, taken, ended,
/// and taken from who was too slow: the last work put under every tag is given to some taker, and nothing is left.
///
/// The time is a count that every look at what is due moves on, and a take holds for forty of them.
#[test]
fn the_last_work_put_is_done_whatever_is_beside_it() {
    const TAGS: usize = 12;
    const ROUNDS: usize = 25;
    let g = errands(0, 5);
    let (time, putting) = (AtomicI64::new(1), AtomicUsize::new(2));
    let done: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    let tag = |t: usize| format!("k{t}");
    std::thread::scope(|on| {
        for putter in 0..2 {
            let (g, time, putting) = (&g, &time, &putting);
            on.spawn(move || {
                for round in 1..=ROUNDS {
                    // Each puts under tags of its own, so which work is a tag's last is known.
                    for t in (0..TAGS).filter(|t| t % 2 == putter) {
                        let mut p = pieces(&[tag(t).as_str()], "n", &format!("k{t} round {round}"));
                        let now = Value::Int(time.load(Ordering::SeqCst));
                        p.extend([("now".to_string(), now.clone()), ("after".to_string(), now)]);
                        autocommit(g, PUT, &p);
                    }
                }
                putting.fetch_sub(1, Ordering::SeqCst);
            });
        }
        for taker in 0..8 {
            let (g, time, putting, done) = (&g, &time, &putting, &done);
            on.spawn(move || {
                for look in 0..100_000 {
                    // Asked before the look: what is put after it is not missed.
                    let was_over = putting.load(Ordering::SeqCst) == 0;
                    let now = time.fetch_add(1, Ordering::SeqCst);
                    let name = format!("{taker} at {look}");
                    let mut p = taking(&[], &name);
                    p.extend([("now".to_string(), Value::Int(now)), ("again".to_string(), Value::Int(now + 40))]);
                    let due: Vec<Value> = autocommit(g, DUE, &p).into_iter().flatten().collect();
                    if due.is_empty() {
                        if was_over && autocommit(g, "MATCH (e:Errand {lane: 'near'}) RETURN e.tag AS tag", &p).is_empty() {
                            return;
                        }
                        std::thread::yield_now();
                        continue;
                    }
                    let piece = |t: &Value| Value::Map(params(&[("tag", t.clone()), ("taken", text(&name))]));
                    let ends = params(&[("pieces", Value::List(due.iter().map(piece).collect::<Vec<_>>().into()))]);
                    p.insert("tags".to_string(), Value::List(due.into()));
                    let took = autocommit(g, TAKE, &p);
                    done.lock().expect("the list").extend(took.iter().filter_map(|row| match row.get(1) {
                        Some(Value::Str(work)) => Some(work.clone()),
                        _ => None,
                    }));
                    autocommit(g, END, &ends);
                }
                panic!("errands are left after a hundred thousand looks");
            });
        }
    });
    let done = done.into_inner().expect("the list");
    let lost: Vec<String> = (0..TAGS).map(|t| format!("k{t} round {ROUNDS}")).filter(|work| !done.contains(work)).collect();
    assert!(lost.is_empty(), "work that was put last was given to nobody: {lost:?}");
}
