//! How many notes a cached column takes before its label is walked again
//! ([`NotesBound`]): up to half its label where each carries what its commit
//! wrote, up to an eighth where a fold must read the node, and past the
//! eighth only in room the cache's budget has. Every answer is held to a twin
//! that keeps no column and took the same writes.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::charge_tests::{assert_charged_as_held, sums};
use crate::{
    CARRY_MAX, Graph, IN_PLACE_MAX, NOTES_MOST, Note, NotesBound, PropColumn, notes_bytes, run_query, run_stmt,
};

const KEPT: &str = "graph.property column kept";
const NOTED: &str = "graph.property column delta noted";
const FOLDED: &str = "graph.property column folded its pending delta";
const FROM_WRITES: &str = "graph.property column folded nodes from what their commits left";
const BY_READING: &str = "graph.property column folded nodes by reading them";
const PAST_BOUND: &str = "graph.property column retired past the fold bound";

/// Every member's `weight`, read whole: what keeps its column.
const SUM: &str = "MATCH (c:Crate) WHERE c.weight >= 0 RETURN sum(c.weight) AS s, count(c) AS n";

const MEMBERS: usize = 4_000;

type Counts = BTreeMap<String, u64>;

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_query(g, &engram_cypher::parse_statement(q).expect("parse"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"))
        .rows
}

fn counted<T>(work: impl FnOnce() -> T) -> (T, Counts) {
    let (out, t) = engram_observe::with_trace(work);
    (out, t.counters().clone())
}

fn n(c: &Counts, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `MEMBERS` of `:Crate`, `weight` from 0, and `spare` of `:Spare` that have
/// a `weight` too; with a column cache, or with none.
fn graph(cache: bool, spare: usize) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if cache {
        g.set_prop_column_restamp(true);
    } else {
        g.set_prop_column_budget(0);
    }
    run(&g, &format!("UNWIND range(0, {}) AS i CREATE (:Crate {{weight: i}})", MEMBERS - 1));
    if spare > 0 {
        run(&g, &format!("UNWIND range(1, {spare}) AS i CREATE (:Spare {{weight: i}})"));
    }
    g
}

/// The subject with `weight`'s column kept, and its twin with none.
fn pair(spare: usize) -> (Graph, Graph) {
    let (g, twin) = (graph(true, spare), graph(false, spare));
    let ((), c) = counted(|| drop(run(&g, SUM)));
    assert!(n(&c, KEPT) >= 1, "the column was not kept: {c:#?}");
    let ((), c) = counted(|| drop(run(&g, SUM)));
    assert_eq!(n(&c, KEPT), 0, "the column was gathered again: {c:#?}");
    (g, twin)
}

/// One commit that writes `weight` of the members `which`, in id order, each
/// a value it did not hold.
fn weigh(g: &Graph, which: std::ops::Range<usize>) -> Counts {
    let ids: Vec<u64> = g.members_all(&["Crate".to_string()]).expect("members").iter().collect();
    let ((), c) = counted(|| {
        g.begin_txn().expect("begin");
        for (at, id) in ids.iter().enumerate().take(which.end).skip(which.start) {
            g.set_prop(true, *id, "weight", &Value::Int(9_000 + at as i64)).expect("the write");
        }
        g.commit_txn().expect("commit");
    });
    c
}

/// One commit of `q`.
fn commit(g: &Graph, q: &str) -> Counts {
    let ((), c) = counted(|| {
        g.begin_txn().expect("begin");
        run_stmt(g, &engram_cypher::parse_any(q).expect("parse"), BTreeMap::new())
            .unwrap_or_else(|e| panic!("{q}: {e:?}"));
        g.commit_txn().expect("commit");
    });
    c
}

/// The key of `weight`'s value column.
fn key(g: &Graph) -> (u32, u32, bool) {
    let lt = g.token_peek("lbl:", &g.labels, "Crate").expect("the label");
    let pt = g.token_peek("prop:", &g.props, "weight").expect("the property");
    (lt, pt, false)
}

/// The column's notes, how many of them a fold must read, and the room their
/// list has; `None` where the column is not held.
fn pending(g: &Graph) -> Option<(usize, usize, usize)> {
    let cache = g.columns_lock();
    cache.entries.get(&key(g)).map(|e| (e.pending.len(), e.to_read, e.pending.capacity()))
}

/// The sum answers as the twin's; what it counted.
fn answers_as(g: &Graph, twin: &Graph, what: &str) -> Counts {
    let (got, c) = counted(|| run(g, SUM));
    assert_eq!(got, run(twin, SUM), "{what}: answered apart from a walk");
    c
}

#[test]
fn the_bound_is_half_for_carried_values_and_an_eighth_for_reads() {
    for (members, read, notes) in [
        (7, 0, 3),
        (MEMBERS, 500, 2_000),
        (NOTES_MOST * 4, NOTES_MOST / 2, NOTES_MOST),
        (NOTES_MOST * 16, NOTES_MOST * 2, NOTES_MOST * 2),
    ] {
        assert_eq!(NotesBound::of(members), NotesBound { read, notes }, "of {members} members");
    }
    let b = NotesBound::of(MEMBERS);
    assert!(b.takes(2_000, 500, true) && !b.takes(2_001, 0, true) && !b.takes(600, 501, true));
    assert!(b.takes(500, 500, false) && !b.takes(501, 0, false), "past the eighth with no room");
}

#[test]
fn a_column_bears_carried_values_up_to_half_its_label_and_reads_no_record() {
    let (g, twin) = pair(0);
    for part in [0..1_200, 1_200..2_000] {
        let c = weigh(&g, part.clone());
        assert_eq!((n(&c, NOTED), n(&c, PAST_BOUND)), (1, 0), "carried values within half were not noted: {c:#?}");
        weigh(&twin, part);
    }
    assert_eq!(pending(&g).map(|(all, read, _)| (all, read)), Some((2_000, 0)));
    let c = answers_as(&g, &twin, "half the label's values carried");
    assert_eq!((n(&c, KEPT), n(&c, FOLDED)), (0, 1), "{c:#?}");
    assert_eq!((n(&c, FROM_WRITES), n(&c, BY_READING)), (2_000, 0), "a fold read a node its commit carried: {c:#?}");
}

#[test]
fn past_half_its_label_a_column_is_retired_and_read_again() {
    let (g, twin) = pair(0);
    for part in [0..1_500, 1_500..2_001] {
        weigh(&g, part.clone());
        weigh(&twin, part);
    }
    assert_eq!(pending(&g), None, "a column took more notes than half its label");
    let c = answers_as(&g, &twin, "past half the label");
    assert!(n(&c, KEPT) >= 1 && n(&c, FOLDED) == 0, "the column was not read again: {c:#?}");
}

/// A value past what a note carries, as a text.
fn wide(at: usize) -> String {
    format!("{at:0>width$}", width = CARRY_MAX + 1)
}

/// One commit that writes `weight` of the first `most` members, each a text no
/// note carries.
fn weigh_wide(g: &Graph, most: usize) -> Counts {
    let ids: Vec<u64> = g.members_all(&["Crate".to_string()]).expect("members").iter().collect();
    let ((), c) = counted(|| {
        g.begin_txn().expect("begin");
        for (at, id) in ids.iter().enumerate().take(most) {
            g.set_prop(true, *id, "weight", &Value::Str(wide(at))).expect("the write");
        }
        g.commit_txn().expect("commit");
    });
    c
}

/// The column as the cache serves it, what is pending folded first, holds each
/// member's `weight` as its record does; what the serve counted.
fn served_as_the_records(g: &Graph, what: &str) -> Counts {
    let (served, c) = counted(|| g.prop_column("Crate", "weight", false));
    let Some(PropColumn::Values(col)) = served else {
        panic!("{what}: the column was not served: {c:#?}");
    };
    let mut held = 0usize;
    for id in g.members_all(&["Crate".to_string()]).expect("members").iter() {
        let node = g.node(id).expect("the read").expect("the member");
        let Value::Node { props, .. } = node else {
            panic!("{what}: a member is no node");
        };
        let at = col.binary_search_by_key(&id, |(i, _)| *i).ok().map(|at| &col[at].1);
        assert_eq!(at, props.get("weight"), "{what}: the column holds another weight than the record of node {id}");
        held += usize::from(at.is_some());
    }
    assert!(held >= MEMBERS, "{what}: {held} members have a weight");
    c
}

/// WHAT A FOLD MUST READ: a node whose new value no note carries, being too
/// wide, and a node that joined the label with no such property.
#[test]
fn nodes_a_fold_must_read_are_borne_to_an_eighth_and_no_further() {
    for (what, joined) in [("values too wide to carry", false), ("nodes that joined with no weight", true)] {
        for most in [MEMBERS / 8, MEMBERS / 8 + 1] {
            let (g, twin) = pair(0);
            let mut c = Counts::new();
            for (g, noted) in [(&g, true), (&twin, false)] {
                let its = if joined {
                    commit(g, &format!("UNWIND range(1, {most}) AS i CREATE (:Blank {{mark: i}})"));
                    commit(g, "MATCH (b:Blank) SET b:Crate")
                } else {
                    weigh_wide(g, most)
                };
                if noted {
                    c = its;
                }
            }
            if most > MEMBERS / 8 {
                assert_eq!(pending(&g), None, "a column took more nodes to read than an eighth of its label: {what}");
                assert!(n(&c, PAST_BOUND) >= 1, "{what}: {c:#?}");
                let c = answers_as(&g, &twin, what);
                assert!(n(&c, KEPT) >= 1, "{what}: the column was not read again: {c:#?}");
                continue;
            }
            let noted = pending(&g).map(|(all, read, _)| (all, read));
            assert_eq!(noted, Some((most, most)), "{what}: not noted, each to be read: {c:#?}");
            let c = served_as_the_records(&g, what);
            assert_eq!((n(&c, FOLDED), n(&c, FROM_WRITES), n(&c, BY_READING)), (1, 0, most as u64), "{what}: {c:#?}");
            answers_as(&g, &twin, what);
        }
    }
}

/// A LABEL GIVEN, OR TAKEN, CARRIES WHAT ITS NODE HOLDS: the commit writes the
/// node's record whole, and notes each property in it. A fold reads none of
/// them, so they are borne past the eighth.
#[test]
fn a_node_given_the_label_is_noted_with_the_value_it_holds() {
    let many = MEMBERS / 8 + 100;
    let (g, twin) = pair(many);
    for (what, q) in
        [("the label given", "MATCH (s:Spare) SET s:Crate"), ("the label taken", "MATCH (s:Spare) REMOVE s:Crate")]
    {
        commit(&g, q);
        commit(&twin, q);
        let noted = pending(&g).map(|(all, read, _)| (all, read));
        assert_eq!(noted, Some((many, 0)), "{what}: a node was noted to be read, or twice");
        let c = served_as_the_records(&g, what);
        assert_eq!((n(&c, FROM_WRITES), n(&c, BY_READING)), (many as u64, 0), "{what}: {c:#?}");
        answers_as(&g, &twin, what);
    }
}

/// A node made with a value too wide to carry is one node to read, and is
/// counted once: not as a member, and again for its property.
#[test]
fn a_node_made_with_a_value_too_wide_is_counted_once() {
    let (g, twin) = pair(0);
    let many = MEMBERS / 8;
    let make = format!("UNWIND range(1, {many}) AS k CREATE (:Crate {{weight: '{}'}})", wide(7));
    commit(&g, &make);
    commit(&twin, &make);
    let noted = pending(&g).map(|(all, read, _)| (all, read));
    assert_eq!(noted, Some((many, many)), "a node made with a value too wide to carry was counted twice");
    let c = served_as_the_records(&g, "nodes made with wide values");
    assert_eq!((n(&c, FOLDED), n(&c, BY_READING)), (1, many as u64), "{c:#?}");
    answers_as(&g, &twin, "nodes made with wide values");
}

/// The commit that makes a node notes it as a member and with its value: one
/// note, and nothing for a fold to read.
#[test]
fn a_node_made_with_its_value_is_one_note_a_fold_need_not_read() {
    let (g, twin) = pair(0);
    let make = "UNWIND range(1, 600) AS k CREATE (:Crate {weight: k})";
    commit(&g, make);
    commit(&twin, make);
    assert_eq!(
        pending(&g).map(|(all, read, _)| (all, read)),
        Some((600, 0)),
        "a node made with its value was noted to be read"
    );
    let c = answers_as(&g, &twin, "nodes made with their values");
    assert_eq!((n(&c, KEPT), n(&c, FROM_WRITES), n(&c, BY_READING)), (0, 600, 0), "{c:#?}");
}

#[test]
fn the_notes_are_charged_and_their_room_goes_with_them() {
    let (g, twin) = pair(0);
    let before = sums(&g).0;
    weigh(&g, 0..2_000);
    weigh(&twin, 0..2_000);
    let grew = sums(&g).0 - before;
    // A note, the two counts its value's bytes stand behind, and a word of
    // those at least.
    let least = 2_000 * (std::mem::size_of::<Note>() + 16 + 8);
    assert!(grew >= least, "the notes are charged {grew} bytes and take {least}");
    assert_charged_as_held(&g, key(&g), "with its notes pending");
    answers_as(&g, &twin, "the notes folded");
    let (left, read, room) = pending(&g).expect("the column is held");
    assert_eq!((left, read), (0, 0));
    assert!(room <= 4 * IN_PLACE_MAX, "the folded notes' list keeps room for {room}");
    assert_charged_as_held(&g, key(&g), "its notes folded");
    let (total, parts) = sums(&g);
    assert_eq!(total, parts, "the cache's sum is not its columns'");
}

/// A list of notes that must grow takes an eighth of its length in room, which
/// nothing charges, and never as much again: a kept column's, and that of one
/// being gathered.
#[test]
fn a_list_of_notes_grows_by_an_eighth() {
    let within = |len: usize, room: usize| room - len <= len / 8;
    let (g, _) = pair(0);
    weigh(&g, 0..1_500);
    weigh(&g, 1_500..1_501);
    let (len, _, room) = pending(&g).expect("the column is held");
    assert_eq!(len, 1_501, "the fixture: every write is noted");
    assert!(within(len, room), "a column's {len} notes stand in room for {room}");

    let g = graph(true, 0);
    let gather = g.begin_column_gather("Crate", &["weight".to_string()], &[]);
    assert!(gather.is_some(), "the fixture: the gather files no note");
    weigh(&g, 0..1_500);
    weigh(&g, 1_500..1_501);
    let (len, room) = {
        let cache = g.columns_lock();
        let n = cache.gathers.first().expect("the gather's note");
        (n.pending.len(), n.pending.capacity())
    };
    assert_eq!(len, 1_501, "the fixture: every write is noted for the column being gathered");
    assert!(within(len, room), "a gather's {len} notes stand in room for {room}");
}

/// Past an eighth the notes stand only in room the budget has; up to it they
/// are taken whatever the room.
#[test]
fn past_an_eighth_the_notes_need_room_in_the_budget() {
    for (writes, held) in [(500, true), (501, false)] {
        let (g, twin) = pair(0);
        {
            let mut cache = g.columns_lock();
            cache.budget = cache.bytes + 1_000;
        }
        weigh(&g, 0..writes);
        weigh(&twin, 0..writes);
        assert_eq!(pending(&g).is_some(), held, "{writes} notes with no room in the budget");
        answers_as(&g, &twin, "with no room in the budget");
    }
}

/// What a note that carries a value is charged: the note, and the block its
/// bytes stand in.
#[test]
fn a_carried_value_is_charged_with_the_block_it_stands_in() {
    let note = |len: usize| Note { id: 1, wrote: Some(crate::Wrote::Bytes(vec![0u8; len].into())), ts: 1 };
    let slot = std::mem::size_of::<Note>();
    assert_eq!(notes_bytes(&[note(1)]), slot + 24, "the block one byte stands in");
    assert_eq!(notes_bytes(&[note(9), note(256)]), 2 * slot + 32 + 272, "two values' blocks");
}
