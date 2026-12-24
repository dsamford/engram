#![allow(non_snake_case)]
//! A range index whose changes name each row's OLD key folds in proportion to
//! its overlay, not its base.
//!
//! The base is cut into chunks. A catch-up that names each changed body's old
//! key (`with_keyed_changes`) withdraws exactly the old `(key, body)` pair, so
//! a fold knows which chunk every withdrawal and every addition falls in,
//! rebuilds those chunks and shares the rest with the snapshot it folded. The
//! 29M-entry SF10 `Message.id` index took 1.7 to 3.0 s to fold however few
//! entries were new; this is what makes a fold follow the writes instead.
//!
//! What this file pins:
//!   1. A randomised run of keyed changes, folds in random steps among them,
//!      answers every read exactly as the model does, at chunk sizes from one
//!      entry up.
//!   2. A new row withdraws nothing; a moved row withdraws exactly its old
//!      pair; a row changed twice between folds takes its addition back.
//!   3. An old key the index does not hold is declined, and counted; so is a
//!      new pair it already holds (a replayed create), and a decline leaves
//!      the index as it was.
//!   4. Keyed and body-keyed catch-ups mix, in either order and split within
//!      one stamp, and answer as the model does.
//!   5. A fold rebuilds only the chunks its overlay falls in, shares the rest,
//!      and does work in proportion to them. A body-keyed overlay, which names
//!      no key, still makes a fold read every chunk.
//!   6. The persisted form is the flat sorted run it always was.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_store::{FoldJob, IndexDef, IndexKey, KeyedChange, PropertyId, RangeIndex};

fn def() -> IndexDef {
    IndexDef::new(1, PropertyId(9))
}

fn body(i: i64) -> Vec<u8> {
    i.to_be_bytes().to_vec()
}

/// A small deterministic generator: the tests need variety, not quality.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n.max(1)
    }
}

/// What a build over the model would hold, in the index's order.
fn expected(model: &BTreeMap<Vec<u8>, IndexKey>) -> Vec<(IndexKey, Vec<u8>)> {
    let mut v: Vec<(IndexKey, Vec<u8>)> = model.iter().map(|(b, k)| (k.clone(), b.clone())).collect();
    v.sort();
    v
}

fn live(idx: &RangeIndex) -> Vec<(IndexKey, Vec<u8>)> {
    idx.live_entries().map(|(k, b)| (k.clone(), b.to_vec())).collect()
}

fn index_over(model: &BTreeMap<Vec<u8>, IndexKey>, chunk: usize) -> RangeIndex {
    RangeIndex::from_entries(def(), 1, expected(model), 0).with_chunk_target(chunk)
}

fn keyed(pairs: &[(i64, Option<i64>, Option<i64>)]) -> BTreeMap<Vec<u8>, KeyedChange> {
    pairs
        .iter()
        .map(|&(b, old, new)| {
            (
                body(b),
                KeyedChange {
                    old: old.map(IndexKey::Int),
                    new: new.map(IndexKey::Int),
                },
            )
        })
        .collect()
}

fn ints(n: i64) -> BTreeMap<Vec<u8>, IndexKey> {
    (0..n).map(|i| (body(i), IndexKey::Int(i))).collect()
}

#[test]
fn a_randomised_run_of_keyed_changes_answers_as_the_model_does() {
    for seed in 1..=40u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let chunk = 1 + rng.below(12) as usize;
        let mut model: BTreeMap<Vec<u8>, IndexKey> = BTreeMap::new();
        let n0 = rng.below(200) as i64;
        for i in 0..n0 {
            model.insert(body(i), IndexKey::Int(rng.below(50) as i64));
        }
        let mut idx = index_over(&model, chunk);
        let mut next_body = n0;
        for round in 0..60u64 {
            // A batch: several changes, more than one to a body allowed. The
            // old key is the body's key before its FIRST change in the batch.
            let mut first_old: BTreeMap<Vec<u8>, Option<IndexKey>> = BTreeMap::new();
            for _ in 0..=rng.below(8) {
                let pick = rng.below(3);
                if pick == 0 || model.is_empty() {
                    let b = body(next_body);
                    next_body += 1;
                    first_old.entry(b.clone()).or_insert(None);
                    model.insert(b, IndexKey::Int(rng.below(50) as i64));
                    continue;
                }
                let at = rng.below(model.len() as u64) as usize;
                let b = model.keys().nth(at).expect("a body").clone();
                let was = model.get(&b).cloned();
                first_old.entry(b.clone()).or_insert(was);
                if pick == 1 {
                    model.insert(b, IndexKey::Int(rng.below(50) as i64));
                } else {
                    model.remove(&b);
                }
            }
            let changes: BTreeMap<Vec<u8>, KeyedChange> = first_old
                .into_iter()
                .map(|(b, old)| {
                    let new = model.get(&b).cloned();
                    (b, KeyedChange { old, new })
                })
                .collect();
            let fold_at = [usize::MAX, 4, 16, 64][rng.below(4) as usize];
            idx = idx
                .with_keyed_changes(&changes, 2 + round, fold_at)
                .unwrap_or_else(|| panic!("seed {seed} round {round}: every old key is held"));
            let want = expected(&model);
            assert_eq!(live(&idx), want, "seed {seed} round {round}: live entries");
            assert_eq!(idx.len(), want.len(), "seed {seed} round {round}: len");
            let (a, b) = (rng.below(55) as i64, rng.below(55) as i64);
            let (lo, hi) = (IndexKey::Int(a.min(b)), IndexKey::Int(a.max(b)));
            let in_range: Vec<Vec<u8>> = want
                .iter()
                .filter(|(k, _)| *k >= lo && *k < hi)
                .map(|(_, b)| b.clone())
                .collect();
            assert_eq!(idx.range(&lo, &hi).bodies, in_range, "seed {seed} round {round}: range");
            assert_eq!(
                idx.range_count(&lo, &hi),
                in_range.len(),
                "seed {seed} round {round}: count"
            );
            // The count that stops at its bound (ledger L-2300): the count
            // where it fits, one past the bound where it does not.
            for room in [0, 1, 3, in_range.len(), in_range.len() + 2] {
                assert_eq!(
                    idx.range_count_capped(&lo, &hi, room),
                    in_range.len().min(room + 1),
                    "seed {seed} round {round}: the count bounded at {room}"
                );
            }
            let below: Vec<(IndexKey, Vec<u8>)> = want.iter().filter(|(k, _)| *k < hi).rev().cloned().collect();
            let desc: Vec<(IndexKey, Vec<u8>)> =
                idx.iter_desc_below(&hi).map(|(k, b)| (k.clone(), b.to_vec())).collect();
            assert_eq!(desc, below, "seed {seed} round {round}: descending");
            assert_eq!(
                idx.max_key_below(&hi),
                below.first().map(|(k, _)| k),
                "seed {seed} round {round}: max below"
            );
            if rng.below(5) == 0 {
                // A fold in random steps is the fold in one, and answers the same.
                let whole = idx.folded();
                let mut job = FoldJob::new(Arc::new(idx.clone()));
                let step = 1 + rng.below(20) as usize;
                while !job.step(step) {}
                let stepped = job.finish();
                assert_eq!(stepped.overlay_len(), 0);
                assert_eq!(live(&stepped), live(&whole), "seed {seed} round {round}: stepped fold");
                assert_eq!(live(&whole), want, "seed {seed} round {round}: fold");
                assert_eq!(whole.len(), want.len());
                idx = whole;
            }
        }
    }
}

#[test]
fn a_new_row_withdraws_nothing() {
    let model = ints(100);
    let idx = index_over(&model, 10);
    let inserts: Vec<(i64, Option<i64>, Option<i64>)> = (0..50).map(|i| (1_000 + i, None, Some(500 + i))).collect();
    let next = idx
        .with_keyed_changes(&keyed(&inserts), 2, usize::MAX)
        .expect("applies");
    assert_eq!(next.overlay_len(), 50, "fifty additions, no withdrawals");
    assert_eq!(next.len(), 150);
    // The body-keyed path withdraws every changed body, new or not.
    let bodies: BTreeMap<Vec<u8>, Option<IndexKey>> = (0..50)
        .map(|i| (body(1_000 + i), Some(IndexKey::Int(500 + i))))
        .collect();
    let old_way = idx.with_changes_folding_at(&bodies, 2, usize::MAX).expect("applies");
    assert_eq!(
        old_way.overlay_len(),
        100,
        "the body-keyed path counted each insert twice"
    );
}

#[test]
fn a_moved_row_withdraws_exactly_its_old_pair() {
    let model = ints(100);
    let idx = index_over(&model, 10);
    let next = idx
        .with_keyed_changes(&keyed(&[(7, Some(7), Some(70))]), 2, usize::MAX)
        .expect("applies");
    assert_eq!(next.overlay_len(), 2, "one withdrawal, one addition");
    assert_eq!(next.len(), 100);
    let entries = live(&next);
    assert!(!entries.contains(&(IndexKey::Int(7), body(7))), "the old pair is gone");
    assert!(entries.contains(&(IndexKey::Int(70), body(7))), "the new pair is there");
    assert!(
        entries.contains(&(IndexKey::Int(70), body(70))),
        "and nothing else moved"
    );
}

#[test]
fn a_row_changed_twice_between_folds_takes_its_addition_back() {
    let model = ints(100);
    let idx = index_over(&model, 10);
    let once = idx
        .with_keyed_changes(&keyed(&[(7, Some(7), Some(70))]), 2, usize::MAX)
        .expect("applies");
    // Its old key now is the one the first catch-up added.
    let twice = once
        .with_keyed_changes(&keyed(&[(7, Some(70), Some(700))]), 3, usize::MAX)
        .expect("applies");
    assert_eq!(
        twice.overlay_len(),
        2,
        "still one withdrawal (the base's) and one addition"
    );
    let entries = live(&twice);
    assert!(entries.contains(&(IndexKey::Int(700), body(7))));
    assert!(!entries.iter().any(|(k, b)| *b == body(7) && *k != IndexKey::Int(700)));
    // And deleted outright: no entry for it at all.
    let gone = twice
        .with_keyed_changes(&keyed(&[(7, Some(700), None)]), 4, usize::MAX)
        .expect("applies");
    assert!(!live(&gone).iter().any(|(_, b)| *b == body(7)));
    assert_eq!(gone.len(), 99);
}

#[test]
fn an_old_key_the_index_does_not_hold_is_declined_and_counted() {
    let model = ints(100);
    let idx = index_over(&model, 10);
    const MISS: &str = "index.keyed change named a key the index does not hold";
    let (wrong, t) =
        engram_observe::with_trace(|| idx.with_keyed_changes(&keyed(&[(7, Some(8), Some(70))]), 2, usize::MAX));
    assert!(wrong.is_none(), "a wrong old key is declined: a rebuild follows");
    assert_eq!(t.counters().get(MISS).copied(), Some(1), "and counted");
    // An old pair already withdrawn is not held either.
    let moved = idx
        .with_keyed_changes(&keyed(&[(7, Some(7), Some(70))]), 2, usize::MAX)
        .expect("applies");
    let (again, t) =
        engram_observe::with_trace(|| moved.with_keyed_changes(&keyed(&[(7, Some(7), Some(71))]), 3, usize::MAX));
    assert!(again.is_none());
    assert_eq!(t.counters().get(MISS).copied(), Some(1));
}

#[test]
fn a_replayed_create_is_declined_and_counted() {
    let model = ints(100);
    let idx = index_over(&model, 10);
    const DOUBLE: &str = "index.keyed change adds a pair the index already holds";
    // The index already holds (5, body 5): a create of it again is a replay.
    let (replayed, t) =
        engram_observe::with_trace(|| idx.with_keyed_changes(&keyed(&[(5, None, Some(5))]), 2, usize::MAX));
    assert!(replayed.is_none(), "a second entry for one body is declined");
    assert_eq!(t.counters().get(DOUBLE).copied(), Some(1), "and counted");
    // Also when the pair is held among the additions.
    let added = idx
        .with_keyed_changes(&keyed(&[(500, None, Some(500))]), 2, usize::MAX)
        .expect("applies");
    let (again, t) =
        engram_observe::with_trace(|| added.with_keyed_changes(&keyed(&[(500, None, Some(500))]), 3, usize::MAX));
    assert!(again.is_none());
    assert_eq!(t.counters().get(DOUBLE).copied(), Some(1));
    // A decline leaves the index as it was.
    assert_eq!(live(&added), {
        let mut m = model.clone();
        m.insert(body(500), IndexKey::Int(500));
        expected(&m)
    });
}

#[test]
fn keyed_and_body_keyed_catch_ups_mix_in_any_order() {
    for seed in 1..=30u64 {
        let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
        let chunk = 1 + rng.below(10) as usize;
        let mut model: BTreeMap<Vec<u8>, IndexKey> = BTreeMap::new();
        for i in 0..rng.below(150) as i64 {
            model.insert(body(i), IndexKey::Int(rng.below(40) as i64));
        }
        let mut idx = index_over(&model, chunk);
        let mut next_body = 1_000i64;
        for round in 0..50u64 {
            let mut first_old: BTreeMap<Vec<u8>, Option<IndexKey>> = BTreeMap::new();
            for _ in 0..=rng.below(6) {
                if rng.below(3) == 0 || model.is_empty() {
                    let b = body(next_body);
                    next_body += 1;
                    first_old.entry(b.clone()).or_insert(None);
                    model.insert(b, IndexKey::Int(rng.below(40) as i64));
                    continue;
                }
                let at = rng.below(model.len() as u64) as usize;
                let b = model.keys().nth(at).expect("a body").clone();
                let was = model.get(&b).cloned();
                first_old.entry(b.clone()).or_insert(was);
                if rng.below(2) == 0 {
                    model.insert(b, IndexKey::Int(rng.below(40) as i64));
                } else {
                    model.remove(&b);
                }
            }
            // Some bodies through the body-keyed path, the rest keyed, at one
            // stamp: what a catch-up does when some old keys cannot be proven.
            let mode = rng.below(3);
            let mut by_body: BTreeMap<Vec<u8>, Option<IndexKey>> = BTreeMap::new();
            let mut by_key: BTreeMap<Vec<u8>, KeyedChange> = BTreeMap::new();
            for (b, old) in first_old {
                let new = model.get(&b).cloned();
                if old.is_none() && new.is_none() {
                    continue; // created and deleted within the batch
                }
                if mode == 0 || (mode == 2 && rng.below(2) == 0) {
                    by_body.insert(b, new);
                } else {
                    by_key.insert(b, KeyedChange { old, new });
                }
            }
            let ts = 2 + round;
            let fold_at = [usize::MAX, 8, 32][rng.below(3) as usize];
            if !by_body.is_empty() {
                idx = idx.with_changes_folding_at(&by_body, ts, usize::MAX).expect("applies");
            }
            if !by_key.is_empty() {
                idx = idx
                    .with_keyed_changes(&by_key, ts, fold_at)
                    .unwrap_or_else(|| panic!("seed {seed} round {round}: keyed after body-keyed"));
            }
            assert_eq!(live(&idx), expected(&model), "seed {seed} round {round}");
            assert_eq!(idx.len(), model.len(), "seed {seed} round {round}: len");
            if rng.below(6) == 0 {
                let mut job = FoldJob::new(Arc::new(idx.clone()));
                while !job.step(1 + rng.below(30) as usize) {}
                idx = job.finish();
                assert_eq!(live(&idx), expected(&model), "seed {seed} round {round}: fold");
            }
        }
    }
}

#[test]
fn a_fold_rebuilds_only_the_chunks_its_overlay_falls_in() {
    let model = ints(1_000);
    let idx = index_over(&model, 10);
    assert_eq!(idx.chunk_count(), 100);

    // New rows above every key: the tail chunk only.
    let tail: Vec<(i64, Option<i64>, Option<i64>)> = (0..5).map(|j| (1_000 + j, None, Some(2_000 + j))).collect();
    let next = idx.with_keyed_changes(&keyed(&tail), 2, usize::MAX).expect("applies");
    let mut job = FoldJob::new(Arc::new(next));
    job.step(usize::MAX);
    let work = job.work();
    let folded = job.finish();
    assert_eq!(
        folded.chunks_shared_with(&idx),
        99,
        "every chunk but the tail is shared"
    );
    assert!(
        work <= 99 + 10 + 5,
        "one unit a shared chunk, plus the tail chunk and the overlay: {work}"
    );
    assert_eq!(folded.len(), 1_005);

    // A move from the middle to the top touches the two chunks it falls in.
    let next = idx
        .with_keyed_changes(&keyed(&[(505, Some(505), Some(5_050))]), 2, usize::MAX)
        .expect("applies");
    let folded = next.folded();
    assert_eq!(
        folded.chunks_shared_with(&idx),
        98,
        "the middle chunk and the tail are rebuilt"
    );
    assert_eq!(live(&folded), {
        let mut m = model.clone();
        m.insert(body(505), IndexKey::Int(5_050));
        expected(&m)
    });

    // A body removal names no key, so a fold must read every chunk to find it.
    let bodies: BTreeMap<Vec<u8>, Option<IndexKey>> = [(body(1_000), Some(IndexKey::Int(2_000)))].into();
    let old_way = idx.with_changes_folding_at(&bodies, 2, usize::MAX).expect("applies");
    let mut job = FoldJob::new(Arc::new(old_way));
    job.step(usize::MAX);
    assert!(
        job.work() >= 1_000,
        "a body-keyed fold reads the whole base: {}",
        job.work()
    );
}

#[test]
fn a_keyed_fold_of_a_large_base_costs_its_overlay() {
    let model = ints(200_000);
    let idx = RangeIndex::from_entries(def(), 1, expected(&model), 0);
    let chunks = idx.chunk_count();
    assert!(chunks > 40, "the default chunk size cuts the base: {chunks}");
    let tail: Vec<(i64, Option<i64>, Option<i64>)> = (0..100).map(|j| (200_000 + j, None, Some(300_000 + j))).collect();
    let next = idx.with_keyed_changes(&keyed(&tail), 2, usize::MAX).expect("applies");
    let mut job = FoldJob::new(Arc::new(next));
    job.step(usize::MAX);
    assert!(
        job.work() <= chunks + engram_store::CHUNK_ENTRIES + 100,
        "{} units of work for 100 new rows over 200,000",
        job.work()
    );
    let folded = job.finish();
    assert_eq!(folded.len(), 200_100);
    assert_eq!(folded.chunks_shared_with(&idx), chunks - 1);
}

#[test]
fn the_persisted_form_is_the_flat_sorted_run_it_was() {
    let mut model = ints(300);
    let idx = index_over(&model, 7);
    let changes = keyed(&[(3, Some(3), Some(3_000)), (4, Some(4), None), (900, None, Some(-5))]);
    model.insert(body(3), IndexKey::Int(3_000));
    model.remove(&body(4));
    model.insert(body(900), IndexKey::Int(-5));
    let next = idx.with_keyed_changes(&changes, 9, usize::MAX).expect("applies");
    let flat = RangeIndex::from_entries(def(), 9, expected(&model), 0);
    assert_eq!(
        next.to_bytes(),
        flat.to_bytes(),
        "the bytes do not depend on the chunking"
    );
    let back = RangeIndex::from_bytes(&next.to_bytes(), def()).expect("loads");
    assert_eq!(live(&back), expected(&model));
    assert_eq!(back.as_of(), 9);
}
