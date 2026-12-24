#![allow(non_snake_case)]
//! A range-index fold taken in bounded steps is the fold taken in one call.
//!
//! `FoldJob` exists so a maintenance pass can fold an index a slice at a
//! time, off every reader's thread. Its result must be exactly
//! `RangeIndex::folded` of the same snapshot — same entries, same order, same
//! stamp, nothing pending — however the steps are cut, and that must equal a
//! rebuild from the store at that stamp. A catch-up with no threshold must
//! never fold, whatever overlay it leaves.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{FoldJob, IndexDef, IndexKey, PropertyId, RangeIndex, Record, Store, StoredValue};

const PROP: PropertyId = PropertyId(7);

fn group() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn int64(v: i64) -> Vec<u8> {
    let mut out = vec![Tag::INT64.byte()];
    out.extend_from_slice(&v.to_le_bytes());
    out
}

fn put_row(s: &Store, body: &[u8], value: Vec<u8>) -> u64 {
    let mut r = Record::new();
    r.set(PROP, value);
    s.put(&group(), body, StoredValue::Plain(r.encode()))
        .expect("row")
}

fn everything(idx: &RangeIndex) -> Vec<Vec<u8>> {
    idx.range(&IndexKey::Int(i64::MIN), &IndexKey::Int(i64::MAX))
        .bodies
}

/// A base of 1,000 rows, then deletes, moves and inserts carried forward
/// WITHOUT folding, so the overlay holds all three kinds of change. Returns
/// the overlaid index and the store it describes.
fn overlaid() -> (Store, RangeIndex) {
    let s = Store::new();
    let def = IndexDef::new(1, PROP);
    for i in 0..1_000i64 {
        put_row(&s, &i.to_be_bytes(), int64(i * 10));
    }
    let mut idx = RangeIndex::build(&s, &group(), def, s.now_ts());
    for round in 0..600i64 {
        let mut changes = BTreeMap::new();
        let ts = match round % 3 {
            // delete a base row
            0 => {
                let body = (round * 7 % 1_000).to_be_bytes().to_vec();
                let ts = s.delete(&group(), &body);
                changes.insert(body, None);
                ts
            }
            // move a base row to a new key, between two others
            1 => {
                let body = (round * 11 % 1_000).to_be_bytes().to_vec();
                let key = round * 13 % 10_000 + 5;
                let ts = put_row(&s, &body, int64(key));
                changes.insert(body, Some(IndexKey::Int(key)));
                ts
            }
            // insert a new row
            _ => {
                let id = 50_000 + round;
                let key = round * 17 % 10_000 + 3;
                let ts = put_row(&s, &id.to_be_bytes(), int64(key));
                changes.insert(id.to_be_bytes().to_vec(), Some(IndexKey::Int(key)));
                ts
            }
        };
        let ts = if ts == 0 { s.now_ts() } else { ts };
        idx = idx
            .with_changes_folding_at(&changes, ts, usize::MAX)
            .expect("orderable rows carry forward");
    }
    (s, idx)
}

#[test]
fn a_catch_up_with_no_threshold_never_folds() {
    let (_s, idx) = overlaid();
    assert!(
        idx.overlay_len() > RangeIndex::FOLD_AT / 8,
        "the overlay must hold the changes, unfolded: {}",
        idx.overlay_len()
    );
    // The default threshold WOULD have folded an overlay this size well
    // before now; with none, every change is still pending.
    assert!(idx.overlay_len() >= 600, "every change is pending: {}", idx.overlay_len());
}

#[test]
fn a_fold_in_steps_answers_exactly_what_the_fold_in_one_does() {
    let (s, idx) = overlaid();
    let at = idx.as_of();
    let whole = idx.folded();
    assert_eq!(whole.overlay_len(), 0, "a fold leaves nothing pending");
    assert_eq!(whole.as_of(), at, "a fold keeps the snapshot's stamp");
    assert_eq!(everything(&whole), everything(&idx), "the fold answers as the overlay did");

    let rebuilt = RangeIndex::build(&s, &group(), IndexDef::new(1, PROP), at);
    assert_eq!(everything(&whole), everything(&rebuilt), "and as a rebuild at that stamp does");
    assert_eq!(whole.len(), rebuilt.len(), "with the same live count");

    let source = Arc::new(idx);
    for rows in [1usize, 2, 7, 64, 999, 1_000_000] {
        let mut job = FoldJob::new(Arc::clone(&source));
        let mut steps = 0;
        while !job.step(rows) {
            steps += 1;
            assert!(steps < 10_000_000, "a fold must finish");
        }
        let stepped = job.finish();
        assert_eq!(stepped.as_of(), at, "steps of {rows}: the stamp is the source's");
        assert_eq!(stepped.overlay_len(), 0, "steps of {rows}: nothing pending");
        assert_eq!(
            everything(&stepped),
            everything(&whole),
            "steps of {rows}: the stepped fold is the one-call fold, in the same order"
        );
        assert_eq!(stepped.len(), whole.len(), "steps of {rows}: same live count");
    }
}

#[test]
fn a_fold_finished_early_completes_the_merge() {
    let (_s, idx) = overlaid();
    let whole = idx.folded();
    let mut job = FoldJob::new(Arc::new(idx));
    job.step(10);
    assert!(!job.is_done(), "ten entries do not fold 1,000");
    assert_eq!(everything(&job.finish()), everything(&whole));
}

#[test]
fn indexes_carried_forward_share_their_base_and_a_fold_does_not() {
    let (s, idx) = overlaid();
    let id = 99_999i64;
    let ts = put_row(&s, &id.to_be_bytes(), int64(1));
    let mut changes = BTreeMap::new();
    changes.insert(id.to_be_bytes().to_vec(), Some(IndexKey::Int(1)));
    let next = idx
        .with_changes_folding_at(&changes, ts, usize::MAX)
        .expect("carried");
    assert!(next.shares_base_with(&idx), "a catch-up keeps the base");
    assert!(!idx.folded().shares_base_with(&idx), "a fold makes a new one");
}
