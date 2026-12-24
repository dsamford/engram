//! A RANGE INDEX HOLDS A SHORT BODY INLINE (ledger L-2392).
//!
//! An entry's body (the entity's key within its group: a node's or a
//! relationship's id, eight bytes) was a `Vec<u8>`, a heap allocation of its
//! own for every entry of every range index; built among a build's
//! temporaries, those small allocations pinned the allocator's pages after
//! the temporaries went (a loaded server's unattributed memory). A body of up to 22
//! bytes is now held in the entry, a longer one on the heap. Nothing a reader
//! sees changes, and neither does the index's file: these pin both, at the
//! boundary on both sides (22 and 23 bytes) and well past it.

use std::collections::BTreeMap;

use engram_store::{IndexDef, IndexKey, PropertyId, RangeIndex};

/// The body lengths read: empty, an id's eight, both sides of the inline
/// bound, and well past it.
const LENGTHS: [usize; 7] = [0, 8, 21, 22, 23, 24, 64];

fn def() -> IndexDef {
    IndexDef::new(3, PropertyId(11))
}

/// A body of `len` bytes that differs from every other body made here.
fn body(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| seed.wrapping_mul(31).wrapping_add(i as u8)).collect()
}

/// Two entries a length: an integer key and a string key, each its own body.
fn entries() -> Vec<(IndexKey, Vec<u8>)> {
    let mut out = Vec::new();
    for (n, len) in LENGTHS.into_iter().enumerate() {
        out.push((IndexKey::Int(n as i64), body(len, n as u8)));
        out.push((IndexKey::Str(format!("k{n}").into_bytes()), body(len, 100 + n as u8)));
    }
    out
}

fn live(idx: &RangeIndex) -> Vec<(IndexKey, Vec<u8>)> {
    idx.live_entries().map(|(k, b)| (k.clone(), b.to_vec())).collect()
}

#[test]
fn every_body_reads_back_as_it_was_given_on_both_sides_of_the_inline_bound() {
    let idx = RangeIndex::from_entries(def(), 1, entries(), 0);
    let mut want = entries();
    want.sort();
    assert_eq!(live(&idx), want, "live_entries");
    assert_eq!(idx.len(), want.len());

    // A range over the integer keys answers their bodies, in key order.
    let got = idx.range(&IndexKey::Int(0), &IndexKey::Int(LENGTHS.len() as i64)).bodies;
    let ints: Vec<Vec<u8>> = (0..LENGTHS.len()).map(|n| body(LENGTHS[n], n as u8)).collect();
    assert_eq!(got, ints, "range");

    // A view restricted by body sees each body whole.
    let long: Vec<Vec<u8>> = want.iter().filter(|(_, b)| b.len() > 22).map(|(_, b)| b.clone()).collect();
    let restricted = idx.restricted_to(&mut |b: &[u8]| b.len() > 22);
    assert_eq!(live(&restricted).into_iter().map(|(_, b)| b).collect::<Vec<_>>(), long, "restricted_to");
}

#[test]
fn bodies_added_and_moved_through_the_overlay_read_back_and_fold_as_a_rebuild_would() {
    let idx = RangeIndex::from_entries(def(), 1, entries(), 0);
    // A 22- and a 23-byte body added; an existing 23-byte body moved to a new key.
    let mut changes: BTreeMap<Vec<u8>, Option<IndexKey>> = BTreeMap::new();
    changes.insert(body(22, 200), Some(IndexKey::Int(500)));
    changes.insert(body(23, 201), Some(IndexKey::Int(501)));
    changes.insert(body(23, 4), Some(IndexKey::Int(502)));
    let next = idx.with_changes(&changes, 2).expect("the overlay takes the changes");

    let mut want: Vec<(IndexKey, Vec<u8>)> =
        entries().into_iter().filter(|(_, b)| !changes.contains_key(b)).collect();
    for (b, k) in &changes {
        want.push((k.clone().expect("a key"), b.clone()));
    }
    want.sort();
    assert_eq!(live(&next), want, "through the overlay");
    assert_eq!(live(&next.folded()), want, "folded");
    assert_eq!(
        live(&RangeIndex::from_entries(def(), 2, want.clone(), 0)),
        want,
        "a rebuild of the same entries"
    );
}

#[test]
fn the_index_file_round_trips_and_its_bytes_are_unchanged() {
    let idx = RangeIndex::from_entries(def(), 1, entries(), 0);
    let bytes = idx.to_bytes();
    let back = RangeIndex::from_bytes(&bytes, def()).expect("the file reads back");
    assert_eq!(live(&back), live(&idx));
    assert_eq!(back.to_bytes(), bytes);
    // The file's bytes as main 476 (a `Vec<u8>` body) wrote them for these
    // entries: the format did not change.
    assert_eq!(blake3::hash(&bytes).to_hex().as_str(), FILE_HASH_AT_MAIN_476, "the file's bytes");
}

/// blake3 of `to_bytes` for [`entries`], as Lore main 476 writes it.
const FILE_HASH_AT_MAIN_476: &str = "b686b6ace1a39ef2bfe17a3f9a51b6977c4465c9f3884d01d6fedb7b807ed3dc";
