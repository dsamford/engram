//! A RANGE INDEX HOLDS A SHORT BODY INLINE (ledger L-2392).
//!
//! An entry's body (the entity's key within its group: a node's or a
//! relationship's id, eight bytes) was a `Vec<u8>`, a heap allocation of its
//! own for every entry of every range index; built among a build's
//! temporaries, those small allocations pinned the allocator's pages after
//! the temporaries went (a loaded server's unattributed memory). A body of up to 22
//! bytes is now held in the entry, a longer one on the heap. Nothing a reader
//! sees changes: these pin that and the index's file, at the boundary on both
//! sides (22 and 23 bytes) and well past it, and that a file of version 3 is
//! read as it was written.

use std::collections::BTreeMap;

use engram_store::{IndexDef, IndexKey, LEFT_OUT_NOT_KNOWN, PropertyId, RangeIndex};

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

/// The file of version 3 that holds what `image`, one of today's with no key
/// in a named zone, does: it has no byte for the zone table, the twenty-fifth.
fn as_version_3(image: &[u8]) -> Vec<u8> {
    assert_eq!((&image[..8], image[24]), (&b"ENGRIDX5"[..], 0));
    let mut out = [&b"ENGRIDX3"[..], &image[8..24], &image[25..image.len() - 32]].concat();
    let hash = blake3::hash(&out);
    out.extend_from_slice(hash.as_bytes());
    out
}

#[test]
fn the_index_file_round_trips_and_its_bytes_are_unchanged() {
    let idx = RangeIndex::from_entries(def(), 1, entries(), 0);
    let bytes = idx.to_bytes();
    let back = RangeIndex::from_bytes(&bytes, def()).expect("the file reads back");
    assert_eq!(live(&back), live(&idx));
    assert_eq!(back.to_bytes(), bytes);
    assert_eq!(blake3::hash(&bytes).to_hex().as_str(), FILE_HASH_VERSION_5, "the file's bytes");

    // The file as main 476 (a `Vec<u8>` body, version 3) wrote it for these
    // entries is read, every entry of it. It says that no value was left out,
    // which a file before version 4 may say of an index that met one: how many
    // it left out is taken as not known.
    let earlier = as_version_3(&bytes);
    assert_eq!(blake3::hash(&earlier).to_hex().as_str(), FILE_HASH_AT_MAIN_476, "it is not what main 476 wrote");
    let read = RangeIndex::from_bytes(&earlier, def()).expect("a file of version 3 is read");
    assert_eq!(live(&read), live(&idx), "its entries");
    assert_eq!((back.unindexable(), read.unindexable(), read.as_of()), (0, LEFT_OUT_NOT_KNOWN, 1), "what it left out, and its vintage");
    assert_eq!((back.left_out_is_known(), read.left_out_is_known()), (true, false));
    // Said again by its own file, until it is built again.
    let again = RangeIndex::from_bytes(&read.to_bytes(), def()).expect("today's file of it");
    assert!(!again.left_out_is_known(), "written as today's file, its count is taken for one");
    assert!(!read.having_met(1).left_out_is_known(), "with one more left out, its count is taken for one");
}

/// blake3 of `to_bytes` for [`entries`]: the file's version 5.
const FILE_HASH_VERSION_5: &str = "4647a64c17e81899cd3e2763c31a15baa7148aa836113c3aa5297e2e503d22d3";

/// blake3 of `to_bytes` for [`entries`], as an earlier build writes it: version 3.
const FILE_HASH_AT_MAIN_476: &str = "b686b6ace1a39ef2bfe17a3f9a51b6977c4465c9f3884d01d6fedb7b807ed3dc";
