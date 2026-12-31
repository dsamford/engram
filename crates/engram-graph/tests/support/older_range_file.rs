//! A range index's file as an earlier version of engram wrote it, made of the
//! one this build wrote: for the tests of what a start does with one.

use std::path::Path;

use engram_store::{IndexDef, IndexKey, PropertyId, RangeIndex};

const MARK: usize = 8;
const HASH: usize = 32;

/// Where the image begins in a file in the clear: behind its mark, its sealed
/// set, that set's parts by their count, and the hash that binds it to its name.
fn image_at(file: &[u8]) -> usize {
    assert_eq!(&file[..MARK], b"ENGRIDYP", "not a range index's file in the clear");
    let parts = u32::from_le_bytes(file[16..20].try_into().expect("4")) as usize;
    20 + 16 * parts + HASH
}

/// The version of the index in the file at `path`, and how many values it says
/// it left out.
#[allow(dead_code)]
pub fn version_and_left_out(path: &Path) -> (char, u64) {
    let file = std::fs::read(path).expect("the file");
    let image = &file[image_at(&file)..];
    assert_eq!(&image[..7], b"ENGRIDX");
    (char::from(image[7]), u64::from_le_bytes(image[16..24].try_into().expect("8")))
}

/// Write the file at `path` again as version 3 held the same index: without the
/// values that have no order, saying that it left none out. With a key in a
/// named zone, one no start takes.
pub fn as_version_3(path: &Path) {
    let file = std::fs::read(path).expect("the file");
    let at = image_at(&file);
    let def = || IndexDef::new(1, PropertyId(1));
    // Its keys may be of a zone table, which this process is given with a graph.
    engram_graph::Graph::give_the_store_its_keys();
    let index = RangeIndex::from_bytes(&file[at..], def()).expect("this build's file");
    let entries: Vec<(IndexKey, Vec<u8>)> = index
        .live_entries()
        .filter(|(k, _)| !matches!(k, IndexKey::Unordered(_)))
        .map(|(k, b)| (k.clone(), b.to_vec()))
        .collect();
    let plain = RangeIndex::from_entries(def(), index.as_of(), entries, 0).to_bytes();
    // Version 3 says nothing of the zone table.
    let keys = match plain[24] {
        0 => 25,
        _ => 33 + u64::from_le_bytes(plain[25..33].try_into().expect("8")) as usize,
    };
    let mut image = [&b"ENGRIDX3"[..], &plain[8..24], &plain[keys..plain.len() - HASH]].concat();
    let hash = blake3::hash(&image);
    image.extend_from_slice(hash.as_bytes());

    // Bound to its name, its set and its parts as it was.
    let name = path.file_name().and_then(|n| n.to_str()).expect("its name");
    let mut bound = blake3::Hasher::new();
    bound.update(b"engram-index-sidecar-name-v3\0");
    bound.update(&(name.len() as u32).to_le_bytes());
    bound.update(name.as_bytes());
    bound.update(&index.as_of().to_le_bytes());
    bound.update(&file[MARK..at - HASH]);
    bound.update(hash.as_bytes());
    let out = [&file[..at - HASH], bound.finalize().as_bytes(), &image].concat();
    std::fs::write(path, out).expect("write the older file");
}
