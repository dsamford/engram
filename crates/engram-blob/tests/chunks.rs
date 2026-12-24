#![allow(non_snake_case)]
//! SSC1 v3 — the chunk arithmetic, the seek economy, and the immovable chunk.

use engram_blob::{ChunkError, ContentKey, SealedBlob, content_key, open_range, seal_chunked};
use engram_crypto::{Sealer, Secret, StreamId, derive_dek};
use engram_key::Realm;

const MASTER: [u8; 32] = [0x11; 32];

fn sealer(realm: u32) -> Sealer {
    Sealer::new(derive_dek(&MASTER, Realm(realm)), StreamId(0))
}

fn plain(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// The blob id a chunk is sealed for: its content key, as the manifest entry
/// and the graph's reference name it.
fn id(data: &[u8]) -> ContentKey {
    content_key(data)
}

#[test]
fn a_chunked_blob_round_trips_whole() {
    let data = plain(1000);
    let blob = seal_chunked(&mut sealer(1), &id(&data), &Secret::new(data.clone()), 256).expect("seal");
    assert_eq!(blob.chunk_count(), 4, "1000 bytes at 256 is 4 chunks");
    let (out, r) = open_range(&derive_dek(&MASTER, Realm(1)), &id(&data), &blob, 0, 1000).expect("open");
    assert_eq!(out, data);
    assert_eq!(r.chunks_opened, 4);
}

#[test]
fn seeking_decrypts_ONLY_the_covering_chunks() {
    // "Seek to minute 40 of 90 decrypts at most 2 MiB" — the property is the
    // COUNT, and the report carries it so this is measured, not believed.
    let data = plain(10_000);
    let blob = seal_chunked(&mut sealer(1), &id(&data), &Secret::new(data.clone()), 1000).expect("seal");
    let dek = derive_dek(&MASTER, Realm(1));
    let me = id(&data);

    // A range inside one chunk.
    let (out, r) = open_range(&dek, &me, &blob, 4200, 4300).expect("open");
    assert_eq!(out, &data[4200..4300]);
    assert_eq!((r.chunks_opened, r.chunks_total), (1, 10));

    // A range spanning a boundary.
    let (out, r) = open_range(&dek, &me, &blob, 3900, 4100).expect("open");
    assert_eq!(out, &data[3900..4100]);
    assert_eq!(r.chunks_opened, 2);

    // The empty range opens nothing.
    let (out, r) = open_range(&dek, &me, &blob, 5000, 5000).expect("open");
    assert!(out.is_empty());
    assert_eq!(r.chunks_opened, 0);
}

#[test]
fn a_chunk_moved_WITHIN_the_blob_refuses() {
    // Position is in the AAD: two ciphertexts swapped between positions both
    // fail, they do not decrypt each other's content into the wrong offsets.
    let data = plain(1000);
    let me = id(&data);
    let mut blob = seal_chunked(&mut sealer(1), &me, &Secret::new(data), 256).expect("seal");
    let c1 = blob.swap_chunk(1, Vec::new());
    let c2 = blob.swap_chunk(2, c1);
    let _ = blob.swap_chunk(1, c2);
    let dek = derive_dek(&MASTER, Realm(1));
    assert_eq!(
        open_range(&dek, &me, &blob, 256, 512).unwrap_err(),
        ChunkError::Refused { chunk: 1 }
    );
    assert_eq!(
        open_range(&dek, &me, &blob, 512, 768).unwrap_err(),
        ChunkError::Refused { chunk: 2 }
    );
    // Chunks 0 and 3 are untouched and still open.
    assert!(open_range(&dek, &me, &blob, 0, 256).is_ok());
    assert!(open_range(&dek, &me, &blob, 768, 1000).is_ok());
}

#[test]
fn a_chunk_moved_to_another_index_refuses() {
    // One chunk copied over another position of its own blob, the original
    // left where it was: the copy carries its index in its binding, so at the
    // other index it refuses (remediation plan L7), and every chunk not
    // touched still opens.
    let data = plain(1000);
    let me = id(&data);
    let mut blob = seal_chunked(&mut sealer(1), &me, &Secret::new(data.clone()), 256).expect("seal");
    let dek = derive_dek(&MASTER, Realm(1));
    let chunk_1 = blob.clone().swap_chunk(1, Vec::new());
    for to in [0u32, 2] {
        let mut moved = blob.clone();
        let _ = moved.swap_chunk(to, chunk_1.clone());
        let at = u64::from(to) * 256;
        assert_eq!(
            open_range(&dek, &me, &moved, at, at + 256).unwrap_err(),
            ChunkError::Refused { chunk: to },
            "chunk 1 copied to index {to} opened there"
        );
        let (out, _) = open_range(&dek, &me, &moved, 256, 512).expect("chunk 1 is still where it was");
        assert_eq!(out, &data[256..512]);
    }
    // The control: the same envelope put back at its own index opens.
    let _ = blob.swap_chunk(1, chunk_1);
    assert_eq!(open_range(&dek, &me, &blob, 0, 1000).expect("whole").0, data);
}

#[test]
fn a_chunk_spliced_from_ANOTHER_blob_refuses() {
    // Same realm, same key, same position, same chunk size — but a different
    // blob header (total length differs), so the binding differs.
    let (a, b) = (plain(1000), plain(999));
    let mut blob_a = seal_chunked(&mut sealer(1), &id(&a), &Secret::new(a.clone()), 256).expect("a");
    let blob_b = seal_chunked(&mut sealer(1), &id(&b), &Secret::new(b.clone()), 256).expect("b");
    let dek = derive_dek(&MASTER, Realm(1));
    let (_, _) = open_range(&dek, &id(&b), &blob_b, 0, 256).expect("b's chunk 0 is fine in b");
    let foreign = blob_b.clone().swap_chunk(0, Vec::new());
    let _ = blob_a.swap_chunk(0, foreign);
    assert_eq!(
        open_range(&dek, &id(&a), &blob_a, 0, 256).unwrap_err(),
        ChunkError::Refused { chunk: 0 }
    );
}

/// Two blobs of one length, one chunk size, one realm and one key have the
/// same header, so header, index and count bound nothing that told their
/// chunks apart: a chunk of one, put at the same index of the other, opened
/// there and answered with the first blob's bytes. The blob id is in every
/// chunk's binding now (remediation plan L7), and it refuses.
#[test]
fn a_chunk_from_another_blob_of_the_same_length_refuses() {
    let a: Vec<u8> = plain(1000);
    let b: Vec<u8> = plain(1000).into_iter().map(|x| x ^ 0x5A).collect();
    let (id_a, id_b) = (id(&a), id(&b));
    assert_ne!(id_a, id_b, "the premise: two blobs");
    let mut blob_a = seal_chunked(&mut sealer(1), &id_a, &Secret::new(a.clone()), 256).expect("a");
    let blob_b = seal_chunked(&mut sealer(1), &id_b, &Secret::new(b.clone()), 256).expect("b");
    assert_eq!(
        &blob_a.encode()[..17],
        &blob_b.encode()[..17],
        "the premise: the two headers are the same bytes"
    );
    let dek = derive_dek(&MASTER, Realm(1));
    // The control: each opens as itself.
    assert_eq!(open_range(&dek, &id_a, &blob_a, 0, 1000).expect("a").0, a);
    assert_eq!(open_range(&dek, &id_b, &blob_b, 0, 1000).expect("b").0, b);

    let foreign = blob_b.clone().swap_chunk(2, Vec::new());
    let _ = blob_a.swap_chunk(2, foreign);
    match open_range(&dek, &id_a, &blob_a, 512, 768) {
        Err(e) => assert_eq!(e, ChunkError::Refused { chunk: 2 }),
        Ok((out, _)) => panic!(
            "b's chunk 2, put at a's index 2, opened as a's bytes{}",
            if out == b[512..768] { " — and they were b's" } else { "" }
        ),
    }
    // The chunks of a not touched still open.
    assert_eq!(open_range(&dek, &id_a, &blob_a, 0, 512).expect("a's own").0, &a[..512]);
}

/// The whole blob opened under another blob's id — a reference pointed at the
/// wrong object — refuses at its first chunk.
#[test]
fn a_blob_opened_as_another_blob_refuses() {
    let a = plain(600);
    let blob = seal_chunked(&mut sealer(1), &id(&a), &Secret::new(a.clone()), 256).expect("seal");
    let dek = derive_dek(&MASTER, Realm(1));
    assert_eq!(open_range(&dek, &id(&a), &blob, 0, 600).expect("its own id").0, a);
    let other = id(b"another blob's content");
    assert_eq!(
        open_range(&dek, &other, &blob, 0, 600).unwrap_err(),
        ChunkError::Refused { chunk: 0 },
        "a blob opened as another blob was read"
    );
}

#[test]
fn truncation_fails_on_the_STRUCTURE_before_any_key() {
    // decode refuses a blob whose byte length disagrees with its header —
    // countable by an unkeyed scrubber.
    let data = plain(1000);
    let blob = seal_chunked(&mut sealer(1), &id(&data), &Secret::new(data), 256).expect("seal");
    let encoded = blob.encode();
    let truncated = &encoded[..encoded.len() - 10];
    assert!(matches!(
        SealedBlob::decode(truncated),
        Err(ChunkError::Malformed(_))
    ));
    // And a well-shaped decode round-trips.
    assert_eq!(SealedBlob::decode(&encoded).expect("decode"), blob);
}

#[test]
fn a_blob_of_the_previous_format_is_refused_by_its_version() {
    // v2 bound no blob id, so its chunks cannot open under v3's binding; it
    // is refused as another version before any key is consulted, not read
    // as tampered chunk by chunk.
    let data = plain(300);
    let blob = seal_chunked(&mut sealer(1), &id(&data), &Secret::new(data), 256).expect("seal");
    let mut v2 = blob.encode();
    assert_eq!(v2[0], 3, "this format is v3");
    v2[0] = 2;
    assert!(matches!(
        SealedBlob::decode(&v2),
        Err(ChunkError::Malformed(m)) if m.contains("version")
    ));
}

#[test]
fn a_count_lie_in_the_header_refuses() {
    // A header rewritten to claim fewer chunks (the truncate-and-fix-header
    // attack) must fail: decode checks n against ceil(total/C), and the AAD
    // binds n into EVERY chunk, so even a consistent lie (total shortened
    // too) fails on the first chunk it opens.
    let data = plain(1000);
    let me = id(&data);
    let blob = seal_chunked(&mut sealer(1), &me, &Secret::new(data.clone()), 256).expect("seal");
    let encoded = blob.encode();

    // Rewrite total_len 1000→744 and n 4→3, drop the last chunk's bytes.
    let mut lied = encoded.clone();
    lied[5..13].copy_from_slice(&744u64.to_be_bytes());
    lied[13..17].copy_from_slice(&3u32.to_be_bytes());
    // 744 = 2*256 + 232: chunk 2 would need 232 + overhead bytes; slice to the
    // header, two full chunks and that one.
    let o = engram_crypto::ENVELOPE_OVERHEAD;
    let keep = 17 + 2 * (256 + o) + 232 + o;
    lied.truncate(keep);
    let doctored = SealedBlob::decode(&lied).expect("the SHAPE is now self-consistent");
    let dek = derive_dek(&MASTER, Realm(1));
    // ...but chunk 0 was sealed with (total=1000, n=4) in its binding.
    assert_eq!(
        open_range(&dek, &me, &doctored, 0, 256).unwrap_err(),
        ChunkError::Refused { chunk: 0 },
        "the count lie fails on ANY chunk, not only the last — the v2 property"
    );
}

#[test]
fn the_wrong_realm_refuses_every_chunk() {
    let data = plain(300);
    let blob = seal_chunked(&mut sealer(1), &id(&data), &Secret::new(data.clone()), 256).expect("seal");
    let dek_b = derive_dek(&MASTER, Realm(2));
    assert!(matches!(
        open_range(&dek_b, &id(&data), &blob, 0, 100),
        Err(ChunkError::Refused { chunk: 0 })
    ));
}

#[test]
fn bad_requests_refuse_before_any_work() {
    let data = plain(100);
    let blob = seal_chunked(&mut sealer(1), &id(&data), &Secret::new(data.clone()), 64).expect("seal");
    let dek = derive_dek(&MASTER, Realm(1));
    assert!(matches!(
        open_range(&dek, &id(&data), &blob, 50, 40),
        Err(ChunkError::BadRequest(_))
    ));
    assert!(matches!(
        open_range(&dek, &id(&data), &blob, 0, 101),
        Err(ChunkError::BadRequest(_))
    ));
    let ten = plain(10);
    assert!(matches!(
        seal_chunked(&mut sealer(1), &id(&ten), &Secret::new(ten.clone()), 0),
        Err(ChunkError::BadRequest(_))
    ));
}

#[test]
fn an_empty_blob_is_one_empty_chunk_and_round_trips() {
    // Zero-length content still seals (n is max'd to 1) so an empty file is
    // representable, authenticated, and distinguishable from a missing one.
    let blob = seal_chunked(&mut sealer(1), &id(&[]), &Secret::new(Vec::new()), 256).expect("seal");
    assert_eq!(blob.chunk_count(), 1);
    let (out, _) = open_range(&derive_dek(&MASTER, Realm(1)), &id(&[]), &blob, 0, 0).expect("open");
    assert!(out.is_empty());
    assert_eq!(SealedBlob::decode(&blob.encode()).expect("decode"), blob);
}
