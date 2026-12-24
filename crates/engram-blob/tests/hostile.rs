//! Crafted bytes the blob layer must refuse by name, never panic or abort
//! on: the inputs the fuzz lane's `blob_decode` target found
//! (`fuzz/fuzz_targets`), and those found reading the decoder it drives,
//! each replayed through the target's own rules (`support/decoders.rs`) and
//! through the decoder or opener it crashed.
//!
//! A sealed blob comes back from an object tier, whose bytes are only as
//! trustworthy as the bucket: its header is read before any key is
//! consulted, so whoever can write the object chooses every field of it.

#[path = "support/decoders.rs"]
mod decoders;

use engram_blob::{ChunkError, SealedBlob};

/// A version 3 header claiming `n` chunks of `chunk_size` for `total_len`
/// bytes, and nothing behind it.
fn header(chunk_size: u32, total_len: u64, n: u32) -> Vec<u8> {
    let mut h = vec![3];
    h.extend_from_slice(&chunk_size.to_be_bytes());
    h.extend_from_slice(&total_len.to_be_bytes());
    h.extend_from_slice(&n.to_be_bytes());
    h
}

/// A header that claims as many chunks as a `u32` counts — 2^32 - 1 chunks
/// of one byte, which agrees with its own length, so the count check passes
/// — with no chunk behind it. The decoder took the claim as the capacity of
/// its list of chunks before reading one: 2^32 - 1 vectors, 100 GB, an
/// allocation that fails and aborts the process (a 17-byte object took
/// down whatever read it). It is refused by name, as truncated, and so is
/// the same claim with one chunk's worth of bytes behind it, and a header
/// claiming a million chunks of a megabyte.
#[test]
fn a_blob_header_claiming_more_chunks_than_its_bytes_hold_is_refused_never_an_abort() {
    let overhead = engram_crypto::ENVELOPE_OVERHEAD;
    for (what, bytes) in [
        ("nothing", header(1, u64::from(u32::MAX), u32::MAX)),
        ("one chunk", [header(1, u64::from(u32::MAX), u32::MAX), vec![0; 1 + overhead]].concat()),
        ("a million chunks of a megabyte", header(1 << 20, 1 << 40, 1 << 20)),
    ] {
        match SealedBlob::decode(&bytes) {
            Err(ChunkError::Malformed(m)) => assert!(m.contains("truncated at chunk"), "{what}: {m}"),
            other => panic!("{what}: {other:?}"),
        }
        let input = [&[decoders::BLOB][..], &[0; 32], &bytes].concat();
        assert_eq!(decoders::blob_decode(&input), Ok(decoders::Outcome::default()), "{what}");
    }
}

/// An empty blob is one chunk of nothing, sealed like any other and bound to
/// the content key of the blob it is. Opening all of it is the range from
/// zero to zero, which opened no chunk: an empty blob opened under any
/// reference, whatever its chunk held — the empty blob of another
/// reference, or 34 bytes nobody sealed — and answered that reference's
/// content with nothing, unauthenticated (the fuzzer's first find, within
/// its first two hundred inputs). Its chunk is opened, so each is refused by
/// name as the chunk that did not authenticate, and the empty blob opens
/// under its own reference only.
#[test]
fn an_empty_blob_opens_only_under_the_reference_it_was_sealed_for() {
    use engram_blob::{content_key, open_range, seal_chunked};
    use engram_crypto::{Sealer, Secret, StreamId};

    let empty = content_key(&[]);
    let sealed = seal_chunked(&mut Sealer::new(decoders::key(), StreamId(0)), &empty, &Secret::new(Vec::new()), 256)
        .expect("seal");
    let forged = [header(256, 0, 1), vec![0; engram_crypto::ENVELOPE_OVERHEAD]].concat();
    let forged = SealedBlob::decode(&forged).expect("well-shaped");
    let other = content_key(b"a reference to something else");
    for (what, id, blob) in [
        ("an empty blob under another reference", other, &sealed),
        ("bytes nobody sealed under the empty blob's reference", empty, &forged),
        ("bytes nobody sealed under another reference", other, &forged),
    ] {
        assert_eq!(
            open_range(&decoders::key(), &id, blob, 0, 0).map(|(b, _)| b),
            Err(ChunkError::Refused { chunk: 0 }),
            "{what}"
        );
        let input = [&[decoders::BLOB][..], &id, &blob.encode()].concat();
        let decoded = decoders::Outcome {
            decoded: true,
            opened: false,
        };
        assert_eq!(decoders::blob_decode(&input), Ok(decoded), "{what}");
    }
    let (bytes, report) = open_range(&decoders::key(), &empty, &sealed, 0, 0).expect("its own reference opens it");
    assert!(bytes.is_empty());
    assert_eq!((report.chunks_opened, report.chunks_total), (1, 1));
}
