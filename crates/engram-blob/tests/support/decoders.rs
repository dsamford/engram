//! The blob layer's decoders, each driven by one input, and what each must
//! keep whatever the input is (remediation plan V3):
//!
//! - **a sealed blob** ([`sealed_blob`]), as an object tier hands one back
//!   behind the content key of the reference that named it: refused or
//!   decoded, and what decodes encodes back to the same bytes; what opens
//!   under the key is the blob that content key names, and a seek answers
//!   the same bytes as the whole;
//! - **a manifest entry** ([`manifest_entry`]), as a store row holds one:
//!   refused or decoded, and what decodes encodes back to the same bytes.
//!
//! Test code only, shared so that the fuzzer and the regression suite check
//! one rule: the `blob_decode` fuzz target includes this file by path and
//! calls [`blob_decode`], `fuzz_seeds.rs` replays the committed seeds through
//! it, and `hostile.rs` the inputs the fuzzer found. A function answers `Err`
//! naming the rule an input broke; a panic or an abort in a decoder is a
//! broken rule too.
//!
//! The key a blob opens under is derived from a constant ([`key`]), the
//! same on every run, so a seed sealed under it opens in every run and a
//! crash reproduces from its input alone.

#![allow(dead_code)]

use engram_blob::{ContentKey, ManifestEntry, SealedBlob, content_key, open_range};
use engram_crypto::{Dek, derive_dek};
use engram_key::Realm;

/// The first byte of an input: the rest is a content key and the sealed
/// blob it names.
pub const BLOB: u8 = 0;
/// The first byte of an input: the rest is a manifest entry.
pub const MANIFEST: u8 = 1;

/// The master the key below is derived from.
pub const MASTER: [u8; 32] = [0x11; 32];
/// The realm whose key a blob is sealed under.
pub const REALM: Realm = Realm(1);

/// The key a sealed blob is opened under: `derive_dek(&MASTER, REALM)`.
pub fn key() -> Dek {
    derive_dek(&MASTER, REALM)
}

/// What a target made of its input, for the seed suite to hold each seed to.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// It decoded.
    pub decoded: bool,
    /// A sealed blob opened under the key, whole.
    pub opened: bool,
}

/// The first byte says which decoder ([`BLOB`] for an even byte,
/// [`MANIFEST`] for an odd one); the rest is its input.
pub fn blob_decode(data: &[u8]) -> Result<Outcome, String> {
    let Some((&what, rest)) = data.split_first() else {
        return Ok(Outcome::default());
    };
    if what % 2 == BLOB { sealed_blob(rest) } else { manifest_entry(rest) }
}

/// The first 32 bytes are the content key a reference names; the rest, the
/// sealed blob an object tier handed back for it. Decoded, it encodes back
/// to the same bytes. Opened whole under [`key`], it is that content key's
/// blob — a chunk of another blob, spliced in, moved or counted wrongly,
/// opens under no reference — and a range of it opens to the same bytes as
/// that range of the whole, from no more chunks than cover it.
pub fn sealed_blob(data: &[u8]) -> Result<Outcome, String> {
    if data.len() < 32 {
        return Ok(Outcome::default());
    }
    let (named, bytes) = data.split_at(32);
    let id: ContentKey = named.try_into().expect("32 bytes");
    let Ok(blob) = SealedBlob::decode(bytes) else {
        return Ok(Outcome::default());
    };
    if blob.encode() != bytes {
        return Err("a sealed blob that decodes encodes to other bytes".into());
    }
    let (total, size, n) = (blob.total_len(), u64::from(blob.chunk_size()), blob.chunk_count());
    if size == 0 || u64::from(n) != total.div_ceil(size).max(1) {
        return Err(format!("a sealed blob decoded with {n} chunks of {size} for {total} bytes"));
    }
    let key = key();
    // A third in from each end: inside one chunk, across a boundary, or
    // nothing, as the blob's sizes fall.
    let (lo, hi) = (total / 3, total - total / 3);
    let part = open_range(&key, &id, &blob, lo, hi);
    if let Ok((got, report)) = &part {
        if got.len() as u64 != hi - lo {
            return Err(format!("[{lo}, {hi}) of a sealed blob opened to {} bytes", got.len()));
        }
        // An empty range opens nothing, but all of an empty blob is its one
        // chunk, opened like any other.
        let covering = match (total, hi == lo) {
            (0, _) => 1,
            (_, true) => 0,
            _ => (hi - 1) / size - lo / size + 1,
        };
        if u64::from(report.chunks_opened) != covering {
            return Err(format!(
                "[{lo}, {hi}) of a sealed blob opened {} chunks; {covering} cover it",
                report.chunks_opened
            ));
        }
    }
    let Ok((whole, report)) = open_range(&key, &id, &blob, 0, total) else {
        return Ok(Outcome {
            decoded: true,
            opened: false,
        });
    };
    if whole.len() as u64 != total {
        return Err(format!("a sealed blob of {total} bytes opened to {}", whole.len()));
    }
    if content_key(&whole) != id {
        return Err("a sealed blob opened under its reference's content key to another blob's bytes".into());
    }
    if report.chunks_opened != n {
        return Err(format!("a sealed blob of {n} chunks opened whole from {}", report.chunks_opened));
    }
    match part {
        Ok((got, _)) if got != whole[lo as usize..hi as usize] => {
            return Err(format!("[{lo}, {hi}) of a sealed blob opened to bytes the whole does not hold there"));
        }
        Err(e) => return Err(format!("a sealed blob opened whole, and [{lo}, {hi}) of it was refused: {e}")),
        Ok(_) => {}
    }
    Ok(Outcome {
        decoded: true,
        opened: true,
    })
}

/// A manifest entry as a store row holds it: refused, or decoded to an
/// entry that encodes back to the same bytes.
pub fn manifest_entry(bytes: &[u8]) -> Result<Outcome, String> {
    let Ok(entry) = ManifestEntry::decode(bytes) else {
        return Ok(Outcome::default());
    };
    if entry.encode() != bytes {
        return Err(format!("a manifest entry that decodes encodes to other bytes: {entry:?}"));
    }
    Ok(Outcome {
        decoded: true,
        opened: false,
    })
}
