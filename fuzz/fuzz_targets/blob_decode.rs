//! A sealed blob, as an object tier hands one back for the reference that
//! named it, and a manifest entry, as a store row holds one. The bucket's
//! bytes are only as trustworthy as the bucket, and a blob's header is read
//! before any key is: refused or decoded, never a panic or an abort; what
//! decodes encodes back to the same bytes; and what opens under the key is
//! the blob its reference's content key names, a seek of it the same bytes
//! as the whole.
//!
//! The input's first byte says which (even: a content key and the blob it
//! names; odd: a manifest entry). The rules are
//! `crates/engram-blob/tests/support/decoders.rs`, which this includes.
//! Seeds: `corpus/blob_decode/*.seed`, blobs sealed under the key the rules
//! open with, which a fuzzer could not forge, and the rows the manifest's
//! own writes leave, written by `write_the_blob_fuzz_seeds` in
//! `crates/engram-blob/tests/fuzz_seeds.rs`; a crash becomes a case in
//! `crates/engram-blob/tests/hostile.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-blob/tests/support/decoders.rs"]
mod decoders;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = decoders::blob_decode(data) {
        panic!("{why}");
    }
});
