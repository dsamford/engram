//! A sealed envelope, as read back from any disk surface or object tier. The
//! bytes are only as trustworthy as the medium, so a corrupt or crafted
//! envelope must be REFUSED — never a panic, and never opened under a key
//! generation other than the one it names. Seeds: `corpus/envelope_open/*.seed`,
//! envelopes sealed under the key below, which a fuzzer could not forge,
//! written by `write_the_envelope_fuzz_seeds` in
//! `crates/engram-crypto/tests/fuzz_seeds.rs`.
#![no_main]

use engram_crypto::{Secret, derive_dek, envelope_key_epoch, open, open_bound, open_into};
use engram_key::Realm;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // A key derived from a constant (`sealers-for-test`, fuzz/Cargo.toml): the
    // same on every run, so a crash reproduces from its input.
    let dek = derive_dek(&[7; 32], Realm(1));
    let own = Some(dek.id().epoch);
    let named = envelope_key_epoch(data);
    // Only an envelope naming the key's own generation opens under it, with
    // or without a binding.
    let opened = open(&dek, data).is_ok();
    assert!(!opened || named == own, "an envelope naming {named:?} opened under {own:?}");
    let bound = open_bound(&dek, data, b"binding").is_ok();
    assert!(!bound || named == own, "a bound envelope naming {named:?} opened under {own:?}");
    let mut buf = Secret::with_capacity(64);
    let into = open_into(&dek, data, &[], &mut buf).is_ok();
    assert!(!into || named == own, "an envelope naming {named:?} opened in place under {own:?}");
});
