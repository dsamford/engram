//! An encrypted column's stored value, as read back from any row. Whoever
//! holds the tenant key can hand the engine any bytes here, so a crafted value
//! must be refused — never a panic — and only a value whose header parses, and
//! names the column key's own generation, can ever open. Seeds:
//! `corpus/column_value_open/*.seed`, values sealed under the key below,
//! written by `write_the_envelope_fuzz_seeds` in
//! `crates/engram-crypto/tests/fuzz_seeds.rs`.
#![no_main]

use engram_crypto::column::{column_header, open_column};
use engram_crypto::derive_dek;
use engram_key::Realm;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // A key derived from a constant (`sealers-for-test`, fuzz/Cargo.toml): the
    // same on every run, so a crash reproduces from its input.
    let key = derive_dek(&[3; 32], Realm(7));
    let header = column_header(data);
    let opened = open_column(&key, data, b"7/1/email").is_ok();
    assert!(!opened || header.is_some(), "a value opened whose header does not parse");
    assert!(
        !opened || header.map(|h| h.epoch) == Some(key.id().epoch),
        "a value naming another key generation opened"
    );
});
