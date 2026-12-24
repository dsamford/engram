//! The key table and its ledger, as a boot reads them (`FileKeyTable`): the
//! wrapped keys, their tombstones, the shreds begun and the keys doomed, and
//! the directories recorded encrypted at rest. They are files beside nothing
//! that authenticates them, so their bytes may be anything: refused or
//! opened, never a panic; a realm reads as shredding only from a shred
//! record, and one its ledger re-applies as begun; a key its ledger records
//! destroyed never reads live; and what opens writes back, through a
//! server's open, as a table that reads the same.
//!
//! The input is a big-endian `u16` length, the table, then the ledger. The
//! rules are `crates/engram-keystore/tests/support/key_table.rs`, which this
//! includes. Seeds: `corpus/key_table_decode/*.seed`, tables a key ring
//! wrote, written by `write_the_key_table_fuzz_seeds` in
//! `crates/engram-keystore/tests/fuzz_seeds.rs`, where a crash becomes a
//! case.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-keystore/tests/support/key_table.rs"]
mod key_table;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = key_table::key_table_decode(data) {
        panic!("{why}");
    }
});
