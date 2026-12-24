//! A security catalogue row, as read back at boot. A row that does not decode
//! refuses the boot — so a corrupt or crafted one must be refused, never a
//! panic — and one that does must be the row it says it is: its own KIND, and
//! the same row once encoded again.
//!
//! The rules are `crates/engram-authz/tests/support/catalogue.rs`, which this
//! includes. Seeds: `corpus/catalogue_row_decode/*.seed`, the rows a column
//! key's reseal writes in each of its phases, written by
//! `write_the_catalogue_row_fuzz_seeds` in
//! `crates/engram-authz/tests/fuzz_seeds.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-authz/tests/support/catalogue.rs"]
mod catalogue;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = catalogue::catalogue_row_decode(data) {
        panic!("{why}");
    }
});
