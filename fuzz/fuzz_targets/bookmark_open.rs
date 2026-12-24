//! A bookmark (`eg3:`) or a change feed's cursor (`eg3c:`), as a client
//! hands one back to resume from (`BookmarkKey::open`, `open_cursor`). It is
//! the client's string, so it may be anything: refused or opened, never a
//! panic, and what opens is exactly what the server sealed for that point in
//! that realm (and namespace), under the generation it names — never one
//! sealed in another realm, for another namespace, as the other kind, or
//! relabelled.
//!
//! The input's first byte says how to read the rest: as the string itself,
//! or as the bytes behind a bookmark's or a cursor's prefix, in hex, so a
//! mutation reaches the opener past the spelling. The rules are
//! `crates/engram-bolt/tests/support/bookmark.rs`, which this includes.
//! Seeds: `corpus/bookmark_open/*.seed`, bookmarks and cursors sealed under
//! the rules' own key generations, which a fuzzer could not forge, written
//! by `write_the_bookmark_fuzz_seeds` in `crates/engram-bolt/tests/hostile.rs`,
//! where a crash becomes a case.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-bolt/tests/support/bookmark.rs"]
mod bookmark;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = bookmark::bookmark_open(data) {
        panic!("{why}");
    }
});
