//! THE VERSION OF THE BUNDLED ZONE TABLE IS PINNED, because what it answers is stored. A named
//! zone's offset at an instant is part of a datetime's identity, and a newer table may give another
//! for the same zone and instant.
#![allow(clippy::disallowed_methods)]

use engram_cypher::eval::{ZONE_TABLE_VERSION, zone_offset_at_instant};

/// BEFORE THIS NUMBER CHANGES, with an update of `tzdb` or `tzdb_data`:
///
/// - THE UNIQUENESS MARKERS over a datetime in a named zone are made again, for they hold the
///   offset the old table gave: each uniqueness and key constraint over such a datetime is
///   dropped and declared again, or an open does it, and the release says so.
/// - A RANGE INDEX'S FILE says its table and is built again. A start is longer for it once, for
///   each index that holds a datetime in a named zone.
///
/// Then change it here.
#[test]
fn the_zone_table_is_the_one_stored_offsets_were_taken_from() {
    assert_eq!(
        ZONE_TABLE_VERSION, "2026b",
        "the zone table was changed: do what stands above this test, and then change the number"
    );
    // And it is a table: the two offsets of one zone.
    assert_eq!(zone_offset_at_instant("Europe/Paris", 1_767_225_600), Some(3_600));
    assert_eq!(zone_offset_at_instant("Europe/Paris", 1_782_864_000), Some(7_200));
}
