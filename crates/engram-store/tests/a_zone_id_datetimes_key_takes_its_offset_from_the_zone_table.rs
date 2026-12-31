//! A datetime stored with a zone's id keys on the zone's offset at its
//! instant and on the id as the zone table spells it, once the store is
//! given the table (ledger L-2254).
//!
//! Such a value is read by its zone (ledger L-2271): whatever offset is
//! stored beside the id, it takes the zone's at its instant, and the id the
//! table's spelling. A statement compares that value, by every field. The
//! index's key must be made of the same fields, or the index orders the
//! value apart from what the statement compares and a range read over it
//! misses rows. The store holds no zone table; the layer that does gives it
//! one function, once.

use engram_key::value::Tag;
use engram_store::IndexKey;

/// DATETIME_ZONE_ID: [len u32][epoch i64][nanos u32][offset i32][zone].
fn dt_zone(secs: i64, nanos: u32, offset: i32, zone: &str) -> Vec<u8> {
    let mut p = secs.to_le_bytes().to_vec();
    p.extend_from_slice(&nanos.to_le_bytes());
    p.extend_from_slice(&offset.to_le_bytes());
    p.extend_from_slice(zone.as_bytes());
    let mut v = vec![Tag::DATETIME_ZONE_ID.byte()];
    v.extend_from_slice(&(p.len() as u32).to_le_bytes());
    v.extend_from_slice(&p);
    v
}

/// A table of one zone: Paris, an hour ahead before the instant 1,000 and
/// two after it, spelled `Europe/Paris` however it is written.
fn table(zone: &str, utc_seconds: i64) -> (Option<i32>, Option<&'static str>) {
    if zone.eq_ignore_ascii_case("europe/paris") {
        (Some(if utc_seconds < 1_000 { 3_600 } else { 7_200 }), Some("Europe/Paris"))
    } else {
        (None, None)
    }
}

#[test]
fn a_zone_id_datetimes_key_takes_its_offset_and_its_spelling_from_the_zone_table() {
    let key = |t: &[u8]| IndexKey::from_tagged(t).expect("a key");
    // Before the table is given: the offset and the spelling stored.
    assert_eq!(key(&dt_zone(500, 7, 0, "europe/paris")), IndexKey::datetime(500, 7, 0, Some("europe/paris")));

    engram_store::set_zone_table(table, "one");
    // Stored at offset 0 beside its zone, as a client's value was before the
    // decoder resolved zones: the zone's offset at the instant, and the
    // table's spelling.
    assert_eq!(key(&dt_zone(500, 7, 0, "europe/paris")), IndexKey::datetime(500, 7, 3_600, Some("Europe/Paris")));
    assert_eq!(key(&dt_zone(2_000, 7, 0, "Europe/Paris")), IndexKey::datetime(2_000, 7, 7_200, Some("Europe/Paris")));
    // A stored offset that disagrees with the zone is not the key's.
    assert_eq!(key(&dt_zone(500, 7, -18_000, "EUROPE/PARIS")), IndexKey::datetime(500, 7, 3_600, Some("Europe/Paris")));
    // A zone the table does not know keeps what is stored beside it.
    assert_eq!(key(&dt_zone(500, 7, 1_800, "Mars/Olympus")), IndexKey::datetime(500, 7, 1_800, Some("Mars/Olympus")));
    // The first table given stands.
    engram_store::set_zone_table(|_, _| (Some(0), Some("UTC")), "another");
    assert_eq!(key(&dt_zone(500, 7, 0, "europe/paris")), IndexKey::datetime(500, 7, 3_600, Some("Europe/Paris")));
}
