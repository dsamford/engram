//! The range index orders typed temporals — each type as its own key class,
//! within it in exactly the order `Value::lt3` compares — and a sidecar written
//! before that could not is refused whenever it may have left a date out.
//!
//! Until 2026-09-24 `IndexKey::from_tagged` answered `None` for every temporal
//! tag, so on a corpus whose `creationDate` is a DATETIME the range index held
//! no dates at all, and IC9's index-ordered top-k declined on every run.

use engram_key::value::Tag;
use engram_store::{IndexDef, IndexKey, PropertyId, RangeIndex};

fn tagged(tag: Tag, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![tag.byte()];
    v.extend_from_slice(payload);
    v
}

/// DATETIME_OFFSET: [epoch i64][nanos u32][offset i32].
fn dt(secs: i64, nanos: u32, offset: i32) -> Vec<u8> {
    let mut p = secs.to_le_bytes().to_vec();
    p.extend_from_slice(&nanos.to_le_bytes());
    p.extend_from_slice(&offset.to_le_bytes());
    tagged(Tag::DATETIME_OFFSET, &p)
}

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

fn key(t: &[u8]) -> IndexKey {
    IndexKey::from_tagged(t).unwrap_or_else(|| panic!("unorderable: {t:?}"))
}

/// ONE INSTANT PRESENTED THREE WAYS IS THREE KEYS (ledger L-2254). `eq3`
/// holds a datetime at offset zero, one under an offset and one in a named
/// zone apart, as Neo4j does, so an index that joined them would answer `=`
/// for a value that is not equal, and one that ordered them by the instant
/// alone would walk a range past rows that are in it. Within one instant:
/// the smaller offset, then a bare offset before a named zone, then the
/// zones by name. No zone table is given in this suite, so a zone's offset
/// is the one stored beside it.
#[test]
fn a_datetime_keys_on_every_field_in_the_order_it_compares() {
    let utc = key(&dt(1_300_000_000, 5, 0));
    let plus_two = key(&dt(1_300_000_000, 5, 7200));
    let paris = key(&dt_zone(1_300_000_000, 5, 3600, "Europe/Paris"));
    assert_eq!(utc, IndexKey::DateTime(1_300_000_000, 5), "at offset zero with no zone, the instant alone");
    assert_eq!(plus_two, IndexKey::datetime(1_300_000_000, 5, 7200, None));
    assert_eq!(paris, IndexKey::datetime(1_300_000_000, 5, 3600, Some("Europe/Paris")));
    assert!(utc != plus_two && utc != paris && plus_two != paris, "one instant, three values, three keys");
    assert!(utc.class() == plus_two.class() && utc.class() == paris.class(), "and one class");
    let order = [
        key(&dt(-86_400, 0, 0)),
        key(&dt(-1, 999_999_999, 0)),
        key(&dt(0, 0, -3600)),
        key(&dt(0, 0, 0)),
        key(&dt_zone(0, 0, 0, "Europe/London")),
        key(&dt_zone(0, 0, 0, "UTC")),
        key(&dt(0, 0, 3600)),
        key(&dt_zone(0, 0, 3600, "Europe/Berlin")),
        key(&dt_zone(0, 0, 3600, "Europe/Paris")),
        key(&dt(0, 1, -3600)),
        key(&dt(1_300_000_000, 4, 0)),
        utc,
        paris,
        plus_two,
        key(&dt(1_300_000_001, 0, 0)),
    ];
    for w in order.windows(2) {
        assert!(w[0] < w[1], "{:?} must sort below {:?}", w[0], w[1]);
    }
}

/// A TIME KEYS ON ITS UTC TIME AND THEN ITS OFFSET (ledger L-2254):
/// 10:00+02:00 is 08:00 UTC, below 09:00Z; beside 08:00Z it is another
/// value, the greater offset after the smaller.
#[test]
fn a_time_keys_on_its_utc_time_and_then_its_offset() {
    let time = |nanos: i64, offset: i32| {
        let mut p = nanos.to_le_bytes().to_vec();
        p.extend_from_slice(&offset.to_le_bytes());
        key(&tagged(Tag::TIME, &p))
    };
    let h = 3_600_000_000_000i64;
    assert!(time(10 * h, 7200) < time(9 * h, 0));
    assert_eq!(time(10 * h, 7200), IndexKey::Time(8 * h, 7200));
    assert_ne!(time(10 * h, 7200), time(8 * h, 0), "one UTC time under two offsets is two keys");
    assert!(time(8 * h, 0) < time(10 * h, 7200), "the smaller offset first");
    assert!(time(7 * h, -3600) < time(8 * h, 0), "and a negative one before zero");
}

#[test]
fn every_temporal_type_is_its_own_class() {
    let date = key(&tagged(Tag::DATE, &15_000i64.to_le_bytes()));
    let local_time = key(&tagged(Tag::LOCAL_TIME, &1i64.to_le_bytes()));
    let mut ldt = 0i64.to_le_bytes().to_vec();
    ldt.extend_from_slice(&0u32.to_le_bytes());
    let local_dt = key(&tagged(Tag::LOCAL_DATETIME, &ldt));
    let datetime = key(&dt(i64::MIN, 0, 0));
    // the numeric and string classes keep their documented places below
    let classes = [
        IndexKey::Int(i64::MAX),
        IndexKey::Float(f64::INFINITY),
        IndexKey::Str(vec![0xFF]),
        date,
        local_time,
        datetime,
        local_dt,
    ];
    for w in classes.windows(2) {
        assert!(w[0].class() < w[1].class() && w[0] < w[1], "{:?} / {:?}", w[0], w[1]);
    }
    // A DURATION stays unorderable: P1M against P30D has no answer.
    let mut dur = Vec::new();
    for _ in 0..3 {
        dur.extend_from_slice(&1i64.to_le_bytes());
    }
    dur.extend_from_slice(&0i32.to_le_bytes());
    assert_eq!(IndexKey::from_tagged(&tagged(Tag::DURATION, &dur)), None);
}

#[test]
fn a_successor_is_the_next_key_and_nothing_lies_between() {
    for k in [
        IndexKey::Int(41),
        IndexKey::Int(i64::MAX),
        IndexKey::Float(-0.0),
        IndexKey::Float(2.5),
        IndexKey::Str(b"abc".to_vec()),
        IndexKey::Date(19_000),
        IndexKey::Date(i64::MAX),
        IndexKey::DateTime(1_300_000_000, u32::MAX),
        IndexKey::LocalDateTime(7, 3),
    ] {
        let s = k.successor();
        assert!(k < s, "{k:?} -> {s:?} is not above it");
    }
    // A datetime's next key is at its own instant (ledger L-2254): the same
    // offset under the least zone id there could be, then the least id
    // above a zone's own. The next nanosecond is above them all.
    let zoned = |offset: i32, zone: Option<&str>| IndexKey::datetime(5, 7, offset, zone);
    assert_eq!(IndexKey::DateTime(5, 7).successor(), zoned(0, Some("")));
    assert_eq!(zoned(3600, None).successor(), zoned(3600, Some("")));
    assert_eq!(zoned(3600, Some("Europe/Paris")).successor(), zoned(3600, Some("Europe/Paris\0")));
    for k in [IndexKey::DateTime(5, 7), zoned(-3600, None), zoned(0, Some("UTC")), zoned(3600, Some("Europe/Paris"))] {
        let s = k.successor();
        assert!(k < s && s < IndexKey::DateTime(5, 8), "{k:?} -> {s:?}");
    }
    assert_eq!(IndexKey::Time(9, 0).successor(), IndexKey::Time(9, 1));
    assert_eq!(IndexKey::Time(9, i32::MAX).successor(), IndexKey::Time(10, i32::MIN));
    assert_eq!(IndexKey::Float(-0.0).successor(), IndexKey::Float(0.0));
}

fn index(entries: Vec<(IndexKey, Vec<u8>)>, unindexable: u64) -> RangeIndex {
    RangeIndex::from_entries(IndexDef::new(1, PropertyId(9)), 42, entries, unindexable)
}

/// An image as written today under an earlier format's magic, the BLAKE3
/// re-sealed: what a file of that format looks like where it holds only the
/// key tags that format wrote as they are written today.
fn under_magic(image: &[u8], magic: &[u8; 8]) -> Vec<u8> {
    let mut body = image[..image.len() - 32].to_vec();
    assert_eq!(&body[..8], b"ENGRIDX3");
    body[..8].copy_from_slice(magic);
    let h = blake3::hash(&body);
    body.extend_from_slice(h.as_bytes());
    body
}

/// As the v1 format: written before temporals were orderable.
fn as_v1(image: &[u8]) -> Vec<u8> {
    under_magic(image, b"ENGRIDX1")
}

/// As the v2 format: written while a time keyed on its UTC time alone and a
/// datetime on its instant alone.
fn as_v2(image: &[u8]) -> Vec<u8> {
    under_magic(image, b"ENGRIDX2")
}

#[test]
fn a_sidecar_round_trips_every_key_class() {
    let entries = vec![
        (IndexKey::Int(-3), 1u64.to_be_bytes().to_vec()),
        (IndexKey::Str(b"x".to_vec()), 2u64.to_be_bytes().to_vec()),
        (IndexKey::Date(15_000), 3u64.to_be_bytes().to_vec()),
        (IndexKey::Time(-5, 3600), 4u64.to_be_bytes().to_vec()),
        (IndexKey::LocalTime(9), 5u64.to_be_bytes().to_vec()),
        (IndexKey::datetime(1_300_000_000, 7, -3600, None), 8u64.to_be_bytes().to_vec()),
        (IndexKey::DateTime(1_300_000_000, 7), 6u64.to_be_bytes().to_vec()),
        (IndexKey::datetime(1_300_000_000, 7, 0, Some("UTC")), 9u64.to_be_bytes().to_vec()),
        (IndexKey::datetime(1_300_000_000, 7, 3600, Some("Europe/Paris")), 10u64.to_be_bytes().to_vec()),
        (IndexKey::LocalDateTime(-1, 2), 7u64.to_be_bytes().to_vec()),
    ];
    let idx = index(entries.clone(), 0);
    let back = RangeIndex::from_bytes(&idx.to_bytes(), IndexDef::new(1, PropertyId(9)))
        .expect("an image written today loads");
    let lo = IndexKey::Int(i64::MIN);
    let hi = IndexKey::LocalDateTime(i64::MAX, u32::MAX);
    assert_eq!(back.range(&lo, &hi).bodies, idx.range(&lo, &hi).bodies);
    assert_eq!(back.range(&lo, &hi).bodies.len(), entries.len());
}

#[test]
fn a_v1_sidecar_is_trusted_only_when_it_skipped_nothing() {
    let ints = vec![
        (IndexKey::Int(1), 1u64.to_be_bytes().to_vec()),
        (IndexKey::Int(2), 2u64.to_be_bytes().to_vec()),
    ];
    let def = || IndexDef::new(1, PropertyId(9));
    // Skipped nothing: complete under either rule, so still adopted.
    let clean = as_v1(&index(ints.clone(), 0).to_bytes());
    assert!(RangeIndex::from_bytes(&clean, def()).is_some(), "a complete v1 file is refused");
    // Skipped something: under v1 that may have been every date the property
    // holds, and its vintage can still match — refused, so the store rebuilds.
    let lossy = as_v1(&index(ints, 5).to_bytes());
    assert!(
        RangeIndex::from_bytes(&lossy, def()).is_none(),
        "a v1 file that left values out would be adopted as complete"
    );
}

/// A V2 SIDECAR IS TRUSTED ONLY WHERE IT HOLDS NO TIME AND NO DATETIME
/// (ledger L-2254). It wrote a time by its UTC time alone and every
/// datetime by its instant alone, one under an offset or in a zone among
/// them, and nothing in it says which: adopted, an index would hold keys the
/// comparison does not order by, and a range read over it would miss rows.
/// Holding either it is refused, so the store builds the index again;
/// holding neither, every key in it is the key written today.
#[test]
fn a_v2_sidecar_is_trusted_only_where_it_holds_no_time_and_no_datetime() {
    let def = || IndexDef::new(1, PropertyId(9));
    let body = |n: u64| n.to_be_bytes().to_vec();
    let others = vec![
        (IndexKey::Int(1), body(1)),
        (IndexKey::Str(b"x".to_vec()), body(2)),
        (IndexKey::Date(15_000), body(3)),
        (IndexKey::LocalTime(9), body(4)),
        (IndexKey::LocalDateTime(-1, 2), body(5)),
    ];
    let clean = as_v2(&index(others.clone(), 0).to_bytes());
    let adopted = RangeIndex::from_bytes(&clean, def()).expect("a v2 file of no time and no datetime is refused");
    assert_eq!(adopted.to_bytes(), index(others.clone(), 0).to_bytes(), "and is written back as today's");
    for (what, key) in [("a datetime", IndexKey::DateTime(1_300_000_000, 7)), ("a time", IndexKey::Time(5, 0))] {
        let mut entries = others.clone();
        entries.push((key, body(6)));
        entries.sort();
        let stale = as_v2(&index(entries, 0).to_bytes());
        assert!(RangeIndex::from_bytes(&stale, def()).is_none(), "a v2 file holding {what} was adopted");
    }
}
