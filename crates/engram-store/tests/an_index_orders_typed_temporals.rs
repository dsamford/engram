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
    assert_eq!(&body[..8], b"ENGRIDX5");
    body[..8].copy_from_slice(magic);
    // Before v5 nothing said by which zone table a key was made: a byte 0, or
    // a 1 and the version's text, empty in this suite.
    let said = if body[24] == 0 { 1 } else { 9 };
    body.drain(24..24 + said);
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
        (IndexKey::Unordered([7; 16]), 11u64.to_be_bytes().to_vec()),
    ];
    let idx = index(entries.clone(), 0);
    let back = RangeIndex::from_bytes(&idx.to_bytes(), IndexDef::new(1, PropertyId(9)))
        .expect("an image written today loads");
    let lo = IndexKey::Int(i64::MIN);
    let hi = IndexKey::Unordered([0xFF; 16]);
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

/// A VALUE WITH NO ORDER is above every other and has the next digest behind it; its file says
/// its zone table, for a list may hold a datetime, and no earlier file holds one. What an
/// earlier file left out may be taken away and is not asked for; what a file of today did not
/// leave out is.
#[test]
fn a_value_with_no_order_is_the_last_class_and_in_no_earlier_file() {
    let def = || IndexDef::new(1, PropertyId(9));
    let body = |n: u64| n.to_be_bytes().to_vec();
    let digest = |last: u8| {
        let mut d = [0u8; 16];
        d[15] = last;
        IndexKey::Unordered(d)
    };
    assert_eq!(IndexKey::LocalDateTime(i64::MAX, u32::MAX).successor(), digest(0));
    assert_eq!((digest(0).successor(), digest(255) < digest(255).successor()), (digest(1), true));
    assert_eq!((digest(0).class_of_times(), IndexKey::LocalDateTime(1, 2).class_of_times().map(|(_, end)| end)), (None, Some(digest(0))));

    let entries = vec![(IndexKey::Int(1), body(1)), (digest(7), body(2)), (digest(7), body(3))];
    let held = index(entries, 0);
    assert!(!held.holds_only_strings());
    assert_eq!(held.range(&digest(7), &digest(8)).bodies, [body(2), body(3)]);
    let image = held.to_bytes();
    assert_eq!(image[24], 1, "it does not say its zone table");
    assert_eq!(RangeIndex::from_bytes(&image, def()).expect("today's file").to_bytes(), image);
    for magic in [b"ENGRIDX2", b"ENGRIDX3", b"ENGRIDX4"] {
        assert!(RangeIndex::from_bytes(&under_magic(&image, magic), def()).is_none(), "a key no earlier version wrote is read");
    }

    let to = |new: IndexKey| std::collections::BTreeMap::from([(body(9), engram_store::KeyedChange { old: Some(digest(7)), new: Some(new) })]);
    let carried = index(vec![(IndexKey::Int(1), body(1))], 1).with_keyed_changes(&to(digest(8)), 43, usize::MAX);
    let carried = carried.expect("a value the index had left out is taken away");
    assert_eq!((carried.len(), carried.unindexable()), (2, 1));
    assert!(held.with_keyed_changes(&to(digest(8)), 43, usize::MAX).is_none(), "a value the index says it holds was not there, and nobody was told");
}

/// A V2 SIDECAR IS TRUSTED ONLY WHERE IT HOLDS NO TIME AND NO DATETIME
/// (ledger L-2254). It wrote a time by its UTC time alone and every
/// datetime by its instant alone, one under an offset or in a zone among
/// them, and nothing in it says which: adopted, an index would hold keys the
/// comparison does not order by, and a range read over it would miss rows.
/// Holding either it is refused, so the store builds the index again;
/// holding neither, every key in it is the key written today. Its count of the
/// values left out is not known, and it is written back as today's saying so.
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
    assert_eq!(adopted.to_bytes(), index(others.clone(), engram_store::LEFT_OUT_NOT_KNOWN).to_bytes(), "and is written back as today's");
    for (what, key) in [("a datetime", IndexKey::DateTime(1_300_000_000, 7)), ("a time", IndexKey::Time(5, 0))] {
        let mut entries = others.clone();
        entries.push((key, body(6)));
        entries.sort();
        let stale = as_v2(&index(entries, 0).to_bytes());
        assert!(RangeIndex::from_bytes(&stale, def()).is_none(), "a v2 file holding {what} was adopted");
    }
}

/// THE COUNT OF THE VALUES LEFT OUT IS NEVER TOO LOW, for 0 says that there is none: a build
/// counts what it meets, a catch-up adds what it is told of, whichever way it is carried and
/// folded, and an index from a file of an earlier version, which did not count what was written
/// after the build, has one at the least.
#[test]
fn an_index_says_that_it_holds_only_strings_where_it_does() {
    let def = || IndexDef::new(1, PropertyId(9));
    let body = |i: u64| i.to_be_bytes().to_vec();
    let strings: Vec<(IndexKey, Vec<u8>)> = (0..50).map(|i| (IndexKey::Str(format!("s{i:03}").into_bytes()), body(i))).collect();
    let whole = index(strings.clone(), 0);
    assert!(whole.holds_only_strings());
    assert!(!index(strings.clone(), 1).holds_only_strings(), "the build met one");

    let away = std::collections::BTreeMap::from([(body(7), None)]);
    let by_body = whole.with_changes(&away, 43).expect("carried").having_met(1);
    let keyed = std::collections::BTreeMap::from([(
        body(7),
        engram_store::KeyedChange { old: Some(IndexKey::Str(b"s007".to_vec())), new: None },
    )]);
    let by_key = whole.with_keyed_changes(&keyed, 43, usize::MAX).expect("carried").having_met(1);
    for (how, met) in [("by body", by_body), ("by key", by_key)] {
        assert_eq!((met.len(), met.unindexable()), (49, 1), "{how}");
        // Carried on, folded, cut to a label, written and read again: told once, known since.
        let back = std::collections::BTreeMap::from([(body(7), Some(IndexKey::Str(b"back".to_vec())))]);
        let on = met.with_changes(&back, 44).expect("carried over a value it cannot order");
        let read = RangeIndex::from_bytes(&on.to_bytes(), def()).expect("its own file");
        for (what, i) in [("carried", &on), ("folded", &on.folded()), ("cut", &on.restricted_to(&mut |_| true)), ("read", &read)] {
            assert_eq!(i.len(), 50, "{how}, {what}");
            assert!(!i.holds_only_strings(), "{how}, {what}: it says that it was given only strings");
        }
    }

    for image in [whole.to_bytes(), under_magic(&whole.to_bytes(), b"ENGRIDX4")] {
        let now = RangeIndex::from_bytes(&image, def()).expect("read");
        assert!(now.holds_only_strings(), "a file of today says so");
    }
    for magic in [b"ENGRIDX2", b"ENGRIDX3"] {
        let earlier = RangeIndex::from_bytes(&under_magic(&whole.to_bytes(), magic), def()).expect("an earlier file is read");
        assert_eq!(earlier.len(), 50, "its entries are right");
        assert!(!earlier.holds_only_strings(), "an earlier file's count was believed");
    }
}

/// A KEY IN A NAMED ZONE IS THE ZONE TABLE'S, and a file says by which it was made: one that
/// says another, or was written before a file said it, is refused and built again. A file with no
/// such key is read whatever made it.
#[test]
fn a_file_with_a_key_in_a_named_zone_is_read_under_its_own_zone_table_alone() {
    let def = || IndexDef::new(1, PropertyId(9));
    let body = |n: u64| n.to_be_bytes().to_vec();
    let bare = vec![(IndexKey::Date(3), body(1)), (IndexKey::datetime(5, 6, 3_600, None), body(2))];
    let mut zoned = bare.clone();
    zoned.push((IndexKey::datetime(5, 6, 3_600, Some("Europe/Paris")), body(3)));
    // This suite is given no table, and its version is empty.
    let (bare, zoned) = (index(bare, 0).to_bytes(), index(zoned, 0).to_bytes());
    assert_eq!((bare[24], &zoned[24..33]), (0, &[1, 0, 0, 0, 0, 0, 0, 0, 0][..]));
    for (what, image) in [("no zone", &bare), ("a zone", &zoned)] {
        let read = RangeIndex::from_bytes(image, def()).unwrap_or_else(|| panic!("{what}: today's file is refused"));
        assert_eq!(&read.to_bytes(), image, "{what}");
    }
    for magic in [b"ENGRIDX3", b"ENGRIDX4"] {
        assert!(RangeIndex::from_bytes(&under_magic(&bare, magic), def()).is_some(), "an earlier file with no zone is refused");
        assert!(
            RangeIndex::from_bytes(&under_magic(&zoned, magic), def()).is_none(),
            "a key made by nobody knows which zone table is taken for this one's"
        );
    }
    // The same entries with another word on the table: another version, none, one for no zone.
    let said = |image: &[u8], from: usize, say: &[u8]| {
        let entries = &image[from..image.len() - 32];
        let mut out = [&image[..24], say, entries].concat();
        let h = blake3::hash(&out);
        out.extend_from_slice(h.as_bytes());
        RangeIndex::from_bytes(&out, def())
    };
    assert!(said(&zoned, 33, &zoned[24..33]).is_some(), "the control: as it was written");
    let another = [&[1u8, 5, 0, 0, 0, 0, 0, 0, 0][..], b"2099z"].concat();
    assert!(said(&zoned, 33, &another).is_none(), "a key made by another zone table is taken for this one's");
    assert!(said(&zoned, 33, &[0]).is_none(), "a file that says nothing of its table is believed");
    assert!(said(&bare, 25, &zoned[24..33]).is_none(), "a layout no writer writes is read");
    assert!(said(&zoned, 33, &[2]).is_none(), "a layout no writer writes is read");
}
