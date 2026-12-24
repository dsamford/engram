#![allow(non_snake_case)]
//! A label-scoped build indexes a body only when its predicate admits the
//! body's record at the build's stamp.
//!
//! The bodies a scoped build is handed come from a membership snapshot that
//! is not exactly the label at the build's stamp. `build_over_where` reads
//! each record at that stamp and indexes it only when the predicate (the
//! caller's label test) admits it, so a keyed catch-up afterwards finds the
//! index holding exactly what its changes say it holds.

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{IndexDef, IndexKey, PropertyId, RangeIndex, Record, Store, StoredValue, get_property};

const PROP: PropertyId = PropertyId(7);
/// Stands for the label: 1 for a member, 0 for not.
const MEMBER: PropertyId = PropertyId(8);

fn group() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn int64(v: i64) -> Vec<u8> {
    let mut out = vec![Tag::INT64.byte()];
    out.extend_from_slice(&v.to_le_bytes());
    out
}

fn put(s: &Store, body: &[u8], value: Vec<u8>, member: bool) -> u64 {
    let mut r = Record::new();
    r.set(PROP, value);
    r.set(MEMBER, int64(i64::from(member)));
    s.put(&group(), body, StoredValue::Plain(r.encode())).expect("row")
}

fn is_member(record: &[u8]) -> bool {
    get_property(record, MEMBER).is_some_and(|v| v == int64(1))
}

fn bodies_of(idx: &RangeIndex) -> Vec<Vec<u8>> {
    idx.live_entries().map(|(_, b)| b.to_vec()).collect()
}

#[test]
fn a_scoped_build_indexes_only_the_bodies_its_predicate_admits() {
    let s = Store::new();
    put(&s, b"a", int64(1), true);
    put(&s, b"b", int64(2), false);
    // Not orderable, and not a member: turned away, so not counted either.
    put(&s, b"c", vec![Tag::BOOL.byte(), 1], false);
    let ts = put(&s, b"d", int64(4), true);
    let all: Vec<Vec<u8>> = [b"a", b"b", b"c", b"d"].iter().map(|b| b.to_vec()).collect();
    let def = || IndexDef::new(1, PROP);

    let scoped = RangeIndex::build_over_where(&s, &group(), def(), ts, all.clone(), &mut |r: &[u8]| is_member(r));
    assert_eq!(bodies_of(&scoped), vec![b"a".to_vec(), b"d".to_vec()], "members only");
    assert_eq!(scoped.unindexable(), 0, "a row turned away is not counted unindexable");
    assert_eq!(
        scoped.range(&IndexKey::Int(2), &IndexKey::Int(3)).bodies,
        Vec::<Vec<u8>>::new()
    );

    // build_over admits every body handed to it, as before.
    let unscoped = RangeIndex::build_over(&s, &group(), def(), ts, all);
    assert_eq!(bodies_of(&unscoped), vec![b"a".to_vec(), b"b".to_vec(), b"d".to_vec()]);
    assert_eq!(unscoped.unindexable(), 1, "the unorderable row is counted");
}

#[test]
fn the_predicate_reads_the_record_at_the_build_stamp() {
    let s = Store::new();
    let t1 = put(&s, b"a", int64(1), false);
    // `a` joins the label after t1: a build at t1 must not index it.
    let t2 = put(&s, b"a", int64(1), true);
    let bodies = vec![b"a".to_vec()];
    let at_t1 = RangeIndex::build_over_where(
        &s,
        &group(),
        IndexDef::new(1, PROP),
        t1,
        bodies.clone(),
        &mut |r: &[u8]| is_member(r),
    );
    assert!(bodies_of(&at_t1).is_empty(), "not a member at t1");
    let at_t2 = RangeIndex::build_over_where(&s, &group(), IndexDef::new(1, PROP), t2, bodies, &mut |r: &[u8]| {
        is_member(r)
    });
    assert_eq!(bodies_of(&at_t2), vec![b"a".to_vec()], "a member at t2");
}
