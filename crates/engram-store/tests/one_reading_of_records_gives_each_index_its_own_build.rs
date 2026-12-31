//! [`RangeRun::read`] gives, from one reading of some records, the entries of an
//! index over each of several properties: those of an index built alone, as they
//! stood at the reading's point, of the records its caller takes, and with what
//! has no key counted. In one run or in several, in any order.

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{IndexDef, PropertyId, RangeIndex, RangeRun, Record, Store, StoredValue, encode_f32_vector, get_property};

const PROPS: [PropertyId; 3] = [PropertyId(9), PropertyId(7), PropertyId(300)];
/// Stands for the labels: 1 for a member, 0 for not.
const MEMBER: PropertyId = PropertyId(2);
const N: u64 = 500;

fn group() -> KeyPrefix {
    KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) }
}

fn int64(v: u64) -> Vec<u8> {
    let mut out = vec![Tag::INT64.byte()];
    out.extend_from_slice(&v.to_le_bytes());
    out
}

fn put(s: &Store, id: u64, value: u64) -> u64 {
    let mut r = Record::new();
    r.set(MEMBER, int64(u64::from(!id.is_multiple_of(5))));
    r.set(PROPS[0], int64(value));
    // No key for every seventh, and no value for every third.
    r.set(PROPS[1], if id.is_multiple_of(7) { encode_f32_vector(&[1.0]) } else { int64(value % 10) });
    if !id.is_multiple_of(3) {
        r.set(PROPS[2], int64(value + 1));
    }
    s.put(&group(), &id.to_be_bytes(), StoredValue::Plain(r.encode())).expect("row")
}

fn is_member(value: Option<&[u8]>) -> bool {
    value == Some(int64(1).as_slice())
}

fn read(s: &Store, ts: u64, ids: impl Iterator<Item = u64>) -> Vec<RangeRun> {
    let ids: Vec<u64> = ids.collect();
    RangeRun::read(s, &group(), &PROPS, ts, &ids, MEMBER, &mut is_member, &mut || true)
}

#[test]
fn one_reading_of_records_gives_each_index_its_own_build() {
    let s = Store::new();
    let mut ts = 0;
    for id in 1..=N {
        ts = put(&s, id, id * 31 % 97);
    }
    // Some in a segment, some in the tail, and some written past the point.
    s.seal();
    for id in (1..=N).step_by(4) {
        ts = put(&s, id, id);
    }
    for id in (1..=N + 9).step_by(6) {
        put(&s, id, 1_000_000);
    }
    // From the last to the first, as well as in order.
    let whole = read(&s, ts, (1..=N + 9).rev());
    let (late, early) = (read(&s, ts, 201..=N + 9), read(&s, ts, 1..=200));
    for (((prop, whole), late), early) in PROPS.iter().zip(whole).zip(late).zip(early) {
        let def = || IndexDef::new(1, *prop);
        let bodies: Vec<Vec<u8>> = (1..=N + 9).map(|id| id.to_be_bytes().to_vec()).collect();
        let alone = RangeIndex::build_over_where(&s, &group(), def(), ts, bodies, &mut |r: &[u8]| {
            is_member(get_property(r, MEMBER).as_deref())
        });
        assert!(alone.len() > 100, "the premise: {prop:?} is held by many");
        assert_eq!(RangeIndex::of_runs(def(), ts, vec![whole]).to_bytes(), alone.to_bytes(), "{prop:?} is another index than the one built alone");
        assert_eq!(RangeIndex::of_runs(def(), ts, vec![late, early]).to_bytes(), alone.to_bytes(), "{prop:?}, of two runs");
    }
    assert_eq!(RangeIndex::of_runs(IndexDef::new(1, PROPS[0]), ts, Vec::new()).len(), 0, "of no run");
}
