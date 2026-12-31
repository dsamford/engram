//! A term index carried on over many documents that are gone walks its table of documents once for them all, not once for
//! each: with millions of documents and thousands gone the product of the two is minutes. And it stands as a fresh build
//! does, documents that joined among the others included.

use std::collections::BTreeMap;

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::term::{DocChange, TermIndex, document_at};
use engram_store::{PropertyId, Record, Store, StoredValue};

const TEXT: PropertyId = PropertyId(7);
const WALKED: &str = "store.term index documents walked for those gone";

fn group() -> KeyPrefix {
    KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) }
}

fn body(i: u64) -> Vec<u8> {
    i.to_be_bytes().to_vec()
}

fn put(s: &Store, i: u64, text: &str) {
    let mut value = vec![Tag::STRING.byte()];
    value.extend_from_slice(&(text.len() as u32).to_le_bytes());
    value.extend_from_slice(text.as_bytes());
    let mut record = Record::new();
    record.set(TEXT, value);
    s.put(&group(), &body(i), StoredValue::Plain(record.encode())).expect("written");
}

fn built(s: &Store, bodies: impl Iterator<Item = u64>) -> TermIndex {
    TermIndex::build_over(s, &group(), vec![TEXT], s.now_ts(), bodies.map(body))
}

#[test]
fn many_documents_gone_are_one_walk() {
    let s = Store::new();
    // The even ones stand; odd ones join, between them and behind them.
    (0..600).step_by(2).for_each(|i| put(&s, i, if i % 3 == 0 { "green lantern" } else { "lantern" }));
    let idx = built(&s, (0..600).step_by(2));
    let gone: Vec<u64> = (0..600).step_by(4).collect();
    let joined = [1u64, 299, 601];
    joined.into_iter().for_each(|i| put(&s, i, "a lantern, green"));
    let at = s.now_ts();
    let mut changes: BTreeMap<Vec<u8>, DocChange> =
        gone.iter().map(|i| (body(*i), DocChange { gone: true, ..DocChange::default() })).collect();
    for i in joined {
        changes.insert(body(i), document_at(&s, &group(), &[TEXT], idx.analyzer(), &body(i), at));
    }
    let (carried, trace) = engram_observe::with_trace(|| idx.with_changes(&changes, at).expect("carried"));
    assert_eq!(trace.counters().get(WALKED).copied(), Some(1), "the documents were walked once for each that is gone");

    let stand = (0..602).filter(|i| if i % 2 == 0 { *i < 600 && i % 4 != 0 } else { joined.contains(i) });
    let fresh = built(&s, stand);
    assert_eq!(carried.doc_count(), fresh.doc_count());
    for q in ["green", "lantern", "green lantern"] {
        assert_eq!(carried.query(q), fresh.query(q), "`{q}` is answered otherwise than by a fresh build");
    }
}
