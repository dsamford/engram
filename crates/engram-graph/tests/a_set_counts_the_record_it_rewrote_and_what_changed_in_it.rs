//! A property SET counts the bytes of the record it rewrote and of the
//! properties that changed in it, by the record's size
//! (`engram_graph::counters::SET_REWRITTEN_BYTES`, `SET_CHANGED_BYTES`).
//!
//! A SET rewrites its entity's whole record. Where the record is wide and
//! the change small, the two sums differ by what storing a wide value apart
//! from its record would save: the case for that, or against it, read on a
//! live server. A SET that leaves its entity as it was writes nothing and
//! counts nothing (ledger L-2397).
//!
//! The sums are process-wide. This file holds one test, so no other test's
//! writes move them while it reads them.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::Value;
use engram_graph::Graph;
use engram_graph::counters::{SET_BANDS, SET_CHANGED_BYTES, SET_REWRITTEN_BYTES};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The sums now: `[rewritten, changed]` of each band.
fn sums() -> [[u64; 2]; 3] {
    std::array::from_fn(|b| [SET_REWRITTEN_BYTES[b].load(Relaxed), SET_CHANGED_BYTES[b].load(Relaxed)])
}

/// What `f` added to the sums.
fn added(f: impl FnOnce()) -> [[u64; 2]; 3] {
    let before = sums();
    f();
    let after = sums();
    std::array::from_fn(|b| [after[b][0] - before[b][0], after[b][1] - before[b][1]])
}

fn str_of(n: usize) -> Value {
    Value::Str("r".repeat(n))
}

#[test]
fn a_set_counts_the_record_it_rewrote_and_what_changed_in_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let wide_len = 2 << 20;
    let mid_len = 64 << 10;
    let props = |extra: Option<(&str, Value)>| {
        let mut m = BTreeMap::from([("v".to_string(), Value::Int(5)), ("w".to_string(), Value::Str("w".into()))]);
        if let Some((k, v)) = extra {
            m.insert(k.to_string(), v);
        }
        m
    };
    let small = g.create_node(&["E".to_string()], &props(None)).expect("a small node");
    let mid = g.create_node(&["E".to_string()], &props(Some(("raw", str_of(mid_len))))).expect("a node of 64 KiB");
    let wide = g.create_node(&["E".to_string()], &props(Some(("raw", str_of(wide_len))))).expect("a node of 2 MiB");
    assert_eq!(SET_BANDS, [16 << 10, 1 << 20]);

    // A small property set on each: the whole record is rewritten, in its
    // own band; what changed is one small value, the same in each.
    let mut changed_small = None;
    for (id, band, at_least) in [(small, 0, 1), (mid, 1, mid_len), (wide, 2, wide_len)] {
        let got = added(|| g.set_prop(true, id, "v", &Value::Int(6)).expect("set"));
        for (b, [rewritten, changed]) in got.iter().enumerate() {
            if b != band {
                assert_eq!([*rewritten, *changed], [0, 0], "band {b} moved for a record in band {band}");
            }
        }
        let [rewritten, changed] = got[band];
        assert!(rewritten as usize >= at_least, "band {band}: rewrote {rewritten} bytes of a record of at least {at_least}");
        assert!(changed > 0 && changed < 16, "band {band}: an integer's change counted {changed} bytes");
        assert_eq!(*changed_small.get_or_insert(changed), changed, "the same change counts the same in every band");
        assert!(rewritten < (at_least + 1024) as u64, "band {band}: rewrote {rewritten} bytes");
    }

    // The same value again: nothing written, nothing counted (ledger L-2397).
    assert_eq!(added(|| g.set_prop(true, wide, "v", &Value::Int(6)).expect("set")), [[0, 0]; 3]);

    // A removal counts what the record held of it.
    let got = added(|| g.set_prop(true, wide, "w", &Value::Null).expect("remove"));
    assert!(got[2][1] > 0 && got[2][1] < 16, "a removal counts the value it removed: {got:?}");
    assert!(got[2][0] as usize >= wide_len);

    // A change of the wide value itself: what changed is most of the record.
    let got = added(|| g.set_prop(true, wide, "raw", &str_of(wide_len + 1)).expect("set"));
    assert!(got[2][1] as usize > wide_len && got[2][1] <= got[2][0], "{got:?}");

    // Several properties as one write: one record rewritten, the changes
    // summed; one of them the value already held, which counts nothing.
    let items = [("v", Value::Int(7)), ("w", Value::Str("x".into())), ("raw", str_of(mid_len))];
    let got = added(|| g.set_props(true, mid, &items).expect("set several"));
    assert!(got[1][0] as usize >= mid_len && got[1][0] < (mid_len + 1024) as u64, "{got:?}");
    assert!(got[1][1] > 0 && got[1][1] < 32, "the two small changes, and not the value held: {got:?}");
    assert_eq!([got[0], got[2]], [[0, 0]; 2]);

    // A relationship's property counts as a node's does.
    let r = g.create_rel(small, "R", mid, &BTreeMap::from([("n".to_string(), Value::Int(1))])).expect("a rel");
    let got = added(|| g.set_prop(false, r, "n", &Value::Int(2)).expect("set"));
    assert!(got[0][0] > 0 && got[0][1] > 0 && got[0][1] <= got[0][0], "{got:?}");
    assert_eq!([got[1], got[2]], [[0, 0]; 2]);
}
