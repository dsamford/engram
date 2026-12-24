//! A paged compaction that emits no derived bases is reserved and measured
//! as its merge grows (ledger L-2130). With nothing published to emit for, as
//! during a reload, or with the emission declined, the merge was reserved at
//! a flat 64 MiB and never measured: the resident segments it dissolves and
//! the chunk it merges, which the store reports as they grow, were named
//! under no building on the memory line, though the book said both were.

#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The flat reservation a merge began with: past it, the merge's own bytes.
const FLAT: u64 = 64 << 20;

/// A COMPACTION THAT EMITS NOTHING NAMES ITS MERGE AS IT GROWS. Two resident
/// segments of about 40 MB each, dissolved by the merge and merged as one
/// chunk, hold past the flat 64 MiB: at the merge's end the builds in flight
/// have reserved at least what it held, and measured it.
#[test]
fn a_compaction_emitting_nothing_names_its_merge_as_it_grows() {
    let dir = std::env::temp_dir().join(format!("engram-merge-alone-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let cache = store.into_paged(&dir, 1 << 20).expect("into_paged");
    let pad = "p".repeat(100 << 10);
    for round in 0..2i64 {
        for i in 0..400i64 {
            let mut props = BTreeMap::new();
            props.insert("n".to_string(), Value::Int(round * 1000 + i));
            props.insert("pad".to_string(), Value::Str(pad.clone()));
            g.create_node(&["R".to_string()], &props).expect("write");
        }
        // Sealed and left resident: the merge dissolves it.
        store.seal();
    }
    assert!(store.segment_count() >= 2, "the fixture: two segments for the merge");
    let seen: Arc<Mutex<Option<engram_graph::BuildsInFlight>>> = Arc::default();
    let at_merge = Arc::clone(&seen);
    store.set_phase_hook(Some(Arc::new(move |phase| {
        if phase == "compaction merged" {
            *at_merge.lock().expect("lock") = Some(engram_graph::builds_in_flight());
        }
    })));
    engram_graph::compact_paged_emitting(&[], &store, &dir, &cache).expect("compact");
    store.set_phase_hook(None);
    let at = seen.lock().expect("lock").expect("the merge reached its end");
    assert!(
        at.measured > FLAT,
        "the merge of about 80 MB of resident rows was measured at {} bytes: nothing named what it held",
        at.measured
    );
    assert!(
        at.bytes >= at.measured,
        "the merge was reserved at {} bytes, below the {} it measured it held",
        at.bytes,
        at.measured
    );
    assert_eq!(store.segment_count(), 1, "the compaction merged its segments");
    let _ = std::fs::remove_dir_all(&dir);
}
