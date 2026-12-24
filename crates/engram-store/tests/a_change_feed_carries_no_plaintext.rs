//! The change feed of a store sealed at rest carries no plaintext (the
//! security plan's NEW-11): what `log_tail` and `log_range_of` hand out — to
//! a replica, to the change feed's reader — is each entry as the log holds
//! it: a plaintext `(realm, namespace)` routing header, and the value as its
//! tenant's envelope, whose header names the key generation it was sealed
//! under — with the routing header, the key id. Nothing on that path opens
//! a value; a consumer opens one through the running statement's key view
//! (`Store::log_entry_opened`), and `cargo xtask hygiene` holds every
//! consumer to that.

use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, Store, StoredValue};

fn prefix(realm: u32, ns: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(ns),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_change_feed_carries_no_plaintext() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5u8; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1_000)));
    let planted: Vec<(u32, u32, Vec<u8>)> = [(1, 1), (1, 2), (2, 1)]
        .iter()
        .map(|&(r, n)| (r, n, format!("feed-marker-{r}-{n}-k3q9").into_bytes()))
        .collect();
    for (r, n, v) in &planted {
        store
            .put(&prefix(*r, *n), b"row", StoredValue::Plain(v.clone()))
            .expect("a write");
    }
    let feed = store.log_tail(0);
    let mut values = 0;
    for e in &feed {
        assert!(!planted.iter().any(|(_, _, v)| contains(&e.payload, v)), "the feed carries a value in the clear: {e:?}");
        let Some((_, Some(envelope))) = Store::log_entry_parts(e) else {
            continue;
        };
        values += 1;
        // The routing header is plaintext, and names the tenant.
        assert!(planted.iter().any(|(r, n, _)| e.header.realm == Realm(*r) && e.header.namespace == Namespace(*n)));
        // The envelope names its key generation: with the header, the key id.
        assert!(
            engram_crypto::envelope_key_epoch(envelope).is_some(),
            "a value on the feed is not an envelope that names its key"
        );
    }
    assert_eq!(values, planted.len(), "every write is on the feed");
    // One tenant's range of the feed is the same: its own entries, sealed.
    for (r, n, v) in &planted {
        let mine = store.log_range_of(&prefix(*r, *n), 0, u64::MAX, usize::MAX, false);
        assert!(!mine.is_empty());
        assert!(mine.iter().all(|e| e.header.realm == Realm(*r) && e.header.namespace == Namespace(*n)));
        assert!(mine.iter().all(|e| !contains(&e.payload, v)));
        // And the one way a value comes off it: opened through the key view.
        let opened: Vec<Vec<u8>> = mine
            .iter()
            .filter_map(|e| store.log_entry_opened(e).expect("opens").and_then(|(_, v)| v))
            .collect();
        assert_eq!(opened, vec![v.clone()]);
    }
}
