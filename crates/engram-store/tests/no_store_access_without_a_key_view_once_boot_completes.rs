//! A store access with no key view, before and after its server's boot
//! completes (remediation plan NEW-1's follow-up).
//!
//! Every statement runs under a key view, and so does every maintenance pass
//! that knows to install one. A thread that does not — a server thread
//! written without one — used to be served every tenant's rows: a thread with
//! no view was read as one running no statement, so held to no coordinate.
//! That stays true while a store is being opened, replayed, loaded or
//! inspected by a tool. Once its server's boot completes it asks the store to
//! require a view ([`Store::require_key_views`]), and from then on an access
//! with none fails closed, by name, rather than reading any realm's rows.

use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, AtRestError, KeyView, MaintenanceView, Store, StoreError, StoredValue, with_key_view};

const OURS: (Realm, Namespace) = (Realm(7), Namespace(1));

fn prefix() -> KeyPrefix {
    KeyPrefix {
        realm: OURS.0,
        namespace: OURS.1,
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn sealed_store() -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5u8; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    Store::with_at_rest(AtRest::new(ring, Arc::new(|| 1_000)))
}

/// A store holding one row, `a`, with a sidecar of its graph sealed beside
/// it when the store seals at rest.
fn holding_a_row(store: &Store) -> Option<Vec<u8>> {
    store
        .put(&prefix(), b"a", StoredValue::Plain(b"alpha".to_vec()))
        .expect("a row written before the boot completes");
    store.at_rest().map(|ar| {
        ar.seal_sidecar(OURS.0, OURS.1, b"sidecar", b"what the graph keeps")
            .expect("a sidecar sealed before the boot completes")
    })
}

/// What a panic said.
fn said(p: Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default()
}

/// `f`, which must be refused by a panic naming the refusal.
fn refused_by_panic(what: &str, f: impl FnOnce()) {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(()) => panic!("{what} with no key view after the boot was served"),
        Err(p) => {
            let msg = said(p);
            assert!(
                msg.contains("no key view"),
                "{what} was refused, but not by name: {msg:?}"
            );
        }
    }
}

#[test]
fn before_boot_completes_a_store_access_with_no_key_view_is_served() {
    for store in [Store::new(), sealed_store()] {
        let sidecar = holding_a_row(&store);
        assert!(!store.key_views_required(), "nothing requires a view until the boot says so");
        assert_eq!(store.get(&prefix(), b"a").as_deref(), Some(&b"alpha"[..]), "a get");
        assert_eq!(store.scan(&prefix()).len(), 1, "a scan");
        let mut t = store.begin();
        assert!(t.get(&prefix(), b"a").is_some(), "a transaction's get");
        t.put(&prefix(), b"b", StoredValue::Plain(b"beta".to_vec())).expect("a transaction's put");
        t.commit().expect("its commit");
        store.delete(&prefix(), b"b");
        assert!(store.get(&prefix(), b"b").is_none(), "a delete");
        if let (Some(ar), Some(sealed)) = (store.at_rest(), sidecar) {
            assert!(ar.name_hasher(OURS.0, OURS.1).is_ok(), "a graph's name key");
            assert_eq!(
                ar.open_sidecar(OURS.0, OURS.1, b"sidecar", &sealed).expect("a sidecar opens"),
                Some(b"what the graph keeps".to_vec())
            );
        }
    }
}

#[test]
fn after_boot_a_store_access_with_no_key_view_is_refused() {
    for store in [Store::new(), sealed_store()] {
        let sidecar = holding_a_row(&store);
        // What the change feed reads, taken before the boot completes.
        let logged = store.log_range_of(&prefix(), 0, u64::MAX, usize::MAX, false);
        assert!(!logged.is_empty(), "the row's write is in the log");
        store.require_key_views();
        assert!(store.key_views_required());

        let (_, trace) = engram_observe::with_trace(|| {
            assert_eq!(
                store.put(&prefix(), b"b", StoredValue::Plain(b"beta".to_vec())),
                Err(StoreError::NoKeyView { write: true }),
                "a put with no key view after the boot"
            );
        });
        assert_eq!(
            trace.counters().get("store.accesses refused with no key view").copied(),
            Some(1),
            "the refusal is counted: {:?}",
            trace.counters()
        );
        refused_by_panic("a get", || {
            let _ = store.get(&prefix(), b"a");
        });
        refused_by_panic("a scan", || {
            let _ = store.scan(&prefix());
        });
        refused_by_panic("a delete", || {
            store.delete(&prefix(), b"a");
        });
        refused_by_panic("a transaction's get", || {
            let _ = store.begin().get(&prefix(), b"a");
        });
        let mut t = store.begin();
        assert_eq!(
            t.put(&prefix(), b"b", StoredValue::Plain(b"beta".to_vec())),
            Err(StoreError::NoKeyView { write: true }),
            "a transaction's put"
        );
        // The log, which holds every tenant's writes: read whole, read by
        // range, read for one tenant, and an entry of it opened.
        refused_by_panic("a read of the log's tail", || {
            let _ = store.log_tail(0);
        });
        refused_by_panic("a read of a range of the log", || {
            let _ = store.log_range(0, u64::MAX);
        });
        refused_by_panic("a read of one tenant's range of the log", || {
            let _ = store.log_range_of(&prefix(), 0, u64::MAX, usize::MAX, false);
        });
        // What an index of a tenant's log by key reads, and sizes itself by
        // (ledger L-1923): its keys alone, and the count of its entries.
        refused_by_panic("a read of one tenant's keys in the log", || {
            let _ = store.log_keys_of(&prefix(), 0, u64::MAX, usize::MAX);
        });
        refused_by_panic("a count of one tenant's entries of the log", || {
            let _ = store.log_count_of(&prefix(), 0, u64::MAX);
        });
        for e in &logged {
            assert!(
                matches!(store.log_entry_opened(e), Err(StoreError::NoKeyView { write: false })),
                "a logged write was opened for work with no view"
            );
        }
        if let (Some(ar), Some(sealed)) = (store.at_rest(), sidecar.as_ref()) {
            assert!(
                matches!(ar.name_hasher(OURS.0, OURS.1), Err(AtRestError::NoKeyView)),
                "a graph's name key is not handed to work with no view"
            );
            assert!(
                matches!(ar.structure_mac(OURS.0, OURS.1), Err(AtRestError::NoKeyView)),
                "a graph's structure key is not handed to work with no view"
            );
            assert_eq!(
                ar.open_sidecar(OURS.0, OURS.1, b"sidecar", sealed),
                Err(AtRestError::NoKeyView),
                "a sidecar is not opened for work with no view"
            );
            assert_eq!(
                ar.seal_sidecar(OURS.0, OURS.1, b"x", b"y"),
                Err(AtRestError::NoKeyView),
                "a sidecar is not sealed for work with no view"
            );
        }

        // The same work under a view is served as it was: the statement's,
        // and the graph's maintenance view.
        for view in [KeyView::statement(OURS, &[]), MaintenanceView::graph(OURS.0, OURS.1)] {
            with_key_view(Arc::clone(&view), || {
                assert_eq!(store.get(&prefix(), b"a").as_deref(), Some(&b"alpha"[..]));
                assert_eq!(store.scan(&prefix()).len(), 1);
                store
                    .put(&prefix(), b"c", StoredValue::Plain(b"gamma".to_vec()))
                    .expect("a put under a view");
                store.delete(&prefix(), b"c");
                let mine = store.log_range_of(&prefix(), 0, u64::MAX, usize::MAX, false);
                assert!(mine.len() > logged.len(), "the graph's own log entries, the ones just written among them");
                for e in &mine {
                    assert!(store.log_entry_opened(e).is_ok(), "a logged write of the view's own graph");
                }
                if let (Some(ar), Some(sealed)) = (store.at_rest(), sidecar.as_ref()) {
                    assert!(ar.name_hasher(OURS.0, OURS.1).is_ok());
                    assert!(ar.structure_mac(OURS.0, OURS.1).is_ok());
                    assert!(ar.open_sidecar(OURS.0, OURS.1, b"sidecar", sealed).is_ok());
                    assert!(ar.seal_sidecar(OURS.0, OURS.1, b"x", b"y").is_ok(), "a sidecar sealed under a view");
                }
            });
            assert_eq!(view.refusal(), None, "nothing under the view was refused");
        }
    }
}

/// A change feed reads its graph's entries of the log, which holds every
/// tenant's writes, through the statement's key view as any read is: one
/// tenant's range, read under a view that does not name it, is refused —
/// latched, the statement failing with it — and so is an entry of it
/// opened, whether its value is sealed at rest or in the clear.
#[test]
fn a_log_range_read_outside_the_key_view_is_refused() {
    const THEIRS: (Realm, Namespace) = (Realm(8), Namespace(1));
    let outside = Some(StoreError::OutsideView {
        realm: OURS.0,
        namespace: OURS.1,
        write: false,
    });
    for store in [Store::new(), sealed_store()] {
        holding_a_row(&store);
        store.delete(&prefix(), b"a");
        let logged = store.log_range_of(&prefix(), 0, u64::MAX, usize::MAX, false);
        assert_eq!(logged.len(), 2, "the row's write and a delete are in the log");

        let view = KeyView::statement(THEIRS, &[]);
        with_key_view(Arc::clone(&view), || {
            assert!(
                store.log_range_of(&prefix(), 0, u64::MAX, usize::MAX, false).is_empty(),
                "another tenant's log entries were read under a view that does not name it"
            );
        });
        assert_eq!(view.refusal(), outside, "the read is refused, and the statement fails with it");

        for e in &logged {
            let view = KeyView::statement(THEIRS, &[]);
            with_key_view(Arc::clone(&view), || {
                assert!(
                    matches!(store.log_entry_opened(e), Err(StoreError::OutsideView { .. })),
                    "another tenant's logged {:?} was opened under a view that does not name it",
                    e.header.op
                );
            });
            assert_eq!(view.refusal(), outside, "{:?}", e.header.op);
        }
    }
}

/// The log read whole or by position — `Store::log_tail`, `Store::log_range`
/// — is every tenant's writes in order, and under a view of one statement's
/// coordinates it is held to them as a range of one tenant's is: an entry of
/// a coordinate the view does not name is refused, latched, and nothing of
/// the read is handed out. On a store that does not seal at rest those
/// entries carry their values in the clear. A change feed reads its own
/// graph's position this way, and is served; a pass over every realm — a
/// replica's batch, a replay — reads the whole log.
#[test]
fn a_log_tail_or_range_read_under_a_view_hands_out_no_other_tenants_entry() {
    const THEIRS: (Realm, Namespace) = (Realm(8), Namespace(1));
    let outside = Some(StoreError::OutsideView {
        realm: OURS.0,
        namespace: OURS.1,
        write: false,
    });
    for store in [Store::new(), sealed_store()] {
        holding_a_row(&store);
        let ours = store.log_range_of(&prefix(), 0, u64::MAX, usize::MAX, false);
        let seq = ours.first().expect("the row's write is in the log").seq;
        let end = store.log_len();

        for (what, read) in [
            ("the log's tail", Box::new(|s: &Store| s.log_tail(0)) as Box<dyn Fn(&Store) -> Vec<engram_log::Entry>>),
            ("a range of the log", Box::new(move |s: &Store| s.log_range(0, end))),
            ("the row's own position", Box::new(move |s: &Store| s.log_range(seq, seq + 1))),
        ] {
            let view = KeyView::statement(THEIRS, &[]);
            let read = with_key_view(Arc::clone(&view), || read(&store));
            assert!(
                read.iter().all(|e| (e.header.realm, e.header.namespace) != OURS),
                "{what}, read under another tenant's view, handed out this tenant's entries"
            );
            assert_eq!(view.refusal(), outside, "{what}: the read is not refused, and its statement would not fail");
        }

        // Under its own graph's view, its own position is served, as a
        // change feed reads it.
        let view = KeyView::statement(OURS, &[]);
        let read = with_key_view(Arc::clone(&view), || store.log_range(seq, seq + 1));
        assert_eq!(read.len(), 1, "a change feed's read of its own graph's position");
        assert_eq!(view.refusal(), None);
    }
}
