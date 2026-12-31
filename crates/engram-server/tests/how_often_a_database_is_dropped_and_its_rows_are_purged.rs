//! A realm drops so many databases in a day, a restart forgets none of them,
//! and what its home's own drop takes is not counted. And on a store that is
//! not encrypted at rest the rows of the dropped ones leave the files with
//! one purge an interval, for all together; on one that is, none is asked.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_authz::AUTHZ_NS;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::databases::{Databases, MOST_DROPS_A_SETTING_ALLOWS, NewDatabase, NotMade};
use engram_store::{NamespaceRegistry, NamespaceRole, Store, SystemWriteCap};

const DAY: u64 = 24 * 60 * 60 * 1000;
const HOUR: u64 = 60 * 60 * 1000;
/// When the test begins, in Unix milliseconds.
const NOW: u64 = 1_700_000_000_000;

fn catalogue() -> (NamespaceRegistry, SystemWriteCap) {
    let mut registry = NamespaceRegistry::new();
    registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = registry.mint_system_write().expect("the one capability");
    (registry, cap)
}

/// A database of namespace 1 of `realm`, the `n`th one made: its number.
fn made(list: &Databases, store: &Store, by: &(NamespaceRegistry, SystemWriteCap), realm: u32, n: u8) -> Namespace {
    let new = NewDatabase {
        realm: Realm(realm),
        home: Namespace(1),
        name: &format!("depot{n}"),
        now_ms: NOW,
    };
    let made = list.make(store, &by.0, &by.1, new, &mut |b| {
        b.fill(n);
        Ok(())
    });
    made.unwrap_or_else(|e| panic!("depot{n}: {e:?}")).number
}

#[test]
fn a_realm_drops_so_many_in_a_day_and_a_restart_forgets_none() {
    let store = Store::new();
    let by = catalogue();
    let list = Databases::default();
    list.set_drops(2, 60);
    let of: Vec<Namespace> = (1..=6).map(|n| made(&list, &store, &by, 7, n)).collect();
    let other = made(&list, &store, &by, 8, 7);
    let drop = |list: &Databases, realm: u32, number: Namespace, at: u64| {
        list.begin_drop(&store, &by.0, &by.1, Realm(realm), number, at)
    };
    // One that goes with its home is not counted, before or after.
    list.begin_drop_unheld(&store, &by.0, &by.1, Realm(7), of[0], NOW).expect("its home's drop");
    drop(&list, 7, of[1], NOW).expect("the first");
    drop(&list, 7, of[2], NOW + HOUR).expect("the second");
    list.begin_drop_unheld(&store, &by.0, &by.1, Realm(7), of[3], NOW + HOUR).expect("its home's drop");

    let again = Databases::default();
    again.set_drops(2, 60);
    again.read(&store, None).expect("read");
    for (list, when) in [(&list, "before a restart"), (&again, "after a restart")] {
        match drop(list, 7, of[4], NOW + 2 * HOUR) {
            Err(NotMade::DropsHeld { most: 2, next_ms }) => {
                assert_eq!(next_ms, Some(NOW + DAY), "when the next is possible ({when})");
            }
            other => panic!("a realm dropped more databases than it may in a day, {when}: {other:?}"),
        }
        assert!(list.find(Realm(7), Namespace(1), "depot5").is_some(), "a refused drop took the database ({when})");
        assert!(list.may_drop(Realm(8), NOW).is_ok(), "one realm's drops hold another's ({when})");
    }
    drop(&again, 8, other, NOW + 2 * HOUR).expect("another realm's");
    // A day after the first there is room for one, and for no more.
    drop(&again, 7, of[4], NOW + DAY).expect("a day after the first");
    let held = drop(&again, 7, of[5], NOW + DAY);
    assert!(matches!(held, Err(NotMade::DropsHeld { most: 2, .. })), "a realm dropped more databases than it may in a day: {held:?}");
}

/// `[limits] database_drops_per_day` and `dropped_databases_purge_minutes`:
/// what they are unless set, what they may be, and that a configuration that
/// sets neither reads as it did.
#[test]
fn both_are_settings() {
    let read = |limits: &str| SecurityConfig::parse(&format!("[auth]\nmode = \"off\"\n{limits}"));
    let default = read("").expect("parses");
    assert_eq!((default.limits.database_drops_per_day, default.limits.dropped_databases_purge_minutes), (100, 60));
    let said = default.render();
    assert!(!said.contains("database_drops_per_day") && !said.contains("dropped_databases_purge_minutes"), "{said}");
    let set = read("[limits]\ndatabase_drops_per_day = 0\ndropped_databases_purge_minutes = 5\n").expect("parses");
    assert_eq!((set.limits.database_drops_per_day, set.limits.dropped_databases_purge_minutes), (0, 5));
    let said = set.render();
    for line in ["limits.database_drops_per_day=0\n", "limits.dropped_databases_purge_minutes=5\n"] {
        assert!(said.contains(line), "{said}");
    }
    let more = format!("database_drops_per_day = {}", MOST_DROPS_A_SETTING_ALLOWS + 1);
    for refused in [more.as_str(), "dropped_databases_purge_minutes = 0"] {
        let said = read(&format!("[limits]\n{refused}\n")).err().map(|e| format!("{e:?}"));
        let key = refused.split(' ').next().unwrap_or_default();
        assert!(said.as_ref().is_some_and(|e| e.contains(key)), "{refused} was taken, or refused for another reason: {said:?}");
    }
    let most = read(&format!("[limits]\ndatabase_drops_per_day = {MOST_DROPS_A_SETTING_ALLOWS}\ndropped_databases_purge_minutes = 1\n"));
    assert!(most.is_ok(), "the control: the furthest each may go is taken: {most:?}");

    // With none, a realm drops none itself, and no moment is named.
    let (store, by, list) = (Store::new(), catalogue(), Databases::default());
    list.set_drops(0, 60);
    let kept = made(&list, &store, &by, 7, 1);
    let told = list.begin_drop(&store, &by.0, &by.1, Realm(7), kept, NOW);
    assert!(matches!(told, Err(NotMade::DropsHeld { most: 0, next_ms: None })), "{told:?}");
}

fn sealed_store() -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    ring.provision(Realm(7), NOW).expect("the realm's key");
    Store::with_at_rest(engram_store::AtRest::new(ring, Arc::new(|| NOW)))
}

#[test]
fn drops_between_two_purges_wait_for_the_next() {
    for (store, seals) in [(Store::new(), false), (sealed_store(), true)] {
        let list = Databases::default();
        // The rows of a database of its own, as its drop leaves them.
        let drop = |number: u32, at: u64| {
            Graph::new(store.clone(), Realm(7), Namespace(number))
                .create_node(&["Crate".to_string()], &BTreeMap::new())
                .expect("a node");
            let _ = engram_graph::database_info::complete_database_drop(&store, None, Realm(7), Namespace(number));
            list.await_purge(&store, Realm(7), Namespace(number), at);
            store.take_history_purge()
        };
        assert_eq!(drop(11, NOW), !seals, "the first asks at once where the rows can be read, and never where they are sealed");
        for (number, at) in [(12, NOW + 1), (13, NOW + HOUR - 1)] {
            assert!(!drop(number, at), "a drop asked for a purge of its own within the interval");
        }
        assert!(!list.purge_if_due(&store, NOW + HOUR - 1));
        assert_eq!(list.purge_if_due(&store, NOW + HOUR), !seals, "the drops between two purges wait for ever");
        assert_eq!(store.take_history_purge(), !seals);
        assert!(!list.purge_if_due(&store, NOW + 9 * HOUR), "a purge is asked with nothing dropped");
        // Whichever took them, no row is left.
        store.seal();
        store.compact();
        for number in [11, 12, 13] {
            assert!(!store.may_hold_namespace(Realm(7), Namespace(number)), "a dropped database's rows are held");
        }
    }
}
