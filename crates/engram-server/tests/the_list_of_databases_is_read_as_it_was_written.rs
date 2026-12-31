//! The list of a namespace's databases: what a start reads of it is what was
//! written, a name is found in its own namespace alone, a number is given
//! once and never over something, and a row that cannot be served closes its
//! database and stops no start.

use std::collections::BTreeSet;
use std::sync::Arc;

use engram_authz::{AUTHZ_NS, CATALOGUE_KINDS, PolicySnapshot};
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_graph::Graph;
use engram_key::{Kind, Namespace, Partition, Realm};
use engram_server::Served;
use engram_server::admin::{AdminOptions, Administration};
use engram_server::databases::{Database, Databases, FIRST_NUMBER, NewDatabase, NotMade, PAST_NUMBERS, State, name_of};
use engram_store::{
    NamespaceRegistry, NamespaceRole, Store, StoredValue, SystemWrite, SystemWriteCap, system_commit,
};

/// An in-memory store that seals at rest, as an encrypted directory does.
fn sealed_store() -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    Store::with_at_rest(engram_store::AtRest::new(ring, Arc::new(|| 1_000)))
}

/// A registry serving the catalogue, and its one capability.
fn catalogue() -> (NamespaceRegistry, SystemWriteCap) {
    let mut registry = NamespaceRegistry::new();
    registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = registry.mint_system_write().expect("the one capability");
    (registry, cap)
}

/// `name`, made in namespace `home` of `realm`, its number the first of
/// `numbers` (counted from the first there is) that is free.
fn make(
    list: &Databases,
    store: &Store,
    registry: &NamespaceRegistry,
    cap: &SystemWriteCap,
    (realm, home, name): (u32, u32, &str),
    numbers: &[u32],
) -> Result<Arc<Database>, NotMade> {
    let mut numbers = numbers.iter().copied().cycle();
    let new = NewDatabase {
        realm: Realm(realm),
        home: Namespace(home),
        name,
        now_ms: 1_234,
    };
    list.make(store, registry, cap, new, &mut |b| {
        if b.len() == 4 {
            b.copy_from_slice(&numbers.next().expect("a number").to_be_bytes());
        } else {
            b.fill(9);
        }
        Ok(())
    })
}

/// What a start reads of `store`.
fn read_again(store: &Store, registry: Option<&NamespaceRegistry>) -> (Databases, Vec<String>) {
    let list = Databases::default();
    let said = list.read(store, registry).unwrap_or_else(|e| panic!("one row stopped the start: {e}"));
    (list, said)
}

/// Rows as they lie in the store: each a key's body and a value.
fn plant(store: &Store, registry: &NamespaceRegistry, cap: &SystemWriteCap, rows: &[(Vec<u8>, Vec<u8>)]) {
    let writes = rows
        .iter()
        .map(|(body, value)| SystemWrite::Put {
            kind: Kind::DATABASE,
            partition: Partition(0),
            body: body.clone(),
            value: StoredValue::Plain(value.clone()),
        })
        .collect();
    system_commit(store, registry, cap, AUTHZ_NS, writes).expect("planted");
}

/// The key of the row of the database under `number` of the namespace `home`
/// of `realm`.
fn key(realm: u32, home: u32, number: u32) -> Vec<u8> {
    [&[1u8][..], &realm.to_be_bytes(), &home.to_be_bytes(), &number.to_be_bytes()].concat()
}

/// A row's value, byte by byte: its form, its identity, its state, whether it
/// is read only, when it was made, its name.
fn value(form: u8, state: u8, name: &str) -> Vec<u8> {
    [&[form][..], &[9u8; 16], &[state, 0], &1_234u64.to_be_bytes(), name.as_bytes()].concat()
}

#[test]
fn a_name_is_found_in_its_own_namespace_and_nowhere_else() {
    for (store, how) in [(Store::new(), "in the clear"), (sealed_store(), "sealed")] {
        let (registry, cap) = catalogue();
        let list = Databases::default();
        let made = make(&list, &store, &registry, &cap, (7, 1, "Harbor"), &[5]).expect("made");
        assert_eq!(made.number, Namespace(FIRST_NUMBER + 5));
        assert!(
            matches!(make(&list, &store, &registry, &cap, (7, 1, "harbor"), &[6]), Err(NotMade::Exists)),
            "a namespace has two databases of one name ({how})"
        );
        // The same name in the next namespace, and in the next realm under
        // the same number, are databases of their own.
        make(&list, &store, &registry, &cap, (7, 2, "harbor"), &[6]).expect("made in the next namespace");
        make(&list, &store, &registry, &cap, (8, 1, "quarry"), &[5]).expect("made in the next realm");

        let (after, said) = read_again(&store, Some(&registry));
        assert_eq!(said, Vec::<String>::new(), "{how}");
        for list in [&list, &after] {
            let found = |realm, home, name| list.find(Realm(realm), Namespace(home), name).map(|d| d.number.0 - FIRST_NUMBER);
            assert_eq!(found(7, 1, "HARBOR"), Some(5), "{how}");
            assert_eq!(found(7, 2, "harbor"), Some(6), "a name was found from another namespace ({how})");
            assert_eq!(found(8, 1, "harbor"), None, "a name was found from another namespace ({how})");
            assert_eq!(found(7, 1, "quarry"), None, "a name was found from another namespace ({how})");
            assert_eq!(found(7, 1, "neo4j"), None, "the home is not in the list ({how})");
            let names: Vec<String> = list.of(Realm(7), Namespace(1)).iter().map(|d| d.name.clone()).collect();
            assert_eq!(names, ["harbor"], "a namespace lists another's database ({how})");
            assert!(list.hides(Realm(7), Namespace(FIRST_NUMBER + 5)), "{how}");
            assert!(!list.hides(Realm(9), Namespace(FIRST_NUMBER + 5)), "a number is hidden in a realm it is not of ({how})");
        }
        assert_eq!(after.find(Realm(7), Namespace(1), "harbor"), Some(made), "read otherwise than it was written ({how})");
    }
}

#[test]
fn the_row_is_the_one_that_is_written_down() {
    let store = Store::new();
    let (registry, cap) = catalogue();
    plant(&store, &registry, &cap, &[(key(7, 1, FIRST_NUMBER + 5), value(1, 2, "harbor"))]);
    let (list, _) = read_again(&store, None);
    let d = list.find(Realm(7), Namespace(1), "harbor").expect("a row written byte by byte is read");
    assert_eq!((d.id, d.state, d.read_only, d.created_ms), ([9; 16], State::Stopped, false, 1_234));
}

#[test]
fn a_number_is_never_given_over_something() {
    let store = sealed_store();
    let (mut registry, cap) = catalogue();
    registry.declare(Namespace(FIRST_NUMBER + 1), NamespaceRole::TenantOverlay(Realm(7))).expect("declare");
    // Rows under a number with no key of its own recorded: in the clear, as
    // an embedding that opens any number may have left them.
    let clear = Store::new();
    Graph::new(clear.clone(), Realm(7), Namespace(FIRST_NUMBER + 2))
        .create_node(&["Lodger".to_string()], &std::collections::BTreeMap::new())
        .expect("a node");
    let list = Databases::default();
    let over_rows = make(&list, &clear, &registry, &cap, (7, 1, "harbor"), &[1, 2, 3]).expect("made");
    assert_ne!(over_rows.number.0, FIRST_NUMBER + 1, "a database was given a declared namespace's number");
    assert_ne!(over_rows.number.0, FIRST_NUMBER + 2, "a database was given a number that holds rows");
    assert_eq!(over_rows.number.0, FIRST_NUMBER + 3);

    // A number dropped, which holds no row and no live key, and one in the
    // list.
    let ring = Arc::clone(store.at_rest().expect("sealed").ring());
    ring.provision(Realm(7), 1_000).expect("the realm's key");
    let list = Databases::default();
    make(&list, &store, &registry, &cap, (7, 1, "harbor"), &[4]).expect("made");
    ring.drop_namespace(Realm(7), Namespace(FIRST_NUMBER + 5), &[], 1_000).expect("dropped");
    let next = make(&list, &store, &registry, &cap, (7, 1, "quarry"), &[4, 5, 6]).expect("made");
    assert_eq!(next.number.0, FIRST_NUMBER + 6, "a number was given again");

    // A generator that draws the same for ever ends in a refusal.
    assert!(
        matches!(make(&list, &store, &registry, &cap, (7, 1, "meadow"), &[4]), Err(NotMade::NoNumber)),
        "a number was given again"
    );
    // And the last number there is is still one of the database's.
    let last = make(&list, &store, &registry, &cap, (7, 1, "meadow"), &[PAST_NUMBERS - FIRST_NUMBER - 1]).expect("made");
    assert_eq!(last.number.0, PAST_NUMBERS - 1, "a number of the server's own was given");
}

#[test]
fn a_row_that_cannot_be_served_closes_its_database_and_no_more() {
    let store = Store::new();
    let (mut registry, cap) = catalogue();
    // Namespace 3 of realm 7 is an operator's, and a row that names it as a
    // database's number closes nothing.
    registry.declare(Namespace(3), NamespaceRole::TenantOverlay(Realm(7))).expect("declare");
    registry.declare(Namespace(FIRST_NUMBER + 4), NamespaceRole::TenantOverlay(Realm(10))).expect("declare");
    plant(
        &store,
        &registry,
        &cap,
        &[
            (key(7, 1, FIRST_NUMBER + 1), value(2, 1, "harbor")),
            (key(8, 1, FIRST_NUMBER + 1), value(1, 1, "quarry")),
            (key(8, 1, FIRST_NUMBER + 2), value(1, 1, "quarry")),
            (key(9, 1, FIRST_NUMBER + 1), value(1, 1, "meadow")),
            (key(9, 1, FIRST_NUMBER + 2), value(1, 3, "")),
            (key(10, 1, FIRST_NUMBER + 4), value(1, 1, "lantern")),
            (key(7, 1, 3), value(1, 1, "thicket")),
            (vec![2, 0, 0], value(1, 1, "bramble")),
        ],
    );
    let (list, said) = read_again(&store, Some(&registry));
    for (realm, number) in [(7, 1), (8, 1), (8, 2), (9, 1), (9, 2), (10, 4)] {
        assert!(
            list.hides(Realm(realm), Namespace(FIRST_NUMBER + number)),
            "the number of a database that is not served is open: {number} of realm {realm}"
        );
    }
    assert!(!list.hides(Realm(7), Namespace(3)), "a row closed a namespace that is no database");
    let found: BTreeSet<&str> = ["harbor", "quarry", "meadow", "orchard", "lantern", "thicket", "bramble"]
        .into_iter()
        .filter(|name| (7..=10).any(|r| list.find(Realm(r), Namespace(1), name).is_some()))
        .collect();
    assert_eq!(found, BTreeSet::from(["meadow"]), "a database whose row contradicts another is served");
    // Each is said, and no name is.
    assert_eq!(said.len(), 5, "{said:?}");
    assert!(!said.iter().any(|n| ["harbor", "quarry", "lantern", "thicket"].iter().any(|w| n.contains(w))), "{said:?}");

    let how = format!("DROP NAMESPACE {} FOR REALM 7", FIRST_NUMBER + 1);
    assert!(said.iter().any(|n| n.contains(&how) && n.contains("graph 7/1")), "what to do is not said: {said:?}");
    assert_eq!(list.count(), (1, 4));

    // Its namespace makes no other, whose name could be the closed one's; the
    // next namespace of the realm does, and the next realm.
    assert!(
        matches!(make(&list, &store, &registry, &cap, (7, 1, "harbor"), &[9]), Err(NotMade::Closed)),
        "a database was made beside one that is closed"
    );
    make(&list, &store, &registry, &cap, (7, 2, "harbor"), &[9])
        .unwrap_or_else(|e| panic!("one namespace's closed row stops its neighbour: {e:?}"));
    make(&list, &store, &registry, &cap, (9, 1, "harbor"), &[9]).expect("made in a realm with nothing closed");
}

/// What a release does that knows neither the KIND nor the list: it reads
/// the catalogue's KINDS, and the list is not among them.
#[test]
fn the_catalogue_is_opened_past_the_list() {
    assert!(!CATALOGUE_KINDS.contains(&Kind::DATABASE), "the catalogue reads the list of databases as its own");
    for store in [Store::new(), sealed_store()] {
        let (registry, cap) = catalogue();
        make(&Databases::default(), &store, &registry, &cap, (7, 1, "harbor"), &[5]).expect("made");
        // The next start's own registry and capability.
        let (registry, cap) = catalogue();
        Administration::open(
            store,
            Arc::new(Served::new(registry)),
            cap,
            PolicySnapshot::new(),
            AdminOptions::default(),
            Box::new(|_| {}),
        )
        .unwrap_or_else(|e| panic!("the list of databases stopped the catalogue's opening: {e}"));
    }
}

#[test]
fn a_name_is_letters_digits_dots_and_dashes() {
    for good in ["abc", "Harbor", "a1.b-c", &"a".repeat(63)] {
        assert_eq!(name_of(good), Ok(good.to_ascii_lowercase()));
    }
    for bad in ["ab", "", &"a".repeat(64), "1abc", "-abc", "har bor", "har_bor", "h\u{e4}fen", "system", "SystemX", "neo4j", "Neo4j"] {
        assert!(name_of(bad).is_err(), "{bad:?} was taken for a database's name");
    }
}
