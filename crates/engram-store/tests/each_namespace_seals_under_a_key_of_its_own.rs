#![allow(clippy::disallowed_methods)]
//! Keys per namespace (remediation plan NEW-3), at the store: two
//! namespaces of one realm seal under two keys, so what one namespace sealed
//! opens under no other's key — whatever the bytes are presented as, and
//! whether or not the binding beside them names the namespace.
//!
//! Before NEW-3 a realm had one key for all its namespaces, and the
//! namespace was told apart only where a binding named it: a record whose
//! name did not — a working set's — opened as any namespace's of the realm.

use std::sync::Arc;

use engram_crypto::{KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{AtRest, AtRestError, Store, StoredValue};

fn at_rest() -> Arc<AtRest> {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    AtRest::new(ring, Arc::new(|| 1_000))
}

const REALM: Realm = Realm(4);
const A: Namespace = Namespace(1);
const B: Namespace = Namespace(2);

/// A name that does not say which namespace wrote the record: the binding
/// alone cannot tell the two namespaces' records apart, so only their keys
/// can.
const NAME: &[u8] = b"a record named for no namespace";

#[test]
fn a_value_sealed_in_ns_a_does_not_open_under_ns_b() {
    let a = at_rest();
    let sealed = a.seal_sidecar(REALM, A, NAME, b"namespace A's record").expect("seal");
    // The control: namespace A's record opens as namespace A's.
    assert_eq!(
        a.open_sidecar(REALM, A, NAME, &sealed),
        Ok(Some(b"namespace A's record".to_vec())),
        "namespace A's own record"
    );
    // The same bytes, under the same name, presented as namespace B's.
    let as_b = a.open_sidecar(REALM, B, NAME, &sealed);
    assert_eq!(
        as_b,
        Err(AtRestError::Refused),
        "a record sealed in namespace {} opened as namespace {}'s, under the same name",
        A.0,
        B.0
    );
}

fn prefix(ns: Namespace) -> KeyPrefix {
    KeyPrefix {
        realm: REALM,
        namespace: ns,
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

/// The binding a store value's envelope carries: the at-rest domain, then
/// the value's logical key (`engram_store::at_rest`, Binding).
fn binding_of(ns: Namespace, body: &[u8]) -> Vec<u8> {
    let mut b = b"engram-at-rest-v1\0".to_vec();
    prefix(ns).encode_into(&mut b);
    b.extend_from_slice(body);
    b
}

/// The same property at the level of the keys: a value the store sealed in
/// namespace A opens under A's key, and under neither B's — the same realm,
/// the same generation — nor the realm's generation key alone, with A's own
/// binding beside it.
#[test]
fn a_store_value_opens_under_its_namespaces_key_and_no_other() {
    let a = at_rest();
    let store = Store::with_at_rest(Arc::clone(&a));
    store
        .put(&prefix(A), b"k", StoredValue::Plain(b"namespace A's value".to_vec()))
        .expect("put");
    store
        .put(&prefix(B), b"k", StoredValue::Plain(b"namespace B's value".to_vec()))
        .expect("put");
    let entries = store.log_tail(0);
    let in_a = entries
        .iter()
        .find(|e| e.header.realm == REALM && e.header.namespace == A)
        .expect("namespace A's record");
    let (body, envelope) = Store::log_entry_parts(in_a).expect("a put");
    let envelope = envelope.expect("a value");
    let epoch = engram_crypto::envelope_key_epoch(envelope).expect("an envelope");
    let ring = a.ring();
    let binding = binding_of(A, body);
    let under = |id: KeyId| engram_crypto::open_bound(&ring.key(id).expect("the key"), envelope, &binding);
    assert_eq!(
        under(KeyId::in_namespace(REALM, A, epoch)).expect("opens under its own namespace's key").expose(),
        b"namespace A's value"
    );
    assert!(
        under(KeyId::in_namespace(REALM, B, epoch)).is_err(),
        "namespace A's value opened under namespace B's key"
    );
    assert!(
        under(KeyId::new(REALM, epoch)).is_err(),
        "namespace A's value opened under the realm's generation key alone"
    );
}
