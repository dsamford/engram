#![allow(clippy::disallowed_methods)]
//! Column keys and the column envelope (security milestone §6.5, step 13): a
//! key of its own per column, wrapped by the custodian and not by the tenant
//! key; values padded, randomized, and — for a `SEARCHABLE` column — tagged
//! for lookup by a keyed hash whose order says nothing about the value's.

use std::sync::Arc;

use engram_crypto::column::{self, Mode, PAD_TO};
use engram_crypto::{
    Custodian, KeyEpoch, KeyError, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable, OpenOutcome,
    SystemKeyRng, is_column_epoch,
};
use engram_key::Realm;

fn ring() -> KeyRing {
    let rng = Arc::new(SystemKeyRng::new());
    let custodian: Arc<dyn Custodian> = Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone()));
    let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
    KeyRing::new(custodian, table, rng, KeyRingConfig::default())
}

const R: Realm = Realm(7);
const COL: &[u8] = b"ns1/email";

#[test]
fn a_column_key_is_no_data_generation_and_is_destroyed_with_its_realm() {
    let r = ring();
    let data = r.provision(R, 1).expect("provision");
    let c1 = r.create_column_key(R, 2).expect("a column key");
    let c2 = r.create_column_key(R, 3).expect("another");
    assert!(is_column_epoch(c1.epoch) && is_column_epoch(c2.epoch) && c1 != c2);
    assert_eq!(r.current_epoch(R).expect("current"), data.epoch, "a column key is never the realm's current key");
    assert_eq!(r.rotate(R, 4).expect("rotate"), KeyEpoch(2), "and rotation moves past data generations only");
    assert!(r.sealer(R).expect("sealer").key_id().epoch == KeyEpoch(2));
    assert!(
        matches!(r.column_sealer(data), Err(KeyError::Unsupported { .. })),
        "a data generation never seals a column"
    );

    // One column shred leaves the realm and the other column.
    r.destroy(c1, 5).expect("destroy one column key");
    assert!(matches!(r.key(c1), Err(KeyError::Destroyed(_))));
    assert!(r.key(c2).is_ok());
    assert!(!r.is_shredded(R).expect("asks"), "a column shred is not a tenant shred");

    // The tenant shred takes every column key with it, and no new one is made.
    r.destroy_realm(R, 6).expect("shred");
    assert!(matches!(r.key(c2), Err(KeyError::Destroyed(_))));
    assert!(matches!(r.create_column_key(R, 7), Err(KeyError::Destroyed(_))));
}

#[test]
fn a_randomized_column_encrypts_one_value_differently_every_time() {
    let r = ring();
    r.provision(R, 1).expect("provision");
    let c = r.create_column_key(R, 1).expect("column key");
    let mut s = r.column_sealer(c).expect("sealer");
    let a = column::seal_column(&mut s, Mode::Randomized, COL, b"node 1", b"alice@example.com");
    let b = column::seal_column(&mut s, Mode::Randomized, COL, b"node 1", b"alice@example.com");
    assert_ne!(a, b, "the same value, sealed twice, differs");
    let h = column::column_header(&a).expect("a header");
    assert_eq!((h.mode, h.tag, h.epoch), (Mode::Randomized, None, c.epoch), "and carries no tag");
    let key = r.key(c).expect("key");
    assert_eq!(column::open_column(&key, &a, b"node 1").expect("opens").expose(), b"alice@example.com");
    assert!(!a.windows(5).any(|w| w == b"alice"), "no plaintext in the envelope");
}

#[test]
fn a_searchable_column_tags_equal_values_equally_and_only_under_its_own_key() {
    let r = ring();
    r.provision(R, 1).expect("provision");
    let (c, other) = (r.create_column_key(R, 1).expect("key"), r.create_column_key(R, 1).expect("key"));
    let mut s = r.column_sealer(c).expect("sealer");
    let tag = |v: &[u8]| column::column_header(&column::seal_column(&mut r.column_sealer(c).expect("s"), Mode::Searchable, COL, b"n", v)).expect("h").tag.expect("a tag");
    let a = column::seal_column(&mut s, Mode::Searchable, COL, b"n1", b"alice@example.com");
    let b = column::seal_column(&mut s, Mode::Searchable, COL, b"n2", b"alice@example.com");
    assert_ne!(a, b, "the ciphertext is still randomized");
    let (ta, tb) = (column::column_header(&a).expect("h").tag, column::column_header(&b).expect("h").tag);
    assert_eq!(ta, tb, "equal values, equal tags");
    assert_ne!(tag(b"alice@example.com"), tag(b"bob@example.com"));
    // The tag is the column key's and the column's: another key or another
    // column tags the same value differently.
    let kc = r.key(c).expect("k");
    let ko = r.key(other).expect("k");
    assert_eq!(column::blind_tag(&kc, COL, b"alice@example.com"), ta.expect("t"));
    assert_ne!(column::blind_tag(&ko, COL, b"alice@example.com"), ta.expect("t"));
    assert_ne!(column::blind_tag(&kc, b"ns1/phone", b"alice@example.com"), ta.expect("t"));
}

#[test]
fn a_blind_tag_sorts_independently_of_its_plaintext() {
    let r = ring();
    r.provision(R, 1).expect("provision");
    let key = r.key(r.create_column_key(R, 1).expect("key")).expect("k");
    // Plaintexts in order; if tags preserved order, their ranks would too.
    let n = 2_000usize;
    let mut tagged: Vec<(engram_key::BlindTag, usize)> =
        (0..n).map(|i| (column::blind_tag(&key, COL, format!("{i:08}").as_bytes()), i)).collect();
    tagged.sort();
    // Spearman's rank correlation between tag order and plaintext order.
    let d2: f64 = tagged.iter().enumerate().map(|(rank, (_, i))| ((rank as f64) - (*i as f64)).powi(2)).sum();
    let nf = n as f64;
    let rho = 1.0 - 6.0 * d2 / (nf * (nf * nf - 1.0));
    assert!(rho.abs() < 0.1, "tag order correlates with plaintext order: rho = {rho}");
    // The control: the plaintexts themselves sort perfectly.
    let mut plain: Vec<(String, usize)> = (0..n).map(|i| (format!("{i:08}"), i)).collect();
    plain.sort();
    assert!(plain.iter().enumerate().all(|(rank, (_, i))| rank == *i), "the control must be ordered");
}

#[test]
fn a_moved_relabelled_or_tampered_value_does_not_open() {
    let r = ring();
    r.provision(R, 1).expect("provision");
    let c = r.create_column_key(R, 1).expect("key");
    let key = r.key(c).expect("k");
    let mut s = r.column_sealer(c).expect("sealer");
    let v = column::seal_column(&mut s, Mode::Searchable, COL, b"node 1", b"secret");
    assert!(column::open_column(&key, &v, b"node 2").is_err(), "moved to another row");
    let mut relabelled = v.clone();
    relabelled[1] = Mode::Randomized.byte();
    assert!(column::open_column(&key, &relabelled, b"node 1").is_err(), "the mode byte is authenticated");
    let mut retagged = v.clone();
    retagged[2] ^= 1;
    assert!(column::open_column(&key, &retagged, b"node 1").is_err(), "so is the tag");
    let mut flipped = v.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(column::open_column(&key, &flipped, b"node 1").is_err(), "and the ciphertext");
    // The TENANT key does not open a column: that is who the column is closed to.
    let tenant = r.key(r.provision(R, 1).expect("id")).expect("tenant key");
    assert!(column::open_column(&tenant, &v, b"node 1").is_err(), "the tenant key opens no column");
    assert!(matches!(r.open(R, &v, b"node 1"), Ok(OpenOutcome::Refused)), "nor does the ring's row path");
    assert_eq!(column::open_column(&key, &v, b"node 1").expect("opens").expose(), b"secret");
}

#[test]
fn a_value_is_padded_so_its_stored_length_is_a_bucket() {
    let r = ring();
    r.provision(R, 1).expect("provision");
    let c = r.create_column_key(R, 1).expect("key");
    let key = r.key(c).expect("k");
    let mut s = r.column_sealer(c).expect("sealer");
    let len = |v: &[u8]| column::seal_column(&mut r.column_sealer(c).expect("s"), Mode::Randomized, COL, b"n", v).len();
    assert_eq!(len(b""), len(&[b'x'; PAD_TO - 1]), "0 and 15 bytes share a bucket");
    assert_ne!(len(&[b'x'; PAD_TO - 1]), len(&[b'x'; PAD_TO]), "16 starts the next");
    // Every length round-trips exactly, trailing zeros included.
    for v in [&b""[..], b"\0", b"a\0\0", &[0u8; 16], &[0x80u8; 17]] {
        let e = column::seal_column(&mut s, Mode::Randomized, COL, b"n", v);
        assert_eq!(column::open_column(&key, &e, b"n").expect("opens").expose(), v);
    }
    assert!(!column::is_column_value(b"plain") && column::column_header(b"\xC1").is_none());
}

/// A federated read opens only its view's realms' keys (security milestone
/// §7): a key of any other realm is refused before the ring is consulted.
#[test]
fn a_key_outside_the_reading_view_is_refused_before_the_ring_is_asked() {
    let r = ring();
    r.provision(Realm(7), 1).expect("tenant key");
    let k = r.create_column_key(Realm(7), 1).expect("column key");
    assert!(r.key_for(&[Realm(7), Realm(0)], k).is_ok(), "named by the view");
    assert_eq!(r.key_for(&[Realm(0)], k).err(), Some(KeyError::OutsideView(k)), "not named by it");
}

/// A column key made as a key of the realm as a whole — the only shape a
/// build before remediation plan L-864 made — is moved to its graph's
/// namespace once: the same key, so every value sealed under it opens; its
/// nonce streams with it, so no stream it handed out is handed out again
/// under its new id; and its old row gone from the live table, so a backup
/// taken after the move holds no wrapping of it under the realm's identity.
/// A second move finds nothing to move.
#[test]
fn a_column_key_made_in_the_realms_shape_moves_to_its_graphs_namespace_once() {
    use engram_key::Namespace;
    let table = Arc::new(MemoryKeyTable::new());
    let rng = Arc::new(SystemKeyRng::new());
    let r = KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng,
        KeyRingConfig {
            stream_block: 1,
            ..KeyRingConfig::default()
        },
    );
    r.provision(R, 1).expect("provision");
    let old = r.create_column_key(R, 2).expect("a column key in the realm's shape");
    let mut streams = Vec::new();
    let mut sealed = Vec::new();
    for _ in 0..3 {
        let mut s = r.column_sealer(old).expect("sealer");
        streams.push(s.stream().0);
        sealed.push(column::seal_column(&mut s, Mode::Randomized, COL, b"node 1", b"before the move"));
    }

    assert!(r.move_column_key(R, Namespace(1), old.epoch, 3).expect("the move"), "nothing was moved");
    let new = engram_crypto::KeyId::column(R, Namespace(1), old.epoch);
    assert!(table.get(old).expect("get").is_none(), "the realm-shaped row is still in the live table");
    assert!(table.get(new).expect("get").is_some(), "the namespace's row was not written");
    r.evict(R);
    let key = r.key(new).expect("the moved key");
    for v in &sealed {
        assert_eq!(column::open_column(&key, v, b"node 1").expect("opens").expose(), b"before the move");
    }
    let mut s = r.column_sealer(new).expect("a sealer under the new id");
    assert!(
        streams.iter().all(|used| s.stream().0 > *used),
        "the moved key handed out stream {} again, which it had handed out as {streams:?}",
        s.stream().0
    );
    let after = column::seal_column(&mut s, Mode::Randomized, COL, b"node 1", b"after the move");
    assert_eq!(column::open_column(&key, &after, b"node 1").expect("opens").expose(), b"after the move");
    assert!(!r.move_column_key(R, Namespace(1), old.epoch, 4).expect("asked again"), "it moved twice");
    assert!(r.in_table(new).expect("asks") && !r.is_destroyed(new).expect("asks"));
}

/// A namespace's column key not moved yet is moved where the ring is asked
/// for it, under the keystore, and a drop of it destroys it wherever it is
/// (remediation plan L-864).
#[test]
fn a_column_key_not_moved_yet_is_moved_when_asked_for_and_destroyed_wherever_it_is() {
    use engram_key::Namespace;
    let r = ring();
    r.provision(R, 1).expect("provision");
    let old = r.create_column_key(R, 2).expect("a column key in the realm's shape");
    let other = r.create_column_key(R, 2).expect("another");
    let new = engram_crypto::KeyId::column(R, Namespace(1), old.epoch);
    let mut s = r.column_sealer(old).expect("sealer");
    let v = column::seal_column(&mut s, Mode::Searchable, COL, b"node 1", b"sealed");
    r.evict(R);
    let key = r.key(new).expect("moved where it was asked for");
    assert_eq!(column::open_column(&key, &v, b"node 1").expect("opens").expose(), b"sealed");
    assert!(matches!(r.key(old), Err(KeyError::Unprovisioned(_))), "its old id still names a key");

    let unmoved = engram_crypto::KeyId::column(R, Namespace(1), other.epoch);
    assert!(r.in_table(unmoved).expect("asks"), "a key not moved yet reads as lost");
    r.destroy(unmoved, 3).expect("the drop");
    assert!(matches!(r.key(other), Err(KeyError::Destroyed(_))), "its row in the realm's shape outlived the drop");
    assert!(matches!(r.key(unmoved), Err(KeyError::Destroyed(_))));
}
