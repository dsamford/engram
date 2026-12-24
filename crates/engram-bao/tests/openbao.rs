#![allow(clippy::disallowed_methods)]
//! OpenBao as a custodian and a certificate authority (security milestone
//! §6.1–§6.2), against an in-process stand-in that speaks the same HTTP: the
//! Transit custodian's wrapping bound to the key's identity, every failure
//! `Unavailable` and none a shred, a realm's shred deleting its Transit key, a
//! customer-held key revoked and restored, logins renewed and repeated, trust
//! configured rather than assumed, a certificate holding a public key webpki
//! distrusts refused, and a certificate signed for a key that never left the
//! process.

#[path = "support/mock.rs"]
mod mock;

use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_bao::{BaoAuth, BaoClient, BaoError, BaoSettings, CertRequest, SecretId, TransitCustodian, TransitKey};
use engram_crypto::{
    Custodian, KeyEpoch, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyRow, KeyTable,
    LocalCustodian, MemoryKeyTable, OpenOutcome, Secret, ShredRecord, SystemKeyRng,
};
use engram_key::{Namespace, Realm};
use mock::MockBao;
use zeroize::Zeroizing;

fn settings(bao: &MockBao, auth: BaoAuth) -> BaoSettings {
    BaoSettings {
        address: bao.address(),
        namespace: None,
        ca_pem: None,
        auth,
        timeout: Duration::from_secs(5),
    }
}

fn root(bao: &MockBao) -> Arc<BaoClient> {
    BaoClient::connect(settings(bao, BaoAuth::Token(Zeroizing::new("root".into())))).expect("connect")
}

fn per_realm(client: &Arc<BaoClient>) -> Arc<TransitCustodian> {
    Arc::new(TransitCustodian::new(
        Arc::clone(client),
        "bao",
        "transit",
        TransitKey::PerRealm {
            prefix: "engram-realm-".into(),
        },
    ))
}

fn id(realm: u32, epoch: u32) -> KeyId {
    KeyId::new(Realm(realm), KeyEpoch(epoch))
}

fn ring(table: &Arc<MemoryKeyTable>, c: Arc<dyn Custodian>) -> KeyRing {
    KeyRing::new(
        c,
        Arc::clone(table) as Arc<dyn KeyTable>,
        Arc::new(SystemKeyRng::new()),
        KeyRingConfig::default(),
    )
}

fn opened(o: OpenOutcome) -> Vec<u8> {
    match o {
        OpenOutcome::Opened(s) => s.expose().to_vec(),
        other => panic!("expected Opened, got {other:?}"),
    }
}

#[test]
fn transit_wraps_a_tenant_key_bound_to_its_identity() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let transit = per_realm(&client);
    let material = KeyMaterial::new([9u8; 32]);
    let w = transit.wrap(id(7, 1), &material).expect("wrap");
    assert_eq!(w.custodian, "bao");
    assert!(w.bytes.starts_with(b"vault:v1:"), "a Transit ciphertext");
    assert!(bao.has_key("engram-realm-7"), "the realm's key was created by its first wrap");
    assert_eq!(transit.unwrap(id(7, 1), &w).expect("unwrap").expose(), &[9u8; 32]);
    // Moved to another generation of the same realm: the associated data
    // differs, and Transit refuses it.
    assert_eq!(transit.unwrap(id(7, 2), &w).err(), Some(KeyError::Refused));
    // One customer key wraps two realms: each wrapping opens only as itself.
    bao.create_key("acme");
    let fixed = TransitCustodian::new(Arc::clone(&client), "bao:acme", "transit", TransitKey::Fixed("acme".into()));
    let w7 = fixed.wrap(id(7, 1), &material).expect("wrap");
    assert_eq!(fixed.unwrap(id(8, 1), &w7).err(), Some(KeyError::Refused));
    assert!(fixed.is_remote());
}

#[test]
fn an_unreachable_or_refusing_openbao_is_unavailable_never_a_destroyed_key() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let transit = per_realm(&client);
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, Arc::clone(&transit) as Arc<dyn Custodian>);
    let k = r.provision(Realm(7), 0).expect("provision");
    let env = r.sealer(Realm(7)).expect("sealer").seal(&Secret::new(b"v".to_vec()));
    r.evict(Realm(7));

    bao.set_down(true);
    assert!(matches!(r.key(k), Err(KeyError::Unavailable { .. })), "sealed: unavailable");
    assert!(matches!(r.open(Realm(7), &env, &[]), Err(KeyError::Unavailable { .. })));
    assert!(matches!(r.provision(Realm(8), 0), Err(KeyError::Unavailable { .. })), "and a new realm cannot be keyed");
    bao.set_down(false);

    bao.deny_key("engram-realm-7", true);
    assert!(matches!(r.key(k), Err(KeyError::Unavailable { .. })), "a 403: unavailable");
    assert!(!r.is_shredded(Realm(7)).expect("asks"), "and never a shred");
    bao.deny_key("engram-realm-7", false);
    assert_eq!(opened(r.open(Realm(7), &env, &[]).expect("back")), b"v");
}

/// The same test body under both custodians — the evidence the two are
/// equal: after a shred, nothing sealed under the realm opens, and its
/// neighbour is untouched. The difference is stated, not hidden: a backup of
/// the key table taken before the shred still unwraps under the built-in
/// keystore until the keystore's own backups expire, and under OpenBao it
/// unwraps nothing, because the realm's Transit key went with the shred.
#[test]
fn a_destroyed_realm_is_unrecoverable_under_the_builtin_keystore_and_under_openbao() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let local: Arc<dyn Custodian> =
        Arc::new(LocalCustodian::new(vec![(1, [5u8; 32])], Arc::new(SystemKeyRng::new())));
    let transit: Arc<dyn Custodian> = per_realm(&client);
    for (custodian, backup_still_opens) in [(local, true), (transit, false)] {
        let name = custodian.name().to_string();
        let table = Arc::new(MemoryKeyTable::new());
        let r = ring(&table, Arc::clone(&custodian));
        let seven = r.provision(Realm(7), 0).expect("provision");
        r.provision(Realm(8), 0).expect("a neighbour");
        let env7 = r.sealer(Realm(7)).expect("s").seal(&Secret::new(b"seven".to_vec()));
        let env8 = r.sealer(Realm(8)).expect("s").seal(&Secret::new(b"eight".to_vec()));
        let backup = table.get(seven).expect("get").expect("a row");

        r.destroy_realm(Realm(7), 1).expect("shred");
        assert!(matches!(r.open(Realm(7), &env7, &[]), Ok(OpenOutcome::Shredded(_))), "{name}");
        assert_eq!(opened(r.open(Realm(8), &env8, &[]).expect("open")), b"eight", "{name}");

        let restored = Arc::new(MemoryKeyTable::new());
        restored.put(seven, backup).expect("restore");
        let from_backup = ring(&restored, Arc::clone(&custodian));
        let outcome = from_backup.open(Realm(7), &env7, &[]);
        assert_eq!(
            matches!(outcome, Ok(OpenOutcome::Opened(_))),
            backup_still_opens,
            "{name}: a pre-shred backup of the key table {}",
            if backup_still_opens { "opens until the keystore's backups expire" } else { "opens nothing" }
        );
    }
    assert!(!bao.has_key("engram-realm-7"), "the shred deleted the realm's Transit key");
    assert!(bao.has_key("engram-realm-8"), "and not its neighbour's");
}

/// A shred whose custodian could not answer is still a shred — nothing of
/// the realm opens — and asking again finishes it: the realm's Transit key is
/// deleted by the retry, and a retry after that changes nothing (remediation
/// plan NEW-8). The ring kept which custodians held the realm's keys when the
/// shred began, so their tombstones having replaced the rows does not lose it.
#[test]
fn a_shred_whose_transit_delete_failed_can_be_retried() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, per_realm(&client));
    r.provision(Realm(7), 0).expect("provision");
    r.provision(Realm(8), 0).expect("a neighbour");
    let env7 = r.sealer(Realm(7)).expect("s").seal(&Secret::new(b"seven".to_vec()));
    let env8 = r.sealer(Realm(8)).expect("s").seal(&Secret::new(b"eight".to_vec()));

    bao.set_down(true);
    assert!(
        matches!(r.destroy_realm(Realm(7), 1), Err(KeyError::Unavailable { .. })),
        "the custodian did not answer"
    );
    bao.set_down(false);
    assert!(matches!(r.open(Realm(7), &env7, &[]), Ok(OpenOutcome::Shredded(_))), "already shredded");
    assert!(bao.has_key("engram-realm-7"), "the Transit key outlived the first attempt");

    r.destroy_realm(Realm(7), 2).expect("the retry");
    assert!(!bao.has_key("engram-realm-7"), "the retried shred deleted the realm's Transit key");
    r.destroy_realm(Realm(7), 3).expect("a retry after it is done changes nothing");
    // A completion a crash cut short after the delete asks the custodian
    // again: a key already gone is the answer it wants.
    per_realm(&client)
        .destroy_realm(Realm(7))
        .expect("Transit's destroy of a realm whose key is gone succeeds");
    assert!(matches!(r.open(Realm(7), &env7, &[]), Ok(OpenOutcome::Shredded(_))));
    assert_eq!(opened(r.open(Realm(8), &env8, &[]).expect("open")), b"eight");
    assert!(bao.has_key("engram-realm-8"), "the neighbour's key is untouched");
}

/// A shred whose completion finds its realm's Transit key already deleted —
/// re-applied by the key table's ledger to a copy restored from before the
/// shred, or retried after a crash between the delete and the record's end —
/// finishes (the R3 review of NEW-8+L10). OpenBao answers a config or a
/// delete of a key it does not have with a 400, not a 404, and the retry used
/// to read that as the custodian not answering, on every attempt, forever.
#[test]
fn a_shred_finishes_when_its_realms_transit_key_is_already_gone() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, per_realm(&client));
    let seven = r.provision(Realm(7), 0).expect("provision");
    r.provision(Realm(8), 0).expect("a neighbour");
    let backup = table.get(seven).expect("get").expect("a row");
    r.destroy_realm(Realm(7), 1).expect("shred");
    assert!(!bao.has_key("engram-realm-7"), "the shred deleted the realm's Transit key");

    // The table restored from before the shred, with the shred re-applied to
    // it as its ledger does: the row live again, the record unfinished.
    let restored = Arc::new(MemoryKeyTable::new());
    restored.put(seven, backup).expect("restore");
    restored
        .begin_shred(
            Realm(7),
            ShredRecord {
                begun_at_ms: 1,
                custodians: vec!["bao".into()],
                complete: false,
            },
        )
        .expect("the ledger's record");
    let again = ring(&restored, per_realm(&client));
    let resumed = again.resume_destruction(2).expect("resume");
    assert!(
        resumed.realms.iter().all(|(_, done)| done.is_ok()),
        "a Transit key already gone stopped the shred's completion: {resumed:?}"
    );
    let record = restored.shreds().expect("shreds").remove(&Realm(7)).expect("the record");
    assert!(record.complete, "the shred is finished");
    assert!(matches!(restored.get(seven).expect("get"), Some(KeyRow::Destroyed { .. })), "the row is a tombstone");
    assert!(bao.has_key("engram-realm-8"), "the neighbour's key is untouched");
}

/// A namespace's own key is wrapped by a Transit key of its own (remediation
/// plan NEW-3), made by the namespace's first wrap, and `DROP NAMESPACE`
/// deletes it: a key table backed up before the drop holds the namespace's
/// key row still, and with the realm's Transit key alive it would unwrap —
/// and open everything the namespace sealed — until the backup expired. The
/// realm's other namespace, and the realm itself, unwrap from the same backup
/// as before: their Transit keys are untouched.
#[test]
fn a_dropped_namespaces_key_does_not_unwrap_from_a_key_table_backed_up_before_the_drop() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, per_realm(&client));
    let epoch = r.provision(Realm(7), 0).expect("provision").epoch;
    let (one, two) = (Namespace(1), Namespace(2));
    let env1 = r.sealer_in(Realm(7), one, 0).expect("s").seal(&Secret::new(b"one".to_vec()));
    let env2 = r.sealer_in(Realm(7), two, 0).expect("s").seal(&Secret::new(b"two".to_vec()));
    let ids = [id(7, epoch.0), KeyId::namespace(Realm(7), one), KeyId::namespace(Realm(7), two)];
    let backup: Vec<(KeyId, KeyRow)> = ids
        .iter()
        .map(|&k| (k, table.get(k).expect("get").expect("a row")))
        .collect();

    r.drop_namespace(Realm(7), one, &[], 1).expect("the drop");
    assert!(r.is_namespace_dropped(Realm(7), one).expect("asks"), "the namespace is dropped");

    let restored = Arc::new(MemoryKeyTable::new());
    for (k, row) in backup {
        restored.put(k, row).expect("restore");
    }
    let from_backup = ring(&restored, per_realm(&client));
    let opened_in = |ns: Namespace, env: &[u8]| {
        from_backup
            .key(KeyId::in_namespace(Realm(7), ns, epoch))
            .map(|k| engram_crypto::open_bound(&k, env, &[]).map(|s| s.expose().to_vec()))
    };
    let dropped = opened_in(one, &env1);
    assert!(
        !matches!(dropped, Ok(Ok(_))),
        "a key-table backup from before the drop opened the dropped namespace's values: {dropped:?}"
    );
    assert!(
        matches!(from_backup.key(KeyId::namespace(Realm(7), one)), Err(KeyError::Unavailable { .. })),
        "the dropped namespace's own key unwraps from the backup, or reads as a shred"
    );
    assert!(matches!(opened_in(two, &env2), Ok(Ok(v)) if v == b"two"), "the sibling namespace opens from the backup");
    assert!(from_backup.key(id(7, epoch.0)).is_ok(), "and the realm's generation unwraps: the realm was not shredded");
    assert!(!bao.has_key("engram-realm-7-ns-1"), "the drop deleted the namespace's Transit key");
    assert!(bao.has_key("engram-realm-7-ns-2") && bao.has_key("engram-realm-7"), "and no other");
    // A drop resumed after a crash, or re-applied by a key table's ledger to
    // a copy restored from before it, finds the Transit key gone: done.
    per_realm(&client)
        .destroy(KeyId::namespace(Realm(7), one))
        .expect("Transit's destroy of a namespace whose key is gone succeeds");
}

/// A drop whose namespace's Transit key OpenBao would not delete is still a
/// drop — nothing of the namespace opens — and every other key it names is
/// destroyed meanwhile: the namespace's column key is a tombstone at once,
/// not left live behind the Transit key that refused. The next start finishes
/// it, deleting the Transit key, from the record the drop wrote first.
#[test]
fn a_namespace_drop_whose_transit_delete_failed_is_finished_by_the_next_start() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, per_realm(&client));
    r.provision(Realm(7), 0).expect("provision");
    let one = Namespace(1);
    r.sealer_in(Realm(7), one, 0).expect("the namespace's first write keys it");
    let column = r.create_column_key_in(Realm(7), one, None, 0).expect("a column key of its graph");

    bao.deny_key("engram-realm-7-ns-1", true);
    assert!(
        matches!(r.drop_namespace(Realm(7), one, &[column], 1), Err(KeyError::Unavailable { .. })),
        "OpenBao refused the namespace's Transit key"
    );
    assert!(r.is_namespace_dropped(Realm(7), one).expect("asks"), "still a drop");
    assert!(matches!(r.key(KeyId::namespace(Realm(7), one)), Err(KeyError::Destroyed(_))), "nothing of it opens");
    assert!(
        matches!(table.get(column).expect("get"), Some(KeyRow::Destroyed { .. })),
        "the column key's row was left live behind the Transit key that refused"
    );
    assert!(bao.has_key("engram-realm-7-ns-1"), "the control: the Transit key outlived the drop");

    bao.deny_key("engram-realm-7-ns-1", false);
    let next_start = ring(&table, per_realm(&client));
    let resumed = next_start.resume_destruction(2).expect("resume");
    assert!(resumed.keys.iter().all(|(_, done)| done.is_ok()), "{resumed:?}");
    assert!(
        matches!(table.get(KeyId::namespace(Realm(7), one)).expect("get"), Some(KeyRow::Destroyed { .. })),
        "the namespace's key is a tombstone"
    );
    assert!(!bao.has_key("engram-realm-7-ns-1"), "the next start deleted the namespace's Transit key");
    assert!(bao.has_key("engram-realm-7"), "and not its realm's");
}

/// A dropped namespace's graph's column keys go with it, from a key-table
/// backup too (remediation plan L-864, L-882): each is wrapped under the
/// namespace's own Transit key, which `DROP NAMESPACE` deletes, so a key
/// table backed up before the drop unwraps neither the namespace's own key
/// nor its graph's column keys — and with them, a guessed value of one of its
/// `SEARCHABLE` properties can no longer be confirmed against its blind
/// index's tags in the dropped graph's old files. The realm's other
/// namespace's column key, and the realm's own keys, unwrap from the same
/// backup as before. (Deliberately the inverse of the test this replaces,
/// which pinned the limit while column keys were wrapped under the realm's
/// Transit key.)
#[test]
fn a_dropped_graphs_column_key_does_not_unwrap_from_a_key_table_backed_up_before_the_drop() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, per_realm(&client));
    let epoch = r.provision(Realm(7), 0).expect("provision").epoch;
    let (one, two) = (Namespace(1), Namespace(2));
    r.sealer_in(Realm(7), one, 0).expect("the namespace's first write keys it");
    r.sealer_in(Realm(7), two, 0).expect("and its sibling's");
    let column = r.create_column_key_in(Realm(7), one, None, 0).expect("a column key of its graph");
    let sibling = r.create_column_key_in(Realm(7), two, None, 0).expect("a column key of its sibling's graph");
    let own = KeyId::namespace(Realm(7), one);
    let backup: Vec<(KeyId, KeyRow)> = [id(7, epoch.0), own, KeyId::namespace(Realm(7), two), column, sibling]
        .iter()
        .map(|&k| (k, table.get(k).expect("get").expect("a row")))
        .collect();

    r.drop_namespace(Realm(7), one, &[column], 1).expect("the drop");
    assert!(
        matches!(table.get(column).expect("get"), Some(KeyRow::Destroyed { .. })),
        "the control: the live table holds the column key destroyed"
    );

    let restored = Arc::new(MemoryKeyTable::new());
    for (k, row) in backup {
        restored.put(k, row).expect("restore");
    }
    let from_backup = ring(&restored, per_realm(&client));
    assert!(from_backup.key(own).is_err(), "the control: the namespace's own key does not unwrap from the backup");
    let unwrapped = from_backup.key(column).map(|_| "unwrapped");
    assert!(
        matches!(unwrapped, Err(KeyError::Unavailable { .. })),
        "the dropped graph's column key unwraps from a key table backed up before the drop: {unwrapped:?}"
    );
    assert!(from_backup.key(sibling).is_ok(), "the sibling graph's column key unwraps from the backup");
    assert!(from_backup.key(id(7, epoch.0)).is_ok(), "and the realm's generation: the realm was not shredded");
    assert!(!bao.has_key("engram-realm-7-ns-1"), "the drop deleted the namespace's Transit key");
    assert!(bao.has_key("engram-realm-7-ns-2") && bao.has_key("engram-realm-7"), "and no other");
}

/// A column key of a graph that never wrote a value goes with its
/// namespace's drop as well (remediation plan L-864): the namespace's own key
/// is made before its first column key, so the drop, which destroys that key,
/// reaches the Transit key that wraps the column key too.
#[test]
fn a_column_key_of_a_namespace_that_never_wrote_goes_with_its_drop() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, per_realm(&client));
    r.provision(Realm(7), 0).expect("provision");
    let column = r.create_column_key_in(Realm(7), Namespace(3), None, 0).expect("a column key");
    let backup = table.get(column).expect("get").expect("a row");
    r.drop_namespace(Realm(7), Namespace(3), &[column], 1).expect("the drop");
    assert!(!bao.has_key("engram-realm-7-ns-3"), "the drop left the Transit key that wraps the column key");
    let restored = Arc::new(MemoryKeyTable::new());
    restored.put(column, backup).expect("restore");
    assert!(
        ring(&restored, per_realm(&client)).key(column).is_err(),
        "the column key unwraps from a key table backed up before its namespace's drop"
    );
}

/// Dropping one column key of a graph destroys that key and nothing else of
/// its namespace (remediation plan L-864): the namespace's Transit key wraps
/// the namespace's own key and every column key of its graph, so it is
/// deleted with the namespace, never with one of its column keys.
#[test]
fn dropping_one_column_key_leaves_its_namespaces_transit_key() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, per_realm(&client));
    r.provision(Realm(7), 0).expect("provision");
    let one = Namespace(1);
    let env = r.sealer_in(Realm(7), one, 0).expect("s").seal(&Secret::new(b"one".to_vec()));
    let (a, b) = (
        r.create_column_key_in(Realm(7), one, None, 0).expect("a column key"),
        r.create_column_key_in(Realm(7), one, None, 0).expect("another"),
    );
    r.destroy_ids(&[a], 1).expect("the column key's drop");
    assert!(matches!(r.key(a), Err(KeyError::Destroyed(_))), "the dropped column key opens nothing");
    assert!(bao.has_key("engram-realm-7-ns-1"), "a column key's drop deleted its namespace's Transit key");
    r.evict(Realm(7));
    assert!(r.key(b).is_ok(), "the namespace's other column key unwraps");
    let k = r.key(KeyId::in_namespace(Realm(7), one, KeyEpoch(1))).expect("the namespace's key");
    assert_eq!(engram_crypto::open_bound(&k, &env, &[]).expect("opens").expose(), b"one");
}

#[test]
fn a_customer_held_key_revoked_takes_its_realm_offline_and_restoring_it_recovers() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    bao.create_key("acme-realm-key");
    let acme: Arc<dyn Custodian> = Arc::new(TransitCustodian::new(
        Arc::clone(&client),
        "bao:acme",
        "transit",
        TransitKey::Fixed("acme-realm-key".into()),
    ));
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(
        &table,
        Arc::new(LocalCustodian::new(vec![(1, [5u8; 32])], Arc::new(SystemKeyRng::new()))),
    );
    r.register(Arc::clone(&acme));
    r.provision(Realm(7), 0).expect("provision under the keystore");
    let env = r.sealer(Realm(7)).expect("s").seal(&Secret::new(b"acme data".to_vec()));
    // The tenant takes its keys: bound to its own Transit key and rewrapped.
    r.bind_realm(Realm(7), Arc::clone(&acme));
    assert_eq!(r.rewrap().expect("rewrap"), 1);
    let Some(KeyRow::Live { wrapped, .. }) = table.get(id(7, 1)).expect("get") else {
        panic!("a live row");
    };
    assert_eq!(wrapped.custodian, "bao:acme");
    r.prepare(Realm(7), 0).expect("the customer's key answers");
    assert_eq!(opened(r.open(Realm(7), &env, &[]).expect("open")), b"acme data");

    // The customer revokes this server's access.
    bao.deny_key("acme-realm-key", true);
    let past = KeyRingConfig::default().remote_ttl_ms;
    assert!(matches!(r.prepare(Realm(7), past), Err(KeyError::Unavailable { .. })));
    assert!(r.is_offline(Realm(7)), "the realm is offline");
    assert!(!r.is_shredded(Realm(7)).expect("asks"), "and not destroyed");

    // And restores it.
    bao.deny_key("acme-realm-key", false);
    r.prepare(Realm(7), past + 1).expect("back");
    assert!(!r.is_offline(Realm(7)));
    // The customer's key is the customer's: a shred never deletes it.
    r.destroy_realm(Realm(7), 2).expect("shred");
    assert!(bao.has_key("acme-realm-key"));
}

#[test]
fn a_login_is_renewed_before_its_lease_ends_and_repeated_when_the_token_is_gone() {
    let bao = MockBao::start(Duration::from_secs(3));
    bao.add_approle("engram-role", "engram-secret");
    let client = BaoClient::connect(settings(
        &bao,
        BaoAuth::AppRole {
            mount: "approle".into(),
            role_id: "engram-role".into(),
            secret_id: SecretId::fixed(Zeroizing::new("engram-secret".into())),
        },
    ))
    .expect("the first login");
    let transit = per_realm(&client);
    transit.wrap(id(1, 1), &KeyMaterial::new([1u8; 32])).expect("wrap");
    // Renewal comes due at two thirds of the three-second lease.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !bao.log().iter().any(|l| l == "POST auth/token/renew-self") {
        assert!(Instant::now() < deadline, "never renewed: {:?}", bao.log());
        std::thread::sleep(client.renew_if_due().min(Duration::from_millis(100)));
    }
    // Every token gone: the next request logs in again and succeeds.
    bao.expire_tokens();
    let logins = || bao.log().iter().filter(|l| *l == "POST auth/approle/login").count();
    let before = logins();
    transit.wrap(id(1, 2), &KeyMaterial::new([2u8; 32])).expect("wrap after the token expired");
    assert_eq!(logins(), before + 1, "one login, and the request retried");
    // A wrong secret id is refused at connect.
    let wrong = BaoClient::connect(settings(
        &bao,
        BaoAuth::AppRole {
            mount: "approle".into(),
            role_id: "engram-role".into(),
            secret_id: SecretId::fixed(Zeroizing::new("guess".into())),
        },
    ));
    assert!(matches!(wrong, Err(BaoError::Refused(_))), "{:?}", wrong.err());
}

#[test]
fn a_kubernetes_login_reads_the_service_account_token_at_every_login() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let dir = std::env::temp_dir().join(format!("engram-bao-k8s-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let jwt = dir.join("token");
    std::fs::write(&jwt, "jwt-one\n").expect("write");
    bao.add_kubernetes("engram", "jwt-one");
    let client = BaoClient::connect(settings(
        &bao,
        BaoAuth::Kubernetes {
            mount: "kubernetes".into(),
            role: "engram".into(),
            jwt_path: jwt.clone(),
        },
    ))
    .expect("login");
    // The kubelet rotates the token; the next login reads the new one.
    std::fs::write(&jwt, "jwt-two\n").expect("rotate");
    bao.add_kubernetes("engram", "jwt-two");
    bao.expire_tokens();
    per_realm(&client)
        .wrap(id(1, 1), &KeyMaterial::new([1u8; 32]))
        .expect("wrap after a login with the rotated token");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trust_in_openbao_is_configured_never_assumed() {
    for (address, ca) in [
        ("http://10.0.0.1:8200", None),
        ("http://bao.example:8200", None),
        ("https://127.0.0.1:1", None),
        ("https://127.0.0.1:1", Some(b"not a certificate".to_vec())),
    ] {
        let r = BaoClient::connect(BaoSettings {
            address: address.into(),
            namespace: None,
            ca_pem: ca,
            auth: BaoAuth::Token(Zeroizing::new("root".into())),
            timeout: Duration::from_secs(1),
        });
        assert!(matches!(r, Err(BaoError::Misconfigured(_))), "{address}: {:?}", r.err());
    }
    // A reachable address that is down is not a configuration problem.
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.set_down(true);
    let r = BaoClient::connect(settings(&bao, BaoAuth::Token(Zeroizing::new("root".into()))));
    assert!(matches!(r, Err(BaoError::Unreachable(_))), "{:?}", r.err());
}

/// The public key of one of the intermediates RUSTSEC-2026-0382 names, as
/// webpki lists it (`EMOVTLSCAG3B.spki.der`): a P-384 key's
/// SubjectPublicKeyInfo, whose contents webpki's file holds without the outer
/// SEQUENCE header (`30 76`), which is put back here. Public data, as any
/// certificate carrying it shows it; the server's test of client certificates
/// and the identity providers' client's test hold the same key.
const DISTRUSTED_SPKI: [u8; 120] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
    0x00, 0x22, 0x03, 0x62, 0x00, 0x04, 0x73, 0x89, 0x7a, 0xa0, 0xeb, 0x3c, 0xfd, 0xca, 0x8b, 0x12, 0x40, 0x2f,
    0xfa, 0xf0, 0xab, 0xc4, 0xe1, 0x21, 0x2b, 0xaf, 0x8d, 0xee, 0x77, 0x8a, 0xc9, 0xee, 0x2d, 0x6d, 0xb8, 0x3f,
    0xac, 0x28, 0x0c, 0x5e, 0x05, 0x63, 0x8a, 0xe7, 0xa2, 0xac, 0xd7, 0x1c, 0x32, 0x2a, 0x8e, 0x36, 0x1c, 0xde,
    0xb9, 0xf6, 0x9c, 0x43, 0x02, 0xb9, 0xdd, 0x8d, 0x73, 0xd1, 0xcc, 0x6c, 0xaa, 0xb2, 0xcc, 0x0a, 0xee, 0x4e,
    0x21, 0x6c, 0xe9, 0x79, 0xdd, 0x51, 0x8a, 0x4a, 0xf4, 0xb6, 0x26, 0xe5, 0x68, 0x4c, 0xdd, 0x65, 0x80, 0x37,
    0xed, 0x0c, 0x85, 0x4e, 0x4c, 0xc1, 0x2f, 0x4c, 0xf8, 0x64, 0x6d, 0x0d,
];

/// What the stand-in completes each handshake under: `cert`, a certificate
/// for 127.0.0.1, presented, and the handshake signed with `signer`,
/// whichever key `cert` holds. A certificate's key the stand-in does not hold
/// needs `CertifiedKey::new`: `with_single_cert` refuses a key the
/// certificate does not carry.
fn presenting(cert: rustls::pki_types::CertificateDer<'static>, signer: &rcgen::KeyPair) -> mock::Wrap {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = PrivateKeyDer::from_pem_slice(signer.serialize_pem().as_bytes()).expect("the signer's key");
    let signing = provider.key_provider.load_private_key(key).expect("a signing key");
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .expect("the ring provider offers these versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(vec![cert], signing)))),
    );
    Arc::new(move |mut socket: std::net::TcpStream| -> std::io::Result<Box<dyn mock::Conn>> {
        socket.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut tls = rustls::ServerConnection::new(Arc::clone(&config)).map_err(std::io::Error::other)?;
        while tls.is_handshaking() {
            tls.complete_io(&mut socket)?;
        }
        Ok(Box::new(rustls::StreamOwned::new(tls, socket)))
    })
}

/// An OpenBao whose certificate its configured authority issued over a
/// public key webpki distrusts (RUSTSEC-2026-0382, ledger L-1809) is refused
/// by the client, for that key, before anything is asked of it, and the
/// refusal says why. rustls-webpki before 0.103.16 took a certificate path
/// through the emSign intermediates whose private keys are now public,
/// wherever the configured authority allowed one. A real such path needs the
/// intermediate's private key to sign its leaf; this one needs none, since
/// webpki asks its list of every certificate on the path, the leaf's first,
/// before it checks a signature, and the client checks the chain before the
/// handshake's signature over it: the stand-in signs its handshake with a
/// P-384 key of its own, the kind the distrusted key is, and under 0.103.15
/// was refused for that signature instead. The same authority's certificate
/// over a key the stand-in holds, beside it, is logged in to: the refusal is
/// the key's, not the authority's.
#[test]
fn an_openbao_whose_certificate_holds_a_distrusted_key_is_refused_by_name() {
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).expect("the authority's parameters");
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::DigitalSignature];
    p.distinguished_name.push(rcgen::DnType::CommonName, "OpenBao's authority");
    let ca = rcgen::CertifiedIssuer::self_signed(p, rcgen::KeyPair::generate().expect("a key")).expect("the authority");
    let leaf = |key: &dyn rcgen::PublicKeyData| {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).expect("OpenBao's parameters");
        p.subject_alt_names = vec![rcgen::SanType::IpAddress("127.0.0.1".parse().expect("an address"))];
        p.distinguished_name.push(rcgen::DnType::CommonName, "OpenBao");
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        p.signed_by(&key, &ca).expect("the authority signs OpenBao's certificate").der().clone()
    };
    let connect = |bao: &MockBao| {
        BaoClient::connect(BaoSettings {
            address: bao.address(),
            namespace: None,
            ca_pem: Some(ca.pem().into_bytes()),
            auth: BaoAuth::Token(Zeroizing::new("root".into())),
            timeout: Duration::from_secs(10),
        })
    };

    let own = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("a key");
    let trusted = MockBao::start_over(Duration::from_secs(3600), presenting(leaf(&own), &own));
    assert!(trusted.address().starts_with("https://"), "the stand-in is not served over https");
    if let Err(e) = connect(&trusted) {
        panic!("the control: an OpenBao its configured authority's certificate vouches for was refused: {e}");
    }

    let distrusted = rcgen::SubjectPublicKeyInfo::from_der(&DISTRUSTED_SPKI).expect("the distrusted key parses");
    let signer = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("a key");
    let bao = MockBao::start_over(Duration::from_secs(3600), presenting(leaf(&distrusted), &signer));
    match connect(&bao) {
        Ok(_) => panic!(
            "an OpenBao whose certificate holds a public key RUSTSEC-2026-0382 distrusts was logged in to: a chain \
             through a compromised authority's key verified"
        ),
        Err(BaoError::Unreachable(why)) => assert!(
            why.contains("a certificate on its chain holds a distrusted public key"),
            "refused, but not said for its key in words: {why}"
        ),
        Err(other) => panic!("refused, but not as a failure to reach it: {other}"),
    }
    assert!(bao.log().is_empty(), "a request reached an OpenBao whose certificate holds a distrusted key: {:?}", bao.log());
    // The stand-in counts a handshake once its side of it has failed too,
    // which can be just after the client gave up.
    let deadline = Instant::now() + Duration::from_secs(10);
    while bao.handshakes_failed() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(bao.handshakes_failed() >= 1, "the stand-in saw no handshake fail");
}

#[test]
fn a_certificate_is_signed_for_a_key_that_never_leaves_the_process() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let issued = engram_bao::issue(
        &client,
        &CertRequest {
            mount: "pki".into(),
            role: "engram".into(),
            common_name: "engram.internal".into(),
            alt_names: vec!["engram.internal".into(), "127.0.0.1".into()],
            ttl: Some("120s".into()),
        },
    )
    .expect("signed");
    assert_eq!(bao.private_keys_returned(), 0, "no answer carried a private key");
    assert!(bao.log().iter().any(|l| l == "POST pki/sign/engram"));
    assert!(!bao.log().iter().any(|l| l.starts_with("POST pki/issue")));
    assert!(issued.not_after_secs > 0);
    assert!(!format!("{issued:?}").contains("PRIVATE"), "Debug never prints the key");
    // The chain and the key form a usable server identity.
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(issued.chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .expect("a PEM chain");
    assert_eq!(chain.len(), 2, "the leaf and its issuer");
    let key = PrivateKeyDer::from_pem_slice(issued.key_pem.as_bytes()).expect("a PEM key");
    rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("the certificate matches its key");
}

#[test]
fn a_kv_reference_reads_one_field_and_a_missing_one_is_not_found() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.put_kv("engram", &[("password", "s3cr3t"), ("other", "x")]);
    let client = root(&bao);
    assert_eq!(&*client.kv_read("secret/data/engram", "password").expect("read"), b"s3cr3t");
    assert!(matches!(client.kv_read("secret/data/engram", "missing"), Err(BaoError::NotFound(_))));
    assert!(matches!(client.kv_read("secret/data/absent", "password"), Err(BaoError::NotFound(_))));
}

/// Column keys (security milestone §6.5) under OpenBao: the same ring, a
/// generation range of their own, each wrapped by the realm's Transit key —
/// and the realm's shred takes them with it.
#[test]
fn a_column_key_is_wrapped_by_openbao_and_goes_with_its_realm() {
    use engram_crypto::column::{self, Mode};
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, per_realm(&client) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("tenant key");
    let c = r.create_column_key(Realm(7), 0).expect("a column key");
    assert!(engram_crypto::is_column_epoch(c.epoch));
    let Some(KeyRow::Live { wrapped, .. }) = table.get(c).expect("get") else {
        panic!("a live row");
    };
    assert!(wrapped.bytes.starts_with(b"vault:v1:"), "wrapped by Transit, not by the tenant key");
    let mut s = r.column_sealer(c).expect("sealer");
    let v = column::seal_column(&mut s, Mode::Searchable, b"col", b"row", b"secret");
    r.evict(Realm(7));
    let key = r.key(c).expect("unwrapped through OpenBao");
    assert_eq!(column::open_column(&key, &v, b"row").expect("opens").expose(), b"secret");
    r.destroy_realm(Realm(7), 1).expect("shred");
    assert!(matches!(r.key(c), Err(KeyError::Destroyed(_))), "the column key went with the realm");
    assert!(!bao.has_key("engram-realm-7"));
}

/// The server's per-realm Transit custodian, with namespace 1 of realm 7
/// dropped once just before a column key of its graph is wrapped: a
/// `DROP NAMESPACE` recorded, and the namespace's Transit key deleted, after
/// the making of a column key looked at the namespace and before it wrapped
/// the key.
struct DroppedBeforeTheWrap {
    inner: Arc<TransitCustodian>,
    ring: std::sync::OnceLock<std::sync::Weak<KeyRing>>,
    armed: std::sync::atomic::AtomicBool,
}

impl Custodian for DroppedBeforeTheWrap {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<engram_crypto::WrappedKey, KeyError> {
        let column = id.ns == Some(Namespace(1)) && engram_crypto::is_column_epoch(id.epoch);
        if column && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let ring = self.ring.get().and_then(std::sync::Weak::upgrade).expect("the ring");
            ring.drop_namespace(Realm(7), Namespace(1), &[], 1).expect("the drop");
        }
        self.inner.wrap(id, material)
    }
    fn unwrap(&self, id: KeyId, wrapped: &engram_crypto::WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.inner.unwrap(id, wrapped)
    }
    fn destroy(&self, id: KeyId) -> Result<(), KeyError> {
        self.inner.destroy(id)
    }
    fn destroy_realm(&self, realm: Realm) -> Result<(), KeyError> {
        self.inner.destroy_realm(realm)
    }
    fn is_remote(&self) -> bool {
        self.inner.is_remote()
    }
}

/// A `DROP NAMESPACE` recorded while a column key of its graph is being made
/// — after the making looked at the namespace and found it live, before it
/// wrapped the key — has the namespace's Transit key deleted before the
/// wrap, and the wrap makes it again: OpenBao's Transit makes a key at its
/// first use. Nothing deleted it after that, so the dropped namespace's
/// Transit key outlived its drop (the review of remediation plan L-864). The
/// making looks at the namespace again once the key is made, and, finding
/// it dropped, destroys the new key, has the namespace's Transit key deleted
/// again, and refuses.
#[test]
fn a_column_key_made_while_its_namespace_drops_leaves_no_transit_key_behind() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let table = Arc::new(MemoryKeyTable::new());
    let custodian = Arc::new(DroppedBeforeTheWrap {
        inner: per_realm(&client),
        ring: std::sync::OnceLock::new(),
        armed: std::sync::atomic::AtomicBool::new(false),
    });
    let r = Arc::new(ring(&table, Arc::clone(&custodian) as Arc<dyn Custodian>));
    custodian.ring.set(Arc::downgrade(&r)).expect("set once");
    r.provision(Realm(7), 0).expect("provision");
    r.sealer_in(Realm(7), Namespace(1), 0).expect("the namespace's first write keys it");
    assert!(bao.has_key("engram-realm-7-ns-1"), "the fixture: the namespace's Transit key");

    custodian.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let made = r.create_column_key_in(Realm(7), Namespace(1), None, 2);
    assert!(
        matches!(made, Err(KeyError::Destroyed(_))),
        "a column key made while its namespace was dropped was not refused: {made:?}"
    );
    assert!(r.is_namespace_dropped(Realm(7), Namespace(1)).expect("asks"), "the fixture: the drop landed");
    assert!(
        !bao.has_key("engram-realm-7-ns-1"),
        "the dropped namespace's Transit key, made again by the wrap, outlived the drop"
    );
    let column = KeyId::column(Realm(7), Namespace(1), KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    assert!(r.is_destroyed(column).expect("asks"), "the column key made while the namespace dropped is live");
    assert!(bao.has_key("engram-realm-7"), "the realm's Transit key was deleted with the namespace's");
}

/// The boot's move of a column key made in the realm's shape by an earlier
/// build (remediation plan L-864) rewraps it under its graph's namespace's
/// Transit key, through OpenBao, not only under a local keystore: a key-table
/// backup taken after the move, and then the namespace's drop, leave the
/// moved key unwrapping from nothing — while the realm's own key, and the
/// same column key in a backup taken before the move, under the realm's
/// Transit key, still unwrap (the book's note on backups from before the
/// move).
#[test]
fn a_column_key_moved_under_its_namespace_goes_with_its_drop_from_a_backup_taken_after_the_move() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let client = root(&bao);
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, per_realm(&client));
    let epoch = r.provision(Realm(7), 0).expect("provision").epoch;
    let one = Namespace(1);
    r.sealer_in(Realm(7), one, 0).expect("the namespace's first write keys it");
    let old = r.create_column_key(Realm(7), 0).expect("a column key as an earlier build made it");
    let before_the_move = table.get(old).expect("get").expect("a row");
    use engram_crypto::column::{Mode, open_column, seal_column};
    let sealed = seal_column(&mut r.column_sealer(old).expect("a sealer"), Mode::Randomized, b"c", b"r", b"kept");

    assert!(r.move_column_key(Realm(7), one, old.epoch, 1).expect("the move"), "nothing was moved");
    let moved = KeyId::column(Realm(7), one, old.epoch);
    let key = r.key(moved).expect("the moved key");
    assert_eq!(open_column(&key, &sealed, b"r").expect("it opens").expose(), b"kept", "the move changed the key");
    let own = KeyId::namespace(Realm(7), one);
    let backup: Vec<(KeyId, KeyRow)> = [id(7, epoch.0), own, moved]
        .iter()
        .map(|&k| (k, table.get(k).expect("get").expect("a row")))
        .collect();
    r.drop_namespace(Realm(7), one, &[moved], 2).expect("the drop");
    assert!(!bao.has_key("engram-realm-7-ns-1"), "the drop deleted the namespace's Transit key");

    let restored = Arc::new(MemoryKeyTable::new());
    for (k, row) in &backup {
        restored.put(*k, row.clone()).expect("restore");
    }
    let from_backup = ring(&restored, per_realm(&client));
    let unwrapped = from_backup.key(moved).map(|_| "unwrapped");
    assert!(
        matches!(unwrapped, Err(KeyError::Unavailable { .. })),
        "the moved column key unwraps from a backup taken after the move, once its namespace is dropped: {unwrapped:?}"
    );
    assert!(from_backup.key(id(7, epoch.0)).is_ok(), "the realm's own key unwraps from the same backup");

    let earlier = Arc::new(MemoryKeyTable::new());
    earlier.put(old, before_the_move).expect("restore");
    assert!(
        ring(&earlier, per_realm(&client)).key(old).is_ok(),
        "the control: a backup from before the move holds the key under the realm's Transit key"
    );
}

/// The stand-in holds a login's token to the policy its role carries, as
/// OpenBao does — a path no stanza names, a capability the stanza lacks, a
/// parameter its `allowed_parameters` does not list: each answered `403` and
/// recorded — and holds a static token to nothing; and an AppRole secret id
/// minted for one login is used up by it. What the custodian change's and a
/// copy's least-policy cases rest on: a stand-in that granted everything
/// would pass them all. Transit's own check for a key, which the change asks
/// before it wraps, is refused as what it is, never taken for an answer.
#[test]
fn the_stand_in_holds_a_token_to_its_policy_and_a_single_use_secret_id_to_one_login() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.create_key("engram-realm-7");
    bao.create_key("engram-realm-8");
    bao.add_approle("engram", "engram-secret");
    bao.add_approle_single_use("bench", "minted-once");
    bao.grant_only(mock::policy(
        r#"
# Realm 7's key by its exact path, as a copy's policy names each key.
path "transit/keys/engram-realm-7" {
  capabilities = ["update"]
  allowed_parameters = { "type" = ["aes256-gcm96"] }
}
path "transit/encrypt/engram-realm-7" { capabilities = ["update"] }
path "transit/decrypt/engram-realm-*" { capabilities = ["update"] }
"#,
    ));
    let login = |role: &str, secret: &str| {
        BaoClient::connect(settings(
            &bao,
            BaoAuth::AppRole {
                mount: "approle".into(),
                role_id: role.into(),
                secret_id: SecretId::fixed(Zeroizing::new(secret.into())),
            },
        ))
    };
    let client = login("engram", "engram-secret").expect("a login");
    let transit = per_realm(&client);
    let w = transit.wrap(id(7, 2), &KeyMaterial::new([7u8; 32])).expect("a wrap the policy grants");
    assert_eq!(transit.unwrap(id(7, 2), &w).expect("an unwrap it grants").expose(), &[7u8; 32]);
    assert_eq!(bao.refused_by_policy(), Vec::<String>::new());

    // Realm 8's key is granted for decrypt alone: its making is refused.
    assert!(transit.wrap(id(8, 2), &KeyMaterial::new([8u8; 32])).is_err(), "a wrap the policy does not grant");
    // A parameter `allowed_parameters` does not list.
    let exported = client.request("POST", "transit/keys/engram-realm-7", Some(serde_json::json!({ "exportable": true })));
    assert!(exported.is_err(), "a parameter the stanza does not allow was let through");
    // `read` is not granted, so whether a key is there is not answered.
    assert!(transit.has_key("engram-realm-7").is_err(), "a refused read was taken for an answer");
    // Each refused twice: the client logs in again on a denial and retries.
    let refused: std::collections::BTreeSet<String> = bao.refused_by_policy().into_iter().collect();
    assert_eq!(
        refused,
        [
            "POST transit/keys/engram-realm-8".to_string(),
            "POST transit/keys/engram-realm-7".to_string(),
            "GET transit/keys/engram-realm-7".to_string(),
        ]
        .into_iter()
        .collect(),
        "each request outside the policy is refused and recorded"
    );

    // A secret id minted for one login is used up by it.
    login("bench", "minted-once").expect("the one login");
    assert!(login("bench", "minted-once").is_err(), "a second login with a secret id minted for one");
    assert_eq!(bao.logins_refused(), vec!["POST auth/approle/login".to_string()]);

    // A static token is held to nothing.
    let root = per_realm(&root(&bao));
    assert!(root.has_key("engram-realm-8").expect("root reads the key"), "root is held to the policy");
    assert!(!root.has_key("engram-realm-9").expect("a 404 is an answer"), "a missing key was taken for one there");
}

/// The stand-in applies one rule to a path, as OpenBao does across the
/// policies a token carries: the stanzas with the path's exact name when
/// there are any, and otherwise those of the highest-priority pattern that
/// names it — the one whose first `+` or `*` comes later, then one not
/// ending in `*`, fewer `+`, the longer, the lexicographically smaller. The
/// stanzas of that one pattern, from every policy, are joined, a `deny`
/// among them refusing the path; a stanza of a pattern that loses, its
/// `deny` included, is not consulted. A stand-in that refused a path for a
/// `deny` anywhere would pass a policy OpenBao lets through.
#[test]
fn the_stand_in_applies_one_rule_to_a_path_as_openbao_does() {
    let bao = MockBao::start(Duration::from_secs(3600));
    for key in ["engram-realm-7", "engram-realm-8", "engram-realm-9"] {
        bao.create_key(key);
    }
    bao.add_approle("engram", "engram-secret");
    let policies = [
        r#"
path "transit/keys/engram-realm-*" { capabilities = ["read"] }
path "transit/keys/+/rotate" { capabilities = ["update"] }
path "transit/keys/engram-realm-8" { capabilities = ["deny"] }
path "transit/encrypt/engram-realm-9" { capabilities = ["update"] }
"#,
        r#"
path "transit/keys/+" { capabilities = ["deny"] }
path "transit/encrypt/engram-realm-9" { capabilities = ["deny"] }
path "transit/decrypt/engram-realm-*" { capabilities = ["update"] }
"#,
        r#"
path "transit/decrypt/engram-realm-*" { capabilities = ["read"] }
"#,
    ];
    bao.grant_only(policies.iter().flat_map(|p| mock::policy(p)).collect());
    let client = BaoClient::connect(settings(
        &bao,
        BaoAuth::AppRole {
            mount: "approle".into(),
            role_id: "engram".into(),
            secret_id: SecretId::fixed(Zeroizing::new("engram-secret".into())),
        },
    ))
    .expect("a login");
    let refused = |method: &str, path: &str| bao.refused_by_policy().contains(&format!("{method} {path}"));
    let ask = |method: &str, path: &str| {
        let _ = client.request(method, path, None);
        !refused(method, path)
    };
    // The glob's `*` comes after `+`'s place in `transit/keys/+`: the glob
    // applies, and the deny of the other pattern is not consulted.
    assert!(ask("GET", "transit/keys/engram-realm-7"), "a deny of a pattern of lower priority refused the path");
    // An exact path before any pattern, its deny with it.
    assert!(!ask("GET", "transit/keys/engram-realm-8"), "a deny by the exact path was passed over for the glob");
    // The glob reaches a key's rotation, and outranks `transit/keys/+/rotate`,
    // whose `+` comes earlier: the glob grants no update, so it is refused.
    assert!(!ask("POST", "transit/keys/engram-realm-7/rotate"), "a pattern of lower priority granted the path");
    // One pattern in two policies is joined, and a deny in either refuses it.
    assert!(!ask("POST", "transit/encrypt/engram-realm-9"), "a deny of the same exact path in another policy was not joined");
    // Joined across policies: `update` from one, `read` from the other.
    assert!(ask("POST", "transit/decrypt/engram-realm-7"), "one policy's capability of the same pattern was lost");
    assert!(ask("GET", "transit/decrypt/engram-realm-7"), "another policy's capability of the same pattern was not joined");
}

/// A request the policy refuses, under an AppRole secret id minted for one
/// login, is named by its method and path (ledger L-2090). The client logs
/// in again on a `403` "permission denied" and retries, for a token that
/// expired between renewals; under a single-use secret id that second login
/// fails, and the error said only that the login failed, not what the policy
/// refused.
#[test]
fn a_refused_request_under_a_single_use_secret_id_is_named_by_its_method_and_path() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.create_key("engram-realm-7");
    bao.add_approle_single_use("bench", "minted-once");
    bao.grant_only(mock::policy(
        r#"
path "transit/encrypt/engram-realm-7" { capabilities = ["update"] }
"#,
    ));
    let client = BaoClient::connect(settings(
        &bao,
        BaoAuth::AppRole {
            mount: "approle".into(),
            role_id: "bench".into(),
            secret_id: SecretId::fixed(Zeroizing::new("minted-once".into())),
        },
    ))
    .expect("the one login");
    let refused = client
        .request("POST", "transit/keys/engram-realm-8", Some(serde_json::json!({ "type": "aes256-gcm96" })))
        .expect_err("a request outside the policy");
    let said = refused.to_string();
    assert!(
        said.contains("POST transit/keys/engram-realm-8") && said.contains("permission denied"),
        "the error does not name the request the policy refused: {said}"
    );
    assert!(matches!(refused, BaoError::Denied(_)), "{refused:?}");
    // The retry's login was tried, and refused, once.
    assert_eq!(bao.logins_refused(), vec!["POST auth/approle/login".to_string()]);
    assert!(
        bao.refused_by_policy().contains(&"POST transit/keys/engram-realm-8".to_string()),
        "{:?}",
        bao.refused_by_policy()
    );
}
