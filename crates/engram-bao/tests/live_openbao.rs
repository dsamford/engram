#![allow(clippy::disallowed_methods)]
//! The Transit custodian against a REAL OpenBao — the check that the
//! stand-in the other tests use behaves as the server does. It runs when
//! `ENGRAM_TEST_BAO_ADDR` names one, with `ENGRAM_TEST_BAO_TOKEN` (a token
//! allowed to create, read, use and delete `transit/keys/engram-live-*`, and
//! to list the mount's keys) and, for https, `ENGRAM_TEST_BAO_CA` (a PEM
//! file); `ENGRAM_TEST_BAO_TRANSIT` names the Transit mount when it is not
//! `transit`, and `ENGRAM_TEST_BAO_NAMESPACE` the namespace, if one is used.
//! Otherwise it says SKIP, loudly: a live test that passes silently by not
//! running is the failure this project is organised against.
//!
//! Every Transit key a test makes is deleted when it ends, however it ends,
//! by a guard over the test's own prefix (`support/live_bao.rs`): the keys
//! the test names are deleted by name, and the mount's list is swept for any
//! other key under the prefix. The sweep needs `list` on the mount's keys; a
//! token without it is said, never taken for an empty mount. Each test has a
//! prefix of its own, none the start of another's, since the tests run side
//! by side in one process and one test's sweep must not take another's keys.
//!
//! The key table's generation, which a server whose keys OpenBao wraps
//! records in a KV version 2 secret with check-and-set (remediation plan
//! L-1225), is checked too when `ENGRAM_TEST_BAO_KV` names that KV mount
//! (`secret` on a `bao server -dev`), the token being allowed to write, read
//! and delete `<mount>/data/engram-live-*` and its metadata. Unset, that test
//! says SKIP.
//!
//! The server's paths through the same custodian — a keystore backup verified
//! through a live Transit key, and a key miss while the path to OpenBao is
//! cut — are `engram-server`'s `custodian_paths_against_a_live_openbao`, and
//! the shipped server over a live OpenBao is `openbao_end_to_end`'s live
//! cases. Both read the same variables.

#[path = "support/live_bao.rs"]
mod live_bao;

use std::sync::Arc;

use engram_bao::{BaoClient, BaoError, TransitCustodian, TransitKey};
use engram_crypto::{
    COLUMN_EPOCHS, Custodian, KeyEpoch, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyRow, KeyTable,
    MemoryKeyTable, Secret, SystemKeyRng,
};
use engram_key::{Namespace, Realm};
use serde_json::json;

#[test]
fn transit_on_a_live_openbao_wraps_binds_and_shreds_as_the_stand_in_does() {
    let Some(live) = live_bao::from_env() else {
        return;
    };
    // A prefix of this test's own: the bare `engram-live-<pid>-` would begin
    // the dropped-namespace test's, whose keys its sweep would take.
    let prefix = format!("engram-live-{}-wrap-", std::process::id());
    let _leftovers = live.leftovers(&prefix, &[format!("{prefix}7"), format!("{prefix}7-ns-1")]);
    let transit = TransitCustodian::new(
        Arc::clone(&live.client),
        "bao",
        live.mount.clone(),
        TransitKey::PerRealm { prefix: prefix.clone() },
    );
    let id = |r: u32, e: u32| KeyId::new(Realm(r), KeyEpoch(e));
    // A namespace's own key, under a Transit key of its own that its drop
    // deletes (remediation plan NEW-3): the realm's keys are untouched.
    let ns = KeyId::namespace(Realm(7), Namespace(1));
    let wn = transit.wrap(ns, &KeyMaterial::new([8u8; 32])).expect("wrap a namespace's key");
    let w = transit.wrap(id(7, 1), &KeyMaterial::new([7u8; 32])).expect("wrap");
    transit.destroy(ns).expect("the drop deletes the namespace's Transit key");
    transit.destroy(ns).expect("a second destroy of a namespace whose Transit key is gone succeeds");
    assert!(
        matches!(transit.unwrap(ns, &wn), Err(KeyError::Unavailable { .. })),
        "after the drop the namespace's wrapping opens nothing"
    );
    assert!(w.bytes.starts_with(b"vault:v"), "a Transit ciphertext");
    assert_eq!(transit.unwrap(id(7, 1), &w).expect("unwrap").expose(), &[7u8; 32]);
    assert_eq!(
        transit.unwrap(id(7, 2), &w).err(),
        Some(KeyError::Refused),
        "OpenBao refuses a wrapping moved to another generation"
    );
    transit.destroy_realm(Realm(7)).expect("the shred deletes the realm's Transit key");
    // A shred's completion asked again — after a crash, or re-applied to a
    // restored key table — finds the key gone, which OpenBao says with a
    // 400 to the config and the delete: that is the answer it wants.
    transit
        .destroy_realm(Realm(7))
        .expect("a second destroy of a realm whose Transit key is gone succeeds");
    assert!(
        matches!(transit.unwrap(id(7, 1), &w), Err(KeyError::Unavailable { .. })),
        "after the shred the wrapping opens nothing — and says unavailable, not destroyed"
    );
}

/// The live form of `openbao.rs`'s
/// `a_dropped_namespaces_key_does_not_unwrap_from_a_key_table_backed_up_before_the_drop`
/// (remediation plan NEW-3, F169): the key ring's drop of a namespace deletes
/// the namespace's own Transit key on a real OpenBao, which then reads 404,
/// so a key table backed up before the drop no longer unwraps the namespace's
/// key. The sibling namespace's Transit key and the realm's are untouched:
/// the sibling's key still decrypts, live and from the same backup. A drop
/// asked again finds the key gone, which is done, and the realm's shred then
/// deletes the rest.
#[test]
fn a_dropped_namespaces_transit_key_is_deleted_on_a_live_openbao() {
    let Some(live) = live_bao::from_env() else {
        return;
    };
    let prefix = format!("engram-live-{}-drop-", std::process::id());
    let realm_key = format!("{prefix}7");
    let (dropped_key, sibling_key) = (format!("{prefix}7-ns-1"), format!("{prefix}7-ns-2"));
    let _leftovers = live.leftovers(&prefix, &[realm_key.clone(), dropped_key.clone(), sibling_key.clone()]);
    let custodian = || -> Arc<dyn Custodian> {
        Arc::new(TransitCustodian::new(
            Arc::clone(&live.client),
            "bao",
            live.mount.clone(),
            TransitKey::PerRealm { prefix: prefix.clone() },
        ))
    };
    let ring = |table: &Arc<MemoryKeyTable>| {
        KeyRing::new(
            custodian(),
            Arc::clone(table) as Arc<dyn KeyTable>,
            Arc::new(SystemKeyRng::new()),
            KeyRingConfig::default(),
        )
    };
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table);
    let epoch = r.provision(Realm(7), 0).expect("provision").epoch;
    let (one, two) = (Namespace(1), Namespace(2));
    let seal = |ns: Namespace, v: &[u8]| {
        r.sealer_in(Realm(7), ns, 0)
            .expect("the namespace's first write keys it")
            .seal(&Secret::new(v.to_vec()))
    };
    let (env1, env2) = (seal(one, b"one"), seal(two, b"two"));
    let ids = [KeyId::new(Realm(7), epoch), KeyId::namespace(Realm(7), one), KeyId::namespace(Realm(7), two)];
    let backup: Vec<(KeyId, KeyRow)> = ids
        .iter()
        .map(|&k| (k, table.get(k).expect("get").expect("a row")))
        .collect();
    for k in [&realm_key, &dropped_key, &sibling_key] {
        if let Err(e) = live.read_key(k) {
            panic!("the control: {k} does not read on the live OpenBao before the drop: {e}");
        }
    }

    r.drop_namespace(Realm(7), one, &[], 1).expect("the drop");
    match live.read_key(&dropped_key) {
        Err(BaoError::NotFound(_)) => {}
        other => panic!(
            "the dropped namespace's Transit key {dropped_key} still reads on the live OpenBao, not 404: {other:?}"
        ),
    }
    for (k, whose) in [(&sibling_key, "the sibling namespace's"), (&realm_key, "the realm's")] {
        if let Err(e) = live.read_key(k) {
            panic!("{whose} Transit key {k} went with namespace 1's drop: {e}");
        }
    }
    r.evict(Realm(7));
    let sibling = r
        .key(KeyId::in_namespace(Realm(7), two, epoch))
        .map(|k| engram_crypto::open_bound(&k, &env2, &[]).map(|s| s.expose().to_vec()));
    assert!(
        matches!(&sibling, Ok(Ok(v)) if v == b"two"),
        "the sibling namespace's key does not decrypt through the live OpenBao after the drop: {sibling:?}"
    );

    // The key table as a backup from before the drop holds it.
    let restored = Arc::new(MemoryKeyTable::new());
    for (k, row) in backup {
        restored.put(k, row).expect("restore");
    }
    let from_backup = ring(&restored);
    let opened_in = |ns: Namespace, env: &[u8]| {
        from_backup
            .key(KeyId::in_namespace(Realm(7), ns, epoch))
            .map(|k| engram_crypto::open_bound(&k, env, &[]).map(|s| s.expose().to_vec()))
    };
    let own = from_backup.key(KeyId::namespace(Realm(7), one)).map(|_| ());
    assert!(
        matches!(own, Err(KeyError::Unavailable { .. })),
        "the dropped namespace's own key unwraps from a backup taken before the drop, or reads as a shred: {own:?}"
    );
    let dropped = opened_in(one, &env1);
    assert!(
        !matches!(dropped, Ok(Ok(_))),
        "a key-table backup from before the drop opened the dropped namespace's values: {dropped:?}"
    );
    let kept = opened_in(two, &env2);
    assert!(
        matches!(&kept, Ok(Ok(v)) if v == b"two"),
        "the sibling namespace's key does not decrypt from the backup: {kept:?}"
    );

    // A drop resumed after a crash, or re-applied by a key table's ledger to
    // a copy restored from before it, finds the Transit key gone: done.
    custodian()
        .destroy(KeyId::namespace(Realm(7), one))
        .expect("Transit's destroy of a namespace whose key is gone succeeds");
    // The realm's shred deletes the sibling's Transit key and the realm's.
    r.destroy_realm(Realm(7), 2).expect("the shred");
    for k in [&realm_key, &sibling_key] {
        let read = live.read_key(k);
        assert!(matches!(read, Err(BaoError::NotFound(_))), "{k} outlived the realm's shred: {read:?}");
    }
}

/// A graph's column keys are wrapped under its namespace's Transit key, not
/// its realm's (remediation plan L-864): a column key's own destroy is its
/// tombstone and leaves that Transit key to the graph's other keys, and the
/// namespace's drop deletes it, so a key table backed up before the drop
/// opens none of the graph's column keys, while the realm's keys still
/// unwrap. As the stand-in's `openbao.rs` holds it.
#[test]
fn a_graphs_column_keys_are_wrapped_under_its_namespaces_transit_key_on_a_live_openbao() {
    let Some(live) = live_bao::from_env() else {
        return;
    };
    // A prefix of this test's own, the start of no other test's.
    let run = format!("engram-live-{}-columns-", std::process::id());
    let _leftovers = live.leftovers(&run, &[format!("{run}7"), format!("{run}7-ns-1")]);
    let transit = TransitCustodian::new(
        Arc::clone(&live.client),
        "bao",
        live.mount.clone(),
        TransitKey::PerRealm { prefix: run.clone() },
    );
    let first = COLUMN_EPOCHS.start;
    let salary = KeyId::column(Realm(7), Namespace(1), KeyEpoch(first));
    let pin = KeyId::column(Realm(7), Namespace(1), KeyEpoch(first + 1));
    let realms = KeyId::new(Realm(7), KeyEpoch(1));
    let ws = transit.wrap(salary, &KeyMaterial::new([1u8; 32])).expect("wrap a column key");
    let wp = transit.wrap(pin, &KeyMaterial::new([2u8; 32])).expect("wrap another column key of the graph");
    let wr = transit.wrap(realms, &KeyMaterial::new([3u8; 32])).expect("wrap a key of the realm");
    let named = |name: String| live.read_key(&name);
    assert!(
        named(format!("{run}7-ns-1")).is_ok(),
        "the graph's column keys made no Transit key of its namespace's: they were wrapped under the realm's"
    );
    assert_eq!(
        transit.unwrap(pin, &ws).err(),
        Some(KeyError::Refused),
        "OpenBao opened one column key's wrapping as another column generation's"
    );

    // A column key's drop is its tombstone: the namespace's Transit key stays.
    transit.destroy(salary).expect("a column key's destroy");
    assert!(named(format!("{run}7-ns-1")).is_ok(), "a column key's destroy deleted its namespace's Transit key");
    assert_eq!(transit.unwrap(pin, &wp).expect("unwrap").expose(), &[2u8; 32]);

    // The namespace's drop deletes it, and every column key of the graph with
    // it; the realm's keys are untouched.
    transit.destroy(KeyId::namespace(Realm(7), Namespace(1))).expect("the namespace's drop");
    for (what, id, w) in [("a column key", salary, &ws), ("another column key", pin, &wp)] {
        assert!(
            matches!(transit.unwrap(id, w), Err(KeyError::Unavailable { .. })),
            "after the namespace's drop {what} of its graph still opens"
        );
    }
    assert_eq!(
        transit.unwrap(realms, &wr).expect("the realm's key after the namespace's drop").expose(),
        &[3u8; 32]
    );
    transit.destroy_realm(Realm(7)).expect("the shred deletes this run's realm key");
}

/// The key table's generation is recorded in a KV version 2 secret with
/// check-and-set (remediation plan L-1225), and the client reads OpenBao's
/// answers as the stand-in gives them: a secret never written has nothing to
/// read at version 0; a write naming the version it read is made, and one
/// naming another is refused as a check-and-set; and `bao kv delete`, the
/// default delete, leaves nothing to read and keeps the version, which the
/// next write must name.
#[test]
fn a_check_and_set_secret_on_a_live_openbao_is_read_and_refused_as_the_stand_in_answers() {
    let Some(live) = live_bao::from_env() else {
        return;
    };
    let client = &live.client;
    let Ok(kv) = std::env::var("ENGRAM_TEST_BAO_KV") else {
        eprintln!("SKIP: ENGRAM_TEST_BAO_KV is not set, so no check-and-set secret was exercised on the live OpenBao");
        return;
    };
    let name = format!("engram-live-{}-key-table", std::process::id());
    let data = format!("{kv}/data/{name}");
    /// The secret's every version, deleted however the test ends.
    struct Gone<'a>(&'a BaoClient, String);
    impl Drop for Gone<'_> {
        fn drop(&mut self) {
            let _ = self.0.request("DELETE", &self.1, None);
        }
    }
    let _gone = Gone(client, format!("{kv}/metadata/{name}"));

    let never = client.kv_read_versioned(&kv, &name).expect("read a secret never written");
    assert_eq!((never.fields.is_none(), never.version), (true, 0), "a secret never written: {never:?}");
    let written = client.kv_write_cas(&kv, &name, json!({ "generation": "1" }), 0).expect("the first write, naming 0");
    assert_eq!(written, 1);
    let moved = client.kv_write_cas(&kv, &name, json!({ "generation": "9" }), 0);
    assert!(
        matches!(&moved, Err(BaoError::Refused(d)) if d.contains("check-and-set")),
        "a write naming a version the secret has moved past was not refused as a check-and-set: {moved:?}"
    );
    let read = client.kv_read_versioned(&kv, &name).expect("read the secret");
    assert_eq!(read.version, 1);
    assert_eq!(read.fields.and_then(|f| f.get("generation").cloned()), Some(json!("1")));

    // `bao kv delete`: the newest version's data goes, and its version stays.
    client.request("DELETE", &data, None).expect("delete the newest version");
    let deleted = client.kv_read_versioned(&kv, &name).expect("read a secret whose newest version was deleted");
    assert_eq!(
        (deleted.fields.is_none(), deleted.version),
        (true, 1),
        "a deleted secret does not read as nothing at the version its delete kept: {deleted:?}"
    );
    assert!(
        client.kv_write_cas(&kv, &name, json!({ "generation": "2" }), 0).is_err(),
        "a write naming 0 was made over a deleted secret's kept version"
    );
    let afresh = client.kv_write_cas(&kv, &name, json!({ "generation": "2" }), deleted.version);
    assert_eq!(afresh.expect("written afresh at the version the delete kept"), 2);
}
