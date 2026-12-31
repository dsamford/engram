#![allow(clippy::disallowed_methods)]
//! The key ring (security milestone §6.1–§6.2, step 2): random tenant keys,
//! wrapped by a custodian, with rotation, destruction and durable nonce
//! streams — and the fail-closed taxonomy that keeps "cannot answer" from ever
//! reading as "destroyed".

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this binary's
// measurements built for musl, whose system allocator is a single arena:
// concurrent allocation serialises on its lock (engram-server's Cargo.toml),
// so a figure taken on it would not be the server's. musl-only, as in
// `engram-server`; `build-v12-pod.sh` refuses a measurement binary built
// without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeSet;
use std::sync::Arc;

use engram_crypto::{
    Custodian, KeyEpoch, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyRow, KeyTable,
    LocalCustodian, MemoryKeyTable, OpenOutcome, Secret, ShredRecord, SystemKeyRng, WrappedKey,
};
use engram_key::Realm;

fn rng() -> Arc<SystemKeyRng> {
    Arc::new(SystemKeyRng::new())
}

fn custodian(roots: &[(u32, u8)]) -> Arc<LocalCustodian> {
    Arc::new(LocalCustodian::new(
        roots.iter().map(|(e, b)| (*e, [*b; 32])).collect(),
        rng(),
    ))
}

fn ring(table: &Arc<MemoryKeyTable>, c: Arc<dyn Custodian>) -> KeyRing {
    KeyRing::new(
        c,
        Arc::clone(table) as Arc<dyn KeyTable>,
        rng(),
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
fn a_provisioned_realm_seals_and_opens_through_the_ring() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let id = r.provision(Realm(3), 1_000).expect("provision");
    assert_eq!(id.epoch, KeyEpoch(1));
    assert_eq!(r.provision(Realm(3), 2_000).expect("idempotent"), id);
    let mut s = r.sealer(Realm(3)).expect("sealer");
    let env = s.seal(&Secret::new(b"row".to_vec()));
    assert_eq!(opened(r.open(Realm(3), &env, &[]).expect("open")), b"row");
    // The wrapped row is ciphertext under the custodian, not the key.
    let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("get") else {
        panic!("a live row");
    };
    assert_eq!(wrapped.custodian, "keystore");
}

/// Rotation changes what NEW writes use; everything older keeps opening.
#[test]
fn rotation_does_not_orphan_data_sealed_under_the_previous_epoch() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    r.provision(Realm(1), 0).expect("provision");
    let old = r.sealer(Realm(1)).expect("sealer").seal(&Secret::new(b"gen 1".to_vec()));
    assert_eq!(r.rotate(Realm(1), 10).expect("rotate"), KeyEpoch(2));
    let new = r.sealer(Realm(1)).expect("sealer").seal(&Secret::new(b"gen 2".to_vec()));
    assert_eq!(engram_crypto::envelope_key_epoch(&old), Some(KeyEpoch(1)));
    assert_eq!(engram_crypto::envelope_key_epoch(&new), Some(KeyEpoch(2)));
    assert_eq!(opened(r.open(Realm(1), &old, &[]).expect("old")), b"gen 1");
    assert_eq!(opened(r.open(Realm(1), &new, &[]).expect("new")), b"gen 2");
}

/// What a holder of a realm's current generation watches: the count moves
/// with every key created or destroyed, and with nothing else.
#[test]
fn the_key_change_count_moves_with_every_key_created_or_destroyed() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let start = r.key_changes();
    let id = r.provision(Realm(1), 0).expect("provision");
    let provisioned = r.key_changes();
    assert!(provisioned > start, "a provision moves it");
    r.provision(Realm(1), 1).expect("idempotent");
    r.key(id).expect("key");
    r.sealer(Realm(1)).expect("sealer");
    r.evict(Realm(1));
    assert_eq!(r.key_changes(), provisioned, "using, sealing and evicting a key change no key");
    r.rotate(Realm(1), 2).expect("rotate");
    let rotated = r.key_changes();
    assert!(rotated > provisioned, "a rotation moves it");
    r.destroy(id, 3).expect("destroy");
    assert!(r.key_changes() > rotated, "a destroy moves it");
}

/// The shred: a destroyed generation's envelopes report Shredded — distinct
/// from a corrupt envelope — while every other generation is untouched, and
/// the unwrapped key is gone from the process.
#[test]
fn a_destroyed_epoch_shreds_its_ciphertext_and_leaves_the_next_epoch_readable() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    r.provision(Realm(5), 0).expect("provision");
    let gen1 = r.sealer(Realm(5)).expect("s").seal(&Secret::new(b"one".to_vec()));
    r.rotate(Realm(5), 1).expect("rotate");
    let gen2 = r.sealer(Realm(5)).expect("s").seal(&Secret::new(b"two".to_vec()));
    let id1 = KeyId::new(Realm(5), KeyEpoch(1));
    r.destroy(id1, 2).expect("destroy");
    assert!(!r.resident().contains(&id1), "the process no longer holds it");
    match r.open(Realm(5), &gen1, &[]).expect("answers") {
        OpenOutcome::Shredded(id) => assert_eq!(id, id1),
        other => panic!("expected Shredded, got {other:?}"),
    }
    assert_eq!(opened(r.open(Realm(5), &gen2, &[]).expect("gen 2")), b"two");
    assert_eq!(
        table.get(id1).expect("get"),
        Some(KeyRow::Destroyed { destroyed_at_ms: 2 }),
        "a tombstone, carrying no key material"
    );
    // And a corrupt envelope is Refused, not Shredded.
    let mut bad = gen2.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(matches!(r.open(Realm(5), &bad, &[]), Ok(OpenOutcome::Refused)));
}

#[test]
fn a_destroyed_tenant_is_not_silently_re_provisioned() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    r.provision(Realm(8), 0).expect("provision");
    r.provision(Realm(9), 0).expect("a neighbour");
    assert!(!r.is_shredded(Realm(8)).expect("asks"));
    assert!(!r.is_shredded(Realm(10)).expect("a realm never provisioned is not shredded"));
    assert_eq!(r.destroy_realm(Realm(8), 1).expect("shred"), 1);
    assert!(r.is_shredded(Realm(8)).expect("asks"));
    assert_eq!(
        r.shredded_realms().expect("lists"),
        vec![Realm(8)],
        "a restarted server learns which tenants it must refuse from the keys"
    );
    assert!(
        matches!(r.provision(Realm(8), 2), Err(KeyError::Destroyed(_))),
        "a shredded tenant stays shredded"
    );
    // Not even a rotation keys it again (remediation plan NEW-8): the shred is
    // recorded, and a record a rotation could lift would give a shred a crash
    // interrupted its live generations back. A shredded realm's id is retired.
    assert!(matches!(r.rotate(Realm(8), 3), Err(KeyError::Destroyed(_))));
    assert!(matches!(r.stable_key(Realm(8), 3), Err(KeyError::Destroyed(_))));
    assert!(r.is_shredded(Realm(8)).expect("asks"));
    assert!(!r.is_shredded(Realm(9)).expect("asks"), "the neighbour is not");
}

/// An outage is Unavailable — retryable — and never Destroyed: a network blip
/// that read as a shred would delete a tenant.
#[test]
fn an_unreachable_key_provider_is_unavailable_never_destroyed() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    r.provision(Realm(2), 0).expect("provision");
    let env = r.sealer(Realm(2)).expect("s").seal(&Secret::new(b"v".to_vec()));
    r.evict(Realm(2));

    table.set_offline(true);
    match r.open(Realm(2), &env, &[]) {
        Err(KeyError::Unavailable { .. }) => {}
        other => panic!("an offline table must be Unavailable, got {other:?}"),
    }
    assert!(matches!(r.sealer(Realm(2)), Err(KeyError::Unavailable { .. })));
    table.set_offline(false);
    assert_eq!(opened(r.open(Realm(2), &env, &[]).expect("back")), b"v");

    // A custodian that cannot answer: the same.
    struct Down;
    impl Custodian for Down {
        fn name(&self) -> &str {
            "keystore"
        }
        fn root_epoch(&self) -> u32 {
            1
        }
        fn wrap(&self, _: KeyId, _: &KeyMaterial) -> Result<WrappedKey, KeyError> {
            Err(KeyError::Unavailable {
                detail: "down".into(),
            })
        }
        fn unwrap(&self, _: KeyId, _: &WrappedKey) -> Result<KeyMaterial, KeyError> {
            Err(KeyError::Unavailable {
                detail: "down".into(),
            })
        }
    }
    let r2 = ring(&table, Arc::new(Down));
    assert!(matches!(
        r2.open(Realm(2), &env, &[]),
        Err(KeyError::Unavailable { .. })
    ));
    assert!(matches!(r2.provision(Realm(9), 0), Err(KeyError::Unavailable { .. })));
}

/// Rings over ONE table — two processes, a primary and a replica, and one started again —
/// never hand out the same nonce stream, so they never repeat a nonce.
///
/// The STREAM is compared, the nonce's first four bytes, and not the whole nonce alone:
/// each sealer's counter starts at a place of its own (L-2613), so two sealers on one
/// stream repeat no nonce this test would live to see, and the stream handed out twice
/// would go unseen.
#[test]
fn two_processes_over_one_realm_never_share_a_nonce() {
    let table = Arc::new(MemoryKeyTable::new());
    let c = custodian(&[(1, 7)]);
    let a = ring(&table, c.clone());
    let b = ring(&table, c.clone());
    a.provision(Realm(1), 0).expect("provision");
    let mut streams = BTreeSet::new();
    let mut nonces = BTreeSet::new();
    let (mut sealers, mut n) = (0, 0);
    let mut seals_on = |r: &KeyRing| {
        let mut s = r.sealer(Realm(1)).expect("sealer");
        let stream = s.stream().0.to_be_bytes();
        streams.insert(stream);
        sealers += 1;
        for _ in 0..5 {
            let env = s.seal(&Secret::new(b"x".to_vec()));
            assert_eq!(env[6..10], stream, "the premise: a nonce begins with its sealer's stream");
            nonces.insert(env[6..18].to_vec());
            n += 1;
        }
    };
    for i in 0..200 {
        seals_on(if i % 2 == 0 { &a } else { &b });
    }
    // One started again over the table the two have left, with streams of theirs unused.
    let again = ring(&table, c);
    for _ in 0..100 {
        seals_on(&again);
    }
    assert_eq!(streams.len(), sealers, "two sealers over one table were handed one nonce stream");
    assert_eq!(nonces.len(), n, "two rings over one table repeated a nonce");
}

/// A root rotation moves every row to the new root, touching key rows only,
/// and every value sealed before it still opens.
#[test]
fn a_root_key_rotation_rewraps_every_dek_and_touches_no_tenant_byte() {
    let table = Arc::new(MemoryKeyTable::new());
    let old_root = custodian(&[(1, 7)]);
    let r = ring(&table, old_root);
    let mut envs = Vec::new();
    for realm in 1..=4 {
        r.provision(Realm(realm), 0).expect("provision");
        envs.push((realm, r.sealer(Realm(realm)).expect("s").seal(&Secret::new(vec![realm as u8]))));
    }
    // The keystore gains root 2 and keeps root 1 until the rewrap is done.
    let both = custodian(&[(1, 7), (2, 9)]);
    let r2 = ring(&table, both);
    assert_eq!(r2.rewrap().expect("rewrap"), 4);
    assert_eq!(r2.rewrap().expect("idempotent"), 0);
    for realm in 1..=4 {
        let Some(KeyRow::Live { wrapped, .. }) = table
            .get(KeyId::new(Realm(realm), KeyEpoch(1)))
            .expect("get")
        else {
            panic!("live");
        };
        assert_eq!(wrapped.root_epoch, 2, "rewrapped under the new root");
    }
    // Root 1 can now be retired: a custodian holding ONLY root 2 opens all.
    let only_new = ring(&table, custodian(&[(2, 9)]));
    for (realm, env) in &envs {
        assert_eq!(
            opened(only_new.open(Realm(*realm), env, &[]).expect("open")),
            vec![*realm as u8]
        );
    }
}

/// A customer-held key: a realm bound to its own custodian has its rows
/// rewrapped there, and the default custodian can no longer open them.
#[test]
fn a_realm_bound_to_its_own_custodian_is_wrapped_by_it_alone() {
    struct Customer(LocalCustodian);
    impl Custodian for Customer {
        fn name(&self) -> &str {
            "customer:acme"
        }
        fn root_epoch(&self) -> u32 {
            self.0.root_epoch()
        }
        fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
            let mut w = self.0.wrap(id, m)?;
            w.custodian = self.name().to_string();
            Ok(w)
        }
        fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
            self.0.unwrap(id, w)
        }
    }
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    r.provision(Realm(20), 0).expect("provision");
    let env = r.sealer(Realm(20)).expect("s").seal(&Secret::new(b"acme".to_vec()));
    r.bind_realm(
        Realm(20),
        Arc::new(Customer(LocalCustodian::new(vec![(1, [3u8; 32])], rng()))),
    );
    assert_eq!(r.rewrap().expect("rewrap"), 1);
    assert_eq!(opened(r.open(Realm(20), &env, &[]).expect("open")), b"acme");
    // A ring without the customer's custodian cannot unwrap the realm — the
    // customer revoking access is this.
    let without = ring(&table, custodian(&[(1, 7)]));
    assert!(matches!(
        without.open(Realm(20), &env, &[]),
        Err(KeyError::Unavailable { .. })
    ));
}

/// A wrapped row moved to another id does not unwrap: the id is bound into the
/// wrapping.
#[test]
fn a_wrapped_key_moved_to_another_id_is_refused() {
    let c = custodian(&[(1, 7)]);
    let id_a = KeyId::new(Realm(1), KeyEpoch(1));
    let id_b = KeyId::new(Realm(2), KeyEpoch(1));
    let w = c.wrap(id_a, &KeyMaterial::new([5u8; 32])).expect("wrap");
    assert!(c.unwrap(id_a, &w).is_ok());
    assert_eq!(c.unwrap(id_b, &w).err(), Some(KeyError::Refused));
}

#[test]
fn the_resident_set_is_bounded() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig {
            max_resident: 3,
            stream_block: 8,
            ..KeyRingConfig::default()
        },
    );
    for realm in 1..=10 {
        r.provision(Realm(realm), 0).expect("provision");
        r.sealer(Realm(realm)).expect("sealer");
    }
    assert!(r.resident().len() <= 3, "{:?}", r.resident());
}

/// The cache's use order is kept without a counter every hit writes
/// (remediation plan V5): within the realm that gives a key up, the key no
/// thread has used for longest goes, whichever threads the uses came from.
#[test]
fn the_least_recently_used_key_is_evicted_whatever_thread_used_it() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig {
            max_resident: 3,
            ..KeyRingConfig::default()
        },
    );
    // One realm's generations, so the realm's share is not what chooses:
    // recency within it is.
    let realm = Realm(4);
    r.provision(realm, 0).expect("provision");
    let generation = |e: u32| KeyId::new(realm, KeyEpoch(e));
    for e in 2..=5 {
        assert_eq!(r.rotate(realm, 0).expect("rotate"), KeyEpoch(e));
    }
    let resident = |r: &KeyRing| r.resident().into_iter().collect::<BTreeSet<KeyId>>();
    for e in 1..=3 {
        r.key(generation(e)).expect("resident");
    }
    assert_eq!(resident(&r), (1..=3).map(generation).collect());
    // Generations 1 and 3 are used again, each on a thread of its own; 2 is
    // not.
    std::thread::scope(|s| {
        for e in [1, 3] {
            let r = &r;
            s.spawn(move || {
                for _ in 0..100 {
                    r.key(generation(e)).expect("a hit");
                }
            });
        }
    });
    r.key(generation(4)).expect("a fourth key");
    assert_eq!(
        resident(&r),
        [1, 3, 4].map(generation).into_iter().collect(),
        "the key no thread used since it was made resident was not the one evicted"
    );
    // Generation 1 used again on another thread, after the fourth came in:
    // 3 is now the least recently used.
    std::thread::scope(|s| {
        s.spawn(|| r.key(generation(1)).expect("a hit"));
    });
    r.key(generation(5)).expect("a fifth key");
    assert_eq!(
        resident(&r),
        [1, 4, 5].map(generation).into_iter().collect(),
        "a use on another thread did not count towards the key's recency"
    );
}

#[test]
fn the_rotation_schedule_names_the_realms_whose_key_is_old() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    r.provision(Realm(1), 0).expect("provision");
    r.provision(Realm(2), 50).expect("provision");
    assert_eq!(r.rotation_due(100, 60).expect("due"), vec![Realm(1)]);
    r.rotate(Realm(1), 100).expect("rotate");
    assert!(r.rotation_due(100, 60).expect("due").is_empty());
}

#[test]
fn a_realms_stable_key_outlives_its_rotations_and_dies_with_its_shred() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 5)]));
    r.provision(Realm(4), 1).expect("provision");
    let stable = r.stable_key(Realm(4), 2).expect("stable");
    let tag = stable.keyed_hash(b"d", b"name");
    assert_eq!(r.current_epoch(Realm(4)).expect("epoch"), KeyEpoch(1), "the stable key is not a data generation");
    assert_eq!(r.rotate(Realm(4), 3).expect("rotate"), KeyEpoch(2), "a rotation counts past data generations only");
    // The same key after the rotation, and after a restart of the ring.
    let again = ring(&table, custodian(&[(1, 5)]));
    assert_eq!(again.stable_key(Realm(4), 4).expect("stable").keyed_hash(b"d", b"name"), tag);
    // Another realm's stable key hashes differently.
    assert_ne!(again.stable_key(Realm(5), 4).expect("stable").keyed_hash(b"d", b"name"), tag);
    // A shred destroys it with the rest, and asking does not mint a new one.
    again.destroy_realm(Realm(4), 5).expect("shred");
    assert!(matches!(again.stable_key(Realm(4), 6), Err(KeyError::Destroyed(_))));
    assert!(again.rotation_due(10_000, 1).expect("due").iter().all(|x| *x != Realm(4)));
}

/// A custodian in another process, simulated: a local custodian under its own
/// name, that answers `Unavailable` while it is `down`, counts its unwraps,
/// and records the realms it was asked to destroy.
struct Remote {
    inner: LocalCustodian,
    name: &'static str,
    down: std::sync::atomic::AtomicBool,
    unwraps: std::sync::atomic::AtomicU64,
    destroyed: std::sync::Mutex<Vec<Realm>>,
}

impl Remote {
    fn new() -> Arc<Remote> {
        Remote::named("remote:acme")
    }
    /// Another tenant's key manager, apart from the first.
    fn named(name: &'static str) -> Arc<Remote> {
        Arc::new(Remote {
            inner: LocalCustodian::new(vec![(1, [4u8; 32])], rng()),
            name,
            down: std::sync::atomic::AtomicBool::new(false),
            unwraps: std::sync::atomic::AtomicU64::new(0),
            destroyed: std::sync::Mutex::new(Vec::new()),
        })
    }
    fn set_down(&self, down: bool) {
        self.down.store(down, std::sync::atomic::Ordering::Relaxed);
    }
    fn unwraps(&self) -> u64 {
        self.unwraps.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn check(&self) -> Result<(), KeyError> {
        if self.down.load(std::sync::atomic::Ordering::Relaxed) {
            Err(KeyError::Unavailable {
                detail: "the remote custodian refused this server".into(),
            })
        } else {
            Ok(())
        }
    }
}

impl Custodian for Remote {
    fn name(&self) -> &str {
        self.name
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        self.check()?;
        let mut w = self.inner.wrap(id, m)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.check()?;
        self.unwraps.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.unwrap(id, w)
    }
    fn destroy_realm(&self, realm: Realm) -> Result<(), KeyError> {
        self.destroyed.lock().expect("lock").push(realm);
        Ok(())
    }
}

/// A column key an earlier build made as a key of its realm, under a remote
/// custodian, and not moved under its graph's namespace yet — the boot's move
/// found the custodian down — opens inside a statement (L-1565): its start
/// resolved the key under the id it was made with, and that is the same key.
/// It was refused there as unavailable until the next start moved it. A
/// sealer of it is refused inside the statement, and nothing is reserved
/// under the new id meanwhile: its nonce streams are fenced under the old id
/// until the move takes the fence with it. Outside a statement it is moved,
/// and seals past every stream the old id handed out.
#[test]
fn an_unmoved_column_key_under_a_remote_custodian_opens_inside_a_statement_and_seals_only_once_moved() {
    use engram_crypto::column::{Mode, open_column, seal_column};
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    let ns = engram_key::Namespace(1);
    // The realm's shape, as an earlier build made a graph's column keys.
    let old = r.create_column_key(Realm(7), 0).expect("a column key of the realm");
    let mut sealer = r.column_sealer(old).expect("its sealer");
    let handed = sealer.stream().0;
    let sealed = seal_column(&mut sealer, Mode::Randomized, b"c", b"r", b"kept");
    let new = KeyId::column(Realm(7), ns, old.epoch);
    r.evict(Realm(7));
    // A statement of the graph begins: its keys resolved at its start.
    let carried = Arc::new(r.resolve(Realm(7), &[ns], 0).expect("resolved"));
    {
        let _statement =
            engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&carried) as Arc<dyn engram_crypto::CarriedKeys>);
        let key = r
            .key(new)
            .unwrap_or_else(|e| panic!("a column key not moved yet was refused inside a statement: {e}"));
        assert_eq!(open_column(&key, &sealed, b"r").expect("opens").expose(), b"kept");
        match r.column_sealer(new) {
            Err(KeyError::Unavailable { detail }) => assert!(detail.contains("moved"), "refused, saying why: {detail}"),
            Ok(s) => panic!("a column key not moved yet sealed on stream {:?} inside a statement", s.stream()),
            Err(e) => panic!("refused as {e}"),
        }
        assert!(table.get(new).expect("asks").is_none(), "the key was moved inside a statement");
    }
    let moved = r.column_sealer(new).expect("moved outside a statement, and sealing");
    assert!(table.get(new).expect("asks").is_some(), "the key was not moved");
    assert!(moved.stream().0 > handed, "stream {} was handed out under the old id and again under the new", moved.stream().0);
}

/// A realm whose custodian is remote is resolved at the statement boundary,
/// asked again only past the TTL, and taken OFFLINE — never destroyed — when
/// its custodian stops answering; it comes back when the custodian does.
#[test]
fn a_remote_realm_goes_offline_when_its_custodian_refuses_and_is_never_destroyed() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    let env = r.sealer(Realm(7)).expect("sealer").seal(&Secret::new(b"held".to_vec()));
    // A local realm needs nothing at the boundary.
    r.provision(Realm(1), 0).expect("a local realm");
    r.prepare(Realm(1), 0).expect("a local realm is always ready");

    let before = remote.unwraps();
    r.prepare(Realm(7), 1_000).expect("the custodian answers");
    assert_eq!(remote.unwraps(), before + 1, "every live generation was asked for");
    r.prepare(Realm(7), 2_000).expect("within the TTL");
    assert_eq!(remote.unwraps(), before + 1, "and not again within the TTL");

    remote.set_down(true);
    r.prepare(Realm(7), 2_000).expect("still within the TTL: served from the last answer");
    let past = 1_000 + KeyRingConfig::default().remote_ttl_ms;
    assert!(matches!(r.prepare(Realm(7), past), Err(KeyError::Unavailable { .. })));
    assert!(r.is_offline(Realm(7)), "the realm is offline");
    assert!(!r.is_shredded(Realm(7)).expect("asks"), "and not destroyed");
    // What is resident stays resident: a read already under way does not
    // turn into a network call, and nothing reads as a shred.
    assert_eq!(opened(r.open(Realm(7), &env, &[]).expect("open")), b"held");
    assert!(
        matches!(r.prepare(Realm(7), past + 1), Err(KeyError::Unavailable { .. })),
        "an offline realm is asked again at every boundary"
    );

    remote.set_down(false);
    r.prepare(Realm(7), past + 2).expect("the custodian answers again");
    assert!(!r.is_offline(Realm(7)), "and the realm is back");
}

/// A remote custodian's keys are not evicted by recency: of realms holding
/// as many keys as each other, a local one gives a key up first, since a
/// remote one is a network round trip to have again.
#[test]
fn a_remote_custodians_keys_are_not_evicted_by_recency() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig {
            max_resident: 2,
            ..KeyRingConfig::default()
        },
    );
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    let held = r.provision(Realm(7), 0).expect("provision");
    r.prepare(Realm(7), 0).expect("resident");
    for realm in 10..20 {
        let id = r.provision(Realm(realm), 0).expect("a local realm");
        r.key(id).expect("resident");
    }
    assert!(
        r.resident().contains(&held),
        "ten local keys later, the remote key is still resident: {:?}",
        r.resident()
    );
    assert!(r.resident().len() <= 2, "and the bound holds");
}

/// A restart learns which realms hold their own keys from the keys: the
/// binding is where the current key's wrapping says it is.
#[test]
fn a_restart_recovers_each_realms_custodian_from_its_keys() {
    let table = Arc::new(MemoryKeyTable::new());
    let remote = Remote::new();
    {
        let r = ring(&table, custodian(&[(1, 7)]));
        r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
        r.provision(Realm(8), 0).expect("a local realm");
        r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
        r.provision(Realm(7), 0).expect("provision");
    }
    let again = ring(&table, custodian(&[(1, 7)]));
    again.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    assert_eq!(again.adopt_bindings().expect("adopt"), vec![Realm(7)]);
    assert_eq!(again.custodian_name(Realm(7)), "remote:acme");
    assert_eq!(again.custodian_name(Realm(8)), "keystore");
    let epoch = again.rotate(Realm(7), 1).expect("rotate");
    let Some(KeyRow::Live { wrapped, .. }) = table
        .get(KeyId::new(Realm(7), epoch))
        .expect("get")
    else {
        panic!("a live row");
    };
    assert_eq!(wrapped.custodian, "remote:acme", "a new generation is wrapped by the realm's own custodian");
    // Unbinding returns new keys to the default; the rows follow at rewrap.
    again.unbind_realm(Realm(7));
    assert_eq!(again.rewrap().expect("rewrap"), 2);
    assert_eq!(again.custodian_name(Realm(7)), "keystore");
}

/// A custodian whose next wrap runs a hook before it answers: a key manager
/// slow to answer the making of one key, for a test to land a move of the
/// realm meanwhile. Its unwraps answer at once.
struct SlowToWrap {
    inner: Arc<dyn Custodian>,
    stall: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl SlowToWrap {
    fn over(inner: Arc<dyn Custodian>) -> Arc<SlowToWrap> {
        Arc::new(SlowToWrap {
            inner,
            stall: std::sync::Mutex::new(None),
        })
    }
    fn arm(&self, stall: impl FnOnce() + Send + 'static) {
        *self.stall.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(stall));
    }
}

impl Custodian for SlowToWrap {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let stall = self.stall.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(stall) = stall {
            stall();
        }
        self.inner.wrap(id, m)
    }
    fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.inner.unwrap(id, w)
    }
}

/// A key made for a realm while its keys move to another custodian is
/// wrapped by the custodian the realm moved to (L-1708). The ring read the
/// realm's custodian before it wrapped the key and wrote its row, and nothing
/// kept a move from landing between the two: the move's rewrap listed the
/// realm's keys once, before the row was there, so the key stayed under the
/// custodian the move took the realm off. Made by a rotation, it is the
/// realm's current generation, by which a restart binds the realm. A move
/// waits for a key being made for its realm, and a key's making for a move.
#[test]
fn a_key_made_while_its_realm_moves_is_wrapped_by_the_custodian_it_moved_to() {
    let table = Arc::new(MemoryKeyTable::new());
    let slow = SlowToWrap::over(custodian(&[(1, 7)]));
    let r = Arc::new(ring(&table, Arc::clone(&slow) as Arc<dyn Custodian>));
    r.provision(Realm(7), 0).expect("provision");
    let acme = Remote::new();
    r.register(Arc::clone(&acme) as Arc<dyn Custodian>);
    // The move lands while the rotation's new generation is wrapped.
    type Moving = std::thread::JoinHandle<Result<usize, KeyError>>;
    let moving: Arc<std::sync::Mutex<Option<(bool, Moving)>>> = Arc::default();
    let (mover, to, seen) = (Arc::clone(&r), Arc::clone(&acme), Arc::clone(&moving));
    slow.arm(move || {
        let (tx, rx) = std::sync::mpsc::channel();
        let running = std::thread::spawn(move || {
            let moved = mover.move_realm(Realm(7), Some(to as Arc<dyn Custodian>));
            let _ = tx.send(());
            moved
        });
        // Given its time to land; one that waits for the key answers once
        // the key is made.
        let landed = rx.recv_timeout(std::time::Duration::from_secs(2)).is_ok();
        *seen.lock().unwrap_or_else(|e| e.into_inner()) = Some((landed, running));
    });
    let epoch = r.rotate(Realm(7), 1).expect("rotate");
    let (landed, running) = moving
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("the rotation wrapped its new generation");
    running.join().expect("the move's thread").expect("the move");
    assert_eq!(r.custodian_name(Realm(7)), "remote:acme", "the control: the realm moved");
    let Some(KeyRow::Live { wrapped, .. }) = table.get(KeyId::new(Realm(7), epoch)).expect("get") else {
        panic!("a live row");
    };
    assert_eq!(
        wrapped.custodian, "remote:acme",
        "a generation made while realm 7 moved to its own key stayed under the custodian it moved off (the move \
         landed while it was made: {landed})"
    );
    // And a restart binds the realm by it.
    let again = ring(&table, custodian(&[(1, 7)]));
    again.register(Arc::clone(&acme) as Arc<dyn Custodian>);
    again.adopt_bindings().expect("adopt");
    assert_eq!(again.custodian_name(Realm(7)), "remote:acme", "a restart took realm 7 off its own key");
    assert!(!landed, "the move ran while the realm's key was being made");
}

/// A tenant's key manager that answers so many wraps and so many unwraps and
/// then refuses each one: one that fails part of the way through a move of a
/// realm's keys (L-1793).
struct GivesOut {
    inner: Arc<Remote>,
    wraps: std::sync::atomic::AtomicU64,
    unwraps: std::sync::atomic::AtomicU64,
}

impl GivesOut {
    fn over(inner: Arc<Remote>) -> Arc<GivesOut> {
        Arc::new(GivesOut {
            inner,
            wraps: std::sync::atomic::AtomicU64::new(u64::MAX),
            unwraps: std::sync::atomic::AtomicU64::new(u64::MAX),
        })
    }
    /// Answer `wraps` more wraps and `unwraps` more unwraps, then refuse;
    /// `u64::MAX` answers every one.
    fn answer(&self, wraps: u64, unwraps: u64) {
        self.wraps.store(wraps, std::sync::atomic::Ordering::SeqCst);
        self.unwraps.store(unwraps, std::sync::atomic::Ordering::SeqCst);
    }
    fn take(left: &std::sync::atomic::AtomicU64) -> Result<(), KeyError> {
        use std::sync::atomic::Ordering;
        left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| match n {
            u64::MAX => Some(n),
            0 => None,
            n => Some(n - 1),
        })
        .map(|_| ())
        .map_err(|_| KeyError::Unavailable {
            detail: "the tenant's key manager stopped answering".into(),
        })
    }
}

impl Custodian for GivesOut {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        GivesOut::take(&self.wraps)?;
        self.inner.wrap(id, m)
    }
    fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        GivesOut::take(&self.unwraps)?;
        self.inner.unwrap(id, w)
    }
}

/// Which custodian wraps each of `realm`'s live rows in `table`.
fn wrapped_by(table: &MemoryKeyTable, realm: Realm) -> Vec<(KeyId, String)> {
    table
        .keys(realm)
        .expect("the realm's keys")
        .into_iter()
        .filter_map(|id| match table.get(id).expect("a row") {
            Some(KeyRow::Live { wrapped, .. }) => Some((id, wrapped.custodian)),
            _ => None,
        })
        .collect()
}

/// A move of a realm's keys to a tenant's key that fails part of the way
/// leaves the realm where it was, after a restart too (L-1793): the rows it
/// rewrapped go back under the custodian the realm is put back on, and the
/// realm's current generation, by which a restart binds the realm
/// ([`KeyRing::adopt_bindings`]), is moved last. The rewrap went in key
/// order, the current generation first, and a row after it that failed left
/// the realm bound back in memory and its current generation under the
/// custodian it was being moved to: the next start bound the realm there.
#[test]
fn a_bind_that_fails_part_way_leaves_the_realm_on_its_custodian_after_a_restart() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    r.provision(Realm(7), 0).expect("provision");
    r.namespace_key(Realm(7), engram_key::Namespace(3), 0).expect("a namespace's key");
    let acme = GivesOut::over(Remote::new());
    r.register(Arc::clone(&acme) as Arc<dyn Custodian>);
    // The move's first wrap is answered, and its second refused.
    acme.answer(1, u64::MAX);
    r.move_realm(Realm(7), Some(Arc::clone(&acme) as Arc<dyn Custodian>))
        .expect_err("a move whose second wrap was refused");
    assert_eq!(r.custodian_name(Realm(7)), "keystore", "the control: the realm is put back in memory");
    let left: Vec<(KeyId, String)> = wrapped_by(&table, Realm(7)).into_iter().filter(|(_, c)| c != "keystore").collect();
    assert!(left.is_empty(), "a BIND that failed part way left rows of realm 7 under the key it was moving to: {left:?}");
    // The next start, the tenant's key manager answering again.
    acme.answer(u64::MAX, u64::MAX);
    let again = ring(&table, custodian(&[(1, 7)]));
    again.register(Arc::clone(&acme) as Arc<dyn Custodian>);
    again.adopt_bindings().expect("adopt");
    assert_eq!(
        again.custodian_name(Realm(7)),
        "keystore",
        "a BIND that failed part way left realm 7 on the key it was being moved to after a restart"
    );
    again.key(KeyId::new(Realm(7), KeyEpoch(1))).expect("the realm's generation unwraps");
    again.namespace_key(Realm(7), engram_key::Namespace(3), 0).expect("the namespace's key unwraps");
}

/// An `UNBIND` that fails part way leaves the realm on its tenant's key,
/// after a restart too (L-1793), so the tenant's revocation still takes it
/// offline: the rows the move rewrapped under the server's own custodian go
/// back under the tenant's key while it still wraps, and the current
/// generation is moved last, so a restart binds the realm to the tenant's key
/// whatever the move left. The current generation went first, and the next
/// start bound the realm to the server's keys.
#[test]
fn an_unbind_that_fails_part_way_leaves_the_realm_on_its_tenants_key_after_a_restart() {
    for whole in [false, true] {
        let table = Arc::new(MemoryKeyTable::new());
        let r = ring(&table, custodian(&[(1, 7)]));
        let acme = GivesOut::over(Remote::new());
        r.register(Arc::clone(&acme) as Arc<dyn Custodian>);
        r.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn Custodian>);
        r.provision(Realm(7), 0).expect("provision");
        r.namespace_key(Realm(7), engram_key::Namespace(3), 0).expect("a namespace's key");
        // The move's first unwrap is answered and its second refused — and,
        // `whole`, every wrap too, so nothing can be put back.
        acme.answer(if whole { 0 } else { u64::MAX }, 1);
        r.move_realm(Realm(7), None).expect_err("a move whose second unwrap was refused");
        assert_eq!(r.custodian_name(Realm(7)), "remote:acme", "the control: the realm is put back in memory");
        let left: Vec<(KeyId, String)> =
            wrapped_by(&table, Realm(7)).into_iter().filter(|(_, c)| c != "remote:acme").collect();
        if !whole {
            assert!(left.is_empty(), "a failed UNBIND left rows of realm 7 under the server's own custodian: {left:?}");
        }
        assert!(
            !left.iter().any(|(id, _)| *id == KeyId::new(Realm(7), KeyEpoch(1))),
            "a failed UNBIND (the key manager wholly down: {whole}) left realm 7's current generation under the \
             server's own custodian: {left:?}"
        );
        // The next start, the tenant's key manager as it was left.
        let again = ring(&table, custodian(&[(1, 7)]));
        again.register(Arc::clone(&acme) as Arc<dyn Custodian>);
        again.adopt_bindings().expect("adopt");
        assert_eq!(
            again.custodian_name(Realm(7)),
            "remote:acme",
            "a failed UNBIND (the key manager wholly down: {whole}) left realm 7 on the server's own keys after a \
             restart"
        );
        // So the tenant's key manager refusing takes the realm offline.
        acme.answer(0, 0);
        assert!(again.prepare(Realm(7), 1).is_err(), "realm 7 served with its tenant's key manager refusing");
    }
}

/// A key table whose writes land and then fail: once a write of the key it
/// is armed with lands, that write and the ones after it, to the number it is
/// armed with, each return an error after the row is written. A table kept in
/// a file makes a row durable by its rename, and its ledger, its witness or
/// its anchor's check-and-set can still fail after it.
struct LandsThenFails {
    inner: MemoryKeyTable,
    /// The key whose write begins the failures, and how many writes fail.
    armed: std::sync::Mutex<(Option<KeyId>, u32)>,
}

impl LandsThenFails {
    fn new() -> Arc<LandsThenFails> {
        Arc::new(LandsThenFails {
            inner: MemoryKeyTable::new(),
            armed: std::sync::Mutex::new((None, 0)),
        })
    }
    /// From the write of `from` on, `writes` writes land and then fail.
    fn arm(&self, from: KeyId, writes: u32) {
        *self.armed.lock().unwrap_or_else(|e| e.into_inner()) = (Some(from), writes);
    }
    /// How many of the writes it was armed with are still to fail.
    fn left(&self) -> u32 {
        self.armed.lock().unwrap_or_else(|e| e.into_inner()).1
    }
}

impl KeyTable for LandsThenFails {
    fn get(&self, id: KeyId) -> Result<Option<KeyRow>, KeyError> {
        self.inner.get(id)
    }
    fn put(&self, id: KeyId, row: KeyRow) -> Result<(), KeyError> {
        self.inner.put(id, row)?;
        let mut armed = self.armed.lock().unwrap_or_else(|e| e.into_inner());
        let (from, left) = &mut *armed;
        if *from == Some(id) {
            *from = None;
        }
        if from.is_some() || *left == 0 {
            return Ok(());
        }
        *left -= 1;
        Err(KeyError::Unavailable {
            detail: format!("the key table wrote {id}'s row, and then its ledger did not take it"),
        })
    }
    fn put_new(&self, id: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        self.inner.put_new(id, row)
    }
    fn begin_shred(&self, realm: Realm, record: ShredRecord) -> Result<(), KeyError> {
        self.inner.begin_shred(realm, record)
    }
    fn finish_shred(&self, realm: Realm) -> Result<(), KeyError> {
        self.inner.finish_shred(realm)
    }
    fn shreds(&self) -> Result<std::collections::BTreeMap<Realm, ShredRecord>, KeyError> {
        self.inner.shreds()
    }
    fn begin_destroy(&self, ids: &[KeyId], at_ms: u64) -> Result<(), KeyError> {
        self.inner.begin_destroy(ids, at_ms)
    }
    fn pending_destroys(&self) -> Result<Vec<KeyId>, KeyError> {
        self.inner.pending_destroys()
    }
    fn doomed(&self, id: KeyId) -> Result<bool, KeyError> {
        self.inner.doomed(id)
    }
    fn epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError> {
        self.inner.epochs(realm)
    }
    fn keys(&self, realm: Realm) -> Result<Vec<KeyId>, KeyError> {
        self.inner.keys(realm)
    }
    fn realms(&self) -> Result<Vec<Realm>, KeyError> {
        self.inner.realms()
    }
    fn reserve_streams(&self, id: KeyId, n: u32) -> Result<std::ops::Range<u32>, KeyError> {
        self.inner.reserve_streams(id, n)
    }
    fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_sealed_directory(dir)
    }
    fn sealed_directories(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.sealed_directories()
    }
    fn record_opt_in(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_opt_in(dir)
    }
    fn opt_ins(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.opt_ins()
    }
}

/// A move of a realm's keys whose key-table writes land and then fail leaves
/// the realm where it was, after a restart too (L-1793). The move rewraps the
/// realm's current generation last, and its write of it landed and failed:
/// the generation was under the custodian the move was going to. The put-back
/// moved it last as well, and stopped at the first row before it whose write
/// failed the same way, so the next start bound the realm by it where the
/// failed move was taking it: a failed `UNBIND` left the realm on the
/// server's own keys, out of reach of its tenant's revocation, and a failed
/// `BIND` on its tenant's key. The put-back moves the current generation
/// first. The tests above fail the custodian, which strikes before a row is
/// written.
#[test]
fn a_move_whose_writes_land_and_then_fail_leaves_the_realm_where_it_was_after_a_restart() {
    for unbind in [true, false] {
        let table = LandsThenFails::new();
        let ring_over = || {
            KeyRing::new(
                custodian(&[(1, 7)]),
                Arc::clone(&table) as Arc<dyn KeyTable>,
                rng(),
                KeyRingConfig::default(),
            )
        };
        let r = ring_over();
        let acme = Remote::new();
        r.register(Arc::clone(&acme) as Arc<dyn Custodian>);
        if unbind {
            r.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn Custodian>);
        }
        r.provision(Realm(7), 0).expect("provision");
        r.namespace_key(Realm(7), engram_key::Namespace(3), 0).expect("a namespace's key");
        let (word, was) = if unbind { ("UNBIND", "remote:acme") } else { ("BIND", "keystore") };
        // The write of the realm's current generation lands and fails, and so
        // does the write after it.
        let current = KeyId::new(Realm(7), KeyEpoch(1));
        table.arm(current, 2);
        let to = (!unbind).then(|| Arc::clone(&acme) as Arc<dyn Custodian>);
        r.move_realm(Realm(7), to).expect_err("a move whose writes failed");
        assert_eq!(r.custodian_name(Realm(7)), was, "the control: the {word} is put back in memory");
        assert_eq!(
            table.left(),
            0,
            "the fixture: the {word}'s write of the current generation, and the write after it, landed and failed"
        );
        let Some(KeyRow::Live { wrapped, .. }) = table.get(current).expect("get") else {
            panic!("a live row");
        };
        assert_eq!(
            wrapped.custodian,
            was,
            "a failed {word} whose writes landed and then failed left realm 7's current generation under the \
             custodian it was moving to: {:?}",
            wrapped_by(&table.inner, Realm(7))
        );
        // The next start.
        let again = ring_over();
        again.register(Arc::clone(&acme) as Arc<dyn Custodian>);
        again.adopt_bindings().expect("adopt");
        assert_eq!(
            again.custodian_name(Realm(7)),
            was,
            "a failed {word} whose writes landed and then failed moved realm 7 after a restart"
        );
        again.key(current).expect("the realm's generation unwraps");
        again
            .namespace_key(Realm(7), engram_key::Namespace(3), 0)
            .expect("the namespace's key unwraps");
        if unbind {
            // So the tenant's key manager refusing takes the realm offline.
            acme.set_down(true);
            assert!(again.prepare(Realm(7), 1).is_err(), "realm 7 served with its tenant's key manager refusing");
        }
    }
}

/// A failed move whose put-back cannot move the realm's current generation
/// back — the move's write of it landed and then failed, and the put-back's
/// rewrap of it failed too — leaves every key of the realm under the
/// custodian the move was taking it to, while the realm is bound where it
/// was (L-1793). A statement's start unwraps each key through the custodian
/// its row names, so after such an `UNBIND` the tenant's key manager was
/// never asked again: its revocation no longer took the realm offline, from
/// the failure on. Such a realm is refused, by name, until a move of its
/// keys is run again, and the move's error says so; run again, the move
/// finishes, and the realm is served where it went. A restart meanwhile
/// binds the realm by its current generation, where the move was taking it.
#[test]
fn a_move_whose_current_generation_cannot_be_moved_back_refuses_the_realm_until_it_is_run_again() {
    for unbind in [true, false] {
        let table = LandsThenFails::new();
        let ring_over = || {
            KeyRing::new(
                custodian(&[(1, 7)]),
                Arc::clone(&table) as Arc<dyn KeyTable>,
                rng(),
                KeyRingConfig::default(),
            )
        };
        let r = ring_over();
        let acme = GivesOut::over(Remote::new());
        r.register(Arc::clone(&acme) as Arc<dyn Custodian>);
        if unbind {
            r.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn Custodian>);
        }
        r.provision(Realm(7), 0).expect("provision");
        r.namespace_key(Realm(7), engram_key::Namespace(3), 0).expect("a namespace's key");
        let (word, was, went) = if unbind {
            ("UNBIND", "remote:acme", "keystore")
        } else {
            ("BIND", "keystore", "remote:acme")
        };
        // The move's write of the realm's current generation lands and fails,
        // and the put-back cannot move it back: the tenant's key manager
        // refuses to wrap it again (an UNBIND's put-back) or to unwrap it (a
        // BIND's).
        let current = KeyId::new(Realm(7), KeyEpoch(1));
        table.arm(current, 1);
        if unbind {
            acme.answer(0, u64::MAX);
        } else {
            acme.answer(u64::MAX, 0);
        }
        let to = (!unbind).then(|| Arc::clone(&acme) as Arc<dyn Custodian>);
        let failed = r.move_realm(Realm(7), to.clone()).expect_err("a move whose write of the current generation failed");
        assert_eq!(table.left(), 0, "the fixture: the {word}'s write of the current generation landed and failed");
        assert_eq!(r.custodian_name(Realm(7)), was, "the control: the {word} is put back in memory");
        let off: Vec<(KeyId, String)> = wrapped_by(&table.inner, Realm(7)).into_iter().filter(|(_, c)| c != went).collect();
        assert!(off.is_empty(), "the fixture: the {word}'s put-back moved a key of realm 7 back: {off:?}");
        if unbind {
            // The tenant revokes this server's access.
            acme.answer(0, 0);
            assert!(
                r.prepare(Realm(7), 1).is_err(),
                "a failed UNBIND whose current generation could not be moved back left realm 7 served with its \
                 tenant's key manager refusing"
            );
            acme.answer(0, u64::MAX);
        }
        // Refused by the ring itself, whoever answers: by name, at a
        // statement's start however it begins.
        let refused = r.prepare(Realm(7), 2).expect_err("a statement's start in a realm whose failed move left it so");
        assert!(
            matches!(&refused, KeyError::Unavailable { detail } if detail.contains("run again")),
            "a failed {word} whose current generation could not be moved back left realm 7 served, or refused \
             without saying why: {refused}"
        );
        assert!(r.resolve(Realm(7), &[], 2).is_err(), "a statement's start resolved realm 7's keys after a failed {word}");
        assert!(r.is_offline(Realm(7)), "realm 7 does not read as offline after a failed {word}");
        assert!(
            matches!(&failed, KeyError::Unavailable { detail } if detail.contains("run again")),
            "the {word}'s error does not say the realm is refused until it is run again: {failed}"
        );
        // A restart binds the realm by its current generation.
        let again = ring_over();
        again.register(Arc::clone(&acme) as Arc<dyn Custodian>);
        again.adopt_bindings().expect("adopt");
        assert_eq!(again.custodian_name(Realm(7)), went, "a restart binds realm 7 by its current generation");
        // The change run again finishes it, and the realm is served where it
        // went.
        acme.answer(u64::MAX, u64::MAX);
        r.move_realm(Realm(7), to).unwrap_or_else(|e| panic!("the {word} run again: {e}"));
        assert_eq!(r.custodian_name(Realm(7)), went);
        r.prepare(Realm(7), 3).unwrap_or_else(|e| panic!("realm 7 refused after its {word} was run again: {e}"));
        assert!(!r.is_offline(Realm(7)), "realm 7 reads as offline after its {word} was run again");
        r.key(current).expect("the realm's generation unwraps");
    }
}

/// A failed move whose put-back takes the realm's current generation back and
/// then stops at a later row leaves that row under the custodian the move was
/// taking it to, while the realm is bound where it was, served and not refused
/// (L-1898): after an `UNBIND`, a key of the realm under the server's own
/// custodian, which the tenant's revocation does not reach. The ring names
/// such a row's custodian ([`KeyRing::row_off_binding`]), so a change of the
/// realm's keys to the custodian it is bound to is not answered done, and a
/// move to that custodian brings the row back.
#[test]
fn a_key_a_failed_moves_put_back_left_off_the_realms_binding_is_named_until_a_move_to_it() {
    for unbind in [true, false] {
        let table = LandsThenFails::new();
        let r = KeyRing::new(
            custodian(&[(1, 7)]),
            Arc::clone(&table) as Arc<dyn KeyTable>,
            rng(),
            KeyRingConfig::default(),
        );
        let acme = GivesOut::over(Remote::new());
        r.register(Arc::clone(&acme) as Arc<dyn Custodian>);
        if unbind {
            r.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn Custodian>);
        }
        r.provision(Realm(7), 0).expect("provision");
        r.namespace_key(Realm(7), engram_key::Namespace(3), 0).expect("a namespace's key");
        let (word, was, went) = if unbind {
            ("UNBIND", "remote:acme", "keystore")
        } else {
            ("BIND", "keystore", "remote:acme")
        };
        assert_eq!(r.row_off_binding(Realm(7)).expect("read"), None, "the control: every key of realm 7 is under {was}");
        // The move's write of the namespace's key, which it takes before the
        // current generation, lands and fails, and the put-back, which takes
        // the current generation first, cannot move that key back: the
        // tenant's key manager refuses to wrap it again (an UNBIND's put-back)
        // or to unwrap it (a BIND's).
        table.arm(KeyId::namespace(Realm(7), engram_key::Namespace(3)), 1);
        if unbind {
            acme.answer(0, u64::MAX);
        } else {
            acme.answer(u64::MAX, 0);
        }
        let to = (!unbind).then(|| Arc::clone(&acme) as Arc<dyn Custodian>);
        r.move_realm(Realm(7), to).expect_err("a move whose write of the namespace's key failed");
        assert_eq!(table.left(), 0, "the fixture: the {word}'s write of the namespace's key landed and failed");
        assert_eq!(r.custodian_name(Realm(7)), was, "the fixture: the {word} is put back");
        assert!(r.refused_after_a_failed_move(Realm(7)).is_none(), "the fixture: realm 7 is not refused");
        assert_eq!(
            r.row_off_binding(Realm(7)).expect("read"),
            Some(went.to_string()),
            "a key a failed {word} left under {went} is not named: {:?}",
            wrapped_by(&table.inner, Realm(7))
        );
        // A move to the custodian the realm is bound to brings it back.
        acme.answer(u64::MAX, u64::MAX);
        let back = unbind.then(|| Arc::clone(&acme) as Arc<dyn Custodian>);
        r.move_realm(Realm(7), back).unwrap_or_else(|e| panic!("the move back to {was}: {e}"));
        assert_eq!(r.row_off_binding(Realm(7)).expect("read"), None, "a key of realm 7 is still off {was}");
        let off: Vec<(KeyId, String)> = wrapped_by(&table.inner, Realm(7)).into_iter().filter(|(_, c)| c != was).collect();
        assert!(off.is_empty(), "the move back to {was} left a key of realm 7 off it: {off:?}");
    }
}

/// Every custodian a live row of a realm is under, other than the one the
/// realm is bound to, is named ([`KeyRing::custodians_off_binding`]; L-1944),
/// where [`KeyRing::row_off_binding`] names one. Failed moves can leave rows
/// under two customer-held keys while the realm is on the server's own keys,
/// and a change of who holds the realm's keys to one of them still takes the
/// other's rows from it: whoever decides who must approve that change needs
/// both. Here the rows are put there directly, a generation made while the
/// realm was bound to `acme` and a namespace's key while it was bound to
/// `globex`, the realm then bound back to the server's keys.
#[test]
fn every_custodian_a_realms_keys_are_under_off_its_binding_is_named() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let (acme, globex) = (Remote::new(), Remote::named("remote:globex"));
    r.register(Arc::clone(&acme) as Arc<dyn Custodian>);
    r.register(Arc::clone(&globex) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    assert_eq!(
        r.custodians_off_binding(Realm(7)).expect("read"),
        BTreeSet::new(),
        "the control: every key of realm 7 is under the server's"
    );
    r.bind_realm(Realm(7), acme as Arc<dyn Custodian>);
    r.rotate(Realm(7), 1).expect("a generation made under acme");
    r.bind_realm(Realm(7), globex as Arc<dyn Custodian>);
    r.namespace_key(Realm(7), engram_key::Namespace(3), 2).expect("a namespace's key made under globex");
    r.unbind_realm(Realm(7));
    assert_eq!(
        r.custodians_off_binding(Realm(7)).expect("read"),
        BTreeSet::from(["remote:acme".to_string(), "remote:globex".to_string()]),
        "the custodians named off realm 7's binding: {:?}",
        wrapped_by(&table, Realm(7))
    );
    assert!(r.row_off_binding(Realm(7)).expect("read").is_some(), "the control: a key of realm 7 is off its binding");
    // A move to the server's keys brings them back.
    r.move_realm(Realm(7), None).expect("the move back to the server's keys");
    assert_eq!(
        r.custodians_off_binding(Realm(7)).expect("read"),
        BTreeSet::new(),
        "a key of realm 7 is still named off the server's keys: {:?}",
        wrapped_by(&table, Realm(7))
    );
}

/// A key table in memory that counts the rows read from it.
struct CountedReads {
    inner: MemoryKeyTable,
    gets: std::sync::atomic::AtomicU64,
}

impl KeyTable for CountedReads {
    fn get(&self, id: KeyId) -> Result<Option<KeyRow>, KeyError> {
        self.gets.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.get(id)
    }
    fn put(&self, id: KeyId, row: KeyRow) -> Result<(), KeyError> {
        self.inner.put(id, row)
    }
    fn put_new(&self, id: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        self.inner.put_new(id, row)
    }
    fn begin_shred(&self, realm: Realm, record: ShredRecord) -> Result<(), KeyError> {
        self.inner.begin_shred(realm, record)
    }
    fn finish_shred(&self, realm: Realm) -> Result<(), KeyError> {
        self.inner.finish_shred(realm)
    }
    fn shreds(&self) -> Result<std::collections::BTreeMap<Realm, ShredRecord>, KeyError> {
        self.inner.shreds()
    }
    fn begin_destroy(&self, ids: &[KeyId], at_ms: u64) -> Result<(), KeyError> {
        self.inner.begin_destroy(ids, at_ms)
    }
    fn pending_destroys(&self) -> Result<Vec<KeyId>, KeyError> {
        self.inner.pending_destroys()
    }
    fn doomed(&self, id: KeyId) -> Result<bool, KeyError> {
        self.inner.doomed(id)
    }
    fn epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError> {
        self.inner.epochs(realm)
    }
    fn keys(&self, realm: Realm) -> Result<Vec<KeyId>, KeyError> {
        self.inner.keys(realm)
    }
    fn realms(&self) -> Result<Vec<Realm>, KeyError> {
        self.inner.realms()
    }
    fn reserve_streams(&self, id: KeyId, n: u32) -> Result<std::ops::Range<u32>, KeyError> {
        self.inner.reserve_streams(id, n)
    }
    fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_sealed_directory(dir)
    }
    fn sealed_directories(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.sealed_directories()
    }
    fn record_opt_in(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_opt_in(dir)
    }
    fn opt_ins(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.opt_ins()
    }
}

/// Every realm with a live key under another custodian than the one it is
/// bound to is found in one pass over the key table, every row read once,
/// at 10,000 tenants (L-1931; the owner's item 48): a start asks this, to
/// name each realm a failed move of its keys left so, whose refusal a
/// restart forgot. Two generations a tenant; one realm bound to a
/// customer-held key with its keys left under the server's own, as a
/// failed `UNBIND` leaves a realm's older generation. No custodian is
/// asked, so the pass costs the table's rows, read in memory.
#[test]
fn the_realms_with_a_key_off_their_binding_are_found_in_one_pass_at_ten_thousand_tenants() {
    use std::sync::atomic::Ordering;
    const TENANTS: u32 = 10_000;
    let table = Arc::new(CountedReads {
        inner: MemoryKeyTable::new(),
        gets: std::sync::atomic::AtomicU64::new(0),
    });
    let r = KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig::default(),
    );
    for t in 1..=TENANTS {
        r.provision(Realm(t), 0).expect("provision");
        r.rotate(Realm(t), 1).expect("a second generation");
    }
    let acme = Remote::new();
    r.register(Arc::clone(&acme) as Arc<dyn Custodian>);
    let stray = Realm(TENANTS / 2);
    r.bind_realm(stray, acme as Arc<dyn Custodian>);
    let rows: u64 = (1..=TENANTS)
        .map(|t| table.inner.keys(Realm(t)).expect("keys").len() as u64)
        .sum();
    assert_eq!(rows, 2 * u64::from(TENANTS), "the control: two keys a tenant");
    table.gets.store(0, Ordering::Relaxed);
    let off = r.realms_off_binding().expect("the key table");
    assert_eq!(
        off,
        vec![(stray, BTreeSet::from(["keystore".to_string()]))],
        "the realms found with a key off their binding, of {TENANTS}"
    );
    let read = table.gets.load(Ordering::Relaxed);
    assert!(
        read <= rows,
        "finding the realms with a key off their binding at {TENANTS} tenants read {read} rows of the table's {rows}: \
         more than one pass"
    );
}

/// A restart that no longer registers the custodian a realm's current key
/// names — a customer-held key the configuration dropped — binds the realm to
/// nothing and says which, by the custodian's name. No key is made for the
/// realm meanwhile: the default custodian would wrap it, and a rotation would
/// move the realm off the custodian that holds it; and a rewrap leaves it be
/// (the R4 review's F184).
#[test]
fn a_realm_whose_custodian_is_no_longer_registered_is_named_and_given_no_new_key() {
    let table = Arc::new(MemoryKeyTable::new());
    {
        let r = ring(&table, custodian(&[(1, 7)]));
        let remote = Remote::new();
        r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
        r.bind_realm(Realm(7), remote as Arc<dyn Custodian>);
        r.provision(Realm(7), 0).expect("provision");
        r.provision(Realm(8), 0).expect("a local realm");
    }
    let again = ring(&table, custodian(&[(1, 7)]));
    assert!(again.adopt_bindings().expect("adopt").is_empty(), "bound to a custodian not registered");
    let held = vec![(Realm(7), "remote:acme".to_string())];
    assert_eq!(again.unregistered_custodians().expect("read"), held);
    let told = again.rotate(Realm(7), 1).expect_err("rotated onto the default custodian");
    assert!(
        matches!(&told, KeyError::Unavailable { detail } if detail.contains("remote:acme")),
        "the refusal names the custodian that holds the realm: {told}"
    );
    assert_eq!(again.custodian_name(Realm(7)), "keystore", "the realm is bound to nothing");
    again.rotate(Realm(8), 1).expect("the neighbour rotates");
    // A rewrap — another realm's binding — leaves it be, rather than fail on
    // rows nothing unwraps.
    assert_eq!(again.rewrap().expect("the realm held up a rewrap of the others"), 0);
    assert_eq!(again.unregistered_custodians().expect("read"), held, "and the realm is held as it was");
}

/// A shred ends with each custodian that wrapped the realm destroying what it
/// holds for it — an external key manager's per-realm key.
#[test]
fn a_realm_shred_asks_each_of_its_custodians_to_destroy_what_it_holds() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    r.provision(Realm(8), 0).expect("a neighbour");
    r.destroy_realm(Realm(7), 1).expect("shred");
    assert_eq!(*remote.destroyed.lock().expect("lock"), vec![Realm(7)]);
    assert!(r.is_shredded(Realm(7)).expect("asks"));
    assert!(!r.is_shredded(Realm(8)).expect("asks"));
}

/// A row wrapped by a custodian the shred's record does not name — a rewrap
/// that moved it there after the shred listed its custodians and before the
/// record was written, or a shred an older build left part-done — still has
/// that custodian asked to destroy what it holds for the realm (the R3 review
/// of NEW-8+L10). Once the record exists no live row can be written, so
/// completion lists the realm's live rows again and adds whoever wrapped them
/// to the record, durably, before it destroys anything.
#[test]
fn a_shred_asks_the_custodian_of_a_row_its_record_did_not_name() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision under the keystore");
    r.provision(Realm(8), 0).expect("a neighbour");
    // The custodians the shred listed: the keystore's, before the rewrap.
    let listed = vec!["keystore".to_string()];
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    assert_eq!(r.rewrap().expect("rewrap"), 1, "the row moved to the remote custodian");
    table
        .begin_shred(
            Realm(7),
            ShredRecord {
                begun_at_ms: 1,
                custodians: listed,
                complete: false,
            },
        )
        .expect("the record, written after the listing");
    let resumed = r.resume_destruction(2).expect("resume");
    assert!(resumed.realms.iter().all(|(_, done)| done.is_ok()), "{resumed:?}");
    assert_eq!(
        *remote.destroyed.lock().expect("lock"),
        vec![Realm(7)],
        "the custodian of the row the record missed kept what it holds for the realm"
    );
    let record = table.shreds().expect("shreds").remove(&Realm(7)).expect("the record");
    assert!(record.custodians.iter().any(|c| c == "remote:acme"), "the record names it: {record:?}");
    assert!(record.complete);
    assert!(!r.is_shredded(Realm(8)).expect("asks"), "the neighbour is untouched");
}

/// A custodian that cannot destroy what it holds for the realm keeps no other
/// custodian's from being asked (the R3 review of NEW-8+L10): completion asks
/// every custodian the record names and then reports the first failure, so
/// a stuck one leaves only its own work for the retry.
#[test]
fn one_custodian_failing_its_shred_does_not_spare_another_custodians_key() {
    struct Stuck;
    impl Custodian for Stuck {
        fn name(&self) -> &str {
            "stuck"
        }
        fn root_epoch(&self) -> u32 {
            1
        }
        fn wrap(&self, _: KeyId, _: &KeyMaterial) -> Result<WrappedKey, KeyError> {
            Err(KeyError::Unavailable { detail: "stuck".into() })
        }
        fn unwrap(&self, _: KeyId, _: &WrappedKey) -> Result<KeyMaterial, KeyError> {
            Err(KeyError::Unavailable { detail: "stuck".into() })
        }
        fn destroy_realm(&self, _: Realm) -> Result<(), KeyError> {
            Err(KeyError::Unavailable {
                detail: "the stuck custodian did not answer".into(),
            })
        }
    }
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::new(Stuck));
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    // Two custodians held the realm's keys when its shred was recorded; the
    // first named cannot answer.
    table
        .begin_shred(
            Realm(7),
            ShredRecord {
                begun_at_ms: 1,
                custodians: vec!["stuck".into(), "remote:acme".into()],
                complete: false,
            },
        )
        .expect("the record");
    let done = r.destroy_realm(Realm(7), 2);
    assert!(matches!(done, Err(KeyError::Unavailable { .. })), "the stuck custodian's failure is reported: {done:?}");
    assert_eq!(
        *remote.destroyed.lock().expect("lock"),
        vec![Realm(7)],
        "the custodian after the stuck one was never asked"
    );
    let record = table.shreds().expect("shreds").remove(&Realm(7)).expect("the record");
    assert!(!record.complete, "a shred whose custodian did not destroy is not finished");
    assert!(r.is_shredded(Realm(7)).expect("asks"), "and is a shred all the same");
}

/// The moment a shred is recorded, a key the process already holds unwrapped
/// opens nothing more (remediation plan NEW-8): recording it evicts every
/// copy, and a read that misses after it is refused by the record, not served
/// from a row the shred has not reached yet.
#[test]
fn a_recorded_shred_refuses_a_key_the_process_already_held() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    r.provision(Realm(4), 0).expect("provision");
    r.provision(Realm(5), 0).expect("a neighbour");
    let env = r.sealer(Realm(4)).expect("s").seal(&Secret::new(b"held".to_vec()));
    let other = r.sealer(Realm(5)).expect("s").seal(&Secret::new(b"other".to_vec()));
    assert_eq!(opened(r.open(Realm(4), &env, &[]).expect("open")), b"held");
    assert!(r.resident().iter().any(|id| id.realm == Realm(4)), "the key is resident");
    let stopped = engram_observe::with_crash_at("keyring.after_shred_recorded", || r.destroy_realm(Realm(4), 1));
    assert!(stopped.is_err(), "stopped right after the record, before any tombstone");
    assert!(
        matches!(table.get(KeyId::new(Realm(4), KeyEpoch(1))).expect("get"), Some(KeyRow::Live { .. })),
        "the row is still live"
    );
    assert!(!r.resident().iter().any(|id| id.realm == Realm(4)), "and nothing of the realm is held");
    assert!(matches!(r.open(Realm(4), &env, &[]), Ok(OpenOutcome::Shredded(_))));
    assert!(matches!(r.provision(Realm(4), 2), Err(KeyError::Destroyed(_))));
    assert!(r.sealer(Realm(4)).is_err());
    assert_eq!(opened(r.open(Realm(5), &other, &[]).expect("open")), b"other");
    let resumed = r.resume_destruction(3).expect("resume");
    assert!(matches!(resumed.realms[..], [(Realm(4), Ok(1))]), "{resumed:?}");
    assert!(matches!(
        table.get(KeyId::new(Realm(4), KeyEpoch(1))).expect("get"),
        Some(KeyRow::Destroyed { .. })
    ));
}

// ─── Keys per namespace (remediation plan NEW-3) ────────────────────────────

/// `body` sealed in namespace `ns` of `realm`, through the namespace's own
/// sealer.
fn seal_in(r: &KeyRing, realm: Realm, ns: u32, body: &[u8]) -> Vec<u8> {
    r.sealer_in(realm, engram_key::Namespace(ns), 0)
        .expect("the namespace's sealer")
        .seal(&Secret::new(body.to_vec()))
        .into_vec()
}

/// `env` opened under namespace `ns`'s key at the generation it names.
fn open_in(r: &KeyRing, realm: Realm, ns: u32, env: &[u8]) -> Result<Vec<u8>, String> {
    let epoch = engram_crypto::envelope_key_epoch(env).expect("an envelope");
    let dek = r
        .key(KeyId::in_namespace(realm, engram_key::Namespace(ns), epoch))
        .map_err(|e| e.to_string())?;
    engram_crypto::open(&dek, env).map(|s| s.expose().to_vec()).map_err(|e| e.to_string())
}

/// Two namespaces of one realm seal under two keys; `DROP NAMESPACE`
/// destroys one namespace's key and nothing else — the sibling, the realm
/// and a rotation of it carry on — and the drop is the table's, so a ring
/// opened again over it knows it; a shred of the realm takes every
/// namespace's key with it.
#[test]
fn each_namespace_seals_under_a_key_of_its_own_and_a_drop_spares_its_siblings() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let realm = Realm(4);
    r.provision(realm, 0).expect("provision");
    let one = seal_in(&r, realm, 1, b"one");
    let two = seal_in(&r, realm, 2, b"two");
    let epoch = engram_crypto::envelope_key_epoch(&one).expect("an envelope");
    assert_eq!(open_in(&r, realm, 1, &one), Ok(b"one".to_vec()));
    assert!(open_in(&r, realm, 2, &one).is_err(), "a sibling namespace's key opened it");
    let generation = r.key(KeyId::new(realm, epoch)).expect("the realm's generation");
    assert!(engram_crypto::open(&generation, &one).is_err(), "the realm's generation alone opened it");

    r.drop_namespace(realm, engram_key::Namespace(2), &[], 10).expect("drop");
    assert!(r.is_namespace_dropped(realm, engram_key::Namespace(2)).expect("asks"));
    assert!(!r.is_namespace_dropped(realm, engram_key::Namespace(1)).expect("asks"));
    assert_eq!(r.dropped_namespaces().expect("asks"), vec![(realm, engram_key::Namespace(2))]);
    assert!(matches!(
        r.key(KeyId::in_namespace(realm, engram_key::Namespace(2), epoch)),
        Err(KeyError::Destroyed(_))
    ));
    assert!(open_in(&r, realm, 2, &two).is_err(), "the dropped namespace's value opened");
    assert!(
        matches!(r.sealer_in(realm, engram_key::Namespace(2), 11), Err(KeyError::Destroyed(_))),
        "nothing more is sealed in a dropped namespace"
    );
    assert!(
        matches!(r.namespace_key(realm, engram_key::Namespace(2), 11), Err(KeyError::Destroyed(_))),
        "and it is never keyed again"
    );
    assert!(
        r.resident().iter().all(|id| id.ns != Some(engram_key::Namespace(2))),
        "a key of the dropped namespace is still held: {:?}",
        r.resident()
    );
    assert_eq!(open_in(&r, realm, 1, &one), Ok(b"one".to_vec()), "the sibling");
    assert!(!r.is_shredded(realm).expect("asks"), "the realm is not shredded");

    // A rotation moves the sibling on; the dropped namespace stays dropped.
    assert_eq!(r.rotate(realm, 20).expect("rotate"), KeyEpoch(2));
    let later = seal_in(&r, realm, 1, b"one, at the next generation");
    assert_eq!(engram_crypto::envelope_key_epoch(&later), Some(KeyEpoch(2)));
    assert_eq!(open_in(&r, realm, 1, &later), Ok(b"one, at the next generation".to_vec()));
    assert_eq!(open_in(&r, realm, 1, &one), Ok(b"one".to_vec()));
    assert!(matches!(r.sealer_in(realm, engram_key::Namespace(2), 21), Err(KeyError::Destroyed(_))));

    // Another process over the same table: the drop is the table's.
    let again = ring(&table, custodian(&[(1, 7)]));
    assert_eq!(again.dropped_namespaces().expect("asks"), vec![(realm, engram_key::Namespace(2))]);
    assert_eq!(open_in(&again, realm, 1, &one), Ok(b"one".to_vec()));
    assert!(open_in(&again, realm, 2, &two).is_err());

    // A shred of the realm takes every namespace's key with it.
    again.destroy_realm(realm, 30).expect("shred");
    assert!(matches!(
        again.key(KeyId::namespace(realm, engram_key::Namespace(1))),
        Err(KeyError::Destroyed(_))
    ));
    for id in table.keys(realm).expect("keys") {
        assert!(
            matches!(table.get(id).expect("get"), Some(KeyRow::Destroyed { .. })),
            "{id} is not a tombstone after the shred"
        );
    }
}

/// A drop killed after its record and before its tombstone (NEW-8's shape):
/// nothing of the namespace opens — in the process, or in the next one over
/// the same table — and the next start's completion writes the tombstone.
#[test]
fn a_namespace_drop_interrupted_after_its_record_opens_nothing_and_finishes_after_a_restart() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let realm = Realm(5);
    r.provision(realm, 0).expect("provision");
    let two = seal_in(&r, realm, 2, b"two");
    let one = seal_in(&r, realm, 1, b"one");
    assert_eq!(open_in(&r, realm, 2, &two), Ok(b"two".to_vec()), "resident before the drop");
    let killed = engram_observe::with_crash_at("keyring.after_destroy_recorded", || {
        r.drop_namespace(realm, engram_key::Namespace(2), &[], 10)
    });
    assert!(killed.is_err(), "the crash point fired");
    let own = KeyId::namespace(realm, engram_key::Namespace(2));
    assert!(
        matches!(table.get(own).expect("get"), Some(KeyRow::Live { .. })),
        "the crash fell before the tombstone"
    );
    assert!(open_in(&r, realm, 2, &two).is_err(), "a key held before the record opened after it");
    let again = ring(&table, custodian(&[(1, 7)]));
    assert!(open_in(&again, realm, 2, &two).is_err(), "the next process opened the dropped namespace");
    assert!(again.is_namespace_dropped(realm, engram_key::Namespace(2)).expect("asks"));
    let resumed = again.resume_destruction(20).expect("resume");
    assert!(
        resumed.keys.iter().any(|(id, done)| *id == own && done.is_ok()),
        "{resumed:?}"
    );
    assert!(matches!(table.get(own).expect("get"), Some(KeyRow::Destroyed { .. })));
    assert_eq!(open_in(&again, realm, 1, &one), Ok(b"one".to_vec()), "the sibling");
}

/// `KeyRing::destroy` of a namespace's own key destroys that key — the
/// namespace's, which every key of it derives from — and no other: the
/// realm's stable key, whose epoch the namespace's id carries beside its
/// namespace, is left live (the R3 review of NEW-3). Taken without its
/// namespace, the id named the realm's stable key: for realm 0 the store's
/// integrity key, for any other its beacon key.
#[test]
fn destroying_a_namespaces_key_leaves_the_realms_stable_key_live() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let realm = Realm(6);
    r.provision(realm, 0).expect("provision");
    r.stable_key(realm, 0).expect("the realm's stable key");
    let two = seal_in(&r, realm, 2, b"two");
    let one = seal_in(&r, realm, 1, b"one");
    let stable = KeyId::new(realm, engram_crypto::STABLE_EPOCH);
    let own = KeyId::namespace(realm, engram_key::Namespace(2));
    assert!(matches!(table.get(stable).expect("get"), Some(KeyRow::Live { .. })), "the control");

    r.destroy(own, 10).expect("destroy the namespace's key");
    assert!(
        matches!(table.get(stable).expect("get"), Some(KeyRow::Live { .. })),
        "destroying namespace 2's key destroyed realm {}'s stable key",
        realm.0
    );
    assert!(r.stable_key(realm, 11).is_ok(), "the realm's stable key still unwraps");
    assert!(r.is_destroyed(own).expect("asks"), "the namespace's key is destroyed");
    assert!(open_in(&r, realm, 2, &two).is_err(), "the namespace's value opened after its key was destroyed");
    assert_eq!(open_in(&r, realm, 1, &one), Ok(b"one".to_vec()), "the sibling");
    // A key derived from it is never in the table: its destruction goes with
    // its namespace's key, and is refused by name on its own.
    let derived = KeyId::in_namespace(realm, engram_key::Namespace(1), KeyEpoch(1));
    assert!(matches!(r.destroy(derived, 12), Err(KeyError::Unprovisioned(_))), "a derived key was destroyed on its own");
    assert_eq!(open_in(&r, realm, 1, &one), Ok(b"one".to_vec()), "and the sibling still opens");
}

/// A custodian that holds a copy of what it wraps, as OpenBao's per-realm
/// Transit custodian holds a namespace's own Transit key: it records every
/// destroy it is asked for.
struct Holding {
    inner: LocalCustodian,
    destroyed: std::sync::Mutex<Vec<KeyId>>,
}

impl Custodian for Holding {
    fn name(&self) -> &str {
        "holding"
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let mut w = self.inner.wrap(id, m)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.inner.unwrap(id, w)
    }
    fn destroy(&self, id: KeyId) -> Result<(), KeyError> {
        self.destroyed.lock().expect("lock").push(id);
        Ok(())
    }
}

/// A drop run while the custodian that wrapped the namespace's key is not
/// configured — `[keys]` moved to the keystore while rows OpenBao wrapped
/// remain — cannot ask it to destroy its copy, which for OpenBao is the only
/// thing that keeps a key-table backup from unwrapping the key. So the row is
/// not made a tombstone as if it had been: the drop is recorded and nothing
/// of the namespace opens, the error names the custodian, and a start with
/// the custodian configured again finishes it, as a shred's does.
#[test]
fn a_namespace_drop_without_the_custodian_that_wrapped_its_key_is_finished_by_a_start_that_has_it() {
    let table = Arc::new(MemoryKeyTable::new());
    let holding = Arc::new(Holding {
        inner: LocalCustodian::new(vec![(1, [5u8; 32])], rng()),
        destroyed: std::sync::Mutex::new(Vec::new()),
    });
    let realm = Realm(8);
    let r = ring(&table, Arc::clone(&holding) as Arc<dyn Custodian>);
    r.provision(realm, 0).expect("provision");
    let two = seal_in(&r, realm, 2, b"two");
    let own = KeyId::namespace(realm, engram_key::Namespace(2));

    let without = ring(&table, custodian(&[(1, 7)]));
    let done = without.drop_namespace(realm, engram_key::Namespace(2), &[], 10);
    assert!(
        matches!(&done, Err(KeyError::Unavailable { detail }) if detail.contains("holding")),
        "a drop whose key's custodian is not configured did not say so: {done:?}"
    );
    assert!(
        matches!(table.get(own).expect("get"), Some(KeyRow::Live { .. })),
        "the namespace's key was made a tombstone though its custodian was never asked to destroy its copy"
    );
    assert!(holding.destroyed.lock().expect("lock").is_empty(), "the control: it was not asked");
    assert!(without.is_namespace_dropped(realm, engram_key::Namespace(2)).expect("asks"), "still a drop");
    assert!(open_in(&without, realm, 2, &two).is_err(), "and nothing of it opens");

    let with = ring(&table, Arc::clone(&holding) as Arc<dyn Custodian>);
    let resumed = with.resume_destruction(20).expect("resume");
    assert!(resumed.keys.iter().any(|(id, done)| *id == own && done.is_ok()), "{resumed:?}");
    assert_eq!(*holding.destroyed.lock().expect("lock"), vec![own], "the custodian was asked once it was configured");
    assert!(matches!(table.get(own).expect("get"), Some(KeyRow::Destroyed { .. })), "and the row is a tombstone");
}

/// What the resident cache holds with keys per namespace — the occupancy the
/// plan asks to be reported (remediation plan NEW-3, for M26's per-realm
/// share): a realm with one generation whose N namespaces each sealed holds
/// 1 + 2N keys, its generation and, for each namespace, its own key and its
/// key at the generation. Before NEW-3 the same realm held one.
#[test]
fn the_key_cache_holds_two_keys_for_each_namespace_beside_its_realms_generation() {
    for n in [1u32, 4, 16] {
        let table = Arc::new(MemoryKeyTable::new());
        let r = ring(&table, custodian(&[(1, 7)]));
        r.provision(Realm(9), 0).expect("provision");
        for ns in 1..=n {
            seal_in(&r, Realm(9), ns, b"a value");
        }
        let resident = r.resident().iter().filter(|id| id.realm == Realm(9)).count();
        eprintln!("[occupancy] realm with {n} namespace(s) sealing: {resident} key(s) resident (was 1)");
        assert_eq!(resident, 1 + 2 * n as usize, "{:?}", r.resident());
    }
}

/// A remote realm's namespace keys are held to its share of the cache as its
/// other keys are (remediation plan M26): before, a remote custodian's keys
/// were never evicted by recency, because a read that missed one fetched it
/// under whatever lock it held — so a realm with a customer-held key could
/// keep the whole cache against every other. A key it gives up is not
/// fetched inside a statement: there it is refused as pending, with no call
/// to the custodian, and the next statement's start resolves it, unwrapped
/// there, and carries it.
#[test]
fn a_remote_realms_namespace_keys_are_held_to_its_share_and_resolved_at_its_next_start() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig {
            max_resident: 3,
            ..KeyRingConfig::default()
        },
    );
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    let held = seal_in(&r, Realm(7), 1, b"held");
    let epoch = engram_crypto::envelope_key_epoch(&held).expect("an envelope");
    let id = KeyId::in_namespace(Realm(7), engram_key::Namespace(1), epoch);
    for realm in 10..20 {
        let id = r.provision(Realm(realm), 0).expect("a local realm");
        r.key(id).expect("resident");
    }
    assert!(r.resident().len() <= 3, "the bound holds");
    assert!(
        r.resident().iter().any(|k| k.realm == Realm(7)),
        "the remote realm keeps a share of its own: {:?}",
        r.resident()
    );
    // Inside a statement, nothing is asked of the remote custodian: the keys
    // the realm gave up are refused as pending.
    let generation = KeyId::new(Realm(7), epoch);
    let namespace = KeyId::namespace(Realm(7), engram_key::Namespace(1));
    r.evict(Realm(7));
    let before = remote.unwraps();
    {
        let _statement = engram_crypto::hold_remote_unwraps();
        for k in [id, generation, namespace] {
            assert_eq!(r.key(k).err(), Some(KeyError::Pending(match k {
                k if k == id => generation,
                k => k,
            })), "{k} inside a statement");
        }
    }
    assert_eq!(remote.unwraps(), before, "a statement asked the remote custodian for a key it missed");
    // Its start resolves them, unwrapped there, and carries them: what the
    // statement opens is read from its own copy, whatever the cache holds.
    let resolved = r.resolve(Realm(7), &[engram_key::Namespace(1)], 0).expect("its custodian answers");
    assert!(remote.unwraps() > before, "the keys it gave up were unwrapped at the start");
    assert!(resolved.get(generation).is_some() && resolved.get(namespace).is_some(), "{resolved:?}");
    for realm in 20..30 {
        let id = r.provision(Realm(realm), 0).expect("a local realm");
        r.key(id).expect("resident");
    }
    let dek = resolved.get(id).expect("the namespace's key, resolved");
    assert_eq!(engram_crypto::open(&dek, &held).expect("opens").expose(), b"held");
    assert!(r.pinned_realms().contains(&Realm(7)), "the realm is pinned while its statement holds its keys");
    // Whichever path asks the ring for one of them inside the statement — a
    // write's sealer here — is served from the statement's copy, even with
    // the cache emptied of the realm.
    r.evict(Realm(7));
    let resolved = Arc::new(resolved);
    let unwraps = remote.unwraps();
    {
        let _statement = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&resolved) as Arc<dyn engram_crypto::CarriedKeys>);
        let sealed = r
            .sealer_in(Realm(7), engram_key::Namespace(1), 0)
            .expect("a write's sealer, from the statement's keys")
            .seal(&Secret::new(b"written".to_vec()))
            .into_vec();
        assert_eq!(engram_crypto::open(&dek, &sealed).expect("opens").expose(), b"written");
    }
    assert_eq!(remote.unwraps(), unwraps, "nothing was asked of the custodian inside the statement");
    drop(resolved);
    assert!(!r.pinned_realms().contains(&Realm(7)), "and released with them");
}

/// The resident cache is shared by every realm, and one realm's keys do not
/// crowd another's out of it (remediation plan M26): a realm that keeps
/// asking for keys — column keys, generations, namespaces, a customer-held
/// key's many epochs — evicts its own once it holds the most, never the key
/// of a realm holding fewer. Before, the least recently used key went,
/// whoever's it was, and a remote custodian's never did: a tenant making
/// column keys emptied the cache of every other tenant's, and a tenant with a
/// customer-held key could keep the whole of it.
#[test]
fn one_realms_many_keys_do_not_evict_another_realms_resident_key() {
    const MAX: usize = 16;
    let table = Arc::new(MemoryKeyTable::new());
    let r = KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig {
            max_resident: MAX,
            ..KeyRingConfig::default()
        },
    );
    // Two quiet tenants, their keys used once, at the start.
    let quiet: Vec<KeyId> = [1, 2]
        .into_iter()
        .map(|x| {
            let id = r.provision(Realm(x), 0).expect("provision");
            r.key(id).expect("resident");
            id
        })
        .collect();
    let held = |r: &KeyRing, realm: u32| r.resident().iter().filter(|id| id.realm == Realm(realm)).count();
    let quiet_kept = |r: &KeyRing, what: &str| {
        let resident = r.resident();
        for id in &quiet {
            assert!(resident.contains(id), "{what} evicted {id}, a quiet tenant's key: {resident:?}");
        }
        assert!(resident.len() <= MAX, "the bound holds: {resident:?}");
    };
    // A busy tenant: two hundred column keys, each used once.
    for _ in 0..200 {
        let k = r.create_column_key(Realm(9), 0).expect("a column key");
        r.key(k).expect("its key");
    }
    quiet_kept(&r, "a tenant's two hundred column keys");
    assert_eq!(held(&r, 9), MAX - quiet.len(), "the busy tenant holds the rest of the cache");
    // Its generations, and its namespaces' keys.
    for _ in 0..20 {
        r.rotate(Realm(9), 0).expect("rotate");
        r.sealer(Realm(9)).expect("a sealer under the new generation");
    }
    for ns in 1..=30 {
        seal_in(&r, Realm(9), ns, b"a value");
    }
    quiet_kept(&r, "a tenant's generations and namespaces");

    // A customer-held key's realm is held to the same share: its custodian's
    // keys are no longer kept at everyone else's expense.
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(8), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(8), 0).expect("provision");
    for _ in 0..40 {
        r.rotate(Realm(8), 0).expect("rotate");
    }
    r.prepare(Realm(8), 0).expect("its custodian answers");
    quiet_kept(&r, "a customer-held key's forty generations");
    assert!(held(&r, 8) > 0, "the remote tenant keeps a share of its own: {:?}", r.resident());
}

/// What one admission to the resident cache copies and walks, at 10,000
/// tenants through the server's default of 1,024 resident keys (L-1680, the
/// owner's scale rule, item 48): past a full cache each tenant's first key
/// use is an admission and an eviction. The cache was one copy-on-write map,
/// so an admission copied the whole of it, then walked it once for every
/// realm's share and once more for the key to give up — about 3,072 entries
/// a first key use, under the one writer lock every other first use waits
/// on. Counted, not timed: the time is L-1533's run, on the pod.
#[test]
fn an_admission_copies_and_walks_a_bounded_part_of_the_cache_at_ten_thousand_tenants() {
    const TENANTS: u32 = 10_000;
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let slots = KeyRingConfig::default().max_resident;
    let ids: Vec<KeyId> = (1..=TENANTS).map(|t| r.provision(Realm(t), 0).expect("provision")).collect();
    // The cache filled by the first tenants' keys; every tenant after them
    // is admitted past a full cache.
    let (filling, past) = ids.split_at(slots);
    for id in filling {
        r.key(*id).expect("the tenant's key");
    }
    let ((), trace) = engram_observe::with_trace(|| {
        for id in past {
            r.key(*id).expect("the tenant's key");
        }
    });
    let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    let admissions = counted("keyring.keys unwrapped");
    let evicted = counted("keyring.resident keys evicted");
    let work = counted("keyring.resident entries an admission copied or walked");
    assert_eq!(admissions, past.len() as u64, "the premise: every tenant's first key use was an admission");
    assert_eq!(evicted, admissions, "the premise: every admission past a full cache evicted a key");
    assert!(r.resident().len() <= slots, "the bound holds: {} resident", r.resident().len());
    let per = work as f64 / admissions as f64;
    eprintln!("[l1680] {TENANTS} tenants through {slots} slots: {work} entries copied or walked over {admissions} admissions, {per:.1} each");
    assert!(
        per <= 64.0,
        "an admission at {TENANTS} tenants through {slots} resident keys copied or walked {per:.1} entries \
         ({work} over {admissions} admissions): O(the cache), where it should be O(a shard)"
    );
}

/// The tenants in use stay resident while thousands of others pass through
/// the cache, and finding the key to give up stays bounded (L-1680): at
/// 10,000 tenants of one key each, every realm holds as many keys as every
/// other, so the tie-break among them — the one used longest ago — chooses
/// every victim. The index records each realm's recency as a writer last
/// read it, and a hit raises it with no lock; here 64 tenants are used
/// after every admission of another, so each of them is found used since
/// whenever the index looks at it, put back, and never given up.
#[test]
fn the_tenants_in_use_stay_resident_while_thousands_pass_through_the_cache() {
    const TENANTS: u32 = 10_000;
    const IN_USE: u32 = 64;
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let slots = KeyRingConfig::default().max_resident;
    let ids: Vec<KeyId> = (1..=TENANTS).map(|t| r.provision(Realm(t), 0).expect("provision")).collect();
    let (in_use, passing) = ids.split_at(IN_USE as usize);
    let (filling, past) = passing.split_at(slots - IN_USE as usize);
    for id in in_use.iter().chain(filling) {
        r.key(*id).expect("the tenant's key");
    }
    // Used since the cache filled, as the tenants in use are after every
    // admission below.
    for id in in_use {
        r.key(*id).expect("a tenant in use");
    }
    let ((), trace) = engram_observe::with_trace(|| {
        for id in past {
            r.key(*id).expect("a passing tenant's key");
            for held in in_use {
                r.key(*held).expect("a tenant in use");
            }
        }
    });
    let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    let admissions = counted("keyring.keys unwrapped");
    let work = counted("keyring.resident entries an admission copied or walked");
    assert_eq!(
        admissions,
        past.len() as u64,
        "a tenant in use was given up and unwrapped again: {} unwraps for {} passing tenants",
        admissions,
        past.len()
    );
    let resident: BTreeSet<KeyId> = r.resident().into_iter().collect();
    assert!(in_use.iter().all(|id| resident.contains(id)), "a tenant in use is not resident");
    let per = work as f64 / admissions as f64;
    eprintln!("[l1680] {IN_USE} tenants in use, {} passing through {slots} slots: {per:.1} entries copied or walked an admission", past.len());
    assert!(per <= 64.0, "an admission copied or walked {per:.1} entries ({work} over {admissions} admissions)");
}

/// A realm with an open statement is pinned, and the pin orders eviction
/// rather than holding keys (remediation plan M26, as built): of realms tied
/// for the most resident keys, one with no open statement gives a key up
/// first — even when the pinned realm's keys are the least recently used —
/// and a pinned realm holding the most on its own still gives one up, so an
/// open statement never holds the cache against the per-realm share. A busy
/// tenant always has a statement open; what that statement opens it reads
/// from the copy it carries, whatever its realm gives up meanwhile.
#[test]
fn a_pinned_realm_gives_up_a_key_after_an_unpinned_one_tied_with_it() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig {
            max_resident: 4,
            ..KeyRingConfig::default()
        },
    );
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    // Two tenants with customer-held keys, two generations each: a pin is
    // taken by a statement's start, which resolves a remote realm's keys.
    let (pinned, unpinned) = (Realm(7), Realm(8));
    for realm in [pinned, unpinned] {
        r.bind_realm(realm, Arc::clone(&remote) as Arc<dyn Custodian>);
        r.provision(realm, 0).expect("provision");
        r.rotate(realm, 0).expect("a second generation");
    }
    let current = KeyId::new(pinned, r.current_epoch(pinned).expect("its current generation"));
    let env = r.sealer(pinned).expect("a sealer").seal(&Secret::new(b"held".to_vec()));
    r.evict(pinned);
    let held = |realm: Realm| r.resident().iter().filter(|id| id.realm == realm).count();

    // The pinned realm's statement starts first, so its keys are the least
    // recently used of the four the cache holds.
    let statement = r.resolve(pinned, &[], 0).expect("its custodian answers");
    assert_eq!(statement.ids().count(), 2, "the statement carries both generations: {statement:?}");
    r.prepare(unpinned, 0).expect("the other tenant's keys, used after");
    assert_eq!((held(pinned), held(unpinned)), (2, 2), "{:?}", r.resident());
    assert_eq!(r.pinned_realms(), vec![pinned]);

    // A third tenant's key: the two holding the most are tied, and the one
    // with no open statement gives a key up.
    let third = r.provision(Realm(10), 0).expect("a local realm");
    r.key(third).expect("resident");
    assert_eq!(
        (held(pinned), held(unpinned)),
        (2, 1),
        "of two realms tied for the most keys, the pinned one gave a key up first, though the other's were \
         used more recently: {:?}",
        r.resident()
    );

    // A fourth: the pinned realm now holds the most on its own, and gives one
    // up all the same — the pin is no absolute hold.
    let fourth = r.provision(Realm(11), 0).expect("a local realm");
    r.key(fourth).expect("resident");
    assert_eq!(held(pinned), 1, "a pinned realm holding the most kept them all: {:?}", r.resident());
    assert!(r.resident().contains(&fourth) && r.resident().contains(&third), "{:?}", r.resident());
    assert!(r.resident().len() <= 4, "the bound holds: {:?}", r.resident());

    // The statement opens from its own copy whatever its realm gave up.
    let dek = statement.get(current).expect("the current generation, carried");
    assert_eq!(engram_crypto::open(&dek, &env).expect("opens").expose(), b"held");
    drop(statement);
    assert!(r.pinned_realms().is_empty(), "the pin goes with the statement's keys");
}

/// A pass over every realm — a replica's batch, a replay, a spill, a
/// compaction — resolves every existing key of every remote realm at its
/// start, each namespace's included, and carries them (remediation plan
/// M26): inside the pass, nothing is asked of a remote custodian, whatever
/// the cache gave up. It makes no key, pins no realm, resolves nothing of a
/// realm under the local keystore, and leaves out a realm whose custodian
/// does not answer, without failing for the realms after it. The realm it
/// leaves out is offline, and a pass asks its custodian again only once the
/// TTL has passed, while a statement's start asks it at once.
#[test]
fn a_pass_over_every_realm_resolves_each_remote_realms_keys_at_its_start() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    for realm in [7, 8] {
        r.bind_realm(Realm(realm), Arc::clone(&remote) as Arc<dyn Custodian>);
        r.provision(Realm(realm), 0).expect("provision");
    }
    let sealed: Vec<(u32, Vec<u8>)> = [1u32, 2].iter().map(|ns| (*ns, seal_in(&r, Realm(7), *ns, b"passed"))).collect();
    r.provision(Realm(1), 0).expect("a local realm");
    let changes = r.key_changes();
    for realm in [1, 7, 8] {
        r.evict(Realm(realm));
    }

    let pass = r.resolve_all_existing(None, 0).expect("the key table lists its realms");
    assert_eq!(r.key_changes(), changes, "a pass made a key");
    assert!(r.pinned_realms().is_empty(), "a pass pinned a realm");
    assert!(pass.ids().all(|id| id.realm != Realm(1)), "a local realm's keys were resolved: {pass:?}");
    let epoch = r.current_epoch(Realm(7)).expect("its generation");
    for ns in [1, 2] {
        let ns = engram_key::Namespace(ns);
        for id in [KeyId::namespace(Realm(7), ns), KeyId::in_namespace(Realm(7), ns, epoch)] {
            assert!(pass.get(id).is_some(), "{id} was not carried: {pass:?}");
        }
    }
    assert!(pass.ids().any(|id| id.realm == Realm(8)), "every remote realm is resolved: {pass:?}");

    // Inside the pass, with the cache emptied of the realm, each namespace's
    // value opens from what the pass carries, and nothing is asked.
    for realm in [7, 8] {
        r.evict(Realm(realm));
    }
    let pass = Arc::new(pass);
    let unwraps = remote.unwraps();
    {
        let _pass = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&pass) as Arc<dyn engram_crypto::CarriedKeys>);
        for (ns, env) in &sealed {
            assert_eq!(open_in(&r, Realm(7), *ns, env).expect("opens"), b"passed");
        }
    }
    assert_eq!(remote.unwraps(), unwraps, "a pass asked the remote custodian for a key it carried");

    // A custodian that does not answer leaves its realm out, and the realm
    // after it, another tenant's key manager, is resolved all the same.
    let other = Remote::named("remote:globex");
    r.register(Arc::clone(&other) as Arc<dyn Custodian>);
    r.bind_realm(Realm(9), Arc::clone(&other) as Arc<dyn Custodian>);
    r.provision(Realm(9), 0).expect("provision");
    seal_in(&r, Realm(9), 1, b"another tenant's");
    for realm in [7, 9] {
        r.evict(Realm(realm));
    }
    remote.set_down(true);
    let other_unwraps = other.unwraps();
    let pass = r.resolve_all_existing(Some(&[Realm(7), Realm(9), Realm(1)]), 0).expect("resolved without it");
    assert!(pass.ids().all(|id| id.realm != Realm(7)), "a realm whose custodian did not answer was carried: {pass:?}");
    let globex = KeyId::in_namespace(Realm(9), engram_key::Namespace(1), r.current_epoch(Realm(9)).expect("its generation"));
    assert!(pass.get(globex).is_some(), "the realm after one whose custodian did not answer was left out: {pass:?}");
    assert!(other.unwraps() > other_unwraps, "its custodian was asked");
    assert!(r.is_offline(Realm(7)), "and the realm is offline, as at a statement's start");

    // Its custodian back, a pass within the TTL asks it nothing: the realm's
    // own statements' starts do.
    remote.set_down(false);
    let unwraps = remote.unwraps();
    let ttl = KeyRingConfig::default().remote_ttl_ms;
    let pass = r.resolve_all_existing(Some(&[Realm(7)]), ttl - 1).expect("resolved");
    assert_eq!(remote.unwraps(), unwraps, "a pass asked the custodian of a realm it found offline within the TTL");
    assert!(pass.is_empty(), "{pass:?}");
    let pass = r.resolve_all_existing(Some(&[Realm(7)]), ttl).expect("resolved");
    assert!(remote.unwraps() > unwraps, "a pass past the TTL asks it again");
    assert!(pass.ids().any(|id| id.realm == Realm(7)), "and carries what it answers: {pass:?}");
    assert!(r.is_offline(Realm(7)), "which a pass does not bring back online");
    drop(r.resolve(Realm(7), &[], ttl).expect("a statement's start"));
    assert!(!r.is_offline(Realm(7)), "a statement's start brings it back");
}

/// A pass over every realm nested in a statement — `CALL
/// engram.checkpoint()`'s spill, inside its statement — asks no custodian
/// (remediation plan M26, and its review): the statement holds remote
/// unwraps, so the pass carries what is resident and nothing more, however
/// long since the realm was verified. It used to verify a remote realm past
/// its TTL afresh there, unwrapping each of its keys inside the statement,
/// and to drop the whole realm, its resident keys too, at the first key
/// missing.
#[test]
fn a_pass_inside_a_statement_asks_no_custodian_and_carries_what_is_resident() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    let env = seal_in(&r, Realm(7), 1, b"resident");
    r.resolve(Realm(7), &[], 0).expect("verified");
    let generation = KeyId::new(Realm(7), engram_crypto::envelope_key_epoch(&env).expect("an envelope"));
    let resident: Vec<KeyId> = r.resident().into_iter().filter(|id| id.realm == Realm(7)).collect();
    assert!(resident.len() >= 3, "{resident:?}");
    // One of its keys out of the ring, and the realm past its TTL.
    r.evict(Realm(7));
    r.key(generation).expect("its generation back");
    let past = KeyRingConfig::default().remote_ttl_ms * 2;
    let unwraps = remote.unwraps();
    let pass = {
        let _statement = engram_crypto::hold_remote_unwraps();
        r.resolve_all_existing(Some(&[Realm(7)]), past).expect("resolved")
    };
    assert_eq!(remote.unwraps(), unwraps, "a pass inside a statement asked a remote custodian");
    assert!(pass.get(generation).is_some(), "a pass inside a statement dropped what was resident: {pass:?}");
}

/// What a pass over every realm fetches at its start is held resident only
/// where the cache has room (remediation plan M26, and its review): the pass
/// carries its own copy, and gives up no serving tenant's key to hold it. A
/// spill's start used to unwrap every key of every remote tenant into the
/// shared cache, evicting the tenants that were serving down to their share
/// on every maintenance tick.
#[test]
fn a_pass_over_every_realm_evicts_no_key_to_hold_its_own() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig {
            max_resident: 3,
            ..KeyRingConfig::default()
        },
    );
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    let env = seal_in(&r, Realm(7), 1, b"carried");
    r.evict(Realm(7));
    // The serving tenant's three keys fill the cache.
    r.provision(Realm(2), 0).expect("a serving tenant");
    seal_in(&r, Realm(2), 1, b"served");
    let serving: Vec<KeyId> = r.resident();
    assert_eq!(serving.len(), 3, "{serving:?}");
    assert!(serving.iter().all(|id| id.realm == Realm(2)), "{serving:?}");

    let pass = Arc::new(r.resolve_all_existing(None, 0).expect("resolved"));
    assert_eq!(r.resident(), serving, "a pass's start evicted a serving tenant's key for its own");
    let _pass = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&pass) as Arc<dyn engram_crypto::CarriedKeys>);
    assert_eq!(open_in(&r, Realm(7), 1, &env).expect("opens from what the pass carries"), b"carried");
}

/// A key a remote custodian makes inside a statement or a pass is the
/// ring's at once (remediation plan M26, and its review): what made it asks
/// for it next — a first write's sealer, an opt-in's rewrite of a realm
/// with no keys yet, the store's integrity key on first use — and the start
/// resolved only the keys that existed then. It was refused as pending, so
/// the opt-in of a directory under OpenBao failed at every boot.
#[test]
fn a_key_made_inside_a_statement_is_served_to_it_at_once() {
    let table = Arc::new(MemoryKeyTable::new());
    let remote = Remote::new();
    let r = ring(&table, Arc::clone(&remote) as Arc<dyn Custodian>);
    let _statement = engram_crypto::hold_remote_unwraps();
    r.provision(Realm(7), 0).expect("its first key");
    let env = r
        .sealer_in(Realm(7), engram_key::Namespace(1), 0)
        .expect("the sealer of a key made inside the statement")
        .seal(&Secret::new(b"made".to_vec()))
        .into_vec();
    assert_eq!(open_in(&r, Realm(7), 1, &env).expect("opens"), b"made");
    r.stable_key(Realm(0), 0).expect("a stable key made on first use");
    r.rotate(Realm(7), 0).expect("a rotation");
    r.sealer(Realm(7)).expect("the rotation's new generation");
}

/// The budget of keys per namespace (remediation plan NEW-3, in the RP4/V5
/// direction): a namespace's key is held resident as any key is, so a sealed
/// read's hit is the one read of the cache it always was. Same binary, arms
/// interleaved, medians of seven with their ranges: a value opened through
/// the ring under its realm's generation key — the shape before NEW-3 — and
/// under its namespace's key; the cache hit alone; and the miss, once per
/// namespace and generation, where the namespace's key is derived from the
/// two keys it comes from. Run with
/// `cargo test --release -p engram-crypto --test keyring -- --ignored --nocapture sealed_read`.
#[test]
#[ignore]
fn the_sealed_read_path_costs_the_same_under_a_namespace_key() {
    use std::hint::black_box;
    use std::time::Instant;
    const OPENS: usize = 200_000;
    const MISSES: usize = 2_000;
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let realm = Realm(11);
    let ns = engram_key::Namespace(3);
    r.provision(realm, 0).expect("provision");
    let mut realm_sealer = r.sealer(realm).expect("the realm's sealer");
    let mut ns_sealer = r.sealer_in(realm, ns, 0).expect("the namespace's sealer");
    let value = Secret::new(vec![7u8; 64]);
    let realm_envs: Vec<_> = (0..64).map(|_| realm_sealer.seal(&value).into_vec()).collect();
    let ns_envs: Vec<_> = (0..64).map(|_| ns_sealer.seal(&value).into_vec()).collect();
    let epoch = engram_crypto::envelope_key_epoch(&ns_envs[0]).expect("an envelope");
    let (realm_id, ns_id) = (KeyId::new(realm, epoch), KeyId::in_namespace(realm, ns, epoch));
    let opens = |id: KeyId, envs: &[Vec<u8>]| {
        let t = Instant::now();
        for i in 0..OPENS {
            let dek = r.key(id).expect("a hit");
            let p = engram_crypto::open(&dek, &envs[i % envs.len()]).expect("opens");
            black_box(p.len());
        }
        t.elapsed().as_nanos() as f64 / OPENS as f64
    };
    let hits = |id: KeyId| {
        let t = Instant::now();
        for _ in 0..OPENS {
            black_box(r.key(id).expect("a hit"));
        }
        t.elapsed().as_nanos() as f64 / OPENS as f64
    };
    let misses = |id: KeyId| {
        let mut total = 0u128;
        for _ in 0..MISSES {
            r.evict(realm);
            let t = Instant::now();
            black_box(r.key(id).expect("a miss"));
            total += t.elapsed().as_nanos();
        }
        total as f64 / MISSES as f64
    };
    let (mut open_realm, mut open_ns, mut hit_realm, mut hit_ns, mut miss_realm, mut miss_ns) =
        (vec![], vec![], vec![], vec![], vec![], vec![]);
    for _ in 0..7 {
        open_realm.push(opens(realm_id, &realm_envs));
        open_ns.push(opens(ns_id, &ns_envs));
        hit_realm.push(hits(realm_id));
        hit_ns.push(hits(ns_id));
        miss_realm.push(misses(realm_id));
        miss_ns.push(misses(ns_id));
    }
    let report = |what: &str, a: &mut Vec<f64>, b: &mut Vec<f64>| {
        a.sort_by(f64::total_cmp);
        b.sort_by(f64::total_cmp);
        eprintln!(
            "[sealed read] {what}: realm generation key {:.1} ns ({:.1}-{:.1}), namespace key {:.1} ns ({:.1}-{:.1}), {:+.1}%",
            a[3],
            a[0],
            a[6],
            b[3],
            b[0],
            b[6],
            (b[3] - a[3]) / a[3] * 100.0
        );
    };
    report("a 64-byte value opened through the ring, a hit", &mut open_realm, &mut open_ns);
    report("the cache hit alone", &mut hit_realm, &mut hit_ns);
    report("a miss (unwrap, and for a namespace key the derivation)", &mut miss_realm, &mut miss_ns);
}

/// The budget of resolving keys at a statement's start (remediation plan
/// M26): the hit path takes no new lock, and what a statement's start and a
/// key miss cost. Same binary, arms interleaved, medians of
/// seven with their ranges: the cache hit with remote unwraps held and not;
/// a statement's start for a realm under the local keystore (one atomic load
/// while no realm's keys are remote, one more read of the bindings once one
/// is) and for a remote realm whose keys are resident; and a miss, local
/// (the doomed check, the row, the unwrap) and remote under a statement (the
/// pending refusal, and the key the statement carries, served once the ring
/// has asked whether its destruction was recorded). A server's ring always
/// has a listener, its audit trail, which each miss tells: what telling it
/// costs is engram-server's `audit::tests::what_telling_the_trail_of_a_key_miss_costs`,
/// through the trail itself, which holds a key's records aside and wakes its
/// thread once in many. This test's arm of a listener that woke a thread for
/// every record and never synced was no trail, and overstated the cost
/// (L-1593): it is gone. And, interleaved
/// with the statement's arms in the same binary, the same start and the same
/// carried miss through a set the ring registers — a graph's maintenance
/// pass's, which is resolved by the same code and registered as every pass's
/// is — the registry's cost a statement no longer pays (remediation plan
/// L-1464); and the registry build's own statement start exactly, its set
/// registered with no list of realms allocated, with the miss served from
/// it. Run with
/// `cargo test --release -p engram-crypto --test keyring -- --ignored --nocapture a_statements_start_and_a_key_miss_cost`.
#[test]
#[ignore]
fn what_a_statements_start_and_a_key_miss_cost_beside_the_cache_hit() {
    use std::hint::black_box;
    use std::time::Instant;
    const N: usize = 200_000;
    const MISSES: usize = 2_000;
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let local = Realm(11);
    let ns = engram_key::Namespace(3);
    r.provision(local, 0).expect("provision");
    let env = seal_in(&r, local, 3, b"a value");
    let epoch = engram_crypto::envelope_key_epoch(&env).expect("an envelope");
    let id = KeyId::in_namespace(local, ns, epoch);
    let per = |f: &dyn Fn(), n: usize| {
        let t = Instant::now();
        for _ in 0..n {
            f();
        }
        t.elapsed().as_nanos() as f64 / n as f64
    };
    let hit = || {
        black_box(r.key(id).expect("a hit"));
    };
    let hit_held = || {
        let _statement = engram_crypto::hold_remote_unwraps();
        black_box(r.key(id).expect("a hit"));
    };
    let start_local = || {
        black_box(r.resolve(local, &[ns], 0).expect("nothing to resolve"));
    };
    let generation = KeyId::new(local, epoch);
    let miss_local = || {
        r.evict(local);
        black_box(r.key(generation).expect("unwrapped"));
    };
    let mut arms: [Vec<f64>; 12] = Default::default();
    for _ in 0..7 {
        arms[0].push(per(&hit, N));
        arms[1].push(per(&hit_held, N));
        arms[2].push(per(&start_local, N));
        arms[3].push(per(&miss_local, MISSES));
    }
    // Once a realm's keys are remote, a local realm's start reads the
    // bindings too; and a remote realm's start, its keys resident.
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    let remote_env = seal_in(&r, Realm(7), 3, b"a remote value");
    let remote_gen = KeyId::new(Realm(7), engram_crypto::envelope_key_epoch(&remote_env).expect("an envelope"));
    r.resolve(Realm(7), &[ns], 0).expect("resolved");
    let start_remote = || {
        black_box(r.resolve(Realm(7), &[ns], 0).expect("resident"));
    };
    let miss_remote_held = || {
        r.evict(Realm(7));
        let _statement = engram_crypto::hold_remote_unwraps();
        assert!(matches!(black_box(r.key(remote_gen)), Err(KeyError::Pending(_))));
    };
    let carried = Arc::new(r.resolve(Realm(7), &[ns], 0).expect("resolved"));
    let miss_remote_carried = || {
        r.evict(Realm(7));
        let _statement = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&carried) as Arc<dyn engram_crypto::CarriedKeys>);
        black_box(r.key(remote_gen).expect("carried"));
    };
    // The registry's arms: the same start and the same miss, through a set
    // the ring registers and shares.
    let start_registered = || {
        black_box(r.resolve_existing(Realm(7), &[ns], 0).expect("resident"));
    };
    let registered = Arc::new(r.resolve_existing(Realm(7), &[ns], 0).expect("resolved"));
    let miss_remote_registered = || {
        r.evict(Realm(7));
        let _pass = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&registered) as Arc<dyn engram_crypto::CarriedKeys>);
        black_box(r.key(remote_gen).expect("carried"));
    };
    // The registry build's statement start exactly: the statement's start,
    // its set registered with no list of realms allocated, and the miss
    // served from that set.
    let start_as_registered = || {
        black_box(r.resolve_registered_for_measurement(Realm(7), &[ns], 0).expect("resident"));
    };
    let as_registered = Arc::new(r.resolve_registered_for_measurement(Realm(7), &[ns], 0).expect("resolved"));
    let miss_remote_as_registered = || {
        r.evict(Realm(7));
        let _statement = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&as_registered) as Arc<dyn engram_crypto::CarriedKeys>);
        black_box(r.key(remote_gen).expect("carried"));
    };
    for _ in 0..7 {
        arms[4].push(per(&start_local, N));
        arms[5].push(per(&start_remote, N / 10));
        arms[8].push(per(&start_registered, N / 10));
        arms[6].push(per(&miss_remote_held, MISSES));
        arms[7].push(per(&miss_remote_carried, MISSES));
        arms[9].push(per(&miss_remote_registered, MISSES));
        arms[10].push(per(&start_as_registered, N / 10));
        arms[11].push(per(&miss_remote_as_registered, MISSES));
    }
    let names = [
        "the cache hit",
        "the cache hit, remote unwraps held",
        "a statement's start, local keystore, no remote realm",
        "a miss, local keystore (doomed check, row, unwrap)",
        "a statement's start, local keystore, a remote realm bound",
        "a statement's start, remote realm, its keys resident",
        "a miss inside a statement, remote realm (refused as pending)",
        "a miss inside a statement, remote realm, served from what it carries",
        "the same start, remote realm, its carried set registered with the ring",
        "the same miss, remote realm, served from a carried set registered with the ring",
        "the registry build's statement start: the same start, its set registered, no realm list allocated",
        "the registry build's carried miss: the same miss, served from that set",
    ];
    for (name, a) in names.iter().zip(arms.iter_mut()) {
        a.sort_by(f64::total_cmp);
        eprintln!("[m26] {name}: {:.1} ns ({:.1}-{:.1})", a[3], a[0], a[6]);
    }
}

/// The budget of a pass over every realm resolving its keys at its start
/// (remediation plan M26, the every-realm passes): paid once per replica
/// batch, replay, spill, compaction or directory open, never per value.
/// Same binary, the four arms interleaved in each of seven rounds, medians
/// with their ranges: a ring no realm's keys are remote in (one atomic
/// load); a replica's batch naming one remote realm, its keys resident,
/// beside a statement's start for that realm; and a pass over every realm the
/// key table knows — the remote realm and a hundred under the local
/// keystore, each listed once and passed over. The key ring's part alone:
/// what a batch costs through the store is
/// `what_a_replica_batchs_start_costs_through_the_store` in engram-store.
/// Run with
/// `cargo test --release -p engram-crypto --test keyring -- --ignored --nocapture a_pass_over_every_realms_start_costs`.
#[test]
#[ignore]
fn what_a_pass_over_every_realms_start_costs() {
    use std::hint::black_box;
    use std::time::Instant;
    const N: usize = 20_000;
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let local_only = ring(&Arc::new(MemoryKeyTable::new()), custodian(&[(1, 7)]));
    for realm in 100..200 {
        for k in [&r, &local_only] {
            k.provision(Realm(realm), 0).expect("provision");
            seal_in(k, Realm(realm), 1, b"a local value");
        }
    }
    let per = |f: &dyn Fn(), n: usize| {
        let t = Instant::now();
        for _ in 0..n {
            f();
        }
        t.elapsed().as_nanos() as f64 / n as f64
    };
    let nothing_remote = || {
        black_box(local_only.resolve_all_existing(None, 0).expect("nothing to resolve"));
    };
    let mut arms: [Vec<f64>; 4] = Default::default();
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    seal_in(&r, Realm(7), 1, b"a remote value");
    let ns = engram_key::Namespace(1);
    r.resolve(Realm(7), &[ns], 0).expect("resolved");
    let batch = || {
        black_box(r.resolve_all_existing(Some(&[Realm(7)]), 0).expect("resident"));
    };
    let statement = || {
        black_box(r.resolve(Realm(7), &[ns], 0).expect("resident"));
    };
    let every = || {
        black_box(r.resolve_all_existing(None, 0).expect("resident"));
    };
    for _ in 0..7 {
        arms[0].push(per(&nothing_remote, N * 10));
        arms[1].push(per(&batch, N));
        arms[2].push(per(&statement, N));
        arms[3].push(per(&every, N / 10));
    }
    let names = [
        "a pass's start, a ring no realm's keys are remote in",
        "the key ring's part of a replica batch's start naming one remote realm, its keys resident",
        "a statement's start for that realm, for reference",
        "a pass's start over every realm: the remote one and a hundred local",
    ];
    for (name, a) in names.iter().zip(arms.iter_mut()) {
        a.sort_by(f64::total_cmp);
        eprintln!("[m26 passes] {name}: {:.1} ns ({:.1}-{:.1})", a[3], a[0], a[6]);
    }
}

/// A graph's maintenance pass resolves a remote realm's keys at its start as
/// a statement does, but makes none (remediation plan M26): opening a
/// tenant's graph — a reader logging on, the server starting — made the
/// realm's first key and its namespace's key at the tenant's key manager, so
/// a key manager refusing to make one was met by no statement, and the
/// realm's first write found its keys made already. A statement's start
/// makes them, and a pass after it resolves them.
#[test]
fn a_graph_pass_makes_no_key_a_statements_start_makes_them() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    let ns = engram_key::Namespace(1);
    let pass = r.resolve_existing(Realm(7), &[ns], 0).expect("nothing to make");
    assert!(pass.is_empty(), "a pass resolved keys of a realm that has none: {pass:?}");
    drop(pass);
    assert_eq!(table.keys(Realm(7)).expect("keys"), Vec::<KeyId>::new(), "a pass made a key");

    let statement = r.resolve(Realm(7), &[ns], 0).expect("its custodian answers");
    let made = table.keys(Realm(7)).expect("keys");
    assert!(
        made.iter().any(|id| id.ns.is_none()) && made.contains(&KeyId::namespace(Realm(7), ns)),
        "a statement's start makes the realm's first key and its namespace's: {made:?}"
    );
    assert!(!statement.is_empty(), "and carries them: {statement:?}");
    drop(statement);
    r.evict(Realm(7));
    let pass = r.resolve_existing(Realm(7), &[ns], 0).expect("its custodian answers");
    assert!(
        made.iter().all(|id| pass.get(*id).is_some()),
        "a pass resolves the keys that exist: {pass:?}, {made:?}"
    );
}

/// A realm bound back to the keystore whose rows a rewrap has not moved yet
/// — an interrupted UNBIND — still has keys only its remote custodian can
/// unwrap. Its statements resolve them at their start as a remote realm's
/// do, so inside a statement none is refused as pending for want of a
/// resolution that was never asked for (remediation plan M26).
#[test]
fn a_realm_left_with_a_remote_row_resolves_it_at_a_statements_start() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    let id = r.provision(Realm(7), 0).expect("provision");
    // Bound back to the keystore, with no rewrap: the row is still remote.
    r.unbind_realm(Realm(7));
    let resolved = r.resolve(Realm(7), &[], 0).expect("its custodian answers");
    assert!(resolved.get(id).is_some(), "the remote row was not resolved: {resolved:?}");
    r.evict(Realm(7));
    let resolved = Arc::new(resolved);
    let _statement = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&resolved) as Arc<dyn engram_crypto::CarriedKeys>);
    assert!(r.key(id).is_ok(), "inside the statement, the key it resolved");
    // A realm all of whose keys are the keystore's resolves nothing.
    let local = r.provision(Realm(8), 0).expect("a local realm");
    drop(_statement);
    assert!(r.resolve(Realm(8), &[], 0).expect("nothing to ask").is_empty());
    assert!(r.key(local).is_ok());
}

/// A shred, a namespace's drop and a column key's drop reach a statement
/// already running under a remote custodian (remediation plan NEW-8, and
/// M26's review): from the record on, nothing the statement carries of what
/// was destroyed opens, and nothing new is sealed under it — as a statement
/// under the keystore misses the evicted key and is refused by the record.
/// The statement carries the keys its start resolved, and a carried key was
/// served before the ring asked whether it was doomed, so a statement running
/// when its tenant was shredded kept opening the tenant's values, and writing
/// new ones into a dropped namespace, until it ended.
#[test]
fn a_shred_or_a_drop_refuses_the_keys_a_running_statement_carries() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    let (dropped, sibling) = (engram_key::Namespace(1), engram_key::Namespace(2));
    let generation = r.provision(Realm(7), 0).expect("provision");
    let in_realm = r.sealer(Realm(7)).expect("the realm's sealer").seal(&Secret::new(b"the realm's".to_vec()));
    let in_dropped = seal_in(&r, Realm(7), 1, b"the dropped namespace's");
    let in_sibling = seal_in(&r, Realm(7), 2, b"its sibling's");
    let column = r.create_column_key(Realm(7), 0).expect("a column key");
    let resolved = Arc::new(r.resolve(Realm(7), &[dropped, sibling], 0).expect("its custodian answers"));
    assert!(
        [generation, column, KeyId::namespace(Realm(7), dropped)].iter().all(|id| resolved.get(*id).is_some()),
        "the fixture: the statement carries what is destroyed below: {resolved:?}"
    );
    let _statement = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&resolved) as Arc<dyn engram_crypto::CarriedKeys>);
    assert_eq!(open_in(&r, Realm(7), 1, &in_dropped).expect("opens"), b"the dropped namespace's");
    let refused = |id: KeyId, what: &str| {
        assert_eq!(r.key(id).err(), Some(KeyError::Destroyed(id)), "{what}, carried by the running statement");
    };

    r.destroy_keys(Realm(7), &[column.epoch], 1).expect("the column key's drop");
    refused(column, "a dropped column key");
    assert!(
        matches!(r.column_sealer(column), Err(KeyError::Destroyed(_))),
        "a dropped column key sealed a value inside the running statement"
    );

    r.drop_namespace(Realm(7), dropped, &[], 2).expect("DROP NAMESPACE");
    let at = |ns| KeyId::in_namespace(Realm(7), ns, generation.epoch);
    refused(KeyId::namespace(Realm(7), dropped), "a dropped namespace's own key");
    refused(at(dropped), "a dropped namespace's key at the realm's generation");
    assert!(
        matches!(r.sealer_in(Realm(7), dropped, 2), Err(KeyError::Destroyed(_))),
        "a dropped namespace took a new value inside the running statement"
    );
    assert_eq!(
        open_in(&r, Realm(7), 2, &in_sibling).expect("its sibling opens"),
        b"its sibling's",
        "the drop reached the dropped namespace's sibling"
    );

    r.destroy_realm(Realm(7), 3).expect("the tenant's shred");
    refused(generation, "a shredded realm's generation");
    refused(at(sibling), "a shredded realm's namespace key");
    assert!(
        matches!(r.open(Realm(7), &in_realm, &[]), Ok(OpenOutcome::Shredded(_))),
        "a shredded realm's value opened inside the running statement"
    );
    assert!(
        matches!(r.sealer_in(Realm(7), sibling, 3), Err(KeyError::Destroyed(_))),
        "a shredded realm took a new value inside the running statement"
    );
}

/// A custodian holding its own roots, as the keystore does, whose wrap can be
/// held open: what a key made while a root rotation runs looks like.
struct Rooted {
    roots: std::sync::Mutex<Vec<(u32, u8)>>,
    current: std::sync::RwLock<LocalCustodian>,
    /// Set while a wrap is held; the wrap returns once it is cleared.
    hold: std::sync::Mutex<bool>,
    held: std::sync::Condvar,
    holding: std::sync::atomic::AtomicBool,
    /// Run once, at the start of the next unwrap: what may happen while a
    /// reader that has read a row is descheduled before it unwraps it.
    meanwhile: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Rooted {
    fn new() -> Rooted {
        Rooted {
            roots: std::sync::Mutex::new(vec![(1, 1)]),
            current: std::sync::RwLock::new(LocalCustodian::new(vec![(1, [1; 32])], rng())),
            hold: std::sync::Mutex::new(false),
            held: std::sync::Condvar::new(),
            holding: std::sync::atomic::AtomicBool::new(false),
            meanwhile: std::sync::Mutex::new(None),
        }
    }
    fn before_next_unwrap(&self, f: impl FnOnce() + Send + 'static) {
        *self.meanwhile.lock().unwrap() = Some(Box::new(f));
    }
    fn set_roots(&self, roots: Vec<(u32, u8)>) {
        *self.current.write().unwrap() = LocalCustodian::new(roots.iter().map(|(e, b)| (*e, [*b; 32])).collect(), rng());
        *self.roots.lock().unwrap() = roots;
    }
}

impl Custodian for Rooted {
    fn name(&self) -> &str {
        "keystore"
    }
    fn root_epoch(&self) -> u32 {
        self.current.read().unwrap().root_epoch()
    }
    fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let w = self.current.read().unwrap().wrap(id, m);
        let mut hold = self.hold.lock().unwrap();
        while *hold {
            self.holding.store(true, std::sync::atomic::Ordering::SeqCst);
            hold = self.held.wait(hold).unwrap();
        }
        w
    }
    fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        let meanwhile = self.meanwhile.lock().unwrap().take();
        if let Some(f) = meanwhile {
            f();
        }
        self.current.read().unwrap().unwrap(id, w)
    }
    fn rotate_root(&self) -> Result<Option<u32>, KeyError> {
        let mut roots = self.roots.lock().unwrap().clone();
        let next = roots.last().map_or(1, |(e, _)| e + 1);
        roots.push((next, next as u8));
        self.set_roots(roots);
        Ok(Some(next))
    }
    fn retire_roots_below(&self, epoch: u32) -> Result<(), KeyError> {
        let roots = self.roots.lock().unwrap().iter().copied().filter(|(e, _)| *e >= epoch).collect();
        self.set_roots(roots);
        Ok(())
    }
}

/// A root rotation (remediation plan M25) rewraps every row under the new
/// root and forgets the old — and a key whose wrap under the old root was in
/// flight as the rotation began is not left under the root it forgets: no key
/// is wrapped while the root changes.
#[test]
fn a_key_made_while_the_root_rotates_is_never_left_under_a_forgotten_root() {
    let table = Arc::new(MemoryKeyTable::new());
    let rooted = Arc::new(Rooted::new());
    let r = Arc::new(ring(&table, Arc::clone(&rooted) as Arc<dyn Custodian>));
    r.provision(Realm(1), 0).expect("provision");
    r.rotate(Realm(1), 1).expect("rotate");
    let sealed = r.sealer(Realm(1)).expect("sealer").seal(&Secret::new(b"under root 1".to_vec()));

    // A first write to realm 5 wraps its key under root 1, and is held there.
    *rooted.hold.lock().unwrap() = true;
    let maker = {
        let r = Arc::clone(&r);
        std::thread::spawn(move || r.provision(Realm(5), 2))
    };
    while !rooted.holding.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::yield_now();
    }
    let rotator = {
        let r = Arc::clone(&r);
        std::thread::spawn(move || r.rotate_root())
    };
    std::thread::sleep(std::time::Duration::from_millis(200));
    *rooted.hold.lock().unwrap() = false;
    rooted.held.notify_all();
    maker.join().expect("the maker").expect("realm 5's key");
    let rotated = rotator.join().expect("the rotator").expect("the rotation").expect("a keystore rotates its root");
    assert_eq!(rotated.root, 2);

    assert_eq!(*rooted.roots.lock().unwrap(), vec![(2, 2)], "the old root is forgotten");
    for realm in [Realm(1), Realm(5)] {
        for id in table.keys(realm).expect("keys") {
            let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("row") else {
                continue;
            };
            assert_eq!(wrapped.root_epoch, 2, "{id} was left under root {}", wrapped.root_epoch);
            rooted.unwrap(id, &wrapped).unwrap_or_else(|e| panic!("{id} no longer unwraps: {e}"));
        }
    }
    // The keys are the keys they were: what was sealed opens.
    r.evict(Realm(1));
    assert_eq!(opened(r.open(Realm(1), &sealed, &[]).expect("open")), b"under root 1");
}

/// A root rotation is meant to go unnoticed (remediation plan M25), and it
/// takes no lock a reader holds: a key missed from the cache is read from the
/// table, and unwrapped after. A rotation that ran between the two has
/// rewrapped the row under its new root and forgotten the one the reader
/// read it under. The reader reads the row again and is answered — not
/// refused as unavailable — and so is a rewrap (a BIND or UNBIND of the
/// realm's keys) caught the same way.
#[test]
fn a_key_read_while_the_root_rotates_is_answered_not_refused() {
    let table = Arc::new(MemoryKeyTable::new());
    let rooted = Arc::new(Rooted::new());
    let r = Arc::new(ring(&table, Arc::clone(&rooted) as Arc<dyn Custodian>));
    r.provision(Realm(1), 0).expect("provision");
    let sealed = r.sealer(Realm(1)).expect("sealer").seal(&Secret::new(b"under root 1".to_vec()));
    r.evict(Realm(1));
    let rotating = Arc::clone(&r);
    rooted.before_next_unwrap(move || {
        rotating.rotate_root().expect("the rotation").expect("a keystore rotates its root");
    });
    let read = r.open(Realm(1), &sealed, &[]).expect("a key read while the root rotated was refused");
    assert_eq!(opened(read), b"under root 1");
    assert_eq!(*rooted.roots.lock().unwrap(), vec![(2, 2)], "the rotation ran, and forgot root 1");

    // A realm's keys moved to another custodian while the root rotates.
    r.provision(Realm(7), 1).expect("provision");
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    let rotating = Arc::clone(&r);
    rooted.before_next_unwrap(move || {
        rotating.rotate_root().expect("the rotation").expect("a keystore rotates its root");
    });
    r.rewrap().expect("a rewrap that met a root rotation was refused");
    assert_eq!(*rooted.roots.lock().unwrap(), vec![(3, 3)], "the second rotation ran");
    for id in table.keys(Realm(7)).expect("keys") {
        let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("row") else {
            continue;
        };
        assert_eq!(wrapped.custodian, "remote:acme", "{id} was not moved to the realm's custodian");
    }
}

/// A remote custodian that records every key it is asked to unwrap, and
/// refuses the ones it has withdrawn: a customer revoking this server's
/// access to one namespace's own key — under OpenBao, a Transit key of its
/// own.
struct Asked {
    inner: LocalCustodian,
    asked: std::sync::Mutex<Vec<KeyId>>,
    withdrawn: std::sync::Mutex<BTreeSet<KeyId>>,
}

impl Asked {
    fn new() -> Arc<Asked> {
        Arc::new(Asked {
            inner: LocalCustodian::new(vec![(1, [4u8; 32])], rng()),
            asked: std::sync::Mutex::new(Vec::new()),
            withdrawn: std::sync::Mutex::new(BTreeSet::new()),
        })
    }
    /// What it was asked to unwrap since it was last asked this.
    fn asked(&self) -> Vec<KeyId> {
        std::mem::take(&mut *self.asked.lock().expect("lock"))
    }
    fn withdraw(&self, id: KeyId) {
        self.withdrawn.lock().expect("lock").insert(id);
    }
}

impl Custodian for Asked {
    fn name(&self) -> &str {
        "remote:asked"
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let mut w = self.inner.wrap(id, m)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.asked.lock().expect("lock").push(id);
        if self.withdrawn.lock().expect("lock").contains(&id) {
            return Err(KeyError::Unavailable {
                detail: "the customer withdrew this server's access to the key".into(),
            });
        }
        self.inner.unwrap(id, w)
    }
}

/// A remote realm's keys are asked for again once its custodian's last
/// answer is older than the TTL — per namespace (the R4 review's F175): a
/// statement past the TTL waits on its realm's own keys and the keys of the
/// namespaces it reads, never on every namespace of the realm. Before, the
/// realm was one stamp, and the one statement that crossed the TTL unwrapped
/// every live key of the realm, each namespace's own key included — a round
/// trip per namespace, at the start of a statement that named one. A
/// namespace no statement used meanwhile is asked at its next use, so the
/// TTL still bounds how long a withdrawn key serves.
#[test]
fn a_statement_past_the_ttl_reverifies_only_the_keys_of_its_own_namespaces() {
    use engram_key::Namespace;
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Asked::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    let generation = r.provision(Realm(7), 0).expect("provision");
    for ns in 1..=8 {
        r.namespace_key(Realm(7), Namespace(ns), 0).expect("a namespace's own key");
    }
    assert!(r.prepare_all(0).expect("the boot resolves every remote key").is_empty(), "nothing is offline");
    let at_boot: BTreeSet<KeyId> = remote.asked().into_iter().collect();
    assert_eq!(at_boot.len(), 9, "the boot asks for the realm's generation and every namespace's key: {at_boot:?}");

    let past = KeyRingConfig::default().remote_ttl_ms + 1;
    let own = |ns| KeyId::namespace(Realm(7), Namespace(ns));
    drop(r.resolve(Realm(7), &[Namespace(3)], past).expect("its custodian answers"));
    let asked = remote.asked();
    assert_eq!(
        asked.iter().copied().collect::<BTreeSet<_>>(),
        [generation, own(3)].into_iter().collect::<BTreeSet<_>>(),
        "a statement reading namespace 3 past the TTL asked the custodian for: {asked:?}"
    );
    assert_eq!(asked.len(), 2, "each asked once: {asked:?}");
    drop(r.resolve(Realm(7), &[Namespace(3)], past + 1).expect("within the TTL of its last answer"));
    assert_eq!(remote.asked(), Vec::<KeyId>::new(), "a namespace answered within the TTL was asked again");

    // Namespace 5's key, withdrawn since: refused at that namespace's next
    // start, though the statement before it crossed the TTL after the boot.
    remote.withdraw(own(5));
    let refused = r.resolve(Realm(7), &[Namespace(5)], past + 2);
    assert!(
        matches!(refused, Err(KeyError::Unavailable { .. })),
        "a withdrawn namespace key served its namespace's statement: {refused:?}"
    );
    assert!(remote.asked().contains(&own(5)), "the withdrawn key was not asked for");
    assert!(!r.is_shredded(Realm(7)).expect("asks"), "a withdrawn key is no shred");
    // Its siblings, whose keys the custodian still answers for, are served;
    // the withdrawn one is refused at every start until it answers again.
    // Only namespace 5 is offline: a sibling answered within the TTL is
    // asked nothing, however often namespace 5's clients retry — before,
    // the refusal took the whole realm offline, and every sibling statement
    // asked again for the realm's keys and its own.
    drop(r.resolve(Realm(7), &[Namespace(3)], past + 3).expect("a sibling whose key still answers is served"));
    assert_eq!(
        remote.asked(),
        Vec::<KeyId>::new(),
        "a sibling answered within the TTL was asked again because namespace 5 was refused"
    );
    assert!(r.resolve(Realm(7), &[Namespace(5)], past + 4).is_err(), "the withdrawn namespace served again");
    assert_eq!(remote.asked(), vec![own(5)], "a refused namespace's start asks for its key alone");
    drop(r.resolve(Realm(7), &[Namespace(3)], past + 5).expect("the sibling, after namespace 5's retry"));
    assert_eq!(remote.asked(), Vec::<KeyId>::new(), "a sibling paid for namespace 5's retry");
    // A pass over every realm fetches what of the realm is not resident,
    // namespace 5's key aside: it is offline, asked again only once the TTL
    // has passed since it was refused.
    r.evict(Realm(7));
    let pass = r.resolve_all_existing(Some(&[Realm(7)]), past + 6).expect("a pass");
    let asked: BTreeSet<KeyId> = remote.asked().into_iter().collect();
    assert!(!asked.contains(&own(5)), "a pass asked for a namespace key refused within the TTL: {asked:?}");
    assert!(
        asked.contains(&generation) && asked.contains(&own(3)),
        "a pass left out the keys of a realm one of whose namespaces is offline: {asked:?}"
    );
    assert!(pass.get(own(3)).is_some() && pass.get(own(5)).is_none(), "{pass:?}");
    // Its key given back, namespace 5 comes back at its next start.
    remote.withdrawn.lock().expect("lock").clear();
    drop(r.resolve(Realm(7), &[Namespace(5)], past + 7).expect("namespace 5, answered again"));
    assert!(!r.is_offline(Realm(7)), "the realm is still offline though every key it was refused answers");
}

/// The built-in custodian, but one that cannot destroy its own copy of a key
/// — an OpenBao that does not answer a Transit key's delete: a drop is
/// recorded and never finished, so nothing after its record moves the ring's
/// key-change count again.
struct KeepsItsCopies(Arc<LocalCustodian>);

impl Custodian for KeepsItsCopies {
    fn name(&self) -> &str {
        self.0.name()
    }
    fn root_epoch(&self) -> u32 {
        self.0.root_epoch()
    }
    fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        self.0.wrap(id, m)
    }
    fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.0.unwrap(id, w)
    }
    fn destroy(&self, _id: KeyId) -> Result<(), KeyError> {
        Err(KeyError::Unavailable {
            detail: "the custodian does not answer".into(),
        })
    }
}

/// A destruction moves the ring's key-change count only once what the ring
/// holds of its keys is gone (the review of the R4 review's F228): a holder
/// that reads the moved count and then fetches the key is refused, so none
/// keeps a doomed key at a count that already covers its doom — a column
/// reader asks after its keys again only when the count moves. Before, the
/// count moved first and the eviction came after: a reader built between the
/// two took the doomed key from the cache with the moved count, and opened
/// values under it for the rest of its statement. Raced here: column key
/// after column key is held resident and dropped, under a custodian that
/// cannot destroy its copy so that nothing after the drop's record moves the
/// count again, while readers fetch the key being dropped.
#[test]
fn a_key_fetched_once_its_destruction_has_moved_the_count_is_refused() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    const DROPS: u32 = 4_000;
    const READERS: usize = 8;
    let table = Arc::new(MemoryKeyTable::new());
    let r = Arc::new(ring(&table, Arc::new(KeepsItsCopies(custodian(&[(1, 7)])))));
    r.provision(Realm(7), 0).expect("provision");
    // The key being dropped and the count its drop moves the ring to, packed
    // so that a reader reads both at once; zero before the first.
    let dropping = Arc::new(AtomicU64::new(0));
    let (stop, seen) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let readers: Vec<_> = (0..READERS)
        .map(|_| {
            let (r, dropping, stop, seen) = (Arc::clone(&r), Arc::clone(&dropping), Arc::clone(&stop), Arc::clone(&seen));
            std::thread::spawn(move || {
                let mut past_the_doom = Vec::new();
                while !stop.load(Ordering::Acquire) {
                    let packed = dropping.load(Ordering::Acquire);
                    if packed == 0 {
                        std::hint::spin_loop();
                        continue;
                    }
                    let key = KeyId::new(Realm(7), KeyEpoch((packed >> 32) as u32));
                    let counted = r.key_changes();
                    if r.key(key).is_ok() && counted >= packed & 0xFFFF_FFFF {
                        past_the_doom.push((key, counted));
                        seen.store(true, Ordering::Release);
                    }
                }
                past_the_doom
            })
        })
        .collect();
    for _ in 0..DROPS {
        let key = r.create_column_key(Realm(7), 1).expect("a column key");
        r.key(key).expect("held resident");
        // Only this thread moves the count, and the drop's record moves it
        // one on.
        let doomed_at = r.key_changes() + 1;
        dropping.store(u64::from(key.epoch.0) << 32 | doomed_at, Ordering::Release);
        assert!(r.destroy_ids(&[key], 2).is_err(), "the custodian destroyed its copy");
        if seen.load(Ordering::Acquire) {
            break;
        }
    }
    stop.store(true, Ordering::Release);
    let held: Vec<(KeyId, u64)> = readers.into_iter().flat_map(|h| h.join().expect("a reader")).collect();
    assert!(
        held.is_empty(),
        "{} fetches handed out a dropped key at a count that already covered its drop, the first {:?}",
        held.len(),
        held.first()
    );
}

/// What a listener on the ring is told, which is what the audit trail
/// records: each key the ring makes, and each it unwraps through a custodian
/// because it did not hold it — told, before a listener is set, to the first
/// one set. A key held is used without a word, a rewrap's unwraps are not
/// told, and a remote realm's verification tells only the keys it did not
/// hold.
#[test]
fn the_ring_tells_its_listener_of_each_key_it_makes_and_each_it_unwraps() {
    use engram_crypto::keyring::{KEY_EVENTS_HELD, KeyEvent, KeyEvents};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Default)]
    struct Told(std::sync::Mutex<Vec<KeyEvent>>, AtomicU64);
    impl KeyEvents for Told {
        fn told(&self, event: KeyEvent) -> bool {
            self.0.lock().expect("lock").push(event);
            true
        }
        fn missed(&self, n: u64) {
            self.1.fetch_add(n, Ordering::Relaxed);
        }
    }

    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let first = r.provision(Realm(3), 0).expect("provision");
    let told = Arc::new(Told::default());
    r.tell(Arc::clone(&told) as Arc<dyn KeyEvents>);
    let events = || told.0.lock().expect("lock").clone();
    assert_eq!(events(), vec![KeyEvent::Created(first)], "what happened before the listener is told to it");
    r.key(first).expect("a miss");
    r.key(first).expect("a hit");
    let next = KeyId::new(Realm(3), r.rotate(Realm(3), 1).expect("rotate"));
    assert_eq!(
        events(),
        vec![KeyEvent::Created(first), KeyEvent::Unwrapped(first), KeyEvent::Created(next)],
        "a key held is used without a word"
    );

    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(3), Arc::clone(&remote) as Arc<dyn Custodian>);
    assert_eq!(r.rewrap().expect("rewrap"), 2);
    assert_eq!(events().len(), 3, "a rewrap's unwraps are not told: {:?}", events());
    r.evict(Realm(3));
    r.key(first).expect("a miss under the remote custodian");
    r.prepare(Realm(3), 2).expect("verified");
    assert_eq!(
        events()[3..],
        [KeyEvent::Unwrapped(first), KeyEvent::Unwrapped(next)],
        "the verification asked again for the key it held and told only the one it did not"
    );
    assert_eq!(told.1.load(Ordering::Relaxed), 0);

    // Past what a ring holds for a listener, it counts.
    let r = ring(&Arc::new(MemoryKeyTable::new()), custodian(&[(1, 7)]));
    for _ in 0..KEY_EVENTS_HELD + 2 {
        r.create_column_key(Realm(4), 0).expect("a column key");
    }
    let told = Arc::new(Told::default());
    r.tell(Arc::clone(&told) as Arc<dyn KeyEvents>);
    assert_eq!(told.0.lock().expect("lock").len(), KEY_EVENTS_HELD);
    assert_eq!(told.1.load(Ordering::Relaxed), 2, "the events it could not hold are counted");
}

/// A listener that says it is gone — the trail it told has stopped — hands
/// the ring back to holding what it makes, for the next listener set, as it
/// holds events before any is. Told on to a listener nothing read, every key
/// a ring made between two trails was lost, with no report of the loss.
#[test]
fn a_ring_whose_listener_is_gone_holds_its_events_for_the_next() {
    use engram_crypto::keyring::{KeyEvent, KeyEvents};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    struct Told(std::sync::Mutex<Vec<KeyEvent>>, AtomicBool);
    impl KeyEvents for Told {
        fn told(&self, event: KeyEvent) -> bool {
            if self.1.load(Ordering::SeqCst) {
                return false;
            }
            self.0.lock().expect("lock").push(event);
            true
        }
        fn missed(&self, _: u64) {}
    }

    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let first = Arc::new(Told::default());
    r.tell(Arc::clone(&first) as Arc<dyn KeyEvents>);
    let before = r.provision(Realm(3), 0).expect("provision");
    // Its trail stops.
    first.1.store(true, Ordering::SeqCst);
    let between = [
        r.create_column_key(Realm(3), 1).expect("a column key"),
        r.create_column_key(Realm(3), 2).expect("another"),
    ];
    assert_eq!(
        *first.0.lock().expect("lock"),
        vec![KeyEvent::Created(before)],
        "the control: the first listener took what came before it went"
    );
    let second = Arc::new(Told::default());
    r.tell(Arc::clone(&second) as Arc<dyn KeyEvents>);
    let after = r.create_column_key(Realm(3), 3).expect("a third");
    assert_eq!(
        *second.0.lock().expect("lock"),
        vec![KeyEvent::Created(between[0]), KeyEvent::Created(between[1]), KeyEvent::Created(after)],
        "the keys made after the first listener went were not told to the next"
    );
}

/// A pass over every realm that unwraps a remote realm's key it did not hold
/// — a replica's batch, a replay, a compaction resolving its keys at its
/// start — tells the listener, as a statement's miss does: the audit trail
/// records every key unwrapped through a custodian because it was not held,
/// whoever asked for it. A key the pass found resident is used without a
/// word.
#[test]
fn a_key_a_pass_over_every_realm_unwraps_is_told_to_the_listener() {
    use engram_crypto::keyring::{KeyEvent, KeyEvents};

    #[derive(Default)]
    struct Told(std::sync::Mutex<Vec<KeyEvent>>);
    impl KeyEvents for Told {
        fn told(&self, event: KeyEvent) -> bool {
            self.0.lock().expect("lock").push(event);
            true
        }
        fn missed(&self, _: u64) {}
    }

    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    let id = r.provision(Realm(7), 0).expect("provision");
    r.evict(Realm(7));
    let told = Arc::new(Told::default());
    r.tell(Arc::clone(&told) as Arc<dyn KeyEvents>);
    let before = told.0.lock().expect("lock").len();

    let pass = r.resolve_all_existing(Some(&[Realm(7)]), 0).expect("the pass");
    assert!(pass.get(id).is_some(), "the control: the pass carried realm 7's key: {pass:?}");
    let events = told.0.lock().expect("lock")[before..].to_vec();
    assert_eq!(
        events,
        vec![KeyEvent::Unwrapped(id)],
        "a key a pass over every realm unwrapped through its custodian was not told to the listener"
    );

    // Resident now: a second pass unwraps nothing, and tells nothing.
    r.resolve_all_existing(Some(&[Realm(7)]), 0).expect("the second pass");
    assert_eq!(told.0.lock().expect("lock").len(), before + 1, "a key the pass found resident was told");
}

// ─── The keys follow-ups (remediation plan R5) ──────────────────────────────

/// A key a remote custodian makes while a pass over every realm runs is the
/// pass's at once (the M26 review's follow-up): the rotation schedule's
/// thread rotates a remote realm while a spill or a compaction is under way,
/// and the pass, which resolved the realm's keys at its start, re-seals under
/// the realm's current generation. That generation is neither carried nor,
/// before, resident — the ring held a key it made only inside a statement or
/// a pass, or for a kept realm — so the re-seal was refused as pending and
/// the pass failed until its next run. The ring holds the material when it
/// makes a key, so it keeps it.
#[test]
fn a_key_made_while_a_pass_runs_is_served_to_the_pass() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    r.evict(Realm(7));
    let pass = Arc::new(r.resolve_all_existing(Some(&[Realm(7)]), 0).expect("the pass's start"));
    // The schedule's thread holds no remote unwraps.
    let next = r.rotate(Realm(7), 1).expect("a rotation outside the pass");
    let unwraps = remote.unwraps();
    let _pass = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&pass) as Arc<dyn engram_crypto::CarriedKeys>);
    let sealer = r.sealer(Realm(7));
    assert!(
        sealer.is_ok(),
        "a pass re-sealing under generation {} of realm 7, made after the pass began, was refused it: {:?}",
        next.0,
        sealer.err()
    );
    assert_eq!(remote.unwraps(), unwraps, "the pass asked the remote custodian for the key it had just made");
}

/// A statement's start past the TTL unwraps each of its realm's keys once,
/// however few the cache holds (the M26 review's follow-up): the start asks
/// the custodian afresh for every live key of the realm and of the
/// namespaces it reads, and each unwrapped key was admitted to a cache too
/// small to hold them all — evicting the one before — and then missed by the
/// start's own lookup and unwrapped again. What the verification unwrapped
/// is carried instead.
#[test]
fn a_statements_start_past_the_ttl_unwraps_each_of_its_keys_once_however_small_the_cache() {
    use engram_key::Namespace;
    let table = Arc::new(MemoryKeyTable::new());
    let r = KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig {
            max_resident: 2,
            ..KeyRingConfig::default()
        },
    );
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    let first = r.provision(Realm(7), 0).expect("provision");
    let mut generations = vec![first];
    for at in 1..3 {
        generations.push(KeyId::new(Realm(7), r.rotate(Realm(7), at).expect("rotate")));
    }
    r.namespace_key(Realm(7), Namespace(1), 3).expect("a namespace's own key");
    r.evict(Realm(7));
    let past = KeyRingConfig::default().remote_ttl_ms + 10;
    let before = remote.unwraps();
    let resolved = r.resolve(Realm(7), &[Namespace(1)], past).expect("its custodian answers");
    // Three generations and the namespace's own key: four unwraps; the
    // namespace's key at each generation is derived, and asks no one.
    assert_eq!(
        remote.unwraps() - before,
        4,
        "a statement's start past the TTL unwrapped {} times for four keys",
        remote.unwraps() - before
    );
    for id in generations.iter().copied().chain([KeyId::namespace(Realm(7), Namespace(1))]) {
        assert!(resolved.get(id).is_some(), "{id} was not carried: {resolved:?}");
    }
    for g in &generations {
        let derived = KeyId::in_namespace(Realm(7), Namespace(1), g.epoch);
        assert!(resolved.get(derived).is_some(), "{derived} was not carried: {resolved:?}");
    }
}

/// A destruction drops its keys from what running passes carry — spills,
/// compactions, replica batches, a graph's maintenance — the moment it is
/// recorded (the M26 review's follow-up): from a shred's or a drop's record
/// on the ring refused a carried key, but the key itself stayed in the
/// carried set — its bytes in the process's memory — for as long as a long
/// compaction ran. A statement's own set is asked of no more (remediation
/// plan L-1464, the owner's option (b)): it keeps a destroyed key's bytes
/// until the statement ends, and the ring refuses the key, from the record
/// on, for any use the statement makes of it. (Deliberately narrowed from
/// statements and passes alike, which made every statement's start register
/// its set under the ring-wide lock.)
#[test]
fn a_destruction_takes_its_keys_out_of_what_running_work_carries() {
    use engram_key::Namespace;
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    seal_in(&r, Realm(7), 1, b"one");
    seal_in(&r, Realm(7), 2, b"two");
    let epoch = r.current_epoch(Realm(7)).expect("its generation");
    let statement = Arc::new(r.resolve(Realm(7), &[Namespace(1), Namespace(2)], 0).expect("a statement's start"));
    let pass = r.resolve_all_existing(Some(&[Realm(7)]), 0).expect("a pass's start");
    let graph_pass = r.resolve_existing(Realm(7), &[Namespace(1), Namespace(2)], 0).expect("a graph pass's start");
    let (own, derived) = (KeyId::namespace(Realm(7), Namespace(1)), KeyId::in_namespace(Realm(7), Namespace(1), epoch));
    let sibling = KeyId::namespace(Realm(7), Namespace(2));
    for (what, set) in [("statement", &*statement), ("pass", &pass), ("graph pass", &graph_pass)] {
        assert!(set.get(own).is_some() && set.get(derived).is_some(), "the control: the {what} carries namespace 1's keys: {set:?}");
    }
    r.drop_namespace(Realm(7), Namespace(1), &[], 1).expect("drop");
    for (what, set) in [("pass", &pass), ("graph pass", &graph_pass)] {
        assert!(
            set.get(own).is_none() && set.get(derived).is_none(),
            "a running {what} still carries the keys of the namespace dropped under it: {set:?}"
        );
        assert!(set.get(sibling).is_some(), "the {what}'s sibling namespace's key went with the drop: {set:?}");
    }
    // The statement's own copy is let go of when it ends; meanwhile the ring
    // refuses the dropped keys to it, as to any work.
    {
        let _statement = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&statement) as Arc<dyn engram_crypto::CarriedKeys>);
        for id in [own, derived] {
            assert!(
                matches!(r.key(id), Err(KeyError::Destroyed(_))),
                "the ring served {id}, dropped, to the statement that carried it"
            );
        }
        assert!(r.key(sibling).is_ok(), "the statement's sibling namespace's key was refused");
    }
    r.destroy_realm(Realm(7), 2).expect("shred");
    for (what, set) in [("pass", &pass), ("graph pass", &graph_pass)] {
        assert!(set.is_empty(), "a running {what} still carries keys of the realm shredded under it: {set:?}");
    }
    let _statement = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&statement) as Arc<dyn engram_crypto::CarriedKeys>);
    assert!(
        matches!(r.key(sibling), Err(KeyError::Destroyed(_))),
        "the ring served a key of the realm shredded under the statement that carried it"
    );
}

/// A statement's start registers nothing (remediation plan L-1464, the
/// owner's option (b)): its carried keys are its own, for its length, and
/// neither allocated as a set the ring shares nor put under the ring-wide
/// lock a destruction takes to reach every running pass. A pass's start —
/// over every realm, or one graph's maintenance — registers its set, so a
/// destruction recorded while it runs takes its keys out at once.
#[test]
fn a_statements_start_registers_no_carried_key_set() {
    use engram_key::Namespace;
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, custodian(&[(1, 7)]));
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    seal_in(&r, Realm(7), 1, b"one");
    let registered = |f: &dyn Fn()| {
        let ((), trace) = engram_observe::with_trace(f);
        trace.counters().get("keyring.carried key sets registered").copied().unwrap_or(0)
    };
    let statement = registered(&|| {
        let resolved = r.resolve(Realm(7), &[Namespace(1)], 0).expect("a statement's start");
        assert!(!resolved.is_empty(), "the control: the statement carries its realm's keys");
    });
    assert_eq!(statement, 0, "a statement's start registered its carried keys with the ring");
    let pass = registered(&|| {
        r.resolve_all_existing(Some(&[Realm(7)]), 0).expect("a pass's start");
    });
    assert_eq!(pass, 1, "a pass's start did not register its carried keys");
    let graph_pass = registered(&|| {
        r.resolve_existing(Realm(7), &[Namespace(1)], 0).expect("a graph pass's start");
    });
    assert_eq!(graph_pass, 1, "a graph's maintenance pass's start did not register its carried keys");
}

/// A key refused as pending says it is fetched at the start of a statement
/// or of a pass (the M26 review's follow-up): a pass's refusal — a replica's
/// batch, a spill — said a statement's.
#[test]
fn a_pending_key_says_it_is_fetched_at_a_statements_or_a_passs_start() {
    let told = KeyError::Pending(KeyId::new(Realm(7), KeyEpoch(1))).to_string();
    assert!(told.contains("the start of a statement or a pass"), "{told}");
}

/// A key manager that holds keys of its own for each realm it wraps for —
/// OpenBao's per-realm Transit custodian, the server's own — and records
/// each it is asked to destroy: one key's copy, or a whole realm's.
struct Former {
    inner: LocalCustodian,
    keys: std::sync::Mutex<Vec<KeyId>>,
    realms: std::sync::Mutex<Vec<Realm>>,
}

impl Former {
    fn new() -> Arc<Former> {
        Arc::new(Former {
            inner: LocalCustodian::new(vec![(1, [6u8; 32])], rng()),
            keys: std::sync::Mutex::new(Vec::new()),
            realms: std::sync::Mutex::new(Vec::new()),
        })
    }
}

impl Custodian for Former {
    fn name(&self) -> &str {
        "remote:server"
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let mut w = self.inner.wrap(id, m)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.inner.unwrap(id, w)
    }
    fn destroy(&self, id: KeyId) -> Result<(), KeyError> {
        self.keys.lock().expect("lock").push(id);
        Ok(())
    }
    fn destroy_realm(&self, realm: Realm) -> Result<(), KeyError> {
        self.realms.lock().expect("lock").push(realm);
        Ok(())
    }
}

/// A realm moved to a customer-held key has the custodian that wrapped it
/// before asked too when it is shredded, or one of its namespaces dropped
/// (remediation plan NEW-3's follow-up): `BIND REALM r KEYS` rewraps every
/// row under the customer's key, and the server's own key manager keeps the
/// Transit keys it wrapped the realm's and each namespace's keys with. A
/// destruction asked only the custodians of the live rows — the customer's,
/// whose key is the customer's to delete — so a key-table backup from before
/// the binding unwrapped the shredded realm's, or the dropped namespace's,
/// keys through the server's surviving Transit keys.
#[test]
fn a_realm_moved_to_another_custodian_has_its_former_one_destroy_what_it_holds() {
    use engram_key::Namespace;
    let table = Arc::new(MemoryKeyTable::new());
    let server = Former::new();
    let r = ring(&table, Arc::clone(&server) as Arc<dyn Custodian>);
    let tenant = Remote::named("remote:tenant");
    r.register(Arc::clone(&tenant) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision under the server's key manager");
    seal_in(&r, Realm(7), 1, b"one");
    seal_in(&r, Realm(7), 2, b"two");
    r.bind_realm(Realm(7), Arc::clone(&tenant) as Arc<dyn Custodian>);
    assert_eq!(r.rewrap().expect("rewrap"), 3, "the generation and both namespaces' keys moved to the tenant's key");
    r.drop_namespace(Realm(7), Namespace(1), &[], 1).expect("drop");
    assert!(
        server.keys.lock().expect("lock").contains(&KeyId::namespace(Realm(7), Namespace(1))),
        "the server's key manager, which wrapped namespace 1's key before the binding, was not asked to destroy its \
         copy at the namespace's drop: {:?}",
        server.keys.lock().expect("lock")
    );
    r.destroy_realm(Realm(7), 2).expect("shred");
    assert!(
        server.realms.lock().expect("lock").contains(&Realm(7)),
        "the server's key manager, which wrapped realm 7 before the binding, was not asked to destroy what it holds \
         for the realm at its shred"
    );
    assert!(
        server.keys.lock().expect("lock").contains(&KeyId::namespace(Realm(7), Namespace(2))),
        "nor namespace 2's key at the shred: {:?}",
        server.keys.lock().expect("lock")
    );
    assert_eq!(*tenant.destroyed.lock().expect("lock"), vec![Realm(7)], "the tenant's custodian is asked as before");
}

/// A rewrap of one realm moves that realm's rows and reads no other's
/// (the R4 review's F184, and its follow-up): a row another realm left under
/// a customer-held key the configuration no longer declares — an older
/// generation, a rewrap a stop interrupted, while the realm's current key is
/// the server's — is one nothing unwraps, and a rewrap of every realm stops
/// at it. `BIND REALM … KEYS` and `UNBIND REALM … KEYS` rewrap the realm
/// they move alone.
#[test]
fn a_rewrap_of_one_realm_is_not_held_up_by_another_realms_row_nothing_unwraps() {
    let table = Arc::new(MemoryKeyTable::new());
    {
        let r = ring(&table, custodian(&[(1, 7)]));
        let acme = Remote::new();
        r.register(Arc::clone(&acme) as Arc<dyn Custodian>);
        r.bind_realm(Realm(7), Arc::clone(&acme) as Arc<dyn Custodian>);
        r.provision(Realm(7), 0).expect("realm 7's first key, the customer's");
        r.unbind_realm(Realm(7));
        r.rotate(Realm(7), 1).expect("its next generation, the server's");
        r.provision(Realm(8), 0).expect("realm 8, the server's");
    }
    // acme's declaration gone, globex's for realm 8 there.
    let r = ring(&table, custodian(&[(1, 7)]));
    let globex = Remote::named("remote:globex");
    r.register(Arc::clone(&globex) as Arc<dyn Custodian>);
    r.bind_realm(Realm(8), Arc::clone(&globex) as Arc<dyn Custodian>);
    assert!(r.rewrap().is_err(), "the control: a rewrap of every realm meets realm 7's row nothing unwraps");
    assert_eq!(r.rewrap_realm(Realm(8)).expect("realm 8's rewrap, held up by realm 7's row"), 1);
    let Some(KeyRow::Live { wrapped, .. }) = table.get(KeyId::new(Realm(8), KeyEpoch(1))).expect("get") else {
        panic!("a live row");
    };
    assert_eq!(wrapped.custodian, "remote:globex", "realm 8's row is its tenant's");
}

/// The boot says what is offline as narrowly as it is (the M26 review's
/// follow-up): a realm whose own keys its custodian refused, or the one
/// namespace of it whose own key was — the realm's other statements served.
#[test]
fn the_boot_says_which_namespace_of_a_realm_is_offline() {
    use engram_key::Namespace;
    let table = Arc::new(MemoryKeyTable::new());
    let remote = Asked::new();
    let r = ring(&table, custodian(&[(1, 7)]));
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    let generation = r.provision(Realm(7), 0).expect("provision");
    for ns in [1, 2] {
        r.namespace_key(Realm(7), Namespace(ns), 0).expect("a namespace's own key");
    }
    remote.withdraw(KeyId::namespace(Realm(7), Namespace(2)));
    assert_eq!(r.prepare_all(0).expect("the boot"), vec![(Realm(7), Some(Namespace(2)))]);
    let again = ring(&table, custodian(&[(1, 7)]));
    again.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    again.adopt_bindings().expect("adopt");
    remote.withdraw(generation);
    assert_eq!(again.prepare_all(0).expect("the boot"), vec![(Realm(7), None)]);
}

/// The boot names every namespace of a realm that is offline, not the first
/// (the M26 review's follow-up, reviewed): the boot's check of a realm
/// stopped at the first namespace whose own key its custodian refused, so a
/// second was never asked, never marked offline and never named, and the
/// boot said the realm's other namespaces were served. The check goes on
/// past a refused namespace, and stops only when the realm's own keys are
/// refused.
#[test]
fn the_boot_names_every_namespace_of_a_realm_that_is_offline() {
    use engram_key::Namespace;
    let table = Arc::new(MemoryKeyTable::new());
    let remote = Asked::new();
    let r = ring(&table, custodian(&[(1, 7)]));
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    for ns in [1, 2, 3] {
        r.namespace_key(Realm(7), Namespace(ns), 0).expect("a namespace's own key");
    }
    remote.withdraw(KeyId::namespace(Realm(7), Namespace(2)));
    remote.withdraw(KeyId::namespace(Realm(7), Namespace(3)));
    let boot = ring(&table, custodian(&[(1, 7)]));
    boot.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    boot.adopt_bindings().expect("adopt");
    assert_eq!(
        boot.prepare_all(0).expect("the boot"),
        vec![(Realm(7), Some(Namespace(2))), (Realm(7), Some(Namespace(3)))],
        "the boot did not name both namespaces of realm 7 whose own keys were refused"
    );
    // Each is offline to its own statements, and the namespace that
    // answered is served.
    for ns in [2, 3] {
        assert!(
            boot.resolve(Realm(7), &[Namespace(ns)], 1).is_err(),
            "namespace {ns}, refused at the boot, was served"
        );
    }
    boot.resolve(Realm(7), &[Namespace(1)], 1).expect("namespace 1, which answered, is served");
}

/// A remote custodian that holds each unwrap of `realm`'s keys, once, until
/// the test lets it go: a key manager slow to answer for one tenant while a
/// pass's start waits on it.
struct Gated {
    inner: LocalCustodian,
    realm: Realm,
    gate: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    waiting: std::sync::atomic::AtomicBool,
}

impl Gated {
    fn new(realm: Realm) -> Arc<Gated> {
        Arc::new(Gated {
            inner: LocalCustodian::new(vec![(1, [4u8; 32])], rng()),
            realm,
            gate: std::sync::Mutex::new(None),
            waiting: std::sync::atomic::AtomicBool::new(false),
        })
    }
}

impl Custodian for Gated {
    fn name(&self) -> &str {
        "remote:gated"
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let mut w = self.inner.wrap(id, m)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        if id.realm == self.realm {
            let held = self.gate.lock().expect("lock").take();
            if let Some(held) = held {
                self.waiting.store(true, std::sync::atomic::Ordering::Release);
                let _ = held.recv_timeout(std::time::Duration::from_secs(10));
            }
        }
        self.inner.unwrap(id, w)
    }
}

/// A drop recorded while a pass's start is still fetching another realm's
/// keys takes the dropped keys out of what that pass carries too (the M26
/// review's follow-up, reviewed): the start took the keys it found resident
/// first, then waited on a custodian's round trip for the keys it missed,
/// and only then registered its set — so a drop recorded during the wait took
/// its keys out of every set registered so far but this one, which then
/// carried the dropped namespace's keys for the whole pass.
#[test]
fn a_drop_recorded_while_a_passs_start_fetches_another_realms_keys_reaches_that_pass() {
    use engram_key::Namespace;
    use std::time::{Duration, Instant};
    let table = Arc::new(MemoryKeyTable::new());
    let r = Arc::new(ring(&table, custodian(&[(1, 7)])));
    let remote = Gated::new(Realm(8));
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    for realm in [Realm(7), Realm(8)] {
        r.bind_realm(realm, Arc::clone(&remote) as Arc<dyn Custodian>);
        r.provision(realm, 0).expect("provision");
    }
    seal_in(&r, Realm(7), 1, b"one");
    let epoch = r.current_epoch(Realm(7)).expect("its generation");
    let (own, derived) = (KeyId::namespace(Realm(7), Namespace(1)), KeyId::in_namespace(Realm(7), Namespace(1), epoch));
    let resident = r.resident();
    assert!(
        resident.contains(&own) && resident.contains(&derived),
        "the fixture: namespace 1's keys are resident: {resident:?}"
    );
    r.evict(Realm(8));
    let (release, held) = std::sync::mpsc::channel();
    *remote.gate.lock().expect("lock") = Some(held);
    let pass = {
        let r = Arc::clone(&r);
        std::thread::spawn(move || r.resolve_all_existing(Some(&[Realm(7), Realm(8)]), 0))
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !remote.waiting.load(std::sync::atomic::Ordering::Acquire) {
        assert!(Instant::now() < deadline, "the pass's start never asked for realm 8's key");
        std::thread::yield_now();
    }
    r.drop_namespace(Realm(7), Namespace(1), &[], 1).expect("the drop, recorded while the pass's start waits");
    let _ = release.send(());
    let pass = pass.join().expect("the pass's start").expect("the pass's start");
    assert!(
        pass.get(own).is_none() && pass.get(derived).is_none(),
        "a pass whose start was under way when namespace 1 was dropped carries the dropped namespace's keys: {pass:?}"
    );
    assert!(
        pass.get(KeyId::new(Realm(8), KeyEpoch(1))).is_some(),
        "the control: the pass carries realm 8's key, fetched while it waited: {pass:?}"
    );
}

/// A key made while a pass runs is served to it however full the key cache
/// is (the M26 review's follow-up, reviewed): the ring held a remote
/// custodian's new key resident from its making, and that alone — a cache
/// full of other tenants' keys gave the new generation up before the running
/// spill or compaction asked for it, and the pass was refused it as pending.
/// The new key is put into what each running pass that may open it carries;
/// a statement's set is registered nowhere, and gets nothing put into it
/// (`a_key_made_while_a_statement_runs_is_served_to_it_only_from_the_cache`).
#[test]
fn a_key_made_while_a_pass_runs_is_served_to_it_however_full_the_cache() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig {
            max_resident: 2,
            ..KeyRingConfig::default()
        },
    );
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    r.evict(Realm(7));
    let pass = Arc::new(r.resolve_all_existing(Some(&[Realm(7)]), 0).expect("the pass's start"));
    let next = KeyId::new(Realm(7), r.rotate(Realm(7), 1).expect("a rotation outside the pass"));
    // Other tenants' keys, each a remote custodian's, admitted after it.
    for realm in [Realm(8), Realm(9), Realm(10)] {
        r.bind_realm(realm, Arc::clone(&remote) as Arc<dyn Custodian>);
        r.provision(realm, 1).expect("another tenant's key");
    }
    assert!(
        !r.resident().contains(&next),
        "the fixture: the cache gave up realm 7's new generation: {:?}",
        r.resident()
    );
    let unwraps = remote.unwraps();
    let _pass = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&pass) as Arc<dyn engram_crypto::CarriedKeys>);
    let sealer = r.sealer(Realm(7));
    assert!(
        sealer.is_ok(),
        "a pass re-sealing under {next}, made after the pass began and given up by a full cache, was refused it: {:?}",
        sealer.err()
    );
    assert_eq!(remote.unwraps(), unwraps, "the pass asked the remote custodian for the key it had just made");
}

/// What a statement is served of a key made while it runs, now that its
/// carried set is registered nowhere (remediation plan L-1464, the owner's
/// option (b)): the ring puts a remote custodian's new key into what each
/// running pass carries, never into a statement's, so a statement has it
/// from the cache — where it is held from its making — for as long as the
/// cache keeps it. Given up to other tenants' keys before the statement asks,
/// it is refused to the statement as pending, never fetched mid-statement,
/// and the statement's retry resolves it at its start. (Before L-1464 a
/// statement's set was registered, and took a key of its realm made while
/// it ran.)
#[test]
fn a_key_made_while_a_statement_runs_is_served_to_it_only_from_the_cache() {
    let table = Arc::new(MemoryKeyTable::new());
    let r = KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig {
            max_resident: 2,
            ..KeyRingConfig::default()
        },
    );
    let remote = Remote::new();
    r.register(Arc::clone(&remote) as Arc<dyn Custodian>);
    r.bind_realm(Realm(7), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(7), 0).expect("provision");
    let statement = Arc::new(r.resolve(Realm(7), &[], 0).expect("the statement's start"));
    // Two generations made while it runs: its realm, pinned by it, then
    // holds both keys the cache keeps.
    let next = KeyId::new(Realm(7), r.rotate(Realm(7), 1).expect("a rotation while the statement runs"));
    r.rotate(Realm(7), 2).expect("another");
    assert!(r.resident().contains(&next), "the fixture: the cache holds the new generation: {:?}", r.resident());
    // Another tenant's key admitted after them: realm 7 holds the most, and
    // gives the older up, pinned or not.
    r.bind_realm(Realm(8), Arc::clone(&remote) as Arc<dyn Custodian>);
    r.provision(Realm(8), 3).expect("another tenant's key");
    assert!(!r.resident().contains(&next), "the fixture: the cache gave up realm 7's new generation: {:?}", r.resident());
    assert!(statement.get(next).is_none(), "a key made while the statement ran was put into what it carries");
    let unwraps = remote.unwraps();
    {
        let _statement = engram_crypto::hold_remote_unwraps_carrying(Arc::clone(&statement) as Arc<dyn engram_crypto::CarriedKeys>);
        assert!(
            matches!(r.key(next), Err(KeyError::Pending(_))),
            "a key the cache gave up was served to the statement, or fetched in the middle of it"
        );
    }
    assert_eq!(remote.unwraps(), unwraps, "the statement asked the remote custodian mid-statement");
    drop(statement);
    let retry = r.resolve(Realm(7), &[], 4).expect("the retry's start");
    let _retry = engram_crypto::hold_remote_unwraps_carrying(Arc::new(retry) as Arc<dyn engram_crypto::CarriedKeys>);
    assert!(r.key(next).is_ok(), "the retry's start did not resolve the new generation");
}

/// A key table whose reservation of nonce streams for realm 1's keys is held
/// until the test lets it go, once: a key-table write waiting on a data
/// volume busy with writeback, which a witnessed table's every write waits on.
struct HeldReservation {
    inner: MemoryKeyTable,
    gate: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    waiting: std::sync::atomic::AtomicBool,
}

impl KeyTable for HeldReservation {
    fn get(&self, id: KeyId) -> Result<Option<KeyRow>, KeyError> {
        self.inner.get(id)
    }
    fn put(&self, id: KeyId, row: KeyRow) -> Result<(), KeyError> {
        self.inner.put(id, row)
    }
    fn put_new(&self, id: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        self.inner.put_new(id, row)
    }
    fn begin_shred(&self, realm: Realm, record: ShredRecord) -> Result<(), KeyError> {
        self.inner.begin_shred(realm, record)
    }
    fn finish_shred(&self, realm: Realm) -> Result<(), KeyError> {
        self.inner.finish_shred(realm)
    }
    fn shreds(&self) -> Result<std::collections::BTreeMap<Realm, ShredRecord>, KeyError> {
        self.inner.shreds()
    }
    fn begin_destroy(&self, ids: &[KeyId], at_ms: u64) -> Result<(), KeyError> {
        self.inner.begin_destroy(ids, at_ms)
    }
    fn pending_destroys(&self) -> Result<Vec<KeyId>, KeyError> {
        self.inner.pending_destroys()
    }
    fn doomed(&self, id: KeyId) -> Result<bool, KeyError> {
        self.inner.doomed(id)
    }
    fn epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError> {
        self.inner.epochs(realm)
    }
    fn keys(&self, realm: Realm) -> Result<Vec<KeyId>, KeyError> {
        self.inner.keys(realm)
    }
    fn realms(&self) -> Result<Vec<Realm>, KeyError> {
        self.inner.realms()
    }
    fn reserve_streams(&self, id: KeyId, n: u32) -> Result<std::ops::Range<u32>, KeyError> {
        if id.realm == Realm(1) {
            let held = self.gate.lock().expect("lock").take();
            if let Some(held) = held {
                self.waiting.store(true, std::sync::atomic::Ordering::Release);
                let _ = held.recv_timeout(std::time::Duration::from_secs(10));
            }
        }
        self.inner.reserve_streams(id, n)
    }
    fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_sealed_directory(dir)
    }
    fn sealed_directories(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.sealed_directories()
    }
    fn record_opt_in(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_opt_in(dir)
    }
    fn opt_ins(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.opt_ins()
    }
}

/// One key's nonce-stream reservation holds up no other key's sealer in the
/// ring (the P-keyring follow-up): the ring held one lock across every key's
/// pool of streams for the whole of a reservation — a durable key-table
/// write, which over a witnessed table ends with a synced write on the data
/// volume — so while one realm's block was reserved, every other realm's
/// sealer waited for it, a writer of any tenant. This table holds realm 1's
/// reservation alone, so it shows the ring's part; a key table in a file
/// still writes one change at a time, so a sealer that needs a block of its
/// own waits for the table there, which engram-keystore's
/// `what_concurrent_sealers_of_many_keys_pay_over_a_witnessed_table`
/// measures.
#[test]
fn one_keys_stream_reservation_holds_up_no_other_keys_sealer() {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    let table = Arc::new(HeldReservation {
        inner: MemoryKeyTable::new(),
        gate: std::sync::Mutex::new(None),
        waiting: std::sync::atomic::AtomicBool::new(false),
    });
    let r = Arc::new(KeyRing::new(
        custodian(&[(1, 7)]),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(),
        KeyRingConfig::default(),
    ));
    r.provision(Realm(1), 0).expect("realm 1");
    r.provision(Realm(2), 0).expect("realm 2");
    let (release, held) = std::sync::mpsc::channel();
    *table.gate.lock().expect("lock") = Some(held);
    let first = {
        let r = Arc::clone(&r);
        std::thread::spawn(move || r.sealer(Realm(1)).map(|_| ()))
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !table.waiting.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "realm 1's reservation never began");
        std::thread::yield_now();
    }
    let (tx, rx) = std::sync::mpsc::channel();
    {
        let r = Arc::clone(&r);
        std::thread::spawn(move || {
            let _ = tx.send(r.sealer(Realm(2)).map(|_| ()));
        });
    }
    let other = rx.recv_timeout(Duration::from_secs(3));
    let _ = release.send(());
    first.join().expect("realm 1's writer").expect("realm 1's sealer");
    assert!(
        matches!(other, Ok(Ok(()))),
        "realm 2's sealer waited on realm 1's nonce-stream reservation: {other:?}"
    );
    if other.is_err() {
        let _ = rx.recv_timeout(Duration::from_secs(10));
    }
}

/// A key table on which another first write to a realm lands between the
/// two looks a first write takes at it: once, the first time a realm's
/// generations are listed, `then` runs before the list is answered.
struct LandsBetweenTheLooks {
    inner: MemoryKeyTable,
    then: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl KeyTable for LandsBetweenTheLooks {
    fn get(&self, id: KeyId) -> Result<Option<KeyRow>, KeyError> {
        self.inner.get(id)
    }
    fn put(&self, id: KeyId, row: KeyRow) -> Result<(), KeyError> {
        self.inner.put(id, row)
    }
    fn put_new(&self, id: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        self.inner.put_new(id, row)
    }
    fn begin_shred(&self, realm: Realm, record: ShredRecord) -> Result<(), KeyError> {
        self.inner.begin_shred(realm, record)
    }
    fn finish_shred(&self, realm: Realm) -> Result<(), KeyError> {
        self.inner.finish_shred(realm)
    }
    fn shreds(&self) -> Result<std::collections::BTreeMap<Realm, ShredRecord>, KeyError> {
        self.inner.shreds()
    }
    fn begin_destroy(&self, ids: &[KeyId], at_ms: u64) -> Result<(), KeyError> {
        self.inner.begin_destroy(ids, at_ms)
    }
    fn pending_destroys(&self) -> Result<Vec<KeyId>, KeyError> {
        self.inner.pending_destroys()
    }
    fn doomed(&self, id: KeyId) -> Result<bool, KeyError> {
        self.inner.doomed(id)
    }
    fn epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError> {
        let listed = self.inner.epochs(realm);
        let then = self.then.lock().expect("lock").take();
        if let Some(then) = then {
            then();
        }
        listed
    }
    fn keys(&self, realm: Realm) -> Result<Vec<KeyId>, KeyError> {
        self.inner.keys(realm)
    }
    fn realms(&self) -> Result<Vec<Realm>, KeyError> {
        self.inner.realms()
    }
    fn reserve_streams(&self, id: KeyId, n: u32) -> Result<std::ops::Range<u32>, KeyError> {
        self.inner.reserve_streams(id, n)
    }
    fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_sealed_directory(dir)
    }
    fn sealed_directories(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.sealed_directories()
    }
    fn record_opt_in(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_opt_in(dir)
    }
    fn opt_ins(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.opt_ins()
    }
}

/// A first write to a new realm that another first write beats between its
/// two looks at the table takes the key the other made (found by L-1579's
/// measurement: sixteen writers' first seals of one new tenant at once). The
/// ring's look for a live generation found none, the other's key landed, and
/// its second look — whether the realm had had any generation — found one,
/// and refused the write as one to a realm whose every generation was
/// destroyed: a brand-new tenant's write told it was shredded.
#[test]
fn a_first_write_another_beats_between_its_two_looks_takes_the_key_it_made() {
    let c = custodian(&[(1, 7)]);
    let table = Arc::new(LandsBetweenTheLooks {
        inner: MemoryKeyTable::new(),
        then: std::sync::Mutex::new(None),
    });
    let ring_over = |table: &Arc<LandsBetweenTheLooks>| {
        Arc::new(KeyRing::new(
            Arc::clone(&c) as Arc<dyn Custodian>,
            Arc::clone(table) as Arc<dyn KeyTable>,
            rng(),
            KeyRingConfig::default(),
        ))
    };
    let (first, other) = (ring_over(&table), ring_over(&table));
    let made = Arc::new(std::sync::Mutex::new(None));
    {
        let (other, made) = (Arc::clone(&other), Arc::clone(&made));
        *table.then.lock().expect("lock") = Some(Box::new(move || {
            *made.lock().expect("lock") = Some(other.provision(Realm(9), 1).expect("the other first write"));
        }));
    }
    let took = first.provision(Realm(9), 1);
    let made = made.lock().expect("lock").expect("the fixture: the other first write landed between the looks");
    assert_eq!(
        took.as_ref().ok(),
        Some(&made),
        "a first write another beat between its looks did not take the key it made: {took:?}"
    );
    let mut sealer = first.sealer(Realm(9)).expect("a sealer under the key the other made");
    let env = sealer.seal(&Secret::new(b"row".to_vec()));
    assert_eq!(opened(other.open(Realm(9), &env, &[]).expect("open")), b"row");
}

/// A realm's keys are listed from its own rows alone (found by L-1579's
/// measurement): the table read every tenant's rows to list one realm's, and
/// every sealer a store makes asks for its realm's generations, so at 10,000
/// tenants each read the table whole. The listing is of the realm's ids as
/// they sort, its neighbours' left out — the namespace numbered highest and
/// a column generation among its keys.
#[test]
fn a_realms_keys_are_listed_from_its_own_rows_alone() {
    use engram_key::Namespace;
    let table = MemoryKeyTable::new();
    let gone = || KeyRow::Destroyed { destroyed_at_ms: 1 };
    let column = engram_crypto::COLUMN_EPOCHS.start;
    let of_7 = [
        KeyId::new(Realm(7), KeyEpoch(1)),
        KeyId::new(Realm(7), KeyEpoch(2)),
        KeyId::new(Realm(7), KeyEpoch(column)),
        KeyId::namespace(Realm(7), Namespace(1)),
        KeyId::column(Realm(7), Namespace(1), KeyEpoch(column + 1)),
        KeyId::namespace(Realm(7), Namespace(u32::MAX)),
    ];
    for id in of_7.iter().chain(&[
        KeyId::new(Realm(6), KeyEpoch(u32::MAX)),
        KeyId::namespace(Realm(6), Namespace(u32::MAX)),
        KeyId::new(Realm(8), KeyEpoch(0)),
        KeyId::new(Realm(8), KeyEpoch(1)),
    ]) {
        table.put(*id, gone()).expect("put");
    }
    assert_eq!(table.epochs(Realm(7)).expect("epochs"), vec![KeyEpoch(1), KeyEpoch(2), KeyEpoch(column)]);
    let mut want = of_7.to_vec();
    want.sort();
    assert_eq!(table.keys(Realm(7)).expect("keys"), want);
    assert_eq!(table.epochs(Realm(8)).expect("epochs"), vec![KeyEpoch(0), KeyEpoch(1)]);
    assert!(table.keys(Realm(9)).expect("keys").is_empty());
}

// ─── A change of the key table's custodian (P-custodian-migration) ──────────

/// A table that counts the writes made to it, over one in memory: what shows
/// a change of custodian is one write, all or none.
struct CountsWrites {
    inner: MemoryKeyTable,
    writes: std::sync::atomic::AtomicUsize,
}

impl CountsWrites {
    fn new() -> Arc<CountsWrites> {
        Arc::new(CountsWrites {
            inner: MemoryKeyTable::new(),
            writes: std::sync::atomic::AtomicUsize::new(0),
        })
    }
    fn writes(&self) -> usize {
        self.writes.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn wrote(&self) {
        self.writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl KeyTable for CountsWrites {
    fn get(&self, id: KeyId) -> Result<Option<KeyRow>, KeyError> {
        self.inner.get(id)
    }
    fn put(&self, id: KeyId, row: KeyRow) -> Result<(), KeyError> {
        self.wrote();
        self.inner.put(id, row)
    }
    fn put_new(&self, id: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        self.wrote();
        self.inner.put_new(id, row)
    }
    fn put_all(&self, rows: Vec<(KeyId, KeyRow)>) -> Result<(), KeyError> {
        self.wrote();
        for (id, row) in rows {
            self.inner.put(id, row)?;
        }
        Ok(())
    }
    fn begin_shred(&self, realm: Realm, record: ShredRecord) -> Result<(), KeyError> {
        self.wrote();
        self.inner.begin_shred(realm, record)
    }
    fn finish_shred(&self, realm: Realm) -> Result<(), KeyError> {
        self.wrote();
        self.inner.finish_shred(realm)
    }
    fn shreds(&self) -> Result<std::collections::BTreeMap<Realm, ShredRecord>, KeyError> {
        self.inner.shreds()
    }
    fn begin_destroy(&self, ids: &[KeyId], at_ms: u64) -> Result<(), KeyError> {
        self.wrote();
        self.inner.begin_destroy(ids, at_ms)
    }
    fn pending_destroys(&self) -> Result<Vec<KeyId>, KeyError> {
        self.inner.pending_destroys()
    }
    fn doomed(&self, id: KeyId) -> Result<bool, KeyError> {
        self.inner.doomed(id)
    }
    fn epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError> {
        self.inner.epochs(realm)
    }
    fn keys(&self, realm: Realm) -> Result<Vec<KeyId>, KeyError> {
        self.inner.keys(realm)
    }
    fn realms(&self) -> Result<Vec<Realm>, KeyError> {
        self.inner.realms()
    }
    fn reserve_streams(&self, id: KeyId, n: u32) -> Result<std::ops::Range<u32>, KeyError> {
        self.wrote();
        self.inner.reserve_streams(id, n)
    }
    fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError> {
        self.wrote();
        self.inner.record_sealed_directory(dir)
    }
    fn sealed_directories(&self) -> Result<std::collections::BTreeSet<String>, KeyError> {
        self.inner.sealed_directories()
    }
    fn record_opt_in(&self, dir: &str) -> Result<(), KeyError> {
        self.wrote();
        self.inner.record_opt_in(dir)
    }
    fn opt_ins(&self) -> Result<std::collections::BTreeSet<String>, KeyError> {
        self.inner.opt_ins()
    }
}

/// Every live row `table` holds: its id, the custodian that wraps it and its
/// wrapping.
fn live_rows(table: &dyn KeyTable) -> Vec<(KeyId, String, Vec<u8>)> {
    let mut out = Vec::new();
    for realm in table.realms().expect("realms") {
        for id in table.keys(realm).expect("keys") {
            if let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("row") {
                out.push((id, wrapped.custodian, wrapped.bytes));
            }
        }
    }
    out
}

/// What a value sealed for a test is: its realm, its namespace, its
/// envelope and its plaintext.
type SealedValue = (Realm, Option<engram_key::Namespace>, Vec<u8>, Vec<u8>);

/// Through `r`, under the keystore's custodian, a realm holding every kind of
/// key: two data generations and a value under each, its stable key, a
/// namespace's own key and a value of the namespace, and a column key of the
/// namespace's graph; a second realm; and the server's own realms' keys,
/// which are rows like any other. The values sealed.
fn every_kind_of_key(r: &KeyRing) -> Vec<SealedValue> {
    use engram_key::Namespace;
    let mut sealed = Vec::new();
    let mut seal = |r: &KeyRing, realm: Realm, ns: Option<Namespace>, what: &[u8], at: u64| {
        let env = match ns {
            None => r.sealer(realm).expect("sealer").seal(&Secret::new(what.to_vec())),
            Some(ns) => r.sealer_in(realm, ns, at).expect("a namespace's sealer").seal(&Secret::new(what.to_vec())),
        };
        sealed.push((realm, ns, env.to_vec(), what.to_vec()));
    };
    r.provision(Realm(7), 1).expect("provision");
    seal(r, Realm(7), None, b"first", 1);
    r.rotate(Realm(7), 2).expect("rotate");
    seal(r, Realm(7), None, b"second", 2);
    r.stable_key(Realm(7), 3).expect("the stable key");
    seal(r, Realm(7), Some(Namespace(1)), b"in namespace 1", 4);
    r.create_column_key_in(Realm(7), Namespace(1), None, 5).expect("a column key of the namespace's graph");
    r.provision(Realm(8), 6).expect("a second realm");
    seal(r, Realm(8), None, b"eight", 6);
    // The server's own realms: the system realm's stable key, the audit
    // trail's and the bookmarks'.
    r.stable_key(Realm(0), 7).expect("the system realm's stable key");
    r.provision(Realm(0xFFFF_FFFE), 8).expect("the audit realm");
    r.provision(Realm(0xFFFF_FFFD), 9).expect("the bookmark realm");
    sealed
}

/// What `env`, of `realm` and namespace `ns`, opens to under `r`.
fn opens_under(r: &KeyRing, realm: Realm, ns: Option<engram_key::Namespace>, env: &[u8]) -> Vec<u8> {
    match ns {
        None => opened(r.open(realm, env, &[]).expect("open")),
        Some(ns) => {
            let epoch = engram_crypto::envelope_key_epoch(env).expect("an envelope");
            let dek = r.key(KeyId::in_namespace(realm, ns, epoch)).expect("the namespace's key");
            engram_crypto::open(&dek, env).expect("opens").expose().to_vec()
        }
    }
}

/// A change of custodian (`engram-server keystore change-custodian`) moves
/// every live row the keystore wraps to OpenBao's Transit, or back: every
/// realm's, the server's own among them, and every kind — generations,
/// stable keys, namespaces' own keys, column keys. In one write, and each key
/// opens through the new custodian to the key it was, so everything sealed
/// before opens under a ring that knows the new custodian alone.
#[test]
fn every_live_row_of_a_custodian_moves_to_another_in_one_write_and_opens_to_the_same_key() {
    let table = CountsWrites::new();
    let r = KeyRing::new(custodian(&[(1, 7)]), Arc::clone(&table) as Arc<dyn KeyTable>, rng(), KeyRingConfig::default());
    let sealed = every_kind_of_key(&r);
    let before = live_rows(table.as_ref());
    assert_eq!(before.len(), 9, "the control: rows of every kind: {before:?}");
    assert!(before.iter().all(|(_, c, _)| c == "keystore"), "{before:?}");
    let bao = Remote::named("bao");
    r.register(Arc::clone(&bao) as Arc<dyn Custodian>);

    let writes = table.writes();
    let changed = r.change_custodian("keystore", Arc::clone(&bao) as Arc<dyn Custodian>).expect("the change");
    assert_eq!(table.writes() - writes, 1, "a change of custodian of {} rows was not one write", before.len());
    assert_eq!(changed.moved, before.len(), "every live row was moved");
    assert_eq!(changed.realms, 5, "realms 7, 8 and the server's three");
    let after = live_rows(table.as_ref());
    assert_eq!(
        after.iter().map(|(id, ..)| *id).collect::<Vec<_>>(),
        before.iter().map(|(id, ..)| *id).collect::<Vec<_>>(),
        "a change of custodian made or lost a key"
    );
    assert!(after.iter().all(|(_, c, _)| c == "bao"), "a row was left under the keystore: {after:?}");

    // A ring that knows OpenBao alone opens everything sealed before.
    let moved = KeyRing::new(Arc::clone(&bao) as Arc<dyn Custodian>, Arc::clone(&table) as Arc<dyn KeyTable>, rng(), KeyRingConfig::default());
    for (realm, ns, env, plain) in &sealed {
        assert_eq!(&opens_under(&moved, *realm, *ns, env), plain, "a value of realm {} did not open after the change", realm.0);
    }
    // Run again, it finds nothing to move, and writes nothing.
    let writes = table.writes();
    let again = r.change_custodian("keystore", Arc::clone(&bao) as Arc<dyn Custodian>).expect("again");
    assert_eq!((again.moved, again.realms, table.writes()), (0, 0, writes));

    // And back: the rows go to a custodian of the keystore's kind again.
    let back = custodian(&[(1, 9)]);
    let changed = moved.change_custodian("bao", Arc::clone(&back) as Arc<dyn Custodian>).expect("the way back");
    assert_eq!(changed.moved, before.len());
    let home = KeyRing::new(back, Arc::clone(&table) as Arc<dyn KeyTable>, rng(), KeyRingConfig::default());
    for (realm, ns, env, plain) in &sealed {
        assert_eq!(&opens_under(&home, *realm, *ns, env), plain, "a value of realm {} did not open after the way back", realm.0);
    }
}

/// OpenBao's Transit, as far as the ring can tell, whose wrapping does not
/// open to the key it wrapped — a custodian that answers wrongly — or that
/// stops answering at its `fail_at`-th wrap.
struct Untrue {
    inner: LocalCustodian,
    lies: bool,
    fail_at: Option<usize>,
    wraps: std::sync::atomic::AtomicUsize,
}

impl Untrue {
    fn new(lies: bool, fail_at: Option<usize>) -> Arc<Untrue> {
        Arc::new(Untrue {
            inner: LocalCustodian::new(vec![(1, [3; 32])], rng()),
            lies,
            fail_at,
            wraps: std::sync::atomic::AtomicUsize::new(0),
        })
    }
}

impl Custodian for Untrue {
    fn name(&self) -> &str {
        "bao"
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        if Some(self.wraps.fetch_add(1, std::sync::atomic::Ordering::SeqCst)) == self.fail_at {
            return Err(KeyError::Unavailable {
                detail: "OpenBao stopped answering".into(),
            });
        }
        let mut w = self.inner.wrap(id, m)?;
        w.custodian = "bao".into();
        Ok(w)
    }
    fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        if self.lies {
            return Ok(KeyMaterial::new([0x5a; 32]));
        }
        let mut as_made = w.clone();
        as_made.custodian = "keystore".into();
        self.inner.unwrap(id, &as_made)
    }
}

/// Before a change of custodian writes anything, each row it moves must open
/// through the new custodian to the key it was: a custodian whose wrapping
/// opens to another key stops the change, by name, with the table as it was —
/// written, every value under the row would be lost. So does one that stops
/// answering part way, at any row: the change is one write, never a table
/// half under each.
#[test]
fn a_wrapping_the_new_custodian_does_not_open_to_its_key_stops_the_change_before_anything_is_written() {
    let table = CountsWrites::new();
    let r = KeyRing::new(custodian(&[(1, 7)]), Arc::clone(&table) as Arc<dyn KeyTable>, rng(), KeyRingConfig::default());
    let sealed = every_kind_of_key(&r);
    let before = live_rows(table.as_ref());
    let writes = table.writes();
    let refused = r
        .change_custodian("keystore", Untrue::new(true, None))
        .expect_err("a change whose wrapping does not open to its key was made");
    assert!(
        refused.to_string().contains("does not open through it to the key it wrapped") && refused.to_string().contains("not changed"),
        "the refusal does not say why: {refused}"
    );
    assert_eq!(table.writes(), writes, "a refused change of custodian wrote the table");
    assert_eq!(live_rows(table.as_ref()), before, "a refused change of custodian changed a row");

    for fail_at in [0, 1, before.len() / 2, before.len() - 1] {
        let writes = table.writes();
        assert!(
            r.change_custodian("keystore", Untrue::new(false, Some(fail_at))).is_err(),
            "a custodian that stopped at wrap {fail_at} moved the table"
        );
        assert_eq!(table.writes(), writes, "a change stopped at wrap {fail_at} wrote the table");
        assert_eq!(live_rows(table.as_ref()), before, "a change stopped at wrap {fail_at} changed a row");
    }
    for (realm, ns, env, plain) in &sealed {
        assert_eq!(&opens_under(&r, *realm, *ns, env), plain);
    }
}

/// A destruction the key table records unfinished — a column key's drop, or
/// a realm's shred, a stop interrupted — is a start's to finish, and the rows
/// of a doomed key are not wrapped again. A change of custodian over such a
/// table is refused by name and writes nothing.
#[test]
fn a_custodian_change_with_a_destruction_unfinished_is_refused_and_writes_nothing() {
    for what in ["a key's destruction", "a realm's shred"] {
        let table = CountsWrites::new();
        let r = KeyRing::new(custodian(&[(1, 7)]), Arc::clone(&table) as Arc<dyn KeyTable>, rng(), KeyRingConfig::default());
        every_kind_of_key(&r);
        if what == "a key's destruction" {
            table.begin_destroy(&[KeyId::new(Realm(8), KeyEpoch(1))], 10).expect("recorded");
        } else {
            let record = ShredRecord {
                begun_at_ms: 10,
                custodians: vec!["keystore".into()],
                complete: false,
            };
            table.begin_shred(Realm(8), record).expect("recorded");
        }
        let before = live_rows(table.as_ref());
        let writes = table.writes();
        match r.change_custodian("keystore", Remote::named("bao")) {
            Err(KeyError::Unsupported { why }) => assert!(why.contains("unfinished"), "{what}: the refusal does not say why: {why}"),
            other => panic!("{what}: a change of custodian over an unfinished destruction was not refused: {other:?}"),
        }
        assert_eq!(table.writes(), writes, "{what}: the refused change wrote the table");
        assert_eq!(live_rows(table.as_ref()), before, "{what}: the refused change changed a row");
    }
}

/// A realm whose tenant holds its own key keeps it: a change of the server's
/// custodian moves the rows the server's custodian wraps, and the tenant's
/// rows stay under the tenant's key, which still opens them.
#[test]
fn a_custodian_change_leaves_a_customer_held_realms_rows_where_they_are() {
    let table = CountsWrites::new();
    let r = KeyRing::new(custodian(&[(1, 7)]), Arc::clone(&table) as Arc<dyn KeyTable>, rng(), KeyRingConfig::default());
    every_kind_of_key(&r);
    let acme = Remote::named("bao:acme");
    r.register(Arc::clone(&acme) as Arc<dyn Custodian>);
    r.provision(Realm(20), 11).expect("the tenant's realm");
    let env = r.sealer(Realm(20)).expect("sealer").seal(&Secret::new(b"acme".to_vec()));
    r.move_realm(Realm(20), Some(Arc::clone(&acme) as Arc<dyn Custodian>)).expect("bound to its own key");
    let held: Vec<_> = live_rows(table.as_ref()).into_iter().filter(|(id, ..)| id.realm == Realm(20)).collect();
    assert!(!held.is_empty() && held.iter().all(|(_, c, _)| c == "bao:acme"), "the control: {held:?}");

    let bao = Remote::named("bao");
    r.change_custodian("keystore", Arc::clone(&bao) as Arc<dyn Custodian>).expect("the change");
    let after = live_rows(table.as_ref());
    let tenants: Vec<_> = after.iter().filter(|(id, ..)| id.realm == Realm(20)).cloned().collect();
    assert_eq!(tenants, held, "a change of the server's custodian moved a customer-held realm's rows");
    assert!(
        after.iter().filter(|(id, ..)| id.realm != Realm(20)).all(|(_, c, _)| c == "bao"),
        "a row of the server's was left under the keystore: {after:?}"
    );
    let moved = KeyRing::new(bao, Arc::clone(&table) as Arc<dyn KeyTable>, rng(), KeyRingConfig::default());
    moved.register(Arc::clone(&acme) as Arc<dyn Custodian>);
    moved.adopt_bindings().expect("bindings");
    assert_eq!(opened(moved.open(Realm(20), &env, &[]).expect("open")), b"acme");
}
