//! A stream handed out twice under one key repeats no nonce (L-2613).
//!
//! A sealer's nonce is `stream ‖ counter`, and a stream is handed out once,
//! behind the key table's durable fence. A key table can go back with
//! nothing to tell: copied whole to a second holder, or rolled back with a
//! whole volume, the data directory's witness with it. A table that went
//! back hands its streams out again under the same keys. So the key ring's
//! sealer starts its counter where its generator says, below 2^63, drawn
//! for each sealer: two sealers handed one stream repeat a nonce only if
//! their counters' windows meet.
//!
//! And a build from before it, whose sealers count from 0, goes on beside
//! it: it reads the envelopes this one writes, since a reader takes the nonce
//! as the envelope carries it, and its own sealers' windows start at 0, far
//! below a drawn start.

use std::collections::BTreeSet;
use std::sync::Arc;

use engram_crypto::{
    CHUNK_LEN, Custodian, KeyId, KeyRing, KeyRingConfig, KeyRng, KeyTable, LocalCustodian, MemoryKeyTable,
    NONCE_START_BELOW, Sealer, Secret, StreamId, SystemKeyRng, derive_dek, open, open_bound,
};
use engram_key::Realm;

fn custodian() -> Arc<LocalCustodian> {
    Arc::new(LocalCustodian::new(vec![(1, [7; 32])], Arc::new(SystemKeyRng::new())))
}

/// A ring as the server makes one: over `table`, with the operating
/// system's generator.
fn ring(table: &Arc<MemoryKeyTable>, c: Arc<dyn Custodian>) -> KeyRing {
    KeyRing::new(
        c,
        Arc::clone(table) as Arc<dyn KeyTable>,
        Arc::new(SystemKeyRng::new()),
        KeyRingConfig::default(),
    )
}

/// The counter of an envelope's nonce.
fn counter(env: &[u8]) -> u64 {
    u64::from_be_bytes(env[10..18].try_into().expect("a nonce"))
}

const MASTER: [u8; 32] = [9; 32];

/// The key table copied with every key it holds and no fence — as one put
/// back from before its first stream was reserved, which nothing caught —
/// hands out under the same key the very streams the live table handed out.
/// Two rings, one over each, seal on them side by side, and no nonce comes
/// twice.
#[test]
fn a_stream_handed_out_again_repeats_no_nonce() {
    let c = custodian();
    let live = Arc::new(MemoryKeyTable::new());
    let a = ring(&live, c.clone());
    a.provision(Realm(1), 0).expect("provision");
    let copy = Arc::new(MemoryKeyTable::new());
    for e in live.epochs(Realm(1)).expect("the realm's generations") {
        let id = KeyId::new(Realm(1), e);
        let row = live.get(id).expect("read a row").expect("a row");
        copy.put(id, row).expect("copy a row");
    }
    let b = ring(&copy, c);
    let mut nonces = BTreeSet::new();
    let mut n = 0;
    for _ in 0..64 {
        let mut s = a.sealer(Realm(1)).expect("a sealer");
        let mut t = b.sealer(Realm(1)).expect("a sealer over the copy");
        assert_eq!(
            (s.key_id(), s.stream().0),
            (t.key_id(), t.stream().0),
            "the copy did not hand out the live table's stream under its key: the test shows nothing"
        );
        for _ in 0..16 {
            for env in [s.seal(&Secret::new(b"x".to_vec())), t.seal(&Secret::new(b"y".to_vec()))] {
                nonces.insert(env[6..18].to_vec());
                n += 1;
            }
        }
    }
    assert_eq!(nonces.len(), n, "a stream handed out twice repeated a nonce under one key");
}

/// The start is drawn for each sealer, from the generator, below 2^63: a
/// start drawn once and kept would be the same for every sealer a process
/// makes, and a copy of the table in another process would draw its own
/// once — but two rings in one process, or a process resumed twice from one
/// memory snapshot, would share it.
#[test]
fn every_sealer_draws_a_start_of_its_own_below_two_to_the_63() {
    let rng = SystemKeyRng::new();
    let starts: Vec<u64> = (0..64).map(|_| rng.nonce_start().expect("a start")).collect();
    assert!(starts.iter().all(|s| *s < NONCE_START_BELOW), "a start at or above 2^63: {starts:?}");
    let distinct: BTreeSet<u64> = starts.iter().copied().collect();
    assert_eq!(distinct.len(), starts.len(), "two sealers drew one start: {starts:?}");

    let c = custodian();
    let table = Arc::new(MemoryKeyTable::new());
    let r = ring(&table, c);
    r.provision(Realm(1), 0).expect("provision");
    let mut seen = BTreeSet::new();
    for _ in 0..16 {
        let mut s = r.sealer(Realm(1)).expect("a sealer");
        let env = s.seal(&Secret::new(b"x".to_vec()));
        assert!(counter(&env) < NONCE_START_BELOW, "a ring's sealer started at {}", counter(&env));
        assert!(seen.insert(counter(&env)), "two of a ring's sealers started at one counter");
    }
}

/// A build from before L-2613, beside this one: its sealer counts from 0 on
/// the stream a key table that went back hands it, and this build's sealer
/// on the same stream under the same key starts where the generator says.
/// Neither repeats the other's nonce, and each opens what the other sealed —
/// `open` takes the nonce from the envelope, as every build's reader does.
#[test]
fn a_sealer_counting_from_zero_beside_a_drawn_start_repeats_no_nonce_and_each_opens_the_others() {
    let start = SystemKeyRng::new().nonce_start().expect("a start");
    let mut older = Sealer::new(derive_dek(&MASTER, Realm(5)), StreamId(3));
    let mut newer = Sealer::starting_at(derive_dek(&MASTER, Realm(5)), StreamId(3), start);
    let key = derive_dek(&MASTER, Realm(5));
    let mut nonces = BTreeSet::new();
    for i in 0..10_000u32 {
        let plain = i.to_be_bytes().to_vec();
        for env in [older.seal(&Secret::new(plain.clone())), newer.seal(&Secret::new(plain.clone()))] {
            assert!(nonces.insert(env[6..18].to_vec()), "seal {i}: the two builds repeated a nonce, the start at {start}");
            assert_eq!(open(&key, &env).expect("opens under the key").expose(), &plain[..], "seal {i}");
        }
    }
    assert_eq!(older.sealed_count(), 10_000);
    assert_eq!(newer.sealed_count(), 10_000, "a sealer's count is of its own seals, wherever it started");
}

/// The highest start a sealer can draw leaves room for a chunked value's
/// counters: `counter + i` does not overflow, the value opens, and the next
/// envelope's counter follows the last chunk's.
#[test]
fn a_chunked_value_sealed_from_the_highest_start_opens() {
    let start = NONCE_START_BELOW - 1;
    let mut s = Sealer::starting_at(derive_dek(&MASTER, Realm(5)), StreamId(3), start);
    let plain: Vec<u8> = (0..3 * CHUNK_LEN + 1).map(|i| (i % 251) as u8).collect();
    let mut env = Vec::new();
    s.seal_chunked_into(&plain, b"row", &mut env);
    assert_eq!(counter(&env), start, "chunk 0's counter is the start");
    let next = s.seal(&Secret::new(b"next".to_vec()));
    assert_eq!(counter(&next), start + 4, "four chunks took four counters");
    let key = derive_dek(&MASTER, Realm(5));
    assert_eq!(open_bound(&key, &env, b"row").expect("opens").expose(), &plain[..]);
    assert_eq!(open(&key, &next).expect("opens").expose(), b"next");
    assert_eq!(s.sealed_count(), 5);
}
