#![allow(clippy::disallowed_methods)]
//! Envelope v2 and partitioned nonces (security milestone §2.2, §2.3; step 1).
//!
//! The format is pinned byte for byte, because a format is a promise to every
//! byte already written; the refusals are pinned because each one is the
//! difference between rotation working and a relabelled ciphertext being
//! believed; and nonce uniqueness is pinned across streams because it is the
//! one property no other check anywhere can notice being lost.

use std::collections::BTreeSet;

use engram_crypto::{
    Dek, ENVELOPE_OVERHEAD, KeyEpoch, KeyId, MemoryStreamAllocator, Sealer, Secret,
    StreamAllocator, StreamId, SystemKeyRng, derive_dek, envelope_key_epoch, open, open_bound,
    open_into,
};
use engram_key::Realm;

const MASTER: [u8; 32] = [7u8; 32];

fn secret(b: &[u8]) -> Secret {
    Secret::new(b.to_vec())
}

#[test]
fn the_v2_layout_is_version_alg_epoch_stream_counter_body_tag() {
    let mut s = Sealer::new(derive_dek(&MASTER, Realm(5)), StreamId(0x0102_0304));
    s.seal(&secret(b"first"));
    let env = s.seal(&secret(b"hello"));
    assert_eq!(env[0], 2, "version");
    assert_eq!(env[1], 1, "algorithm: AES-256-GCM");
    assert_eq!(&env[2..6], &0u32.to_be_bytes(), "epoch: a derived key is epoch 0");
    assert_eq!(&env[6..10], &[1, 2, 3, 4], "the nonce begins with the stream");
    assert_eq!(&env[10..18], &1u64.to_be_bytes(), "then the counter: the second seal");
    assert_eq!(env.len(), b"hello".len() + ENVELOPE_OVERHEAD);
    assert_eq!(ENVELOPE_OVERHEAD, 34, "header 18 + tag 16");
    assert_eq!(envelope_key_epoch(&env), Some(KeyEpoch(0)));
}

#[test]
fn a_v1_envelope_is_refused_and_names_no_epoch() {
    let mut s = Sealer::new(derive_dek(&MASTER, Realm(1)), StreamId(0));
    let mut env = s.seal(&secret(b"x")).into_vec();
    assert!(open(&derive_dek(&MASTER, Realm(1)), &env).is_ok(), "the control: as it was sealed");
    env[0] = 1;
    assert!(open(&derive_dek(&MASTER, Realm(1)), &env).is_err());
    assert_eq!(envelope_key_epoch(&env), None);
}

#[test]
fn an_unknown_algorithm_is_refused() {
    let mut s = Sealer::new(derive_dek(&MASTER, Realm(1)), StreamId(0));
    let mut env = s.seal(&secret(b"x")).into_vec();
    assert!(open(&derive_dek(&MASTER, Realm(1)), &env).is_ok(), "the control: as it was sealed");
    env[1] = 2;
    assert!(open(&derive_dek(&MASTER, Realm(1)), &env).is_err());
    assert_eq!(envelope_key_epoch(&env), None);
}

/// Rotation depends on this: a reader fetches the key the header names, so a
/// header that LIES about its generation must not open — under the key it
/// claims, or under the key it was really sealed with.
#[test]
fn a_relabelled_epoch_opens_under_no_key() {
    let rng = SystemKeyRng::new();
    let id1 = KeyId::new(Realm(9), KeyEpoch(1));
    let id2 = KeyId::new(Realm(9), KeyEpoch(2));
    let k1 = Dek::generate(id1, &rng).expect("key");
    let k2 = Dek::generate(id2, &rng).expect("key");
    let fp1 = k1.fingerprint();
    let mut s = Sealer::new(k1, StreamId(0));
    let env = s.seal(&secret(b"generation one"));
    assert_eq!(envelope_key_epoch(&env), Some(KeyEpoch(1)));

    let mut relabelled = env.to_vec();
    relabelled[2..6].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(envelope_key_epoch(&relabelled), Some(KeyEpoch(2)));
    assert!(open(&k2, &relabelled).is_err(), "the claimed key refuses");
    assert_ne!(fp1, k2.fingerprint(), "two generations are two keys");

    // And the key it was really sealed with: a derived key, so the test holds
    // a second copy of it to open with, sealing generation 0 under a header
    // relabelled to generation 1 (ledger L-838).
    let real = derive_dek(&MASTER, Realm(9));
    let mut d = Sealer::new(derive_dek(&MASTER, Realm(9)), StreamId(0));
    let mut moved = d.seal(&secret(b"generation zero")).into_vec();
    assert!(open(&real, &moved).is_ok(), "the control: the envelope opens under its own key as sealed");
    moved[2..6].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(envelope_key_epoch(&moved), Some(KeyEpoch(1)));
    assert!(
        open(&real, &moved).is_err(),
        "the key it was really sealed with refuses the relabelled header"
    );
}

#[test]
fn a_generated_key_opens_only_its_own_envelopes() {
    let rng = SystemKeyRng::new();
    let id = KeyId::new(Realm(4), KeyEpoch(3));
    let key = Dek::generate(id, &rng).expect("key");
    let other = Dek::generate(id, &rng).expect("key");
    assert_ne!(
        key.fingerprint(),
        other.fingerprint(),
        "two random keys for one id are different keys — nothing re-derives them"
    );
    assert_eq!(key.id(), id);
    let mut s = Sealer::new(key, StreamId(7));
    assert_eq!(s.key_id(), id);
    let env = s.seal(&secret(b"row"));
    assert_eq!(envelope_key_epoch(&env), Some(KeyEpoch(3)));
    assert!(open(&other, &env).is_err(), "same id, different key: refused");
}

/// Two sealers on one key, on two streams, over many seals: no nonce repeats.
/// And a stream allocator never hands the same stream out twice, however many
/// threads ask.
#[test]
fn no_nonce_repeats_across_the_streams_of_one_key() {
    let alloc = MemoryStreamAllocator::from(StreamId(0));
    let mut nonces = BTreeSet::new();
    let mut seals = 0;
    for _ in 0..8 {
        let stream = alloc.next_stream().expect("stream");
        let mut s = Sealer::new(derive_dek(&MASTER, Realm(1)), stream);
        for _ in 0..500 {
            let env = s.seal(&secret(b"same plaintext every time"));
            nonces.insert(env[6..18].to_vec());
            seals += 1;
        }
    }
    assert_eq!(nonces.len(), seals, "a nonce repeated under one key");

    // Concurrent allocation: every stream handed out is distinct.
    let alloc = std::sync::Arc::new(MemoryStreamAllocator::from(StreamId(100)));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let a = std::sync::Arc::clone(&alloc);
            std::thread::spawn(move || {
                (0..1000)
                    .map(|_| a.next_stream().expect("stream"))
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut all = BTreeSet::new();
    let mut n = 0;
    for h in handles {
        for s in h.join().expect("join") {
            all.insert(s);
            n += 1;
        }
    }
    assert_eq!(all.len(), n, "a stream was handed out twice");
}

#[test]
fn the_stream_allocator_refuses_rather_than_wraps() {
    let alloc = MemoryStreamAllocator::from(StreamId(u32::MAX));
    assert_eq!(alloc.next_stream(), Ok(StreamId(u32::MAX)));
    assert!(alloc.next_stream().is_err(), "past the last stream: refused");
    assert!(alloc.next_stream().is_err(), "and it stays refused");
}

#[test]
fn open_into_reuses_its_buffer_and_equals_open() {
    let dek = derive_dek(&MASTER, Realm(2));
    let mut s = Sealer::new(derive_dek(&MASTER, Realm(2)), StreamId(0));
    let envs: Vec<Vec<u8>> = (0..10)
        .map(|i| s.seal_bound(&secret(format!("value {i}").as_bytes()), b"col").into_vec())
        .collect();
    let mut buf = Secret::with_capacity(64);
    for (i, env) in envs.iter().enumerate() {
        open_into(&dek, env, b"col", &mut buf).expect("opens");
        assert_eq!(buf.expose(), format!("value {i}").as_bytes());
        assert_eq!(
            buf.expose(),
            open_bound(&dek, env, b"col").expect("opens").expose()
        );
    }
    // A refusal leaves the destination empty, never holding a partial
    // decryption.
    let mut tampered = envs[0].clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(open_into(&dek, &tampered, b"col", &mut buf).is_err());
    assert!(buf.is_empty());
}

/// A large binding takes the heap path for the associated data; it must seal
/// and open exactly like the inline one.
#[test]
fn a_binding_longer_than_the_inline_buffer_still_binds() {
    let long = vec![0xAB; 500];
    let dek = derive_dek(&MASTER, Realm(1));
    let mut s = Sealer::new(derive_dek(&MASTER, Realm(1)), StreamId(0));
    let env = s.seal_bound(&secret(b"v"), &long);
    assert_eq!(open_bound(&dek, &env, &long).expect("opens").expose(), b"v");
    let mut moved = long.clone();
    moved[499] ^= 1;
    assert!(open_bound(&dek, &env, &moved).is_err());
}
