#![allow(non_snake_case)]
//! Bookmarks under a synthetic nonce (H6): one point is one bookmark,
//! distinct points never share a nonce, and a bookmark opens only in its
//! realm and under its generation.

use std::collections::BTreeMap;

use engram_crypto::{
    BOOKMARK_LEN, BookmarkCipher, Dek, KeyEpoch, KeyId, SystemKeyRng, bookmark_epoch, derive_dek,
};
use engram_key::Realm;

const KEY_REALM: Realm = Realm(0xFFFF_FFFD);

fn generation(epoch: u32) -> BookmarkCipher {
    let dek = Dek::generate(
        KeyId::new(KEY_REALM, KeyEpoch(epoch)),
        &SystemKeyRng::new(),
    )
    .expect("key");
    BookmarkCipher::new(&dek)
}

fn nonce(b: &[u8; BOOKMARK_LEN]) -> [u8; 12] {
    b[5..17].try_into().expect("nonce")
}

#[test]
fn one_point_gives_one_bookmark() {
    // Derived from one master, so two key objects are one key.
    let (a, b) = (
        BookmarkCipher::new(&derive_dek(&[7; 32], KEY_REALM)),
        BookmarkCipher::new(&derive_dek(&[7; 32], KEY_REALM)),
    );
    let bm = a.seal(Realm(1), 42);
    assert_eq!(bm, a.seal(Realm(1), 42), "one point, one bookmark");
    assert_eq!(bm, b.seal(Realm(1), 42), "one key, one bookmark");
    assert_eq!(b.open(Realm(1), &bm), Some(42));
    let other = BookmarkCipher::new(&derive_dek(&[8; 32], KEY_REALM));
    assert_ne!(bm, other.seal(Realm(1), 42), "another key, another bookmark");
    assert_eq!(other.open(Realm(1), &bm), None);
}

#[test]
fn distinct_points_seal_under_distinct_nonces() {
    let g = generation(1);
    let mut seen: BTreeMap<[u8; 12], (u32, u64)> = BTreeMap::new();
    for realm in [1, 2, 3, 0xFFFF_FFFE] {
        for ts in (0..2_000).chain([u64::MAX - 1, u64::MAX]) {
            let bm = g.seal(Realm(realm), ts);
            if let Some(prev) = seen.insert(nonce(&bm), (realm, ts)) {
                panic!("{prev:?} and {:?} were sealed under one nonce", (realm, ts));
            }
            assert_eq!(g.open(Realm(realm), &bm), Some(ts));
        }
    }
}

#[test]
fn a_bookmark_names_its_generation_and_opens_under_no_other() {
    let (one, two) = (generation(1), generation(2));
    let bm = one.seal(Realm(1), 9);
    assert_eq!(bm.len(), BOOKMARK_LEN);
    assert_eq!(bm[0], 3, "the version names the construction");
    assert_eq!(bookmark_epoch(&bm), Some(KeyEpoch(1)));
    assert_eq!(one.epoch(), KeyEpoch(1));
    assert_eq!(two.open(Realm(1), &bm), None, "another generation's key");
    // Relabelled to name generation 2, it goes to generation 2's key, and the
    // label is authenticated under generation 1's too.
    let mut relabelled = bm;
    relabelled[1..5].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(bookmark_epoch(&relabelled), Some(KeyEpoch(2)));
    assert_eq!(two.open(Realm(1), &relabelled), None);
    assert_eq!(one.open(Realm(1), &relabelled), None);
    // The same point under two generations shares nothing.
    let bm2 = two.seal(Realm(1), 9);
    assert_ne!(nonce(&bm), nonce(&bm2));
    assert_eq!(two.open(Realm(1), &bm2), Some(9));
}

#[test]
fn a_bookmark_opens_only_in_the_realm_it_was_sealed_for() {
    let g = generation(1);
    let bm = g.seal(Realm(1), 7);
    assert_eq!(g.open(Realm(1), &bm), Some(7));
    for other in [0, 2, 0x0100_0001, KEY_REALM.0] {
        assert_eq!(g.open(Realm(other), &bm), None, "opened in realm {other}");
    }
}

#[test]
fn EVERY_altered_byte_and_every_other_length_is_refused() {
    let g = generation(1);
    let bm = g.seal(Realm(1), 1_234_567);
    for i in 0..bm.len() {
        for bit in 0..8 {
            let mut t = bm;
            t[i] ^= 1 << bit;
            assert_eq!(g.open(Realm(1), &t), None, "bit {bit} of byte {i} altered opened");
        }
    }
    for cut in 0..bm.len() {
        assert_eq!(g.open(Realm(1), &bm[..cut]), None, "cut to {cut} bytes opened");
        assert_eq!(bookmark_epoch(&bm[..cut]), None);
    }
    let mut long = bm.to_vec();
    long.push(0);
    assert_eq!(g.open(Realm(1), &long), None);
    assert_eq!(bookmark_epoch(&long), None);
}

/// HKDF's output as bytes, for a known-answer check.
struct Len(usize);

impl ring::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(prk: &ring::hkdf::Prk, label: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    prk.expand(&[label], Len(32)).expect("32 bytes").fill(&mut out).expect("32 bytes");
    out
}

/// The module docs state the construction for a reviewer to check, so a
/// bookmark rebuilt from the docs alone must be the bookmark sealed: every
/// step below is a line of them, from the key's bytes up.
#[test]
fn a_bookmark_is_the_construction_its_module_documents() {
    use ring::{aead, hkdf, hmac};
    let (master, realm, ts) = ([7u8; 32], Realm(0x0102_0304), 0x1122_3344_5566_7788u64);
    // The key's bytes, as `derive_dek` makes them.
    let key = expand(&hkdf::Salt::new(hkdf::HKDF_SHA256, b"engram-dek-v1").extract(&master), &KEY_REALM.0.to_be_bytes());
    let epoch = KeyEpoch::DERIVED.0.to_be_bytes();

    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"engram-mac-v1").extract(&key);
    let k_enc = expand(&prk, b"engram-bookmark-enc-v3");
    let k_nonce = expand(&prk, b"engram-bookmark-nonce-v3");
    let mut input = realm.0.to_be_bytes().to_vec();
    input.extend_from_slice(&ts.to_be_bytes());
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &k_nonce), &input).as_ref()[..12]);
    let mut aad = vec![3u8];
    aad.extend_from_slice(&epoch);
    aad.extend_from_slice(&realm.0.to_be_bytes());
    let mut body = ts.to_be_bytes().to_vec();
    aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &k_enc).expect("key"))
        .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(&aad), &mut body)
        .expect("seal");
    let mut expected = vec![3u8];
    expected.extend_from_slice(&epoch);
    expected.extend_from_slice(&nonce);
    expected.extend_from_slice(&body);

    let sealed = BookmarkCipher::new(&derive_dek(&master, KEY_REALM)).seal(realm, ts);
    assert_eq!(sealed.to_vec(), expected, "the bookmark sealed is not the one the module docs describe");
}

/// The change feed's cursor (A5): one position gives one cursor, and it opens
/// only for the realm AND the namespace it was sealed for, never as a
/// bookmark, and no bookmark opens as one.
#[test]
fn a_cursor_opens_only_for_its_realm_and_namespace() {
    use engram_crypto::{CURSOR_LEN, cursor_epoch};
    use engram_key::Namespace;
    let c = BookmarkCipher::new(&derive_dek(&[9u8; 32], KEY_REALM));
    let (realm, ns) = (Realm(7), Namespace(3));
    let cur = c.seal_cursor(realm, ns, 1_000, 4);
    assert_eq!(cur.len(), CURSOR_LEN);
    assert_eq!(cur, c.seal_cursor(realm, ns, 1_000, 4), "one position, one cursor");
    assert_ne!(cur, c.seal_cursor(realm, ns, 1_000, 5));
    assert_eq!(c.open_cursor(realm, ns, &cur), Some((1_000, 4)));
    assert_eq!(c.open_cursor(Realm(8), ns, &cur), None, "another realm");
    assert_eq!(c.open_cursor(realm, Namespace(4), &cur), None, "another namespace of the same realm");
    assert_eq!(c.open(realm, &cur), None, "a cursor is not a bookmark");
    let bm = c.seal(realm, 1_000);
    assert_eq!(c.open_cursor(realm, ns, &bm), None, "a bookmark is not a cursor");
    assert_eq!(cursor_epoch(&bm), None);
    // Every single bit flipped, and every truncation, is refused.
    for i in 0..CURSOR_LEN * 8 {
        let mut bad = cur;
        bad[i / 8] ^= 1 << (i % 8);
        assert_eq!(c.open_cursor(realm, ns, &bad), None, "bit {i}");
    }
    for n in 0..CURSOR_LEN {
        assert_eq!(c.open_cursor(realm, ns, &cur[..n]), None, "truncated to {n}");
    }
    // Another key does not open it.
    let other = BookmarkCipher::new(&derive_dek(&[10u8; 32], KEY_REALM));
    assert_eq!(other.open_cursor(realm, ns, &cur), None);
}

/// The cursor rebuilt from the module docs alone is the cursor sealed.
#[test]
fn a_cursor_is_the_construction_its_module_documents() {
    use engram_key::Namespace;
    use ring::{aead, hkdf, hmac};
    let (master, realm, ns, ts, seq) = ([7u8; 32], Realm(0x0102_0304), Namespace(0x0506_0708), 0x1122_3344_5566_7788u64, 42u64);
    let key = expand(&hkdf::Salt::new(hkdf::HKDF_SHA256, b"engram-dek-v1").extract(&master), &KEY_REALM.0.to_be_bytes());
    let epoch = KeyEpoch::DERIVED.0.to_be_bytes();
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"engram-mac-v1").extract(&key);
    let k_enc = expand(&prk, b"engram-cdc-cursor-enc-v1");
    let k_nonce = expand(&prk, b"engram-cdc-cursor-nonce-v1");
    let mut input = realm.0.to_be_bytes().to_vec();
    input.extend_from_slice(&ns.0.to_be_bytes());
    input.extend_from_slice(&ts.to_be_bytes());
    input.extend_from_slice(&seq.to_be_bytes());
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &k_nonce), &input).as_ref()[..12]);
    let mut aad = vec![1u8];
    aad.extend_from_slice(&epoch);
    aad.extend_from_slice(&realm.0.to_be_bytes());
    aad.extend_from_slice(&ns.0.to_be_bytes());
    let mut body = ts.to_be_bytes().to_vec();
    body.extend_from_slice(&seq.to_be_bytes());
    aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &k_enc).expect("key"))
        .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(&aad), &mut body)
        .expect("seal");
    let mut expected = vec![1u8];
    expected.extend_from_slice(&epoch);
    expected.extend_from_slice(&nonce);
    expected.extend_from_slice(&body);
    let sealed = BookmarkCipher::new(&derive_dek(&master, KEY_REALM)).seal_cursor(realm, ns, ts, seq);
    assert_eq!(sealed.to_vec(), expected, "the cursor sealed is not the one the module docs describe");
}
