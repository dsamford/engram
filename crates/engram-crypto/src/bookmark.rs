//! Bookmarks: a commit point sealed under a SYNTHETIC nonce (H6, decision
//! D9).
//!
//! # The construction
//!
//! A bookmark seals one commit timestamp `ts`, for one realm, under one
//! generation of the server's bookmark key `K`. One pseudorandom key is
//! extracted from `K` with HKDF-SHA256 (RFC 5869), and two subkeys are
//! expanded from it under labels of their own:
//!
//! ```text
//! prk      = HKDF-Extract(salt = "engram-mac-v1", K)
//! k_enc    = HKDF-Expand(prk, "engram-bookmark-enc-v3", 32)     AES-256-GCM
//! k_nonce  = HKDF-Expand(prk, "engram-bookmark-nonce-v3", 32)   HMAC-SHA256
//!
//! nonce    = HMAC-SHA256(k_nonce, realm_be ‖ ts_be)[..12]
//! aad      = version ‖ epoch_be ‖ realm_be
//! bookmark = version:u8 = 3 ‖ epoch:u32 BE ‖ nonce:12 ‖ GCM(k_enc, nonce, aad, ts_be):8 ‖ tag:16
//! ```
//!
//! # Why a synthetic nonce
//!
//! The nonce is a function of what is sealed: the synthetic-IV pattern of a
//! deterministic AEAD (SIV, RFC 5297; AES-GCM-SIV, RFC 8452, is the standard
//! instance). GCM is broken by one nonce sealing two DIFFERENT messages — the
//! XOR of the plaintexts falls out, and so does the hash key that forges tags
//! — and this construction never does that:
//!
//! - **Equal inputs give an equal bookmark.** The same realm and timestamp
//!   under one generation give the same nonce, the same plaintext and the same
//!   associated data, so the same bytes. A repeated nonce that seals the same
//!   message again reveals only that the two are one message, and a bookmark
//!   is meant to name a point: two bookmarks for one point are one bookmark.
//! - **Distinct inputs give distinct nonces**, except with probability 2^-96
//!   for any two: the nonce is a PRF, HMAC-SHA256 under a key only this
//!   generation's holder has, of an input that names the realm and the
//!   timestamp unambiguously (both fixed width). Across `q` distinct points
//!   sealed under one generation, a collision is at most `q²/2^97` — the bound
//!   of a random 96-bit nonce, counted over distinct points rather than
//!   bookmarks issued, so rereading one point costs nothing. A rotation starts
//!   the count again.
//! - **Nothing to allocate, nothing to remember.** Uniqueness no longer rests
//!   on "a nonce stream is never handed out twice", so there is no stream to
//!   reserve durably, and none to restart after a crash, a second process or
//!   a rotation — H6 was exactly a stream pool that restarted with a new
//!   generation while bookmarks were still sealed under the old one. Nor is
//!   there a stream id in the nonce for a tenant to count other sessions by.
//!   Sealing reads no shared state: one HMAC and one AES-GCM, on the stack.
//! - **A rotation changes only the key.** The bookmark names its generation,
//!   and the generation is authenticated in the associated data with the
//!   version and the realm: relabelled, moved to another realm or read as
//!   another version, a bookmark does not open. Every older live generation
//!   keeps opening what it sealed.
//!
//! `prk` is every subkey's root, not only the bookmark's: the same `prk`
//! expands `"keyed-hash"` into the key of [`Dek::keyed_hash`] (the salt is
//! named for that first use). The three labels are distinct, so the subkeys
//! are independent of each other and of `K` itself — the cipher key never
//! keys a MAC, and no MAC input is ever a cipher key — and they must stay
//! distinct: two uses expanded under one label would be one key. Opening recomputes the nonce from the timestamp it recovered
//! and refuses a bookmark whose nonce this construction did not derive, so
//! exactly one bookmark opens per point and generation.
//!
//! # The change feed's cursor
//!
//! A cursor names a position in ONE namespace's change feed: the commit
//! point of a transaction and the engine's count of how many of its node and
//! relationship records the position is past — opaque here, and in an
//! event's `id` carrying as well the mark of the view of the graph its
//! session read with and whether the record is the last change of the
//! transaction that view saw. It is the bookmark's construction with subkeys
//! of its own and the namespace bound as the realm is (remediation plan A5,
//! at the rebase):
//!
//! ```text
//! k_cenc   = HKDF-Expand(prk, "engram-cdc-cursor-enc-v1", 32)     AES-256-GCM
//! k_cnonce = HKDF-Expand(prk, "engram-cdc-cursor-nonce-v1", 32)   HMAC-SHA256
//!
//! nonce    = HMAC-SHA256(k_cnonce, realm_be ‖ ns_be ‖ ts_be ‖ seq_be)[..12]
//! aad      = cversion ‖ epoch_be ‖ realm_be ‖ ns_be
//! cursor   = cversion:u8 = 1 ‖ epoch:u32 BE ‖ nonce:12 ‖ GCM(k_cenc, nonce, aad, ts_be ‖ seq_be):16 ‖ tag:16
//! ```
//!
//! Everything said above of the bookmark holds of it: equal positions give
//! equal cursors, distinct ones distinct nonces, and a cursor relabelled,
//! moved to another realm OR ANOTHER NAMESPACE, or read as a bookmark, does
//! not open — the namespace check on resume is the construction's, not a
//! comparison someone must remember to make. Its labels are distinct from the
//! bookmark's and from `"keyed-hash"`, so its keys are independent of theirs,
//! and its length and version byte are its own, so no cursor parses as a
//! bookmark or a bookmark as a cursor.

use engram_key::{Namespace, Realm};
use engram_observe::{counted, sometimes};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;

use crate::{Dek, KeyEpoch, NONCE_LEN, TAG_LEN};

/// The version byte, which names the whole construction. Earlier bookmarks
/// carried a v2 envelope on a nonce stream, and are refused.
pub const BOOKMARK_VERSION: u8 = 3;

/// `version | epoch`.
const HEADER_LEN: usize = 1 + 4;

/// The sealed timestamp.
const TS_LEN: usize = 8;

/// A bookmark's length in bytes: the header, the nonce, the sealed timestamp
/// and the tag.
pub const BOOKMARK_LEN: usize = HEADER_LEN + NONCE_LEN + TS_LEN + TAG_LEN;

/// Where the sealed timestamp starts.
const BODY: usize = HEADER_LEN + NONCE_LEN;

const ENC_LABEL: &[u8] = b"engram-bookmark-enc-v3";
const NONCE_LABEL: &[u8] = b"engram-bookmark-nonce-v3";

/// The change-feed cursor's version byte — see the module docs.
pub const CURSOR_VERSION: u8 = 1;

/// The sealed position: a commit point and an event count, both u64.
const POS_LEN: usize = 16;

/// A cursor's length in bytes: the header, the nonce, the sealed position and
/// the tag.
pub const CURSOR_LEN: usize = HEADER_LEN + NONCE_LEN + POS_LEN + TAG_LEN;

const CURSOR_ENC_LABEL: &[u8] = b"engram-cdc-cursor-enc-v1";
const CURSOR_NONCE_LABEL: &[u8] = b"engram-cdc-cursor-nonce-v1";

/// One generation of the bookmark key, as the two subkeys its bookmarks are
/// sealed with. Derived once per generation and shared: sealing needs
/// nothing mutable, so it takes no lock.
pub struct BookmarkCipher {
    epoch: KeyEpoch,
    enc: LessSafeKey,
    nonce: hmac::Key,
    cursor_enc: LessSafeKey,
    cursor_nonce: hmac::Key,
}

impl BookmarkCipher {
    /// The bookmark cipher of `key`'s generation. `key` is not kept: only
    /// the two subkeys expanded from it are.
    pub fn new(key: &Dek) -> BookmarkCipher {
        let enc = UnboundKey::from(
            key.subkeys
                .expand(&[ENC_LABEL], &AES_256_GCM)
                .expect("one AES-256 key is within HKDF's output limit"),
        );
        let nonce = hmac::Key::from(
            key.subkeys
                .expand(&[NONCE_LABEL], hmac::HMAC_SHA256)
                .expect("one HMAC key is within HKDF's output limit"),
        );
        let cursor_enc = UnboundKey::from(
            key.subkeys
                .expand(&[CURSOR_ENC_LABEL], &AES_256_GCM)
                .expect("one AES-256 key is within HKDF's output limit"),
        );
        let cursor_nonce = hmac::Key::from(
            key.subkeys
                .expand(&[CURSOR_NONCE_LABEL], hmac::HMAC_SHA256)
                .expect("one HMAC key is within HKDF's output limit"),
        );
        BookmarkCipher {
            epoch: key.id().epoch,
            enc: LessSafeKey::new(enc),
            nonce,
            cursor_enc: LessSafeKey::new(cursor_enc),
            cursor_nonce,
        }
    }

    /// The generation this cipher seals under and opens.
    pub fn epoch(&self) -> KeyEpoch {
        self.epoch
    }

    /// The bookmark for commit point `ts` in `realm`. The same point gives
    /// the same bookmark; see the module docs for why that is safe.
    pub fn seal(&self, realm: Realm, ts: u64) -> [u8; BOOKMARK_LEN] {
        let nonce = self.nonce(realm, ts);
        let mut out = [0u8; BOOKMARK_LEN];
        out[0] = BOOKMARK_VERSION;
        out[1..HEADER_LEN].copy_from_slice(&self.epoch.0.to_be_bytes());
        out[HEADER_LEN..BODY].copy_from_slice(&nonce);
        out[BODY..BODY + TS_LEN].copy_from_slice(&ts.to_be_bytes());
        let tag = self
            .enc
            .seal_in_place_separate_tag(
                // Unique for the key by construction: a nonce repeats only
                // with the message it sealed.
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(self.epoch, realm)),
                &mut out[BODY..BODY + TS_LEN],
            )
            .expect("sealing cannot fail for in-memory buffers");
        out[BODY + TS_LEN..].copy_from_slice(tag.as_ref());
        counted!("crypto.sealed");
        out
    }

    /// The commit point a bookmark issued in `realm` names, or `None` — for
    /// anything malformed, tampered, relabelled, of another generation or of
    /// another realm alike, as [`crate::open`] refuses.
    pub fn open(&self, realm: Realm, bookmark: &[u8]) -> Option<u64> {
        let ts = self.open_checked(realm, bookmark);
        if ts.is_some() {
            counted!("crypto.opened");
        } else {
            sometimes!("crypto.open refused an envelope", true);
        }
        ts
    }

    fn open_checked(&self, realm: Realm, bookmark: &[u8]) -> Option<u64> {
        if bookmark_epoch(bookmark)? != self.epoch {
            return None;
        }
        let nonce: [u8; NONCE_LEN] = bookmark[HEADER_LEN..BODY].try_into().ok()?;
        let mut body = [0u8; TS_LEN + TAG_LEN];
        body.copy_from_slice(&bookmark[BODY..]);
        let plain = self
            .enc
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(self.epoch, realm)),
                &mut body,
            )
            .ok()?;
        let ts = u64::from_be_bytes(plain.try_into().ok()?);
        // Authentic, and derived as this construction derives it: the one
        // bookmark of its point.
        (self.nonce(realm, ts) == nonce).then_some(ts)
    }

    /// The change-feed cursor for namespace `ns` of `realm`, past `seq` of
    /// the node and relationship records of the transaction committed at
    /// `ts`: the engine's count, which in an event's `id` also carries the
    /// view mark and the last-seen bit, sealed as it is given. The same
    /// position gives the same cursor.
    pub fn seal_cursor(&self, realm: Realm, ns: Namespace, ts: u64, seq: u64) -> [u8; CURSOR_LEN] {
        let nonce = self.cursor_nonce(realm, ns, ts, seq);
        let mut out = [0u8; CURSOR_LEN];
        out[0] = CURSOR_VERSION;
        out[1..HEADER_LEN].copy_from_slice(&self.epoch.0.to_be_bytes());
        out[HEADER_LEN..BODY].copy_from_slice(&nonce);
        out[BODY..BODY + 8].copy_from_slice(&ts.to_be_bytes());
        out[BODY + 8..BODY + POS_LEN].copy_from_slice(&seq.to_be_bytes());
        let tag = self
            .cursor_enc
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(cursor_aad(self.epoch, realm, ns)),
                &mut out[BODY..BODY + POS_LEN],
            )
            .expect("sealing cannot fail for in-memory buffers");
        out[BODY + POS_LEN..].copy_from_slice(tag.as_ref());
        counted!("crypto.sealed");
        out
    }

    /// The `(ts, seq)` a cursor issued for namespace `ns` of `realm` names,
    /// or `None` — for anything malformed, tampered, relabelled, of another
    /// generation, realm or namespace alike.
    pub fn open_cursor(&self, realm: Realm, ns: Namespace, cursor: &[u8]) -> Option<(u64, u64)> {
        let pos = self.open_cursor_checked(realm, ns, cursor);
        if pos.is_some() {
            counted!("crypto.opened");
        } else {
            sometimes!("crypto.open refused an envelope", true);
        }
        pos
    }

    fn open_cursor_checked(&self, realm: Realm, ns: Namespace, cursor: &[u8]) -> Option<(u64, u64)> {
        if cursor_epoch(cursor)? != self.epoch {
            return None;
        }
        let nonce: [u8; NONCE_LEN] = cursor[HEADER_LEN..BODY].try_into().ok()?;
        let mut body = [0u8; POS_LEN + TAG_LEN];
        body.copy_from_slice(&cursor[BODY..]);
        let plain = self
            .cursor_enc
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(cursor_aad(self.epoch, realm, ns)),
                &mut body,
            )
            .ok()?;
        let ts = u64::from_be_bytes(plain[..8].try_into().ok()?);
        let seq = u64::from_be_bytes(plain[8..POS_LEN].try_into().ok()?);
        (self.cursor_nonce(realm, ns, ts, seq) == nonce).then_some((ts, seq))
    }

    fn cursor_nonce(&self, realm: Realm, ns: Namespace, ts: u64, seq: u64) -> [u8; NONCE_LEN] {
        let mut input = [0u8; 8 + POS_LEN];
        input[..4].copy_from_slice(&realm.0.to_be_bytes());
        input[4..8].copy_from_slice(&ns.0.to_be_bytes());
        input[8..16].copy_from_slice(&ts.to_be_bytes());
        input[16..].copy_from_slice(&seq.to_be_bytes());
        let tag = hmac::sign(&self.cursor_nonce, &input);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&tag.as_ref()[..NONCE_LEN]);
        nonce
    }

    fn nonce(&self, realm: Realm, ts: u64) -> [u8; NONCE_LEN] {
        let mut input = [0u8; 4 + TS_LEN];
        input[..4].copy_from_slice(&realm.0.to_be_bytes());
        input[4..].copy_from_slice(&ts.to_be_bytes());
        let tag = hmac::sign(&self.nonce, &input);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&tag.as_ref()[..NONCE_LEN]);
        nonce
    }
}

/// `version ‖ epoch_be ‖ realm_be`: what a bookmark is bound to besides its
/// key.
fn aad(epoch: KeyEpoch, realm: Realm) -> [u8; HEADER_LEN + 4] {
    let mut a = [0u8; HEADER_LEN + 4];
    a[0] = BOOKMARK_VERSION;
    a[1..HEADER_LEN].copy_from_slice(&epoch.0.to_be_bytes());
    a[HEADER_LEN..].copy_from_slice(&realm.0.to_be_bytes());
    a
}

/// `cversion ‖ epoch_be ‖ realm_be ‖ ns_be`: what a cursor is bound to
/// besides its key.
fn cursor_aad(epoch: KeyEpoch, realm: Realm, ns: Namespace) -> [u8; HEADER_LEN + 8] {
    let mut a = [0u8; HEADER_LEN + 8];
    a[0] = CURSOR_VERSION;
    a[1..HEADER_LEN].copy_from_slice(&epoch.0.to_be_bytes());
    a[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&realm.0.to_be_bytes());
    a[HEADER_LEN + 4..].copy_from_slice(&ns.0.to_be_bytes());
    a
}

/// The generation a cursor names, as [`bookmark_epoch`] for a bookmark.
pub fn cursor_epoch(cursor: &[u8]) -> Option<KeyEpoch> {
    if cursor.len() != CURSOR_LEN || cursor[0] != CURSOR_VERSION {
        return None;
    }
    Some(KeyEpoch(u32::from_be_bytes(cursor[1..HEADER_LEN].try_into().ok()?)))
}

/// The generation a bookmark names — which cipher to open it with. `None`
/// for anything that is not a bookmark of this version and length. The
/// generation is authenticated when the bookmark is opened, so a relabelled
/// one sends the opener to the wrong key and is refused.
pub fn bookmark_epoch(bookmark: &[u8]) -> Option<KeyEpoch> {
    if bookmark.len() != BOOKMARK_LEN || bookmark[0] != BOOKMARK_VERSION {
        return None;
    }
    Some(KeyEpoch(u32::from_be_bytes(bookmark[1..HEADER_LEN].try_into().ok()?)))
}
