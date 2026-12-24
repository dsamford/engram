//! The openers of what a client hands back to resume from — a bookmark
//! (`eg3:`, [`BookmarkKey::open`]) and a change feed's cursor (`eg3c:`,
//! [`BookmarkKey::open_cursor`]) — driven by one input, and what they must
//! keep whatever it is (remediation plan V3): refused or opened, never a
//! panic, and what opens is exactly the string a live generation of the
//! server's key sealed for that point in that realm (and, for a cursor, that
//! namespace). So no bookmark opens in another realm, no cursor for another
//! namespace, neither as the other, none relabelled with another
//! generation, and none spelt two ways.
//!
//! Test code only, shared so that the fuzzer and the regression suite check
//! one rule: the `bookmark_open` fuzz target includes this file by path and
//! calls [`bookmark_open`], and `hostile.rs` replays the committed seeds and
//! their near misses through it. It answers `Err` naming the rule an input
//! broke; a panic in an opener is a broken rule too.
//!
//! The key is two generations, as a rotation leaves the key ring's
//! bookmark key, each from a seeded generator: a seed sealed under them
//! opens in every run, and a crash reproduces from its input alone.

#![allow(dead_code)]

use std::sync::{Arc, OnceLock};

use engram_bolt::session::{BOOKMARK_PREFIX, CURSOR_PREFIX};
use engram_bolt::session::BookmarkKeyError;
use engram_bolt::{BookmarkKey, BookmarkKeys};
use engram_crypto::{BookmarkCipher, Dek, DeterministicKeyRng, KeyEpoch, KeyId};
use engram_key::{Namespace, Realm};

/// The first byte of an input: the rest is the string itself.
pub const AS_TEXT: u8 = 0;
/// The first byte of an input: the rest is a bookmark's bytes, behind its
/// prefix in hex.
pub const AS_BOOKMARK: u8 = 1;
/// The first byte of an input: the rest is a cursor's bytes, behind its
/// prefix in hex.
pub const AS_CURSOR: u8 = 2;

/// The realms a bookmark is opened in.
pub const REALMS: [Realm; 2] = [Realm(1), Realm(2)];
/// The graphs a cursor is opened for.
pub const GRAPHS: [(Realm, Namespace); 3] = [(Realm(1), Namespace(1)), (Realm(1), Namespace(2)), (Realm(2), Namespace(1))];

/// The bookmark key's two live generations, 1 and 2, each from a seeded
/// generator of its own: the same keys in every run.
pub fn generations() -> &'static [Arc<BookmarkCipher>; 2] {
    static GENERATIONS: OnceLock<[Arc<BookmarkCipher>; 2]> = OnceLock::new();
    GENERATIONS.get_or_init(|| {
        let generation = |epoch: u32| {
            let id = KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(epoch));
            let dek = Dek::generate(id, &DeterministicKeyRng::from_seed(u64::from(epoch))).expect("a key");
            Arc::new(BookmarkCipher::new(&dek))
        };
        [generation(1), generation(2)]
    })
}

/// The two generations, the second current: a key ring's bookmark key after
/// one rotation.
struct Rotated;

impl BookmarkKeys for Rotated {
    fn stamp(&self) -> u64 {
        0
    }

    fn current(&self) -> Option<Arc<BookmarkCipher>> {
        Some(Arc::clone(&generations()[1]))
    }

    fn generation(&self, epoch: KeyEpoch) -> Result<Arc<BookmarkCipher>, BookmarkKeyError> {
        generations().iter().find(|c| c.epoch() == epoch).cloned().ok_or(BookmarkKeyError::Unknown)
    }
}

/// The key the openers are asked through, as a server's sessions ask it.
pub fn key() -> &'static BookmarkKey {
    static KEY: OnceLock<BookmarkKey> = OnceLock::new();
    KEY.get_or_init(|| BookmarkKey::over(Arc::new(Rotated)))
}

/// `prefix` and `bytes` in lower-case hex, as the server spells what it
/// seals.
pub fn hexed(prefix: &str, bytes: &[u8]) -> String {
    let mut out = String::from(prefix);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// What the openers made of an input: in how many realms it opened as a
/// bookmark, and for how many graphs as a cursor.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// Realms it opened in as a bookmark.
    pub bookmarks: usize,
    /// Graphs it opened for as a cursor.
    pub cursors: usize,
}

/// The first byte says how to read the rest ([`AS_TEXT`], [`AS_BOOKMARK`],
/// [`AS_CURSOR`], by its remainder after three); the string is then opened
/// as a bookmark in every realm of [`REALMS`] and as a cursor for every
/// graph of [`GRAPHS`].
pub fn bookmark_open(data: &[u8]) -> Result<Outcome, String> {
    let Some((&how, rest)) = data.split_first() else {
        return Ok(Outcome::default());
    };
    let text = match how % 3 {
        AS_TEXT => match std::str::from_utf8(rest) {
            Ok(s) => s.to_string(),
            Err(_) => return Ok(Outcome::default()),
        },
        AS_BOOKMARK => hexed(BOOKMARK_PREFIX, rest),
        _ => hexed(CURSOR_PREFIX, rest),
    };
    let mut got = Outcome::default();
    for realm in REALMS {
        if let Some(ts) = key().open(realm, &text) {
            let sealed = generations().iter().any(|c| hexed(BOOKMARK_PREFIX, &c.seal(realm, ts)) == text);
            if !sealed {
                return Err(format!(
                    "{text:?} opened as a bookmark of realm {} at {ts}, which no live generation sealed it as",
                    realm.0
                ));
            }
            got.bookmarks += 1;
        }
    }
    for (realm, ns) in GRAPHS {
        if let Some((ts, seq)) = key().open_cursor(realm, ns, &text) {
            let sealed =
                generations().iter().any(|c| hexed(CURSOR_PREFIX, &c.seal_cursor(realm, ns, ts, seq)) == text);
            if !sealed {
                return Err(format!(
                    "{text:?} opened as a cursor of graph {}/{} at {ts}/{seq}, which no live generation sealed it as",
                    realm.0, ns.0
                ));
            }
            got.cursors += 1;
        }
    }
    if got.bookmarks + got.cursors > 1 {
        return Err(format!("{text:?} opened {} times as a bookmark and {} as a cursor", got.bookmarks, got.cursors));
    }
    Ok(got)
}
