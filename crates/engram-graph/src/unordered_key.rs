//! The key a range index files a value under that has `=` and no order worth
//! a range: a boolean, a duration, a point or a list.
//!
//! It is the digest a uniqueness constraint keys its markers by, over an
//! encoding in which two values are one exactly where `=` holds of them
//! ([`crate::constraint_key`]): `[1, 2]` and `[1.0, 2.0]` have one key. It
//! serves `=` and IN and no comparison, and never answers by itself: whoever
//! seeks by it holds each node found against the value.
//!
//! The digest is unkeyed, as every key of a range index is its value in the
//! clear: the index's file is sealed where the store is, and a property under
//! an encrypted column has no index.
//!
//! WHAT IS SAID HERE IS IN FILES. Another encoding, another digest or another
//! bound needs another head of the index's file (`ENGRIDX`), or an index read
//! from an older one answers that a value is not there.

use engram_cypher::Value;
use engram_key::value::Tag;

/// The most elements of a list that has such a key. A longer one, an
/// embedding held as a list mostly, is left out and counted, and one sought is
/// looked for in every row: its digest would be made at every write of it.
const LIST_MOST: usize = 256;

/// Whether `v` is of a kind that has `=` and no order an index keeps.
pub(crate) fn has_no_order(v: &Value) -> bool {
    matches!(v, Value::Bool(_) | Value::Duration { .. } | Value::Point(_) | Value::List(_))
}

/// The digest of `v`. `None` for another kind, for a list of more than
/// [`LIST_MOST`] elements, and for one nothing can equal, which holds a NaN or
/// a null.
pub(crate) fn digest(v: &Value) -> Option<[u8; 16]> {
    if !has_no_order(v) || matches!(v, Value::List(items) if items.len() > LIST_MOST) {
        return None;
    }
    crate::constraint_key::canonical_tuple(&[v]).map(|one| crate::constraint_key::tuple_digest(&one))
}

/// [`digest`] of a value as it is stored, which the store asks
/// (`engram_store::UnorderedDigest`). Only the kinds that have one are read: a
/// vector and a sealed value are not opened, nor a list past the bound.
pub(crate) fn digest_of_stored(tagged: &[u8]) -> Option<[u8; 16]> {
    let tag = Tag::from_byte(*tagged.first()?);
    // Where a list says how many elements it has. A point is stored as one.
    let count_at = if tag == Tag::LIST {
        Some(1)
    } else if tag == Tag::BYTES || tag == Tag::LIST_TEMPORAL {
        Some(5)
    } else if tag == Tag::BOOL || tag == Tag::DURATION {
        None
    } else {
        return None;
    };
    if let Some(at) = count_at {
        let count = u32::from_le_bytes(tagged.get(at..at + 4)?.try_into().ok()?);
        if count as usize > LIST_MOST {
            return None;
        }
    }
    digest(&crate::decode_prop_opt(tagged)?)
}
