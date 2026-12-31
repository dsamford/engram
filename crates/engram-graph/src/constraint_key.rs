//! Marker keys for UNIQUE / NODE KEY constraints (W1.2 of
//! `docs/scale-and-integrity-plan.md`).
//!
//! A constrained write puts a MARKER ROW at a key derived deterministically
//! from `(constraint, value tuple)`, so two transactions writing the same
//! value collide write-write at OCC validation — the phantom the population
//! walk could never see becomes an ordinary conflict. The marker's value is
//! the owner's entity id; a hit is VERIFIED against the live owner before it
//! refuses (see `enforce_constraints`), so a stale marker or a digest
//! collision degrades to a spurious re-check or refusal for that one pair,
//! never to silent corruption.
//!
//! # Canonical tuple encoding
//!
//! The digest is over a canonical byte encoding whose equality matches
//! [`Value::eq3`] over the storable property domain, but for a zoned
//! temporal (below):
//!
//! - numerics normalise: an integral, exactly-representable float encodes as
//!   its integer (`1` and `1.0` are one value; `-0.0` is `0`); `NaN` is
//!   never `eq3`-equal to anything, so a NaN-bearing tuple writes NO marker
//!   (it cannot violate uniqueness);
//! - `Time` and `DateTime` encode every field `eq3` compares, as Neo4j's
//!   constraint holds one instant under two offsets or zones as two values
//!   (ledger L-2254); at offset zero with no zone the encoding is the one a
//!   datetime's instant and a time's UTC time had, so a marker written
//!   before keeps its key there (the instant's form, [`instant_tuple`], is
//!   what the others were kept under); `Duration` encodes componentwise, as
//!   `eq3` compares it;
//! - lists encode recursively; a `null` inside a list makes the tuple's
//!   equality `Unknown` for ever, so it too writes no marker.
//!
//! **Integers and floats are one number line.** `eq3` compares an `Int` and
//! a `Float` by their values ([`Value::int_against_float`]): an integral
//! float is the integer it is, `2^63` saturating to `i64::MAX` as Neo4j's
//! cast does, and a float with a fraction equals no integer. The encoding
//! is that relation: an integral float in the integers' range encodes as
//! its integer, any other float by its bits, so two numbers share an
//! encoding exactly when `eq3` holds of them, past 2^53 as below it (ledger
//! L-2459). This equality IS the constraint's definition of equality,
//! tested in `tests/constraint_markers.rs`.
//!
//! **The digest is keyed wherever the records are sealed.** On a store that
//! does not seal at rest the values it digests sit in plaintext records in
//! the same partition, so a keyed digest would protect nothing, and these
//! functions are what the keys are made of. Once records are sealed, an
//! unkeyed digest of a constrained value in a KEY is a dictionary test for
//! whoever holds the disk — a national ID confirmed by guessing — so every
//! graph on a store that seals keys its markers under its namespace's own key
//! (remediation plan NEW-3), the keyed schema dictionary's, whichever form
//! its dictionary took (`Graph::con_digest`, `Graph::marker_key`). A
//! directory encrypted after its markers were written keeps them under these
//! functions' digests until the graph's keying step moves them
//! (`Graph::key_constraint_markers`, remediation plan M23); until it records
//! that it is done, enforcement reads both forms.

use engram_cypher::Value;

/// The index-partition row family for markers ('L', 'O', 'I' and 'G' are
/// the neighbours).
pub(crate) const MARKER_TAG: u8 = b'U';

/// The 8-byte identity of a constraint, from its NAME — the schema row key,
/// stable across the constraint's life and freed by a drop.
pub(crate) fn constraint_digest(name: &str) -> [u8; 8] {
    let mut h = blake3::Hasher::new();
    h.update(b"con:");
    h.update(name.as_bytes());
    let d = h.finalize();
    d.as_bytes()[..8].try_into().expect("8")
}

/// The full marker row body: `'U' ‖ constraint digest (8) ‖ tuple digest
/// (16)` — 25 bytes, no user value bytes in the key.
pub(crate) fn marker_body(con: &[u8; 8], canonical_tuple: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(25);
    v.push(MARKER_TAG);
    v.extend_from_slice(con);
    v.extend_from_slice(&tuple_digest(canonical_tuple));
    v
}

/// The 16-byte digest of one complete tuple's canonical encoding that its
/// marker row is keyed by: two tuples the markers hold to be one are two
/// with this digest.
pub(crate) fn tuple_digest(canonical_tuple: &[u8]) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(b"tuple:");
    h.update(canonical_tuple);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d.as_bytes()[..16]);
    out
}

/// Whether `a` and `b` are ONE VALUE TO A UNIQUENESS CONSTRAINT: what the
/// canonical encoding below gives one key, which is `eq3`'s equality (ledger
/// L-2254, step 2: a datetime by every field, as Neo4j's constraint holds
/// it). A marker found by a write is asked this of its owner's tuple, and a
/// population walk asks it of every member.
pub(crate) fn one_value(a: &Value, b: &Value) -> bool {
    a.eq3(b) == engram_cypher::Truth::True
}

/// The canonical encoding of one complete tuple, or `None` when the tuple
/// can never be `eq3`-equal to anything (NaN, a null inside a list) or
/// holds a value the encoding does not cover (entities, maps — not storable
/// as properties; the caller falls back to the population walk, so an
/// uncovered value NARROWS the fast path, never the enforcement).
pub(crate) fn canonical_tuple(values: &[&Value]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(values.len() * 12);
    for v in values {
        encode_value(v, &mut out, false)?;
    }
    Some(out)
}

/// The encoding `values` had while a constraint held a datetime by its
/// instant and a time by its UTC time (ledger L-2254, before its step 2),
/// where it differs from [`canonical_tuple`]: a marker written then for a
/// value under an offset other than zero, or in a named zone, is kept under
/// it. `None` where the two are one (no such value in the tuple), or the
/// tuple is not encodable.
pub(crate) fn instant_tuple(values: &[&Value]) -> Option<Vec<u8>> {
    let mut old = Vec::with_capacity(values.len() * 12);
    for v in values {
        encode_value(v, &mut old, true)?;
    }
    (canonical_tuple(values)? != old).then_some(old)
}

/// `v`'s canonical encoding, appended to `out`; `by_instant`, the form a
/// datetime and a time had before every field was held ([`instant_tuple`]).
fn encode_value(v: &Value, out: &mut Vec<u8>, by_instant: bool) -> Option<()> {
    match v {
        // A null tuple COMPONENT is exempted upstream (Neo4j's rule); a null
        // reaching here sits inside a list, where it poisons equality to
        // Unknown for ever — nothing to enforce, no marker.
        Value::Null => return None,
        Value::Bool(b) => {
            out.push(0x01);
            out.push(u8::from(*b));
        }
        Value::Int(i) => {
            out.push(0x02);
            out.extend_from_slice(&i.to_be_bytes());
        }
        Value::Float(f) => {
            if f.is_nan() {
                return None; // never eq3-equal to anything
            }
            // Integral and exactly representable → the INTEGER encoding,
            // so `1` and `1.0` (and `-0.0` and `0`) digest identically.
            if f.is_finite() && *f == f.trunc() && *f >= i64::MIN as f64 && *f <= i64::MAX as f64 {
                let i = *f as i64;
                if i as f64 == *f {
                    out.push(0x02);
                    out.extend_from_slice(&i.to_be_bytes());
                    return Some(());
                }
            }
            out.push(0x03);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        Value::Str(s) => {
            out.push(0x04);
            out.extend_from_slice(&(s.len() as u32).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        Value::Date(d) => {
            out.push(0x05);
            out.extend_from_slice(&d.to_be_bytes());
        }
        Value::LocalTime(n) => {
            out.push(0x06);
            out.extend_from_slice(&n.to_be_bytes());
        }
        // At offset zero (and, for a datetime, with no zone), and in the
        // instant's form: the UTC time, and the instant, as before.
        Value::Time {
            nanos,
            offset_seconds,
        } if by_instant || *offset_seconds == 0 => {
            let utc = nanos - i64::from(*offset_seconds) * 1_000_000_000;
            out.push(0x07);
            out.extend_from_slice(&utc.to_be_bytes());
        }
        // Under any other offset, every field (ledger L-2254, step 2).
        Value::Time {
            nanos,
            offset_seconds,
        } => {
            out.push(0x0D);
            out.extend_from_slice(&nanos.to_be_bytes());
            out.extend_from_slice(&offset_seconds.to_be_bytes());
        }
        Value::DateTime {
            epoch_seconds,
            nanos,
            offset_seconds,
            zone,
        } if by_instant || (*offset_seconds == 0 && zone.is_none()) => {
            out.push(0x08);
            out.extend_from_slice(&epoch_seconds.to_be_bytes());
            out.extend_from_slice(&nanos.to_be_bytes());
        }
        Value::DateTime {
            epoch_seconds,
            nanos,
            offset_seconds,
            zone,
        } => {
            out.push(0x0E);
            out.extend_from_slice(&epoch_seconds.to_be_bytes());
            out.extend_from_slice(&nanos.to_be_bytes());
            out.extend_from_slice(&offset_seconds.to_be_bytes());
            match zone.as_deref() {
                Some(z) => {
                    out.push(1);
                    out.extend_from_slice(&(z.len() as u32).to_be_bytes());
                    out.extend_from_slice(z.as_bytes());
                }
                None => out.push(0),
            }
        }
        Value::LocalDateTime {
            epoch_seconds,
            nanos,
        } => {
            out.push(0x09);
            out.extend_from_slice(&epoch_seconds.to_be_bytes());
            out.extend_from_slice(&nanos.to_be_bytes());
        }
        Value::Duration {
            months,
            days,
            seconds,
            nanos,
        } => {
            // Componentwise — P1M is not P30D, exactly as eq3 compares.
            out.push(0x0A);
            out.extend_from_slice(&months.to_be_bytes());
            out.extend_from_slice(&days.to_be_bytes());
            out.extend_from_slice(&seconds.to_be_bytes());
            out.extend_from_slice(&nanos.to_be_bytes());
        }
        // Its system and its coordinates' bits, one form for equal points: a
        // point has a marker, and no walk stands in for it.
        Value::Point(p) => {
            out.push(0x0F);
            p.key_into(out);
        }
        Value::List(items) => {
            out.push(0x0B);
            out.extend_from_slice(&(items.len() as u32).to_be_bytes());
            for item in (items).iter() {
                encode_value(item, out, by_instant)?;
            }
        }
        // Not storable as property values; the caller falls back to the
        // walk, which enforces whatever equality eq3 gives these.
        // A VECTOR too: a constraint over one is walk-enforced, by eq3.
        Value::Path(_)
        | Value::Map(_)
        | Value::Node { .. }
        | Value::Rel { .. }
        | Value::Peer { .. }
        | Value::Vector(_)
        | Value::Matrix(_)
        | Value::Sparse(_) => return None,
    }
    Some(())
}
