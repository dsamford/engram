//! WHAT A COMPOSITE INDEX FILES A NODE UNDER: its values of the index's
//! properties, one part after another, each a byte that says its kind and then
//! the value in its kind's order. In memory alone: a composite is made of its
//! properties' own indexes and is in no file.
//!
//! - EVERY KIND A RANGE INDEX HAS A KEY FOR ([`engram_store::IndexKey`]), a
//!   number by its VALUE: `1` and `1.0` are equal and one part, so an equality is
//!   one part whatever it is asked with.
//! - A PART THAT IS NOT THERE IS WRITTEN as [`NOTHING`]: the property is missing,
//!   or holds a value under no key. Either equals nothing that is sought. So an
//!   index holds every node that has its first property under a key, and an
//!   equality on its first keys is one range of it that lacks nobody.
//!
//! NUMBERS STAND BY THEIR VALUE, whole ones and fractions among each other: the
//! nearest double, then how far a whole number is from it, which past 2^53 it may
//! be. One key is one value to `=`, and ORDER BY tells apart two pairs `=` does
//! not ([`stands_for_two`]).
//!
//! THE BYTES. The parts of numbers and times are as long as their kind is. A
//! string's zero byte is written with a 0xFF behind it, and a zero byte ends the
//! string: what follows it is a kind, or nothing, and neither is 0xFF. So no
//! part is the beginning of another, and byte order is the order of the first
//! part, then of the second. No kind is 0xFF, which ends the range of the tuples
//! that begin alike ([`past`]).

use engram_cypher::Value;
use engram_store::{IndexKey, PropertyId, get_property};

/// The kind of a number's part.
pub(crate) const NUMBER: u8 = 1;

/// The kind of a string's part.
pub(crate) const STRING: u8 = 3;

/// The kind of what has no order: its part is a digest.
pub(crate) const UNORDERED: u8 = 9;

/// What stands where a node has nothing to be sought by: above every kind.
pub(crate) const NOTHING: u8 = 10;

/// `f` as the integer it equals, where it equals one: as `=` holds an integer
/// against a float ([`Value::int_against_float`]).
fn whole(f: f64) -> Option<i64> {
    let within = f.is_finite() && f == f.trunc() && f >= i64::MIN as f64 && f <= i64::MAX as f64;
    within.then_some(f as i64)
}

fn signed(out: &mut Vec<u8>, n: i64) {
    out.extend_from_slice(&((n as u64) ^ (1 << 63)).to_be_bytes());
}

fn signed_short(out: &mut Vec<u8>, n: i32) {
    out.extend_from_slice(&((n as u32) ^ (1 << 31)).to_be_bytes());
}

/// A number's ten bytes: the double nearest to it in `total_cmp`'s order, every
/// NaN the greatest, and its distance from that double.
fn number(out: &mut Vec<u8>, i: Option<i64>, f: f64) {
    let near = i.map_or(if f.is_nan() { f64::NAN.abs() } else { f }, |i| i as f64);
    let bits = near.to_bits();
    let ordered = if bits >> 63 == 1 { !bits } else { bits ^ (1 << 63) };
    out.extend_from_slice(&ordered.to_be_bytes());
    // Half the gap between two doubles below 2^63 at most: 512.
    let away = i.map_or(0, |i| i128::from(i) - near as i128);
    out.extend_from_slice(&(i16::try_from(away).unwrap_or(0) as u16 ^ (1 << 15)).to_be_bytes());
}

/// Whether the part of `tuple` at `at` is a number's that ORDER BY may know two
/// values by, where `=` knows one: `0` and `-0.0`, and the greatest whole number
/// and 2^63.
pub(crate) fn stands_for_two(tuple: &[u8], at: usize) -> bool {
    [0, i64::MAX].iter().any(|i| {
        let mut one = Vec::with_capacity(11);
        part_into(&mut one, Some(&IndexKey::Int(*i)));
        tuple.get(at..).is_some_and(|rest| rest.starts_with(&one))
    })
}

fn text(out: &mut Vec<u8>, s: &[u8]) {
    for &b in s {
        out.push(b);
        if b == 0 {
            out.push(0xFF);
        }
    }
    out.push(0);
}

/// What the part of every text that begins with `s` begins with, appended to `out`: a text's part but for
/// its end.
pub(crate) fn text_begun_into(out: &mut Vec<u8>, s: &[u8]) {
    out.push(STRING);
    text(out, s);
    out.pop();
}

/// The kind `key`'s part begins with.
pub(crate) fn kind_of(key: &IndexKey) -> u8 {
    match key {
        IndexKey::Int(_) | IndexKey::Float(_) => NUMBER,
        other => 1 + other.class(),
    }
}

/// `key`'s part, appended to `out`; [`NOTHING`] for none.
pub(crate) fn part_into(out: &mut Vec<u8>, key: Option<&IndexKey>) {
    let Some(key) = key else {
        out.push(NOTHING);
        return;
    };
    out.push(kind_of(key));
    match key {
        IndexKey::Int(i) => number(out, Some(*i), 0.0),
        IndexKey::Float(f) => number(out, whole(*f), *f),
        IndexKey::Str(s) => text(out, s),
        IndexKey::Date(n) | IndexKey::LocalTime(n) => signed(out, *n),
        IndexKey::Time(utc, offset) => {
            signed(out, *utc);
            signed_short(out, *offset);
        }
        IndexKey::DateTime(seconds, nanos) => datetime(out, *seconds, *nanos, 0, None),
        IndexKey::ZonedDateTime(k) => datetime(out, k.seconds, k.nanos, k.offset, k.zone.as_deref()),
        IndexKey::LocalDateTime(seconds, nanos) => {
            signed(out, *seconds);
            out.extend_from_slice(&nanos.to_be_bytes());
        }
        IndexKey::Unordered(digest) => out.extend_from_slice(digest),
    }
}

/// A datetime with no zone stands before one in a zone.
fn datetime(out: &mut Vec<u8>, seconds: i64, nanos: u32, offset: i32, zone: Option<&str>) {
    signed(out, seconds);
    out.extend_from_slice(&nanos.to_be_bytes());
    signed_short(out, offset);
    match zone {
        None => out.push(0),
        Some(zone) => {
            out.push(1);
            text(out, zone.as_bytes());
        }
    }
}

/// The tuple of `parts`, `None` for one that is not there.
pub(crate) fn tuple(parts: &[Option<&IndexKey>]) -> Vec<u8> {
    let strings: usize = parts.iter().flatten().map(|k| if let IndexKey::Str(s) = k { s.len() } else { 0 }).sum();
    let mut out = Vec::with_capacity(strings + parts.len() * 10);
    for part in parts {
        part_into(&mut out, *part);
    }
    out
}

/// What ends the range of the tuples that begin with `tuple`, whole parts all.
pub(crate) fn past(tuple: &[u8]) -> Vec<u8> {
    [tuple, &[0xFF]].concat()
}

/// Where the string that begins at `at` ends, past its zero byte.
fn text_end(tuple: &[u8], mut at: usize) -> usize {
    while at < tuple.len() {
        let ends = tuple[at] == 0 && tuple.get(at + 1) != Some(&0xFF);
        at += if tuple[at] == 0 && !ends { 2 } else { 1 };
        if ends {
            break;
        }
    }
    at
}

/// Where the next `parts` parts of `tuple` end, from `at`, where one begins.
pub(crate) fn parts_end(tuple: &[u8], mut at: usize, parts: usize) -> usize {
    for _ in 0..parts {
        let from = at + 1;
        at = match tuple.get(at) {
            None => return tuple.len(),
            Some(&STRING) => text_end(tuple, from),
            Some(&NUMBER) => from + 10,
            Some(4 | 6) => from + 8,
            Some(5 | 8) => from + 12,
            Some(7) if tuple.get(from + 16) == Some(&1) => text_end(tuple, from + 17),
            Some(7) => from + 17,
            Some(&UNORDERED) => from + 16,
            Some(_) => from,
        };
    }
    at.min(tuple.len())
}

/// Whether `tuple` begins with `parts`, whole parts all: a longer string that
/// begins as the last of them does is another part.
pub(crate) fn begins_with(tuple: &[u8], parts: &[u8]) -> bool {
    tuple.starts_with(parts) && tuple.get(parts.len()) != Some(&0xFF)
}

/// The key an equality with `v` is sought by, `None` where the caller asks each
/// row: of a null and a NaN, which equal nothing, and a value under no key.
pub(crate) fn sought(v: &Value) -> Option<IndexKey> {
    match v {
        Value::Int(i) => Some(IndexKey::Int(*i)),
        Value::Float(f) if !f.is_nan() => Some(IndexKey::Float(*f)),
        Value::Str(s) => Some(IndexKey::Str(s.as_bytes().to_vec())),
        other => crate::time_key(other).or_else(|| crate::unordered_key::digest(other).map(IndexKey::Unordered)),
    }
}

/// What a node's record is filed under in the composite over `props`.
pub(crate) struct Filed {
    /// Its tuple; none where it has no first property under a key, and none in
    /// an index of strings alone where one of its values is no string.
    pub(crate) tuple: Option<Vec<u8>>,
    /// Whether the index does not say all there is of it: it holds a value under
    /// no key, or is left out though it has the first property.
    pub(crate) left_out: bool,
}

/// [`Filed`] of `record`; `every`, for an index of every kind.
pub(crate) fn filed(record: &[u8], props: &[u32], every: bool) -> Filed {
    let mut left_out = false;
    let mut keys: Vec<Option<IndexKey>> = Vec::with_capacity(props.len());
    for &t in props {
        let tagged = get_property(record, PropertyId(t));
        let key = tagged.as_deref().and_then(IndexKey::from_tagged);
        left_out |= tagged.is_some() && key.is_none();
        keys.push(key);
    }
    let held = |k: &Option<IndexKey>| every || matches!(k, Some(IndexKey::Str(_)));
    let first = keys.first().is_some_and(Option::is_some);
    if !first || !keys.iter().all(held) {
        return Filed { tuple: None, left_out: left_out || first };
    }
    let parts: Vec<Option<&IndexKey>> = keys.iter().map(Option::as_ref).collect();
    Filed { tuple: Some(tuple(&parts)), left_out }
}
