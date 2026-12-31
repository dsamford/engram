//! L7's first index: a derived, rebuildable range index with MVCC visibility.
//!
//! # Why the index is a SEGMENT and not keyspace rows
//!
//! The keyspace hygiene rule is absolute: a user property value never appears
//! in a sort-ordered key position, because an LSM sorts by key and a plaintext
//! value in a key IS order-preserving encryption. A range index sorts by the
//! value — so it cannot live in the primary keyspace at all. It lives here, as
//! a derived structure the primary data can always rebuild, which is also what
//! makes "drop and rebuild" the whole repair story. FC-11 lands as a
//! consequence: the entry's value payload exists only inside the derived
//! segment, and nothing here can migrate it into a key.
//!
//! # MVCC visibility
//!
//! An index is built AT a timestamp, from `scan_at` — it sees exactly what a
//! snapshot reader at that ts sees: committed values, no tombstones, no
//! future. Every query answer carries `as_of`, because an index that does not
//! say its vintage gets read as current — the staleness equivalent of a
//! percentile without its sample size.
//!
//! # Ordering is TYPED, not byte-wise
//!
//! Values in the store are little-endian tagged payloads; comparing those
//! bytes misorders every negative integer and every float. The comparator
//! decodes and compares by type. Cross-type entries in one property (legal —
//! schema is not enforced per row) order by tag byte first, then value:
//! arbitrary but STABLE, and documented as such rather than implied natural.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_key::KeyPrefix;
use engram_key::value::Tag;
use engram_observe::{counted, sometimes};

use crate::Store;
use crate::record::{PropertyId, Record, get_property};

/// An index definition — FC-9's open-ended record.
///
/// Stored AS a [`Record`], which is what makes it open-ended for real: a
/// newer build's extra definition fields ride through an older build's
/// read-modify-write untouched, because the record layer already preserves
/// what it cannot decode. The known fields are properties of the record, not
/// a fixed struct layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexDef {
    /// The definition record. Known fields below; unknown fields preserved.
    record: Record,
}

/// Known definition fields, as property ids inside the definition record.
pub mod def_fields {
    use crate::record::PropertyId;
    /// u32 index id (INT64-tagged).
    pub const INDEX_ID: PropertyId = PropertyId(1);
    /// The indexed property (INT64-tagged id).
    pub const PROPERTY: PropertyId = PropertyId(2);
}

impl IndexDef {
    /// Define an index over `property`.
    pub fn new(index_id: u32, property: PropertyId) -> Self {
        let mut record = Record::new();
        record.set(def_fields::INDEX_ID, int64_value(i64::from(index_id)));
        record.set(def_fields::PROPERTY, int64_value(i64::from(property.0)));
        IndexDef { record }
    }

    /// The definition as its record — for persistence under `Kind::INDEX_DEF`.
    pub fn as_record(&self) -> &Record {
        &self.record
    }

    /// Rehydrate from a stored record, keeping every unknown field.
    pub fn from_record(record: Record) -> Option<Self> {
        // The known fields must decode; everything else rides along.
        let _ = decode_int64(record.get(def_fields::INDEX_ID)?)?;
        let _ = decode_int64(record.get(def_fields::PROPERTY)?)?;
        Some(IndexDef { record })
    }

    /// The index id.
    pub fn index_id(&self) -> u32 {
        decode_int64(self.record.get(def_fields::INDEX_ID).expect("validated")).expect("validated")
            as u32
    }

    /// The indexed property.
    pub fn property(&self) -> PropertyId {
        PropertyId(
            decode_int64(self.record.get(def_fields::PROPERTY).expect("validated"))
                .expect("validated") as u32,
        )
    }
}

fn int64_value(v: i64) -> Vec<u8> {
    let mut out = vec![Tag::INT64.byte()];
    out.extend_from_slice(&v.to_le_bytes());
    out
}

fn decode_int64(tagged: &[u8]) -> Option<i64> {
    if tagged.first() != Some(&Tag::INT64.byte()) || tagged.len() != 9 {
        return None;
    }
    Some(i64::from_le_bytes(tagged[1..9].try_into().ok()?))
}

/// A key an index entry sorts by: the TYPED interpretation of a tagged value.
///
/// The derive order (tag class first, then the typed value) is the documented
/// cross-type order. Byte-comparing the little-endian payloads instead would
/// misorder every negative integer — the canary for exactly that mistake is
/// in the test suite.
#[derive(Debug, Clone, PartialEq)]
pub enum IndexKey {
    /// INT64.
    Int(i64),
    /// FLOAT64, ordered by `total_cmp` so NaN has a stable place instead of
    /// poisoning the sort.
    Float(f64),
    /// STRING, ordered bytewise over UTF-8 (code-point order).
    Str(Vec<u8>),
    /// DATE: days since the epoch.
    Date(i64),
    /// TIME: nanoseconds since midnight NORMALISED TO UTC (`nanos - offset`),
    /// then its offset in seconds: what `Value::eq3` and `Value::lt3`
    /// compare, in their order (ledger L-2254). Two times of one UTC time
    /// under two offsets are two keys, the smaller offset first.
    Time(i64, i32),
    /// LOCAL TIME: nanoseconds since midnight.
    LocalTime(i64),
    /// DATETIME at offset zero with no zone id: its INSTANT, epoch seconds
    /// then nanoseconds. A datetime under another offset or in a named zone
    /// is a [`IndexKey::ZonedDateTime`]; the two are ONE class and are
    /// ordered together, as `Value::lt3` orders them (ledger L-2254). Made
    /// by [`IndexKey::datetime`], which chooses between them.
    DateTime(i64, u32),
    /// LOCAL DATETIME: wall-clock epoch seconds, then nanoseconds.
    LocalDateTime(i64, u32),
    /// DATETIME under an offset other than zero, or in a named zone: every
    /// field `Value::eq3` compares ([`ZonedKey`]). Boxed, so that the many
    /// keys that are not one are no larger for it.
    ZonedDateTime(Box<ZonedKey>),
    /// A value that has `=` and no order here (a boolean, a duration, a point,
    /// a list): a digest two of them share exactly where they are equal
    /// ([`set_unordered_digest`]). Above every other class, in an order that
    /// says nothing.
    Unordered([u8; 16]),
}

/// A datetime's key under an offset other than zero, or in a named zone
/// (ledger L-2254): its instant, its offset from UTC in seconds, and its
/// zone's id where it names one. Neo4j holds one instant under two offsets
/// as two values and orders them: the instant, then the smaller offset, then
/// a bare offset before a named zone, then the zones by their names. The
/// fields are in that order, so the derived comparison of
/// `(seconds, nanos, offset, zone)` is the order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZonedKey {
    /// Seconds since the epoch (UTC).
    pub seconds: i64,
    /// Sub-second nanoseconds.
    pub nanos: u32,
    /// Offset from UTC in seconds.
    pub offset: i32,
    /// The zone's id, where the value names one.
    pub zone: Option<Box<str>>,
}

/// What a zone's id is to the layer that holds the zone table: its offset
/// from UTC at an instant (UTC epoch seconds), and the id as the table
/// spells it; `None` for what the table does not know.
pub type ZoneTable = fn(zone: &str, utc_seconds: i64) -> (Option<i32>, Option<&'static str>);

/// The zone table a zone-id datetime's key is made by and its version, once
/// it is given ([`set_zone_table`]).
static ZONE_TABLE: std::sync::OnceLock<(ZoneTable, &'static str)> = std::sync::OnceLock::new();

/// The digest of a value, as it is stored, that has `=` and no order: `None`
/// for one of another kind, and for one that is under no key.
pub type UnorderedDigest = fn(tagged: &[u8]) -> Option<[u8; 16]>;

/// What makes an [`IndexKey::Unordered`], once it is given.
static UNORDERED_DIGEST: std::sync::OnceLock<UnorderedDigest> = std::sync::OnceLock::new();

/// Give the store what an [`IndexKey::Unordered`] is made by: which values are
/// equal is known to the layer that compares them, and it hands the store
/// this one function, once, before an index is built; the first given stands.
/// Until it is given such a value is under no key and counted as left out.
pub fn set_unordered_digest(digest: UnorderedDigest) {
    let _ = UNORDERED_DIGEST.set(digest);
}

/// Whether `image`, a range index's file, says that its keys were made by a zone
/// table while this process was given none: it is refused for that alone.
pub(crate) fn awaits_a_zone_table(image: &[u8]) -> bool {
    // The mark, the vintage and the count; then the byte that says so, and
    // how long the version's text is.
    let says = image.starts_with(RangeIndex::MAGIC) && image.get(24) == Some(&1);
    says && ZONE_TABLE.get().is_none() && image.get(25..33).is_some_and(|len| len != [0; 8])
}

/// The version of the zone table given; empty before one is.
fn zone_table_version() -> &'static str {
    ZONE_TABLE.get().map_or("", |(_, version)| version)
}

/// Give the store the zone table (ledger L-2254). A datetime stored with a
/// zone's id takes its offset from the zone at its instant when it is read
/// (ledger L-2271), whatever offset is stored beside the id, and is spelled
/// as the table spells it; its index key must be made of the same offset
/// and the same spelling, or the index would order it apart from the value
/// a statement compares. The store holds no zone table, so the layer that
/// does hands it this one function, once; the first given stands. Until it
/// is given, a key takes the offset and the spelling stored.
///
/// `version` names the table: another may give a zone another offset at one
/// instant, and keys made by the two are not of one order. So a file that
/// holds a key in a named zone says by which it was made
/// ([`RangeIndex::from_bytes`]).
pub fn set_zone_table(table: ZoneTable, version: &'static str) {
    let _ = ZONE_TABLE.set((table, version));
}

impl Eq for IndexKey {}

impl Ord for IndexKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use IndexKey::*;
        match (self, other) {
            (Int(a), Int(b)) => a.cmp(b),
            (Float(a), Float(b)) => a.total_cmp(b),
            (Str(a), Str(b)) => a.cmp(b),
            (Date(a), Date(b)) | (LocalTime(a), LocalTime(b)) => a.cmp(b),
            (Time(a, oa), Time(b, ob)) => (a, oa).cmp(&(b, ob)),
            (LocalDateTime(sa, na), LocalDateTime(sb, nb)) => (sa, na).cmp(&(sb, nb)),
            // One class, two shapes: by every field, the plain one at offset
            // zero with no zone (ledger L-2254).
            (DateTime(..) | ZonedDateTime(..), DateTime(..) | ZonedDateTime(..)) => {
                self.datetime_fields().cmp(&other.datetime_fields())
            }
            (Unordered(a), Unordered(b)) => a.cmp(b),
            // Cross-type: tag-class order, stable and documented as arbitrary.
            _ => self.class().cmp(&other.class()),
        }
    }
}

impl PartialOrd for IndexKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl IndexKey {
    /// The key's CLASS, in the documented cross-type order: every key of a
    /// lower class sorts below every key of a higher one. Keys of different
    /// classes are never comparable in Cypher except integers with floats
    /// (`1 < 1.5`), which this order does NOT interleave — a caller ranking a
    /// numeric range must account for both classes itself.
    pub fn class(&self) -> u8 {
        match self {
            IndexKey::Int(_) => 0,
            IndexKey::Float(_) => 1,
            IndexKey::Str(_) => 2,
            IndexKey::Date(_) => 3,
            IndexKey::Time(..) => 4,
            IndexKey::LocalTime(_) => 5,
            IndexKey::DateTime(..) | IndexKey::ZonedDateTime(..) => 6,
            IndexKey::LocalDateTime(..) => 7,
            IndexKey::Unordered(_) => 8,
        }
    }

    /// The key of a datetime (ledger L-2254): [`IndexKey::DateTime`] at
    /// offset zero with no zone id, a [`IndexKey::ZonedDateTime`] of every
    /// field otherwise. The one constructor of both, so that no datetime has
    /// two keys.
    pub fn datetime(seconds: i64, nanos: u32, offset: i32, zone: Option<&str>) -> IndexKey {
        if offset == 0 && zone.is_none() {
            IndexKey::DateTime(seconds, nanos)
        } else {
            IndexKey::ZonedDateTime(Box::new(ZonedKey {
                seconds,
                nanos,
                offset,
                zone: zone.map(Box::from),
            }))
        }
    }

    /// Whether the zone table may have had a part in it: a datetime's in a
    /// named zone has its offset, and a list may hold such a datetime.
    fn is_the_zone_tables(&self) -> bool {
        match self {
            IndexKey::ZonedDateTime(k) => k.zone.is_some(),
            IndexKey::Unordered(_) => true,
            _ => false,
        }
    }

    /// The keys of a time's own class, `[low, high)`: every date for a date's,
    /// and so on. `None` for a number's or a string's, whose bounds have rules
    /// of their own, and for a value's with no order, which has no range.
    pub fn class_of_times(&self) -> Option<(IndexKey, IndexKey)> {
        let (dates, times) = (IndexKey::Date(i64::MIN), IndexKey::Time(i64::MIN, i32::MIN));
        let (local_times, datetimes) = (IndexKey::LocalTime(i64::MIN), IndexKey::datetime(i64::MIN, 0, i32::MIN, None));
        let (local_datetimes, last) = (IndexKey::LocalDateTime(i64::MIN, 0), IndexKey::Unordered([0; 16]));
        Some(match self {
            IndexKey::Int(_) | IndexKey::Float(_) | IndexKey::Str(_) | IndexKey::Unordered(_) => return None,
            IndexKey::Date(_) => (dates, times),
            IndexKey::Time(..) => (times, local_times),
            IndexKey::LocalTime(_) => (local_times, datetimes),
            IndexKey::DateTime(..) | IndexKey::ZonedDateTime(_) => (datetimes, local_datetimes),
            IndexKey::LocalDateTime(..) => (local_datetimes, last),
        })
    }

    /// A datetime key's fields in the order they compare: the instant, the
    /// offset, the zone's id. `None` for a key of any other class.
    fn datetime_fields(&self) -> Option<(i64, u32, i32, Option<&str>)> {
        match self {
            IndexKey::DateTime(s, n) => Some((*s, *n, 0, None)),
            IndexKey::ZonedDateTime(k) => Some((k.seconds, k.nanos, k.offset, k.zone.as_deref())),
            _ => None,
        }
    }

    /// Interpret a tagged value as an index key. `None` for a value under no
    /// key (which the build COUNTS rather than skips silently).
    ///
    /// Temporals are ordered since 2026-09-24. Before that every typed date
    /// was unindexable, so on a corpus with typed temporals a range index over
    /// `creationDate` held no dates at all, and the one operator that walks
    /// such an index in order (IC9's index-ordered top-k) declined every run.
    pub fn from_tagged(tagged: &[u8]) -> Option<IndexKey> {
        let tag = Tag::from_byte(*tagged.first()?);
        let i64_at = |at: usize| -> Option<i64> {
            Some(i64::from_le_bytes(tagged.get(at..at + 8)?.try_into().ok()?))
        };
        let u32_at = |at: usize| -> Option<u32> {
            Some(u32::from_le_bytes(tagged.get(at..at + 4)?.try_into().ok()?))
        };
        match tag {
            t if t == Tag::INT64 => Some(IndexKey::Int(i64_at(1)?)),
            t if t == Tag::FLOAT64 => Some(IndexKey::Float(f64::from_le_bytes(
                tagged.get(1..9)?.try_into().ok()?,
            ))),
            t if t == Tag::STRING => {
                let len = u32::from_le_bytes(tagged.get(1..5)?.try_into().ok()?) as usize;
                Some(IndexKey::Str(tagged.get(5..5 + len)?.to_vec()))
            }
            // [days i64]
            t if t == Tag::DATE => Some(IndexKey::Date(i64_at(1)?)),
            // [nanos i64][offset i32] — normalised to UTC, then the offset,
            // as `lt3` compares it.
            t if t == Tag::TIME => {
                let offset = i32::from_le_bytes(tagged.get(9..13)?.try_into().ok()?);
                Some(IndexKey::Time(i64_at(1)?.checked_sub(i64::from(offset) * 1_000_000_000)?, offset))
            }
            // [nanos i64]
            t if t == Tag::LOCAL_TIME => Some(IndexKey::LocalTime(i64_at(1)?)),
            // [epoch i64][nanos u32][offset i32]
            t if t == Tag::DATETIME_OFFSET => {
                let offset = i32::from_le_bytes(tagged.get(13..17)?.try_into().ok()?);
                Some(IndexKey::datetime(i64_at(1)?, u32_at(9)?, offset, None))
            }
            // [len u32][epoch i64][nanos u32][offset i32][zone bytes]
            t if t == Tag::DATETIME_ZONE_ID => {
                let len = u32::from_le_bytes(tagged.get(1..5)?.try_into().ok()?) as usize;
                let payload = tagged.get(5..5usize.checked_add(len)?)?;
                let seconds = i64::from_le_bytes(payload.get(..8)?.try_into().ok()?);
                let nanos = u32::from_le_bytes(payload.get(8..12)?.try_into().ok()?);
                let stored = i32::from_le_bytes(payload.get(12..16)?.try_into().ok()?);
                let zone = std::str::from_utf8(payload.get(16..)?).ok()?;
                // THE ZONE IS THE TRUTH, here as where the value is read
                // (ledgers L-2271, L-2254): its offset at this instant and
                // its spelling are the zone table's, where the table knows
                // it; the offset and the spelling stored beside it otherwise.
                let (offset, spelled) = match ZONE_TABLE.get() {
                    Some((table, _)) => table(zone, seconds),
                    None => (None, None),
                };
                Some(IndexKey::datetime(seconds, nanos, offset.unwrap_or(stored), Some(spelled.unwrap_or(zone))))
            }
            // [epoch i64][nanos u32]
            t if t == Tag::LOCAL_DATETIME => {
                Some(IndexKey::LocalDateTime(i64_at(1)?, u32_at(9)?))
            }
            _ => UNORDERED_DIGEST.get().and_then(|digest| digest(tagged)).map(IndexKey::Unordered),
        }
    }

    /// The smallest key strictly above this one — the exclusive upper end of
    /// an equality range `[k, successor(k))`. At a class's maximum it is the
    /// next class's minimum; the maximum of the last class has no successor
    /// and answers itself (an empty range there is the only possible loss,
    /// and no temporal the engine can produce reaches it).
    pub fn successor(&self) -> IndexKey {
        match self {
            IndexKey::Int(i) if *i < i64::MAX => IndexKey::Int(i + 1),
            // the smallest float in total_cmp order sorts above every Int
            IndexKey::Int(_) => IndexKey::Float(f64::from_bits(u64::MAX)),
            IndexKey::Float(f) => {
                let bits = f.to_bits();
                // total_cmp order: negative floats run from bits u64::MAX down
                // to 0x8000…, positives from 0 up; step to the next in that
                // order, and past +NaN's maximum to the empty string.
                if bits == 0x7FFF_FFFF_FFFF_FFFF {
                    IndexKey::Str(Vec::new())
                } else if bits == 0x8000_0000_0000_0000 {
                    IndexKey::Float(f64::from_bits(0))
                } else if bits & 0x8000_0000_0000_0000 != 0 {
                    IndexKey::Float(f64::from_bits(bits - 1))
                } else {
                    IndexKey::Float(f64::from_bits(bits + 1))
                }
            }
            IndexKey::Str(b) => {
                let mut nb = b.clone();
                nb.push(0);
                IndexKey::Str(nb)
            }
            IndexKey::Date(d) if *d < i64::MAX => IndexKey::Date(d + 1),
            IndexKey::Date(_) => IndexKey::Time(i64::MIN, i32::MIN),
            IndexKey::Time(t, o) if *o < i32::MAX => IndexKey::Time(*t, o + 1),
            IndexKey::Time(t, _) if *t < i64::MAX => IndexKey::Time(t + 1, i32::MIN),
            IndexKey::Time(..) => IndexKey::LocalTime(i64::MIN),
            IndexKey::LocalTime(t) if *t < i64::MAX => IndexKey::LocalTime(t + 1),
            // The least datetime: the least instant under the least offset.
            IndexKey::LocalTime(_) => IndexKey::datetime(i64::MIN, 0, i32::MIN, None),
            // Above a datetime at one instant and one offset with no zone:
            // the same under the empty zone id, which no zone has and every
            // zone's id is above. Above one in a zone: the same under the
            // least id above its own (ledger L-2254). The class has no
            // greatest key, so none steps into the next.
            IndexKey::DateTime(s, n) => IndexKey::datetime(*s, *n, 0, Some("")),
            IndexKey::ZonedDateTime(k) => match &k.zone {
                None => IndexKey::datetime(k.seconds, k.nanos, k.offset, Some("")),
                Some(zone) => {
                    let mut next = String::from(&**zone);
                    next.push('\0');
                    IndexKey::datetime(k.seconds, k.nanos, k.offset, Some(&next))
                }
            },
            IndexKey::LocalDateTime(s, n) if *n < u32::MAX => IndexKey::LocalDateTime(*s, n + 1),
            IndexKey::LocalDateTime(s, _) if *s < i64::MAX => IndexKey::LocalDateTime(s + 1, 0),
            IndexKey::LocalDateTime(..) => IndexKey::Unordered([0; 16]),
            IndexKey::Unordered(d) => match u128::from_be_bytes(*d).checked_add(1) {
                Some(next) => IndexKey::Unordered(next.to_be_bytes()),
                None => self.clone(),
            },
        }
    }
}

/// One index entry: the typed key and the entity body it points at.
type Entry = (IndexKey, Body);

/// The entries of an index over one property that one reading of some records
/// gave, in the order they were read, and how many of its values have no key.
#[derive(Debug)]
pub struct RangeRun {
    entries: Vec<Entry>,
    unindexable: u64,
}

impl RangeRun {
    /// A run for each of `props`, from ONE reading of the records of `ids` in
    /// `group` as they stood at `ts`, each run reserved for as many. `keep` is
    /// given what a record has under `by`, and says whether it is taken; one it
    /// turns away is not counted. `goes_on` is asked before each record, and ends
    /// the reading.
    ///
    /// Read in runs that share a block's reading, for these properties alone, and
    /// past the block cache where it is full ([`Store::get_many_projected_once_at_with`]):
    /// a record is read once however many the indexes, a long value nobody asked
    /// for is not opened where the store can pass it over, and no block a
    /// statement uses makes room for a build. Best ascending.
    #[allow(clippy::too_many_arguments)]
    pub fn read(
        store: &Store,
        group: &KeyPrefix,
        props: &[PropertyId],
        ts: u64,
        ids: &[u64],
        by: PropertyId,
        keep: &mut dyn FnMut(Option<&[u8]>) -> bool,
        goes_on: &mut dyn FnMut() -> bool,
    ) -> Vec<RangeRun> {
        let mut runs = RangeRun::for_each_of(props, ids.len());
        let mut asked: Vec<u32> = props.iter().chain([&by]).map(|p| p.0).collect();
        asked.sort_unstable();
        asked.dedup();
        let bodies = ids.iter().map_while(|id| goes_on().then(|| id.to_be_bytes()));
        store.get_many_projected_once_at_with(group, bodies, &asked, ts, |place, record| {
            if !keep(record.property(by).as_deref()) {
                return;
            }
            RangeRun::take(&mut runs, props, ids[place], record);
        });
        runs
    }

    fn for_each_of(props: &[PropertyId], rows: usize) -> Vec<RangeRun> {
        props.iter().map(|_| RangeRun { entries: Vec::with_capacity(rows), unindexable: 0 }).collect()
    }

    /// Take what `record`, `id`'s, has under each of `props` into its run. Whose
    /// it is, the place the store gives with it says, and never which was asked
    /// for last.
    fn take(runs: &mut [RangeRun], props: &[PropertyId], id: u64, record: crate::Gathered<'_>) {
        for (run, prop) in runs.iter_mut().zip(props) {
            let Some(tagged) = record.property(*prop) else {
                continue;
            };
            match IndexKey::from_tagged(&tagged) {
                Some(key) => run.entries.push((key, Body::new(&id.to_be_bytes()))),
                None => {
                    run.unindexable += 1;
                    sometimes!("index.row not orderable by this index", true);
                }
            }
        }
    }
}

/// The most bytes a [`Body`] holds inline.
const BODY_INLINE: usize = 22;

/// An entry's body, the entity's key within its group: held INLINE up to
/// [`BODY_INLINE`] bytes, else on the heap (ledger L-2392).
///
/// It was a `Vec<u8>`, a heap allocation of its own for every entry of every
/// range index, made during a build among the scan's and the sort's
/// temporaries. A node's or a relationship's body is its id's eight bytes, so
/// it fits inline, and an entry is still 24 bytes plus its key's, as with the
/// vector's header. It is one source of the small long-lived allocations the
/// working-set design (ledger L-2390 to L-2393) removes, whose effect on
/// A loaded server's unattributed memory the live reading judges.
///
/// Ordered, compared and hashed as its bytes, exactly as the `Vec<u8>` was,
/// so an index sorts and searches as before; and written and read the same
/// way, so the on-disk form does not change.
#[derive(Clone)]
pub(crate) enum Body {
    /// `len` bytes at the front of `bytes`.
    Inline { len: u8, bytes: [u8; BODY_INLINE] },
    /// A body longer than [`BODY_INLINE`].
    Heap(Box<[u8]>),
}

// A body is no larger than the vector it replaced, so an entry is no larger.
const _: () = assert!(std::mem::size_of::<Body>() == std::mem::size_of::<Vec<u8>>());

impl Body {
    /// `body`, inline when it fits.
    pub(crate) fn new(body: &[u8]) -> Body {
        if body.len() <= BODY_INLINE {
            let mut bytes = [0u8; BODY_INLINE];
            bytes[..body.len()].copy_from_slice(body);
            // At most `BODY_INLINE`, which fits a u8.
            Body::Inline { len: u8::try_from(body.len()).unwrap_or(u8::MAX), bytes }
        } else {
            Body::Heap(body.into())
        }
    }

    /// Its bytes.
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Body::Inline { len, bytes } => &bytes[..usize::from(*len)],
            Body::Heap(b) => b,
        }
    }

    /// What it holds on the heap, rounded up to the eight bytes an allocation
    /// takes at least: nothing when inline.
    fn heap_bytes(&self) -> usize {
        match self {
            Body::Inline { .. } => 0,
            Body::Heap(b) => b.len().div_ceil(8) * 8,
        }
    }
}

impl From<Vec<u8>> for Body {
    fn from(body: Vec<u8>) -> Body {
        if body.len() <= BODY_INLINE { Body::new(&body) } else { Body::Heap(body.into_boxed_slice()) }
    }
}

impl std::ops::Deref for Body {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl PartialEq for Body {
    fn eq(&self, other: &Body) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Body {}

impl PartialOrd for Body {
    fn partial_cmp(&self, other: &Body) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Body {
    fn cmp(&self, other: &Body) -> std::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl std::hash::Hash for Body {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl IndexKey {
    /// The bytes this key holds on the heap: a string's, rounded up to the
    /// eight bytes an allocation takes at least; a zoned datetime's fields
    /// and its zone's id; none for any other kind, which the key holds
    /// inline.
    pub fn heap_bytes(&self) -> usize {
        match self {
            IndexKey::Str(s) => s.len().div_ceil(8) * 8,
            IndexKey::ZonedDateTime(k) => {
                std::mem::size_of::<ZonedKey>() + k.zone.as_ref().map_or(0, |z| z.len().div_ceil(8) * 8)
            }
            _ => 0,
        }
    }
}

/// The bytes an entry holds on the heap: a string key's, and a body's longer
/// than [`BODY_INLINE`], each rounded up to the eight bytes an allocation
/// takes at least.
fn entry_heap_bytes((key, body): &Entry) -> usize {
    key.heap_bytes() + body.heap_bytes()
}

/// Entries per chunk a range index's base is cut into. A fold rebuilds only
/// the chunks its overlay touches and shares every other chunk with the
/// snapshot it folded, so a fold costs the overlay plus a few chunks rather
/// than the whole base.
pub const CHUNK_ENTRIES: usize = 4_096;

/// Record bytes a partition-wide build reads between two looks at its stops
/// and its room ([`RangeIndex::build_sized_until`]), beside every 1,024
/// records: a quarter of a span walk's window of 64 blocks of 16 KiB. A look
/// every 1,024 records alone came a window late or more on large records —
/// a window holds about 580 of a loaded server's 1.75 KB node records, and 260 of
/// 4 KB ones — so a stopped statement's build read on past the window it was
/// stopped in (ledger L-2097).
pub const BUILD_LOOK_BYTES: usize = 256 * 1024;

/// One body's change since a range index's `as_of`, by KEY: what lets a fold
/// find the chunk a withdrawn entry lives in instead of scanning the base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyedChange {
    /// The key the index holds for the body at its `as_of` (in its base, or
    /// in its pending additions), or `None` when it holds no entry for it: a
    /// new row, or one that entered the index's scope since.
    pub old: Option<IndexKey>,
    /// The key it should hold now, or `None` when it should hold none.
    pub new: Option<IndexKey>,
}

/// The immutable BASE of a range index: its sorted `(key, body)` entries, cut
/// into chunks of about [`CHUNK_ENTRIES`], each behind its own `Arc`.
///
/// One sorted run behind one `Arc` (the shape before 2026-10-06) shared the
/// base across catch-ups, but a FOLD had to copy all of it: the 29M-entry SF10
/// `Message.id` index took 1.7 to 3.0 s to fold however few entries were new,
/// and readers waiting on that fold were the write-heavy tail. Cut into
/// chunks, a fold rebuilds the chunks its overlay falls in and shares the
/// rest, so its cost follows the writes, not the size of the data.
#[derive(Debug, Clone)]
struct Base {
    chunks: Arc<Vec<Arc<Vec<Entry>>>>,
    /// `starts[i]` is the position of `chunks[i]`'s first entry in the whole
    /// run; one more element than chunks, the last being the run's length.
    /// Positions and lengths stay O(log chunks).
    starts: Arc<Vec<usize>>,
}

impl Base {
    /// A base over `entries`, already sorted, cut into chunks of `target`.
    fn from_sorted(entries: Vec<Entry>, target: usize) -> Base {
        let target = target.max(1);
        if entries.len() <= target {
            return Base::from_chunks(vec![Arc::new(entries)]);
        }
        let mut chunks = Vec::with_capacity(entries.len().div_ceil(target));
        let mut rest = entries.into_iter();
        loop {
            let chunk: Vec<Entry> = rest.by_ref().take(target).collect();
            if chunk.is_empty() {
                break;
            }
            chunks.push(Arc::new(chunk));
        }
        Base::from_chunks(chunks)
    }

    /// A base over these chunks, in order; empty ones are dropped.
    fn from_chunks(chunks: Vec<Arc<Vec<Entry>>>) -> Base {
        let chunks: Vec<Arc<Vec<Entry>>> = chunks.into_iter().filter(|c| !c.is_empty()).collect();
        let mut starts = Vec::with_capacity(chunks.len() + 1);
        let mut at = 0usize;
        for c in &chunks {
            starts.push(at);
            at += c.len();
        }
        starts.push(at);
        Base {
            chunks: Arc::new(chunks),
            starts: Arc::new(starts),
        }
    }

    fn len(&self) -> usize {
        *self.starts.last().expect("starts holds the length")
    }

    /// The first position whose entry does not satisfy `pred`, which must
    /// hold for a prefix of the run and fail for the rest.
    fn partition_point(&self, pred: impl Fn(&Entry) -> bool) -> usize {
        let c = self
            .chunks
            .partition_point(|chunk| pred(chunk.last().expect("no empty chunks")));
        if c == self.chunks.len() {
            return self.len();
        }
        self.starts[c] + self.chunks[c].partition_point(|e| pred(e))
    }

    /// The chunk holding position `i` (`i < len`).
    fn chunk_of(&self, i: usize) -> usize {
        self.starts.partition_point(|&s| s <= i) - 1
    }

    fn get(&self, i: usize) -> Option<&Entry> {
        if i >= self.len() {
            return None;
        }
        let c = self.chunk_of(i);
        self.chunks[c].get(i - self.starts[c])
    }

    /// The entries at positions `[from, to)`, in order, either way round.
    fn iter_range(&self, from: usize, to: usize) -> impl DoubleEndedIterator<Item = &Entry> + '_ {
        let to = to.min(self.len());
        let (first, end) = if from < to {
            (self.chunk_of(from), self.chunk_of(to - 1) + 1)
        } else {
            (0, 0)
        };
        (first..end).flat_map(move |c| {
            let lo = from.saturating_sub(self.starts[c]);
            let hi = (to - self.starts[c]).min(self.chunks[c].len());
            self.chunks[c][lo..hi].iter()
        })
    }

    fn iter(&self) -> impl DoubleEndedIterator<Item = &Entry> + '_ {
        self.chunks.iter().flat_map(|c| c.iter())
    }

    /// Whether the run holds exactly this pair.
    fn contains(&self, key: &IndexKey, body: &[u8]) -> bool {
        let at = self.partition_point(|(k, b)| (k, b.as_slice()) < (key, body));
        self.get(at).is_some_and(|(k, b)| k == key && b.as_slice() == body)
    }

    fn same(&self, other: &Base) -> bool {
        Arc::ptr_eq(&self.chunks, &other.chunks)
    }
}

/// Whether `v`, sorted on the `(key, body)` tuple, holds this pair.
fn sorted_holds(v: &[Entry], key: &IndexKey, body: &[u8]) -> bool {
    v.binary_search_by(|(k, b)| k.cmp(key).then_with(|| b.as_slice().cmp(body)))
        .is_ok()
}

/// Two runs sorted on the `(key, body)` tuple, merged in that order — the
/// order `build` leaves the base in, so the merge reproduces a rebuild's.
fn merge_ascending<'a>(
    base: impl Iterator<Item = &'a Entry>,
    add: impl Iterator<Item = &'a Entry>,
) -> impl Iterator<Item = (&'a IndexKey, &'a [u8])> {
    let mut base = base.peekable();
    let mut add = add.peekable();
    std::iter::from_fn(move || {
        let take_add = match (base.peek(), add.peek()) {
            (Some(b), Some(a)) => a < b,
            (None, Some(_)) => true,
            _ => false,
        };
        let e = if take_add { add.next()? } else { base.next()? };
        Some((&e.0, e.1.as_slice()))
    })
}

/// Two runs sorted DESCENDING on the tuple, merged descending.
fn merge_descending<'a>(
    base: impl Iterator<Item = &'a Entry>,
    add: impl Iterator<Item = &'a Entry>,
) -> impl Iterator<Item = (&'a IndexKey, &'a [u8])> {
    let mut base = base.peekable();
    let mut add = add.peekable();
    std::iter::from_fn(move || {
        let take_add = match (base.peek(), add.peek()) {
            (Some(b), Some(a)) => a > b,
            (None, Some(_)) => true,
            _ => false,
        };
        let e = if take_add { add.next()? } else { base.next()? };
        Some((&e.0, e.1.as_slice()))
    })
}

/// The derived range index.
#[derive(Debug, Clone)]
pub struct RangeIndex {
    def: IndexDef,
    /// Sorted `(key, entity body)` pairs — the immutable BASE, in chunks
    /// ([`Base`]). The value payload lives HERE, in the derived segment —
    /// FC-11's "never migrates into the key" is structural, because there is
    /// no key for it to migrate into.
    ///
    /// Shared, not copied, when the index is carried forward over a write.
    /// That is the difference between a write costing O(rows-in-the-index)
    /// and O(rows-that-changed): copying a 100k entry base per write measured
    /// 3.5x more per write against a 4x larger corpus — linear, and the reason
    /// a first version of incremental maintenance still could not hold up a
    /// mixed workload.
    base: Base,
    /// Sorted `(key, body)` pairs added since the base was last folded. Small
    /// by construction — [`RangeIndex::FOLD_AT`] bounds it.
    added: Vec<Entry>,
    /// Bodies whose BASE entry no longer applies, by BODY only: deleted, or
    /// moved to a new key (in which case the new pair is in `added`). What
    /// [`RangeIndex::with_changes`] records, not knowing a row's old key.
    /// Every read subtracts this from the base, and a fold with any of these
    /// pending must read the whole base to find them.
    ///
    /// Behind an `Arc` for the same reason the base is, and it took a second
    /// workload to notice: `with_changes` used to CLONE this set on every
    /// catch-up. Bounded by `FOLD_AT` that is up to 4,096 `Vec<u8>` clones per
    /// call, so the per-write cost sawtoothed from ~0 up to 4,096 and back —
    /// a cost that GROWS with ops executed, which is exactly the decay shape
    /// the multi-key seek was added to remove. Under a create/delete churn the
    /// index is probed every operation, so that path went from once-a-level to
    /// once-an-op and the sawtooth became the profile.
    removed: Arc<BTreeSet<Vec<u8>>>,
    /// Body removals not yet merged into `removed`, kept SORTED and small.
    ///
    /// A catch-up appends here and clones only this (<= `RECENT_CAP`), paying
    /// the O(|removed|) merge once per `RECENT_CAP` changes instead of once per
    /// change. Reads test both, so the answer is unchanged.
    removed_recent: Vec<Vec<u8>>,
    /// Base entries withdrawn by KEY, sorted on `(key, body)`: what
    /// [`RangeIndex::with_keyed_changes`] records. A fold finds each one's
    /// chunk by its key, so with only these pending it touches only the
    /// chunks the overlay falls in. Shared and split like `removed`.
    removed_keyed: Arc<Vec<Entry>>,
    /// Keyed removals not yet merged into `removed_keyed`, sorted and small.
    removed_keyed_recent: Vec<Entry>,
    /// Entries per chunk this index's folds cut the base back to.
    chunk_target: usize,
    /// The snapshot this index describes.
    as_of: u64,
    /// Rows whose indexed property carried a tag the index cannot order.
    /// Counted, never silently skipped: an index that quietly ignores a type
    /// reports "no matches" in the same words as one that indexed it.
    ///
    /// NEVER TOO LOW, and no more is promised: 0 says that every value given is
    /// in the index, which [`RangeIndex::holds_only_strings`] rests on. A build
    /// counts what it meets; a catch-up says when a row has come to hold one
    /// ([`RangeIndex::having_met`]), and takes none away for a row that lost it.
    unindexable: u64,
}

/// A fold of one snapshot of a [`RangeIndex`], taken in bounded steps.
///
/// A fold collapses the overlay into a new base. It rebuilds each chunk the
/// overlay falls in and shares every other chunk of the source, so with only
/// keyed removals pending it costs the overlay plus the chunks it touches;
/// with body-only removals pending (which name no key) it must read every
/// chunk to find them, as every fold once did. Taken inside a catch-up, the
/// cost lands on whichever READER found the index stale; held as state
/// between calls, a maintenance pass can take it a slice at a time.
///
/// The source is immutable (behind an `Arc`), so the result is exactly the
/// [`RangeIndex::folded`] of the source however the steps are cut, at the
/// source's own stamp. Bringing it up to date afterwards is a catch-up like
/// any other.
#[derive(Debug)]
pub struct FoldJob {
    source: Arc<RangeIndex>,
    /// The source's keyed removals, both halves merged, sorted.
    removed_keyed: Vec<Entry>,
    /// The new base's chunks so far.
    out: Vec<Arc<Vec<Entry>>>,
    /// The next source chunk.
    chunk_at: usize,
    /// The next overlay addition to merge.
    add_at: usize,
    /// The next keyed removal to match.
    rem_at: usize,
    /// A chunk being rebuilt: its new entries so far, and the next entry of
    /// the source chunk to read.
    open: Option<(Vec<Entry>, usize)>,
    /// Units of work done: entries read or merged, plus one per chunk shared.
    work: usize,
    done: bool,
}

impl FoldJob {
    /// A fold of `source`, nothing merged yet.
    pub fn new(source: Arc<RangeIndex>) -> FoldJob {
        let mut removed_keyed: Vec<Entry> = source
            .removed_keyed
            .iter()
            .chain(source.removed_keyed_recent.iter())
            .cloned()
            .collect();
        removed_keyed.sort();
        removed_keyed.dedup();
        FoldJob {
            source,
            removed_keyed,
            out: Vec::new(),
            chunk_at: 0,
            add_at: 0,
            rem_at: 0,
            open: None,
            work: 0,
            done: false,
        }
    }

    /// The snapshot being folded.
    pub fn source(&self) -> &Arc<RangeIndex> {
        &self.source
    }

    /// Whether every entry of the source has been merged.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Units of work this fold has done: base entries read or merged and
    /// overlay entries taken, plus one per chunk shared untouched. A fold
    /// whose overlay falls in one chunk does about that chunk's worth.
    pub fn work(&self) -> usize {
        self.work
    }

    /// Cut a rebuilt chunk back to the source's chunk size and append it.
    fn emit(&mut self, entries: Vec<Entry>) {
        let target = self.source.chunk_target.max(1);
        if entries.is_empty() {
            return;
        }
        if entries.len() <= target * 2 {
            self.out.push(Arc::new(entries));
            return;
        }
        let pieces = entries.len().div_ceil(target);
        let size = entries.len().div_ceil(pieces);
        let mut rest = entries.into_iter();
        loop {
            let piece: Vec<Entry> = rest.by_ref().take(size).collect();
            if piece.is_empty() {
                break;
            }
            self.out.push(Arc::new(piece));
        }
    }

    /// Merge at most `rows` more units of the source (see [`FoldJob::work`]).
    /// `true` once the merge is complete.
    pub fn step(&mut self, rows: usize) -> bool {
        let src = Arc::clone(&self.source);
        let chunks = Arc::clone(&src.base.chunks);
        let legacy = !src.removed_is_empty();
        let mut left = rows.max(1);
        while left > 0 && !self.done {
            if chunks.is_empty() {
                // An empty base: the additions are the whole new base.
                let added: Vec<Entry> = src.added[self.add_at..].to_vec();
                self.work += added.len();
                self.add_at = src.added.len();
                self.emit(added);
                self.done = true;
                break;
            }
            let c = self.chunk_at;
            if c >= chunks.len() {
                self.done = true;
                break;
            }
            // Chunk `c` takes everything below the next chunk's first entry;
            // the last chunk takes everything that is left.
            let hi = chunks.get(c + 1).map(|next| &next[0]);
            let below = |e: &Entry| hi.is_none_or(|h| e < h);
            let (mut buf, mut pos) = match self.open.take() {
                Some(open) => open,
                None => {
                    let touched = legacy
                        || src.added.get(self.add_at).is_some_and(below)
                        || self.removed_keyed.get(self.rem_at).is_some_and(below);
                    if !touched {
                        self.out.push(Arc::clone(&chunks[c]));
                        self.chunk_at += 1;
                        self.work += 1;
                        left -= 1;
                        continue;
                    }
                    (Vec::with_capacity(chunks[c].len() + 16), 0)
                }
            };
            let chunk = &chunks[c];
            let mut closed = false;
            while left > 0 {
                let base = chunk.get(pos);
                let add = src.added.get(self.add_at).filter(|a| below(a));
                match (base, add) {
                    (None, None) => {
                        closed = true;
                        break;
                    }
                    (Some(b), Some(a)) if a < b => {
                        buf.push(a.clone());
                        self.add_at += 1;
                    }
                    (Some(b), _) => {
                        // A keyed removal names its entry exactly; both runs
                        // are sorted on the tuple, so its cursor only moves on.
                        while self.removed_keyed.get(self.rem_at).is_some_and(|r| r < b) {
                            self.rem_at += 1;
                        }
                        let keyed = self.removed_keyed.get(self.rem_at) == Some(b);
                        if keyed {
                            self.rem_at += 1;
                        }
                        let withdrawn = keyed || (legacy && src.body_removed(&b.1));
                        if !withdrawn {
                            buf.push(b.clone());
                        }
                        pos += 1;
                    }
                    (None, Some(a)) => {
                        buf.push(a.clone());
                        self.add_at += 1;
                    }
                }
                self.work += 1;
                left -= 1;
            }
            if closed {
                // Removals that fell in this chunk and matched nothing are
                // spent with it.
                while self.removed_keyed.get(self.rem_at).is_some_and(below) {
                    self.rem_at += 1;
                }
                self.emit(buf);
                self.chunk_at += 1;
            } else {
                self.open = Some((buf, pos));
            }
        }
        self.done
    }

    /// The folded index, at the source's stamp, with nothing pending.
    /// Completes the merge first if the steps have not.
    pub fn finish(mut self) -> RangeIndex {
        if !self.is_done() {
            self.step(usize::MAX);
        }
        counted!("index.overlay folds");
        crate::INDEX_FOLDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let chunks = std::mem::take(&mut self.out);
        RangeIndex::over(
            self.source.def.clone(),
            Base::from_chunks(chunks),
            self.source.as_of,
            self.source.unindexable,
            self.source.chunk_target,
        )
    }
}

/// A range answer, carrying its vintage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeAnswer {
    /// Entity bodies whose indexed value falls in the range, in key order.
    pub bodies: Vec<Vec<u8>>,
    /// The snapshot the answer describes. An answer without its vintage gets
    /// read as current.
    pub as_of: u64,
    /// Rows the index could not order at build time. Non-zero means the
    /// answer is a FLOOR over typed rows, not a census of the group.
    pub unindexable: u64,
}

/// What an index says it left out ([`RangeIndex::unindexable`]) where that is
/// not known: it was read from a file of a version that did not count all it
/// met. More than any count, whatever is added to it, and written as it is.
pub const LEFT_OUT_NOT_KNOWN: u64 = u64::MAX;

impl RangeIndex {
    /// Whether the count of the values this index left out is one: it was built
    /// from the records since such values are counted ([`LEFT_OUT_NOT_KNOWN`]).
    pub fn left_out_is_known(&self) -> bool {
        self.unindexable != LEFT_OUT_NOT_KNOWN
    }

    /// An index over `base` with nothing pending.
    fn over(def: IndexDef, base: Base, as_of: u64, unindexable: u64, chunk_target: usize) -> RangeIndex {
        RangeIndex {
            def,
            base,
            added: Vec::new(),
            removed: Arc::new(BTreeSet::new()),
            removed_recent: Vec::new(),
            removed_keyed: Arc::new(Vec::new()),
            removed_keyed_recent: Vec::new(),
            chunk_target,
            as_of,
            unindexable,
        }
    }

    /// This index with its base re-cut into chunks of `target` entries, and
    /// its folds cutting to that size: what lets a test exercise many chunks
    /// over a few hundred rows. The overlay is kept as it is.
    #[doc(hidden)]
    pub fn with_chunk_target(&self, target: usize) -> RangeIndex {
        let target = target.max(1);
        let entries: Vec<Entry> = self.base.iter().cloned().collect();
        RangeIndex {
            base: Base::from_sorted(entries, target),
            chunk_target: target,
            ..self.clone()
        }
    }

    /// The chunks the base is cut into.
    #[doc(hidden)]
    pub fn chunk_count(&self) -> usize {
        self.base.chunks.len()
    }

    /// How many of this base's chunks are the very chunks (the same
    /// allocation) of `other`'s: what a fold that touched only part of the
    /// base left shared.
    #[doc(hidden)]
    pub fn chunks_shared_with(&self, other: &RangeIndex) -> usize {
        self.base
            .chunks
            .iter()
            .filter(|c| other.base.chunks.iter().any(|o| Arc::ptr_eq(c, o)))
            .count()
    }

    /// Build the index from the group at snapshot `ts`.
    ///
    /// Reads through `scan_at`, so the index sees exactly what a snapshot
    /// reader sees: committed values only, tombstones excluded, nothing newer
    /// than `ts`. Rebuilding at the same ts over the same store yields an
    /// identical index — the property that makes "drop and rebuild" a repair
    /// rather than a gamble, pinned by a determinism test.
    pub fn build(store: &Store, group: &KeyPrefix, def: IndexDef, ts: u64) -> RangeIndex {
        Self::build_sized(store, group, def, ts, 0)
    }

    /// [`RangeIndex::build`] over a partition of at most `rows` rows, its
    /// run reserved for that many at once.
    ///
    /// What a build holds at its peak is what the memory ceiling's budget is
    /// asked for before it starts (`engram_graph`'s build budget), and a run
    /// grown by doubling held up to three times its entries at a
    /// reallocation, past what a budget of twice the index reserved — as
    /// [`RangeIndex::build_over_where_sized`] reserves a label's. A partition
    /// whose rows mostly lack the property reserves more than it fills, for
    /// as long as the build runs.
    pub fn build_sized(store: &Store, group: &KeyPrefix, def: IndexDef, ts: u64, rows: usize) -> RangeIndex {
        let mut go_on = |_: usize, _: usize| true;
        let empty = def.clone();
        match Self::build_sized_until(store, group, def, ts, rows, &mut go_on) {
            Some(idx) => idx,
            // `go_on` never stops it.
            None => RangeIndex::over(empty, Base::from_sorted(Vec::new(), CHUNK_ENTRIES), ts, 0, CHUNK_ENTRIES),
        }
    }

    /// [`RangeIndex::build_sized`], asking `go_on`, with the entries taken so
    /// far and the bytes their keys hold on the heap
    /// ([`IndexKey::heap_bytes`]), every 1,024 records it reads and every
    /// [`BUILD_LOOK_BYTES`] of
    /// record bytes, whichever comes first: `false` stops the build there,
    /// and it answers `None`, nothing of it to publish. What a partition-wide
    /// build reserves its room by, a step at a time, and what stops a build
    /// once its server is short of memory (ledger L-2055) or its statement is
    /// stopped.
    pub fn build_sized_until(
        store: &Store,
        group: &KeyPrefix,
        def: IndexDef,
        ts: u64,
        rows: usize,
        go_on: &mut dyn FnMut(usize, usize) -> bool,
    ) -> Option<RangeIndex> {
        let mut entries = Vec::with_capacity(rows);
        let mut key_heap = 0usize;
        let mut unindexable = 0u64;
        let mut read = 0usize;
        let mut since_look = 0usize;
        let mut stopped = false;
        // STREAMED, not materialised: `scan_at` resolves the whole partition
        // into an owned map before the first row is examined — on the paged
        // production mirror that is every node record (gigabytes) per build,
        // and a first-use build of a partition-wide index for an undeclared
        // key put a 40Gi pod at 25 GiB under shadow reads. The k-way merge
        // hands each row over once, in key order, and keeps nothing.
        store.for_each_span(group, &[], ts, &mut |body, record_bytes| {
            read += 1;
            since_look += record_bytes.len();
            if read.is_multiple_of(1024) || since_look >= BUILD_LOOK_BYTES {
                since_look = 0;
                if !go_on(entries.len(), key_heap) {
                    stopped = true;
                    return false;
                }
            }
            if let Some(tagged) = get_property(record_bytes, def.property()) {
                match IndexKey::from_tagged(&tagged) {
                    Some(key) => {
                        key_heap += key.heap_bytes();
                        entries.push((key, Body::new(body)));
                    }
                    None => {
                        unindexable += 1;
                        sometimes!("index.row not orderable by this index", true);
                    }
                }
            }
            true
        });
        if stopped {
            counted!("index.builds stopped part way");
            return None;
        }
        // In place, without a stable sort's buffer of half the run: two
        // entries that compare equal are the same bytes, so the order is
        // the one a stable sort leaves.
        entries.sort_unstable();
        counted!("index.builds");
        crate::INDEX_BUILDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(RangeIndex::over(def, Base::from_sorted(entries, CHUNK_ENTRIES), ts, unindexable, CHUNK_ENTRIES))
    }

    /// Build the index over ONLY the given entity bodies — a LABEL-SCOPED
    /// index, where `build` above indexes the whole partition.
    ///
    /// `CREATE INDEX ... FOR (n:Churn) ON (n.id)` names a LABEL, and Cypher
    /// means it: the index covers that label's nodes. `build` ignores the label
    /// and indexes every node in the partition carrying the property, so on a
    /// corpus where `id` is a shared property — official SF1 has 3.18M nodes
    /// with one — an index the operator scoped to a few hundred nodes cost
    /// millions of entries to build, to fold, and to hold.
    ///
    /// `bodies` must be the label's members, ascending. Rows without the
    /// property are simply absent, exactly as in `build`.
    pub fn build_over(
        store: &Store,
        group: &KeyPrefix,
        def: IndexDef,
        ts: u64,
        bodies: impl IntoIterator<Item = Vec<u8>>,
    ) -> RangeIndex {
        Self::build_over_where(store, group, def, ts, bodies, &mut |_| true)
    }

    /// [`RangeIndex::build_over`], indexing a body only when `keep` admits its
    /// record as read at `ts`.
    ///
    /// The bodies a label-scoped build is handed come from a membership
    /// snapshot, which is not exactly the label at `ts`, and a body that was
    /// not a member at `ts` would be indexed. A catch-up that withdraws by
    /// body forgives that; one that withdraws by key cannot, because the
    /// body's later changes say the index holds nothing for it while it
    /// holds an entry, and a rejoin then leaves two keys for one body. A
    /// predicate on the record (its label set) makes the build exact at its
    /// own stamp. A row `keep` turns away is not counted unindexable.
    pub fn build_over_where(
        store: &Store,
        group: &KeyPrefix,
        def: IndexDef,
        ts: u64,
        bodies: impl IntoIterator<Item = Vec<u8>>,
        keep: &mut dyn FnMut(&[u8]) -> bool,
    ) -> RangeIndex {
        Self::build_over_where_sized(store, group, def, ts, bodies, 0, keep)
    }

    /// [`RangeIndex::build_over_where`] over at most `rows` bodies, its run
    /// reserved for that many at once.
    ///
    /// What a build holds at its peak is what the memory ceiling's budget
    /// is asked for before it starts (`engram_graph`'s build budget): a run
    /// grown by doubling holds up to twice its entries, and three times them
    /// for the copy each doubling makes, where one reserved for its rows
    /// holds them once. `bodies` is read as it is walked, so a caller hands
    /// over an iterator rather than a list of every body.
    #[allow(clippy::too_many_arguments)]
    pub fn build_over_where_sized(
        store: &Store,
        group: &KeyPrefix,
        def: IndexDef,
        ts: u64,
        bodies: impl IntoIterator<Item = Vec<u8>>,
        rows: usize,
        keep: &mut dyn FnMut(&[u8]) -> bool,
    ) -> RangeIndex {
        let mut entries = Vec::with_capacity(rows);
        let mut unindexable = 0u64;
        for body in bodies {
            let Some(record_bytes) = store.get_at(group, &body, ts) else {
                continue; // not visible at this snapshot
            };
            if !keep(&record_bytes) {
                continue;
            }
            let Some(tagged) = get_property(&record_bytes, def.property()) else {
                continue;
            };
            match IndexKey::from_tagged(&tagged) {
                Some(key) => entries.push((key, Body::from(body))),
                None => {
                    unindexable += 1;
                    sometimes!("index.row not orderable by this index", true);
                }
            }
        }
        // In place, as `build` sorts.
        entries.sort_unstable();
        counted!("index.builds");
        crate::INDEX_BUILDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        counted!("index.label-scoped builds");
        RangeIndex::over(def, Base::from_sorted(entries, CHUNK_ENTRIES), ts, unindexable, CHUNK_ENTRIES)
    }

    /// The index over `def`'s property at vintage `ts` whose entries are those of
    /// `runs`, in whatever order they were read: what a build of the same bodies
    /// gives, entry for entry. Of several, each is let go of as it is taken over,
    /// so that the entries are held twice and no more.
    pub fn of_runs(def: IndexDef, ts: u64, runs: Vec<RangeRun>) -> RangeIndex {
        let unindexable = runs.iter().map(|r| r.unindexable).fold(0, u64::saturating_add);
        let all: usize = runs.iter().map(|r| r.entries.len()).sum();
        let mut runs = runs.into_iter();
        let mut entries = runs.next().map(|r| r.entries).unwrap_or_default();
        entries.reserve_exact(all - entries.len());
        for run in runs {
            entries.extend(run.entries);
        }
        // In place, as `build` sorts.
        entries.sort_unstable();
        counted!("index.builds");
        crate::INDEX_BUILDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        counted!("index.label-scoped builds");
        RangeIndex::over(def, Base::from_sorted(entries, CHUNK_ENTRIES), ts, unindexable, CHUNK_ENTRIES)
    }

    /// An index assembled from `entries` the caller has ALREADY derived —
    /// `(key, body)` pairs, sorted here — at vintage `ts`, with the
    /// `unindexable` floor the caller carries over. No store read: a
    /// COMPOSITE index is built this way, its tuple keys joined from its
    /// component single-key indexes' live entries, so it holds exactly the
    /// rows those indexes hold and nothing they do not.
    pub fn from_entries(
        def: IndexDef,
        ts: u64,
        entries: Vec<(IndexKey, Vec<u8>)>,
        unindexable: u64,
    ) -> RangeIndex {
        // Each body inline where it fits (ledger L-2392); then in place, as
        // `build` sorts.
        let mut entries: Vec<Entry> = entries.into_iter().map(|(k, b)| (k, Body::from(b))).collect();
        entries.sort_unstable();
        RangeIndex::over(def, Base::from_sorted(entries, CHUNK_ENTRIES), ts, unindexable, CHUNK_ENTRIES)
    }

    /// This index over ONLY the bodies `keep` admits — the LABEL-SCOPED view
    /// of a partition-wide index, derived WITHOUT a store read: the live
    /// entries (overlay resolved) filtered by membership, in the same order,
    /// at the same vintage. A persisted index-at-seal covers the whole
    /// partition (`build`), and a scoped slot that took it as-is answered a
    /// common value with every label's rows: `{status: "pending"}` on a
    /// 701-node label walked the partition's thousands of `pending` entries
    /// per probe (4.8 ms against a 0.4 ms probe for a value nobody carries).
    /// `unindexable` is carried as the partition's count — a floor stays a
    /// floor.
    pub fn restricted_to(&self, keep: &mut dyn FnMut(&[u8]) -> bool) -> RangeIndex {
        self.restricted_to_sized(keep, 0)
    }

    /// [`RangeIndex::restricted_to`] keeping at most `rows` entries — a
    /// label's members — its run reserved for that many at once, as
    /// [`RangeIndex::build_sized`] reserves its own.
    pub fn restricted_to_sized(&self, keep: &mut dyn FnMut(&[u8]) -> bool, rows: usize) -> RangeIndex {
        let mut entries: Vec<Entry> = Vec::with_capacity(rows.min(self.len_at_most()));
        for (k, b) in self.live_entries() {
            if keep(b) {
                entries.push((k.clone(), Body::new(b)));
            }
        }
        counted!("index.restricted to a label");
        RangeIndex::over(
            self.def.clone(),
            Base::from_sorted(entries, self.chunk_target),
            self.as_of,
            self.unindexable,
            self.chunk_target,
        )
    }

    /// Carry this index forward to `ts` by applying the entity bodies whose
    /// indexed property CHANGED, instead of rebuilding it from the store.
    ///
    /// `changes` maps an entity body to its new index key — `None` when the row
    /// no longer belongs in the index (the property was removed, the entity was
    /// deleted, or the new value is a type this index cannot order).
    ///
    /// # Why this exists
    ///
    /// [`build`](RangeIndex::build) re-scans the whole partition and re-sorts.
    /// `ensure_range_index` called it whenever the indexed property had been
    /// written since the cached index was built — which is to say, after every
    /// write. Against a 100k-node LDBC SNB corpus over Bolt, adding **5%**
    /// writes to a read workload cost 14x the throughput (620 -> 43 ops/s), and
    /// the per-shape latency was the giveaway: an indexed point lookup held a
    /// p50 of 0.15 ms and grew a p95 of 107 ms. The reads that followed a write
    /// were each paying a full corpus rescan.
    ///
    /// An index that must be rebuilt after every write is not an index.
    ///
    /// # The result is identical to a rebuild
    ///
    /// That is the contract, and it is what makes this a safe substitution
    /// rather than a faster approximation: the entries stay sorted by
    /// `(key, body)` exactly as `build`'s `entries.sort()` leaves them, and
    /// `crates/engram-store/tests/index_incremental.rs` asserts equality
    /// against a fresh `build` at the same `ts` over the same store.
    ///
    /// # A row it cannot order
    ///
    /// Carried like any other: one that comes to hold such a value leaves the
    /// index, and one that ceases to enters it under its new key, whatever
    /// other rows hold. The entries are all a probe reads, and a value with no
    /// key is under no probe, so they answer as a rebuild's do. `changes` says
    /// `None` of such a value as of none at all, so whoever knows of one says so
    /// besides ([`RangeIndex::having_met`]); `unindexable` is carried as it was.
    ///
    /// `Some`, always.
    pub fn with_changes(
        &self,
        changes: &BTreeMap<Vec<u8>, Option<IndexKey>>,
        ts: u64,
    ) -> Option<RangeIndex> {
        self.with_changes_folding_at(changes, ts, Self::FOLD_AT)
    }

    /// [`RangeIndex::with_changes`] with the fold threshold named by the
    /// caller.
    ///
    /// The body removals this records name no key, so a fold with any of
    /// them pending reads the whole base, whatever the overlay costs; raising
    /// this does not make such a fold dearer, it makes folds RARER, in
    /// proportion. That was the one knob on the SNB `balanced` SF10 stall,
    /// when a reader's fold was 3.7 s inside a query whose p95 was 1.25 ms.
    /// [`RangeIndex::with_keyed_changes`] records keyed removals instead, and
    /// its folds cost the overlay plus the chunks it falls in.
    ///
    /// What it costs: every read merges the base against a larger overlay and
    /// tests each base entry against `removed`, so a bigger threshold is paid
    /// back on ordinary reads. That is the trade, and it is a measurement
    /// rather than an argument — see `--range-fold-at`.
    pub fn with_changes_folding_at(
        &self,
        changes: &BTreeMap<Vec<u8>, Option<IndexKey>>,
        ts: u64,
        fold_at: usize,
    ) -> Option<RangeIndex> {
        // The changed bodies leave the base (and any earlier overlay entry).
        //
        // The shared set is carried by REFCOUNT and the new removals land in a
        // small sorted bucket beside it; the O(|removed|) merge happens once
        // per `RECENT_CAP` changes rather than once per change. See the field
        // docs for the sawtooth this replaced.
        let mut removed = Arc::clone(&self.removed);
        let mut recent = self.removed_recent.clone();
        let mut added: Vec<Entry> = self
            .added
            .iter()
            .filter(|(_, body)| !changes.contains_key(body.as_slice()))
            .cloned()
            .collect();
        for (body, key) in changes {
            if !removed.contains(body) {
                if let Err(pos) = recent.binary_search(body) {
                    recent.insert(pos, body.clone());
                }
            }
            if let Some(k) = key {
                added.push((k.clone(), Body::new(body)));
            }
        }
        if recent.len() > Self::RECENT_CAP {
            // Amortised: fold the bucket into the shared set. This is the only
            // place the O(|removed|) copy happens.
            let mut merged = (*removed).clone();
            merged.extend(recent.drain(..));
            removed = Arc::new(merged);
            counted!("index.overlay removal buckets merged");
        }
        // Sorted on the `(key, body)` TUPLE, the order `build` leaves the base
        // in, so the merge at read time reproduces a rebuild exactly.
        added.sort();
        counted!("index.incremental updates");
        crate::INDEX_CATCHUPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let next = RangeIndex {
            def: self.def.clone(),
            base: self.base.clone(),
            added,
            removed,
            removed_recent: recent,
            removed_keyed: Arc::clone(&self.removed_keyed),
            removed_keyed_recent: self.removed_keyed_recent.clone(),
            chunk_target: self.chunk_target,
            as_of: ts,
            unindexable: self.unindexable,
        };
        // FOLD when the overlay has grown enough to start costing reads. Every
        // read merges two runs and tests each base entry against the
        // removals, so an unbounded overlay would trade the write cost
        // straight back into read latency. With body removals pending the
        // fold reads the whole base — amortised over `FOLD_AT` writes, it is
        // O(base / FOLD_AT) each, which is what makes a write O(1) in practice.
        if next.overlay_len() > fold_at {
            return Some(next.folded());
        }
        Some(next)
    }

    /// This index, `rows` having come to hold a value it cannot order since it
    /// was built: counted, a row told of twice twice, so that the count is never
    /// too low.
    #[must_use]
    pub fn having_met(mut self, rows: u64) -> RangeIndex {
        self.unindexable = self.unindexable.saturating_add(rows);
        self
    }

    /// Carry this index forward to `ts` over changes that name each body's
    /// OLD key as well as its new one ([`KeyedChange`]): the form that lets a
    /// fold rebuild only the chunks its overlay falls in.
    ///
    /// A new row (`old: None`) adds an entry and withdraws nothing, where
    /// [`RangeIndex::with_changes`] records a body removal for every changed
    /// row, new or not, and so counts each insert twice against the fold
    /// threshold. A row that moves withdraws exactly its old pair; one changed
    /// twice between folds takes its earlier addition back instead.
    ///
    /// The contract is [`RangeIndex::with_changes`]'s: the result answers
    /// exactly as a fresh build at `ts` would. `None` — rebuild instead — when
    /// a change names an
    /// old pair the index does not hold (neither among its pending additions
    /// nor in its base, or already withdrawn); and when a change would add a
    /// pair the index already holds, a second entry for one body. Each is an
    /// upstream error (a wrong old key, a change replayed), counted
    /// (`INDEX_KEYED_MISSES`) so that it shows in a run instead of leaving a
    /// stale or doubled entry behind. A decline changes nothing: the caller
    /// may apply the same delta another way.
    ///
    /// Keyed and body removals may be pending together, from catch-ups of
    /// either kind in either order: a body's old key is found among the
    /// additions first, so a body withdrawn by body and since re-added is
    /// held at its added key.
    pub fn with_keyed_changes(
        &self,
        changes: &BTreeMap<Vec<u8>, KeyedChange>,
        ts: u64,
        fold_at: usize,
    ) -> Option<RangeIndex> {
        let mut added = self.added.clone();
        let mut withdrawn: Vec<Entry> = Vec::new();
        // Withdrawals first, while `added` is still sorted.
        for (body, change) in changes {
            let Some(old) = &change.old else { continue };
            if let Ok(at) =
                added.binary_search_by(|(k, b)| k.cmp(old).then_with(|| b.as_slice().cmp(body)))
            {
                added.remove(at);
            } else if self.base.contains(old, body) && !self.base_entry_removed(old, body) {
                withdrawn.push((old.clone(), Body::new(body)));
            } else if self.unindexable > 0 && matches!(old, IndexKey::Unordered(_)) {
                // Among those it left out, where it stands on a file from
                // before such values had a key: nothing to withdraw.
                counted!("index.keyed change withdrew a value the index had left out");
            } else {
                counted!("index.keyed change named a key the index does not hold");
                crate::INDEX_KEYED_MISSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return None;
            }
        }
        // A new pair the index already holds would be a second entry for one
        // body: a change replayed from the log, or an old key missed upstream.
        // Declined and counted like a wrong old key, not added twice.
        withdrawn.sort();
        for (body, change) in changes {
            let Some(new) = &change.new else { continue };
            let held = sorted_holds(&added, new, body)
                || (self.base.contains(new, body)
                    && !self.base_entry_removed(new, body)
                    && !sorted_holds(&withdrawn, new, body));
            if held {
                counted!("index.keyed change adds a pair the index already holds");
                crate::INDEX_KEYED_MISSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return None;
            }
        }
        for (body, change) in changes {
            if let Some(new) = &change.new {
                added.push((new.clone(), Body::new(body)));
            }
        }
        // Sorted on the `(key, body)` TUPLE, the order `build` leaves the base
        // in, so the merge at read time reproduces a rebuild exactly.
        added.sort();
        let mut keyed = Arc::clone(&self.removed_keyed);
        let mut recent = self.removed_keyed_recent.clone();
        recent.extend(withdrawn);
        recent.sort();
        if recent.len() > Self::RECENT_CAP {
            // Amortised, as for body removals: the shared run is copied once
            // per `RECENT_CAP` withdrawals.
            let mut merged = (*keyed).clone();
            merged.append(&mut recent);
            merged.sort();
            keyed = Arc::new(merged);
            counted!("index.overlay keyed removals merged");
        }
        counted!("index.incremental updates");
        counted!("index.keyed incremental updates");
        crate::INDEX_CATCHUPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let next = RangeIndex {
            def: self.def.clone(),
            base: self.base.clone(),
            added,
            removed: Arc::clone(&self.removed),
            removed_recent: self.removed_recent.clone(),
            removed_keyed: keyed,
            removed_keyed_recent: recent,
            chunk_target: self.chunk_target,
            as_of: ts,
            unindexable: self.unindexable,
        };
        if next.overlay_len() > fold_at {
            return Some(next.folded());
        }
        Some(next)
    }

    /// Past this much pending overlay, collapse it into a fresh base.
    pub const FOLD_AT: usize = 4_096;

    /// Removals held in the small sorted bucket before being merged into the
    /// shared set. Small enough that cloning it per catch-up is noise; large
    /// enough that the O(|removed|) merge is rare.
    const RECENT_CAP: usize = 256;

    /// Whether this body's BASE entry has been withdrawn BY BODY — by either
    /// half of the body removals. The one place that split is resolved, so a
    /// reader cannot consult one half and miss the other.
    fn body_removed(&self, body: &[u8]) -> bool {
        if self.removed_is_empty() {
            return false;
        }
        self.removed.contains(body)
            || self
                .removed_recent
                .binary_search_by(|x| x.as_slice().cmp(body))
                .is_ok()
    }

    /// Whether this base entry has been withdrawn by KEY, by either half of
    /// the keyed removals.
    fn keyed_removed(&self, key: &IndexKey, body: &[u8]) -> bool {
        sorted_holds(&self.removed_keyed_recent, key, body) || sorted_holds(&self.removed_keyed, key, body)
    }

    /// Whether this base entry has been withdrawn, by key or by body: the
    /// test every read applies to the base.
    fn base_entry_removed(&self, key: &IndexKey, body: &[u8]) -> bool {
        self.keyed_removed(key, body) || self.body_removed(body)
    }

    /// Total withdrawals pending: bodies and keyed pairs, both halves each.
    fn removed_len(&self) -> usize {
        self.removed.len()
            + self.removed_recent.len()
            + self.removed_keyed.len()
            + self.removed_keyed_recent.len()
    }

    /// Whether no BODY removal is pending. Keyed removals aside: these are
    /// what a fold must read the whole base to find.
    fn removed_is_empty(&self) -> bool {
        self.removed.is_empty() && self.removed_recent.is_empty()
    }

    /// Collapse the overlay into a new base. The result answers identically —
    /// it is the same set of live entries in the same order, with nothing
    /// pending. One [`FoldJob`] run to its end, so a fold taken in one call
    /// and a fold taken in steps are the same merge.
    pub fn folded(&self) -> RangeIndex {
        let mut job = FoldJob::new(Arc::new(self.clone()));
        job.step(usize::MAX);
        job.finish()
    }

    /// Pending overlay entries: additions plus withdrawn base bodies. What a
    /// fold collapses, and what a fold threshold is compared against.
    pub fn overlay_len(&self) -> usize {
        self.added.len() + self.removed_len()
    }

    /// About how many bytes this index holds in memory: each entry inline,
    /// and its body's and its key's bytes on the heap, with the heap bytes of
    /// an entry taken as the mean of up to [`RangeIndex::SIZE_SAMPLE`]
    /// entries spread across the base; every pending overlay entry counted as
    /// one more. What the memory line attributes to an index, and what a
    /// cache that lets an index go for room counts it as: a key the platform
    /// gives as a long string costs what it costs, where a fixed size per
    /// entry undercounted every string-keyed index. O(sample), never a walk.
    pub fn approx_bytes(&self) -> usize {
        let held = self.len_at_most() + self.removed_len() + self.removed_keyed.len() + self.removed_keyed_recent.len();
        if held == 0 {
            return 0;
        }
        let base = self.base.len();
        let samples = base.min(Self::SIZE_SAMPLE);
        // With no base to sample, the first entry added stands for them all.
        let heap = (0..samples)
            .filter_map(|i| self.base.get(i * base / samples))
            .map(entry_heap_bytes)
            .sum::<usize>()
            .checked_div(samples)
            .unwrap_or_else(|| self.added.first().map_or(0, entry_heap_bytes));
        held.saturating_mul(std::mem::size_of::<Entry>() + heap)
    }

    /// How many entries [`RangeIndex::approx_bytes`] reads to size one.
    pub const SIZE_SAMPLE: usize = 64;

    /// Whether this index and `other` stand on the SAME base — one is the
    /// other carried forward by catch-ups, with no fold or rebuild between.
    /// Two such indexes at the same stamp hold the same rows, which is what
    /// lets a fold of one replace the other in place.
    pub fn shares_base_with(&self, other: &RangeIndex) -> bool {
        self.base.same(&other.base)
    }

    /// The definition this index was built from.
    pub fn def(&self) -> &IndexDef {
        &self.def
    }

    /// The snapshot this index describes.
    pub fn as_of(&self) -> u64 {
        self.as_of
    }

    /// Whether any pending change is layered over the base. When false every
    /// read below takes the original single-run path exactly as before.
    fn has_overlay(&self) -> bool {
        !self.added.is_empty() || self.removed_len() > 0
    }

    /// The live `(key, body)` pairs in `[lo, hi)`, in key order — the base
    /// minus its withdrawn entries, merged with `added`. The one place the
    /// overlay is resolved for a key range; every public read is expressed in
    /// terms of it or of `live_entries`, so a read path cannot forget the
    /// overlay and quietly answer from the base alone.
    fn live_range<'a>(
        &'a self,
        lo: &IndexKey,
        hi: &IndexKey,
    ) -> impl Iterator<Item = (&'a IndexKey, &'a [u8])> {
        let bs = self.base.partition_point(|(k, _)| k < lo);
        let be = self.base.partition_point(|(k, _)| k < hi);
        let as_ = self.added.partition_point(|(k, _)| k < lo);
        let ae = self.added.partition_point(|(k, _)| k < hi);
        let base = self
            .base
            .iter_range(bs, be)
            .filter(|(k, b)| !self.base_entry_removed(k, b));
        merge_ascending(base, self.added[as_..ae].iter())
    }

    /// EVERY live `(key, body)` pair in key order — the base minus its
    /// withdrawn entries, merged with `added`; `RangeIndex::live_range` over
    /// the whole key space. What a structure DERIVED from this index reads
    /// (the composite index joins two of these by body), so it sees the
    /// overlay resolved exactly as a query does.
    pub fn live_entries<'a>(&'a self) -> impl Iterator<Item = (&'a IndexKey, &'a [u8])> + 'a {
        let base = self
            .base
            .iter()
            .filter(|(k, b)| !self.base_entry_removed(k, b));
        merge_ascending(base, self.added.iter())
    }

    /// Rows this index could not order (a value of a type it does not
    /// order) — a floor a census over the index must add back.
    pub fn unindexable(&self) -> u64 {
        self.unindexable
    }

    /// Whether every value it was given is a string (ledger L-2780): no entry of
    /// another class, and none it could not order. By searches, with nothing
    /// pending over it; and never a walk of its strings.
    pub fn holds_only_strings(&self) -> bool {
        let (first, after) = (IndexKey::Str(Vec::new()), IndexKey::Date(i64::MIN));
        if self.unindexable > 0 || self.holds_any(&IndexKey::Int(i64::MIN), &first) {
            return false;
        }
        let from = self.base.partition_point(|(k, _)| k < &after);
        !self.base.iter_range(from, self.base.len()).any(|(k, b)| !self.base_entry_removed(k, b))
            && self.added.last().is_none_or(|(k, _)| k < &after)
    }

    /// Indexed entries.
    ///
    /// With only keyed removals pending this is exact without a scan: each
    /// one was checked against the base when it was recorded. With body
    /// removals pending it is O(base), because a removed body cannot be
    /// located in a key-sorted base without scanning. No hot caller counts
    /// entries, so that path is left honest rather than made fast with a
    /// maintained counter that could drift out of agreement with the entries.
    /// A caller that needs only a size to scale a threshold by takes
    /// [`RangeIndex::len_at_most`], which is O(1) always; the walk is counted,
    /// so a test can hold a hot path to never taking it.
    pub fn len(&self) -> usize {
        if !self.has_overlay() {
            return self.base.len();
        }
        if self.removed_is_empty() {
            return (self.base.len() + self.added.len())
                .saturating_sub(self.removed_keyed.len() + self.removed_keyed_recent.len());
        }
        counted!("index.entries counted by a walk of the base");
        self.base
            .iter()
            .filter(|(k, b)| !self.base_entry_removed(k, b))
            .count()
            + self.added.len()
    }

    /// At least [`RangeIndex::len`], in O(1): the base's entries and those
    /// added since, with no removal subtracted. Exact with nothing pending.
    /// What a threshold proportional to the index is sized by, where `len`'s
    /// walk of the base would cost the very O(index) the threshold exists to
    /// avoid (a transaction's view of its snapshot, L-1088).
    pub fn len_at_most(&self) -> usize {
        self.base.len() + self.added.len()
    }

    /// Whether the index holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many entries fall in `[lo, hi)` - two binary searches, no bodies
    /// cloned. A seek uses this to bail before materialising a match set too
    /// large to beat the column scan.
    pub fn range_count(&self, lo: &IndexKey, hi: &IndexKey) -> usize {
        if !self.has_overlay() {
            let start = self.base.partition_point(|(k, _)| k < lo);
            let end = self.base.partition_point(|(k, _)| k < hi);
            return end.saturating_sub(start);
        }
        let n = self.live_range(lo, hi).count();
        counted!("index.entries walked to count a range under an overlay", n as u64);
        n
    }

    /// [`RangeIndex::range_count`] for a caller that only asks whether a
    /// range holds more than `room`: how many entries fall in `[lo, hi)`, or
    /// `room + 1` where more do (ledger L-2300).
    ///
    /// With an overlay a count is a walk of the range's live entries, the
    /// base merged with what is pending, and a seek that is bounded counts
    /// before it gathers. Counting the whole range to learn it was over the
    /// bound cost the range: on a loaded server a point read keyed by a unique id
    /// beside its owner's walked the owner's 39,129 entries, 3.6 ms, to
    /// decline a key bounded at one id. This walks `room + 1` at most. With
    /// nothing pending it is the two binary searches.
    pub fn range_count_capped(&self, lo: &IndexKey, hi: &IndexKey, room: usize) -> usize {
        let most = room.saturating_add(1);
        if !self.has_overlay() {
            let start = self.base.partition_point(|(k, _)| k < lo);
            let end = self.base.partition_point(|(k, _)| k < hi);
            return end.saturating_sub(start).min(most);
        }
        let n = self.live_range(lo, hi).take(most).count();
        counted!("index.entries walked to count a range under an overlay", n as u64);
        n
    }

    /// About how many entries fall in `[lo, hi)`: two binary searches whatever
    /// is pending, which is left out. To choose by, never to answer from.
    pub fn range_count_about(&self, lo: &IndexKey, hi: &IndexKey) -> usize {
        let start = self.base.partition_point(|(k, _)| k < lo);
        self.base.partition_point(|(k, _)| k < hi).saturating_sub(start)
    }

    /// Whether any entry falls in `[lo, hi)`: two binary searches with
    /// nothing pending, and with an overlay the first live entry of the
    /// range, never a count of it.
    pub fn holds_any(&self, lo: &IndexKey, hi: &IndexKey) -> bool {
        if !self.has_overlay() {
            let start = self.base.partition_point(|(k, _)| k < lo);
            let end = self.base.partition_point(|(k, _)| k < hi);
            return end > start;
        }
        self.live_range(lo, hi).next().is_some()
    }

    /// All bodies with `lo <= key < hi`, in key order, with the vintage.
    pub fn range(&self, lo: &IndexKey, hi: &IndexKey) -> RangeAnswer {
        counted!("index.range queries");
        // With nothing pending this is two binary searches and a copy. Kept
        // separate rather than folded into `live_range` because this is the
        // hot read — a point seek goes through it — and the merged form pays
        // for a peekable pair and a removal lookup per entry to handle an
        // overlay that, most of the time, is empty.
        if !self.has_overlay() {
            let start = self.base.partition_point(|(k, _)| k < lo);
            let end = self.base.partition_point(|(k, _)| k < hi);
            return RangeAnswer {
                bodies: self.base.iter_range(start, end).map(|(_, b)| b.to_vec()).collect(),
                as_of: self.as_of,
                unindexable: self.unindexable,
            };
        }
        RangeAnswer {
            bodies: self.live_range(lo, hi).map(|(_, b)| b.to_vec()).collect(),
            as_of: self.as_of,
            unindexable: self.unindexable,
        }
    }

    /// Entry `(key, body)` pairs with `lo <= key < hi`, in ASCENDING key order,
    /// yielded lazily and borrowed: [`RangeIndex::iter_desc_below`]'s
    /// counterpart, for a page read from a range's beginning.
    pub fn iter_in<'a>(&'a self, lo: &IndexKey, hi: &IndexKey) -> impl Iterator<Item = (&'a IndexKey, &'a [u8])> {
        self.live_range(lo, hi)
    }

    /// Entry `(key, body)` pairs with key **< `hi`**, in DESCENDING key order,
    /// yielded LAZILY. The driver of an **index-ordered top-k**: scan
    /// newest-first and stop as soon as enough entries pass a downstream filter,
    /// never materialising the whole `< hi` set — that is what beats a full
    /// expand-then-sort when the filter is non-selective. `key` is yielded (not
    /// just the body) so the caller can resolve ORDER-BY ties at the top-k
    /// boundary. Bodies are BORROWED, not cloned. `unindexable` rows (a value
    /// the index could not order) are absent, as in every other query — the
    /// caller that needs a total census must account for `self.unindexable`.
    pub fn iter_desc_below<'a>(
        &'a self,
        hi: &IndexKey,
    ) -> impl Iterator<Item = (&'a IndexKey, &'a [u8])> {
        let end = self.base.partition_point(|(k, _)| k < hi);
        let aend = self.added.partition_point(|(k, _)| k < hi);
        counted!("index.desc scans");
        // Merged DESCENDING, and still lazy — the top-k driver stops as soon as
        // enough entries pass its filter, so materialising the merge here would
        // give up the property that makes this beat expand-then-sort.
        let base = self
            .base
            .iter_range(0, end)
            .rev()
            .filter(|(k, b)| !self.base_entry_removed(k, b));
        merge_descending(base, self.added[..aend].iter().rev())
    }

    /// The greatest key the index holds that is `< hi`, or `None` if none —
    /// the first key `iter_desc_below` would yield.
    pub fn max_key_below(&self, hi: &IndexKey) -> Option<&IndexKey> {
        if !self.has_overlay() {
            let end = self.base.partition_point(|(k, _)| k < hi);
            return end.checked_sub(1).and_then(|i| self.base.get(i)).map(|(k, _)| k);
        }
        // Defined as the first key the descending walk yields, so it is derived
        // from that walk rather than restated — the two cannot disagree.
        self.iter_desc_below(hi).next().map(|(k, _)| k)
    }

    // ── persistence — the derived index, serialised (index-at-seal) ──────────
    //
    // A `RangeIndex` is a rebuildable artifact, so a persisted copy is a cache:
    // written at seal/compaction, loaded on open so the first query need not
    // rebuild it. Same BLAKE3 discipline as the segment format — a corrupt index
    // file fails to load rather than answering wrong.

    /// The sidecar format's magic. v2 (2026-09-24) added the temporal key
    /// classes; a v1 file is read only when it skipped nothing. v3 (ledger
    /// L-2254) gives a time's key its offset and a datetime under an offset
    /// or in a zone a key of every field; a v2 file is read only when it
    /// holds no time and no datetime, whose keys it wrote by the instant
    /// alone. v4 is v3 with a count of the values left out that is never too
    /// low; an earlier file's is not known. v5 says by which zone table its
    /// keys in a named zone were made, and holds the values that have `=` and
    /// no order, which an earlier file left out and, from v4 on, counted
    /// (see [`RangeIndex::from_bytes`]).
    const MAGIC: &[u8; 8] = b"ENGRIDX5";

    /// Serialise this index to bytes: `as_of`, `unindexable`, the version of
    /// the zone table where it may have had a part in a key (a byte 1, its
    /// length and its text; a byte 0 where it had none), then the sorted
    /// `(key, body)` entries, with a trailing BLAKE3 over all of it. The `def`
    /// is NOT stored — the caller supplies it on load (the file is named by its
    /// property), keeping the index a pure `(key -> body)` artifact.
    pub fn to_bytes(&self) -> Vec<u8> {
        // FOLD FIRST. The serialised form is a flat sorted run with nowhere to
        // put an overlay, so writing the base directly would persist the
        // base and silently drop every pending change — an index file that
        // loads cleanly, verifies its BLAKE3, and is missing the most recent
        // writes. Folding is a no-op when nothing is pending.
        if self.has_overlay() {
            return self.folded().to_bytes();
        }
        let mut out = Vec::new();
        out.extend_from_slice(Self::MAGIC);
        out.extend_from_slice(&self.as_of.to_le_bytes());
        out.extend_from_slice(&self.unindexable.to_le_bytes());
        if self.base.iter().any(|(k, _)| k.is_the_zone_tables()) {
            let version = zone_table_version().as_bytes();
            out.push(1);
            out.extend_from_slice(&(version.len() as u64).to_le_bytes());
            out.extend_from_slice(version);
        } else {
            out.push(0);
        }
        out.extend_from_slice(&(self.base.len() as u64).to_le_bytes());
        for (key, body) in self.base.iter() {
            match key {
                IndexKey::Int(i) => {
                    out.push(0);
                    out.extend_from_slice(&i.to_le_bytes());
                }
                IndexKey::Float(f) => {
                    out.push(1);
                    out.extend_from_slice(&f.to_le_bytes());
                }
                IndexKey::Str(s) => {
                    out.push(2);
                    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
                    out.extend_from_slice(s);
                }
                IndexKey::Date(v) | IndexKey::LocalTime(v) => {
                    out.push(if matches!(key, IndexKey::Date(_)) { 3 } else { 5 });
                    out.extend_from_slice(&v.to_le_bytes());
                }
                IndexKey::Time(v, offset) => {
                    out.push(4);
                    out.extend_from_slice(&v.to_le_bytes());
                    out.extend_from_slice(&offset.to_le_bytes());
                }
                IndexKey::ZonedDateTime(k) => {
                    out.push(8);
                    out.extend_from_slice(&k.seconds.to_le_bytes());
                    out.extend_from_slice(&k.nanos.to_le_bytes());
                    out.extend_from_slice(&k.offset.to_le_bytes());
                    match &k.zone {
                        None => out.push(0),
                        Some(zone) => {
                            out.push(1);
                            out.extend_from_slice(&(zone.len() as u64).to_le_bytes());
                            out.extend_from_slice(zone.as_bytes());
                        }
                    }
                }
                IndexKey::DateTime(s, n) | IndexKey::LocalDateTime(s, n) => {
                    out.push(if matches!(key, IndexKey::DateTime(..)) { 6 } else { 7 });
                    out.extend_from_slice(&s.to_le_bytes());
                    out.extend_from_slice(&n.to_le_bytes());
                }
                IndexKey::Unordered(digest) => {
                    out.push(9);
                    out.extend_from_slice(digest);
                }
            }
            out.extend_from_slice(&(body.len() as u64).to_le_bytes());
            out.extend_from_slice(body);
        }
        let hash = blake3::hash(&out);
        out.extend_from_slice(hash.as_bytes());
        out
    }

    /// Reconstruct an index from [`RangeIndex::to_bytes`], verifying the BLAKE3
    /// and re-attaching `def`. `None` on any structural or integrity failure —
    /// a bad index file is DISCARDED (the store rebuilds it), never trusted.
    pub fn from_bytes(bytes: &[u8], def: IndexDef) -> Option<RangeIndex> {
        if bytes.len() < 32 + 8 + 8 + 8 + 8 {
            return None;
        }
        let (body, stored_hash) = bytes.split_at(bytes.len() - 32);
        if blake3::hash(body).as_bytes() != stored_hash {
            return None;
        }
        let mut p = 0usize;
        // A length read from the file is checked against the bytes that
        // exist, its end included: a length near `usize::MAX` must not wrap.
        let take = |p: &mut usize, n: usize| -> Option<&[u8]> {
            let s = body.get(*p..p.checked_add(n)?)?;
            *p += n;
            Some(s)
        };
        let magic = take(&mut p, 8)?;
        let v1 = magic == b"ENGRIDX1";
        let v2 = magic == b"ENGRIDX2";
        let v3 = magic == b"ENGRIDX3";
        let v4 = magic == b"ENGRIDX4";
        if !v1 && !v2 && !v3 && !v4 && magic != Self::MAGIC {
            return None;
        }
        let as_of = u64::from_le_bytes(take(&mut p, 8)?.try_into().ok()?);
        let unindexable = u64::from_le_bytes(take(&mut p, 8)?.try_into().ok()?);
        // A v1 file was written when temporals were UNINDEXABLE: any it met
        // were counted and left out. Loaded now, such a file would claim to be
        // complete while missing every date — and its vintage can still match
        // the store, so nothing else would catch it. It is trusted only when
        // it skipped NOTHING, which makes it complete under either rule.
        if v1 && unindexable != 0 {
            return None;
        }
        // Every file before v4 may say 0 of an index that had met such a value:
        // one written after the build was carried in as no value. Its entries
        // are right, and its count is not known until the index is built again.
        let unindexable = if v4 || magic == Self::MAGIC { unindexable } else { LEFT_OUT_NOT_KNOWN };
        // KEYS IN A NAMED ZONE ARE THE ZONE TABLE'S. Its offset at the instant
        // is in them, and another table's may be another: a file made by one is
        // not in the order this version looks in, and is refused, so that the
        // index is built again. Nor does a file before v5 say by which it was
        // made. A digest does not say whether it is a list's of such
        // datetimes, so each is taken for one.
        let zoned = match (magic == Self::MAGIC).then(|| take(&mut p, 1)).flatten().map(|b| b[0]) {
            None | Some(0) => false,
            Some(1) => {
                let len = u64::from_le_bytes(take(&mut p, 8)?.try_into().ok()?) as usize;
                if take(&mut p, len)? != zone_table_version().as_bytes() {
                    return None;
                }
                true
            }
            Some(_) => return None,
        };
        let mut the_zone_tables = false;
        let n = u64::from_le_bytes(take(&mut p, 8)?.try_into().ok()?) as usize;
        // Reserved for no more entries than the bytes left could hold, each
        // at least its tag, an eight-byte key and its body's length: the
        // count is the file's, and its hash is unkeyed, so whoever can write
        // the file chooses it. Trusted, a count past `isize::MAX` bytes of
        // entries panicked the reader at open (ledger L-332).
        const SMALLEST_ENTRY: usize = 1 + 8 + 8;
        let mut entries = Vec::with_capacity(n.min((body.len() - p) / SMALLEST_ENTRY));
        for _ in 0..n {
            let tag = take(&mut p, 1)?[0];
            if v1 && tag > 2 {
                return None;
            }
            // A v2 file wrote a time by its UTC time alone and every
            // datetime by its instant alone, a zoned one among them: its
            // keys of those two classes are not the keys the comparison
            // orders by now, and nothing in the file says which datetime
            // was under an offset (ledger L-2254). Holding either, it is
            // discarded and the index built again; holding neither, every
            // key in it is the key written today.
            if v2 && (tag == 4 || tag == 6) {
                return None;
            }
            let i64_next = |p: &mut usize| -> Option<i64> {
                Some(i64::from_le_bytes(take(p, 8)?.try_into().ok()?))
            };
            let key = match tag {
                0 => IndexKey::Int(i64_next(&mut p)?),
                1 => IndexKey::Float(f64::from_le_bytes(take(&mut p, 8)?.try_into().ok()?)),
                2 => {
                    let len = u64::from_le_bytes(take(&mut p, 8)?.try_into().ok()?) as usize;
                    IndexKey::Str(take(&mut p, len)?.to_vec())
                }
                3 => IndexKey::Date(i64_next(&mut p)?),
                4 => {
                    let t = i64_next(&mut p)?;
                    IndexKey::Time(t, i32::from_le_bytes(take(&mut p, 4)?.try_into().ok()?))
                }
                5 => IndexKey::LocalTime(i64_next(&mut p)?),
                8 if !v1 && !v2 => {
                    let seconds = i64_next(&mut p)?;
                    let nanos = u32::from_le_bytes(take(&mut p, 4)?.try_into().ok()?);
                    let offset = i32::from_le_bytes(take(&mut p, 4)?.try_into().ok()?);
                    let zone = match take(&mut p, 1)?[0] {
                        0 => None,
                        1 => {
                            let len = u64::from_le_bytes(take(&mut p, 8)?.try_into().ok()?) as usize;
                            Some(std::str::from_utf8(take(&mut p, len)?).ok()?)
                        }
                        _ => return None,
                    };
                    // As the writer wrote it: a zoned key that is a plain
                    // one's fields is a layout it never writes.
                    if offset == 0 && zone.is_none() {
                        return None;
                    }
                    IndexKey::datetime(seconds, nanos, offset, zone)
                }
                6 | 7 => {
                    let s = i64_next(&mut p)?;
                    let n = u32::from_le_bytes(take(&mut p, 4)?.try_into().ok()?);
                    if tag == 6 {
                        IndexKey::DateTime(s, n)
                    } else {
                        IndexKey::LocalDateTime(s, n)
                    }
                }
                9 if magic == Self::MAGIC => IndexKey::Unordered(take(&mut p, 16)?.try_into().ok()?),
                _ => return None,
            };
            let blen = u64::from_le_bytes(take(&mut p, 8)?.try_into().ok()?) as usize;
            let bbody = Body::new(take(&mut p, blen)?);
            // In the order `to_bytes` writes them, each pair strictly above
            // the one before: the index answers range lookups and membership
            // by that order (`Base::from_sorted`, `sorted_holds`), and the
            // file's hash is unkeyed, so whoever can write the file can write
            // its entries in any order under a hash that verifies. Out of
            // order, or one pair twice, the file is refused as any bad index
            // file is, at one comparison an entry (ledger L-1613).
            if entries
                .last()
                .is_some_and(|(k, b): &Entry| (k, b.as_slice()) >= (&key, bbody.as_slice()))
            {
                return None;
            }
            the_zone_tables |= key.is_the_zone_tables();
            entries.push((key, bbody));
        }
        // One that holds such a key and doesn't say its table, or says one for
        // no key.
        if the_zone_tables != zoned {
            return None;
        }
        // Its entries end where its hash begins, as the writer lays them
        // out: bytes past the last, under a hash that verifies, are a layout
        // the writer never wrote, and an index that loaded them would write
        // itself back without them (ledger L-1714).
        if p != body.len() {
            return None;
        }
        Some(RangeIndex::over(
            def,
            Base::from_sorted(entries, CHUNK_ENTRIES),
            as_of,
            unindexable,
            CHUNK_ENTRIES,
        ))
    }
}

#[cfg(test)]
mod range_run_tests {
    use super::*;

    /// A RECORD IS THE NODE'S IT IS SAID TO BE, in whatever order they come: none
    /// is filed under the one asked for last.
    #[test]
    fn a_record_is_filed_under_its_own_node_in_any_order() {
        let (ids, prop) = ([11u64, 12, 13], PropertyId(3));
        let record = |id: u64| {
            let mut r = Record::new();
            r.set(prop, int64_value(id as i64 * 100));
            r.encode()
        };
        let mut runs = RangeRun::for_each_of(&[prop], ids.len());
        for place in [2, 0, 1] {
            RangeRun::take(&mut runs, &[prop], ids[place], crate::Gathered::Record(&record(ids[place])));
        }
        let index = RangeIndex::of_runs(IndexDef::new(3, prop), 1, runs);
        let held: Vec<(IndexKey, Vec<u8>)> = index.live_entries().map(|(k, b)| (k.clone(), b.to_vec())).collect();
        let want: Vec<(IndexKey, Vec<u8>)> =
            ids.iter().map(|id| (IndexKey::Int(*id as i64 * 100), id.to_be_bytes().to_vec())).collect();
        assert_eq!(held, want);
    }
}
