//! The two column-encryption modes (security plan §6.5), as types.
//!
//! A column is encrypted `RANDOMIZED` or `SEARCHABLE`, and nothing else,
//! because everything else either does not work or is broken:
//!
//! | mode | a query may | the bytes reveal |
//! |---|---|---|
//! | [`Randomized`] | return it, set it, delete it, `IS NULL` | nothing about the value — equal values encrypt differently every time |
//! | [`Searchable`] | all of that, plus `=`, `IN`, `DISTINCT`, `GROUP BY`, an index seek | which rows share a value, and so how often each value occurs |
//!
//! Every order-dependent shape — `<` and its kin, `ORDER BY`, `STARTS WITH`,
//! `ENDS WITH`, `CONTAINS`, `=~`, trigram and full-text search, `MIN`/`MAX` —
//! is refused under BOTH modes, by name, and the refusal says why: answering
//! it over ciphertext needs order-revealing encryption, which leaks the sort
//! order of every value, and published attacks recover most plaintexts from
//! that order alone. There is no third mode that would answer it; the
//! refusal is the design, not a gap.
//!
//! # A mode is a type, and the set is closed
//!
//! [`ColumnMode`] is sealed: a crate outside this one cannot define a third
//! mode, so the planner's exhaustive match over [`Mode`] and the table in
//! [`Mode::permits`] agree by construction. `cargo xtask hygiene` compiles a
//! downstream mode and requires the build to fail for the seal's reason.

/// A way a query can use a property. The planner classifies each use of an
/// encrypted property into one of these and asks the column's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Shape {
    /// The value is returned (projected).
    Return,
    /// The value is written.
    Set,
    /// The property is removed.
    Remove,
    /// `IS NULL` / `IS NOT NULL` — whether the row HAS the property, which is
    /// record structure, not content, so both modes answer it.
    IsNull,
    /// `=` / `<>` against a value.
    Equality,
    /// `IN [..]`.
    In,
    /// `DISTINCT`.
    Distinct,
    /// A grouping key.
    GroupBy,
    /// An index seek by equality.
    IndexSeek,
    /// `<`, `<=`, `>`, `>=`, and a range seek.
    Range,
    /// `ORDER BY`.
    OrderBy,
    /// `STARTS WITH`.
    StartsWith,
    /// `ENDS WITH`.
    EndsWith,
    /// `CONTAINS`.
    Contains,
    /// `=~`.
    Regex,
    /// Trigram (substring) search.
    Trigram,
    /// Full-text / BM25 search.
    FullText,
    /// `MIN` / `MAX`.
    MinMax,
}

impl Shape {
    /// Every shape — for tables and tests that must not miss one.
    pub const ALL: [Shape; 18] = [
        Shape::Return,
        Shape::Set,
        Shape::Remove,
        Shape::IsNull,
        Shape::Equality,
        Shape::In,
        Shape::Distinct,
        Shape::GroupBy,
        Shape::IndexSeek,
        Shape::Range,
        Shape::OrderBy,
        Shape::StartsWith,
        Shape::EndsWith,
        Shape::Contains,
        Shape::Regex,
        Shape::Trigram,
        Shape::FullText,
        Shape::MinMax,
    ];

    /// How the shape reads in a query, for the refusal message.
    pub fn as_str(self) -> &'static str {
        match self {
            Shape::Return => "returning the value",
            Shape::Set => "SET",
            Shape::Remove => "REMOVE",
            Shape::IsNull => "IS NULL",
            Shape::Equality => "=",
            Shape::In => "IN",
            Shape::Distinct => "DISTINCT",
            Shape::GroupBy => "grouping",
            Shape::IndexSeek => "an index seek",
            Shape::Range => "a range comparison (<, <=, >, >=)",
            Shape::OrderBy => "ORDER BY",
            Shape::StartsWith => "STARTS WITH",
            Shape::EndsWith => "ENDS WITH",
            Shape::Contains => "CONTAINS",
            Shape::Regex => "=~",
            Shape::Trigram => "trigram search",
            Shape::FullText => "full-text search",
            Shape::MinMax => "MIN/MAX",
        }
    }

    /// Whether answering the shape over ciphertext would need the ciphertext
    /// to reveal ORDER (or substructure) — refused under every mode.
    pub fn needs_order(self) -> bool {
        matches!(
            self,
            Shape::Range
                | Shape::OrderBy
                | Shape::StartsWith
                | Shape::EndsWith
                | Shape::Contains
                | Shape::Regex
                | Shape::Trigram
                | Shape::FullText
                | Shape::MinMax
        )
    }

    fn needs_equality(self) -> bool {
        matches!(
            self,
            Shape::Equality | Shape::In | Shape::Distinct | Shape::GroupBy | Shape::IndexSeek
        )
    }
}

/// A column's mode, as a value — what the catalogue stores and the planner
/// matches on. The set is closed: see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mode {
    /// The default: the value's ciphertext reveals nothing, not even equality.
    Randomized,
    /// A blind index beside the randomized ciphertext answers equality.
    Searchable,
}

impl Mode {
    /// The DDL keyword.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Randomized => "RANDOMIZED",
            Mode::Searchable => "SEARCHABLE",
        }
    }

    /// The catalogue byte. Stable: it is on disk.
    pub fn byte(self) -> u8 {
        match self {
            Mode::Randomized => 1,
            Mode::Searchable => 2,
        }
    }

    /// The mode a catalogue byte names; `None` for a byte this build does not
    /// know, which the caller refuses rather than guessing.
    pub fn from_byte(b: u8) -> Option<Mode> {
        match b {
            1 => Some(Mode::Randomized),
            2 => Some(Mode::Searchable),
            _ => None,
        }
    }

    /// Whether a column in this mode answers `shape`; the refusal otherwise.
    pub fn permits(self, shape: Shape) -> Result<(), ShapeRefused> {
        let refuse = |needs| {
            Err(ShapeRefused {
                mode: self,
                shape,
                needs,
            })
        };
        if shape.needs_order() {
            return refuse(None);
        }
        match (self, shape.needs_equality()) {
            (Mode::Randomized, true) => refuse(Some(Mode::Searchable)),
            _ => Ok(()),
        }
    }
}

/// A shape the column's mode does not answer. `needs` is the mode that WOULD
/// answer it — `None` for the order-dependent shapes, which no mode answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShapeRefused {
    /// The column's mode.
    pub mode: Mode,
    /// What the query tried.
    pub shape: Shape,
    /// The mode that would answer it, if any does.
    pub needs: Option<Mode>,
}

impl ShapeRefused {
    /// The refusal as the client reads it, naming the property.
    pub fn explain(&self, property: &str) -> String {
        match self.needs {
            Some(m) => format!(
                "{} on `{property}` is refused: the property is encrypted {} and only a {} \
                 column answers it. {} reveals which rows share a value, so choose it only for \
                 high-cardinality identifiers.",
                self.shape.as_str(),
                self.mode.as_str(),
                m.as_str(),
                m.as_str(),
            ),
            None => format!(
                "{} on `{property}` is refused: the property is encrypted {}. Range and prefix \
                 queries over encrypted data require order-revealing encryption, which leaks \
                 the sort order of every value in the column, and published attacks recover \
                 most plaintexts from that order alone. Engram does not implement it, and this \
                 refusal is the reason; no encryption mode answers this query.",
                self.shape.as_str(),
                self.mode.as_str(),
            ),
        }
    }
}

impl std::fmt::Display for ShapeRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.explain("the property"))
    }
}

impl std::error::Error for ShapeRefused {}

// ─── The column envelope ────────────────────────────────────────────────────

/// The first byte of an encrypted property's stored value. A plain value's
/// encoding never starts with it, so a reader tells the two apart without the
/// catalogue.
pub const COLUMN_V1: u8 = 0xC1;

/// A blind tag's width, in bytes. Truncated from HMAC-SHA256: the blind index
/// is a FILTER, and every hit is confirmed against the decrypted value, so a
/// collision costs a comparison, never a wrong answer.
pub const TAG_LEN: usize = 16;

/// Values are padded to a multiple of this, so the stored length says which
/// 16-byte bucket a value falls in rather than its exact length.
pub const PAD_TO: usize = 16;

const COLUMN_DOMAIN: &[u8] = b"engram-column-v1\0";
const TAG_DOMAIN: &[u8] = b"engram-blind-tag-v1";

/// What an encrypted value's header says, before any key is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColumnHeader {
    /// The column's mode when the value was written.
    pub mode: Mode,
    /// The blind tag, for a `SEARCHABLE` value.
    pub tag: Option<engram_key::BlindTag>,
    /// Which column key generation sealed it.
    pub epoch: crate::KeyEpoch,
}

/// The blind tag of `value` in `column` (the caller's name for the column —
/// namespace and property), under `key`'s MAC key: HKDF-derived from the key
/// under a label of its own, so a tag key never opens a value.
pub fn blind_tag(key: &crate::Dek, column: &[u8], value: &[u8]) -> engram_key::BlindTag {
    let mut data = Vec::with_capacity(4 + column.len() + value.len());
    data.extend_from_slice(&(column.len() as u32).to_be_bytes());
    data.extend_from_slice(column);
    data.extend_from_slice(value);
    let full = key.keyed_hash(TAG_DOMAIN, &data);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&full[..TAG_LEN]);
    engram_key::BlindTag(tag)
}

/// The associated data: the domain, the header, and the caller's binding.
fn column_aad(mode: Mode, tag: Option<&engram_key::BlindTag>, binding: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(COLUMN_DOMAIN.len() + 1 + TAG_LEN + binding.len());
    aad.extend_from_slice(COLUMN_DOMAIN);
    aad.push(mode.byte());
    if let Some(t) = tag {
        aad.extend_from_slice(&t.0);
    }
    aad.extend_from_slice(binding);
    aad
}

/// Encrypt `value` — a property value's encoding — for a column in `mode`.
///
/// Layout: `COLUMN_V1 | mode | tag (SEARCHABLE only) | envelope v2`. The
/// envelope is sealed under the column key over the value padded to
/// [`PAD_TO`], and its associated data carries the mode, the tag and
/// `binding` — whatever the value must be immovable from, which the caller
/// supplies again to open it. A value moved to another column, or relabelled
/// with another mode or tag, fails to open.
pub fn seal_column(
    sealer: &mut crate::Sealer,
    mode: Mode,
    column: &[u8],
    binding: &[u8],
    value: &[u8],
) -> Vec<u8> {
    let tag = (mode == Mode::Searchable).then(|| blind_tag(sealer.key(), column, value));
    let padded = pad(value);
    let mut out = Vec::with_capacity(2 + TAG_LEN + crate::ENVELOPE_OVERHEAD + padded.len());
    out.push(COLUMN_V1);
    out.push(mode.byte());
    if let Some(t) = &tag {
        out.extend_from_slice(&t.0);
    }
    sealer.seal_into(padded.expose(), &column_aad(mode, tag.as_ref(), binding), &mut out);
    out
}

/// Whether `bytes` is an encrypted value.
pub fn is_column_value(bytes: &[u8]) -> bool {
    bytes.first() == Some(&COLUMN_V1)
}

/// The header of an encrypted value, or `None` for anything else.
pub fn column_header(bytes: &[u8]) -> Option<ColumnHeader> {
    if !is_column_value(bytes) {
        return None;
    }
    let mode = Mode::from_byte(*bytes.get(1)?)?;
    let (tag, rest) = match mode {
        Mode::Searchable => {
            let t: [u8; TAG_LEN] = bytes.get(2..2 + TAG_LEN)?.try_into().ok()?;
            (Some(engram_key::BlindTag(t)), bytes.get(2 + TAG_LEN..)?)
        }
        Mode::Randomized => (None, bytes.get(2..)?),
    };
    let epoch = crate::envelope_key_epoch(rest)?;
    Some(ColumnHeader { mode, tag, epoch })
}

/// Open an encrypted value under its column key, with the binding it was
/// sealed with: the value's encoding. Every failure is the one refusal.
pub fn open_column(key: &crate::Dek, bytes: &[u8], binding: &[u8]) -> Result<crate::Secret, crate::OpenError> {
    let h = column_header(bytes).ok_or(crate::OpenError)?;
    let at = 2 + if h.tag.is_some() { TAG_LEN } else { 0 };
    let mut out = crate::Secret::with_capacity(bytes.len());
    crate::open_into(key, &bytes[at..], &column_aad(h.mode, h.tag.as_ref(), binding), &mut out)?;
    unpad(out).ok_or(crate::OpenError)
}

/// ISO/IEC 7816-4 padding to a multiple of [`PAD_TO`]: `0x80`, then zeros.
fn pad(value: &[u8]) -> crate::Secret {
    let len = (value.len() / PAD_TO + 1) * PAD_TO;
    let mut out = crate::Secret::with_capacity(len);
    out.0.extend_from_slice(value);
    out.0.push(0x80);
    out.0.resize(len, 0);
    out
}

fn unpad(mut padded: crate::Secret) -> Option<crate::Secret> {
    let end = padded.0.iter().rposition(|b| *b != 0)?;
    if padded.0[end] != 0x80 || !padded.0.len().is_multiple_of(PAD_TO) {
        return None;
    }
    padded.0.truncate(end);
    Some(padded)
}

mod sealed {
    pub trait Sealed {}
}

/// A column mode as a TYPE — sealed, so the set is exactly [`Randomized`] and
/// [`Searchable`]. Column-encrypted values carry their mode in their type, so
/// a value that cannot answer equality cannot be handed to the blind index.
pub trait ColumnMode: sealed::Sealed + Send + Sync + 'static {
    /// The mode's value.
    const MODE: Mode;
}

/// `RANDOMIZED`: see [`Mode::Randomized`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Randomized;

/// `SEARCHABLE`: see [`Mode::Searchable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Searchable;

impl sealed::Sealed for Randomized {}
impl sealed::Sealed for Searchable {}

impl ColumnMode for Randomized {
    const MODE: Mode = Mode::Randomized;
}

impl ColumnMode for Searchable {
    const MODE: Mode = Mode::Searchable;
}
