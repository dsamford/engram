//! Datasets in and out — the remediation plan's A7: a label's nodes as a
//! Parquet or Arrow IPC file, for an evaluation set, a training corpus, or a
//! handoff to a data-science tool; and the reverse, a durable bulk load.
//!
//! # Export
//!
//! `engram-server export` reads a `--data-dir`'s log WITHOUT opening it for
//! writing (as `backup` does), so it is safe beside a running server, and
//! rebuilds the graph from it — all of it, or as of a commit timestamp
//! (`--as-of`), so an export is one consistent snapshot. One row per node of
//! the label, in id order, with `id`, `element_id` and `labels` (every label
//! the node carries, as a list of strings) columns and one column per
//! property. A property named `id`, `element_id` or `labels` would be a
//! second column of that name, and is refused by name
//! ([`DatasetError::ReservedColumn`]): it is left out with `--props`. A
//! column's type is inferred from every value it holds:
//!
//! | values | column |
//! |---|---|
//! | integers | `Int64` |
//! | numbers, any a float | `Float64` |
//! | strings | `Utf8` |
//! | booleans | `Boolean` |
//! | lists of numbers, all one length | `FixedSizeList<Float32>` — an embedding |
//! | lists of numbers of varying length | `List<Float64>` |
//! | anything else | `Utf8`, as JSON |
//!
//! A missing property is a null. A string or JSON column of one batch
//! ([`DATASET_BATCH_ROWS`] rows) holds at most 2 GiB of text, and a list
//! column at most 2,147,483,647 numbers, which is what an Arrow column counts:
//! past that it is refused by name. Parquet is written Snappy-compressed, a
//! row group per batch. The server's own file export writes a Parquet file of
//! the same columns (`engram.export.file` with `{format: 'parquet'}`,
//! [`crate::export`]), sealed under the graph's key unless it is asked in the
//! clear; of a relationship type's relationships, its first columns are
//! `id`, `element_id`, `type`, `start_id` and `end_id`.
//!
//! # Import
//!
//! `engram-server import` loads such a file — or any Parquet or Arrow file
//! with columns of those types, a pyarrow or pandas one included — as nodes of
//! a label, through the ordinary durable write path, one transaction per
//! batch: each batch is committed to the log before the next is read, and
//! `--bulk-ingest`'s non-durable mode is not involved. `id` and `element_id`
//! columns are not loaded as properties (they name nodes of another store);
//! an `element_id` of strings is kept, where a value is not engram's own
//! `n:<id>`, as the node's imported identity (ledger L-2348), which
//! `elementId()` answers and a seek by element id finds. A `labels` column of
//! lists of strings, an export's own, is not loaded either (every node is
//! loaded with the label the import names); a null is an absent property; a column of a type
//! with no Cypher counterpart is refused by name before anything is written. Import takes the directory lock the
//! server takes, so it refuses while a server holds the directory.
//!
//! # A key holder's export and import
//!
//! [`export`], [`import`] and their `_with` forms open no key ring: a
//! directory encrypted at rest is refused by them, by name. A key holder is
//! never locked out of their own data (the owner's rule, 2026-09-30):
//! [`export_keyed`] and [`import_keyed`] take a security configuration —
//! its `[keys]`, or the keystore generated beside the directory — and open a
//! directory encrypted at rest with those keys. The export decrypts what the
//! directory holds at rest and writes it in the clear, to a new file only
//! its owner may read, never among a data directory's own files; it is put
//! on the configuration's audit trail before a byte of it is written, and
//! holds the key table while it runs, so the trail has one writer. The import
//! seals what it writes, as a server serving the directory seals it, and a
//! directory that holds no data is encrypted at rest first, as a server's
//! first boot would encrypt it. A property encrypted as a column is not
//! exported: its values open only in a statement of a session holding
//! `DECRYPT` (`engram.export.nodes` on a running server).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use arrow_array::builder::{
    BooleanBuilder, FixedSizeListBuilder, Float32Builder, Float64Builder, Int64Builder,
    ListBuilder, StringBuilder, UInt64Builder,
};
use arrow_array::cast::AsArray;
use arrow_array::types::{
    Float32Type, Float64Type, Int8Type, Int16Type, Int32Type, Int64Type, UInt8Type, UInt16Type,
    UInt32Type, UInt64Type,
};
use arrow_array::{Array, ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

use crate::config::{KeySettings, SecurityConfig};

/// Rows per Arrow record batch, on the way out and on the way in.
pub const DATASET_BATCH_ROWS: usize = 8_192;

/// What `export` and `import` say of what they read and wrote, since a
/// directory can hold more graphs than the one they work on.
pub const THE_ONE_GRAPH: &str = "of the default graph alone, realm 1 and namespace 1: a data directory's other namespaces, \
                                 and the databases beside neo4j, are neither exported nor imported by this command";

/// A dataset file's format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Apache Parquet.
    Parquet,
    /// The Arrow IPC file format (Feather v2).
    ArrowIpc,
}

impl Format {
    /// `parquet` or `arrow`.
    pub fn parse(s: &str) -> Option<Format> {
        match s.to_ascii_lowercase().as_str() {
            "parquet" => Some(Format::Parquet),
            "arrow" | "ipc" | "feather" => Some(Format::ArrowIpc),
            _ => None,
        }
    }
}

/// Why an export or import was refused.
#[derive(Debug)]
pub enum DatasetError {
    /// Reading or writing a file.
    Io(std::io::Error),
    /// The data directory's log, or the store over it.
    Store(String),
    /// Arrow or Parquet refused the data.
    Format(String),
    /// A column of a type with no Cypher counterpart.
    UnsupportedColumn {
        /// The column.
        name: String,
        /// Its Arrow type.
        data_type: String,
    },
    /// The graph refused a write.
    Graph(String),
    /// The sync of a batch's commit failed: its rows may be in the directory
    /// all the same, which the next open of it says. The import ended there.
    OutcomeUnknown {
        /// The batch, counted from 1.
        batch: usize,
        /// Its rows.
        rows: u64,
        /// The rows of the batches before it, which are in the directory.
        before: u64,
        /// What the store said.
        why: String,
    },
    /// A property named `id`, `element_id` or `labels`: a dataset begins with
    /// a column of each name, the node's own, so the property would be a
    /// second one, which a reader refuses or an import skips.
    ReservedColumn {
        /// The property.
        name: String,
    },
    /// The data directory is encrypted at rest, and the export or import was
    /// given no keys: a file export would write its values in the clear
    /// beside it, and an import would write plaintext into it. A key holder
    /// exports and imports it with [`export_keyed`] and [`import_keyed`].
    SealedStore,
    /// The data directory carries no at-rest marker, and is encrypted at rest
    /// all the same: the key table its keys are kept in records it, or its
    /// own files show that a store sealed at rest wrote them and the table
    /// records no opt-in of it begun ([`DatasetError::OptInUnfinished`]). The marker is
    /// a file anyone who can write the directory can delete (remediation plan
    /// L6), so its absence is no sign of plaintext. Refused as
    /// [`DatasetError::SealedStore`] is.
    SealedWithoutMarker {
        /// What shows the directory is encrypted at rest.
        why: String,
    },
    /// The data directory carries no at-rest marker because none was written
    /// yet: the key table its keys are kept in records its opt-in to
    /// encryption at rest begun, and its own files show that the store
    /// adopted what it held under the keys. The boot that opted it in stopped
    /// before it marked it, and the next server boot on it with its keys
    /// opts it in again and finishes. A marker put back by hand would have a
    /// sealed boot refuse what the opt-in had not adopted yet — in a paged
    /// directory, the segment files not yet rewritten under the keys.
    /// Refused as [`DatasetError::SealedStore`] is.
    OptInUnfinished {
        /// What the key table and the directory's files show.
        why: String,
    },
    /// The data directory holds no data, so a server started on it would
    /// encrypt it at rest by default — and an import writes in the clear, and
    /// leaves the directory holding plaintext, which a server then serves
    /// unencrypted for good. Refused unless the caller accepts a plaintext
    /// directory (`--plaintext`).
    FreshStoreWouldBeSealed,
    /// The keys given do not open the directory encrypted at rest: none is
    /// there, they are not the keys it was sealed under, or the key table
    /// is held by a server serving them.
    Keys(String),
    /// The audit trail did not take the record of a key holder's export,
    /// which is made before anything is written, so nothing was.
    Unrecorded(String),
}

impl std::fmt::Display for DatasetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DatasetError::Io(e) => write!(f, "{e}"),
            DatasetError::Store(e) => write!(f, "the data directory: {e}"),
            DatasetError::Format(e) => write!(f, "the dataset file: {e}"),
            DatasetError::UnsupportedColumn { name, data_type } => write!(
                f,
                "column `{name}` is {data_type}, which has no Cypher value type (integers, \
                 floats, strings, booleans and lists of numbers load)"
            ),
            DatasetError::Graph(e) => write!(f, "the graph refused a write: {e}"),
            DatasetError::OutcomeUnknown { batch, rows, before, why } => write!(
                f,
                "the import ended at a batch it could not make durable: {why}. The {rows} row(s) of its batch {batch} \
                 may be in the directory all the same, and the {before} row(s) of the {} batch(es) before it are there. \
                 Look before importing again: a row imported twice is there twice",
                batch - 1
            ),
            DatasetError::ReservedColumn { name } => write!(
                f,
                "a dataset begins with an `id`, an `element_id` and a `labels` column of each node's own, and a \
                 property named `{name}` would be a second column of that name: leave it out by naming \
                 the properties to export (--props, or `properties` of the library's export)"
            ),
            DatasetError::SealedStore => write!(
                f,
                "the data directory is encrypted at rest: a dataset file would hold its values in \
                 the clear (export) or put plaintext into it (import), so neither runs without the \
                 keys it is encrypted under, which this one was not given"
            ),
            DatasetError::SealedWithoutMarker { why } => write!(
                f,
                "the data directory carries no {} marker, and {why}: it is encrypted at rest, and its \
                 marker was deleted. A dataset file would hold its values in the clear (export) or put \
                 plaintext into it (import), so neither runs. Put the marker back if it was removed by \
                 mistake, or restore the directory from a backup",
                crate::at_rest::MARKER
            ),
            DatasetError::OptInUnfinished { why } => write!(
                f,
                "the data directory carries no {} marker, and {why}: its opt-in to encryption at rest was begun \
                 and not finished — the boot that opted it in stopped after its store adopted what the directory \
                 held, before it marked it. A dataset file would hold its values in the clear (export) or put \
                 plaintext into it (import), so neither runs. To finish the opt-in, start the server on it with \
                 its keys",
                crate::at_rest::MARKER
            ),
            DatasetError::FreshStoreWouldBeSealed => write!(
                f,
                "the data directory holds no data, so a server started on it would encrypt it at \
                 rest; an import given no keys writes in the clear and would leave it unencrypted \
                 for good. Pass --plaintext (`plaintext` of the library's import) to accept that, or import into a directory that \
                 already holds plaintext"
            ),
            DatasetError::Keys(why) => write!(f, "the keys given do not open the data directory: {why}"),
            DatasetError::Unrecorded(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for DatasetError {}

impl From<std::io::Error> for DatasetError {
    fn from(e: std::io::Error) -> Self {
        DatasetError::Io(e)
    }
}

fn fmt_err(e: impl std::fmt::Display) -> DatasetError {
    DatasetError::Format(e.to_string())
}

/// What `export` wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReport {
    /// Rows written.
    pub rows: u64,
    /// The columns, in order.
    pub columns: Vec<String>,
    /// The commit timestamp the export describes.
    pub as_of: u64,
}

/// Refuse a data directory that is encrypted at rest, each way by name: its
/// marker says so ([`DatasetError::SealedStore`]), or, with the marker gone,
/// the key table of `keys` — `None` for the keystore generated beside the
/// directory — records it, or its own files show that a store sealed at rest
/// wrote them ([`DatasetError::SealedWithoutMarker`]). The marker is written
/// before any value is, and anyone who can write the directory can delete
/// it; the key table records the directory by its canonical path, read here
/// without the table's lock as a boot with encryption off reads it, and what
/// a sealed store writes stays in its files when the directory is moved
/// (remediation plan L6). Files like that with no marker are also what an
/// opt-in a crash interrupted leaves, which the table records begun: refused
/// as that ([`DatasetError::OptInUnfinished`]), since the boot finishes it
/// and no marker was deleted. A table that cannot say is a refusal too.
fn refuse_sealed(data_dir: &Path, keys: Option<&KeySettings>) -> Result<(), DatasetError> {
    use crate::at_rest::MARKER;
    if data_dir.join(MARKER).exists() {
        return Err(DatasetError::SealedStore);
    }
    // A directory that is not there holds nothing to export, and the read
    // that follows says so.
    let Ok(canonical) = std::fs::canonicalize(data_dir) else {
        return Ok(());
    };
    let table = keys
        .map_or_else(|| crate::at_rest::default_keys(data_dir).keystore, |k| k.keystore.clone())
        .with_extension("table");
    let recorded = engram_keystore::recorded_sealed_directories(&table).map_err(|e| {
        DatasetError::Store(format!(
            "{} carries no {MARKER} marker, and the key table at {} could not say whether it was encrypted \
             at rest: {e}",
            data_dir.display(),
            table.display()
        ))
    })?;
    let name = canonical.to_string_lossy();
    if recorded.contains(name.as_ref()) {
        return Err(DatasetError::SealedWithoutMarker {
            why: format!("the key table at {} records it encrypted at rest", table.display()),
        });
    }
    if let Some(evidence) = engram_store::sealed_at_rest_evidence(data_dir) {
        // The one directory such files are expected in without a marker, as
        // the boot reads it: one whose opt-in the table records begun, which
        // the boot that opted it in left when it stopped after its store
        // adopted what the directory held, before it marked it.
        let opted_in = engram_keystore::recorded_opt_ins(&table).map_err(|e| {
            DatasetError::Store(format!(
                "{} carries no {MARKER} marker and {evidence}, and the key table at {} could not say whether its \
                 opt-in to encryption at rest had begun: {e}",
                data_dir.display(),
                table.display()
            ))
        })?;
        if opted_in.contains(name.as_ref()) {
            return Err(DatasetError::OptInUnfinished {
                why: format!("the key table at {} records its opt-in begun, and {evidence}", table.display()),
            });
        }
        return Err(DatasetError::SealedWithoutMarker { why: evidence });
    }
    Ok(())
}

/// Refuse a directory that holds a paged store's segment files: its log is
/// not the whole database, so an export of it would be partial and an import
/// into it would number its nodes from one, over the ones the segments hold.
fn refuse_paged(data_dir: &Path) -> Result<(), DatasetError> {
    if crate::backup::holds_segments(data_dir) {
        return Err(DatasetError::Store(format!(
            "{} holds a paged store's segment files: most of its history is in them, and export and \
             import read and write the log alone",
            data_dir.display()
        )));
    }
    Ok(())
}

/// The graph a `--data-dir` held — all of it, or as of `as_of` — rebuilt from
/// its log without opening the log for writing.
fn read_only_graph(data_dir: &Path, as_of: Option<u64>) -> Result<(Graph, u64), DatasetError> {
    read_only_graph_under(data_dir, as_of, None)
}

/// [`read_only_graph`] of a directory encrypted at rest, under `at_rest`'s
/// keys ([`recover_sealed`]); of one in the clear, with `None`.
fn read_only_graph_under(data_dir: &Path, as_of: Option<u64>, at_rest: Option<Arc<AtRest>>) -> Result<(Graph, u64), DatasetError> {
    refuse_paged(data_dir)?;
    let wal = data_dir.join(crate::backup::WAL_FILE);
    let (anchor, entries) = crate::backup::read_whole(&wal).map_err(|e| match e {
        crate::backup::ReadRefused::Wal(why) => DatasetError::Store(why),
        crate::backup::ReadRefused::Damaged { seq, offset } => DatasetError::Store(format!(
            "the log is damaged: record {seq}, at byte {offset}, fails its check and more of the log \
             follows it. An export would hold only what came before it and look whole"
        )),
    })?;
    if anchor.first_seq != 0 {
        return Err(DatasetError::Store(format!(
            "the log starts at record {}: a paged store's history is in its segments, so \
             export needs the whole paged directory (not supported yet)",
            anchor.first_seq
        )));
    }
    // A log a history purge rewrote keeps, below its floor, only the versions
    // a compaction left: a graph rebuilt as of a moment beneath it would be
    // no moment the directory saw.
    let floor = engram_log::Wal::read_history_floor(&wal).unwrap_or(0);
    if let Some(ts) = as_of.filter(|ts| *ts < floor) {
        return Err(DatasetError::Store(format!(
            "an export as of {ts} is beneath the log's history floor, {floor}: a history purge rewrote it, \
             keeping below the floor only the versions a compaction left; export as of {floor} or later"
        )));
    }
    let store = match (as_of, at_rest) {
        (_, Some(ar)) => recover_sealed(anchor, &entries, as_of, ar)?,
        (None, None) => Store::recover(&entries).map_err(|e| DatasetError::Store(format!("{e:?}")))?,
        (Some(ts), None) => {
            engram_store::replica::recover_to(&entries, ts).map_err(|e| DatasetError::Store(format!("{e:?}")))?
        }
    };
    let ts = store.now_ts();
    Ok((Graph::new(store, Realm(1), Namespace(1)), ts))
}

/// The store a log sealed at rest held — every record a keyed beacon covers,
/// or of those, the ones committed at or before `as_of` — replayed under
/// `at_rest`'s keys, which open every value sealed in it. A record no beacon
/// covers was never acknowledged — the tail of a batch a running server has
/// not synced, or what a writer without the keys appended — and is left
/// out, as the store's own open leaves it. A beacon that does not
/// authenticate under the keys is refused: they are not the directory's, or
/// its log was changed.
fn recover_sealed(
    anchor: engram_log::WalAnchor,
    entries: &[engram_log::Entry],
    as_of: Option<u64>,
    ar: Arc<AtRest>,
) -> Result<Store, DatasetError> {
    let mac = ar.beacon_mac().map_err(|e| {
        DatasetError::Keys(format!(
            "they hold no key for the store the directory is of ({e}): they are not the keys it was sealed under"
        ))
    })?;
    // Its beacons are checked over the chain its records hash to (ledger
    // L-2045), not over the hashes they carry.
    let run = engram_log::VerifiedRun::verify(anchor, entries)
        .map_err(|fault| DatasetError::Store(format!("the directory's log does not hash to its own chain: {fault}")))?;
    let walk = engram_log::walk_beacons(&run, &*mac).map_err(|f| {
        DatasetError::Keys(format!(
            "the log's beacon at record {} does not authenticate under them: they are not the keys the directory \
             was sealed under, or a writer without them changed its log",
            f.seq
        ))
    })?;
    if walk.covered == 0 && !entries.is_empty() {
        return Err(DatasetError::Store(
            "the log of a directory encrypted at rest carries no keyed beacon: nothing in it was acknowledged".into(),
        ));
    }
    let cut = as_of.map_or(entries.len(), |ts| entries.partition_point(|e| e.header.commit_ts <= ts));
    Store::recover_with(&entries[..cut.min(walk.covered)], Some(ar))
        .map_err(|e| DatasetError::Keys(format!("the directory's log does not replay under them: {e:?}")))
}

/// How a column is written, inferred from every value it holds.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum ColumnKind {
    Int,
    Float,
    Str,
    Bool,
    Vector(usize),
    FloatList,
    Json,
}

fn numbers(items: &[Value]) -> Option<Vec<f64>> {
    items
        .iter()
        .map(|x| match x {
            Value::Int(n) => Some(*n as f64),
            Value::Float(f) => Some(*f),
            _ => None,
        })
        .collect()
}

/// What the values of one column seen so far allow it to be written as
/// (the table in the module's documentation), one value at a time, so a
/// column is typed without its values held.
#[derive(Debug, Clone)]
pub(crate) struct KindSeen {
    any: bool,
    int: bool,
    num: bool,
    str: bool,
    bool: bool,
    /// Every value a list of numbers (or a vector), and the length of the
    /// first, and whether every one has it.
    lists: bool,
    first_len: Option<usize>,
    same_len: bool,
}

impl Default for KindSeen {
    fn default() -> KindSeen {
        KindSeen { any: false, int: true, num: true, str: true, bool: true, lists: true, first_len: None, same_len: true }
    }
}

/// The length of `v` as a list of numbers, if it is one.
fn number_list_len(v: &Value) -> Option<usize> {
    match v {
        Value::List(items) => numbers(items).map(|xs| xs.len()),
        Value::Vector(v) => Some(v.to_f64().len()),
        _ => None,
    }
}

impl KindSeen {
    /// One more value of the column.
    pub(crate) fn see(&mut self, v: &Value) {
        self.any = true;
        self.int &= matches!(v, Value::Int(_));
        self.num &= matches!(v, Value::Int(_) | Value::Float(_));
        self.str &= matches!(v, Value::Str(_));
        self.bool &= matches!(v, Value::Bool(_));
        if self.lists {
            match number_list_len(v) {
                Some(len) => {
                    let first = *self.first_len.get_or_insert(len);
                    self.same_len &= len == first;
                }
                None => self.lists = false,
            }
        }
    }

    /// How the column is written (the table in the module's documentation).
    pub(crate) fn kind(&self) -> ColumnKind {
        if !self.any {
            return ColumnKind::Str;
        }
        if self.int {
            return ColumnKind::Int;
        }
        if self.num {
            return ColumnKind::Float;
        }
        if self.str {
            return ColumnKind::Str;
        }
        if self.bool {
            return ColumnKind::Bool;
        }
        if self.lists {
            return match self.first_len {
                Some(first) if first > 0 && self.same_len => ColumnKind::Vector(first),
                _ => ColumnKind::FloatList,
            };
        }
        ColumnKind::Json
    }
}

/// Whether `v` is written in a column of `kind` as it is: what a column
/// typed before its values were written takes ([`ParquetRows`]).
pub(crate) fn fits(kind: &ColumnKind, v: &Value) -> bool {
    match kind {
        ColumnKind::Int => matches!(v, Value::Int(_)),
        ColumnKind::Float => matches!(v, Value::Int(_) | Value::Float(_)),
        ColumnKind::Str => matches!(v, Value::Str(_)),
        ColumnKind::Bool => matches!(v, Value::Bool(_)),
        ColumnKind::Vector(dim) => number_list_len(v) == Some(*dim),
        ColumnKind::FloatList => number_list_len(v).is_some(),
        ColumnKind::Json => true,
    }
}

/// The columns a dataset of nodes begins with, each node's own, before one
/// per property: its id, its element id and its labels.
pub(crate) const IDENTITY_COLUMNS: [&str; 3] = ["id", "element_id", "labels"];

/// The columns a dataset of relationships begins with, each relationship's
/// own, before one per property: its id, its element id, its type and the
/// ids of its start and end nodes.
pub(crate) const REL_IDENTITY_COLUMNS: [&str; 5] = ["id", "element_id", "type", "start_id", "end_id"];

/// The identity columns of a dataset of `of`.
pub(crate) fn identity_columns(of: engram_graph::export::ExportOf) -> &'static [&'static str] {
    match of {
        engram_graph::export::ExportOf::Nodes => &IDENTITY_COLUMNS,
        engram_graph::export::ExportOf::Relationships => &REL_IDENTITY_COLUMNS,
    }
}

/// The most one column of one batch may hold — bytes of text, or numbers of
/// a list column — as an Arrow column counts them, with 32-bit offsets: its
/// builder panics past them.
const MAX_BATCH_COLUMN: usize = i32::MAX as usize;

/// Column `name` of one batch would hold more than `max` of `what`.
fn too_large(name: &str, max: usize, what: &str) -> DatasetError {
    DatasetError::Format(format!(
        "column `{name}` holds more than {max} {what} in one batch of {DATASET_BATCH_ROWS} rows, more than an Arrow \
         column counts: leave it out of the export, or export the label as JSON lines from a running server"
    ))
}

/// Column `name` of `values`, as `kind` writes it; refused by name past
/// `max` ([`MAX_BATCH_COLUMN`], but in a test) bytes of text or numbers of a
/// list, before the builder would panic.
fn build_column(name: &str, kind: &ColumnKind, values: &[Option<&Value>], max: usize) -> Result<ArrayRef, DatasetError> {
    Ok(match kind {
        ColumnKind::Int => {
            let mut b = Int64Builder::with_capacity(values.len());
            for v in values {
                b.append_option(match v {
                    Some(Value::Int(n)) => Some(*n),
                    _ => None,
                });
            }
            Arc::new(b.finish())
        }
        ColumnKind::Float => {
            let mut b = Float64Builder::with_capacity(values.len());
            for v in values {
                b.append_option(match v {
                    Some(Value::Int(n)) => Some(*n as f64),
                    Some(Value::Float(f)) => Some(*f),
                    _ => None,
                });
            }
            Arc::new(b.finish())
        }
        ColumnKind::Str | ColumnKind::Json => {
            let mut b = StringBuilder::new();
            let mut held = 0usize;
            for v in values {
                let text = match v {
                    None => {
                        b.append_null();
                        continue;
                    }
                    Some(Value::Str(s)) if *kind == ColumnKind::Str => std::borrow::Cow::Borrowed(s.as_str()),
                    Some(other) => std::borrow::Cow::Owned(engram_cypher::json::to_json(other)),
                };
                held = held.saturating_add(text.len());
                if held > max {
                    return Err(too_large(name, max, "bytes of text"));
                }
                b.append_value(text);
            }
            Arc::new(b.finish())
        }
        ColumnKind::Bool => {
            let mut b = BooleanBuilder::with_capacity(values.len());
            for v in values {
                b.append_option(match v {
                    Some(Value::Bool(x)) => Some(*x),
                    _ => None,
                });
            }
            Arc::new(b.finish())
        }
        ColumnKind::Vector(dim) => {
            let mut b = FixedSizeListBuilder::new(Float32Builder::new(), *dim as i32);
            for v in values {
                match v.and_then(|v| match v {
                    Value::List(items) => numbers(items),
                    Value::Vector(v) => Some(v.to_f64()),
                    _ => None,
                }) {
                    Some(xs) => {
                        for x in xs {
                            b.values().append_value(x as f32);
                        }
                        b.append(true);
                    }
                    None => {
                        for _ in 0..*dim {
                            b.values().append_null();
                        }
                        b.append(false);
                    }
                }
            }
            Arc::new(b.finish())
        }
        ColumnKind::FloatList => {
            let mut b = ListBuilder::new(Float64Builder::new());
            let mut held = 0usize;
            for v in values {
                match v.and_then(|v| match v {
                    Value::List(items) => numbers(items),
                    Value::Vector(v) => Some(v.to_f64()),
                    _ => None,
                }) {
                    Some(xs) => {
                        held = held.saturating_add(xs.len());
                        if held > max {
                            return Err(too_large(name, max, "numbers"));
                        }
                        for x in xs {
                            b.values().append_value(x);
                        }
                        b.append(true);
                    }
                    None => b.append(false),
                }
            }
            Arc::new(b.finish())
        }
    })
}

/// What a dataset's row is, beside its id and its properties.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RowOf {
    /// A node, with its labels.
    Node(Vec<String>),
    /// A relationship: its type and the ids of its start and end nodes.
    Rel {
        /// Its type.
        rel_type: String,
        /// Its start node's id.
        start: u64,
        /// Its end node's id.
        end: u64,
    },
}

/// One node or relationship as a dataset holds it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DatasetRow {
    /// Its id.
    pub(crate) id: u64,
    /// What it is.
    pub(crate) of: RowOf,
    /// Its properties.
    pub(crate) props: BTreeMap<String, Value>,
    /// A node's imported identity (ledger L-2348), its `element_id` in place
    /// of `n:<id>`; `None` for every other row.
    pub(crate) element_id: Option<String>,
}

/// The types of a dataset's property columns, read one row at a time: each
/// column typed by every value it holds, without the values held.
#[derive(Debug, Default)]
pub(crate) struct ColumnTypes {
    seen: BTreeMap<String, KindSeen>,
}

impl ColumnTypes {
    /// One row's properties.
    pub(crate) fn see(&mut self, props: &BTreeMap<String, Value>) {
        for (k, v) in props {
            self.seen.entry(k.clone()).or_default().see(v);
        }
    }

    /// The property columns of a dataset of `of`: the properties `props`
    /// names, or every property any row carried, in name order — each typed
    /// by every value it held. `Err` names a property of the name of one of
    /// the identity columns ([`identity_columns`]), which would be a second
    /// column of it: Arrow writes two columns of one name, a reader refuses
    /// them or takes the first, and an import skips both.
    pub(crate) fn columns(&self, props: Option<&[String]>, of: engram_graph::export::ExportOf) -> Result<Vec<(String, ColumnKind)>, String> {
        let names: Vec<String> = match props {
            Some(p) => p.to_vec(),
            None => self.seen.keys().cloned().collect(),
        };
        if let Some(n) = names.iter().find(|n| identity_columns(of).contains(&n.as_str())) {
            return Err(n.clone());
        }
        Ok(names
            .into_iter()
            .map(|n| {
                let kind = self.seen.get(&n).map_or(ColumnKind::Str, KindSeen::kind);
                (n, kind)
            })
            .collect())
    }
}

/// The property columns of a dataset of `rows` of `of` ([`ColumnTypes::columns`]).
pub(crate) fn property_columns(
    rows: &[DatasetRow],
    props: Option<&[String]>,
    of: engram_graph::export::ExportOf,
) -> Result<Vec<(String, ColumnKind)>, String> {
    let mut types = ColumnTypes::default();
    for r in rows {
        types.see(&r.props);
    }
    types.columns(props, of)
}

/// `rows` as Arrow record batches of at most [`DATASET_BATCH_ROWS`] rows,
/// handed to `each` in order with the schema they share: the identity
/// columns of `of` ([`identity_columns`]), then one column per property of
/// `columns` ([`property_columns`], which names none of those). No rows are
/// one empty batch, so a writer is given the schema all the same.
pub(crate) fn each_batch(
    rows: &[DatasetRow],
    columns: &[(String, ColumnKind)],
    of: engram_graph::export::ExportOf,
    mut each: impl FnMut(&Arc<Schema>, RecordBatch) -> Result<(), DatasetError>,
) -> Result<(), DatasetError> {
    let chunks: Vec<&[DatasetRow]> = if rows.is_empty() {
        vec![rows]
    } else {
        rows.chunks(DATASET_BATCH_ROWS).collect()
    };
    let mut schema: Option<Arc<Schema>> = None;
    let identity = identity_columns(of);
    for chunk in chunks {
        let mut arrays = identity_arrays(chunk, of);
        for (n, kind) in columns {
            let values: Vec<Option<&Value>> = chunk.iter().map(|r| r.props.get(n)).collect();
            arrays.push(build_column(n, kind, &values, MAX_BATCH_COLUMN)?);
        }
        let sch = schema.get_or_insert_with(|| {
            let names = identity.iter().copied().chain(columns.iter().map(|(n, _)| n.as_str()));
            // The row's own columns hold a value in every row; a property's
            // holds a null where a row does not carry it.
            Arc::new(Schema::new(
                names
                    .zip(&arrays)
                    .enumerate()
                    .map(|(i, (n, a))| Field::new(n, a.data_type().clone(), i >= identity.len()))
                    .collect::<Vec<_>>(),
            ))
        });
        let batch = RecordBatch::try_new(Arc::clone(sch), arrays).map_err(fmt_err)?;
        each(sch, batch)?;
    }
    Ok(())
}

/// The identity columns of `chunk`, rows of `of`: a node's id, element id
/// (`n:<id>`) and labels; a relationship's id, element id (`r:<id>`), type,
/// start node and end node.
fn identity_arrays(chunk: &[DatasetRow], of: engram_graph::export::ExportOf) -> Vec<ArrayRef> {
    let mut ids = UInt64Builder::with_capacity(chunk.len());
    let mut els = StringBuilder::new();
    for r in chunk {
        ids.append_value(r.id);
        els.append_value(match (of, &r.element_id) {
            // A node's imported identity (ledger L-2348), which an import keeps.
            (engram_graph::export::ExportOf::Nodes, Some(imported)) => imported.clone(),
            (engram_graph::export::ExportOf::Nodes, None) => format!("n:{}", r.id),
            (engram_graph::export::ExportOf::Relationships, _) => format!("r:{}", r.id),
        });
    }
    let mut out: Vec<ArrayRef> = vec![Arc::new(ids.finish()), Arc::new(els.finish())];
    match of {
        engram_graph::export::ExportOf::Nodes => {
            // Every label a node carries, a list of strings, never null.
            let mut labels = ListBuilder::new(StringBuilder::new()).with_field(Field::new("item", DataType::Utf8, false));
            for r in chunk {
                if let RowOf::Node(ls) = &r.of {
                    for l in ls {
                        labels.values().append_value(l);
                    }
                }
                labels.append(true);
            }
            out.push(Arc::new(labels.finish()));
        }
        engram_graph::export::ExportOf::Relationships => {
            let mut types = StringBuilder::new();
            let (mut starts, mut ends) = (UInt64Builder::with_capacity(chunk.len()), UInt64Builder::with_capacity(chunk.len()));
            for r in chunk {
                match &r.of {
                    RowOf::Rel { rel_type, start, end } => {
                        types.append_value(rel_type);
                        starts.append_value(*start);
                        ends.append_value(*end);
                    }
                    RowOf::Node(_) => {
                        types.append_value("");
                        starts.append_value(0);
                        ends.append_value(0);
                    }
                }
            }
            out.push(Arc::new(types.finish()));
            out.push(Arc::new(starts.finish()));
            out.push(Arc::new(ends.finish()));
        }
    }
    out
}

/// The Parquet writer of a dataset: Snappy-compressed, a row group per batch
/// of [`DATASET_BATCH_ROWS`] rows — so what it holds unwritten is one batch,
/// never the file — and `metadata` in its footer.
fn parquet_writer<W: std::io::Write + Send>(
    out: W,
    schema: &Arc<Schema>,
    metadata: Option<Vec<parquet::file::metadata::KeyValue>>,
) -> Result<parquet::arrow::ArrowWriter<W>, DatasetError> {
    let props = parquet::file::properties::WriterProperties::builder()
        .set_compression(parquet::basic::Compression::SNAPPY)
        .set_max_row_group_row_count(Some(DATASET_BATCH_ROWS))
        .set_key_value_metadata(metadata)
        .build();
    parquet::arrow::ArrowWriter::try_new(out, Arc::clone(schema), Some(props)).map_err(fmt_err)
}

/// Write `rows` of `of` to `out` as one Parquet file, of the columns
/// [`each_batch`] gives them, with `metadata` in its footer; and return
/// `out`, the footer written.
pub(crate) fn write_parquet<W: std::io::Write + Send>(
    out: W,
    rows: &[DatasetRow],
    columns: &[(String, ColumnKind)],
    of: engram_graph::export::ExportOf,
    metadata: Option<Vec<parquet::file::metadata::KeyValue>>,
) -> Result<W, DatasetError> {
    let mut stream = ParquetRows::new(out, columns.to_vec(), of, metadata);
    stream.write(rows)?;
    stream.finish()
}

/// A Parquet file written as its rows come, its columns typed before them
/// ([`ColumnTypes`]): it holds one batch of rows at a time, and writes each
/// as a row group of its own.
pub(crate) struct ParquetRows<W: std::io::Write + Send> {
    out: Option<W>,
    writer: Option<parquet::arrow::ArrowWriter<W>>,
    columns: Vec<(String, ColumnKind)>,
    of: engram_graph::export::ExportOf,
    metadata: Option<Vec<parquet::file::metadata::KeyValue>>,
    rows: Vec<DatasetRow>,
}

impl<W: std::io::Write + Send> ParquetRows<W> {
    /// A file into `out` of the property `columns` of rows of `of`, with
    /// `metadata` in its footer.
    pub(crate) fn new(
        out: W,
        columns: Vec<(String, ColumnKind)>,
        of: engram_graph::export::ExportOf,
        metadata: Option<Vec<parquet::file::metadata::KeyValue>>,
    ) -> ParquetRows<W> {
        ParquetRows { out: Some(out), writer: None, columns, of, metadata, rows: Vec::new() }
    }

    /// The most rows it holds unwritten: one batch.
    pub(crate) const HELD: usize = DATASET_BATCH_ROWS;

    /// Take `row`. A value that does not fit the column it was typed into —
    /// or a property no column was typed for — is refused by name: the rows
    /// changed after their columns were typed.
    pub(crate) fn push(&mut self, row: DatasetRow) -> Result<(), DatasetError> {
        for (k, v) in &row.props {
            match self.columns.iter().find(|(n, _)| n == k) {
                Some((_, kind)) if fits(kind, v) => {}
                Some(_) => {
                    return Err(DatasetError::Format(format!(
                        "a value of `{k}` no longer fits the column it was typed into: the rows changed while they \
                         were exported. Export them again"
                    )));
                }
                None => {
                    return Err(DatasetError::Format(format!(
                        "`{k}` has a value no row held when the columns were typed, so the file has no column for \
                         it: the rows changed while they were exported. Export them again"
                    )));
                }
            }
        }
        self.rows.push(row);
        if self.rows.len() >= Self::HELD {
            self.flush()?;
        }
        Ok(())
    }

    /// Take every row of `rows`, a batch at a time.
    fn write(&mut self, rows: &[DatasetRow]) -> Result<(), DatasetError> {
        for chunk in rows.chunks(Self::HELD) {
            self.batch(chunk)?;
        }
        Ok(())
    }

    /// Write `rows` as one batch, opening the file at the first.
    fn batch(&mut self, rows: &[DatasetRow]) -> Result<(), DatasetError> {
        let (out, metadata, writer) = (&mut self.out, &mut self.metadata, &mut self.writer);
        each_batch(rows, &self.columns, self.of, |schema, batch| {
            if writer.is_none() {
                *writer = Some(parquet_writer(out.take().expect("one file"), schema, metadata.take())?);
            }
            let w = writer.as_mut().expect("opened");
            w.write(&batch).map_err(fmt_err)?;
            // A row group of its own, written out: the writer holds no rows
            // past the batch.
            w.flush().map_err(fmt_err)
        })
    }

    fn flush(&mut self) -> Result<(), DatasetError> {
        let rows = std::mem::take(&mut self.rows);
        self.batch(&rows)
    }

    /// Write what is held, and the footer; and return the file's `out`.
    pub(crate) fn finish(mut self) -> Result<W, DatasetError> {
        if !self.rows.is_empty() || self.writer.is_none() {
            self.flush()?;
        }
        self.writer.take().expect("each_batch hands over one batch at least").into_inner().map_err(fmt_err)
    }
}

/// Export the nodes of `label` in `data_dir` to `out` as `format`: the
/// properties named in `props`, or every property any of them carries. An
/// encrypted directory is judged by the keystore generated beside it, as
/// [`export_with`] judges it given no keys.
pub fn export(
    data_dir: &Path,
    out: &Path,
    label: &str,
    props: Option<&[String]>,
    as_of: Option<u64>,
    format: Format,
) -> Result<ExportReport, DatasetError> {
    export_with(data_dir, out, label, props, as_of, format, None)
}

/// [`export`], with the keys a `--config` names: their key table is the one
/// that says whether a directory whose marker is gone was encrypted at rest
/// ([`DatasetError::SealedWithoutMarker`]). `None` is the keystore generated
/// beside the directory. The export opens no key ring either way.
pub fn export_with(
    data_dir: &Path,
    out: &Path,
    label: &str,
    props: Option<&[String]>,
    as_of: Option<u64>,
    format: Format,
    keys: Option<&KeySettings>,
) -> Result<ExportReport, DatasetError> {
    refuse_sealed(data_dir, keys)?;
    refuse_output_inside(data_dir, out)?;
    let (graph, ts) = read_only_graph(data_dir, as_of)?;
    let rows = gather(&graph, label)?;
    let columns = property_columns(&rows, props, engram_graph::export::ExportOf::Nodes).map_err(|name| DatasetError::ReservedColumn { name })?;
    let file = std::fs::File::create(out)?;
    let columns_out = write_rows(file, &rows, &columns, format)?;
    Ok(ExportReport {
        rows: rows.len() as u64,
        columns: columns_out,
        as_of: ts,
    })
}

/// Whether `file` would be made inside `dir`: its parent, resolved, is in
/// the directory, resolved. One that cannot be resolved is not.
fn inside(dir: &Path, file: &Path) -> bool {
    let dir = std::fs::canonicalize(dir).ok();
    let parent = file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = std::fs::canonicalize(parent).ok();
    matches!((dir, parent), (Some(d), Some(p)) if p.starts_with(&d))
}

/// Never into the data directory: the output is created over whatever has
/// its name, and the names in there are the database's own files.
fn refuse_output_inside(data_dir: &Path, out: &Path) -> Result<(), DatasetError> {
    if inside(data_dir, out) {
        return Err(DatasetError::Store(format!(
            "{} is inside the data directory {}: an export is written over whatever has its name, \
             and the files in there are the database's own. Write it somewhere else",
            out.display(),
            data_dir.display()
        )));
    }
    Ok(())
}

/// The nodes of `label` in `graph`, in id order, each with its properties.
fn gather(graph: &Graph, label: &str) -> Result<Vec<DatasetRow>, DatasetError> {
    let ids = graph
        .nodes_by_label(Some(label))
        .map_err(|e| DatasetError::Store(e.to_string()))?;
    let mut rows: Vec<DatasetRow> = Vec::with_capacity(ids.len());
    for id in ids {
        // A node that cannot be read — a value it holds would not open — is
        // an export that is not whole, and says so: skipping it would write
        // a file that looks complete and is not.
        match graph.node(id) {
            Ok(Some(Value::Node { labels, props, .. })) => {
                // The node leaves under its imported identity where it has
                // one (ledger L-2348), so an import of the file keeps it.
                let element_id = graph
                    .imported_identity(id)
                    .map_err(|e| DatasetError::Store(format!("node {id}'s identity could not be read: {e}")))?;
                rows.push(DatasetRow { id, of: RowOf::Node(labels), props, element_id })
            }
            Ok(_) => {}
            Err(e) => return Err(DatasetError::Store(format!("node {id} could not be read: {e}"))),
        }
    }
    rows.sort_by_key(|r| r.id);
    Ok(rows)
}

/// Write `rows` to `file` as `format`, each node's own columns and then
/// `columns`; the names of the columns written, in order.
fn write_rows(file: std::fs::File, rows: &[DatasetRow], columns: &[(String, ColumnKind)], format: Format) -> Result<Vec<String>, DatasetError> {
    let of = engram_graph::export::ExportOf::Nodes;
    let mut columns_out: Vec<String> = IDENTITY_COLUMNS.iter().map(|c| c.to_string()).collect();
    columns_out.extend(columns.iter().map(|(n, _)| n.clone()));
    match format {
        Format::Parquet => {
            write_parquet(file, rows, columns, of, None)?;
        }
        Format::ArrowIpc => {
            let mut file = Some(file);
            let mut ipc_writer: Option<arrow_ipc::writer::FileWriter<std::fs::File>> = None;
            each_batch(rows, columns, of, |schema, batch| {
                if ipc_writer.is_none() {
                    ipc_writer = Some(
                        arrow_ipc::writer::FileWriter::try_new(file.take().expect("one file"), schema)
                            .map_err(fmt_err)?,
                    );
                }
                ipc_writer.as_mut().expect("opened").write(&batch).map_err(fmt_err)
            })?;
            if let Some(mut w) = ipc_writer {
                w.finish().map_err(fmt_err)?;
            }
        }
    }
    Ok(columns_out)
}

/// The keys `sec` opens `data_dir` with: its `[keys]`, or the keystore
/// generated beside the directory, where a server with none keeps it.
fn keys_of(sec: &SecurityConfig, data_dir: &Path) -> KeySettings {
    sec.keys.clone().unwrap_or_else(|| crate::at_rest::default_keys(data_dir))
}

/// [`export_with`] for a key holder (the owner's rule that a key holder keeps
/// a cleartext export; remediation plan L-1340): `data_dir` judged by the
/// keys `sec` names — its `[keys]`, or the keystore generated beside the
/// directory — and, encrypted at rest, opened with them. A directory in the
/// clear is exported as [`export_with`] exports it.
///
/// A directory encrypted at rest is read under its keys: every record of its
/// log a keyed beacon covers, its values opened as they are replayed, and a
/// log those keys do not authenticate refused ([`DatasetError::Keys`]). The
/// export is then the directory's values in the clear, so it is held to
/// what `open-export` holds an opened export to: written to `out`, a new
/// file only its owner may read from its first instant — never over one
/// already there, never in `data_dir` or a data directory the keys' table
/// records encrypted — and put on the audit trail `sec` places (`DATA.audit` beside the
/// directory, with no `[audit] dir`) before a byte of it is written: a trail
/// that refuses the record stops it, with nothing written
/// ([`DatasetError::Unrecorded`]). The key table is held while it runs, as a
/// keystore command holds it, so the trail has one writer: a server serving
/// these keys refuses it ([`DatasetError::Keys`]). A configuration that keeps
/// no trail reads the keys without holding them, beside a server. A property
/// encrypted as a column is not in the export (see the module
/// documentation).
///
/// A directory whose marker is gone, or whose opt-in to encryption at rest
/// was not finished, is refused as [`export_with`] refuses it, with or
/// without keys: a server would refuse to serve it.
pub fn export_keyed(
    data_dir: &Path,
    out: &Path,
    label: &str,
    props: Option<&[String]>,
    as_of: Option<u64>,
    format: Format,
    sec: &SecurityConfig,
) -> Result<ExportReport, DatasetError> {
    let keys = keys_of(sec, data_dir);
    match refuse_sealed(data_dir, Some(&keys)) {
        Ok(()) => return export_with(data_dir, out, label, props, as_of, format, Some(&keys)),
        Err(DatasetError::SealedStore) => {}
        Err(e) => return Err(e),
    }
    refuse_output_inside(data_dir, out)?;
    refuse_paged(data_dir)?;
    let recorded = sec.audit.enabled;
    let ring = crate::audit::existing_ring_in(&keys, Some(data_dir), recorded).map_err(|e| {
        DatasetError::Keys(if recorded {
            format!(
                "{e} (the export is recorded on the audit trail, and the key table is held while it is, so the \
                 trail has one writer: stop the server serving these keys first)"
            )
        } else {
            e
        })
    })?;
    // The trail is opened before anything is decrypted: one that refuses
    // stops the export with nothing read.
    let mut on_record = sec.clone();
    on_record.data_dir = Some(data_dir.to_path_buf());
    let trail = crate::audit::CommandTrail::open(&on_record, Arc::clone(&ring)).map_err(DatasetError::Unrecorded)?;
    let (graph, ts) = read_only_graph_under(data_dir, as_of, Some(AtRest::new(ring, Arc::new(crate::unix_ms))))?;
    let rows = gather(&graph, label)?;
    drop(graph);
    let columns = property_columns(&rows, props, engram_graph::export::ExportOf::Nodes).map_err(|name| DatasetError::ReservedColumn { name })?;
    let file = create_cleartext_output(out, data_dir, &keys)?;
    if let Some(mut t) = trail {
        if let Err(e) = t.record_before(exported(data_dir, out, label, rows.len() as u64)) {
            drop(file);
            let _ = std::fs::remove_file(out);
            return Err(DatasetError::Unrecorded(format!(
                "the audit trail did not take the record of this export, so nothing was written: {e}"
            )));
        }
    }
    // A file cut short is no export, and holds cleartext all the same.
    let columns_out = write_rows(file, &rows, &columns, format).inspect_err(|_| {
        let _ = std::fs::remove_file(out);
    })?;
    Ok(ExportReport {
        rows: rows.len() as u64,
        columns: columns_out,
        as_of: ts,
    })
}

/// What a key holder's export of `label` from `data_dir` to `out` puts on
/// the audit trail: the server-level act of decrypting the directory's
/// values into a file.
fn exported(data_dir: &Path, out: &Path, label: &str, rows: u64) -> engram_audit::AuditEvent {
    engram_audit::AuditEvent::Export(Box::new(engram_audit::ExportAccess {
        graph: engram_audit::SchemaName("1/1".into()),
        label: engram_audit::SchemaName(label.to_string()),
        rows,
        to: format!(
            "file {}, written in the clear by an offline export of {}, opened under its keys",
            out.display(),
            data_dir.display()
        ),
        decrypted: Vec::new(),
        statement: engram_audit::StatementDigest(engram_bolt::statement_digest("offline dataset export")),
    }))
}

/// Create the file a key holder's export writes in the clear: new — never
/// over a file already there — and readable by its owner only from its first
/// instant, as unlock material is ([`engram_keystore::create_owner_only`]:
/// mode 0600 on Unix, and on Windows a protected access control list that
/// takes nothing from its directory); and never in `data_dir` or in a data
/// directory the key table of `keys` records encrypted at rest or opting in,
/// among a database's own files. A file that others may reach all the same
/// is removed before a byte is written, and refused by name; so is one
/// where the table cannot say which directories it records.
fn create_cleartext_output(out: &Path, data_dir: &Path, keys: &KeySettings) -> Result<std::fs::File, DatasetError> {
    let table = keys.keystore.with_extension("table");
    let recorded = engram_keystore::recorded_sealed_directories(&table)
        .and_then(|mut dirs| {
            dirs.extend(engram_keystore::recorded_opt_ins(&table)?);
            Ok(dirs)
        })
        .map_err(|e| {
            DatasetError::Keys(format!(
                "the key table at {} could not say which data directories these keys serve, so the export, which \
                 is their data in the clear, is not written: {e}",
                table.display()
            ))
        })?;
    let dirs = std::iter::once(data_dir.to_path_buf()).chain(recorded.into_iter().map(std::path::PathBuf::from));
    for dir in dirs {
        if inside(&dir, out) {
            return Err(DatasetError::Store(format!(
                "{} is in the data directory {}: the export is the directory's data in the clear, and is never \
                 written among a database's own files. Write it somewhere else",
                out.display(),
                dir.display()
            )));
        }
    }
    let f = engram_keystore::create_owner_only(out).map_err(|e| {
        DatasetError::Io(std::io::Error::new(
            e.kind(),
            format!("{}: {e} (a cleartext export is written to a new file, never over one)", out.display()),
        ))
    })?;
    let others = match engram_keystore::others_with_access(out) {
        Ok(others) => others,
        Err(e) => vec![format!("unknown, as its access could not be read: {e}")],
    };
    if !others.is_empty() {
        drop(f);
        let _ = std::fs::remove_file(out);
        return Err(DatasetError::Store(format!(
            "{} would be open to others — {} — and the export is the directory's data in the clear. Write it in a \
             directory that is this account's alone",
            out.display(),
            others.join(", ")
        )));
    }
    Ok(f)
}

/// What `import` loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReport {
    /// Nodes created.
    pub rows: u64,
    /// The columns loaded as properties.
    pub columns: Vec<String>,
    /// Transactions committed.
    pub batches: u64,
}

/// One cell as a Cypher value; `None` for a null. The column's type was
/// checked by [`supported`] before any row was read.
fn cell(col: &dyn Array, i: usize) -> Option<Value> {
    if col.is_null(i) {
        return None;
    }
    let num_list = |child: ArrayRef| -> Option<Value> {
        let len = child.len();
        let mut out = Vec::with_capacity(len);
        for j in 0..len {
            match cell(child.as_ref(), j)? {
                Value::Int(n) => out.push(Value::Float(n as f64)),
                v @ Value::Float(_) => out.push(v),
                _ => return None,
            }
        }
        Some(Value::List(out.into()))
    };
    Some(match col.data_type() {
        DataType::Int8 => Value::Int(i64::from(col.as_primitive::<Int8Type>().value(i))),
        DataType::Int16 => Value::Int(i64::from(col.as_primitive::<Int16Type>().value(i))),
        DataType::Int32 => Value::Int(i64::from(col.as_primitive::<Int32Type>().value(i))),
        DataType::Int64 => Value::Int(col.as_primitive::<Int64Type>().value(i)),
        DataType::UInt8 => Value::Int(i64::from(col.as_primitive::<UInt8Type>().value(i))),
        DataType::UInt16 => Value::Int(i64::from(col.as_primitive::<UInt16Type>().value(i))),
        DataType::UInt32 => Value::Int(i64::from(col.as_primitive::<UInt32Type>().value(i))),
        DataType::UInt64 => Value::Int(i64::try_from(col.as_primitive::<UInt64Type>().value(i)).ok()?),
        DataType::Float32 => Value::Float(f64::from(col.as_primitive::<Float32Type>().value(i))),
        DataType::Float64 => Value::Float(col.as_primitive::<Float64Type>().value(i)),
        DataType::Utf8 => Value::Str(col.as_string::<i32>().value(i).to_string()),
        DataType::LargeUtf8 => Value::Str(col.as_string::<i64>().value(i).to_string()),
        DataType::Boolean => Value::Bool(col.as_boolean().value(i)),
        DataType::FixedSizeList(_, _) => return num_list(col.as_fixed_size_list().value(i)),
        DataType::List(_) => return num_list(col.as_list::<i32>().value(i)),
        DataType::LargeList(_) => return num_list(col.as_list::<i64>().value(i)),
        _ => return None,
    })
}

/// Whether a column's type loads: a scalar Cypher has, or a list of numbers.
fn supported(t: &DataType) -> bool {
    let scalar = |t: &DataType| {
        matches!(
            t,
            DataType::Int8
                | DataType::Int16
                | DataType::Int32
                | DataType::Int64
                | DataType::UInt8
                | DataType::UInt16
                | DataType::UInt32
                | DataType::UInt64
                | DataType::Float32
                | DataType::Float64
        )
    };
    match t {
        DataType::Utf8 | DataType::LargeUtf8 | DataType::Boolean => true,
        DataType::FixedSizeList(f, _) | DataType::List(f) | DataType::LargeList(f) => {
            scalar(f.data_type())
        }
        other => scalar(other),
    }
}

fn batches(input: &Path) -> Result<Box<dyn Iterator<Item = Result<RecordBatch, DatasetError>>>, DatasetError> {
    let mut magic = [0u8; 6];
    {
        use std::io::Read;
        let mut f = std::fs::File::open(input)?;
        let _ = f.read(&mut magic)?;
    }
    let file = std::fs::File::open(input)?;
    if &magic == b"ARROW1" {
        let r = arrow_ipc::reader::FileReader::try_new(file, None).map_err(fmt_err)?;
        return Ok(Box::new(r.map(|b| b.map_err(fmt_err))));
    }
    let r = parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(file)
        .map_err(fmt_err)?
        .with_batch_size(DATASET_BATCH_ROWS)
        .build()
        .map_err(fmt_err)?;
    Ok(Box::new(r.map(|b| b.map_err(fmt_err))))
}

/// Load `input` (Parquet or Arrow IPC, told apart by its magic) into
/// `data_dir` as nodes of `label`, one committed transaction per batch.
///
/// `plaintext` accepts that a directory holding no data is written in the
/// clear: without it such a directory — one a server would encrypt at rest
/// by default — is refused ([`DatasetError::FreshStoreWouldBeSealed`]). An
/// encrypted directory is judged by the keystore generated beside it, as
/// [`import_with`] judges it given no keys.
pub fn import(data_dir: &Path, input: &Path, label: &str, plaintext: bool) -> Result<ImportReport, DatasetError> {
    import_with(data_dir, input, label, plaintext, None)
}

/// [`import`], with the keys a `--config` names: their key table is the one
/// that says whether a directory whose marker is gone was encrypted at rest
/// ([`DatasetError::SealedWithoutMarker`]). `None` is the keystore generated
/// beside the directory.
pub fn import_with(
    data_dir: &Path,
    input: &Path,
    label: &str,
    plaintext: bool,
    keys: Option<&KeySettings>,
) -> Result<ImportReport, DatasetError> {
    // The server's own lock, taken BEFORE the directory is judged: an
    // import beside a running server would be a second writer on one log,
    // and a directory judged first could be changed by one before the lock
    // was held.
    std::fs::create_dir_all(data_dir)?;
    // Recorded as `pid N`, the form a lock's record takes. A crashed import
    // leaves a lock its kernel file lock proves gone, which the next start
    // takes over.
    let _lock = engram_store::dirlock::DirLock::acquire(data_dir, &format!("pid {}", std::process::id()))
        .map_err(|e| DatasetError::Store(e.to_string()))?;
    refuse_sealed(data_dir, keys)?;
    refuse_paged(data_dir)?;
    if !plaintext && !crate::at_rest::holds_data(data_dir) {
        return Err(DatasetError::FreshStoreWouldBeSealed);
    }
    let Some(input) = read_input(input)? else {
        return Ok(ImportReport::nothing());
    };
    let store = Store::open_wal(&data_dir.join(crate::backup::WAL_FILE))
        .map_err(|e| DatasetError::Store(format!("{e:?}")))?;
    load(store, input, label)
}

impl ImportReport {
    /// An import of a file that holds no batch.
    fn nothing() -> ImportReport {
        ImportReport {
            rows: 0,
            columns: Vec::new(),
            batches: 0,
        }
    }
}

/// A dataset file opened to be loaded: its first batch, the batches after
/// it, and the columns that load, by position and name.
struct Input {
    first: RecordBatch,
    rest: Box<dyn Iterator<Item = Result<RecordBatch, DatasetError>>>,
    loaded: Vec<(usize, String)>,
    /// The `element_id` column, where the file has one of strings: each
    /// node's element id in the store it came from, kept as its imported
    /// identity where it is not engram's own form (ledger L-2348).
    element_id: Option<usize>,
}

/// Open `input` and check every column before anything is written: `None`
/// for a file that holds no batch.
fn read_input(input: &Path) -> Result<Option<Input>, DatasetError> {
    let mut reader = batches(input)?;
    let Some(first) = reader.next().transpose()? else {
        return Ok(None);
    };
    let schema = first.schema();
    let mut loaded: Vec<(usize, String)> = Vec::new();
    let mut element_id = None;
    for (i, f) in schema.fields().iter().enumerate() {
        if f.name() == "element_id" && matches!(f.data_type(), DataType::Utf8 | DataType::LargeUtf8) {
            element_id = Some(i);
        }
        // The node's own columns, which name nodes of another store; and an
        // export's `labels`, every node's labels as a list of strings, which
        // a column of a property never is.
        let labels = f.name() == "labels"
            && matches!(f.data_type(), DataType::List(e) | DataType::LargeList(e) if matches!(e.data_type(), DataType::Utf8 | DataType::LargeUtf8));
        if labels || IDENTITY_COLUMNS[..2].contains(&f.name().as_str()) {
            continue;
        }
        if !supported(f.data_type()) {
            return Err(DatasetError::UnsupportedColumn {
                name: f.name().clone(),
                data_type: f.data_type().to_string(),
            });
        }
        loaded.push((i, f.name().clone()));
    }
    Ok(Some(Input {
        first,
        rest: reader,
        loaded,
        element_id,
    }))
}

/// Load `input` into `store` as nodes of `label`, one committed transaction
/// per batch: sealed as `store` seals.
fn load(store: Store, input: Input, label: &str) -> Result<ImportReport, DatasetError> {
    let Input {
        first,
        rest,
        loaded,
        element_id,
    } = input;
    // The clock every opener that commits to a store gives it (ledger
    // L-2522): an import's batches are commits as a server's are.
    let _ = store.set_latch_clock(engram_store::LatchClock::monotonic());
    let graph = Graph::new(store, Realm(1), Namespace(1));
    let labels = [label.to_string()];
    let mut report = ImportReport {
        rows: 0,
        columns: loaded.iter().map(|(_, n)| n.clone()).collect(),
        batches: 0,
    };
    for batch in std::iter::once(Ok(first)).chain(rest) {
        let batch = batch?;
        let txn = graph.open_txn();
        let (txn, res) = graph.with_txn(txn, || -> Result<u64, DatasetError> {
            for r in 0..batch.num_rows() {
                let mut props = BTreeMap::new();
                for (i, name) in &loaded {
                    if let Some(v) = cell(batch.column(*i).as_ref(), r) {
                        props.insert(name.clone(), v);
                    }
                }
                let id = graph
                    .create_node(&labels, &props)
                    .map_err(|e| DatasetError::Graph(e.to_string()))?;
                // The node keeps the element id it had in the store it came
                // from (a Neo4j export's), as its imported identity (ledger
                // L-2348): `elementId()` answers it and a seek finds it. An
                // engram export's own `n:<id>` names a node of another store
                // and is not kept, as before.
                if let Some(ix) = element_id {
                    if let Some(Value::Str(eid)) = cell(batch.column(ix).as_ref(), r) {
                        if engram_graph::identity::identity_refusal(&eid).is_none() {
                            graph
                                .adopt_identity(id, &eid)
                                .map_err(|e| DatasetError::Graph(e.to_string()))?;
                        }
                    }
                }
            }
            Ok(batch.num_rows() as u64)
        });
        let n = match res {
            Ok(n) => n,
            Err(e) => {
                graph.rollback_owned(txn);
                return Err(e);
            }
        };
        graph.commit_owned(txn).map_err(|e| match &e {
            engram_graph::GraphError::Store(engram_store::StoreError::Durability(_)) => DatasetError::OutcomeUnknown {
                batch: report.batches as usize + 1,
                rows: n,
                before: report.rows,
                why: e.to_string(),
            },
            _ => DatasetError::Graph(e.to_string()),
        })?;
        report.rows += n;
        report.batches += 1;
    }
    Ok(report)
}

/// [`import_with`] for a key holder (remediation plan L-1340): `data_dir`
/// judged by the keys `sec` names — its `[keys]`, or the keystore generated
/// beside the directory — and what is loaded sealed with them where a server
/// serving the directory with that configuration would seal it.
///
/// A directory encrypted at rest is opened as a server's boot opens it
/// ([`crate::at_rest::prepare`]), its key table held — a server serving
/// these keys refuses it ([`DatasetError::Keys`]) — and every value loaded
/// is sealed under its keys. A directory that holds no data is one a server
/// would encrypt at rest: it is encrypted first, as that server's first boot
/// encrypts it — its keys generated beside it where the configuration names
/// none — and then loaded, unless `plaintext` accepts it in the clear or the
/// configuration sets `at_rest = false`. A directory that holds plaintext
/// takes plaintext, as [`import_with`] loads it: its opt-in to encryption at
/// rest is a server's boot's to make. Every column of `input` is checked
/// before the directory is touched.
///
/// A directory whose marker is gone, or whose opt-in was not finished, is
/// refused as [`import_with`] refuses it, with or without keys.
pub fn import_keyed(
    data_dir: &Path,
    input: &Path,
    label: &str,
    plaintext: bool,
    sec: &SecurityConfig,
) -> Result<ImportReport, DatasetError> {
    std::fs::create_dir_all(data_dir)?;
    // The server's own lock, as `import_with` takes it, before the directory
    // is judged.
    let _lock = engram_store::dirlock::DirLock::acquire(data_dir, &format!("pid {}", std::process::id()))
        .map_err(|e| DatasetError::Store(e.to_string()))?;
    let keys = keys_of(sec, data_dir);
    let sealed = match refuse_sealed(data_dir, Some(&keys)) {
        Ok(()) => false,
        Err(DatasetError::SealedStore) => true,
        Err(e) => return Err(e),
    };
    refuse_paged(data_dir)?;
    let Some(input) = read_input(input)? else {
        return Ok(ImportReport::nothing());
    };
    let wal = data_dir.join(crate::backup::WAL_FILE);
    if !sealed && (plaintext || crate::at_rest::holds_data(data_dir)) {
        let store = Store::open_wal(&wal).map_err(|e| DatasetError::Store(format!("{e:?}")))?;
        return load(store, input, label);
    }
    let mut boot = sec.clone();
    boot.data_dir = Some(data_dir.to_path_buf());
    let decision = crate::at_rest::prepare(&boot, data_dir).map_err(DatasetError::Keys)?;
    if decision.held_plaintext {
        // Not reached: a directory in the clear that holds data took the
        // plaintext path above. Its opt-in is a server's boot's to make.
        return Err(DatasetError::Keys(format!(
            "{} holds plaintext, and its opt-in to encryption at rest is made by a server's boot: start the server on \
             it with these keys first",
            data_dir.display()
        )));
    }
    let store = Store::open_wal_with(&wal, decision.at_rest)
        .map_err(|e| DatasetError::Keys(format!("the directory's log does not open under them: {e:?}")))?;
    load(store, input, label)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A string, JSON or list column of one batch past what an Arrow column
    /// counts with its 32-bit offsets is refused by name before its builder
    /// would panic ("byte array offset overflow") — at 2 GiB of text, so here
    /// at a limit a test can reach.
    #[test]
    fn a_column_past_what_one_batch_counts_is_refused_by_name() {
        let text = Value::Str("abcd".into());
        let map = Value::Map(BTreeMap::from([("k".to_string(), Value::Int(1))]));
        let list = Value::List(vec![Value::Float(1.0), Value::Float(2.0)].into());
        for (kind, value, fits) in [
            (ColumnKind::Str, &text, 12),
            (ColumnKind::Json, &map, 3 * engram_cypher::json::to_json(&map).len()),
            (ColumnKind::FloatList, &list, 6),
        ] {
            let values = vec![Some(value), None, Some(value), Some(value)];
            let built = build_column("note", &kind, &values, fits).expect("it fits");
            assert_eq!((built.len(), built.null_count()), (4, 1), "{kind:?}");
            let e = build_column("note", &kind, &values, fits - 1).expect_err("one past what it counts");
            assert!(matches!(e, DatasetError::Format(_)) && e.to_string().contains("`note`"), "{kind:?}: {e}");
        }
    }

    /// A Parquet file streamed as its rows come types its columns first, from
    /// a walk of the same rows. A row whose value no longer fits the column
    /// it was typed into — or carries a property no column was typed for —
    /// was written after that walk, and is refused by name, never written as
    /// a null or as another type.
    #[test]
    fn a_value_that_no_longer_fits_its_typed_column_is_refused_by_name() {
        let row = |props: &[(&str, Value)]| DatasetRow {
            id: 1,
            of: RowOf::Node(vec!["P".to_string()]),
            props: props.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
            element_id: None,
        };
        let mut types = ColumnTypes::default();
        types.see(&row(&[("n", Value::Int(1))]).props);
        let columns = types.columns(None, engram_graph::export::ExportOf::Nodes).expect("columns");
        assert_eq!(columns, vec![("n".to_string(), ColumnKind::Int)]);
        let mut w = ParquetRows::new(Vec::new(), columns, engram_graph::export::ExportOf::Nodes, None);
        w.push(row(&[("n", Value::Int(2))])).expect("it fits");
        // Each case said as it is, in one sentence with no run of spaces: a
        // line continuation that lost its backslash put 26 in the message.
        for (props, said) in [
            (
                vec![("n", Value::Str("two".into()))],
                "the dataset file: a value of `n` no longer fits the column it was typed into: the rows changed \
                 while they were exported. Export them again",
            ),
            (
                vec![("n", Value::Int(3)), ("m", Value::Int(1))],
                "the dataset file: `m` has a value no row held when the columns were typed, so the file has no \
                 column for it: the rows changed while they were exported. Export them again",
            ),
        ] {
            let e = w.push(row(&props)).expect_err("a row written after the columns were typed");
            assert_eq!(e.to_string(), said);
            assert!(!e.to_string().contains("  "), "{e}");
        }
        let file = w.finish().expect("the rows that fit");
        assert!(file.starts_with(b"PAR1") && file.ends_with(b"PAR1"), "a whole Parquet file");
    }
}
