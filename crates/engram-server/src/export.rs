//! Exports the server writes to files (the security plan's NEW-11, "Export").
//!
//! # Where an export file goes
//!
//! `CALL engram.export.file(label, file, options)` writes a label's nodes to
//! a file on the server — or, with `{relationships: true}`, the relationships
//! of the type the first argument names. It is written only into the export
//! directory the configuration names (`[export] dir`), in the folder of its
//! own graph there (`dir/REALM/NAMESPACE`), by the
//! plain file name the call gives — no path, no `..`, never over a file already there —
//! and never into the data directory: the directory is refused at boot if it
//! is the data directory or inside it. With no `[export] dir` the call is
//! refused by name, and an export is streamed to the client instead
//! (`engram.export.nodes`, `engram.export.relationships`). The directory is
//! created readable by its owner only, and so is every file in it: mode
//! 0600 on Unix, and on Windows the directory's own owner-only list, which
//! its files take. A directory that
//! exists already is refused at boot, by name, unless it is its owner's
//! alone (`engram_keystore::others_with_access`).
//!
//! The call needs the `EXPORT` grant on the graph (the statement
//! authorization asks it), and reads the graph as `RETURN n` (or `RETURN r`)
//! does, under the session's key view, column grants and scope.
//!
//! # Two forms
//!
//! A file holds JSON lines by default — one JSON object per node — or, with
//! `{format: 'parquet'}`, a Parquet file for a data-science tool: one row per
//! node, the columns `engram-server export` writes (`id`, `element_id`,
//! `labels`, one per property, each typed by every value it holds;
//! [`crate::dataset`]), Snappy-compressed, the header below in its footer's
//! key-value metadata under `engram.export`. A property named after one of
//! the node's own columns would be a second column of that name, so a Parquet
//! export of one is refused by name — before the file is made when the call
//! names it, while the columns are typed otherwise — and the file given up:
//! the JSON lines keep it. The writer types its columns from a first walk of
//! the label and then writes the rows as the engine reads them, a row group
//! of [`crate::dataset::DATASET_BATCH_ROWS`] at a time, so it holds a batch
//! of rows, never the label. A relationship export is one object per
//! relationship — its type and the ids of its two ends with its properties —
//! or, as Parquet, a row of `id`, `element_id`, `type`, `start_id` and
//! `end_id` and one column per property.
//!
//! A file given up — refused part way, or unwound past by a panic in the
//! statement writing it — is removed, so the export directory keeps only
//! finished exports, which their audit records follow.
//!
//! # Sealed, by default
//!
//! A file is sealed under the graph's own key — the key its namespace's
//! values are sealed under at the realm's current generation — which the
//! file names in the clear, as a key id: realm, namespace, generation. Its
//! layout:
//!
//! ```text
//! "ENGREXP1" | realm u32 | namespace u32 | generation u32 | export id [16]
//! then records, each: length u32 | envelope
//!   record 0           the header: the form, the label (or of
//!                      relationships the type), properties, the
//!                      encrypted properties decrypted and left out (JSON)
//!   records 1..=n      one node each (JSON) — or one relationship each, or,
//!                      of a Parquet export, the Parquet file's bytes in
//!                      order, 64 KiB a part
//!   record n+1         the end: how many nodes (JSON)
//! ```
//!
//! All numbers big-endian. Every envelope is bound to the file's export id,
//! its place and its kind (header, node, relationship, part, end), so a
//! record moved within
//! a file or between files, and a file cut short, do not open as a whole
//! export. A key holder reads one with [`open_sealed_export`] —
//! `engram-server open-export FILE --config FILE`, under the `[keys]` it was
//! sealed with, printing JSON lines or, with `--out OUT`, writing what it
//! opened to a file of its own, as a Parquet export is always written: never
//! into a data directory those keys serve — and
//! a shred of the realm, or `DROP NAMESPACE`, takes the key, and every export
//! sealed under it, with it.
//!
//! A store that is not encrypted at rest holds no key to seal under: a
//! sealed export from one is refused, by name.
//!
//! # In the clear, when asked
//!
//! `{cleartext: true}` writes the file in the clear: one JSON object per
//! line, a header first and an end line last — or the Parquet file as it
//! is, whose footer is its end. The engine refuses it to a
//! session that would leave out an encrypted property it named, and this
//! module refuses it again before a byte is written
//! (`refuse_cleartext_unless_released`). Under `profile = "production"`
//! it is a weakened default: said in the log, and on the export's audit
//! record. Owner direction (2026-09-30): a key holder keeps a cleartext
//! export.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::{KeyEpoch, KeyId, Sealer};
use engram_cypher::Value;
use engram_graph::export::{ExportFile, ExportFormat, ExportOf, ExportSink, ExportWriter, ExportWritten};
use engram_key::{Namespace, Realm};
use engram_store::AtRest;

use crate::command_line::{Takes, arguments_taken};
use crate::config::{KeySettings, Profile, SecurityConfig};
use crate::export_places::{name_of, not_created, not_written};

/// The first bytes of a sealed export file.
pub const SEALED_MAGIC: &[u8; 8] = b"ENGREXP1";

/// The key a Parquet export's header is under in its footer's key-value
/// metadata.
pub const PARQUET_HEADER_KEY: &str = "engram.export";

/// The domain every envelope of a sealed export is bound under.
const BINDING_DOMAIN: &[u8] = b"engram-export-v1\0";

/// The kinds of record a sealed export holds, bound into each envelope.
const HEADER: u8 = 0;
const NODE: u8 = 1;
const END: u8 = 2;
/// A part of a Parquet export's file.
const PART: u8 = 3;
/// One relationship, of a relationship export.
const REL: u8 = 4;

/// The bytes of a Parquet file each part of a sealed one holds, the last
/// part excepted.
const PART_LEN: usize = 64 * 1024;

/// The fixed part of a sealed export file: magic, key id, export id.
const PREAMBLE_LEN: usize = 8 + 4 + 4 + 4 + 16;

/// The longest name an export file may be given.
const MAX_NAME: usize = engram_graph::export::FILE_NAME_MAX;

/// The server's export directory, as the engine's file exports are written
/// into it.
pub struct ServerExports {
    dir: PathBuf,
    data_dir: Option<PathBuf>,
    at_rest: Option<Arc<AtRest>>,
    production: bool,
    /// The list, for the folder of a database.
    databases: Option<Arc<crate::databases::Databases>>,
}

/// The sink for this server's file exports: `None` without an `[export]
/// dir`. The directory is created, owner-only, and refused when it is the
/// data directory or inside it, or when it was there already and lets anyone
/// but its owner in.
pub fn sink_for(sec: Option<&SecurityConfig>, at_rest: Option<Arc<AtRest>>) -> Result<Option<Arc<dyn ExportSink>>, String> {
    sink_of(sec, at_rest, None)
}

/// [`sink_for`], where `databases` says which graph is a database's.
pub(crate) fn sink_of(
    sec: Option<&SecurityConfig>,
    at_rest: Option<Arc<AtRest>>,
    databases: Option<Arc<crate::databases::Databases>>,
) -> Result<Option<Arc<dyn ExportSink>>, String> {
    let Some(sec) = sec else {
        return Ok(None);
    };
    let Some(dir) = sec.export_dir.clone() else {
        return Ok(None);
    };
    // Judged before anything is made: a directory refused is not left
    // behind inside the data directory.
    if let Some(data) = sec.data_dir.as_deref() {
        if inside(&dir, data) {
            return Err(format!(
                "[export] dir {} is the data directory {} or inside it: an export is a copy of the data outside \
                 the store, and is kept apart from it. Name a directory elsewhere",
                dir.display(),
                data.display()
            ));
        }
    }
    engram_keystore::create_dir_owner_only(&dir)
        .map_err(|e| format!("[export] dir {}: {e}", dir.display()))?;
    // A directory made here is its owner's alone; one that was there already
    // is taken as it is only if it is too.
    refuse_open_to_others(&dir, "or name a directory that does not exist yet, which the server makes so")?;
    Ok(Some(Arc::new(ServerExports {
        dir,
        data_dir: sec.data_dir.clone(),
        at_rest,
        production: sec.profile == Profile::Production,
        databases,
    })))
}

/// Refuse the export directory `dir` when anyone but its owner may use it:
/// every export file in it takes what it gives — on Windows a file has no
/// list of its own — and a directory others may write lets them remove or
/// replace a finished export. `instead` ends the refusal's advice.
fn refuse_open_to_others(dir: &Path, instead: &str) -> Result<(), String> {
    let others = engram_keystore::others_with_access(dir)
        .map_err(|e| format!("[export] dir {}: its access could not be read: {e}", dir.display()))?;
    if !others.is_empty() {
        return Err(format!(
            "[export] dir {} is open to others — {} — and an export holds a graph's data, sealed or in the \
             clear: the directory it goes into is its owner's alone. Make it readable and writable by this \
             account only (chmod 700; on Windows icacls DIR /inheritance:r /grant:r \"%USERNAME%:(OI)(CI)F\"), \
             {instead}",
            dir.display(),
            others.join(", ")
        ));
    }
    Ok(())
}

/// Whether `path` is `dir` or below it, as both resolve on disk — a `path`
/// that does not exist yet by the nearest of its ancestors that does, with
/// the rest of it after.
pub(crate) fn inside(path: &Path, dir: &Path) -> bool {
    let Ok(dir) = std::fs::canonicalize(dir) else {
        return false;
    };
    let mut rest = Vec::new();
    let mut at = path;
    loop {
        if let Ok(found) = std::fs::canonicalize(at) {
            let resolved = rest.iter().rev().fold(found, |p: PathBuf, c| p.join(c));
            return resolved.starts_with(&dir);
        }
        match (at.parent(), at.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                at = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
            }
            // A `..` below what exists cannot be resolved without making
            // it: taken as inside, so it is refused rather than made.
            _ => return true,
        }
    }
}

impl ServerExports {
    /// Where `file` goes: in its graph's folder of the export directory, by
    /// its name alone. A name that is a path, a hidden or special name, or
    /// one too long, is refused.
    fn place(&self, file: &ExportFile<'_>) -> Result<PathBuf, String> {
        let name = file.name;
        if !engram_graph::export::is_plain_file_name(name) {
            return Err(format!(
                "`{}` is not an export file name: a name of letters, digits, `.`, `-` and `_`, not starting or \
                 ending with `.`, not a device's name, of at most {MAX_NAME} characters — the file goes into the \
                 server's export directory, and nowhere else",
                name.escape_debug()
            ));
        }
        // As the directory is now, not as it was at boot: one opened to
        // others since would hand them this export, and every one before it.
        let closed = |dir: &Path| refuse_open_to_others(dir, "and export again");
        closed(&self.dir).map_err(|why| {
            engram_observe::log_error!("[engram-server] an export was refused: {why}");
            "the server's [export] dir is open to others, and takes no export until it is closed: the server's log \
             says to whom, and how to close it"
                .to_string()
        })?;
        let graph = self.databases.as_ref().map_or_else(|| file.ns.0.to_string(), |d| d.folder(file.realm, file.ns));
        Ok(crate::export_places::folder_of(&self.dir, (file.realm, graph.as_str()), name, closed)?.join(name))
    }
}

/// The refusal of a Parquet export of `of` of the property `name`, named as
/// one of the columns a Parquet export begins with
/// ([`crate::dataset::identity_columns`]).
fn identity_column_refused(name: &str, of: ExportOf) -> String {
    let (own, what) = match of {
        ExportOf::Nodes => ("an `id`, an `element_id` and a `labels` column of each node's own", "label"),
        ExportOf::Relationships => (
            "an `id`, an `element_id`, a `type`, a `start_id` and an `end_id` column of each relationship's own",
            "relationship type",
        ),
    };
    format!(
        "a Parquet export begins with {own}, and a property named `{}` would be a second column of that name: \
         export this {what} as JSON lines, which keep it, or leave it out with {{properties: [...]}}",
        name.escape_debug()
    )
}

/// The property of `names` a Parquet export of `of` would write as a second
/// column of one of its identity columns ([`crate::dataset::identity_columns`]).
fn identity_column<'a>(mut names: impl Iterator<Item = &'a String>, of: ExportOf) -> Option<&'a String> {
    names.find(|n| crate::dataset::identity_columns(of).contains(&n.as_str()))
}

impl ExportSink for ServerExports {
    fn create(&self, file: &ExportFile<'_>) -> Result<Box<dyn ExportWriter>, String> {
        let path = self.place(file)?;
        // Before the file is made: a property the call names is known now.
        if file.format == ExportFormat::Parquet {
            if let Some(name) = identity_column(file.properties.iter(), file.of) {
                return Err(identity_column_refused(name, file.of));
            }
        }
        if file.cleartext {
            create_cleartext_export(self, &path, file)
        } else {
            create_sealed_export(self, &path, file)
        }
    }
}

/// Options that create a file new — never over one already there —
/// readable by its owner only (the directory's list, on Windows). Each
/// writer opens its own with them, so the file-writer register sees which
/// form each writes.
fn owner_only_new(o: &mut std::fs::OpenOptions) -> &mut std::fs::OpenOptions {
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

/// What the header of either form says of the export, as JSON.
fn header_json(file: &ExportFile<'_>, sealed: bool) -> String {
    let names = |v: &[String]| Value::List(v.iter().cloned().map(Value::Str).collect::<Vec<_>>().into());
    let mut m = BTreeMap::new();
    m.insert("engramExport".to_string(), Value::Int(1));
    m.insert("format".to_string(), Value::Str(file.format.name().to_string()));
    m.insert("sealed".to_string(), Value::Bool(sealed));
    m.insert("realm".to_string(), Value::Int(i64::from(file.realm.0)));
    m.insert("namespace".to_string(), Value::Int(i64::from(file.ns.0)));
    // A relationship export names its type where a node export names its
    // label: what an opener reads to know which it holds.
    let named = match file.of {
        ExportOf::Nodes => "label",
        ExportOf::Relationships => "type",
    };
    m.insert(named.to_string(), Value::Str(file.label.to_string()));
    // The properties named, and only when some were: an export of every
    // property names none, and one naming only properties its scope denies
    // names an empty list — which the two once both said, as `[]`.
    if file.named {
        m.insert("properties".to_string(), names(file.properties));
    }
    m.insert("decrypted".to_string(), names(file.decrypted));
    m.insert("withheld".to_string(), names(file.withheld));
    engram_cypher::json::to_json(&Value::Map(m))
}

/// What closes either form: how many nodes it holds.
fn end_json(rows: u64) -> String {
    format!("{{\"engramExportEnd\":true,\"rows\":{rows}}}")
}

/// The file an export is writing, removed when it is dropped unfinished: a
/// writer given up by an error, or unwound past by a panic in the statement
/// writing it — one string column past what Arrow counts, a node that fails
/// to read — which would otherwise leave the file, sealed or in the clear,
/// in the export directory with no audit record. Each writer holds one after
/// its file, so the file is closed before it is removed.
struct Unfinished(Option<PathBuf>);

impl Unfinished {
    /// The file is finished, and stays.
    fn keep(&mut self) {
        self.0 = None;
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

// ─── Sealed ─────────────────────────────────────────────────────────────────

/// The binding of a sealed export's record `index` of `kind`.
fn binding(export_id: &[u8; 16], kind: u8, index: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(BINDING_DOMAIN.len() + 16 + 1 + 8);
    b.extend_from_slice(BINDING_DOMAIN);
    b.extend_from_slice(export_id);
    b.push(kind);
    b.extend_from_slice(&index.to_be_bytes());
    b
}

/// A key id as an export names it.
fn key_name(id: KeyId) -> String {
    format!(
        "the key of realm {}, namespace {}, generation {}",
        id.realm.0,
        id.ns.map_or(0, |n| n.0),
        id.epoch.0
    )
}

struct SealedWriter {
    out: std::io::BufWriter<std::fs::File>,
    path: PathBuf,
    sealer: Sealer,
    export_id: [u8; 16],
    /// The kind each record of an entity is bound as: [`NODE`], or [`REL`]
    /// of a relationship export.
    entity: u8,
    /// The records written after the header: the index of the last.
    records: u64,
    /// Removes the file unless [`SealedWriter::end`] finishes it; after
    /// `out`, so the file is closed first.
    unfinished: Unfinished,
}

impl SealedWriter {
    fn put(&mut self, kind: u8, index: u64, body: &[u8]) -> Result<(), String> {
        let env = self.sealer.seal_slice_bound(body, &binding(&self.export_id, kind, index));
        let bytes = env.as_bytes();
        // The frame's length is a u32: past it the export is refused, not
        // wrapped (ledger L-2402).
        let len = u32::try_from(bytes.len()).map_err(|_| {
            format!(
                "writing the export `{}`: a record of {} bytes is past what an export's frame holds (4 GiB)",
                name_of(&self.path),
                bytes.len()
            )
        })?;
        self.out
            .write_all(&len.to_be_bytes())
            .and_then(|()| self.out.write_all(bytes))
            .map_err(|e| not_written(&self.path, &e))
    }

    /// The next record after the header, of `kind`.
    fn next(&mut self, kind: u8, body: &[u8]) -> Result<(), String> {
        self.records += 1;
        let at = self.records;
        self.put(kind, at, body)
    }

    /// Close the file with the end that counts its `rows` nodes, and make it
    /// and its name durable — or remove it, when any of that fails.
    fn end(mut self, rows: u64) -> Result<ExportWritten, String> {
        let end = self.records + 1;
        if let Err(e) = self.put(END, end, end_json(rows).as_bytes()) {
            Box::new(self).abandon();
            return Err(e);
        }
        let key = key_name(self.sealer.key_id());
        let path = self.path.clone();
        let done = self
            .out
            .into_inner()
            .map_err(|e| e.into_error())
            .and_then(|f| f.sync_all())
            .and_then(|()| engram_log::sync_parent_dir(&path));
        // Not durable, so removed, as `unfinished` goes.
        if let Err(e) = done {
            return Err(not_written(&path, &e));
        }
        self.unfinished.keep();
        Ok(ExportWritten {
            path: path.display().to_string(),
            key: Some(key),
            note: None,
        })
    }
}

/// Create a sealed export at `path`, under the graph's own key at its
/// realm's current generation, and write its preamble and header; in the
/// form `file` asks.
fn create_sealed_export(exports: &ServerExports, path: &Path, file: &ExportFile<'_>) -> Result<Box<dyn ExportWriter>, String> {
    let Some(at_rest) = exports.at_rest.as_ref() else {
        return Err(
            "this store is not encrypted at rest, so it holds no key to seal an export under: give \
             `{cleartext: true}` (with EXPORT, and DECRYPT on what it holds encrypted), or stream it with \
             engram.export.nodes"
                .into(),
        );
    };
    let sealer = at_rest
        .ring()
        .sealer_in(file.realm, file.ns, crate::unix_ms())
        .map_err(|e| format!("the graph's key could not seal the export: {e}"))?;
    let mut export_id = [0u8; 16];
    engram_crypto::KeyRng::fill(&engram_crypto::SystemKeyRng::new(), &mut export_id)
        .map_err(|_| "the system's random generator is unavailable".to_string())?;
    let id = sealer.key_id();
    let f = owner_only_new(&mut std::fs::OpenOptions::new())
        .open(path)
        .map_err(|e| not_created(path, &e))?;
    let mut w = SealedWriter {
        out: std::io::BufWriter::new(f),
        path: path.to_path_buf(),
        sealer,
        export_id,
        entity: match file.of {
            ExportOf::Nodes => NODE,
            ExportOf::Relationships => REL,
        },
        records: 0,
        unfinished: Unfinished(Some(path.to_path_buf())),
    };
    let mut preamble = Vec::with_capacity(PREAMBLE_LEN);
    preamble.extend_from_slice(SEALED_MAGIC);
    preamble.extend_from_slice(&id.realm.0.to_be_bytes());
    preamble.extend_from_slice(&id.ns.map_or(0, |n| n.0).to_be_bytes());
    preamble.extend_from_slice(&id.epoch.0.to_be_bytes());
    preamble.extend_from_slice(&export_id);
    let started = w
        .out
        .write_all(&preamble)
        .map_err(|e| not_written(path, &e))
        .and_then(|()| w.put(HEADER, 0, header_json(file, true).as_bytes()));
    if let Err(e) = started {
        Box::new(w).abandon();
        return Err(e);
    }
    Ok(match file.format {
        ExportFormat::JsonLines => Box::new(w),
        ExportFormat::Parquet => Box::new(ParquetExport::new(ParquetTo::Sealed(w), file, true)),
    })
}

impl ExportWriter for SealedWriter {
    fn record(&mut self, json: &[u8]) -> Result<(), String> {
        self.next(self.entity, json)
    }

    fn finish(self: Box<Self>, rows: u64) -> Result<ExportWritten, String> {
        self.end(rows)
    }

    fn abandon(self: Box<Self>) {
        // Dropped unfinished: closed, and removed.
        drop(self);
    }
}

/// A Parquet file's bytes as they are written: sealed a part of
/// [`PART_LEN`] bytes at a time, each the next record of the export, bound
/// to its place; or into the cleartext file as they come.
enum ParquetBytes {
    Sealed { to: SealedWriter, buf: Vec<u8> },
    Clear(CleartextWriter),
}

impl ParquetBytes {
    fn of(to: ParquetTo) -> ParquetBytes {
        match to {
            ParquetTo::Sealed(to) => ParquetBytes::Sealed { to, buf: Vec::new() },
            ParquetTo::Clear(w) => ParquetBytes::Clear(w),
        }
    }

    /// Seal the first `len` bytes held as the next part.
    fn seal(to: &mut SealedWriter, buf: &mut Vec<u8>, len: usize) -> Result<(), String> {
        let rest = buf.split_off(len);
        let part = std::mem::replace(buf, rest);
        to.next(PART, &part)
    }

    /// Seal what is left, the file's last part, and hand back its writer.
    fn close(self) -> Result<ParquetTo, String> {
        match self {
            ParquetBytes::Sealed { mut to, mut buf } => {
                let len = buf.len();
                if len > 0 {
                    if let Err(e) = ParquetBytes::seal(&mut to, &mut buf, len) {
                        Box::new(to).abandon();
                        return Err(e);
                    }
                }
                Ok(ParquetTo::Sealed(to))
            }
            ParquetBytes::Clear(w) => Ok(ParquetTo::Clear(w)),
        }
    }

    /// The file's path.
    fn path(&self) -> PathBuf {
        match self {
            ParquetBytes::Sealed { to, .. } => to.path.clone(),
            ParquetBytes::Clear(w) => w.path.clone(),
        }
    }
}

impl Write for ParquetBytes {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match self {
            ParquetBytes::Sealed { to, buf } => {
                buf.extend_from_slice(bytes);
                while buf.len() >= PART_LEN {
                    ParquetBytes::seal(to, buf, PART_LEN).map_err(std::io::Error::other)?;
                }
                Ok(bytes.len())
            }
            ParquetBytes::Clear(w) => w.out.write(bytes),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            // A part is sealed whole, so a flush waits for the part to fill,
            // or for the file's close.
            ParquetBytes::Sealed { .. } => Ok(()),
            ParquetBytes::Clear(w) => w.out.flush(),
        }
    }
}

// ─── Parquet ────────────────────────────────────────────────────────────────

/// Where a Parquet export's file goes: sealed in parts, or in the clear.
enum ParquetTo {
    Sealed(SealedWriter),
    Clear(CleartextWriter),
}

impl ParquetTo {
    fn abandon(self) {
        match self {
            ParquetTo::Sealed(w) => Box::new(w).abandon(),
            ParquetTo::Clear(w) => Box::new(w).abandon(),
        }
    }
}

/// A Parquet export being written. A column's type is fixed by every value
/// it holds, so the columns are typed before the rows are written: the
/// engine hands the writer every row once to type them
/// ([`ExportWriter::types_columns`]), and then the rows, which it writes as
/// they come, a row group of [`crate::dataset::DATASET_BATCH_ROWS`] at a time
/// ([`crate::dataset::ParquetRows`]). Handed rows with no typing first, it
/// keeps them until its finish and writes the file whole, as
/// `engram-server export` does.
struct ParquetExport {
    state: ParquetState,
    /// The properties named, but those left out for want of `DECRYPT`, which
    /// would be columns of nulls; `None` for every property a row carries.
    columns: Option<Vec<String>>,
    /// Nodes, or relationships.
    of: ExportOf,
    /// The export's header, for the file's footer.
    header: String,
}

enum ParquetState {
    /// Every row kept until the finish: no typing came first.
    Kept { to: ParquetTo, rows: Vec<crate::dataset::DatasetRow> },
    /// The columns being typed.
    Typing { to: ParquetTo, types: crate::dataset::ColumnTypes },
    /// The rows being written.
    Writing(Box<crate::dataset::ParquetRows<ParquetBytes>>),
    /// Between two of the above, or given up.
    Gone,
}

impl ParquetExport {
    fn new(to: ParquetTo, file: &ExportFile<'_>, sealed: bool) -> ParquetExport {
        let columns = file
            .named
            .then(|| file.properties.iter().filter(|p| !file.withheld.contains(p)).cloned().collect());
        ParquetExport {
            state: ParquetState::Kept { to, rows: Vec::new() },
            columns,
            of: file.of,
            header: header_json(file, sealed),
        }
    }

    fn metadata(&self) -> Option<Vec<parquet::file::metadata::KeyValue>> {
        Some(vec![parquet::file::metadata::KeyValue::new(PARQUET_HEADER_KEY.to_string(), self.header.clone())])
    }

    /// The property columns, as `rows` (when kept) or the typing says.
    fn columns_of(&self, types: &crate::dataset::ColumnTypes) -> Result<Vec<(String, crate::dataset::ColumnKind)>, String> {
        types.columns(self.columns.as_deref(), self.of).map_err(|name| identity_column_refused(&name, self.of))
    }

    /// Take one row, as the state it is in takes it.
    fn row(&mut self, row: crate::dataset::DatasetRow) -> Result<(), String> {
        // At the first row that carries one, so a label's every row is not
        // read for a file that is not written.
        if let Some(name) = identity_column(row.props.keys(), self.of) {
            return Err(identity_column_refused(name, self.of));
        }
        match &mut self.state {
            ParquetState::Kept { rows, .. } => {
                rows.push(row);
                Ok(())
            }
            ParquetState::Writing(w) => w.push(row).map_err(|e| e.to_string()),
            ParquetState::Typing { .. } => Err("a row was handed to a Parquet export before its columns were typed".into()),
            ParquetState::Gone => Err("a row was handed to a Parquet export given up".into()),
        }
    }
}

impl ExportWriter for ParquetExport {
    fn record(&mut self, _json: &[u8]) -> Result<(), String> {
        Err("a Parquet export takes each row as its values, which type its columns, not as JSON".into())
    }

    fn node(&mut self, id: u64, labels: Vec<String>, props: BTreeMap<String, Value>) -> Result<(), String> {
        self.row(crate::dataset::DatasetRow { id, of: crate::dataset::RowOf::Node(labels), props, element_id: None })
    }

    // A node with an imported identity (ledger L-2348): the row's
    // `element_id` column carries it (`identity_arrays`), so an import of the
    // file keeps it.
    fn node_as(
        &mut self,
        id: u64,
        element_id: &str,
        labels: Vec<String>,
        props: BTreeMap<String, Value>,
    ) -> Result<(), String> {
        self.row(crate::dataset::DatasetRow {
            id,
            of: crate::dataset::RowOf::Node(labels),
            props,
            element_id: Some(element_id.to_string()),
        })
    }

    fn relationship(&mut self, rel: engram_graph::RelRow) -> Result<(), String> {
        let of = crate::dataset::RowOf::Rel { rel_type: rel.rel_type, start: rel.src, end: rel.dst };
        self.row(crate::dataset::DatasetRow { id: rel.id, of, props: rel.props, element_id: None })
    }

    fn types_columns(&self) -> bool {
        true
    }

    fn type_row(&mut self, props: &BTreeMap<String, Value>) -> Result<(), String> {
        if let Some(name) = identity_column(props.keys(), self.of) {
            return Err(identity_column_refused(name, self.of));
        }
        self.state = match std::mem::replace(&mut self.state, ParquetState::Gone) {
            ParquetState::Kept { to, rows } if rows.is_empty() => {
                ParquetState::Typing { to, types: crate::dataset::ColumnTypes::default() }
            }
            other => other,
        };
        match &mut self.state {
            ParquetState::Typing { types, .. } => {
                types.see(props);
                Ok(())
            }
            _ => Err("a Parquet export's columns were typed after its rows came".into()),
        }
    }

    fn typed(&mut self) -> Result<(), String> {
        let (to, types) = match std::mem::replace(&mut self.state, ParquetState::Gone) {
            ParquetState::Typing { to, types } => (to, types),
            // No row to type: every column of nulls, or none.
            ParquetState::Kept { to, rows } if rows.is_empty() => (to, crate::dataset::ColumnTypes::default()),
            other => {
                self.state = other;
                return Err("a Parquet export's columns were typed after its rows came".into());
            }
        };
        let columns = match self.columns_of(&types) {
            Ok(c) => c,
            Err(e) => {
                to.abandon();
                return Err(e);
            }
        };
        self.state = ParquetState::Writing(Box::new(crate::dataset::ParquetRows::new(
            ParquetBytes::of(to),
            columns,
            self.of,
            self.metadata(),
        )));
        Ok(())
    }

    fn finish(mut self: Box<Self>, rows: u64) -> Result<ExportWritten, String> {
        let bytes = match std::mem::replace(&mut self.state, ParquetState::Gone) {
            ParquetState::Writing(w) => w.finish(),
            ParquetState::Kept { to, rows: kept } => {
                let mut types = crate::dataset::ColumnTypes::default();
                for r in &kept {
                    types.see(&r.props);
                }
                let columns = match self.columns_of(&types) {
                    Ok(c) => c,
                    Err(e) => {
                        // Given up: its file goes as its writer does.
                        to.abandon();
                        return Err(e);
                    }
                };
                crate::dataset::write_parquet(ParquetBytes::of(to), &kept, &columns, self.of, self.metadata())
            }
            ParquetState::Typing { to, .. } => {
                to.abandon();
                return Err("a Parquet export finished before its columns were typed".into());
            }
            ParquetState::Gone => return Err("a Parquet export given up was finished".into()),
        };
        // An error leaves the bytes' writer inside the Parquet writer, which
        // goes with it: the file is closed and removed.
        let bytes = bytes.map_err(|e| format!("writing the Parquet file: {e}"))?;
        let path = bytes.path();
        match bytes.close().map_err(|e| not_written(&path, &e))? {
            ParquetTo::Sealed(w) => w.end(rows),
            ParquetTo::Clear(w) => w.close(),
        }
    }

    fn abandon(self: Box<Self>) {
        // Dropped unfinished: each writer's file is closed, and removed.
        drop(self);
    }
}

// ─── In the clear ───────────────────────────────────────────────────────────

/// Refuse a cleartext export file unless every condition for releasing the
/// graph's data in the clear holds: it was asked for (`{cleartext: true}`),
/// it lands outside the data directory, and — in a store sealed at rest — it
/// holds no encrypted property the statement could not decrypt among those
/// it named. The engine and the statement authorization hold the first and
/// the last already, and the `EXPORT` grant; this is the writer's own check,
/// made before a byte is written, and the refusal its register entry names.
fn refuse_cleartext_unless_released(exports: &ServerExports, path: &Path, file: &ExportFile<'_>) -> Result<(), String> {
    if !file.cleartext {
        return Err("a cleartext export was not asked for".into());
    }
    if let Some(data) = exports.data_dir.as_deref() {
        if path.parent().is_some_and(|p| inside(p, data)) {
            return Err("a cleartext export is never written into the data directory".into());
        }
    }
    let named_but_withheld: Vec<&String> = file
        .withheld
        .iter()
        .filter(|p| file.properties.contains(p))
        .collect();
    if exports.at_rest.is_some() && !named_but_withheld.is_empty() {
        return Err(format!(
            "a cleartext export holds every property it names decrypted, and the statement could not decrypt {:?}",
            named_but_withheld
        ));
    }
    Ok(())
}

struct CleartextWriter {
    out: std::io::BufWriter<std::fs::File>,
    path: PathBuf,
    note: Option<String>,
    /// Removes the file unless [`CleartextWriter::close`] finishes it; after
    /// `out`, so the file is closed first.
    unfinished: Unfinished,
}

impl CleartextWriter {
    fn line(&mut self, json: &[u8]) -> Result<(), String> {
        self.out
            .write_all(json)
            .and_then(|()| self.out.write_all(b"\n"))
            .map_err(|e| not_written(&self.path, &e))
    }

    /// Make the file and its name durable — or remove it, when that fails.
    fn close(mut self) -> Result<ExportWritten, String> {
        let path = self.path.clone();
        let note = self.note.take();
        let done = self
            .out
            .into_inner()
            .map_err(|e| e.into_error())
            .and_then(|f| f.sync_all())
            .and_then(|()| engram_log::sync_parent_dir(&path));
        // Not durable, so removed, as `unfinished` goes.
        if let Err(e) = done {
            return Err(not_written(&path, &e));
        }
        self.unfinished.keep();
        Ok(ExportWritten {
            path: path.display().to_string(),
            key: None,
            note,
        })
    }
}

/// Create a cleartext export at `path`, once
/// [`refuse_cleartext_unless_released`] passes it, in the form `file` asks,
/// and write its header line — of JSON lines; a Parquet file's header is in
/// its footer.
fn create_cleartext_export(exports: &ServerExports, path: &Path, file: &ExportFile<'_>) -> Result<Box<dyn ExportWriter>, String> {
    refuse_cleartext_unless_released(exports, path, file)?;
    let note = exports.production.then(|| {
        "a weakened default under profile = \"production\": the graph's data in the clear, outside the store's \
         encryption"
            .to_string()
    });
    if let Some(n) = &note {
        engram_observe::log_warn!(
            "[engram-server] WEAKENED: a cleartext export of graph {}/{} label `{}` is written to {}: {n}",
            file.realm.0,
            file.ns.0,
            // The statement chose the label, as any string it can carry, so
            // it is escaped (remediation gate G9). The file's name is
            // `place`'s, which holds letters, digits, `.`, `-` and `_` only.
            engram_observe::escape_for_log(file.label),
            path.display()
        );
    }
    let f = owner_only_new(&mut std::fs::OpenOptions::new())
        .open(path)
        .map_err(|e| not_created(path, &e))?;
    let mut w = CleartextWriter {
        out: std::io::BufWriter::new(f),
        path: path.to_path_buf(),
        note,
        unfinished: Unfinished(Some(path.to_path_buf())),
    };
    if file.format == ExportFormat::Parquet {
        return Ok(Box::new(ParquetExport::new(ParquetTo::Clear(w), file, false)));
    }
    if let Err(e) = w.line(header_json(file, false).as_bytes()) {
        Box::new(w).abandon();
        return Err(e);
    }
    Ok(Box::new(w))
}

impl ExportWriter for CleartextWriter {
    fn record(&mut self, json: &[u8]) -> Result<(), String> {
        self.line(json)
    }

    fn finish(mut self: Box<Self>, rows: u64) -> Result<ExportWritten, String> {
        if let Err(e) = self.line(end_json(rows).as_bytes()) {
            self.abandon();
            return Err(e);
        }
        self.close()
    }

    fn abandon(self: Box<Self>) {
        // Dropped unfinished: closed, and removed.
        drop(self);
    }
}

// ─── Opening a sealed export ────────────────────────────────────────────────

/// A sealed export, opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedExport {
    /// The graph's realm.
    pub realm: Realm,
    /// The graph's namespace.
    pub ns: Namespace,
    /// The key generation it was sealed under.
    pub epoch: KeyEpoch,
    /// The form it holds its nodes in.
    pub format: ExportFormat,
    /// Nodes, or relationships, as its header says.
    pub of: ExportOf,
    /// Its header: the form, the label (or the relationship type), the
    /// properties and the encrypted properties decrypted and left out, as
    /// JSON.
    pub header: String,
    /// One JSON object per node — or per relationship, of a relationship
    /// export — of an export of JSON lines; empty for a Parquet one.
    pub nodes: Vec<String>,
    /// The Parquet file, whole, of a Parquet export; empty for one of JSON
    /// lines.
    pub parquet: Vec<u8>,
    /// How many nodes (or relationships) it holds, as its end counts them.
    pub rows: u64,
}

/// Open the sealed export at `path` with the keys `keys` names, read only —
/// beside a running server. Every record must open, in its place, and the
/// file must end with the record that counts them: one cut short, or with a
/// record moved, is refused by name, and so is a Parquet export whose file
/// is not whole. The opening is not recorded: what an operator runs is
/// `engram-server open-export` ([`command_open`]), which records it.
pub fn open_sealed_export(path: &Path, keys: &KeySettings) -> Result<OpenedExport, String> {
    open_sealed_export_under(path, &*crate::audit::existing_ring(keys, false)?)
}

/// The form a sealed export's header names — JSON lines when it names none,
/// as the header of an export written before there was a choice says nothing
/// of it — and whether it holds nodes or, naming a `type`, relationships.
fn header_format(path: &Path, header: &str) -> Result<(ExportFormat, ExportOf), String> {
    let Ok(Value::Map(m)) = engram_cypher::json::from_json(header) else {
        return Err(format!("{} holds a header that is not an export's", path.display()));
    };
    let of = match (m.get("label"), m.get("type")) {
        (Some(Value::Str(_)), None) => ExportOf::Nodes,
        (None, Some(Value::Str(_))) => ExportOf::Relationships,
        _ => return Err(format!("{} holds a header that is not an export's", path.display())),
    };
    let format = match m.get("format") {
        None => ExportFormat::JsonLines,
        Some(Value::Str(f)) => ExportFormat::parse(f).ok_or_else(|| {
            format!("{} is an export in a form this server does not open (`{}`)", path.display(), f.escape_debug())
        })?,
        Some(_) => return Err(format!("{} holds a header that is not an export's", path.display())),
    };
    Ok((format, of))
}

/// How many rows the Parquet file `file` holds, as its footer counts them;
/// `None` for bytes that are not a whole Parquet file.
fn parquet_rows(file: &[u8]) -> Option<u64> {
    use parquet::file::metadata::{FooterTail, ParquetMetaDataReader};
    if file.get(..4)? != b"PAR1" {
        return None;
    }
    let tail_at = file.len().checked_sub(8)?;
    let tail = FooterTail::try_new(file[tail_at..].try_into().ok()?).ok()?;
    let meta_at = tail_at.checked_sub(tail.metadata_length())?;
    let meta = ParquetMetaDataReader::decode_metadata(&file[meta_at..tail_at]).ok()?;
    u64::try_from(meta.file_metadata().num_rows()).ok()
}

/// [`open_sealed_export`], under the key ring `ring`.
fn open_sealed_export_under(path: &Path, ring: &engram_crypto::KeyRing) -> Result<OpenedExport, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() < PREAMBLE_LEN || &bytes[..8] != SEALED_MAGIC {
        return Err(format!("{} is not a sealed export", path.display()));
    }
    let be = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4"));
    let (realm, ns, epoch) = (Realm(be(8)), Namespace(be(12)), KeyEpoch(be(16)));
    let export_id: [u8; 16] = bytes[20..36].try_into().expect("16");
    let dek = ring
        .key(KeyId::in_namespace(realm, ns, epoch))
        .map_err(|e| format!("the export's key (realm {}, namespace {}, generation {}): {e}", realm.0, ns.0, epoch.0))?;
    let text = |b: Vec<u8>| String::from_utf8(b).map_err(|_| format!("{} holds a record that is not text", path.display()));
    let mut at = PREAMBLE_LEN;
    let mut index = 0u64;
    let mut header: Option<(String, ExportFormat, ExportOf)> = None;
    let (mut nodes, mut parquet) = (Vec::new(), Vec::new());
    while at < bytes.len() {
        let Some(len) = bytes.get(at..at + 4).map(|_| be(at) as usize) else {
            return Err(format!("{} ends inside a record: it is not whole", path.display()));
        };
        at += 4;
        let Some(env) = bytes.get(at..at + len) else {
            return Err(format!("{} ends inside a record: it is not whole", path.display()));
        };
        at += len;
        // A record opens in one place only: its index, and its kind — the
        // header first, then the nodes (or the relationships), or the parts
        // of a Parquet file, until the end that counts them.
        let kinds: &[u8] = match &header {
            None => &[HEADER],
            Some((_, ExportFormat::JsonLines, ExportOf::Nodes)) => &[NODE, END],
            Some((_, ExportFormat::JsonLines, ExportOf::Relationships)) => &[REL, END],
            Some((_, ExportFormat::Parquet, _)) => &[PART, END],
        };
        let Some((kind, opened)) = kinds
            .iter()
            .find_map(|k| engram_crypto::open_bound(&dek, env, &binding(&export_id, *k, index)).ok().map(|s| (*k, s)))
        else {
            return Err(format!(
                "record {index} of {} does not open in its place under the export's key: the file was changed, or \
                 put together from another",
                path.display()
            ));
        };
        index += 1;
        let body = opened.into_exposed();
        match kind {
            HEADER => {
                let h = text(body)?;
                let (format, of) = header_format(path, &h)?;
                header = Some((h, format, of));
            }
            NODE | REL => nodes.push(text(body)?),
            PART => parquet.extend_from_slice(&body),
            _ => {
                if at != bytes.len() {
                    return Err(format!("{} holds records after its end", path.display()));
                }
                let (header, format, of) = header.expect("the header opens first");
                let rows = match format {
                    ExportFormat::JsonLines => nodes.len() as u64,
                    ExportFormat::Parquet => parquet_rows(&parquet)
                        .ok_or_else(|| format!("{} does not hold a whole Parquet file", path.display()))?,
                };
                if text(body)? != end_json(rows) {
                    return Err(format!("{} does not hold the nodes its end counts", path.display()));
                }
                return Ok(OpenedExport { realm, ns, epoch, format, of, header, nodes, parquet, rows });
            }
        }
    }
    Err(format!(
        "{} has no end record: it was cut short, or its writing never finished",
        path.display()
    ))
}

/// What the audit trail records of a sealed export `open-export` opened from
/// `path`, to standard output or to the file `out`: a data access, as the
/// export itself was — the graph, the label (or the relationship type), how
/// many rows, where they went, and the encrypted properties the file holds
/// decrypted.
fn opened_event(path: &Path, opened: &OpenedExport, out: Option<&Path>) -> engram_audit::AuditEvent {
    use engram_audit::SchemaName;
    let header = match engram_cypher::json::from_json(&opened.header) {
        Ok(Value::Map(m)) => m,
        _ => Default::default(),
    };
    // Named as the export's own record named it: the label, or the
    // relationship type as `[:TYPE]` (`export_subject`).
    let label = match (opened.of, header.get("label"), header.get("type")) {
        (ExportOf::Nodes, Some(Value::Str(l)), _) => engram_graph::export::export_subject(ExportOf::Nodes, l),
        (ExportOf::Relationships, _, Some(Value::Str(t))) => {
            engram_graph::export::export_subject(ExportOf::Relationships, t)
        }
        _ => String::new(),
    };
    let graph = format!("{}/{}", opened.realm.0, opened.ns.0);
    let decrypted = match header.get("decrypted") {
        Some(Value::List(ps)) => ps
            .iter()
            .filter_map(|p| match p {
                Value::Str(p) => Some(SchemaName(format!("{graph}/{p}"))),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    let key = key_name(KeyId::in_namespace(opened.realm, opened.ns, opened.epoch));
    let to = match out {
        None => format!("standard output of open-export, from sealed file {}, under {key}", path.display()),
        Some(o) => format!(
            "file {}, written by open-export from sealed file {}, under {key}",
            o.display(),
            path.display()
        ),
    };
    engram_audit::AuditEvent::Export(Box::new(engram_audit::ExportAccess {
        decrypted,
        graph: SchemaName(graph),
        label: SchemaName(label),
        rows: opened.rows,
        to,
        statement: engram_audit::StatementDigest(engram_bolt::statement_digest("open-export")),
    }))
}

/// Refuse to put what `open-export` opened at `out` where it must not go: in
/// a data directory, among the database's own files — it is the graph's data
/// in the clear, and would travel with a copy of an encrypted store. The
/// directories are the one `sec` names (`--data-dir`) and every one the key
/// table of `keys` records encrypted at rest, or opting in, by its canonical
/// path: the invocation the book gives names no data directory, and the keys
/// an export was sealed with are the keys of the store it came from. A table
/// that cannot say is a refusal. [`create_opened_output`] calls it before it
/// creates the file, and refuses as well a file anyone but its owner may
/// reach.
fn refuse_opened_output_unless_released(out: &Path, sec: &SecurityConfig, keys: &KeySettings) -> Result<(), String> {
    let parent = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let table = keys.keystore.with_extension("table");
    let recorded = engram_keystore::recorded_sealed_directories(&table)
        .and_then(|mut dirs| {
            dirs.extend(engram_keystore::recorded_opt_ins(&table)?);
            Ok(dirs)
        })
        .map_err(|e| {
            format!(
                "--out {}: the key table at {} could not say which data directories these keys serve, so nothing is \
                 written: {e}",
                out.display(),
                table.display()
            )
        })?;
    let data_dirs = sec.data_dir.iter().cloned().chain(recorded.into_iter().map(PathBuf::from));
    for data in data_dirs {
        if inside(parent, &data) {
            return Err(format!(
                "--out {} is in the data directory {}: an opened export is the graph's data in the clear, and is \
                 never written among the database's own files. Name a file elsewhere",
                out.display(),
                data.display()
            ));
        }
    }
    Ok(())
}

/// Create the file `open-export --out` writes what it opened to, once
/// [`refuse_opened_output_unless_released`] passes it: new — never over a
/// file already there — and readable by its owner only, mode 0600 on Unix.
/// On Windows it takes its directory's list: a file that list lets anyone but
/// its owner reach is removed before a byte is written, and refused by name.
fn create_opened_output(out: &Path, sec: &SecurityConfig, keys: &KeySettings) -> Result<std::fs::File, String> {
    refuse_opened_output_unless_released(out, sec, keys)?;
    let f = owner_only_new(&mut std::fs::OpenOptions::new())
        .open(out)
        .map_err(|e| format!("--out {}: {e}", out.display()))?;
    let others = match engram_keystore::others_with_access(out) {
        Ok(others) => others,
        Err(e) => vec![format!("unknown, as its access could not be read: {e}")],
    };
    if !others.is_empty() {
        drop(f);
        let _ = std::fs::remove_file(out);
        return Err(format!(
            "--out {} would be open to others — {} — and an opened export is the graph's data in the clear. Name a \
             file in a directory that is this account's alone",
            out.display(),
            others.join(", ")
        ));
    }
    Ok(f)
}

/// Open the sealed export at `path` as `open-export` does: under `keys`, and
/// on the record — to standard output, or to the new file `out`, which a
/// Parquet export needs. The audit trail `sec` places is opened BEFORE the
/// file is decrypted, and takes the opening's record before a line is
/// printed or a byte written, so a trail that refuses stops the run with
/// nothing shown — the rule of every offline tool that decrypts (the
/// security plan's NEW-11). What is refused before the record — a Parquet
/// export with no `out`, an `out` that may not be written — is not recorded.
/// The key table is held while it runs, as a keystore command holds it, so
/// the trail has one writer: a server serving these keys refuses it — and
/// held to the witness the data directory keeps, as a boot holds it (the
/// review of the R4 review's F157.b): a keys directory put back whole from
/// an older copy has every live realm, the audit key's among them, moved to
/// a fresh generation before the opening's record is sealed. A
/// configuration that keeps no trail opens the file read only, beside a
/// server.
fn open_on_the_record(
    path: &Path,
    sec: &SecurityConfig,
    keys: &KeySettings,
    out: Option<&Path>,
) -> Result<(OpenedExport, Option<std::fs::File>), String> {
    let recorded = sec.audit.enabled;
    let data = sec.data_dir.as_deref().filter(|d| d.is_dir());
    let ring = crate::audit::existing_ring_in(keys, data, recorded).map_err(|e| {
        if recorded {
            format!(
                "{e} (the opening is recorded on the audit trail, and the key table is held while it is, so the \
                 trail has one writer: stop the server serving these keys first)"
            )
        } else {
            e
        }
    })?;
    let trail = crate::audit::CommandTrail::open(sec, Arc::clone(&ring))?;
    let opened = open_sealed_export_under(path, &ring)?;
    if opened.format == ExportFormat::Parquet && out.is_none() {
        return Err(format!(
            "{} is a Parquet export, a binary file, and is not printed: give --out FILE, a new file to write it to",
            path.display()
        ));
    }
    let file = out.map(|o| create_opened_output(o, sec, keys)).transpose()?;
    if let Some(mut t) = trail {
        if let Err(e) = t.record_before(opened_event(path, &opened, out)) {
            if let (Some(f), Some(o)) = (file, out) {
                drop(f);
                let _ = std::fs::remove_file(o);
            }
            return Err(format!(
                "the audit trail did not take the record of this opening, so nothing was {}: {e}",
                if out.is_some() { "written" } else { "printed" }
            ));
        }
    }
    Ok((opened, file))
}

/// Write `opened` to `out`: its header, every node (or relationship) and its
/// end, one JSON object per line — or, of a Parquet export, the Parquet file.
fn write_opened(opened: &OpenedExport, out: &mut impl Write) -> std::io::Result<()> {
    if opened.format == ExportFormat::Parquet {
        return out.write_all(&opened.parquet);
    }
    writeln!(out, "{}", opened.header)?;
    opened.nodes.iter().try_for_each(|n| writeln!(out, "{n}"))?;
    writeln!(out, "{}", end_json(opened.rows))
}

/// The flags `open-export FILE` takes, each with a value after it.
/// [`command_open`] holds its command line to them before it reads any
/// (ledger L-1779): it read each by name and passed over the rest, so an
/// `--outt OUT` misspelt printed the export's cleartext instead of writing
/// it to the owner-only file `--out` names. The docs gate holds the table to
/// the flags [`command_open`] reads, both ways.
const OPEN_EXPORT_FLAGS: &[(&str, Takes)] =
    &[("--config", Takes::Value), ("--data-dir", Takes::Value), ("--out", Takes::Value)];

/// `engram-server open-export FILE [--config FILE] [--data-dir DATA] [--out
/// OUT]`: the sealed export FILE, opened under the configuration's `[keys]`
/// — or the keystore generated beside DATA — once the audit trail the
/// configuration places (`DATA.audit` beside DATA, without an `[audit] dir`)
/// has taken its record (`open_on_the_record`). Printed to standard output,
/// one JSON object per line, its header first; or with `--out` written to
/// OUT, a new file outside DATA and every data directory the keys' key table
/// records (`refuse_opened_output_unless_released`), as a Parquet export
/// must be. Returns the exit code, with the reason on standard error for any
/// but 0: 0 opened; 1 not opened (the export, its keys or the record refused
/// it, or the output could not be written); 2 for a usage error (no FILE, an
/// argument it does not take, a configuration that cannot be loaded, or no
/// keys to open it under). An argument it does not take — a flag other than
/// `--config`, `--data-dir` and `--out`, each with a value after it, a value
/// after `=`, a flag given twice
/// or with nothing after it, a FILE anywhere but first — is refused by name
/// before the configuration or the export is read, and nothing is printed,
/// written or recorded.
pub fn command_open(args: &[String]) -> i32 {
    // `open-export` stands before FILE, the second argument.
    if let Err(e) = arguments_taken("`open-export`", args, 2, &["FILE"], OPEN_EXPORT_FLAGS) {
        engram_observe::log_error!("[engram-server] {e}");
        return 2;
    }
    let value = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1));
    let Some(file) = args.first().filter(|a| !a.starts_with("--")) else {
        engram_observe::log_error!("[engram-server] open-export needs the export FILE");
        return 2;
    };
    let mut sec = match value("--config") {
        Some(c) => match SecurityConfig::load(Path::new(c)) {
            Ok(s) => s,
            Err(e) => {
                engram_observe::log_error!("[engram-server] open-export refused: {e}");
                return 2;
            }
        },
        None => SecurityConfig::default(),
    };
    let data = value("--data-dir").map(PathBuf::from);
    if sec.data_dir.is_none() {
        sec.data_dir.clone_from(&data);
    }
    let keys = sec.keys.clone().or_else(|| data.as_deref().map(crate::at_rest::default_keys));
    let Some(keys) = keys else {
        engram_observe::log_error!(
            "[engram-server] open-export refused: a sealed export opens only under the keys it was sealed with: \
             give --config with [keys], or --data-dir DATA for the keystore generated beside it"
        );
        return 2;
    };
    let out = value("--out").map(PathBuf::from);
    match open_on_the_record(Path::new(file), &sec, &keys, out.as_deref()) {
        Ok((opened, None)) => {
            if let Err(e) = write_opened(&opened, &mut std::io::stdout().lock()) {
                engram_observe::log_error!("[engram-server] open-export: writing standard output: {e}");
                return 1;
            }
            0
        }
        Ok((opened, Some(f))) => {
            let out = out.expect("a file is made for --out");
            let mut w = std::io::BufWriter::new(f);
            let written = write_opened(&opened, &mut w)
                .and_then(|()| w.into_inner().map_err(|e| e.into_error()))
                .and_then(|f| f.sync_all());
            if let Err(e) = written {
                let _ = std::fs::remove_file(&out);
                engram_observe::log_error!("[engram-server] open-export: writing {}: {e}", out.display());
                return 1;
            }
            0
        }
        Err(e) => {
            engram_observe::log_error!("[engram-server] open-export refused: {e}");
            1
        }
    }
}
