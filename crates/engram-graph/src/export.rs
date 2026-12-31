//! Exports: a label's nodes, or a relationship type's relationships, taken
//! out of the graph by a statement (the security plan's NEW-11, "Export").
//!
//! # What an export is
//!
//! Encryption must not take away the owner's ability to read their own data:
//! a key holder with the right grants can always get cleartext out. So an
//! export is a statement — `CALL engram.export.nodes(label, options)`,
//! `CALL engram.export.relationships(type, options)` or
//! `CALL engram.export.file(label, file, options)` — run under the session's
//! key view and column grants like any other, with encryption at rest
//! transparent to it. Each node is read as `RETURN n` reads it
//! ([`Graph::node`]), and each relationship as `RETURN r` does: an encrypted
//! property is in it, decrypted, only for a session holding `DECRYPT` on it,
//! and left out otherwise — the same rule as a query.
//!
//! A session held to a scope below the graph exports what its scope reads,
//! as `MATCH` reads it (`Graph::export_scope`): a label the scope denies, or
//! a relationship type it does not show, is refused by name; a label outside
//! those its roles are granted exports only those of its nodes that carry a
//! granted label, as `MATCH (n:Label)` binds them; a node it hides — or a
//! relationship with an end it hides — is left out; and a property it denies
//! is dropped from every row, as it is from a returned node, and is not
//! named among the properties left decrypted or withheld. A cleartext file
//! naming a property the scope denies is refused by name.
//!
//! - **To the client** (`engram.export.nodes`, `engram.export.relationships`):
//!   one row per node or relationship, in the clear, as any result is.
//! - **To a file on the server** (`engram.export.file`): one JSON object per
//!   node, or with `{format: 'parquet'}` a Parquet file of one row per node
//!   ([`ExportFormat`]); with `{relationships: true}` the first argument names
//!   a relationship type, and the file holds one JSON object — or Parquet row
//!   — per relationship of it ([`ExportOf`]). Written through the [`ExportSink`] the server
//!   installs — into its export directory, by a name the call gives. SEALED
//!   by default, under the graph's own key, which the file names;
//!   `{cleartext: true}` writes it in the clear, and is refused by name for a
//!   session that would leave out an encrypted property it asked for: a
//!   cleartext file holds every column it names decrypted, or is not
//!   written. The server's statement authorization asks the `EXPORT` grant
//!   on the graph of every call.
//!
//! Either walk reads its rows in id order — a label's membership rows, or
//! the graph's relationships — a part at a time, each part a range of at
//! most [`EXPORT_PART_SPAN`] ids that the store walks with a stop at one
//! chunk ([`EXPORT_CHUNK`]), so no walk holds more than one chunk of ids.
//! On a store whose tail holds writes, or that has more than one segment,
//! the store copies a part's whole range out of the tail and out of each
//! paged segment before that stop acts: a part copies at most a span of
//! rows from each, wherever the label's members lie, and a run of ids with
//! none of them costs a part per span, copying nothing.
//!
//! Every export is recorded ([`take_exports`]) for the adapter to put on the
//! audit trail as a data access, naming the encrypted properties that left
//! decrypted and where the rows went.
//!
//! # What is never written
//!
//! The engine writes no file. The sink is the server's, registered in the
//! file-writer register; a graph with none installed refuses a file export
//! by name.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::Value;
use engram_key::{KeyPrefix, Namespace, Realm};

use crate::access::AccessScope;
use crate::{Graph, GraphError, RelRow, RunError};

/// One node as an export takes it: its id, its labels and the properties
/// the session may read of those asked for.
pub type ExportedNode = (u64, Vec<String>, BTreeMap<String, Value>);

/// What one exported row holds, for the statement meter (ledger L-2056):
/// its labels and its properties, with their layout.
fn exported_bytes(labels: &[String], props: &BTreeMap<String, Value>) -> u64 {
    let labels: usize = labels.iter().map(|l| l.capacity() + std::mem::size_of::<String>()).sum();
    let props: usize = props
        .iter()
        .map(|(k, v)| k.capacity() + std::mem::size_of::<(String, Value)>() + v.heap_bytes())
        .sum();
    (std::mem::size_of::<ExportedNode>() + labels + props) as u64
}

/// Ids an export walks, reads and writes at a time: a file export of a label
/// holds one chunk's ids and nodes in memory, never the label's; a Parquet
/// file's sink holds a batch of rows besides ([`ExportFormat::Parquet`]). A
/// file export of a relationship type reads and writes a chunk at a time
/// too, but takes the type's relationships from its population — its ids
/// and ends, about 28 bytes a relationship, 60 while it is built — when one
/// serves: the one the shared cache keeps, or one it builds while the
/// type's relationships fit the statement's share of the row budget. Past
/// that, it walks every relationship of the graph a chunk of ids at a time.
/// An export to the client is not streamed:
/// `engram.export.nodes` and `engram.export.relationships` gather every row
/// of the label or type, with its properties, before the first is returned
/// (and the rows the call yields are a second copy of them as the statement
/// builds its result), held to the statement's row budget.
pub const EXPORT_CHUNK: usize = 4_096;

/// The most of the id space one part of an export's walk spans: four chunks
/// of ids ([`EXPORT_CHUNK`]). On a store whose tail holds writes, or that
/// has more than one segment, the store reads a part's range a window at a
/// time — out of the tail, and out of each paged segment — and the walk
/// takes its chunk from them, so this bounds what one part reads of each,
/// wherever the label's members lie: a label far from the first id, or
/// sparse in it, is read a part of at most this many ids at a time, and a
/// run of ids with none of it costs a part per this many ids, reading
/// nothing.
pub const EXPORT_PART_SPAN: usize = 4 * EXPORT_CHUNK;

/// The form a file export is written in: `{format: 'jsonl'}`, the default,
/// or `{format: 'parquet'}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExportFormat {
    /// One JSON object per node ([`node_json`]) or relationship
    /// ([`rel_json`]), as the sink takes each.
    #[default]
    JsonLines,
    /// An Apache Parquet file of one row per node (or relationship), for a
    /// data-science tool: the columns `engram-server export` writes, each
    /// typed by every value it holds. So its sink types the columns first
    /// ([`ExportWriter::types_columns`]): the export walks the label twice,
    /// the first time to type them, and the sink writes the rows as they
    /// come, a row group at a time. A value that no longer fits its column
    /// by the second walk — the label written meanwhile — gives the file up,
    /// refused by name.
    Parquet,
}

impl ExportFormat {
    /// The format named `name` (`jsonl` or `parquet`, in any case).
    pub fn parse(name: &str) -> Option<ExportFormat> {
        match name.to_ascii_lowercase().as_str() {
            "jsonl" => Some(ExportFormat::JsonLines),
            "parquet" => Some(ExportFormat::Parquet),
            _ => None,
        }
    }

    /// Its name, as the option and a file's header give it.
    pub fn name(self) -> &'static str {
        match self {
            ExportFormat::JsonLines => "jsonl",
            ExportFormat::Parquet => "parquet",
        }
    }
}

/// What an export takes out of the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExportOf {
    /// The nodes of a label.
    #[default]
    Nodes,
    /// The relationships of a type (`engram.export.relationships`, or
    /// `{relationships: true}` on a file).
    Relationships,
}

/// A file export as the sink is asked for it.
#[derive(Debug)]
pub struct ExportFile<'a> {
    /// The graph's realm.
    pub realm: Realm,
    /// The graph's namespace.
    pub ns: Namespace,
    /// The label exported — or, of relationships, their type.
    pub label: &'a str,
    /// Nodes, or relationships.
    pub of: ExportOf,
    /// The file's name, as the call gave it: a name in the sink's export
    /// directory, which the sink checks.
    pub name: &'a str,
    /// Written in the clear (`{cleartext: true}`) rather than sealed.
    pub cleartext: bool,
    /// The form it is written in (`{format: ...}`).
    pub format: ExportFormat,
    /// The properties named (`{properties: [...]}`) that the session's scope
    /// lets it read, when [`ExportFile::named`]; empty for every one when
    /// not.
    pub properties: &'a [String],
    /// Whether the call named its properties. Then `properties` is what the
    /// file holds of them, which is none when the scope denies every one
    /// named: an empty list read as every property would describe such a
    /// file as one of every property (the review of the follow-up L-1359).
    pub named: bool,
    /// The encrypted properties the rows hold decrypted.
    pub decrypted: &'a [String],
    /// The encrypted properties left out: the session holds no `DECRYPT` on
    /// them. Always empty for a cleartext file.
    pub withheld: &'a [String],
}

/// Where a file export went, as the sink reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportWritten {
    /// The file written.
    pub path: String,
    /// The key it is sealed under, named as a key id (`realm r, namespace n,
    /// generation e`), or `None` for a file in the clear.
    pub key: Option<String>,
    /// What the server says of it beside the record — a cleartext file under
    /// the production profile is a weakened default, and says so.
    pub note: Option<String>,
}

/// The names Windows gives to devices, in any directory and with any
/// extension: a file "named" one opens the device.
const DEVICE_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "lpt1",
    "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// The longest name a statement may give a file of the server's.
pub const FILE_NAME_MAX: usize = 200;

/// Whether `name` is a file's name alone, on every system the same: letters,
/// digits, `.`, `-` and `_`, neither begun nor ended by a `.`, no device's
/// name, of at most [`FILE_NAME_MAX`] characters. What a statement may name of
/// the server's files, to write one (`engram.export.file`) or to read one
/// (`LOAD CSV`).
#[must_use]
pub fn is_plain_file_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").to_ascii_lowercase();
    !name.is_empty()
        && name.len() <= FILE_NAME_MAX
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !DEVICE_NAMES.contains(&stem.as_str())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Where a server writes a file export: installed by the server
/// ([`Graph::set_export_sink`]), absent in an engine nobody gave one.
pub trait ExportSink: Send + Sync {
    /// Create the file `file` asks for, or refuse it, saying why.
    fn create(&self, file: &ExportFile<'_>) -> Result<Box<dyn ExportWriter>, String>;
}

/// One file export being written.
pub trait ExportWriter {
    /// Write one record: a node or a relationship, as a JSON object.
    fn record(&mut self, json: &[u8]) -> Result<(), String>;
    /// Take one node, as its values: what the engine calls for each node.
    /// The default writes it as one JSON object ([`node_json`]) through
    /// [`ExportWriter::record`]; a writer that keeps the values themselves —
    /// a Parquet file's, which types each column by every value it holds —
    /// takes them here.
    fn node(&mut self, id: u64, labels: Vec<String>, props: BTreeMap<String, Value>) -> Result<(), String> {
        self.record(node_json(id, labels, props).as_bytes())
    }
    /// Take one node that has an imported identity (ledger L-2348), which its
    /// `elementId` carries in place of `n:<id>`; the engine calls [`node`] for
    /// every other. The default writes the JSON object under that id; a
    /// writer that keeps the values themselves overrides this as it does
    /// [`node`].
    ///
    /// [`node`]: ExportWriter::node
    fn node_as(
        &mut self,
        id: u64,
        element_id: &str,
        labels: Vec<String>,
        props: BTreeMap<String, Value>,
    ) -> Result<(), String> {
        self.record(node_json_as(id, element_id, labels, props).as_bytes())
    }
    /// Take one relationship, as its values: what the engine calls for each
    /// relationship of a relationship export. The default writes it as one
    /// JSON object ([`rel_json`]) through [`ExportWriter::record`].
    fn relationship(&mut self, rel: RelRow) -> Result<(), String> {
        self.record(rel_json(rel).as_bytes())
    }
    /// Whether the writer types its columns from every row before it takes
    /// any: a Parquet file's, whose column is typed by every value it holds
    /// and fixed before its first row is written. The engine then walks the
    /// export twice — the first walk hands each row to
    /// [`ExportWriter::type_row`], then [`ExportWriter::typed`] — so the
    /// writer holds no more rows than it writes at a time. The default:
    /// no.
    fn types_columns(&self) -> bool {
        false
    }
    /// Take one row's properties in the walk that types the columns.
    fn type_row(&mut self, props: &BTreeMap<String, Value>) -> Result<(), String> {
        let _ = props;
        Ok(())
    }
    /// The walk that types the columns is over: the rows follow.
    fn typed(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// Close the file after `rows` records, so a reader can tell it whole.
    fn finish(self: Box<Self>, rows: u64) -> Result<ExportWritten, String>;
    /// Give the file up: what was written of it is removed.
    fn abandon(self: Box<Self>);
}

/// Where an export's rows went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportDestination {
    /// Streamed to the client, as a result.
    Client,
    /// A file on the server, sealed under `key`.
    SealedFile {
        /// The file.
        path: String,
        /// The key, named as a key id.
        key: String,
    },
    /// A file on the server, in the clear.
    CleartextFile {
        /// The file.
        path: String,
        /// What the server says of it (see [`ExportWritten::note`]).
        note: Option<String>,
    },
}

/// One export a statement made, for the audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRecord {
    /// The graph's realm.
    pub realm: Realm,
    /// The graph's namespace.
    pub ns: Namespace,
    /// The label exported — or, of relationships, their type.
    pub label: String,
    /// Nodes, or relationships.
    pub of: ExportOf,
    /// Nodes (or relationships) exported.
    pub rows: u64,
    /// Where they went.
    pub to: ExportDestination,
    /// The encrypted properties that left decrypted.
    pub decrypted: Vec<String>,
    /// The encrypted properties left out.
    pub withheld: Vec<String>,
}

impl ExportRecord {
    /// What was exported, as the audit trail names it ([`export_subject`]).
    pub fn subject(&self) -> String {
        export_subject(self.of, &self.label)
    }
}

/// An export of `name` — a label's nodes, or a relationship type's
/// relationships — as the audit trail names it: a relationship type as a
/// pattern names one, `[:TYPE]`, and a label as it is, or in backquotes
/// (a backquote in it doubled) when it holds `[`, `:`, `]` or a backquote.
/// So no two exports share a name: a label `[:PAID]` is `` `[:PAID]` ``,
/// never the type `PAID`, and a label and a type of one name are two
/// entries.
pub fn export_subject(of: ExportOf, name: &str) -> String {
    match of {
        ExportOf::Nodes if name.contains(['[', ':', ']', '`']) => format!("`{}`", name.replace('`', "``")),
        ExportOf::Nodes => name.to_string(),
        ExportOf::Relationships => format!("[:{name}]"),
    }
}

thread_local! {
    /// The exports the statement running on this thread has made.
    static EXPORTS: RefCell<Vec<ExportRecord>> = const { RefCell::new(Vec::new()) };
}

/// The exports made on this thread since the last call, oldest first: what
/// the adapter puts on the audit trail after each statement. Taken before a
/// statement too, so one that failed after an export cannot leave its record
/// to the next.
pub fn take_exports() -> Vec<ExportRecord> {
    EXPORTS.with(|e| std::mem::take(&mut *e.borrow_mut()))
}

fn record_export(r: ExportRecord) {
    EXPORTS.with(|e| e.borrow_mut().push(r));
}

/// The options the calls take: `properties` and, for a file, `cleartext`,
/// `format` and `relationships`.
pub(crate) struct ExportOptions {
    /// `{properties: [...]}`.
    pub(crate) properties: Option<Vec<String>>,
    /// `{cleartext: true}`.
    pub(crate) cleartext: bool,
    /// `{format: 'parquet'}`.
    pub(crate) format: ExportFormat,
    /// `{relationships: true}`: a file of a type's relationships.
    pub(crate) relationships: bool,
}

impl ExportOptions {
    /// Read `options` for the call `display`; `file` — whether `cleartext`,
    /// `format` and `relationships` are among its options.
    pub(crate) fn read(display: &str, options: Option<Value>, file: bool) -> Result<ExportOptions, RunError> {
        let mut out = ExportOptions {
            properties: None,
            cleartext: false,
            format: ExportFormat::default(),
            relationships: false,
        };
        let m = match options {
            None | Some(Value::Null) => return Ok(out),
            Some(Value::Map(m)) => m,
            Some(other) => {
                return Err(RunError::Semantic(format!(
                    "{display}: options must be a map, got {}",
                    other.type_name()
                )));
            }
        };
        for (k, v) in m {
            match (k.as_str(), v) {
                ("properties", Value::List(items)) => {
                    let mut names = Vec::with_capacity(items.len());
                    for i in items.iter().cloned() {
                        match i {
                            Value::Str(s) => names.push(s),
                            other => {
                                return Err(RunError::Semantic(format!(
                                    "{display}: `properties` lists property names, got {}",
                                    other.type_name()
                                )));
                            }
                        }
                    }
                    out.properties = Some(names);
                }
                ("cleartext", Value::Bool(b)) if file => out.cleartext = b,
                ("relationships", Value::Bool(b)) if file => out.relationships = b,
                ("format", Value::Str(f)) if file => {
                    out.format = ExportFormat::parse(&f).ok_or_else(|| {
                        RunError::Semantic(format!(
                            "{display}: `format: '{}'` is not a form an export file is written in (jsonl, parquet)",
                            f.escape_debug()
                        ))
                    })?;
                }
                (other, v) => {
                    return Err(RunError::Semantic(format!(
                        "{display}: `{other}: {}` is not an option ({})",
                        v.type_name(),
                        if file {
                            "properties: a list of names, cleartext: a boolean, format: 'jsonl' or 'parquet', \
                             relationships: a boolean"
                        } else {
                            "properties: a list of names"
                        }
                    )));
                }
            }
        }
        Ok(out)
    }
}

/// What an export holds of the graph's encrypted properties, for the
/// session running it.
struct Columns {
    /// Encrypted properties the rows hold decrypted.
    decrypted: Vec<String>,
    /// Encrypted properties left out.
    withheld: Vec<String>,
}

/// The id a row's body ends in, after the `width` bytes of its body prefix.
fn id_of(body: &[u8], width: usize) -> Option<u64> {
    body.get(width..).and_then(|b| <[u8; 8]>::try_from(b).ok()).map(u64::from_be_bytes)
}

/// A walk of the rows under one body prefix whose bodies end in an id — a
/// label's membership rows, the graph's relationships — in id order, a chunk
/// of ids at a time, as the running transaction sees them: its buffered puts
/// in, its buffered deletes out.
///
/// Each part is a range of the id space, `[from, from + window)`, walked
/// with a stop at [`EXPORT_CHUNK`] ids ([`engram_store::Store::for_each_key_range`]):
/// a part resumes where the last ended and is bounded where it ends, so it
/// pays for the rows in it. That bound is what a part copies, too: on a
/// store whose tail holds writes, or that has more than one segment, the
/// store copies the part's whole range out of the tail and out of each paged
/// segment before the stop can act. A span walk to the end of the label
/// would copy the rest of the label at every chunk, and a window left to
/// grow across a run of ids with no member would reach the label in a part
/// spanning all of it. So the window is never wider than
/// [`EXPORT_PART_SPAN`], and adapts within it so a part holds about a chunk:
/// a part whose chunk filled before its end sets the next part's window to
/// the ids that chunk spanned, and one that held less than half a chunk
/// doubles it — a sparse label is crossed in parts of the widest span, and
/// a gap costs a part per span of it, each copying nothing. The windows
/// stop at the last id the graph has minted ([`Graph::minted_end`]), so the
/// walk knows it has passed the last row without crossing the rest of the
/// id space; what lies past that end is taken in one last part, which holds
/// nothing, so a row there would still be walked.
pub(crate) struct IdWalk<'g> {
    graph: &'g Graph,
    prefix: &'g KeyPrefix,
    body: Vec<u8>,
    /// Where the next part starts; `None` once the walk has passed the last
    /// row.
    from: Option<u64>,
    /// How much of the id space the next part spans.
    window: u64,
    /// One past the last id the graph has minted of what is walked
    /// ([`Graph::minted_end`]): where the windows stop, so the walk never
    /// crosses the empty rest of the id space a window at a time.
    minted: u64,
    /// The transaction's buffered rows under the prefix, in id order: `true`
    /// for a put, `false` for a delete. Taken once — an export writes
    /// nothing, so they do not move while it walks.
    pending: Vec<(u64, bool)>,
}

impl<'g> IdWalk<'g> {
    pub(crate) fn new(graph: &'g Graph, prefix: &'g KeyPrefix, body: Vec<u8>, minted: u64) -> IdWalk<'g> {
        let width = body.len();
        let pending = graph
            .txn_pending(prefix, &body)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(b, put)| id_of(&b, width).map(|id| (id, put)))
            .collect();
        IdWalk {
            graph,
            prefix,
            body,
            from: Some(0),
            window: EXPORT_CHUNK as u64,
            minted,
            pending,
        }
    }

    fn key(&self, id: u64) -> Vec<u8> {
        let mut k = self.body.clone();
        k.extend_from_slice(&id.to_be_bytes());
        k
    }

    /// The next chunk of ids, ascending, at most [`EXPORT_CHUNK`] of them;
    /// empty once the walk has passed the last.
    pub(crate) fn next_chunk(&mut self) -> Result<Vec<u64>, RunError> {
        let width = self.body.len();
        while let Some(from) = self.from {
            // Below the minted end, a window; past it, the rest of the span
            // in one part, which holds nothing unless an id was put past the
            // counter — and then is walked all the same.
            let to = (from < self.minted).then(|| from.saturating_add(self.window).min(self.minted));
            let (lo, hi) = (self.key(from), to.map(|t| self.key(t)));
            let mut ids: Vec<u64> = Vec::new();
            let mut malformed = false;
            self.graph
                .store
                .for_each_key_range(self.prefix, &self.body, &lo, hi.as_deref(), u64::MAX, &mut |b| {
                    match id_of(b, width) {
                        Some(id) => ids.push(id),
                        None => malformed = true,
                    }
                    !malformed && ids.len() < EXPORT_CHUNK
                });
            if malformed {
                return Err(GraphError::Corrupt("an export walked a row whose body ends in no id".into()).into());
            }
            let committed = ids.len();
            // Counted where the ids are held: as the store hands a part's
            // back. A walk that took its ids any other way — the label
            // gathered whole, then cut into chunks — walks no part.
            engram_observe::counted!("graph.export id parts walked");
            engram_observe::counted!("graph.export ids walked", committed as u64);
            if committed > EXPORT_CHUNK {
                engram_observe::counted!("graph.export id parts past the chunk size");
            }
            let filled = committed == EXPORT_CHUNK;
            // Where this part ends, exclusive: past its last id when the chunk
            // filled first, else the window's end; `None` — the walk has
            // passed the last row.
            let mut end = if filled { ids.last().and_then(|l| l.checked_add(1)) } else { to };
            // The next part's window, from what the store held in this one:
            // a chunk that filled spans the next, so where the label is dense
            // a part is a chunk of ids wide; a part that held under half a
            // chunk doubles it, never past the span that bounds a part's copy.
            if filled {
                self.window = end.map_or(self.window, |e| e - from);
            } else if committed < EXPORT_CHUNK / 2 {
                self.window = self.window.saturating_mul(2).min(EXPORT_PART_SPAN as u64);
            }
            // The transaction's own rows in the part.
            let first = self.pending.partition_point(|(id, _)| *id < from);
            for &(id, put) in self.pending[first..].iter().take_while(|(id, _)| end.is_none_or(|e| *id < e)) {
                match (put, ids.binary_search(&id)) {
                    (true, Err(at)) => ids.insert(at, id),
                    (false, Ok(at)) => {
                        ids.remove(at);
                    }
                    _ => {}
                }
            }
            if ids.len() > EXPORT_CHUNK {
                ids.truncate(EXPORT_CHUNK);
                end = ids.last().and_then(|l| l.checked_add(1));
            }
            self.from = end;
            if !ids.is_empty() {
                return Ok(ids);
            }
        }
        Ok(Vec::new())
    }
}

impl Graph {
    /// Install (or, with `None`, remove) where this graph's file exports are
    /// written. The server installs its own, over its export directory.
    pub fn set_export_sink(&self, sink: Option<Arc<dyn ExportSink>>) {
        *self.export_sink.borrow_mut() = sink;
    }

    fn export_sink(&self) -> Option<Arc<dyn ExportSink>> {
        self.export_sink.borrow().clone()
    }

    /// The graph's encrypted properties an export of `properties` (every
    /// one, for `None`) holds decrypted and leaves out, for the statement on
    /// this thread. A property the statement's scope denies is in neither:
    /// it leaves the graph in no row, as it is in no returned node, so it is
    /// not decrypted — whatever `DECRYPT` the session holds — nor withheld
    /// for want of it, and the export's result, file and record do not name
    /// it to a session that may not read it, as `db.propertykeys` does not.
    fn export_columns(&self, properties: Option<&[String]>) -> Columns {
        let encrypted: BTreeSet<String> =
            crate::access::readable_names(self.column_catalog().columns.keys().cloned().collect())
                .into_iter()
                .collect();
        let hidden = self.withheld_names();
        let named = |p: &String| properties.is_none_or(|ps| ps.contains(p));
        Columns {
            decrypted: encrypted.iter().filter(|p| named(p) && !hidden.contains_key(*p)).cloned().collect(),
            withheld: encrypted.iter().filter(|p| named(p) && hidden.contains_key(*p)).cloned().collect(),
        }
    }

    /// The running statement's scope, as an export of `name` — a label's
    /// nodes, or a type's relationships — is held to it: as `MATCH` is.
    /// A label the scope denies, or a type it does not show, is refused by
    /// name: no entity of it is one the session may read. A label outside
    /// the labels a role is granted is not refused: its walk keeps the nodes
    /// that also carry a granted label, as `MATCH (n:Label)` binds them. The
    /// scope is returned when it shows only some nodes, for the walk to hold
    /// each node, and each relationship's two ends, to it; `None` when it
    /// shows them all. A property the scope denies is dropped from every row
    /// where the row is made (`materialise`), as from a returned node.
    fn export_scope(&self, display: &str, of: ExportOf, name: &str) -> Result<Option<Arc<AccessScope>>, RunError> {
        let Some(scope) = crate::access::current() else {
            return Ok(None);
        };
        let hidden = match of {
            ExportOf::Nodes => scope.labels.hidden.contains(name),
            ExportOf::Relationships => !scope.types.sees(&[name.to_string()]),
        };
        if hidden {
            engram_observe::sometimes!("access.a shape a restricted session cannot hold was refused", true);
            let (what, rows) = match of {
                ExportOf::Nodes => ("label", "nodes"),
                ExportOf::Relationships => ("relationship type", "relationships"),
            };
            return Err(RunError::Forbidden(format!(
                "{display}: this session may not read the {what} `{name}`, so none of its {rows} is exported"
            )));
        }
        Ok((!scope.labels.is_all()).then_some(scope))
    }

    /// One past the last id the graph has minted of `what` (`node`, `rel`):
    /// the counter `Graph::next_id` keeps at the end of what it has handed
    /// out — a reservation's end, so ids a session holds unused are below it
    /// too. `1`, the first id, before any is minted. A transaction's own
    /// entities are below it: an id is minted outside the transaction.
    pub(crate) fn minted_end(&self, what: &str) -> u64 {
        self.store
            .get(&self.kv, format!("next:{what}").as_bytes())
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map_or(1, u64::from_le_bytes)
    }

    /// Whether node `id` is one `scope` shows: its labels, read alone.
    pub(crate) fn export_sees_node(&self, scope: &AccessScope, id: u64) -> Result<bool, RunError> {
        Ok(match self.node_projected(id, &BTreeSet::new())? {
            Some(Value::Node { labels, .. }) => scope.labels.sees(&labels),
            _ => false,
        })
    }

    /// Every node of `label` the statement may read, read as `RETURN n`
    /// reads it, with only the properties named (every one, for `None`), a
    /// chunk at a time, in id order. `scope` — the statement's, when it shows
    /// only some nodes ([`Graph::export_scope`]): a node it hides is left out,
    /// as `MATCH (n:Label)` would not bind it.
    fn export_each(
        &self,
        label: &str,
        scope: Option<&AccessScope>,
        properties: Option<&[String]>,
        mut each: impl FnMut(u64, Vec<String>, BTreeMap<String, Value>) -> Result<(), RunError>,
    ) -> Result<u64, RunError> {
        // A label never seen has no members — and is not minted by a read.
        let Some(token) = self.token_peek("lbl:", &self.labels, label) else {
            return Ok(0);
        };
        let mut walk = IdWalk::new(self, &self.index, crate::membership_prefix(token), self.minted_end("node"));
        let mut rows = 0u64;
        loop {
            // A statement's checkpoint, once a chunk: an export of a large
            // label is stopped by a timeout or a RESET like any statement.
            crate::cancel::check()?;
            let chunk = walk.next_chunk()?;
            if chunk.is_empty() {
                return Ok(rows);
            }
            for id in chunk {
                let Some(Value::Node { labels, props, .. }) = self.node(id)? else {
                    continue;
                };
                if scope.is_some_and(|s| !s.labels.sees(&labels)) {
                    continue;
                }
                let props = match properties {
                    None => props,
                    Some(ps) => props.into_iter().filter(|(k, _)| ps.contains(k)).collect(),
                };
                each(id, labels, props)?;
                rows += 1;
            }
        }
    }

    /// Every relationship of `rel_type` the statement may read, read as
    /// `RETURN r` reads it, with only the properties named (every one, for
    /// `None`), a chunk at a time, in id order. `scope` — as for
    /// [`Graph::export_each`]: a relationship with an end the scope hides is
    /// left out, as a pattern binds a relationship only between two nodes it
    /// shows.
    ///
    /// The type's own relationships, with their ends, come from its
    /// population ([`Graph::rel_members`]), so only the type's records are
    /// read: the one the shared cache keeps current while nothing of the
    /// type's adjacency moves, which costs the export nothing more to hold,
    /// or, when none is current, one built by a walk of the graph's
    /// out-adjacency rows — every relationship's, its key alone, no record
    /// read — that holds the type's ids and ends and is kept for the next
    /// reader. It is built only when the type's relationships fit the
    /// statement's share of the row budget, as any statement holding rows in
    /// memory is held.
    ///
    /// There is no index of a type's relationships. Without a population —
    /// past that budget or the population's entry budget, or inside a
    /// transaction with buffered writes, whose relationships no shared
    /// population holds — the walk is of every relationship of the graph, a
    /// chunk of ids at a time, each told by its type and ends from a point
    /// read of its record: a small type in a large graph costs a read of
    /// every relationship.
    /// Either way another type's properties are never opened nor counted as
    /// read.
    fn export_each_rel(
        &self,
        rel_type: &str,
        scope: Option<&AccessScope>,
        properties: Option<&[String]>,
        mut each: impl FnMut(RelRow) -> Result<(), RunError>,
    ) -> Result<u64, RunError> {
        let Some(token) = self.token_peek("typ:", &self.types, rel_type) else {
            return Ok(0);
        };
        let mut emit = |id: u64, rows: &mut u64| -> Result<(), RunError> {
            let Some(rel) = self.rel(id)? else {
                return Ok(());
            };
            // Made as `RETURN r` makes it: a property the scope denies is
            // dropped on the way out.
            let Value::Rel { id, src, dst, rel_type, props } = rel.to_value() else {
                return Ok(());
            };
            let props = match properties {
                None => props,
                Some(ps) => props.into_iter().filter(|(k, _)| ps.contains(k)).collect(),
            };
            each(RelRow { id, src, dst, rel_type, props })?;
            *rows += 1;
            Ok(())
        };
        let types = [rel_type.to_string()];
        // Sized as a count of the type is: on a transaction's view of its
        // snapshot, from the adjacency table of the type it takes from its
        // graph, where its count store walks every row of the graph.
        let population = if let Some(held) = self.rel_members_held(&types) {
            engram_observe::counted!("graph.export relationship populations reused");
            Some(held)
        } else if crate::interp::budget_admits(
            self,
            usize::try_from(self.type_edge_count(&Some(vec![token]))).unwrap_or(usize::MAX),
        ) {
            self.rel_members(&types).map_err(RunError::Graph)?
        } else {
            engram_observe::counted!("graph.export relationship populations not built: past the row budget");
            None
        };
        if let Some((ids, _, ends)) = population {
            let mut rows = 0u64;
            for (ids, ends) in ids.chunks(EXPORT_CHUNK).zip(ends.chunks(EXPORT_CHUNK)) {
                crate::cancel::check()?;
                engram_observe::counted!("graph.export id parts walked");
                engram_observe::counted!("graph.export ids walked", ids.len() as u64);
                for (&id, &(src, dst)) in ids.iter().zip(ends) {
                    if let Some(s) = scope {
                        if !self.export_sees_node(s, src)? || !self.export_sees_node(s, dst)? {
                            continue;
                        }
                    }
                    emit(id, &mut rows)?;
                }
            }
            return Ok(rows);
        }
        let mut walk = IdWalk::new(self, &self.rels, Vec::new(), self.minted_end("rel"));
        let ends_only = BTreeSet::new();
        let mut rows = 0u64;
        loop {
            crate::cancel::check()?;
            let chunk = walk.next_chunk()?;
            if chunk.is_empty() {
                return Ok(rows);
            }
            for id in chunk {
                let Some(ends) = self.rel_projected(id, &ends_only)? else {
                    continue;
                };
                if ends.rel_type != rel_type {
                    continue;
                }
                if let Some(s) = scope {
                    if !self.export_sees_node(s, ends.src)? || !self.export_sees_node(s, ends.dst)? {
                        continue;
                    }
                }
                emit(id, &mut rows)?;
            }
        }
    }

    /// `engram.export.nodes(label, options)`: the nodes of `label`, as rows
    /// for the client — `(id, elementId, labels, properties)` — recorded as
    /// an export to the client.
    ///
    /// Every node is gathered, with its properties, before the first row is
    /// returned, so the call is held to the statement's row budget as any
    /// statement that materialises rows is: past its share, refused by name.
    /// The memory ceiling only admits a statement, and never stops one part
    /// way; without the budget one tenant's export of a large label would
    /// take the memory every session shares.
    pub(crate) fn export_to_client(
        &self,
        display: &str,
        label: &str,
        options: &ExportOptions,
    ) -> Result<Vec<ExportedNode>, RunError> {
        let scope = self.export_scope(display, ExportOf::Nodes, label)?;
        let columns = self.export_columns(options.properties.as_deref());
        let mut out = Vec::new();
        let mut held = crate::stmt_memory::Charge::new();
        let rows = self.export_each(label, scope.as_deref(), options.properties.as_deref(), |id, labels, props| {
            out.push((id, labels, props));
            crate::interp::held_check(self, &mut held, out.len(), || {
                out.last().map_or(0, |(_, l, p)| exported_bytes(l, p))
            })
        })?;
        self.record_to_client(label, ExportOf::Nodes, rows, columns);
        Ok(out)
    }

    /// `engram.export.relationships(type, options)`: the relationships of
    /// `rel_type`, for the client, recorded as an export to the client and
    /// held to the statement's row budget as [`Graph::export_to_client`] is.
    pub(crate) fn export_relationships_to_client(
        &self,
        display: &str,
        rel_type: &str,
        options: &ExportOptions,
    ) -> Result<Vec<RelRow>, RunError> {
        let scope = self.export_scope(display, ExportOf::Relationships, rel_type)?;
        let columns = self.export_columns(options.properties.as_deref());
        let mut out = Vec::new();
        let mut held = crate::stmt_memory::Charge::new();
        let rows = self.export_each_rel(rel_type, scope.as_deref(), options.properties.as_deref(), |rel| {
            out.push(rel);
            crate::interp::held_check(self, &mut held, out.len(), || {
                out.last().map_or(0, |r| exported_bytes(&[], &r.props) + r.rel_type.capacity() as u64)
            })
        })?;
        self.record_to_client(rel_type, ExportOf::Relationships, rows, columns);
        Ok(out)
    }

    fn record_to_client(&self, label: &str, of: ExportOf, rows: u64, columns: Columns) {
        record_export(ExportRecord {
            realm: self.realm(),
            ns: self.namespace(),
            label: label.to_string(),
            of,
            rows,
            to: ExportDestination::Client,
            decrypted: columns.decrypted,
            withheld: columns.withheld,
        });
        engram_observe::counted!("graph.exports streamed to the client");
    }

    /// `engram.export.file(label, file, options)`: the nodes of `label` — or,
    /// with `relationships`, the relationships of the type `label` names —
    /// written to the file `name` through the server's sink, sealed or — with
    /// `cleartext` — in the clear, in the `format` asked. Refused by name with
    /// no sink installed, for a label or type the session's scope hides, and,
    /// for a cleartext file, when the session would leave out a property it
    /// named, encrypted or denied by its scope: a cleartext file holds what
    /// it names, or is not written. A sink that types its columns first —
    /// a Parquet file's ([`ExportWriter::types_columns`]) — is handed every
    /// row twice, once to type them; one that keeps every row until its
    /// finish without that is held to the statement's row budget. Returns
    /// what was written and the record made of it.
    pub(crate) fn export_to_file(
        &self,
        display: &str,
        label: &str,
        name: &str,
        options: &ExportOptions,
    ) -> Result<ExportRecord, RunError> {
        let Some(sink) = self.export_sink() else {
            engram_observe::sometimes!("graph.a file export with no export directory was refused", true);
            return Err(RunError::Semantic(format!(
                "{display}: this server writes no export file: no export directory is configured ([export] dir). \
                 Stream the export to the client with engram.export.nodes or engram.export.relationships"
            )));
        };
        let of = if options.relationships { ExportOf::Relationships } else { ExportOf::Nodes };
        let scope = self.export_scope(display, of, label)?;
        let columns = self.export_columns(options.properties.as_deref());
        if options.cleartext && options.properties.is_some() && !columns.withheld.is_empty() {
            engram_observe::sometimes!("graph.a cleartext export of a column the session cannot decrypt was refused", true);
            return Err(RunError::Forbidden(format!(
                "{display}: a cleartext export holds every property it names decrypted, and this session holds no \
                 DECRYPT on {}: grant DECRYPT on {}, or leave {} out",
                list(&columns.withheld),
                if columns.withheld.len() == 1 { "it" } else { "them" },
                if columns.withheld.len() == 1 { "it" } else { "them" },
            )));
        }
        // The same rule for a property the scope denies: a cleartext file
        // holds every property it names, or is not written.
        if let (true, Some(named), Some(current)) = (options.cleartext, options.properties.as_ref(), crate::access::current()) {
            let denied: Vec<String> = named.iter().filter(|p| current.denied_props.contains(*p)).cloned().collect();
            if !denied.is_empty() {
                engram_observe::sometimes!("access.a use of a denied property was refused", true);
                return Err(RunError::Forbidden(format!(
                    "{display}: a cleartext export holds every property it names, and this session may not read {}: \
                     leave {} out",
                    list(&denied),
                    if denied.len() == 1 { "it" } else { "them" },
                )));
            }
        }
        // The properties named that the scope lets the session read: one it
        // denies is in no row, and so in no column of the file — a Parquet
        // export made it a column of nulls (the review of P-export-extensions).
        // A cleartext file naming one was refused above.
        let properties: Vec<String> = match (options.properties.as_ref(), crate::access::current()) {
            (Some(named), Some(scope)) => named.iter().filter(|p| !scope.denied_props.contains(*p)).cloned().collect(),
            (Some(named), None) => named.clone(),
            (None, _) => Vec::new(),
        };
        let file = ExportFile {
            realm: self.realm(),
            ns: self.namespace(),
            label,
            of,
            name,
            cleartext: options.cleartext,
            format: options.format,
            properties: &properties,
            named: options.properties.is_some(),
            decrypted: &columns.decrypted,
            withheld: &columns.withheld,
        };
        let mut writer = sink
            .create(&file)
            .map_err(|why| RunError::Semantic(format!("{display}: {why}")))?;
        let named = options.properties.as_deref();
        let refused = |why: String| RunError::Semantic(format!("{display}: {why}"));
        // A sink that types its columns first is handed every row once to
        // type them, so it need hold no more than it writes at a time.
        let typed = if writer.types_columns() {
            engram_observe::counted!("graph.exports walked first to type their columns");
            let typing = match of {
                ExportOf::Nodes => {
                    self.export_each(label, scope.as_deref(), named, |_, _, props| writer.type_row(&props).map_err(refused))
                }
                ExportOf::Relationships => {
                    self.export_each_rel(label, scope.as_deref(), named, |rel| writer.type_row(&rel.props).map_err(refused))
                }
            };
            typing.and_then(|_| writer.typed().map_err(refused))
        } else {
            Ok(())
        };
        let keeps_every_row = !writer.types_columns() && options.format == ExportFormat::Parquet;
        let written = typed.and_then(|()| match of {
            ExportOf::Nodes => {
                let mut held = 0usize;
                let mut charge = crate::stmt_memory::Charge::new();
                self.export_each(label, scope.as_deref(), named, |id, labels, props| {
                    let bytes = if keeps_every_row { exported_bytes(&labels, &props) } else { 0 };
                    // A node with an imported identity leaves under it
                    // (ledger L-2348).
                    match self.imported_identity(id)? {
                        Some(element_id) => writer.node_as(id, &element_id, labels, props).map_err(refused)?,
                        None => writer.node(id, labels, props).map_err(refused)?,
                    }
                    // A sink that keeps every node until its finish holds
                    // the label in memory, as an export to the client does,
                    // and without the budget one tenant's export of a large
                    // label would take the memory every session shares.
                    if keeps_every_row {
                        held += 1;
                        crate::interp::held_check(self, &mut charge, held, || bytes)
                    } else {
                        Ok(())
                    }
                })
            }
            ExportOf::Relationships => {
                let mut held = 0usize;
                let mut charge = crate::stmt_memory::Charge::new();
                self.export_each_rel(label, scope.as_deref(), named, |rel| {
                    let bytes = if keeps_every_row {
                        exported_bytes(&[], &rel.props) + rel.rel_type.capacity() as u64
                    } else {
                        0
                    };
                    writer.relationship(rel).map_err(refused)?;
                    if keeps_every_row {
                        held += 1;
                        crate::interp::held_check(self, &mut charge, held, || bytes)
                    } else {
                        Ok(())
                    }
                })
            }
        });
        let rows = match written {
            // A file is whole only at its finish: one of a graph that went while it was
            // written is given up, not left behind the drop.
            Ok(_) if self.mark().goes() => {
                writer.abandon();
                engram_observe::counted!("graph.a file export of a graph that went was given up");
                return Err(RunError::Cancelled);
            }
            Ok(rows) => rows,
            Err(e) => {
                writer.abandon();
                return Err(e);
            }
        };
        let done = writer.finish(rows).map_err(|why| RunError::Semantic(format!("{display}: {why}")))?;
        let to = match done.key {
            Some(key) => ExportDestination::SealedFile { path: done.path, key },
            None => ExportDestination::CleartextFile {
                path: done.path,
                note: done.note,
            },
        };
        let record = ExportRecord {
            realm: self.realm(),
            ns: self.namespace(),
            label: label.to_string(),
            of,
            rows,
            to,
            decrypted: columns.decrypted,
            withheld: columns.withheld,
        };
        record_export(record.clone());
        engram_observe::counted!("graph.exports written to a file");
        Ok(record)
    }
}

/// A node as an export writes it: one JSON object.
pub fn node_json(id: u64, labels: Vec<String>, props: BTreeMap<String, Value>) -> String {
    node_json_as(id, &format!("n:{id}"), labels, props)
}

/// [`node_json`] under the element id the node leaves under: its imported
/// identity where it has one (ledger L-2348).
pub fn node_json_as(id: u64, element_id: &str, labels: Vec<String>, props: BTreeMap<String, Value>) -> String {
    let mut m = BTreeMap::new();
    m.insert("id".to_string(), Value::Int(id as i64));
    m.insert("elementId".to_string(), Value::Str(element_id.to_string()));
    m.insert("labels".to_string(), Value::List(labels.into_iter().map(Value::Str).collect::<Vec<_>>().into()));
    m.insert("properties".to_string(), Value::Map(props));
    engram_cypher::json::to_json(&Value::Map(m))
}

/// A relationship as an export writes it: one JSON object — its id and
/// element id, its type, the ids of its start and end nodes, and its
/// properties.
pub fn rel_json(rel: RelRow) -> String {
    let mut m = BTreeMap::new();
    m.insert("id".to_string(), Value::Int(rel.id as i64));
    m.insert("elementId".to_string(), Value::Str(format!("r:{}", rel.id)));
    m.insert("type".to_string(), Value::Str(rel.rel_type));
    m.insert("startId".to_string(), Value::Int(rel.src as i64));
    m.insert("endId".to_string(), Value::Int(rel.dst as i64));
    m.insert("properties".to_string(), Value::Map(rel.props));
    engram_cypher::json::to_json(&Value::Map(m))
}

/// `a`, `a and b`, `a, b and c`, each in backquotes.
fn list(names: &[String]) -> String {
    let quoted: Vec<String> = names.iter().map(|n| format!("`{n}`")).collect();
    match quoted.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}
