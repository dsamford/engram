//! The constants of the C ABI: what `include/engram.h` calls `ENGRAM_*`.
//!
//! # Why they live in one file, in one shape
//!
//! The header is not written by hand. `cargo xtask capi-abi` renders it from
//! this crate's source by a text scan, and a constant reaches it only by
//! being here, written as `pub const ENGRAM_NAME: type = literal;` under its
//! `///` comment — which becomes the C comment. A constant computed from
//! another, or declared anywhere else, is one the gate refuses rather than
//! guess a value for.
//!
//! A value here is part of the ABI exactly as a function's signature is: the
//! gate's snapshot records it, and changing one is a major version.

// ── The ABI's own version ───────────────────────────────────────────────

/// The ABI's major version. A program built against one major version does
/// not run against another: a function was removed or its signature changed.
pub const ENGRAM_ABI_MAJOR: u32 = 0;

/// The ABI's minor version. Within one major version, a higher minor only
/// adds: a program built against a lower one runs unchanged.
pub const ENGRAM_ABI_MINOR: u32 = 2;

/// The longest label `engram_session_authenticate_from` takes for a
/// client, in bytes: the library's `MAX_CLIENT_LABEL_BYTES`.
pub const ENGRAM_MAX_CLIENT_LABEL_BYTES: u32 = 256;

/// The status of a call that did what it was asked. Every other status is an
/// `ENGRAM_ERR_*` code.
pub const ENGRAM_OK: i32 = 0;

/// The deepest a value nests in Engram Value Encoding 1: no value the
/// library hands out opens more containers than this (a list, a map and a
/// structure each open one), and a parameter that does is refused. A decoder
/// that recurses is safe to this depth.
pub const ENGRAM_MAX_DEPTH: u32 = 64;

/// How long `engram_database_close` waits for running statements when the
/// program has no opinion: thirty seconds, in milliseconds.
pub const ENGRAM_DEFAULT_CLOSE_GRACE_MS: u64 = 30000;

// ── Encodings ───────────────────────────────────────────────────────────

/// Engram Value Encoding 1 in full: every value is encoded so that nothing
/// about it is lost — a path stays a path, a peer keeps its realm, a zoned
/// instant keeps its offset and its zone, a vector its coordinate type. The
/// default.
pub const ENGRAM_ENC_FULL: u32 = 0;

/// The bytes a Bolt 5 driver is sent for the same value. A decoder written
/// for Bolt reads them unchanged; what Bolt cannot carry is lost exactly as
/// it is over the wire.
pub const ENGRAM_ENC_COMPAT: u32 = 1;

// ── Flags ───────────────────────────────────────────────────────────────

/// `engram_session_run`: hold the statement to reading. A write in it is
/// refused.
pub const ENGRAM_RUN_READ_ONLY: u32 = 1;

/// `engram_session_begin`: open the transaction for reading only.
pub const ENGRAM_TX_READ_ONLY: u32 = 1;

/// `engram_database_serve`: serve a database that authenticates nobody.
/// Anyone who can reach the port can read and write everything.
pub const ENGRAM_SERVE_ALLOW_UNAUTHENTICATED: u32 = 1;

/// `engram_database_serve`: serve it on an address other machines can reach.
pub const ENGRAM_SERVE_ALLOW_OFF_LOOPBACK: u32 = 2;

// ── The kind of a value ─────────────────────────────────────────────────

/// `engram_read_kind`: nothing is left to read in the row, or in the buffer.
pub const ENGRAM_KIND_END: i32 = -1;
/// `null`.
pub const ENGRAM_KIND_NULL: i32 = 0;
/// A boolean.
pub const ENGRAM_KIND_BOOL: i32 = 1;
/// A 64-bit integer.
pub const ENGRAM_KIND_INT: i32 = 2;
/// A 64-bit float.
pub const ENGRAM_KIND_FLOAT: i32 = 3;
/// A string.
pub const ENGRAM_KIND_STRING: i32 = 4;
/// A list of values.
pub const ENGRAM_KIND_LIST: i32 = 5;
/// A map from strings to values.
pub const ENGRAM_KIND_MAP: i32 = 6;
/// A node.
pub const ENGRAM_KIND_NODE: i32 = 7;
/// A relationship.
pub const ENGRAM_KIND_RELATIONSHIP: i32 = 8;
/// A path. Only the full encoding says so: in the compatible one a path is
/// the list of its nodes and relationships, and reads as a list.
pub const ENGRAM_KIND_PATH: i32 = 9;
/// A date.
pub const ENGRAM_KIND_DATE: i32 = 10;
/// A time of day with a UTC offset.
pub const ENGRAM_KIND_TIME: i32 = 11;
/// A time of day with no offset.
pub const ENGRAM_KIND_LOCAL_TIME: i32 = 12;
/// An instant.
pub const ENGRAM_KIND_DATETIME: i32 = 13;
/// A date and time with no offset.
pub const ENGRAM_KIND_LOCAL_DATETIME: i32 = 14;
/// A duration.
pub const ENGRAM_KIND_DURATION: i32 = 15;
/// A node or relationship read from another namespace. Only the full
/// encoding says so: in the compatible one it is the node or relationship.
pub const ENGRAM_KIND_PEER: i32 = 16;
/// A dense vector. Only the full encoding says so: in the compatible one it
/// is a list of numbers.
pub const ENGRAM_KIND_VECTOR: i32 = 17;
/// A matrix. Only the full encoding says so: in the compatible one it is a
/// list of lists of floats. No `engram_read_*` function reads one: skip it,
/// take its bytes with `engram_read_raw`, or decode the chunk.
pub const ENGRAM_KIND_MATRIX: i32 = 18;
/// A sparse vector. Only the full encoding says so: in the compatible one it
/// is a map. No `engram_read_*` function reads one: skip it, take its bytes
/// with `engram_read_raw`, or decode the chunk.
pub const ENGRAM_KIND_SPARSE: i32 = 19;

// ── What kind of failure an error is ────────────────────────────────────

/// The call itself was wrong. Fix the program.
pub const ENGRAM_CATEGORY_MISUSE: i32 = 1;
/// The statement was refused for what it says or asks. Sending it again
/// unchanged fails again.
pub const ENGRAM_CATEGORY_CLIENT: i32 = 2;
/// Nothing was wrong with the request and it may succeed if repeated.
pub const ENGRAM_CATEGORY_TRANSIENT: i32 = 3;
/// Who is asking, or what they may do.
pub const ENGRAM_CATEGORY_SECURITY: i32 = 4;
/// The database failed to do what was asked of it.
pub const ENGRAM_CATEGORY_DATABASE: i32 = 5;
/// The database cannot go on. Close it.
pub const ENGRAM_CATEGORY_FATAL: i32 = 6;

// ── How a database is ───────────────────────────────────────────────────

/// Open and answering.
pub const ENGRAM_HEALTH_READY: i32 = 0;
/// Closing: no new session is taken. What `engram_database_health` answers
/// while `engram_database_close` is running on another thread, and after a
/// close that could not finish (`ENGRAM_ERR_CLOSE_INCOMPLETE`) for as long
/// as the handle is kept: close it again.
pub const ENGRAM_HEALTH_CLOSING: i32 = 1;
/// A durability failure poisoned it: nothing is answered. Close it.
pub const ENGRAM_HEALTH_POISONED: i32 = 2;
/// Closed. Answered only to a health call that was under way when the
/// close finished: once a close has finished, the handle names nothing and
/// a health call is refused with `ENGRAM_ERR_INVALID_HANDLE`.
pub const ENGRAM_HEALTH_CLOSED: i32 = 3;

// ── How much a log line matters ─────────────────────────────────────────

/// The database cannot go on as it was.
pub const ENGRAM_LOG_ERROR: i32 = 0;
/// Something an operator should act on, and the database goes on.
pub const ENGRAM_LOG_WARN: i32 = 1;
/// What the database did or decided.
pub const ENGRAM_LOG_INFO: i32 = 2;
/// Diagnostics an operator switched on.
pub const ENGRAM_LOG_DEBUG: i32 = 3;

// ── What an embedding function answers ──────────────────────────────────

/// It cannot answer now, and may later: the statement fails with an error
/// that may be tried again. A function that filled in its vectors answers
/// `ENGRAM_OK`.
pub const ENGRAM_EMBED_UNAVAILABLE: i32 = 1;
/// It will not answer this, however often it is asked. So does any other
/// number that is not `ENGRAM_OK`.
pub const ENGRAM_EMBED_REFUSED: i32 = 2;
/// How many bytes an embedding function has for its reason.
pub const ENGRAM_EMBED_MESSAGE_BYTES: u32 = 512;

// ── The credential of an embedding service, handed over ─────────────────

/// `engram_options_add_embed_provider`: none is handed over. The
/// specification names a file for it, or the service wants none.
pub const ENGRAM_EMBED_KEY_NONE: i32 = 0;
/// A static API key: what a `bearer` file holds.
pub const ENGRAM_EMBED_KEY_BEARER: i32 = 1;
/// A capability key, 64 hex digits: what a `key` file holds.
pub const ENGRAM_EMBED_KEY_CAPABILITY: i32 = 2;
/// The service secret a capability key is derived from, under the
/// specification's `label`: what a `secret` file holds.
pub const ENGRAM_EMBED_KEY_SECRET: i32 = 3;

// ── Which way a relationship is followed ────────────────────────────────

/// Relationships that start at the node.
pub const ENGRAM_DIRECTION_OUTGOING: i32 = 0;
/// Relationships that end at the node.
pub const ENGRAM_DIRECTION_INCOMING: i32 = 1;
/// Both.
pub const ENGRAM_DIRECTION_BOTH: i32 = 2;

// ── The file format of a dataset ────────────────────────────────────────

/// Apache Parquet.
pub const ENGRAM_FORMAT_PARQUET: i32 = 0;
/// The Apache Arrow IPC file format.
pub const ENGRAM_FORMAT_ARROW: i32 = 1;

// ── What a statement changed ────────────────────────────────────────────

/// `engram_result_change`: nodes created.
pub const ENGRAM_CHANGE_NODES_CREATED: u32 = 0;
/// `engram_result_change`: nodes deleted.
pub const ENGRAM_CHANGE_NODES_DELETED: u32 = 1;
/// `engram_result_change`: relationships created.
pub const ENGRAM_CHANGE_RELATIONSHIPS_CREATED: u32 = 2;
/// `engram_result_change`: relationships deleted, those a detach took among them.
pub const ENGRAM_CHANGE_RELATIONSHIPS_DELETED: u32 = 3;
/// `engram_result_change`: writes of a property, a removal of one that was there among them.
pub const ENGRAM_CHANGE_PROPERTIES_SET: u32 = 4;
/// `engram_result_change`: labels nodes gained.
pub const ENGRAM_CHANGE_LABELS_ADDED: u32 = 5;
/// `engram_result_change`: labels nodes lost.
pub const ENGRAM_CHANGE_LABELS_REMOVED: u32 = 6;
/// `engram_result_change`: indexes made.
pub const ENGRAM_CHANGE_INDEXES_ADDED: u32 = 7;
/// `engram_result_change`: indexes dropped.
pub const ENGRAM_CHANGE_INDEXES_REMOVED: u32 = 8;
/// `engram_result_change`: constraints made.
pub const ENGRAM_CHANGE_CONSTRAINTS_ADDED: u32 = 9;
/// `engram_result_change`: constraints dropped.
pub const ENGRAM_CHANGE_CONSTRAINTS_REMOVED: u32 = 10;

// ── The library's own counters ──────────────────────────────────────────

/// `engram_library_counter`: panics caught at the boundary and answered as
/// `ENGRAM_ERR_PANICKED`.
pub const ENGRAM_COUNTER_PANICS_CAUGHT: u32 = 0;
/// `engram_library_counter`: handles refused because they named no live
/// object, or one of another kind.
pub const ENGRAM_COUNTER_STALE_HANDLES: u32 = 1;
/// `engram_library_counter`: calls refused with `ENGRAM_ERR_BUSY`.
pub const ENGRAM_COUNTER_BUSY_REFUSALS: u32 = 2;
/// `engram_library_counter`: log lines dropped because the callback had not
/// caught up.
pub const ENGRAM_COUNTER_LOG_LINES_DROPPED: u32 = 3;
/// `engram_library_counter`: handles issued since the library was loaded.
pub const ENGRAM_COUNTER_HANDLES_ISSUED: u32 = 4;

/// The version `engram_abi_version` returns: the major in the high sixteen
/// bits, the minor in the low. Not in the header by this name — a C program
/// compares `ENGRAM_ABI_MAJOR` and `ENGRAM_ABI_MINOR` with what the function
/// answers.
pub(crate) const ABI_VERSION: u32 = (ENGRAM_ABI_MAJOR << 16) | ENGRAM_ABI_MINOR;
