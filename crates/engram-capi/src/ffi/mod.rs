//! Engram's C ABI.
//!
//! Engram is a graph database that runs inside your process. This is its C
//! interface: open a database, run statements on a session, read what they
//! return, and — when something else needs to reach it — serve it over Bolt
//! from the same process. Every language that can call C can use it.
//!
//! # Calling
//!
//! Every function returns an `int32_t` status: `ENGRAM_OK` (0), or an
//! `ENGRAM_ERR_*` code. The codes never change and are never reused. The one
//! exception is `engram_abi_version`, which returns the version.
//!
//! What kind of failure a code is — whose mistake it was, and whether trying
//! again can help — is its category, an `ENGRAM_CATEGORY_*`. Ask for it:
//! `engram_status_category` gives a status's, and `engram_error_category`
//! an error's. Do not work it out from the number: the categories are
//! numbered 1 to 6, and two ranges of codes share one.
//!
//! A function that can fail for a reason worth a sentence takes a trailing
//! `engram_error *error_out`. Pass null and the status is all you get. Pass
//! a pointer and, on failure, it receives a handle to an error you now own:
//! read its code, message and status, from any thread, and free it with
//! `engram_error_free`. On success it is set to 0. There is no "last error"
//! kept per thread, because runtimes that move a call between OS threads
//! (Go, the JVM, Node) would read some other call's.
//!
//! The functions that take no `error_out` — the library's own queries, the
//! error accessors and every free — fail only by being called wrongly, and
//! their status says how.
//!
//! No function unwinds into your code, installs a signal handler or reads
//! the environment. A panic inside the library is caught at its boundary
//! and answered as `ENGRAM_ERR_PANICKED`; the object it happened on is then
//! broken, and can only be freed.
//!
//! Two things end the process, and only these two. One you choose: a
//! database opened with the option `on_fatal` set to `abort` ends the
//! process on a failure its store cannot recover from, rather than go on
//! as a database that answers nothing. The default, `poison`, does not. The
//! other is running out of memory inside the engine: an allocation that
//! fails there aborts. The memory this interface takes for a size YOU
//! supply — a reader's copy of your bytes, a chunk as large as the limits
//! you pass, the text and vectors a reader hands out, what a writer holds —
//! is asked for first, and a size there is no memory for is refused with
//! `ENGRAM_ERR_INVALID_ARGUMENT`.
//!
//! # Handles
//!
//! Everything you hold is a `uint64_t` handle. There are no structs to lay
//! out and no pointers to objects. 0 is never a handle. A handle that was
//! freed, was never issued, or is of the wrong kind is refused with
//! `ENGRAM_ERR_INVALID_HANDLE` — it is looked up, never dereferenced, so a
//! use after free is an error code and not a crash.
//!
//! Every handle you are given, you free, with the function its kind names:
//!
//! ```text
//! engram_options_new        engram_options_free
//! engram_database_open      engram_database_close
//! engram_session_open ...   engram_session_close
//! a result, from any call   engram_result_free
//! engram_reader_open        engram_reader_free
//! engram_writer_new         engram_writer_free
//! engram_database_serve     engram_server_free
//! an error, from any call   engram_error_free
//! ```
//!
//! `engram_library_live_handles` says how many are outstanding.
//!
//! # Threads
//!
//! A database, a server and an error may be used from any number of threads
//! at once.
//!
//! A session, a result, a reader, a writer and an options object are one
//! conversation each. Any thread may use one, but one call at a time: a
//! second call that arrives while the first is running is refused at once
//! with `ENGRAM_ERR_BUSY`. It never waits, and it never races. One call is
//! made for just that moment: `engram_session_stop`.
//!
//! Statements run on the database's own threads, each with a stack of its
//! own. Yours carries the bytes in and out, and what it makes of them on the
//! way takes stack: give a thread that calls the library at least 512 KiB.
//! What takes the most is a parameter nested as deep as one may be, 62 lists
//! or maps in one another; a deeper one is refused.
//!
//! # Text and bytes
//!
//! Text goes in as `(const uint8_t *ptr, size_t len)`: UTF-8, `len` bytes,
//! with no terminator. A NUL inside it is a character like any other. `ptr`
//! may be null only when `len` is 0. Text that is not UTF-8 is refused with
//! `ENGRAM_ERR_INVALID_UTF8`.
//!
//! Text comes out the same way, as a pointer and a length, and additionally
//! has a NUL after its last byte so that it can be printed with `%s`. The
//! length does not count that NUL. Encoded values come out as a pointer and
//! a length with nothing after them.
//!
//! # Pointers: what every function assumes
//!
//! 1. An input `(ptr, len)` must be readable for `len` bytes for the whole
//!    call, and unchanged during it. The library does not write to it and
//!    does not keep it: you may free it as soon as the call returns.
//! 2. An out-parameter must point to storage of its type that the call may
//!    write. A function's documentation says which may be null; one that
//!    must not be and is, is refused with `ENGRAM_ERR_NULL_POINTER` before
//!    anything is done. Out-parameters are written only on success, unless
//!    a function says otherwise.
//! 3. `error_out` may always be null.
//!
//! # How long what you are handed lives
//!
//! A pointer the library hands back is into memory it owns. It is valid:
//!
//! ```text
//! an error's message and status   until engram_error_free on that error
//! the library's version, a        for as long as the library is loaded
//!   status's name
//! a result's column names         until that result is freed
//! a fetched chunk                 until the next engram_result_fetch on that
//!                                   result, or its free
//! what engram_read_* hands out    until the next engram_result_next_row on
//!   from a result's row             that result, or its free
//! what engram_read_* hands out    until that reader is freed
//!   from a reader
//! a session's bookmark            until the next call on that session
//! a writer's bytes                until the next engram_write_*,
//!                                   engram_writer_reset or engram_writer_free
//! a server's address              until that server handle is freed
//! ```
//!
//! # Values: Engram Value Encoding 1
//!
//! One encoding carries every value across this interface: a statement's
//! parameters going in, its rows coming out, and the bytes `engram_read_*`
//! and `engram_write_*` work on. Its syntax is PackStream version 2, the
//! encoding of the Bolt protocol, so a decoder written for Bolt already
//! reads most of it. All integers and floats are big-endian.
//!
//! ```text
//! null       C0
//! boolean    C2 false, C3 true
//! integer    the fewest bytes that hold it:
//!              -16..127            one byte, the value itself
//!              -128..-17           C8, then 1 byte
//!              16-bit              C9, then 2 bytes
//!              32-bit              CA, then 4 bytes
//!              64-bit              CB, then 8 bytes
//! float      C1, then 8 bytes: IEEE 754 binary64
//! string     UTF-8 bytes, after their length in BYTES:
//!              80..8F              length 0..15 in the low four bits
//!              D0, D1, D2          then the length as 1, 2 or 4 bytes
//! list       its elements, after their count:
//!              90..9F              count 0..15
//!              D4, D5, D6          then the count as 1, 2 or 4 bytes
//! map        entries, each a string key then a value, after their count:
//!              A0..AF              count 0..15
//!              D8, D9, DA          then the count as 1, 2 or 4 bytes
//!            Keys are in ascending byte order and are never repeated.
//! bytes      CC, CD, CE, then the length as 1, 2 or 4 bytes, then the bytes.
//!            Only ever a field of a structure below; never a value.
//! structure  B0..BF with the field count in the low four bits, then a tag
//!            byte, then the fields.
//! ```
//!
//! The structures, as `tag (fields)`:
//!
//! ```text
//! node            4E (id: integer, labels: list of string, properties: map,
//!                     element_id: string)
//! relationship    52 (id, start, end: integer, type: string,
//!                     properties: map, element_id, start_element_id,
//!                     end_element_id: string)
//! date            44 (days since 1970-01-01)
//! time            54 (nanoseconds since midnight, offset in seconds)
//! local time      74 (nanoseconds since midnight)
//! datetime        49 (seconds since the epoch in UTC, nanoseconds,
//!                     offset in seconds)
//! local datetime  64 (seconds since the epoch as if UTC, nanoseconds)
//! duration        45 (months, days, seconds, nanoseconds)
//! vector          56 (type: bytes, coordinates: bytes) - the type is a
//!                     byte array of length 1 (so `CC 01`, then the one
//!                     byte): C8, C9, CA, CB for 8-, 16-, 32-, 64-bit
//!                     integers, C6 for 32-bit floats, C1 for 64-bit
//!                     floats. The coordinates are a second byte array,
//!                     packed at that width with nothing between them. A
//!                     vector of two 32-bit floats begins
//!                     `B2 56 CC 01 C6 CC 08`.
//! ```
//!
//! An element id is `n:<id>` for a node and `r:<id>` for a relationship; for
//! one read from another namespace it is `n:<namespace>:<id>`.
//!
//! Those are Bolt's own structures. Three values Bolt cannot carry without
//! losing something, and two it has no structure for, have structures of
//! Engram's, with tags Bolt does not use:
//!
//! ```text
//! path            E0 (elements: list) - nodes and relationships,
//!                     alternating, a node first and last
//! peer            E1 (realm: integer, namespace: integer, entity) - a node
//!                     or relationship read from another namespace, and
//!                     where it was read from
//! zoned datetime  E2 (seconds since the epoch in UTC, nanoseconds,
//!                     offset in seconds, zone: string) - an instant with a
//!                     named zone keeps both its offset and its zone
//! matrix          E3 (rows: integer, dimension: integer, held: integer,
//!                     codes: bytes, scales: bytes) - held is 0 for half
//!                     floats (2 bytes a coordinate, rows * dimension of
//!                     them), 1 for 8-bit codes (1 byte a coordinate, and
//!                     scales holds one 32-bit float a row: a coordinate is
//!                     its row's scale times its code), 2 for sign bits (8
//!                     bytes a word, (dimension + 63) / 64 words a row,
//!                     coordinate j in bit j % 64 of word j / 64); scales
//!                     is empty unless held is 1
//! sparse vector   E4 (terms: bytes, weights: bytes) - term ids as 32-bit
//!                     unsigned integers, ascending, and one 32-bit float
//!                     weight for each
//! ```
//!
//! A result is read in one of two encodings, chosen with
//! `engram_result_set_encoding` before its first row is read:
//!
//! `ENGRAM_ENC_FULL`, the default, is everything above: every value comes
//! out as what it is.
//!
//! `ENGRAM_ENC_COMPAT` is byte for byte what a Bolt 5 driver is sent for the
//! same row, and uses only Bolt's structures. What Bolt loses, it loses: a
//! path is the plain list of its elements, a peer is its node or
//! relationship (its element ids still name its namespace; its realm is
//! gone), a zoned datetime is Bolt's `69 (seconds, nanoseconds, zone:
//! string)` with no offset, a vector is a list of numbers, a matrix a list
//! of lists of floats, a sparse vector a map from its terms as strings to
//! its weights.
//!
//! No value nests deeper than `ENGRAM_MAX_DEPTH` containers, in either
//! encoding: a list, a map and a structure each count as one. That is the
//! depth of a VALUE. A chunk puts two lists around every value in it — the
//! list of rows, and the row — so a decoder that recurses over a whole chunk
//! must be safe to `ENGRAM_MAX_DEPTH + 2`.
//!
//! What you pass IN — parameters, properties, a value to compare with — is
//! the same encoding, decoded by the decoder a Bolt server reads a client
//! with. So a value is a null, a boolean, a number, a string, a list or map
//! of values, a temporal structure (a zoned datetime as Bolt's `69`), or a
//! vector; and a node, a relationship or a path in it, at any depth, is
//! refused exactly as a Bolt server refuses it: name an entity by its id.
//!
//! What you pass in nests at most 62 levels — a list, a map, a temporal
//! structure and a vector are each one level. That is two fewer than
//! `ENGRAM_MAX_DEPTH`, because the request that carries a value to the
//! engine takes two levels of its own. A value nested deeper is refused
//! with `ENGRAM_ERR_INVALID_ARGUMENT`, and the session goes on.
//!
//! A chunk (`engram_result_fetch`) is one list of rows, and each row is a
//! list of its column values, in column order. A row holding a value that
//! cannot be encoded — one nested past `ENGRAM_MAX_DEPTH` — fails the call
//! that reaches it and is passed over: the next call begins with the row
//! after it.

// A C function's arguments are flat: a pointer and a length for each string,
// an out-parameter for each answer. Bundling them is what a struct would do,
// and this ABI has none — a struct's layout is one more thing two compilers
// have to agree on.
#![allow(clippy::too_many_arguments)]

mod callback;
mod marshal;

mod exports_database;
mod exports_errors;
mod exports_graph;
mod exports_library;
mod exports_options;
mod exports_read;
mod exports_result;
mod exports_server;
mod exports_session;
mod exports_tools;
mod exports_write;

#[cfg(test)]
mod a_panic_inside_a_call_returns_a_code_and_breaks_only_its_object;

pub use callback::{EngramEmbedCallback, EngramLogCallback};
pub use exports_database::*;
pub use exports_errors::*;
pub use exports_graph::*;
pub use exports_library::*;
pub use exports_options::*;
pub use exports_read::*;
pub use exports_result::*;
pub use exports_server::*;
pub use exports_session::*;
pub use exports_tools::*;
pub use exports_write::*;

/// An error a failed call handed back. Immutable: read it from any thread,
/// and free it with `engram_error_free`.
pub type EngramError = u64;
/// Options for opening a database, being built.
pub type EngramOptions = u64;
/// An open database. Thread-safe.
pub type EngramDatabase = u64;
/// A session: one conversation with a database, one call at a time.
pub type EngramSession = u64;
/// What a statement returned.
pub type EngramResult = u64;
/// A reader over bytes of your own. The `engram_read_*` functions take one
/// of these, or a result that is being read by cursor.
pub type EngramReader = u64;
/// A writer of encoded values.
pub type EngramWriter = u64;
/// A Bolt listener over a database. Thread-safe.
pub type EngramServer = u64;
