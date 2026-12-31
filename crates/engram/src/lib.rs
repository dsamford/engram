//! Engram, as a library.
//!
//! Open a database in your own process, run statements against it, and —
//! when something else needs to reach it — serve it over Bolt from the same
//! process and stop serving it again.
//!
//! ```no_run
//! use engram::{Database, Options};
//!
//! # fn main() -> Result<(), engram::Error> {
//! let db = Database::open(Options::durable("./data"))?;
//! let mut session = db.session()?;
//!
//! session.run("CREATE (:Person {name: $name, born: $born})",
//!             [("name", engram::Param::from("Ada")), ("born", 1815.into())])?;
//!
//! for row in session.run("MATCH (p:Person) RETURN p.name, p.born", ())? {
//!     let row = row?;
//!     println!("{} was born in {}", row.str(0).unwrap_or("?"), row.int(1).unwrap_or(0));
//! }
//!
//! db.close()?;
//! # Ok(()) }
//! ```
//!
//! # What you get is the database, not a subset of it
//!
//! A [`Session`] here is not a second implementation of what a statement
//! is. It is a session on the engine's own workers, run by the same state
//! machine a Bolt connection is run by — so authorization, rate limits, the
//! audit trail, the retry of a statement that lost a race, and the rule
//! that an answer is told only when what it read is durable are not
//! re-created for the library. They are the same code.
//!
//! What that costs is one hand-off to an engine thread per statement. What
//! it buys is that nothing a server guarantees is quietly missing in the
//! process that embeds it.
//!
//! # The pieces
//!
//! * [`Database`] and [`Options`] — open, close, health.
//! * [`Session`], [`Transaction`], [`Rows`], [`Row`] — statements.
//! * [`Value`] and [`ValueRef`] for what comes out; [`Param`] and
//!   [`Params`] for what goes in.
//! * [`Error`] and [`ErrorCode`] — a code that does not change.
//! * [`graph`] — typed operations for a program that would rather not
//!   write Cypher: create a node, follow a relationship, seek an index.
//! * [`embed`] — what `ai.text.embed` asks for vectors: a service outside the
//!   process, or a function of your own.
//! * [`admin`] — checkpoint, compact, reports, the effective configuration.
//! * [`server`] — a Bolt listener over the same database (feature
//!   `server`, on by default).
//! * [`tools`] — the operator's tools that need no running database:
//!   backup and restore, dataset export and import, the audit trail's
//!   verification, the keystore's ceremony.
//!
//! # What this library never does
//!
//! It does not end your process, install a signal handler, set a global
//! allocator, or read the environment unless [`Options::from_env`] is
//! called. Its log lines go to standard error until you give it a
//! [`LogSink`]. A failure the store cannot recover from POISONS the
//! database ([`OnFatal`]) and tells you; it does not abort.

#![forbid(unsafe_code)]

mod database;
mod error;
mod options;
mod rows;
mod session;
mod value;
mod wire;

pub mod admin;
pub mod embed;
pub mod graph;
#[cfg(feature = "server")]
pub mod server;
pub mod tools;

pub use database::{CloseReport, DEFAULT_CLOSE_GRACE, Database, Health, MAX_CLIENT_LABEL_BYTES, OpenReport};
pub use embed::{EmbedError, Embedded, Embedder};
pub use error::{Category, Error, ErrorCode, STATUSES};
pub use options::{EnvReport, OnFatal, Options, Security, Storage};
pub use rows::{Counters, ResultSet, Row, RowRef, Rows, Summary};
pub use session::{Credentials, RunOptions, Session, Stopper, Transaction, TxOptions};
pub use value::{
    ListRef, MAX_PARAM_DEPTH, MapRef, MatrixRef, NodeRef, Param, Params, PathRef, PeerRef,
    RelationshipRef, SparseRef, Value, ValueKind, ValueRef, VectorRef,
};

pub use engram_cypher::{PointValue, Srid};
pub use engram_observe::log::{Level as LogLevel, LogSink};

/// This library's version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
