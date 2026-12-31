//! Every setting of a database, by NAME.
//!
//! # Why this exists
//!
//! [`ServerConfig`] has some eighty public fields. That is a fine surface
//! for the server binary, which is built with it, and a poor one for
//! everything else that has to set them:
//!
//! * a struct with eighty public fields is eighty semver promises, most of
//!   them A/B arms that exist so one mechanism can be measured against its
//!   own control — exactly the fields that come and go;
//! * a C ABI cannot carry a Rust struct at all, and eighty setter functions
//!   would be eighty symbols frozen for ever;
//! * a configuration that is typed twice — once as a flag, once as a field —
//!   drifts, and this tree has measured the cost of that more than once (a
//!   benchmark arm that set a toggle on a graph nobody served).
//!
//! So each setting has a NAME — its field's — and one table says how its
//! text is parsed and where it lands. [`set`] refuses a name it does not
//! know, naming the closest one it does, and refuses a value its kind cannot
//! hold, saying what kind that is: a misspelt lever is an error at the open,
//! never a default silently kept.
//!
//! The table is resolved ONCE, into the typed [`ServerConfig`], before the
//! database boots. Nothing looks a lever up by name while a statement runs.
//!
//! # What is not a lever
//!
//! [`NOT_LEVERS`] lists the fields that are not set by text, each with the
//! reason. `tests/every_setting_is_a_lever_or_is_named_as_not_one.rs` reads
//! the struct's own source and fails when a field is in neither list — so a
//! field added tomorrow is a lever, or is refused one on the record.

use std::time::Duration;

use crate::ServerConfig;

/// What a lever's text is parsed as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `true` or `false`; `on`/`off`, `1`/`0` and `yes`/`no` are read the
    /// same, in any letter case.
    Bool,
    /// A non-negative whole number. `_` and `,` among its digits are
    /// ignored, so `1_000_000` and `1,000,000` are both one million.
    Usize,
    /// A non-negative whole number, written as for [`Kind::Usize`].
    U64,
    /// A non-negative whole number below 4,294,967,296, written as for
    /// [`Kind::Usize`].
    U32,
    /// A finite number, such as `0.2`.
    F64,
    /// A duration, as a whole number of milliseconds.
    Millis,
    /// A non-negative whole number, or `none`. What `none` means is the
    /// lever's own, and its description says which: no bound for
    /// `row_budget`, the built-in value for `prop_column_budget_mb`,
    /// `match_start_chunk`, `wide_column_mb`, `prop_column_round_members` and
    /// `walk_note_age_ms`, and a share of the volume for `backup_reserve_mb`.
    OptUsize,
    /// A duration, as a whole number of milliseconds, or `none` for no time
    /// limit.
    OptMillis,
    /// Text, or `none` for no value. `default` and empty text are read as
    /// `none`.
    OptText,
}

impl Kind {
    /// What a value of this kind looks like, for a refusal's message.
    pub fn expects(self) -> &'static str {
        match self {
            Kind::Bool => "true or false",
            Kind::Usize | Kind::U64 => "a non-negative whole number",
            Kind::U32 => "a non-negative whole number below 4,294,967,296",
            Kind::F64 => "a number",
            Kind::Millis => "a duration in milliseconds",
            Kind::OptUsize => "a non-negative whole number, or `none`",
            Kind::OptMillis => "a duration in milliseconds, or `none`",
            Kind::OptText => "text, or `none`",
        }
    }
}

/// One setting: its name, how its text is read, and what it is.
pub struct Lever {
    /// The setting's name: the [`ServerConfig`] field it sets.
    pub name: &'static str,
    /// What its text is parsed as.
    pub kind: Kind,
    /// What it controls, in a sentence. The field's own documentation says
    /// the rest.
    pub doc: &'static str,
    set: fn(&mut ServerConfig, &str) -> Result<(), ()>,
    get: fn(&ServerConfig) -> String,
}

impl std::fmt::Debug for Lever {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lever")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish()
    }
}

/// Why a lever was not set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeverError {
    /// No setting has this name. `nearest` is the closest name there is.
    Unknown {
        /// The name that was given.
        name: String,
        /// The closest lever's name, when one is close.
        nearest: Option<&'static str>,
    },
    /// The name is a field that is not set by text; `why` says what sets it.
    NotALever {
        /// The field's name.
        name: &'static str,
        /// Why it is not a lever.
        why: &'static str,
    },
    /// The text is not a value of the lever's kind.
    BadValue {
        /// The lever's name.
        name: &'static str,
        /// The text that was given.
        value: String,
        /// What the lever expects.
        expects: &'static str,
    },
}

impl std::fmt::Display for LeverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LeverError::Unknown {
                name,
                nearest: Some(n),
            } => {
                write!(
                    f,
                    "there is no setting named `{name}`; the closest is `{n}`"
                )
            }
            LeverError::Unknown {
                name,
                nearest: None,
            } => {
                write!(f, "there is no setting named `{name}`")
            }
            LeverError::NotALever { name, why } => {
                write!(f, "`{name}` is not set by name: {why}")
            }
            LeverError::BadValue {
                name,
                value,
                expects,
            } => {
                write!(f, "`{name}` cannot be set to `{value}`: it takes {expects}")
            }
        }
    }
}

impl std::error::Error for LeverError {}

fn parse_bool(s: &str) -> Result<bool, ()> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "on" | "1" | "yes" => Ok(true),
        "false" | "off" | "0" | "no" => Ok(false),
        _ => Err(()),
    }
}

/// Whether `s` is the word for "no value". Only `none` is: `default` and an
/// empty string are refused like any other text a setting cannot hold,
/// because for `row_budget` no value means no bound, and a variable left
/// empty, or the word "default", must not be how a budget is switched off.
fn is_none(s: &str) -> bool {
    s.trim().eq_ignore_ascii_case("none")
}

fn parse_num<T: std::str::FromStr>(s: &str) -> Result<T, ()> {
    // `1_000_000` and `1,000,000` are what a person types.
    let cleaned: String = s
        .trim()
        .chars()
        .filter(|c| *c != '_' && *c != ',')
        .collect();
    cleaned.parse::<T>().map_err(|_| ())
}

fn parse_f64(s: &str) -> Result<f64, ()> {
    match s.trim().parse::<f64>() {
        Ok(v) if v.is_finite() => Ok(v),
        _ => Err(()),
    }
}

fn opt_text(v: &Option<impl std::fmt::Display>) -> String {
    match v {
        Some(x) => x.to_string(),
        None => "none".to_string(),
    }
}

macro_rules! lever {
    (Bool, $field:ident, $doc:expr) => {
        Lever {
            name: stringify!($field),
            kind: Kind::Bool,
            doc: $doc,
            set: |c, s| parse_bool(s).map(|v| c.$field = v),
            get: |c| c.$field.to_string(),
        }
    };
    (Usize, $field:ident, $doc:expr) => {
        Lever {
            name: stringify!($field),
            kind: Kind::Usize,
            doc: $doc,
            set: |c, s| parse_num::<usize>(s).map(|v| c.$field = v),
            get: |c| c.$field.to_string(),
        }
    };
    (U64, $field:ident, $doc:expr) => {
        Lever {
            name: stringify!($field),
            kind: Kind::U64,
            doc: $doc,
            set: |c, s| parse_num::<u64>(s).map(|v| c.$field = v),
            get: |c| c.$field.to_string(),
        }
    };
    (U32, $field:ident, $doc:expr) => {
        Lever {
            name: stringify!($field),
            kind: Kind::U32,
            doc: $doc,
            set: |c, s| parse_num::<u32>(s).map(|v| c.$field = v),
            get: |c| c.$field.to_string(),
        }
    };
    (F64, $field:ident, $doc:expr) => {
        Lever {
            name: stringify!($field),
            kind: Kind::F64,
            doc: $doc,
            set: |c, s| parse_f64(s).map(|v| c.$field = v),
            get: |c| c.$field.to_string(),
        }
    };
    (Millis, $field:ident, $doc:expr) => {
        Lever {
            name: stringify!($field),
            kind: Kind::Millis,
            doc: $doc,
            set: |c, s| parse_num::<u64>(s).map(|v| c.$field = Duration::from_millis(v)),
            get: |c| c.$field.as_millis().to_string(),
        }
    };
    (OptUsize, $field:ident, $doc:expr) => {
        Lever {
            name: stringify!($field),
            kind: Kind::OptUsize,
            doc: $doc,
            set: |c, s| {
                if is_none(s) {
                    c.$field = None;
                    Ok(())
                } else {
                    parse_num::<usize>(s).map(|v| c.$field = Some(v))
                }
            },
            get: |c| opt_text(&c.$field),
        }
    };
    (OptMillis, $field:ident, $doc:expr) => {
        Lever {
            name: stringify!($field),
            kind: Kind::OptMillis,
            doc: $doc,
            set: |c, s| {
                if is_none(s) {
                    c.$field = None;
                    Ok(())
                } else {
                    parse_num::<u64>(s).map(|v| c.$field = Some(Duration::from_millis(v)))
                }
            },
            get: |c| opt_text(&c.$field.map(|d| d.as_millis())),
        }
    };
    (OptText, $field:ident, $doc:expr) => {
        Lever {
            name: stringify!($field),
            kind: Kind::OptText,
            doc: $doc,
            set: |c, s| {
                c.$field = if is_none(s) {
                    None
                } else {
                    Some(s.to_string())
                };
                Ok(())
            },
            get: |c| opt_text(&c.$field),
        }
    };
    // Text, or `none`, held as a path: written and read as `OptText` is.
    (OptPath, $field:ident, $doc:expr) => {
        Lever {
            name: stringify!($field),
            kind: Kind::OptText,
            doc: $doc,
            set: |c, s| {
                c.$field = if is_none(s) {
                    None
                } else {
                    Some(std::path::PathBuf::from(s))
                };
                Ok(())
            },
            get: |c| opt_text(&c.$field.as_ref().map(|p| p.display())),
        }
    };
    // A whole number held as a u64, or `none`: written and read as
    // `OptUsize` is.
    (OptU64, $field:ident, $doc:expr) => {
        Lever {
            name: stringify!($field),
            kind: Kind::OptUsize,
            doc: $doc,
            set: |c, s| {
                if is_none(s) {
                    c.$field = None;
                    Ok(())
                } else {
                    parse_num::<u64>(s).map(|v| c.$field = Some(v))
                }
            },
            get: |c| opt_text(&c.$field),
        }
    };
}

/// Every lever, in the order [`ServerConfig`] declares its fields.
pub static LEVERS: &[Lever] = &[
    lever!(
        Usize,
        workers,
        "Engine worker threads; each connection is served by one of them (its connection id modulo this number). When it is not set, the server binary and the library's open use one for each CPU available to the process (its affinity mask and, on Linux, its cgroup quota); a `ServerConfig` built in code holds 1. A value below 1 is served as 1."
    ),
    lever!(
        Usize,
        auth_threads,
        "Threads that verify LOGON credentials off the engine workers; 0 verifies on the worker (the A/B arm): a weakened default, which the production profile refuses."
    ),
    lever!(
        Usize,
        auth_queue,
        "LOGONs that may wait for an authentication thread; one past it is refused at once."
    ),
    lever!(
        OptUsize,
        row_budget,
        "Rows one statement may materialise before it is refused; `none` means no bound, and the library's open and the server binary read `0` the same way. When it is not set, the server binary and the library's open derive it from the memory the process may use (a quarter of it at 96 bytes a row, between 1,000,000 and 4,000,000,000 rows); a `ServerConfig` built in code holds 20,000,000."
    ),
    lever!(
        OptUsize,
        budget_memory_mb,
        "The memory, in MiB, that the row budget the library's open derives, the adjacency entry budget and the statement caches' budget are sized from, where it is below what the platform reports the process may use: under a Windows job enclosing the process's own, whose lower limit Windows does not report, or to share one process's memory among several databases. `none`, the default, sizes them from the platform's figure, and a figure at or above it sizes nothing larger; `0` names no memory and is refused. The adjacency entry budget never goes below its floor of 64 Mi entries (1.5 GiB at 24 bytes an entry), so any figure of 24 GiB or less leaves it at the floor. It starts no memory governor and refuses no statement itself; a row budget named still wins. The server binary's `--memory-max-mb` sizes the same budgets, and the smaller of the two is used."
    ),
    lever!(
        Usize,
        max_connections,
        "Connections served at once; a connection past the limit is closed as soon as it is accepted. Default 512. Each connection holds two threads, so this also bounds the thread count."
    ),
    lever!(
        OptMillis,
        read_timeout,
        "How long a connection may send nothing before it is closed, in milliseconds; `none` never closes one. Default 300000 (five minutes). A client waiting on a long statement sends nothing, so raise it or set `none` to serve statements that run longer."
    ),
    lever!(
        Usize,
        resident_graphs,
        "Graphs held open that no session is using; past it the least recently used is dropped and opened again when named. Default 1024. Under a security configuration, divided among the tenants' realms served: a realm drops only its own."
    ),
    lever!(
        OptMillis,
        statement_timeout,
        "How long one statement may run before the watchdog stops it; `none` for no bound. A security configuration's file decides instead."
    ),
    lever!(
        U64,
        unpulled_results_mb,
        "The results the sessions that do not authenticate may hold built and not yet delivered, together, in MiB; 0 for no bound. A security configuration's file decides instead."
    ),
    lever!(
        OptMillis,
        write_timeout,
        "How long a write to a connection may block, in milliseconds, so a peer that stops reading cannot hold a writer thread; `none` sets no limit. Default 60000 (one minute)."
    ),
    lever!(
        Usize,
        max_inflight_bytes,
        "Bytes one connection may have queued to the engine that the engine has not yet consumed; at the limit the connection's reader waits, so a fast client cannot grow the queue without bound. Default 8388608 (8 MiB)."
    ),
    lever!(
        Usize,
        max_message_bytes,
        "The largest single Bolt message a session assembles, in bytes; a larger one is refused as a protocol error. Default 67108864 (64 MiB)."
    ),
    lever!(
        Bool,
        warm_caches,
        "Whether the derived structures a first query would otherwise build inline (adjacency tables, label memberships, indexes) are built at start-up, before the first connection is served. Default on; off: the first queries after a start build them."
    ),
    lever!(
        Bool,
        group_commit,
        "Whether writes are made durable with one fsync per batch of requests, each batch's replies held until that fsync returns, instead of one fsync per write. Default on; off: every write pays its own fsync."
    ),
    lever!(
        Usize,
        seal_after_versions,
        "Versions the store's write tail may hold before it is sealed into an immutable segment, which is read without the latch writers hold. Default 65536; a value below 1 is served as 1."
    ),
    lever!(
        Usize,
        compact_after_segments,
        "The number of sealed segments at which they are compacted into one; a read consults every segment, newest first, so this bounds a point read. Default 8; a value below 2 is served as 2."
    ),
    lever!(
        Bool,
        derived_refresh,
        "Whether a maintenance thread brings stale derived structures (adjacency tables and label memberships) up to date after `refresh_after_writes` commit stamps and on every `maintenance_tick`, so readers find them current. Default on; off: the next reader that needs a structure brings it up to date on its own thread."
    ),
    lever!(
        U64,
        refresh_after_writes,
        "Commit-clock stamps between maintenance refreshes of derived structures. A stamp is a store version, not a statement: a Bolt write statement takes about three. Default 8192; `0` refreshes on the maintenance tick only."
    ),
    lever!(
        Millis,
        maintenance_tick,
        "How often the maintenance threads wake when nothing has asked for them, in milliseconds: to refresh derived structures and, on a paged store, to seal and spill a tail that has stopped changing. Default 5000; a value below 1 is served as 1."
    ),
    lever!(
        Usize,
        refresh_pass_rows,
        "Rows one maintenance refresh pass may re-read before it leaves the rest to the next pass. Default 250000; `0` means no bound."
    ),
    lever!(
        Bool,
        guard_put_put_exempt,
        "Whether two relationship writes that touch the same node may both commit. Default on; off: they conflict on the node's guard row and one of them is aborted. A relationship write and a delete of that node conflict either way."
    ),
    lever!(
        Bool,
        constraint_epoch_cache,
        "Whether a write that checks constraints and finds the constraint list cached registers the schema-epoch key in its read set instead of reading it from the store. Default on; off: each such write reads the key, which is absent until the first constraint is declared, so the read descends every sealed segment. A constraint declared after the write's snapshot aborts it either way."
    ),
    lever!(
        Bool,
        truncate_log_at_seal,
        "Whether the in-memory commit log is released at a seal once its entries are durable elsewhere, keeping only the last `cdc_retain`. Default on; off: the whole log stays in memory (about 150 bytes a version, growing with the store), which a change-feed or replication consumer reading further back than the last seal needs."
    ),
    lever!(
        U64,
        cdc_retain,
        "Commit-log entries kept in memory below the head when the log is released at a seal, so a change-feed consumer (`db.cdc.query`) can resume from a position up to that many entries back. Default 0, which releases everything already durable."
    ),
    lever!(
        U32,
        autocommit_retries,
        "Times a serialisable autocommit statement that lost a race with a concurrent commit is re-run before it is answered `Neo.TransientError.Transaction.Outdated`, which drivers retry. Default 4096: a bound against livelock, not a number a statement is expected to reach. `0` gives up on the first conflict."
    ),
    lever!(
        Usize,
        id_reservation,
        "Ids a session reserves with each durable write of an id counter. Default 256; `0` or `1` writes the counter once per id. Ids stay dense within a run, a restart leaves the unused part of a reservation as a gap, and an id is never reused."
    ),
    lever!(
        Bool,
        persist_indexes_at_seal,
        "Paged storage only: whether declared range indexes are written to files beside the segments when the store goes quiet, so a restart loads them instead of rebuilding them. Default on; off: a restart rebuilds them."
    ),
    lever!(
        OptMillis,
        range_sidecar_every,
        "Paged storage only: how old a declared range index's file may grow, in milliseconds, before it is written again beside its graph's writes, so that a start after a kill catches it up instead of rebuilding it; one a compaction left unusable is written sooner. Default 3600000 (an hour); `none`: files are written only while a graph is at rest."
    ),
    lever!(
        F64,
        tombstone_ratio,
        "The fraction of tombstones among the sealed segments' versions above which a seal also asks for compaction, whatever the segment count. Default 0.2; `1.0` turns the trigger off."
    ),
    lever!(
        U64,
        tombstone_min_versions,
        "Versions the sealed segments must hold before `tombstone_ratio` is consulted, so a small store is not compacted on every seal. Default 4096."
    ),
    lever!(
        OptMillis,
        compact_max_interval,
        "Paged storage only: the longest the store may go between full compactions while it holds more than one segment, in milliseconds. Default `none`: compaction is scheduled by segment count and tombstone density alone. A paged compaction also emits fresh bases for the adjacency tables and label memberships, so an interval sets how often those are refreshed on a store that writes little."
    ),
    lever!(
        Bool,
        background_compaction,
        "Paged storage only: whether a compaction runs on a thread of its own, so sealed segments keep spilling to disk beside it. Default on; off: it runs on the maintenance thread, and nothing spills until it returns."
    ),
    lever!(
        Bool,
        seal_wide_records_in_chunks,
        "Paged storage sealed at rest only: whether a node or relationship record wider than 16 KiB is sealed in chunks of 8 KiB as segment files are written, its property directory in the first, so a read of a few of its properties opens the chunks that hold them, not the record. Default off: every build from the one that brings this setting reads such a record either way and a build from before does not, so it is turned on once no build a deployment may roll back to predates it. A compaction reseals each record the way this is set."
    ),
    lever!(
        U32,
        compact_fold_percent,
        "Paged storage only: the share of the base's bytes, in percent, that the segments sealed after it may hold before a compaction folds them and the base into a new base. Under it a compaction merges those segments alone and leaves the base as it is; a history purge, tombstone density and a store with no base yet fold whatever the share. Default 25; `0` folds at every compaction."
    ),
    lever!(
        U32,
        background_write_mb_per_sec,
        "Paged storage only: the rate, in MB/s, at which a spilled segment, a compacted segment and the file of derived structures a compaction persists are written, so those writes do not saturate the volume the write-ahead log shares. A close stops the wait, so a paced compaction finishes at full speed within the close's grace. Default 64; `0` leaves them unpaced."
    ),
    lever!(
        U32,
        background_sync_mb,
        "Paged storage only: the size, in MiB, of the pieces in which a bulk background write (a compacted segment, a persisted sidecar) is synced to the device, so that the write-ahead log's sync, which every commit waits on, never queues behind more than one piece of it. A spilled segment is not in pieces: it is synced once, at its end. Default 32. Smaller pieces shorten the longest pause behind a bulk write and slow every commit while one runs; larger pieces do the reverse. `0` syncs each such file only at its end."
    ),
    lever!(
        OptPath,
        backup_dir,
        "Paged storage only, on a server that authenticates: the directory the server backs its paged store up into on a schedule, every `backup_every_secs`, as `BACKUP STORE` does, each backup in a directory of its own named `engram-` and the UTC moment it began (`engram-20261130T044000Z`). A round that finds a backup running is skipped. Once a round's backup finishes, the newest `backup_keep` complete backups are kept, and older ones, and incomplete ones older than the newest complete, are deleted, the round's own always kept; nothing of another name is touched, and a round that fails deletes no backup, only the partial copy it made itself. A round is begun only with room for its copy and `backup_reserve_mb` beside it. A backup's directories and files are readable by the server's user alone. The path must be absolute, and neither inside the paged directory nor inside its log's own. Default `none`: no schedule."
    ),
    lever!(
        U64,
        backup_every_secs,
        "Seconds from one round of the backup schedule to the next; the first round is due that long after the newest complete backup the directory holds, at once when it holds none. Default 86400, a day; under 60 is refused. Nothing without `backup_dir`."
    ),
    lever!(
        U32,
        backup_keep,
        "The complete backups the backup schedule keeps in its directory, newest first. Default 2; `0` is refused. Nothing without `backup_dir`."
    ),
    lever!(
        OptU64,
        backup_reserve_mb,
        "The MiB the volume a backup is written to keeps free after its copy: a round's of the backup schedule, a program's own, and, where this is set, a `BACKUP STORE`'s, which needs room for the backup alone otherwise. One is begun only with room for its copy (the store's segments, its log and a tenth of the segments more) and this beside it, so a directory on the write-ahead log's volume never fills it. A round runs before it prunes, so the volume holds `backup_keep` + 1 copies at its peak. Default `none`: the larger of a twentieth of the volume and 20 GiB, judged at each backup; `0` keeps nothing back."
    ),
    lever!(
        Bool,
        precision_locking,
        "Whether a commit validates the transaction's node-pattern predicates (a pattern's start node, by its labels and property equalities), and the relationships its hops walked, against the rows committed since its snapshot, as well as its read set, which closes phantoms: a statement that would commit over one is aborted with a retryable error. Default on; off: isolation is read committed with read-set validation."
    ),
    lever!(
        Bool,
        lazy_stale_serve,
        "Whether a read of one node's relationships that finds its adjacency table stale first asks whether that node changed, and reads the row the table already holds when it did not. Default on; off: every such reader repairs the table for the whole set of changes on its own thread."
    ),
    lever!(
        Bool,
        sorted_distinct_ids,
        "Whether the distinct ids of a chunk's rows, which a condition, a page's order and a grouping are each asked of once, are gathered in one list, sorted and charged to the statement, and a condition's rows asked by a set of one bit an id. Default on; off: they go through a tree, uncharged, and each row is searched for among those that passed. The rows are the same."
    ),
    lever!(
        Bool,
        writer_column_filter,
        "Whether a statement that writes tests the members of a label its MATCH walks from the label's property columns before it reads any, reading only those its WHERE's conjuncts over the start keep; every member is recorded as read either way. Default on; off: every member is read and left to the WHERE."
    ),
    lever!(
        Bool,
        rel_seed_table_ask,
        "Whether a statement that reads every relationship of named types reads them from those types' adjacency table, and asks for the table where none is held and one is admitted. Default on; off: such a statement reads the store's whole out side whenever its types' relationships have changed, unless a table happens to be held."
    ),
    lever!(
        Bool,
        windowed_expansion,
        "Whether a fixed hop that reads only its adjacency expands a start's adjacency of more than 4,096 entries a window at a time, from a continuation frame, so that a LIMIT that fills stops the hop at the window it is in and the frames it holds are a window's. Default on; off: a frame is pushed for every entry before one is completed."
    ),
    lever!(
        Bool,
        bind_at_the_breaker,
        "Whether a stage binds what only its breaker and the stages after it read of its start (a wide property it scores by, the labels it names a row with) for the rows that reach the breaker, by one read of the node's record a row, instead of for every candidate of its seed."
    ),
    lever!(
        Bool,
        seed_filter_by_conjunct,
        "Whether a read's seed, and a start whose label a MATCH walks, is filtered from the label's columns by the conjuncts of its WHERE the column evaluator takes, the others left to the WHERE, and a seed a LIMIT bounds drives what that filter kept a member at a time where the starts' columns are too wide to hold. Default on; off: the filter is every conjunct over the start or nothing."
    ),
    lever!(
        Bool,
        hop_from_relationships,
        "Whether one hop of named types whose start has no label and no seek that is held is driven from the relationships of those types, each end tested where it is read, where sixteen times their count is at most what the start would walk (the labels its WHERE implies, or every node). Default on; off: the start is walked."
    ),
    lever!(
        Bool,
        few_far_ends,
        "Whether a hop from a start its pattern leaves alone, to a label of at most 1,024 nodes or to nodes a key of its WHERE names, begins at those nodes, where their own relationships cost less to read than the walk the start is left to. Default on; off: that walk answers, over every relationship of the graph where the types' adjacency table is not held. The rows are the same."
    ),
    lever!(
        Bool,
        distinct_by_alias,
        "Whether a DISTINCT over a hop that is ordered by the names of its items (`RETURN DISTINCT n.k AS k ORDER BY k`) is answered in columns, as one ordered by the items themselves is. Default on; off: the general plan answers it, a row at a time, to the same rows in the same order."
    ),
    lever!(
        Bool,
        judged_by_batches,
        "Whether the nodes of a walk that no cached column was lined up with are judged a batch at a time, over the walk's own columns, each later condition asked only of the nodes the ones before it left. Default on; off: each node is asked every condition by itself. The rows and the errors are the same."
    ),
    lever!(
        Bool,
        wait_by_price,
        "Whether a statement whose conditions could be asked over cached columns, one of them not served as a commit publishes, waits for the commit: at the most as long as the walk of its label would take, by what the process has measured such walks at, once in all, and with half of the workers at the most waiting. Default on; off: it walks at once. The answers are the same."
    ),
    lever!(
        Bool,
        column_work_outside_lock,
        "Whether a cached property column is lined up with its label's nodes, and one the cache lets go of is freed, with the cache's lock let go. Default on; off: both are done under it, and every short read and commit of the graph waits for them. The answers are the same."
    ),
    lever!(
        Bool,
        list_prelude,
        "Whether a list a statement's first clause collects (`MATCH .. WITH collect(v.p) AS l`), which the rest reads only as the right side of an IN, is made first and put into the rest as a parameter, where the rest is a shape the columnar pipeline takes. Default on; off: the general plan answers such a statement, with the same rows."
    ),
    lever!(
        Bool,
        bound_end_seek,
        "Whether a hop whose one end its row binds, and whose other a seek names by its map or its WHERE on a declared key, is driven from the named nodes where they are fewer than the bound node's relationships on the hop's side, in a transaction that can write (a writing statement's, its EXISTS, COUNT and pattern comprehensions included, or any statement's in an explicit transaction that can write): each named node's relationships to the bound node are read from the end with fewer, and the pair's range recorded, up to 10,000 a transaction, past which a row records the bound node's range. Default on; off: the hop walks every relationship of its bound node, with the same rows."
    ),
    lever!(
        Bool,
        writer_clause_scan,
        "Whether a writing clause of several driving rows, whose WHERE joins the label its MATCH walks to the row by an equality, reads that label once, keeps its members by the equalities' values, and has each row look its own up; every member is recorded as read once. Default on; off: each row tests the label from its columns by itself."
    ),
    lever!(
        Bool,
        undeclared_map_seek,
        "Whether a writing statement's start whose map has several keys is sought by the undeclared index of the key that names the fewest nodes, where that beats walking the label, or beats its declared keys: a MERGE's where it names no more nodes than the label holds, any other where it would beat the walk as a per-id seek does. Each node it names is read and held to the whole pattern. Default on; off: such a start walks its label, with the same rows in the same order."
    ),
    lever!(
        Bool,
        stage_conditions_early,
        "Whether, in a statement of several stages (MATCH .. WITH .. MATCH ..) run over columns, each condition of a later stage is asked as soon as every name it reads is bound, so that no later hop makes a row it drops. Default on; off: they are asked after the stage's last hop. The rows and their order are the same."
    ),
    lever!(
        Bool,
        staged_conjuncts,
        "Whether a predicate judged from a label's property columns is evaluated a conjunct at a time, each later conjunct only over the members no earlier one answered false for; a member is kept where every conjunct answers true either way. Default on; off: every conjunct is evaluated over every member."
    ),
    lever!(
        Bool,
        adj_change_filter,
        "Whether the per-node check `lazy_stale_serve` makes is answered first by a lock-free filter the writers update, the change log being consulted only when the filter cannot rule the node out. Default on; off: every check reads the change log under the lock writers take."
    ),
    lever!(
        Bool,
        single_node_stale_walk,
        "Whether a read of one node's relationships that cannot use a stale adjacency table, and whose repair would cost more than a reader's limit, reads that node's relationships from the store instead, leaving the repair to the maintenance refresh. Default on; off: the reader repairs the table, re-reading a row for every node changed since it was built."
    ),
    lever!(
        Bool,
        single_flight_repair,
        "Whether readers that find an adjacency table stale take the table's build guard first, so one repairs it and the others wait and use the result. Default off: each reader repairs on its own thread and the first to publish wins, which duplicates work and keeps readers from queueing on one lock."
    ),
    lever!(
        Bool,
        bounded_derived_repair,
        "Whether the maintenance refresh shares its row budget across every stale adjacency table and stops each repair at its share, publishing the table as current to the last change it took in full. Default on; off: tables take the budget first come, first served, and a repair larger than the whole budget is taken whole."
    ),
    lever!(
        Bool,
        amortised_reader_repair,
        "Whether a read of one node's relationships repairs a stale adjacency table whenever the change log can still supply the changes (up to 262,144 rows of repair work) instead of declining past 8,192 rows and reading its own node from the store. Default off."
    ),
    lever!(
        Bool,
        split_maintenance,
        "Whether the refresh of derived structures runs on a thread of its own rather than at the end of the storage maintenance thread's loop. Default on; off: the two share a thread, so a refresh cannot start until a spill or a compaction returns."
    ),
    lever!(
        Bool,
        cheap_repair_pricing,
        "Whether the maintenance refresh prices a stale adjacency table's repair from the lengths of its change logs. Default on; off: it prices each one by walking every change and collecting the changed nodes, once per stale table, under the lock writers record into. Both prices lead to the same repair decisions."
    ),
    lever!(
        Bool,
        members_unmetered_catch_up,
        "Whether a label-membership catch-up that the label's change log covers runs whatever is left of the refresh pass's row budget; a catch-up applies the log in memory and re-reads no rows. Default on; off: it is charged one row per log entry and deferred when it does not fit, and a label deferred until its log overflows is rebuilt whole."
    ),
    lever!(
        Bool,
        catch_up_allowance,
        "Whether, while graphs of more than one realm are held, a realm's refresh pass folds at most 262,144 label-log entries of membership catch-ups, four whole logs, and leaves the rest to its next pass, so a realm of many namespaces does not hold a maintenance thread for all of them. Default on; off: every realm's pass takes every catch-up its logs cover."
    ),
    lever!(
        Bool,
        adjacency_takes_unneeded_membership_half,
        "Whether the refresh pass's adjacency repairs take the whole of a graph's rows when no label-membership snapshot needs any, since a catch-up the log covers re-reads none. Default on; off: adjacency takes half of the rows whatever the membership family needs, and the other half goes unspent."
    ),
    lever!(
        Bool,
        deferred_reader_fold,
        "Whether a reader that repairs an adjacency table publishes it with its overlay and leaves folding the overlay into a new base to the maintenance refresh; a reader still folds once the overlay passes 16 times `adj_overlay_fold`. Default on; off: the reader folds on its query thread, one pass over every row of the table, whenever the overlay passes `adj_overlay_fold`."
    ),
    lever!(
        Bool,
        deferred_members_fold,
        "Whether a reader that catches a label's membership up publishes it with its overlay and leaves folding the overlay into a new base to the maintenance refresh, which folds it and publishes it in place; a reader still folds once the overlay passes 16 times the membership fold threshold, one reader per label. Default on; off: the reader folds on its query thread, a copy of every id of the label, whenever the overlay passes the threshold."
    ),
    lever!(
        Bool,
        deferred_range_fold,
        "Whether a reader that catches a range index up publishes it with its overlay and leaves folding the overlay into a new base to the maintenance refresh, which folds in bounded steps; a reader still folds once the overlay passes 16 times `range_fold_at`, one reader per index. Default on; off: the reader folds on its query thread, one pass over every entry of the index, whenever the overlay passes `range_fold_at`."
    ),
    lever!(
        Bool,
        range_fold_thread,
        "Whether range-index folds run on a thread of their own, one step after another until the overlay is folded, rather than one step per maintenance refresh pass. Default on; off: the refresh pass takes one bounded step each time it runs, and a large index's fold spans several passes."
    ),
    lever!(
        Bool,
        adjacency_build_thread,
        "Whether adjacency tables are built, rebuilt and brought current past a reader's repair ceiling by a thread of their own, which a reader asks instead of building on its query thread or waiting on a build; the reader reads the rows it wants from the store meanwhile. Default on; off: the reader that admits a table builds it on its query thread, and every reader missing it waits for that build."
    ),
    lever!(
        Bool,
        index_build_thread,
        "Whether an undeclared range index a statement seeks is built by a thread of its own, which the statement waits for, so that the build goes on when the statement is stopped and serves the next one (a build of at most 50,000 records stays with the statement, and goes to the thread if the statement is stopped); and whether the undeclared indexes the last run's statements sought are built again after a start. Default off: the statement builds the index on its own thread, and one stopped throws away what it built."
    ),
    lever!(
        Bool,
        gathers_in_turn,
        "Whether a statement that would read a whole label for columns the cache holds nothing of waits for another statement's reading, or the start's, of one of them, and for room beside the readings in flight, which hold together at most a sixteenth of the memory ceiling; at most half the engine workers wait. Default off: each reads the label for itself, at once."
    ),
    lever!(
        Usize,
        range_fold_at,
        "Overlay entries a range index may carry before the maintenance pass folds them into a new base; a reader folds only past 16 times this. Default 0, which keeps the built-in 4096. A fold is one pass over the whole index however large the overlay, so a larger value means fewer folds and a larger overlay for each catch-up to copy and each range read to merge."
    ),
    lever!(
        Usize,
        term_cache_max,
        "Fulltext term indexes held in memory at once; past it the cache is cleared and each index is rebuilt on its next query. Default 0, which keeps the built-in 8."
    ),
    lever!(
        Usize,
        statement_cache,
        "Parsed statements cached for each tenant (realm and namespace) on each engine worker, so statement text that tenant has run on that worker skips the parser; the least recently used goes first, within 8 MiB of statement text per tenant. Default 1024; `0` turns the cache off."
    ),
    lever!(
        Bool,
        statement_growth_report,
        "Whether a statement that grows the process's memory by 32 MiB or more is named in the log, by its shape. The memory is the figure the memory ceiling is held to: the resident set on Linux, the private commit on Windows, the physical footprint on macOS. Default on, and gated: a statement starts from a sample at most 100 ms old, and the memory is read again only if the statement ran for 1 ms or more. Where the process cannot read its memory, nothing is read or reported."
    ),
    lever!(
        Bool,
        statement_growth_exact,
        "Whether the growth report reads the process's memory at the start and at the end of every statement, which is exact to the statement's own start and end and costs two reads per statement. Default off: it is a diagnostic. It has an effect only while `statement_growth_report` is on."
    ),
    lever!(
        Bool,
        parallel_group_fold,
        "Whether a columnar group-by folds across the query pool when every aggregate in it merges exactly (count, count of distinct values, collect, min, max). Default on; off: every group-by folds on one thread. The answer is the same either way, and with no query pool the setting does nothing."
    ),
    lever!(
        Bool,
        planner_statistics,
        "Whether the planner prices a node pattern's inline property map by per-property statistics (distinct values, most common values, a histogram) when ordering paths. Default on; off: it prices each as a point lookup. It changes plans, never answers."
    ),
    lever!(
        OptText,
        wal_dir,
        "Paged storage only: the directory the write-ahead log is kept in, apart from the data, so that the log's sync, which every commit waits on, does not wait behind the data's own writes when the directory is on a device of its own. Default `none`, which keeps the log beside the data. The data directory records the choice, and an open of it without that directory, or with another, is refused."
    ),
    lever!(
        OptText,
        metrics_addr,
        "The address, such as `127.0.0.1:9464`, on which Prometheus metrics are served over HTTP at `/metrics`, with a health check at `/healthz`. Default `none`, which serves neither. The endpoint is plaintext and unauthenticated, so bind it to loopback or a private interface."
    ),
    lever!(
        Bool,
        property_seek,
        "Whether a MATCH anchored on a property value may seek a property range index instead of scanning the label. Default on; off: it scans the label."
    ),
    lever!(
        Bool,
        label_scoped_indexes,
        "Whether a property index declared on a label covers only that label's nodes rather than every node in the partition that carries the property. Default on; off: the index covers the whole partition. A pattern that names the label is answered the same either way."
    ),
    lever!(
        Bool,
        algo_parallel,
        "Whether a graph algorithm may split its fixpoint across the query pool. Default on, and effective only where a query pool is installed (a query parallelism of 2 or more); off: every algorithm runs on the calling thread. The results are bit-identical either way."
    ),
    lever!(
        U64,
        algo_node_ceiling,
        "How many nodes a graph-algorithm projection may hold before the algorithm is refused. Default 20,000,000. The server binary's `ENGRAM_ALGO_NODE_CEILING`, which a refusal names, wins over it."
    ),
    lever!(
        U64,
        algo_edge_ceiling,
        "How many edges a graph-algorithm projection may hold before the algorithm is refused, an undirected edge counted from both ends. Default 200,000,000. The server binary's `ENGRAM_ALGO_EDGE_CEILING` wins over it."
    ),
    lever!(
        U64,
        algo_byte_ceiling,
        "How many bytes of working set a graph-algorithm projection may need before the algorithm is refused. Default 2 GiB (2,147,483,648). A weighted, undirected projection needs about 24 bytes for each edge counted from both ends. The server binary's `ENGRAM_ALGO_BYTE_CEILING` wins over it."
    ),
    lever!(
        U64,
        algo_work_ceiling,
        "The nodes-times-edges work an all-pairs algorithm (betweenness, closeness, Yen's k-shortest paths) may cost before it is refused. Default 10,000,000,000, about a minute of one core. The server binary's `ENGRAM_ALGO_WORK_CEILING` wins over it."
    ),
    lever!(
        Usize,
        algo_cache_bytes,
        "The byte budget of the graph-algorithm result cache that `mutate` writes. Default 512 MiB (536,870,912). The server binary's `ENGRAM_ALGO_CACHE_BYTES` wins over it."
    ),
    lever!(
        Bool,
        trigram_indexes,
        "Whether a declared trigram index may serve `=~`, `CONTAINS`, `STARTS WITH` and `ENDS WITH`. Default on; off: each of those scans the label. The rows are the same either way."
    ),
    lever!(
        Bool,
        bm25_scoring,
        "Whether a fulltext index scored with BM25 answers a query from its term index. Default on; off: the query is answered by a scan that computes the same scores."
    ),
    lever!(
        Bool,
        bm25_by_default,
        "Whether a newly created fulltext index is stamped for BM25 scoring. Default on; off: it is stamped for term-frequency scoring. An index keeps the scoring it was created with however this is set."
    ),
    lever!(
        Bool,
        fulltext_query_language,
        "Whether a full-text query under `db.index.fulltext.queryNodes`, `queryRelationships` and `SEARCH` is read in the query language (`AND`, `OR`, `NOT`, `+`, `-`, parentheses, `title:x`, phrases, `lat*`). Default on; off: it is read as plain words, and its signs only part them."
    ),
    lever!(
        U64,
        degree_table_after,
        "Direct adjacency probes tolerated within one adjacency epoch before a degree or adjacency table may be built, so a one-off query does not pay for a table it uses once. Default 1024; `0` builds on the first probe. The count restarts whenever a relationship of any type is written."
    ),
    lever!(
        Usize,
        adj_overlay_fold,
        "Overlay rows a repaired adjacency table may carry before the overlay is folded into a new base. Default 4096; `0` folds on every repair. While a table carries an overlay, each hop through it pays an extra map lookup."
    ),
    lever!(
        Bool,
        hop_membership_contains,
        "Whether a hop's label filter asks the label's membership view about each node. Default on; off: it materialises the whole label for each published membership snapshot and binary-searches it."
    ),
    lever!(
        Bool,
        adj_snap_memo,
        "Whether a thread reuses the adjacency table snapshot it just resolved when the next probe asks for the same table at the same freshness. Default on; off: every probe builds the lookup key and walks the table map again, once per row. The table served is the same either way."
    ),
    lever!(
        Bool,
        directed_bound_probe,
        "Whether the count fold closes a directed hop by probing the bound endpoint's adjacency row with the direction flipped, so successive probes read the same row. Default on; off: it reads the row of the node being enumerated, a different row on every call. The counts are the same."
    ),
    lever!(
        Bool,
        agg_topk_before_project,
        "Whether an aggregation with ORDER BY and LIMIT picks the groups that survive the limit from the finished aggregates and projects only those. Default on; off: every group is projected and the result is then truncated. The rows are the same."
    ),
    lever!(
        Bool,
        const_projection_fold,
        "Whether `MATCH … RETURN <literals or parameters> [SKIP] [LIMIT]` is answered from a count of the matches, which fixes how many copies of the one constant row are returned. Default on; off: the pattern is enumerated as written."
    ),
    lever!(
        Bool,
        hop_count_memo,
        "Whether the planner's counts of labelled hops are kept on the graph and reused until a relationship of those types or a membership of those labels changes. Default on; off: every estimate walks the smaller label again."
    ),
    lever!(
        Usize,
        members_bitmap_after,
        "Probes of a label's membership base after which the base is answered from a presence bitmap. Default 4096; `0` never builds a bitmap."
    ),
    lever!(
        Bool,
        order_peak_search,
        "Whether the reordering of a `count(*)`-only pattern chooses its path order by searching for the smallest peak intermediate result. Default on; off: it keeps the greedy order, which scores only the next step. The count is the same."
    ),
    lever!(
        Bool,
        count_fold,
        "Whether a `count(*)` over a chain of hops folds the hops it need not materialise into a multiplied count instead of expanding every hop. Default on; off: every hop is expanded and each walk is counted as one row. The counts are the same."
    ),
    lever!(
        Bool,
        count_fold_memo,
        "Whether the count fold remembers a variable's folded count when it depends only on the node's id. Default on; off: it is recomputed on every visit. The counts are the same."
    ),
    lever!(
        Bool,
        fold_child_order,
        "Whether the count fold evaluates a variable's folded children with the semijoin-shaped child first. Default on; off: they run in pattern order. The counts are the same."
    ),
    lever!(
        Bool,
        count_only_reorder,
        "Whether the planner may reorder the hops of a pattern whose statement returns only `count(*)`. Default on; off: the hops run in the order written, and `order_peak_search` has nothing to choose among."
    ),
    lever!(
        Bool,
        fold_hoisted_close,
        "Whether a count fold's close (the hop that joins two nodes already bound) probes a copy of the bound node's adjacency row, read once per binding and sorted by peer, instead of the adjacency table on every probe. Default on; off: every close probes the table. The counts are the same."
    ),
    lever!(
        Usize,
        fold_hoist_after,
        "Probes one binding of a close's bound node answers through the adjacency table before its row is copied out for `fold_hoisted_close`. Default 8; `0` copies the row on the first probe."
    ),
    lever!(
        Bool,
        fold_symmetry_breaking,
        "Whether the count fold enumerates one id order of a set of pattern variables it proves interchangeable and multiplies the count by the factorial of the set's size. Default on; off: every order is enumerated and each walk counted once. The counts are the same."
    ),
    lever!(
        Bool,
        sorted_keys,
        "Whether the distinct rows and the joined rows of the columnar pipeline, told apart by one node or two, are found by sorting them where there are many. Default on; off: a tree of keys finds them. The rows and their order are the same."
    ),
    lever!(
        Bool,
        prop_column_epoch_currency,
        "Whether a cached property column is judged current by the change epochs of its own label and property, so a commit that changed neither leaves it valid. Default on; off: any commit retires every cached column."
    ),
    lever!(
        Bool,
        prefix_streaming,
        "Whether a read-only statement the streaming pipeline cannot run as a whole (one with a procedure `CALL` in the middle) streams its clauses up to the last `WITH` before that clause. Default on; off: every clause runs on the materialising loop. The answers are the same."
    ),
    lever!(
        Bool,
        exists_semi_seek,
        "Whether a correlated `EXISTS` or `NOT EXISTS` on the AND spine of a clause's WHERE, its body's start sought by one key equal to an expression of the outer row, is answered by a semi-seek planned once for the clause: each row evaluates the key once, seeks the start by the uniqueness constraint's markers or the declared index, and reads candidates until one passes. Default on; off: every such row runs the general matcher. The rows are the same."
    ),
    lever!(
        Bool,
        ordered_range_seek,
        "Whether a range (`<`, `<=`, `>`, `>=`) on a declared key whose bound is an integer or a float seeks the index within the bound's class, as a string bound does; it declines where the index holds the other numeric class, which a comparison takes with it. Default on; off: such a range is judged row by row over the label. The rows are the same."
    ),
    lever!(
        Bool,
        range_bound_window,
        "Whether a declared key bounded two or more times by the conjuncts of one AND on one variable, its bounds of one class, is sought as one range of the index, the window the bounds leave, under the seek's cap and margin. Default on; off: each bound is probed alone and the narrowest kept. The rows are the same."
    ),
    lever!(
        Bool,
        sought_rows_from_columns,
        "Whether a seek's rows are read from its label's cached property columns, taken at one vintage, where every column they read is current, instead of a record read for each sought id. Default on; off: a record read for each. The rows are the same."
    ),
    lever!(
        Bool,
        block_returns,
        "Whether the block cache keeps a sampled record (one block in 64) of the blocks it lets go of and reads again: what let them go, how long they were away, the kind of key they begin with and the statement shapes, by digest, that missed and evicted them. Default on; off: no record is kept, and its series stay where they were. What the cache keeps is the same."
    ),
    lever!(
        Bool,
        rel_predicate_pushdown,
        "Whether an `all(x IN <variable-length relationships> WHERE p)` predicate is applied during the expansion, so an edge it rejects is never followed, instead of to the finished paths. Default on; off: paths are enumerated and then filtered. The rows are the same."
    ),
    lever!(
        Bool,
        index_order_page,
        "Whether the first page of an ORDER BY by the keys of a declared index, of a whole label or of the nodes an equality on its first keys names, is read from the index's beginning or end instead of by reading and sorting every such node. Default on; off: every such node is read and sorted. The rows are the same."
    ),
    lever!(
        Bool,
        relationship_indexes,
        "Whether a declared index over a property of relationships is made and sought where a pattern of one hop says a value or a range of it, instead of every relationship of the type being read. Default on; off: none is made. The rows are the same."
    ),
    lever!(
        Bool,
        ordered_page_behind,
        "Whether the first page of an ORDER BY by a property of the nodes a pattern's last hop reaches is gathered a part of the nodes before that hop at a time, each reached node read once for its conditions and its order, instead of from every row of the pattern made first. Default on; off: every row is made first. The rows are the same."
    ),
    lever!(
        Bool,
        composites_of_every_kind,
        "Whether a declared index over several properties holds every node that has the first of them, whatever kind its values are and whether or not it has the others, and is sought by its first two keys or more. Default on; off: it holds the nodes whose values are all strings and is sought by all its keys, which takes less memory. The rows are the same."
    ),
    lever!(
        Bool,
        path_estimate,
        "Whether a path of three or more hops with both ends bound chooses the end to start from by an estimate of the whole path (its measured first hop and a cached estimate of the rest) rather than by comparing the two ends' first hops. Default off: it helps some query shapes and costs others."
    ),
    lever!(
        Bool,
        expand_truncation,
        "Whether a variable-length hop honours LDBC FinBench's truncation parameters: at each step only the `truncationLimit` highest-ranked relationships out of a node are followed, ranked by the relationship property `truncationProperty` names (default `timestamp`) in the order `truncationOrder` gives. Default off, because it changes answers by design; off, those parameters do nothing."
    ),
    lever!(
        Bool,
        prop_column_restamp,
        "Whether a commit that touched neither a cached property column's label nor its property advances that column's stamp instead of retiring it, which keeps columns of properties that have no change log valid across unrelated writes. With it off, a read that waits for a commit to end before it reads a cached column gains nothing by the wait, unless the property has a change log: the commit retires the column. Default off: it is the one cache-currency setting that could serve a stale column if a write path failed to report what it wrote."
    ),
    lever!(
        Bool,
        prop_column_fold,
        "Whether a commit that touched a cached property column's label or its property notes the nodes it changed, which the column reads again at its next use, instead of retiring the column so that the next statement reads the whole label again. Default on; it acts only with `prop_column_restamp` on. Past half of the label changed since the column was read, or an eighth of it where a change does not carry the value written, the column is retired either way."
    ),
    lever!(
        OptUsize,
        prop_column_budget_mb,
        "The property-column cache's size limit, in MiB. Default `none`, a quarter of the memory the process may use and at most 1,024; `0` turns the cache off."
    ),
    lever!(
        OptU64,
        walk_note_age_ms,
        "How long, in milliseconds, a note of a walk of a label's columns that gave up at its statement's share stands without another give-up: the statements after it whose room under their share is no more than what the walk reached decline the walk for their lane's cheaper road. Default `none`, which keeps the built-in ten minutes; `0` keeps no note, so every statement walks such a walk, and gives up, as its own. The rows are the same."
    ),
    lever!(
        Bool,
        column_in_lookup,
        "Whether a column of values tested with IN against a constant list that is not all strings is looked up in the list's sorted values. Default on; off: each value is compared with each item, to the same answers."
    ),
    lever!(
        Bool,
        subquery_end_gather,
        "Whether a subquery hop that reads a property of its end nodes, over a label too large to read whole (`whole_label_read_max`), gathers that property for just the nodes the hop reaches. Default on; off: it reads one projected record per end node."
    ),
    lever!(
        U64,
        whole_label_read_max,
        "The label size, in nodes, past which a statement that needs a property for only part of a label declines to read and cache the label's whole column. Default 0, which keeps the built-in 262144."
    ),
    lever!(
        OptUsize,
        match_start_chunk,
        "Start candidates a writing statement's matcher binds and carries through a path's hops at once, testing the statement's WHERE on each row as its last hop finishes. Default `none`, which keeps the built-in 4096; `0` binds every candidate at once and tests the WHERE after all rows are collected, which holds every candidate row in memory. The rows and their order are the same."
    ),
    lever!(
        OptUsize,
        wide_column_mb,
        "What a label's column of one property may hold, read whole, in MiB, before a page of at most 1,024 rows from one label reads the property for its rows alone: under an ORDER BY with a LIMIT, a plain property item is read after the page for its rows, and a stage whose continuation reads the property reads its survivors from their records. Default `none`, which keeps the built-in 64; `0` counts every column wide. The rows are the same."
    ),
    lever!(
        OptUsize,
        prop_column_round_members,
        "The members of a cached property column each more round of a read's wait stands for: a read that finds a commit of its graph publishing after its wait and its folds waits again once for every this many of the column's members, at least once and at most four times, before it walks the label. Default `none`, which keeps the built-in 65536; `0` makes every read wait once and walk. The answers are the same."
    ),
    lever!(
        Bool,
        tail_span_copyout,
        "Whether a range read copies the unsealed tail's rows out one shard at a time. Default on; off: the read holds every tail shard's read latch for the whole merge, which blocks every writer for that long. The rows are the same either way."
    ),
    lever!(
        Bool,
        audit_aggregation,
        "Whether the audit trail counts a refusal a client repeats into its interval's record and charges every record to its session's share; `false` is the measurement arm, every record on its own and uncharged: a weakened default, which the production profile refuses."
    ),
    lever!(
        Bool,
        realm_worker_share,
        "Whether each tenant's realm runs on at most its share of the engine workers while more than one is served, so that the realms the rest hold at their shares leave it a worker. Default on; `false` is the measurement arm, the workers taking sessions by arrival alone so one tenant's sessions can hold every worker: a weakened default, which the production profile refuses."
    ),
    lever!(
        OptUsize,
        realm_worker_reserve,
        "The reserve-based share of the engine workers, under measurement: `none`, the default, keeps the uniform share; a number lets a tenant's realm run on any worker that leaves one free for each other tenant's realm with nothing running, up to that many, so a lone busy tenant uses every worker the idle tenants do not need. Every turn is then admitted under the dispatch's one lock. `0` is refused, and so is any number beside `realm_worker_share = false`, which counts no realm for it to weigh; under a security configuration it is a weakened default, which the production profile refuses."
    ),
    lever!(
        Usize,
        lane_workers,
        "The lane's workers, apart from the engine workers: they answer what runs no read — a connection's handshake, HELLO and LOGON, a transaction's BEGIN, ROLLBACK and COMMIT, a write and its PULL — while no engine worker would take it, so a load of long reads leaves writers and new connections answered. Writes take every lane worker but one, which is kept for session setup, and each tenant's realm takes its share of them: with two the lane runs one write at a time. A turn the lane has no worker for waits in the engine workers' queue, where an engine worker or the next lane worker to free takes it. A COMMIT is a write when its transaction wrote, and setup when it ran reads alone. A read, a schema command, an administrative statement, a CALL and the COMMIT of a transaction that ran a schema command, an administrative statement or a CALL wait for an engine worker. Default 2; 1 answers no write on the lane; 0 gives every turn to the engine workers."
    ),
    lever!(
        OptUsize,
        standby_workers,
        "Standby engine workers: threads past the engine workers, each called to the queue while a statement has run standby_after_us with a session waiting and no worker idle, taking turns as an engine worker does, and going off duty after a turn that leaves nothing waiting, so that one long statement does not hold every statement behind it. The workers on duty are the pool a tenant's share divides. None is called while the memory reclaim is at work or the governor narrows. Default `none`, as many as the engine workers; 0: none, and every statement waits for an engine worker."
    ),
    lever!(
        U64,
        standby_after_us,
        "How long, in microseconds, a statement runs before a session waiting behind it with no worker idle calls a standby worker. Default 3000."
    ),
    lever!(
        Bool,
        measurement_build,
        "Whether a measurement build serves: one compiled with a measurement switch that changes what it runs by being on, every cancellation checkpoint compiled out, say, so that no statement can be stopped. Default off: such a build refuses to open, naming the switch. On, it serves for the measurement it was built for, as a weakened default, which the production profile refuses. In a build with no such switch it changes nothing."
    ),
];

/// The [`ServerConfig`] fields that are not set by name, each with the
/// reason. A field is here or in [`LEVERS`]; the test beside this module
/// fails when one is in neither.
pub static NOT_LEVERS: &[(&str, &str)] = &[
    (
        "serving_hint",
        "it is what the server reports to a client that asks what it is served under, and the server binary fills it with the values in force",
    ),
    (
        "security",
        "the security configuration is given as a file or TOML text when the database is opened, so that a misspelt security key fails the open",
    ),
    (
        "configure_graph",
        "it is a function applied to every graph: code, not a value",
    ),
    (
        "paged_dir",
        "the paged storage directory is chosen by how the database is opened",
    ),
    (
        "paged_spill_cache",
        "it is the block cache a paged store reads through, which the open supplies",
    ),
    (
        "embedders",
        "embedding providers are built from their specifications, by the server binary (`--embed-provider`) or as a program opens its database (`Options::embed_provider` in Rust, the option `embed_provider` in C), not held as text",
    ),
    (
        "files_of_flags",
        "it is gathered from the files the server binary's own flags name, so that no statement may read one; to set it alone would only name a file that nothing opens",
    ),
    (
        "own_embedders",
        "they are functions of the program that embeds the database, given as it opens it (`Options::embedder` in Rust, `engram_options_set_embedder` in C): code, not a value",
    ),
    (
        "memory_ceiling_off",
        "says the binary was told --memory-max-mb 0: the memory governor is the binary's own, so an embedding has no ceiling to turn off by name",
    ),
    (
        "memory_ceiling_unenforced",
        "says the memory governor the binary started cannot read the process's resident set: it is what the governor found, not a setting",
    ),
    (
        "memory_max_mb",
        "is the binary's --memory-max-mb, which also starts the binary's own memory governor: an embedded database runs none, and names the memory its budgets are sized from with `budget_memory_mb` instead",
    ),
];

/// The lever named `name`.
pub fn find(name: &str) -> Option<&'static Lever> {
    LEVERS.iter().find(|l| l.name == name)
}

/// How many single-character edits turn `a` into `b`, for "the closest is".
pub fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cur = row[j + 1];
            row[j + 1] = (prev + usize::from(ca != cb)).min(row[j] + 1).min(cur + 1);
            prev = cur;
        }
    }
    row[b.len()]
}

fn nearest(name: &str) -> Option<&'static str> {
    closest(name, LEVERS.iter().map(|l| l.name))
}

/// The one of `names` closest to `name`, when one is close enough to be
/// what was meant: within a third of its length in single-character edits,
/// and two edits at least. The rule a misspelt lever's refusal names the
/// closest lever by, and the server binary's a misspelt flag's (ledger
/// L-1685).
pub fn closest<'a>(name: &str, names: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    names
        .into_iter()
        .map(|n| (distance(name, n), n))
        .min()
        .filter(|(d, n)| *d <= (n.len() / 3).max(2))
        .map(|(_, n)| n)
}

/// Set the lever `name` in `cfg` from `value`'s text.
///
/// Refused — and `cfg` left as it was — when no lever has that name, when
/// the name is a field that is not set by text, or when the text is not a
/// value of the lever's kind. `-` and `_` are the same character in a name,
/// so `row-budget` and `row_budget` are one lever.
pub fn set(cfg: &mut ServerConfig, name: &str, value: &str) -> Result<(), LeverError> {
    let wanted = name.trim().replace('-', "_");
    if let Some((n, why)) = NOT_LEVERS.iter().find(|(n, _)| *n == wanted) {
        return Err(LeverError::NotALever { name: n, why });
    }
    let Some(lever) = find(&wanted) else {
        return Err(LeverError::Unknown {
            nearest: nearest(&wanted),
            name: name.to_string(),
        });
    };
    (lever.set)(cfg, value).map_err(|()| LeverError::BadValue {
        name: lever.name,
        value: value.to_string(),
        expects: lever.kind.expects(),
    })
}

/// The lever `name`'s value in `cfg`, as the text [`set`] would take back.
pub fn get(cfg: &ServerConfig, name: &str) -> Option<String> {
    find(&name.trim().replace('-', "_")).map(|l| (l.get)(cfg))
}

/// Every lever's name and its value in `cfg`: the effective configuration.
pub fn effective(cfg: &ServerConfig) -> Vec<(&'static str, String)> {
    LEVERS.iter().map(|l| (l.name, (l.get)(cfg))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lever_is_set_by_its_name_and_reads_back_as_it_was_set() {
        let mut cfg = ServerConfig::default();
        set(&mut cfg, "workers", "3").expect("workers is a lever");
        set(&mut cfg, "group-commit", "off").expect("a dash is an underscore");
        set(&mut cfg, "row_budget", "1_000_000").expect("row_budget is a lever");
        set(&mut cfg, "read_timeout", "none").expect("an optional lever takes none");
        assert_eq!(cfg.workers, 3);
        assert!(!cfg.group_commit);
        assert_eq!(cfg.row_budget, Some(1_000_000));
        assert_eq!(cfg.read_timeout, None);
        assert_eq!(get(&cfg, "workers").as_deref(), Some("3"));
        assert_eq!(get(&cfg, "read_timeout").as_deref(), Some("none"));
    }

    #[test]
    fn an_unknown_lever_is_refused_by_name_with_the_closest_one() {
        let mut cfg = ServerConfig::default();
        let before = effective(&cfg);
        assert_eq!(
            set(&mut cfg, "group_comit", "false"),
            Err(LeverError::Unknown {
                name: "group_comit".to_string(),
                nearest: Some("group_commit"),
            })
        );
        assert!(matches!(
            set(&mut cfg, "nothing_like_any_lever_at_all", "1"),
            Err(LeverError::Unknown { nearest: None, .. })
        ));
        assert_eq!(effective(&cfg), before, "a refused lever changes nothing");
    }

    #[test]
    fn a_value_of_the_wrong_kind_is_refused_and_says_what_is_expected() {
        let mut cfg = ServerConfig::default();
        let workers = cfg.workers;
        let e = set(&mut cfg, "workers", "many").expect_err("not a number");
        assert_eq!(
            e.to_string(),
            "`workers` cannot be set to `many`: it takes a non-negative whole number"
        );
        assert!(set(&mut cfg, "group_commit", "maybe").is_err());
        assert!(set(&mut cfg, "tombstone_ratio", "NaN").is_err());
        assert_eq!(cfg.workers, workers);
    }

    #[test]
    fn a_field_that_is_not_a_lever_says_what_sets_it() {
        let mut cfg = ServerConfig::default();
        match set(&mut cfg, "security", "off") {
            Err(LeverError::NotALever {
                name: "security",
                why,
            }) => {
                assert!(why.contains("file or TOML"), "{why}");
            }
            other => panic!("expected a refusal that names the field, got {other:?}"),
        }
    }

    #[test]
    fn no_name_is_listed_twice() {
        let mut names: Vec<&str> = LEVERS
            .iter()
            .map(|l| l.name)
            .chain(NOT_LEVERS.iter().map(|(n, _)| *n))
            .collect();
        let all = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all);
    }
}
