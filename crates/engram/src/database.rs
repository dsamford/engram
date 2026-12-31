//! A database: opened, used, and closed.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::control::FatalPolicy;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_store::dirlock::DirLock;

use crate::error::{Error, ErrorCode};
use crate::options::{OnFatal, Options, Storage};
use crate::session::{Credentials, Session};

/// How long a close waits for statements that are running, unless told
/// otherwise.
pub const DEFAULT_CLOSE_GRACE: Duration = Duration::from_secs(30);

/// The longest label [`Database::authenticate_from`] takes for a client, in
/// bytes. The login throttle keeps an entry per label it has charged, so a
/// label is bounded as an address is.
pub const MAX_CLIENT_LABEL_BYTES: usize = 256;

/// What an open did and decided, beyond opening.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenReport {
    /// What the open had to say: where the data is, whether encryption at
    /// rest is on, the row budget it derived.
    pub notices: Vec<String>,
    /// Every default the configuration weakens — a keystore kept beside
    /// the data it protects, an audit trail turned off — and each realm
    /// whose keys are held by a customer-held key the configuration no
    /// longer declares. The same lines, in the same order, as the open
    /// writes to its log and its audit trail's configuration record carries.
    /// The open serves nothing, so what a configuration weakens on a network
    /// is named as seen from loopback; what serving on an address adds is
    /// that listener's report (`Server::weakened`). With [`Security::Off`](crate::Security::Off),
    /// which has no defaults to weaken and says so in its own documentation
    /// instead, only what the open itself found or set is here, such as a
    /// metrics listener off loopback, a graph-algorithm ceiling raised above
    /// its default, no row budget, no bound on the results its sessions leave
    /// unpulled (`unpulled_results_mb = 0`), and a measurement build served
    /// because `measurement_build` is set. A database has no memory ceiling
    /// of its own to name here: the memory governor is the server binary's.
    pub weakened: Vec<String>,
}

/// What a close did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CloseReport {
    /// Whether the audit trail confirmed a beacon for its last records.
    /// `None` when the database keeps no audit trail.
    pub audit_beaconed: Option<bool>,
}

/// How the database is, right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Health {
    /// Open and answering.
    Ready,
    /// Closing: no new session is taken.
    Closing,
    /// A durability failure poisoned it: nothing is answered. Close it.
    Poisoned,
    /// Closed.
    Closed,
}

/// How long the close of a database let go of inside its own embedding function
/// waits before it asks again what still runs: it goes on until nothing does.
const CLOSE_ROUND: Duration = if cfg!(test) { Duration::from_millis(100) } else { DEFAULT_CLOSE_GRACE };

/// An open database, until its last handle goes: taken out then, so that the
/// close can be another thread's.
pub(crate) struct Inner(Option<Open>);

impl std::ops::Deref for Inner {
    type Target = Open;

    fn deref(&self) -> &Open {
        self.0.as_ref().expect("a database is there until its last handle goes")
    }
}

pub(crate) struct Open {
    pub(crate) host: Host,
    /// The data directory's lock, and the log directory's when a paged
    /// store keeps its log apart (`wal_dir`). Released LAST, and only by a
    /// close that joined every thread: a second database on a directory a
    /// writer may still be writing would interleave its log.
    lock: Mutex<Vec<DirLock>>,
    /// The largest message the engine takes: a statement that encodes to
    /// more is refused before it is sent.
    pub(crate) max_message_bytes: usize,
    pub(crate) storage: Storage,
    pub(crate) security_on: bool,
    pub(crate) report: OpenReport,
    pub(crate) effective: Vec<(&'static str, String)>,
    pub(crate) asked: Vec<(String, String)>,
    closed: Mutex<Option<Result<CloseReport, Error>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let Some(open) = self.0.take() else {
            return;
        };
        if !open.called_from_its_embedder() {
            open.let_go();
            return;
        }
        // The last handle went inside the database's own embedding function,
        // and a close waits for that function to return: on a thread of its own.
        // A process that ends meanwhile ends it as it ends any thread, and
        // leaves what a process that was ended leaves: what was acknowledged is
        // in the log, and the next open takes the directory over.
        let open = Arc::new(Mutex::new(Some(open)));
        let there = Arc::clone(&open);
        let taken = |from: &Mutex<Option<Open>>| from.lock().unwrap_or_else(|e| e.into_inner()).take();
        let closes = move || {
            if let Some(open) = taken(&there) {
                open.close_till_nothing_runs();
            }
        };
        if std::thread::Builder::new().name("engram-close".into()).spawn(closes).is_err() {
            if let Some(open) = taken(&open) {
                open.let_go();
            }
        }
    }
}

impl Open {
    /// Whether the calling thread runs an embedding function of this database.
    fn called_from_its_embedder(&self) -> bool {
        engram_server::own_embedder::called_from_an_embedder_of(self.host.control())
    }

    /// Close what nobody holds any more, for as long as that takes: nobody waits
    /// for it, and while a function has not returned the directory is not free.
    fn close_till_nothing_runs(&self) {
        loop {
            let closed = close_inner(self, CLOSE_ROUND);
            #[cfg(test)]
            tests::ROUNDS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if !matches!(&closed, Err(e) if e.code() == ErrorCode::CloseIncomplete) {
                break;
            }
        }
        self.keep_what_is_locked();
    }

    /// Close what nobody holds any more.
    fn let_go(&self) {
        // The last handle went without a close: closed here, so a database
        // that goes out of scope does not leave its threads running and its
        // directory locked for the life of the process.
        // A database nobody closed gets the whole grace. One whose close
        // already waited and could not finish gets a last look and no
        // second wait: its caller was told, and chose to let go.
        let waited = self
            .closed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        let grace = if waited { Duration::ZERO } else { DEFAULT_CLOSE_GRACE };
        // Nor does one let go of by its own embedding function wait for it,
        // where no thread could be started that does.
        let grace = if self.called_from_its_embedder() { Duration::ZERO } else { grace };
        let _ = close_inner(self, grace);
        self.keep_what_is_locked();
    }

    fn keep_what_is_locked(&self) {
        // A close that could not finish left the lock where it was, for a
        // later close to release. There is no later: it is kept for the life
        // of the process, because whatever is still running may still write.
        for lock in self.lock.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            let _ = lock.leak();
        }
    }
}

fn close_inner(inner: &Open, grace: Duration) -> Result<CloseReport, Error> {
    let mut slot = inner.closed.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(done) = slot.as_ref() {
        // A close that left something running is not final: asked again, it
        // waits again, and finishes if what was running has ended.
        let unfinished = matches!(done, Err(e) if e.code() == ErrorCode::CloseIncomplete);
        if !unfinished {
            return done.clone();
        }
    }
    let report = inner.host.shutdown(grace);
    let result = if report.still_running.is_empty() {
        // Every thread is joined: nothing reads or writes the store, and the
        // host's stop closed its segment files — a database closed and still
        // held kept them open, and on Windows its directory could not be
        // moved or deleted while it lived (the follow-up L-1310) — so the
        // directory may be opened again, by this process or another.
        inner.lock.lock().unwrap_or_else(|e| e.into_inner()).clear();
        if report.synced {
            Ok(CloseReport {
                audit_beaconed: report.audit_beaconed,
            })
        } else if let Some(why) = inner.host.poisoned() {
            // A database that failed says so when it is closed, whatever it
            // was stored on: the close of one that was poisoned is not a
            // clean close.
            Err(Error::new(
                ErrorCode::Poisoned,
                format!(
                    "the database was poisoned ({why}): nothing after that failure was acknowledged, \
                     and what was acknowledged before it is there when the directory is opened again"
                ),
            ))
        } else {
            Err(Error::new(
                ErrorCode::Poisoned,
                "the closing sync of the write-ahead log failed: what was acknowledged before it is on \
                 disk, and nothing after it was acknowledged",
            ))
        }
    } else {
        // Something may still write. The lock is KEPT — where it is, so a
        // later close that finds everything ended can release it, and for
        // the life of the process if none does — and the close says so.
        Err(Error::new(
            ErrorCode::CloseIncomplete,
            format!(
                "the database did not stop within its grace period: {} still running. The data \
                 directory's lock is kept, because a second database on it could interleave its log \
                 with a writer that has not finished. Closing again waits again",
                report.still_running.join(", ")
            ),
        ))
    };
    *slot = Some(result.clone());
    result
}

/// A database.
///
/// Cheap to clone: every clone is the same database, and it closes when
/// [`Database::close`] is called or the last clone is dropped.
#[derive(Clone)]
pub struct Database {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("storage", &self.inner.storage)
            .field("authenticates", &self.inner.host.authenticates())
            .field("health", &self.health())
            .finish()
    }
}

fn open_failed(what: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::OpenFailed, what.to_string())
}

/// A paged directory holds `seg-*.seg` files; a resident open of one would
/// read only its log and serve an empty or partial database without a word.
fn holds_segments(dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut segs: Vec<String> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("seg-") && n.ends_with(".seg"))
        .collect();
    segs.sort();
    segs
}

impl Database {
    /// Open a database.
    ///
    /// Everything the server binary does at its boot is done here, in the
    /// same order and by the same code: the data directory is locked before
    /// anything else, encryption at rest is decided before the first value
    /// is read, the store is opened — refusing rather than starting empty
    /// over a directory it could not read — and the engine is started with
    /// its maintenance, its group-commit flusher and its workers.
    ///
    /// Returns once the database is ready to answer, or with the reason it
    /// is not. A refused open leaves nothing behind: no thread, no lock.
    ///
    /// A security configuration ([`Options::security`]) that cannot be read,
    /// does not parse, or holds settings its own rules refuse is the
    /// caller's to correct, and is refused with
    /// [`ErrorCode::InvalidArgument`] before anything else is looked at, as
    /// the keyed tools ([`crate::tools::export_with`],
    /// [`crate::tools::import_with`]) refuse it. A directory another database
    /// holds is [`ErrorCode::Locked`], one that cannot be created
    /// [`ErrorCode::Io`], and what else the open finds against the
    /// directory, the configuration or the platform
    /// [`ErrorCode::OpenFailed`].
    pub fn open(options: Options) -> Result<Database, Error> {
        let Options {
            storage,
            security,
            coordinate,
            on_fatal,
            stop_poll,
            handoff_spin,
            mut cfg,
            asked,
            log_sink,
            row_budget_set,
            embedders_said,
        } = options;
        if let Some(sink) = log_sink {
            engram_observe::log::set_sink(Some(sink));
        }
        let mut report = OpenReport::default();

        // The security configuration first: it says what the open may do
        // with the directory. One that will not be read is the caller's
        // mistake, refused as the keyed tools refuse it.
        let mut sec: Option<SecurityConfig> = security.configuration()?;

        let dir: Option<PathBuf> = match &storage {
            Storage::InMemory => None,
            Storage::Durable(dir) | Storage::Paged { dir, .. } => Some(dir.clone()),
        };
        if cfg.wal_dir.is_some() && !matches!(storage, Storage::Paged { .. }) {
            return Err(open_failed(
                "wal_dir keeps a paged store's write-ahead log apart from its segments, and this \
                 database is not paged: open it with Options::paged, or without wal_dir",
            ));
        }
        if let Storage::Durable(dir) = &storage {
            if dir.join(engram_log::WAL_DIR_MARKER).exists() {
                return Err(open_failed(format!(
                    "{} keeps its write-ahead log apart from its data ({}), as only a paged store \
                     does: opened as a resident database it would read an empty log and none of \
                     its writes. Open it paged, with the wal_dir it names",
                    dir.display(),
                    engram_log::WAL_DIR_MARKER
                )));
            }
            let segs = holds_segments(dir);
            if !segs.is_empty() {
                return Err(open_failed(format!(
                    "{} holds {} paged segment file(s) ({}…): opened as a resident database it would \
                     read only its log and ignore every one of them. Open it paged: Options::paged in Rust, \
                     `storage = paged` through the C API",
                    dir.display(),
                    segs.len(),
                    segs[0]
                )));
            }
        }
        if sec.is_none() {
            if let Some(d) = dir.as_deref() {
                if d.join(engram_server::at_rest::MARKER).exists() {
                    return Err(open_failed(format!(
                        "{} has been encrypted at rest, and this open names no security configuration: \
                         its sealed values would not open, and new ones would be written in the clear \
                         beside them. Open it with the configuration that holds its keys \
                         (Options::security)",
                        d.display()
                    )));
                }
            }
        }
        // The metrics endpoint is plaintext and asks nobody who they are.
        // Off loopback it is a weakened default, and one the configuration
        // must have allowed: the server's one rule for it, which the boot
        // holds it to again and records.
        if let Some(addr) = cfg.metrics_addr.as_deref() {
            if let Some(w) = engram_server::metrics_weakened(addr, sec.as_ref()).map_err(open_failed)? {
                report.weakened.push(w);
            }
        }
        // A budget of zero rows is no budget, as it is on the server's
        // command line: a statement that could return nothing is not a
        // bound anyone means.
        if cfg.row_budget == Some(0) {
            cfg.row_budget = None;
        }
        let max_message_bytes = cfg.max_message_bytes;
        // A measurement build, compiled with a switch that changes what it
        // runs by being on, opens only when `measurement_build` says it is
        // for a measurement: refused before the directory is touched, as the
        // boot would refuse it after.
        engram_server::measurement_build_admitted(
            &engram_graph::measurement_build(),
            cfg.measurement_build,
            sec.as_ref(),
        )
        .map_err(open_failed)?;
        if let Some(s) = sec.as_mut() {
            // A measurement arm set by name, which the file's profile holds
            // as it holds the file's own settings: refused before the
            // directory is touched, as the boot would refuse it after.
            engram_server::audit_aggregation_under_the_profile(s, cfg.audit_aggregation).map_err(open_failed)?;
            // And the realm share of the engine workers off: one tenant's
            // sessions could hold every worker.
            engram_server::realm_worker_share_under_the_profile(s, cfg.realm_worker_share).map_err(open_failed)?;
            // And the reserve-based share, under measurement.
            engram_server::realm_worker_reserve_under_the_profile(s, cfg.realm_worker_reserve).map_err(open_failed)?;
            // And no authentication threads, set by name: a login would be
            // verified on an engine worker in a turn counted to no tenant.
            engram_server::auth_threads_under_the_profile(s, cfg.auth_threads).map_err(open_failed)?;
            // So is a row budget turned off in code: one tenant's statement
            // could take the process's memory.
            engram_server::bounds_under_the_profile(s, &cfg).map_err(open_failed)?;
            s.data_dir = dir.clone();
            s.check_data_dir().map_err(open_failed)?;
            // A split keystore is made by the keystore's ceremony, never by an
            // open: its shares would reach this process's log.
            if let Some(k) = s.keys.as_ref() {
                engram_server::audit::no_split_keystore_at_boot(k).map_err(open_failed)?;
            }
        }

        // The lock, before anything is read or written.
        let mut locks: Vec<DirLock> = Vec::new();
        if let Some(d) = dir.as_deref() {
            // `pid N` and nothing after it: the form a later open parses to
            // learn whether the holder is still alive, so that a lock a killed
            // process left behind is taken over and not held for ever.
            locks.push(
                DirLock::acquire(d, &format!("pid {}", std::process::id())).map_err(|e| {
                    Error::new(
                        ErrorCode::Locked,
                        format!("the data directory is in use: {e}"),
                    )
                })?,
            );
        }
        // A lock a holder that died left behind is taken over, and said: a
        // process ended without letting the directory go.
        if let Some(prev) = locks.first().and_then(DirLock::replaced) {
            report.notices.push(format!(
                "the data directory's lock left by {prev} was taken over: that process ended without \
                 letting go, and holds it no longer"
            ));
        }

        // Encryption at rest, decided before any store opens.
        let at_rest = match (dir.as_deref(), sec.as_ref()) {
            (Some(d), Some(s)) => {
                std::fs::create_dir_all(d).map_err(|e| Error::new(ErrorCode::Io, e.to_string()))?;
                // With the log directory, whose filesystem unlock material
                // is refused on as the data's is; a durable database's log,
                // which is never checkpointed, as its own (ledger L-798).
                // What it weakens is in the boot's one list, below.
                let decided = match &storage {
                    Storage::Durable(_) => engram_server::at_rest::prepare_resident(s, d),
                    _ => engram_server::at_rest::prepare_with_log_dir(s, d, cfg.wal_dir.as_deref().map(Path::new)),
                }
                .map_err(open_failed)?;
                report.notices.extend(decided.notices.iter().cloned());
                if decided.at_rest.is_some() && !decided.held_plaintext {
                    report
                        .notices
                        .push(format!("encryption at rest is on for {}", d.display()));
                }
                decided.at_rest
            }
            _ => None,
        };

        let store = match &storage {
            Storage::InMemory => {
                report
                    .notices
                    .push("in memory only: closing the database loses everything".to_string());
                Store::new()
            }
            Storage::Durable(d) => {
                std::fs::create_dir_all(d).map_err(|e| Error::new(ErrorCode::Io, e.to_string()))?;
                let wal = d.join("engram.wal");
                let store = Store::open_wal_with(&wal, at_rest).map_err(|e| {
                    open_failed(format!(
                        "cannot open the data directory {}: {e}. Refusing to start empty over a \
                         directory that was asked for",
                        d.display()
                    ))
                })?;
                // An opt-in is complete once the store has adopted what the
                // directory held: only now is its marker written (M20).
                if let Some(ar) = store.at_rest() {
                    engram_server::at_rest::complete_opt_in(d, ar).map_err(open_failed)?;
                }
                report.notices.push(format!("durable: {}", wal.display()));
                store
            }
            Storage::Paged {
                dir: d,
                cache_bytes,
            } => {
                std::fs::create_dir_all(d).map_err(|e| Error::new(ErrorCode::Io, e.to_string()))?;
                // The log: beside the segments, or in `wal_dir`, which is
                // locked as the data directory is before anything is written
                // in it. `place_wal` refuses an open that would leave the log
                // behind or take another database's.
                let wal_dir = cfg.wal_dir.as_deref().map(Path::new);
                if let Some(w) = wal_dir {
                    std::fs::create_dir_all(w).map_err(|e| Error::new(ErrorCode::Io, e.to_string()))?;
                    let apart = match (std::fs::canonicalize(w), std::fs::canonicalize(d)) {
                        (Ok(a), Ok(b)) => a != b,
                        _ => true,
                    };
                    if apart {
                        let l = DirLock::acquire(w, &format!("pid {}", std::process::id())).map_err(|e| {
                            Error::new(
                                ErrorCode::Locked,
                                format!("the log directory is in use: {e}"),
                            )
                        })?;
                        // Said as the data directory's is.
                        if let Some(prev) = l.replaced() {
                            report.notices.push(format!(
                                "the log directory's lock left by {prev} was taken over: that process ended \
                                 without letting go, and holds it no longer"
                            ));
                        }
                        locks.push(l);
                    }
                }
                let wal = engram_log::place_wal(d, wal_dir).map_err(open_failed)?;
                engram_graph::Graph::give_the_store_its_keys();
                let (store, cache) = Store::open_paged_dir_with_wal_with(
                    d,
                    *cache_bytes,
                    &wal,
                    at_rest,
                )
                .map_err(|e| {
                    open_failed(format!(
                        "cannot open the paged directory {}: {e}. Refusing to start empty over a \
                             directory that was asked for",
                        d.display()
                    ))
                })?;
                // A writable open, as the server's: the range-index files
                // stamped above the clock the replay recovered are removed
                // before anything is committed (ledger L-2225).
                store.remove_index_files_ahead_of_its_clock();
                if let Some(ar) = store.at_rest() {
                    engram_server::at_rest::complete_opt_in(d, ar).map_err(open_failed)?;
                }
                // What the open replayed, and what is on disk: an open that
                // moved the clock past an earlier build's file seals what it
                // replayed, which then is neither in the tail nor on disk
                // (ledger L-1948).
                report.notices.push(format!(
                    "paged: {} — {} segment(s) on disk, {} version(s) replayed from {}",
                    d.display(),
                    store.segment_count() - store.resident_segment_count(),
                    store.records_replayed_at_open(),
                    wal.display()
                ));
                cfg.paged_dir = Some(d.clone());
                // `cfg.wal_dir` stays as it was asked for: the boot names the
                // log kept apart by it in the keys' weakened default, which
                // the open report carries.
                cfg.paged_spill_cache = Some(cache);
                store
            }
        };

        // The row budget derived from the memory the platform lets the
        // process use, or from `budget_memory_mb` where that is lower, as
        // the binary derives its own, unless one was asked for. A database
        // runs no memory governor, so this budget is its one bound on a
        // statement's memory, and its account says what the platform could
        // not report and what to set then: `budget_memory_mb`, which the
        // boot sizes the adjacency and statement-cache budgets from too, or
        // the row budget. The binary's --memory-max-mb is no setting here
        // (L-1550, L-1696).
        if !row_budget_set {
            let (budget, why) = engram_server::auto_row_budget(cfg.budget_memory_mb);
            cfg.row_budget = Some(budget);
            report.notices.push(format!("row budget: {why}"));
        }
        for (name, said) in &embedders_said {
            report.notices.push(format!("embedding provider `{name}` {said}"));
        }
        let security_on = sec.is_some();
        cfg.security = sec.map(Arc::new);
        let effective = engram_server::levers::effective(&cfg);

        let (realm, ns) = (Realm(coordinate.0), Namespace(coordinate.1));
        let host = Host::start(
            move || (store, realm, ns),
            cfg,
            HostOptions {
                fatal: match on_fatal {
                    OnFatal::Poison => FatalPolicy::Poison,
                    OnFatal::Abort => FatalPolicy::Abort,
                },
                serve_on: None,
                stop_poll,
                handoff_spin,
                // A library reads no environment: what the database runs
                // with is what `Options` says, and `Options::from_env` is
                // the one way a variable reaches it.
                read_environment: false,
            },
        )
        .map_err(|e| {
            // A start that left a thread running may still write: the lock
            // is kept, so nothing opens the directory under it.
            let incomplete = e
                .get_ref()
                .is_some_and(|inner| inner.is::<engram_server::host::StartIncomplete>());
            if incomplete {
                for held in locks.drain(..) {
                    let _ = held.leak();
                }
            }
            open_failed(e)
        })?;
        // What the configuration weakens, and what the boot found — a
        // keystore beside the data, a graph-algorithm ceiling raised, a realm
        // under a key no longer declared: the boot's one list, which it
        // logged and put on its audit record.
        report.weakened = host.weakened().to_vec();

        Ok(Database {
            inner: Arc::new(Inner(Some(Open {
                host,
                lock: Mutex::new(locks),
                max_message_bytes,
                storage,
                security_on,
                report,
                effective,
                asked,
                closed: Mutex::new(None),
            }))),
        })
    }

    /// What the open did and decided.
    pub fn open_report(&self) -> &OpenReport {
        &self.inner.report
    }

    /// Where the data lives.
    pub fn storage(&self) -> &Storage {
        &self.inner.storage
    }

    /// Whether sessions authenticate.
    pub fn authenticates(&self) -> bool {
        self.inner.host.authenticates()
    }

    /// How the database is, right now.
    ///
    /// Never waits: asked while a close is running — which holds the
    /// database for as long as its grace period — it answers
    /// [`Health::Closing`].
    pub fn health(&self) -> Health {
        let closed = match self.inner.closed.try_lock() {
            Ok(slot) => slot.is_some(),
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner().is_some(),
            // Held by the close that is running.
            Err(std::sync::TryLockError::WouldBlock) => return Health::Closing,
        };
        if closed {
            Health::Closed
        } else if self.inner.host.poisoned().is_some() {
            Health::Poisoned
        } else if self.inner.host.closing() {
            Health::Closing
        } else {
            Health::Ready
        }
    }

    /// A session on the default graph, logged on as nobody.
    ///
    /// On a database opened with [`Security::Off`](crate::Security::Off) that is the program's
    /// own, trusted session. On one that authenticates it is refused
    /// ([`ErrorCode::Unauthorized`]): use [`Database::authenticate`].
    pub fn session(&self) -> Result<Session, Error> {
        Session::open(self.inner.host.connect()?, None, None, self.inner.max_message_bytes)
    }

    /// A session on the graph `(realm, namespace)`.
    ///
    /// With [`Security::Off`](crate::Security::Off) any graph a session names exists: it is
    /// created empty the first time one is asked for. With security on,
    /// only the graphs the configuration declares are served, and one the
    /// database does not serve is refused ([`ErrorCode::GraphNotServed`]).
    pub fn session_on(&self, realm: u32, namespace: u32) -> Result<Session, Error> {
        Session::open(
            self.inner.host.connect()?,
            Some((realm, namespace)),
            None,
            self.inner.max_message_bytes,
        )
    }

    /// A session logged on with `credentials`, on the graph its principal
    /// is bound to — or on `graph`, when it names one it may open.
    ///
    /// Everything the session does is authorized, limited and audited as
    /// that principal, exactly as over Bolt.
    ///
    /// The session is the program's own, opened in-process, so it keeps the
    /// local privileges in every profile: it may present the bootstrap
    /// token, and it administers without TLS, where a Bolt client from
    /// loopback needs TLS for both outside `profile = "development"`. The
    /// credentials are the program's to present, then, never another
    /// client's that the program relays: one logged on here holds the
    /// program's local privileges — a leaked bootstrap token included, which
    /// a socket from off the host is always refused. A relayed client logs
    /// on through [`Database::authenticate_from`], which holds none of them.
    ///
    /// Refused ([`ErrorCode::NotOffered`]) on a database that does not
    /// authenticate — one opened with [`Security::Off`](crate::Security::Off), or with a
    /// configuration whose authentication is off. Such a database checks no
    /// credential, so a session it handed back for one would look like a
    /// login that had succeeded, whatever the password.
    pub fn authenticate(
        &self,
        credentials: Credentials<'_>,
        graph: Option<(u32, u32)>,
    ) -> Result<Session, Error> {
        self.refuse_unless_authenticating()?;
        Session::open(
            self.inner.host.connect()?,
            graph,
            Some(credentials),
            self.inner.max_message_bytes,
        )
    }

    /// [`Database::authenticate`] for a client the program relays — a
    /// gateway's user, say — named by `client`, a label the program chooses
    /// for it: its address, or its id in the program's own terms.
    ///
    /// The session is that client's in what the database counts. Its failed
    /// logons are throttled under the label, apart from every other client's
    /// and from the program's own, so one relayed client's guessing holds
    /// back that client and nobody else, while each account's own failures
    /// back it off as they do anywhere. A label that is an IPv6 address is
    /// counted by its /64, as a Bolt client's address is, so every address of
    /// one host's /64 is one client; the audit trail's records name the label
    /// whole, as they name a Bolt client's whole address. It is never a
    /// loopback peer, whatever the label says: the bootstrap token is
    /// refused on it, and so is administration without TLS. And it takes its
    /// place under the connection caps, per identity and per tenant, as a
    /// Bolt client's session does. A session from [`Database::authenticate`] is the
    /// program's own, and none of that applies to it.
    ///
    /// Refused ([`ErrorCode::InvalidArgument`]) for an empty label or one
    /// longer than [`MAX_CLIENT_LABEL_BYTES`], and ([`ErrorCode::NotOffered`])
    /// on a database that does not authenticate, as `authenticate` is.
    pub fn authenticate_from(
        &self,
        client: &str,
        credentials: Credentials<'_>,
        graph: Option<(u32, u32)>,
    ) -> Result<Session, Error> {
        if client.is_empty() || client.len() > MAX_CLIENT_LABEL_BYTES {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "a client's label is 1 to {MAX_CLIENT_LABEL_BYTES} bytes; this one is {}",
                    client.len()
                ),
            ));
        }
        self.refuse_unless_authenticating()?;
        Session::open(
            self.inner.host.connect_forwarded(client)?,
            graph,
            Some(credentials),
            self.inner.max_message_bytes,
        )
    }

    /// `NotOffered` on a database that checks no credential: a session
    /// handed back for one would look like a login that had succeeded.
    fn refuse_unless_authenticating(&self) -> Result<(), Error> {
        if self.inner.host.authenticates() {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::NotOffered,
            "this database does not authenticate: it checks no credential, so it cannot log anyone \
             on. Open it with a security configuration that requires authentication, or use \
             Database::session",
        ))
    }

    /// Back this paged database up to `to`, a directory that is absent or
    /// empty, while it runs: what `BACKUP STORE TO` does, and
    /// [`tools::restore_paged`](crate::tools::restore_paged) restores. Returns
    /// once the backup is whole. Statements go on meanwhile; what commits after
    /// the cut isn't in it.
    ///
    /// It reads the store no faster than `background_write_mb_per_sec` lets a
    /// compaction write, and is begun only where the volume of `to` has room for
    /// the copy and `backup_reserve_mb` beside it: unless set, the larger of a
    /// twentieth of that volume and 20 GiB. `to` lies neither in the database's
    /// directory nor in its log's own, and holds neither. One backup runs at a time.
    ///
    /// It holds no key. Copy the keystore AFTER it: a key rotated while it ran,
    /// or since the last copy, is one that part of it opens with.
    ///
    /// A close ends a backup that runs ([`ErrorCode::Closed`]), and one that did
    /// not come to its end holds a file `INCOMPLETE`: no restore takes it.
    ///
    /// On a database that authenticates its sessions this is refused
    /// ([`ErrorCode::NotOffered`]): there a backup is a right, and on the record
    /// as whoever asked, so it is asked for in a session, by `BACKUP STORE TO`.
    /// A durable database, whose log is all of it, is backed up by
    /// [`tools::backup`](crate::tools::backup), while it runs too.
    pub fn backup(&self, to: impl AsRef<std::path::Path>) -> Result<crate::tools::BackupReport, Error> {
        use engram_server::admin::NotBackedUp;
        let to = to.as_ref();
        let named = to.to_str().ok_or_else(|| {
            Error::new(ErrorCode::InvalidArgument, format!("the directory {} is not named in UTF-8", to.display()))
        })?;
        match self.inner.host.backup(named) {
            Ok(m) => Ok(crate::tools::BackupReport::of_paged(m)),
            Err(NotBackedUp::Authenticates) => Err(Error::new(
                ErrorCode::NotOffered,
                "this database authenticates its sessions, so a backup of it is a right: ask for it in a session \
                 of who holds it, by `BACKUP STORE TO '<directory>'`",
            )),
            Err(NotBackedUp::NotPaged) => Err(Error::new(
                ErrorCode::NotOffered,
                "only a paged database is backed up so: a durable one is backed up by `tools::backup`, or \
                 `engram_backup` in C, and one in memory has nothing to back up",
            )),
            Err(NotBackedUp::Refused(why)) => Err(why.into()),
            Err(NotBackedUp::Running(other)) => Err(Error::new(
                ErrorCode::Busy,
                format!("a backup of this database to {other} is running: one at a time"),
            )),
            Err(NotBackedUp::NotBegun(why)) => Err(Error::new(ErrorCode::Io, why)),
            Err(NotBackedUp::Failed(why)) => Err(crate::tools::not_backed_up(to, why)),
        }
    }

    /// Close the database, waiting up to [`DEFAULT_CLOSE_GRACE`] for the
    /// statements that are running.
    pub fn close(&self) -> Result<CloseReport, Error> {
        self.close_within(DEFAULT_CLOSE_GRACE)
    }

    /// Close the database: no new session; every listener stopped; every
    /// statement the engine had been given, answered; the write-ahead log
    /// synced; the audit trail beaconed; every thread joined; its files
    /// closed, so the process that closed it can move or delete its
    /// directory while this handle lives; and then, last, the data directory
    /// unlocked.
    ///
    /// `grace` is how long to wait for the statements that are running: what
    /// still runs when it is over is cancelled, and what has not begun is
    /// refused, each failing with [`ErrorCode::Closed`]. If something
    /// did not stop even then, the close says what
    /// ([`ErrorCode::CloseIncomplete`]) and KEEPS the directory's lock:
    /// nothing may open that directory under a writer.
    ///
    /// Sessions still open find their database closed. Calling it again
    /// answers what the first call did.
    ///
    /// Refused ([`ErrorCode::Busy`]) from inside an embedding function of
    /// this database ([`crate::embed`]), which the close would wait for. A
    /// call of such a function that has not returned is something that did
    /// not stop: the close is incomplete until it has.
    pub fn close_within(&self, grace: Duration) -> Result<CloseReport, Error> {
        if self.inner.called_from_its_embedder() {
            return Err(crate::embed::called_back());
        }
        close_inner(&self.inner, grace)
    }

    /// Whether the calling thread runs an embedding function of this
    /// database. For the C ABI, which ends a handle by its close and must
    /// refuse before it does.
    #[doc(hidden)]
    pub fn called_from_its_embedder(&self) -> bool {
        self.inner.called_from_its_embedder()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use super::*;

    /// How often a close that nobody waits for has looked.
    pub(super) static ROUNDS: AtomicUsize = AtomicUsize::new(0);

    /// The function lets go of the last handle and returns only when the close
    /// has given up waiting for it twice.
    #[test]
    #[allow(clippy::disallowed_methods)] // A wall clock: the close is another thread's.
    fn a_close_nobody_waits_for_goes_on_until_the_function_has_returned() {
        let dir = std::env::temp_dir().join(format!("engram-lib-close-goes-on-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let last: Arc<Mutex<Option<Database>>> = Arc::default();
        let own = {
            let last = Arc::clone(&last);
            move |texts: &[String]| {
                let db = last.lock().expect("the handle").take();
                drop(db);
                let began = Instant::now();
                while ROUNDS.load(Ordering::SeqCst) < 2 && began.elapsed() < Duration::from_secs(20) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(vec![vec![1.0]; texts.len()])
            }
        };
        let options = Options::durable(&dir).workers(2).embedder_fn("last", "s@1", own).expect("a name");
        let db = Database::open(options).expect("a database opens");
        let mut s = db.session().expect("a session");
        *last.lock().expect("the handle") = Some(db);
        // Ended by the close, which the function outlasts.
        let _ = s.run("RETURN ai.text.embed('a', 'last')", ()).map(drop);
        drop(s);

        let began = Instant::now();
        loop {
            match Database::open(Options::durable(&dir).workers(2)) {
                Ok(db) => {
                    db.close().expect("closed");
                    break;
                }
                Err(e) => assert!(
                    began.elapsed() < Duration::from_secs(40),
                    "a close that gave up once keeps the directory for the process's life: {e}"
                ),
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(ROUNDS.load(Ordering::SeqCst) > 2, "the fixture: the function returned before the close gave up on it");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
