//! How a database is opened.
//!
//! [`Options`] says three things — where the data lives, whether the
//! database authenticates, and every other setting by name — and nothing in
//! it is read from the process's environment unless [`Options::from_env`]
//! is called.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use engram_server::ServerConfig;

use crate::error::Error;

/// What [`Options::from_env`] read: each variable it found, with whether
/// its value was applied or why it was refused.
pub type EnvReport = Vec<(String, Result<(), Error>)>;

/// Where a database's data lives.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Storage {
    /// In memory only. Closing the database loses everything.
    InMemory,
    /// In a directory, fully resident, with a write-ahead log: every write
    /// is on disk before it is acknowledged, and an open replays the log.
    Durable(PathBuf),
    /// In a directory, paged: bigger than memory. Sealed segments are read
    /// through a block cache of `cache_bytes`; a write-ahead log fronts the
    /// unsealed tail, so durability is the same as [`Storage::Durable`].
    Paged {
        /// The directory.
        dir: PathBuf,
        /// The block cache's budget, in bytes.
        cache_bytes: usize,
    },
}

/// Whether, and how, a database authenticates.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Security {
    /// No authentication, no authorization, no audit trail, and any graph a
    /// session names is created for it. The embedding's own mode: the
    /// program is the only principal there is. Administrative statements
    /// are not offered — there is no catalogue for them to administer.
    Off,
    /// The server binary's secure defaults: authentication required, an
    /// audit trail kept beside the data, only the default graph served.
    /// The first administrator logs on with the bootstrap token the open
    /// writes beside the data directory.
    Defaults,
    /// A configuration file (TOML): accounts, grants, keys, the audit
    /// trail, the namespaces served.
    File(PathBuf),
    /// The same configuration, as text.
    Toml(String),
}

impl Security {
    /// The security configuration this names, read as each of its readers
    /// reads it: [`Database::open`](crate::Database::open) and the keyed
    /// tools ([`export_with`](crate::tools::export_with),
    /// [`import_with`](crate::tools::import_with)) alike, so all three
    /// refuse one configuration with one code. `None` for [`Security::Off`],
    /// which names none. A file that cannot be read, and text that does not
    /// parse or that the configuration's own rules refuse, is the caller's
    /// to correct: [`ErrorCode::InvalidArgument`](crate::ErrorCode::InvalidArgument),
    /// naming what is wrong and where. The open once answered
    /// [`ErrorCode::OpenFailed`](crate::ErrorCode::OpenFailed) for what the
    /// tools answered so (ledger L-1470).
    pub(crate) fn configuration(&self) -> Result<Option<engram_server::config::SecurityConfig>, Error> {
        use engram_server::config::SecurityConfig;
        match self {
            Security::Off => Ok(None),
            Security::Defaults => Ok(Some(SecurityConfig::default())),
            Security::File(path) => SecurityConfig::load(path).map(Some),
            Security::Toml(text) => SecurityConfig::parse(text).map(Some),
        }
        .map_err(|e| {
            Error::new(
                crate::ErrorCode::InvalidArgument,
                format!("the security configuration: {e}"),
            )
        })
    }
}

/// What a failure the store cannot recover from does. See
/// [`Options::on_fatal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OnFatal {
    /// Poison the database: nothing more is answered, and the program goes
    /// on. The default.
    Poison,
    /// End the process at once, by `abort()`: no thread is joined and no
    /// destructor runs, so the next open takes over the data directory's lock
    /// the process left. The server binary instead stops in order — every
    /// thread joined, the lock released — and exits with status 3.
    Abort,
}

/// How a database is opened. See the module documentation.
#[derive(Clone)]
pub struct Options {
    pub(crate) storage: Storage,
    pub(crate) security: Security,
    pub(crate) coordinate: (u32, u32),
    pub(crate) on_fatal: OnFatal,
    pub(crate) stop_poll: Duration,
    pub(crate) handoff_spin: u32,
    pub(crate) cfg: ServerConfig,
    /// The levers set by name, in order: kept so the effective
    /// configuration can say which values were asked for.
    pub(crate) asked: Vec<(String, String)>,
    pub(crate) log_sink: Option<Arc<dyn crate::LogSink>>,
    pub(crate) row_budget_set: bool,
    /// What the open says of each embedder, by its name.
    pub(crate) embedders_said: Vec<(String, String)>,
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("storage", &self.storage)
            .field("security", &self.security)
            .field("coordinate", &self.coordinate)
            .field("on_fatal", &self.on_fatal)
            .field("asked", &self.asked)
            .finish()
    }
}

impl Options {
    fn new(storage: Storage) -> Options {
        Options {
            storage,
            security: Security::Off,
            coordinate: (1, 1),
            on_fatal: OnFatal::Poison,
            stop_poll: Duration::from_millis(250),
            handoff_spin: engram_server::control::DEFAULT_HANDOFF_SPIN,
            cfg: ServerConfig {
                // One engine worker for each CPU the process may use, as the
                // server binary starts: how many statements run at once
                // scales with the machine unless the program says a number.
                workers: engram_server::available_cpus(),
                ..ServerConfig::default()
            },
            asked: Vec::new(),
            log_sink: None,
            row_budget_set: false,
            embedders_said: Vec::new(),
        }
    }

    /// A database in memory. Nothing survives its close.
    pub fn in_memory() -> Options {
        Options::new(Storage::InMemory)
    }

    /// A durable database in `dir`: fully resident, every write logged and
    /// synced before it is acknowledged.
    pub fn durable(dir: impl Into<PathBuf>) -> Options {
        Options::new(Storage::Durable(dir.into()))
    }

    /// A durable, paged database in `dir`: bigger than memory, read through
    /// a block cache of `cache_bytes`.
    pub fn paged(dir: impl Into<PathBuf>, cache_bytes: usize) -> Options {
        Options::new(Storage::Paged {
            dir: dir.into(),
            cache_bytes,
        })
    }

    /// Where the data lives.
    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    /// Whether, and how, the database authenticates. [`Security::Off`]
    /// unless set.
    pub fn security(mut self, security: Security) -> Options {
        self.security = security;
        self
    }

    /// The graph a session is bound to when it names none: a realm (the
    /// tenant) and a namespace (a graph of that tenant). `(1, 1)` unless
    /// set.
    pub fn default_graph(mut self, realm: u32, namespace: u32) -> Options {
        self.coordinate = (realm, namespace);
        self
    }

    /// What a durability failure does — a write-ahead log that could not be
    /// synced. [`OnFatal::Poison`] unless set: the database answers nothing
    /// more, and the program that embeds it decides what happens next.
    pub fn on_fatal(mut self, policy: OnFatal) -> Options {
        self.on_fatal = policy;
        self
    }

    /// Send the database's log lines to `sink` instead of the process's
    /// standard error. The sink is the PROCESS's: two databases share one.
    pub fn log_sink(mut self, sink: Arc<dyn crate::LogSink>) -> Options {
        self.log_sink = Some(sink);
        self
    }

    /// How many engine worker threads run statements: how many statements
    /// run at once. Unless set it is one for each CPU available to the
    /// process — its affinity mask and its container's CPU quota, a cgroup's
    /// on Linux and a job object's CPU rate cap on Windows — as the server's
    /// `--workers` is. A session is served by one worker, so a
    /// program with a single session uses one however many there are.
    pub fn workers(mut self, n: usize) -> Options {
        self.cfg.workers = n.max(1);
        self.asked.push(("workers".into(), n.max(1).to_string()));
        self
    }

    /// How many times a session looks for its reply before its thread
    /// parks, and a worker that has just served a session looks for the
    /// next statement. A park and a wake cost more than a small statement,
    /// so the default spends a bounded few tens of microseconds of one core
    /// looking instead. `0` parks at once: every statement then pays two
    /// thread wakes, and no core is spent waiting.
    pub fn handoff_spin(mut self, looks: u32) -> Options {
        self.handoff_spin = looks;
        self
    }

    /// The most rows one statement may materialise before it is refused;
    /// `None` — or zero, as on the server's command line — for no bound.
    /// Derived from the memory the platform lets the process use unless
    /// set, or from the setting `budget_memory_mb` where that names less,
    /// which the adjacency tables' and statement caches' budgets follow too
    /// (see [`Options::set`]); this sets the row budget alone. No bound is a
    /// weakened default, and the open report says so.
    pub fn row_budget(mut self, rows: Option<usize>) -> Options {
        self.cfg.row_budget = rows;
        self.row_budget_set = true;
        self.asked.push((
            "row_budget".into(),
            rows.map_or("none".to_string(), |r| r.to_string()),
        ));
        self
    }

    /// Give the database a function of the program's own that turns text into
    /// vectors: what `ai.text.embed(text, name)` and `ai.text.embedBatch`
    /// call, on every graph of the database, opened now or later, whether a
    /// statement comes from this process or over Bolt. See [`crate::embed`]
    /// for how it is called and what a failure of it does.
    ///
    /// A name given twice keeps the last. Refused
    /// ([`ErrorCode::BadOptionValue`](crate::ErrorCode::BadOptionValue)) for a
    /// name that is empty, longer than
    /// [`MAX_EMBEDDER_NAME_BYTES`](crate::embed::MAX_EMBEDDER_NAME_BYTES), or
    /// holds a character that no log line may carry; and for `builtin`, which
    /// is [`Options::embed_builtin`]'s.
    pub fn embedder(mut self, name: &str, embedder: Arc<dyn crate::Embedder>) -> Result<Options, Error> {
        crate::embed::name_is_one(name)?;
        self.no_embedder_named(name);
        self.cfg.own_embedders.push((name.to_string(), embedder));
        self.embedders_said
            .push((name.to_string(), "turns text into vectors by a function of the program".to_string()));
        Ok(self)
    }

    /// Nothing turns text into vectors by `name`: of one name the last given
    /// is kept, whichever kind it is.
    fn no_embedder_named(&mut self, name: &str) {
        self.cfg.embedders.retain(|(had, _)| had != name);
        self.cfg.own_embedders.retain(|(had, _)| had != name);
        self.embedders_said.retain(|(had, _)| had != name);
    }

    /// Have `ai.text.embed` and `ai.text.embedBatch` ask an embedding service
    /// outside the process, on every graph of the database: `spec` is what the
    /// server takes as `--embed-provider`, see [`crate::embed`]. Every text a
    /// statement asks a vector for is sent to the host it names.
    ///
    /// Given several times it adds a service each time; of one name the last is
    /// kept. Its files are read now, and one that cannot be used is refused now
    /// ([`ErrorCode::BadOptionValue`](crate::ErrorCode::BadOptionValue)).
    /// Nothing but this call and [`Options::provider`] names one: no setting,
    /// and nothing [`Options::from_env`] reads.
    pub fn embed_provider(self, spec: &str) -> Result<Options, Error> {
        Ok(self.provider(crate::embed::Provider::new(spec)?))
    }

    /// [`Options::embed_provider`] of a service described before: with a
    /// credential handed over by the program, say.
    pub fn provider(mut self, provider: crate::embed::Provider) -> Options {
        self.no_embedder_named(&provider.name);
        let said = format!("asks {} for the vectors of its texts, which are sent there", provider.host);
        self.embedders_said.push((provider.name.clone(), said));
        self.cfg.files_of_flags.extend(provider.files);
        self.cfg.embedders.push((provider.name, provider.asks));
        self
    }

    /// Have `ai.text.embed(text, 'builtin')` answered in this process, by a small
    /// model whose files lie in `dir`: one this build knows, by its files'
    /// SHA-256 (`engram-server embed-model show` lists them). For occasional use:
    /// one text at a time, on the thread of the statement that asks. Nothing is
    /// fetched, and no text leaves the process.
    ///
    /// The files are read and checked now, and what cannot be used is refused now
    /// ([`ErrorCode::BadOptionValue`](crate::ErrorCode::BadOptionValue)). Off
    /// unless this is called: no setting, and nothing [`Options::from_env`]
    /// reads.
    pub fn embed_builtin(self, dir: impl AsRef<std::path::Path>) -> Result<Options, Error> {
        self.built_in(dir.as_ref(), false, None)
    }

    /// [`Options::embed_builtin`] with a model of your own, of an architecture
    /// that can be computed here. Its vectors have as many numbers as it says, or
    /// `length` where it says that they may be cut to so many. The space they are
    /// in is named by the files' sums.
    pub fn embed_builtin_own(self, dir: impl AsRef<std::path::Path>, length: Option<usize>) -> Result<Options, Error> {
        self.built_in(dir.as_ref(), true, length)
    }

    fn built_in(mut self, dir: &std::path::Path, own: bool, length: Option<usize>) -> Result<Options, Error> {
        use engram_server::built_in;
        let b = built_in::BuiltIn::open(dir, own, length).map_err(|e| Error::new(crate::ErrorCode::BadOptionValue, e))?;
        self.no_embedder_named(built_in::NAME);
        self.embedders_said.push((built_in::NAME.to_string(), b.said()));
        self.cfg.files_of_flags.extend(built_in::files(dir));
        self.cfg.embedders.push((built_in::NAME.to_string(), b));
        Ok(self)
    }

    /// [`Options::embedder`] of a closure: it takes the texts and answers one
    /// vector for each, in their order. `space` names what its vectors are
    /// comparable with, a model and its version say, as in `minilm@1`; a
    /// statement that asks for another space is refused.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), engram::Error> {
    /// let options = engram::Options::in_memory().embedder_fn("letters", "letters@1", |texts| {
    ///     Ok(texts.iter().map(|t| vec![t.len() as f32, 1.0]).collect())
    /// })?;
    /// let db = engram::Database::open(options)?;
    /// # Ok(()) }
    /// ```
    pub fn embedder_fn<F>(self, name: &str, space: &str, f: F) -> Result<Options, Error>
    where
        F: Fn(&[String]) -> Result<Vec<Vec<f32>>, crate::EmbedError> + Send + Sync + 'static,
    {
        self.embedder(name, crate::embed::of_function(space, f))
    }

    /// Set any setting by its name: see `engram_server::levers` for the
    /// table, or [`Options::settings`] for the list.
    ///
    /// Refused when no setting has that name — the error names the closest
    /// one — or when the value is not one the setting can hold. A misspelt
    /// setting is an error here, at the open, never a default silently kept.
    pub fn set(mut self, name: &str, value: &str) -> Result<Options, Error> {
        engram_server::levers::set(&mut self.cfg, name, value)?;
        if name.trim().replace('-', "_") == "row_budget" {
            self.row_budget_set = true;
        }
        self.asked
            .push((name.trim().replace('-', "_"), value.to_string()));
        Ok(self)
    }

    /// Take settings from the process's environment: every variable named
    /// `ENGRAM_<SETTING>` (the setting's name, upper-cased). The only way
    /// this library reads the environment, and it returns what it read:
    /// each variable applied, and each refused with the reason.
    pub fn from_env(mut self) -> (Options, EnvReport) {
        let mut report = Vec::new();
        for lever in engram_server::levers::LEVERS {
            let var = format!("ENGRAM_{}", lever.name.to_ascii_uppercase());
            let Ok(value) = std::env::var(&var) else {
                continue;
            };
            let applied =
                engram_server::levers::set(&mut self.cfg, lever.name, &value).map_err(Error::from);
            if applied.is_ok() {
                if lever.name == "row_budget" {
                    self.row_budget_set = true;
                }
                self.asked.push((lever.name.to_string(), value));
            }
            report.push((var, applied));
        }
        (self, report)
    }

    /// Every setting there is: its name, what its value looks like, and
    /// what it controls.
    pub fn settings() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
        engram_server::levers::LEVERS
            .iter()
            .map(|l| (l.name, l.kind.expects(), l.doc))
    }

    /// Every setting's value as these options have it.
    pub fn effective(&self) -> Vec<(&'static str, String)> {
        engram_server::levers::effective(&self.cfg)
    }
}
