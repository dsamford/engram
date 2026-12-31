//! Text into vectors: by a service outside the process, or by a function of
//! your own.
//!
//! `ai.text.embed(text, provider)` and `ai.text.embedBatch(texts, provider)`
//! ask an embedding provider by name. A program names each as it opens the
//! database, and nothing else does: no environment variable, no file, and
//! there is no default. Of one name the last given is kept, whichever kind it
//! is.
//!
//! # A service outside the process
//!
//! [`Options::embed_provider`](crate::Options::embed_provider) takes what the
//! server takes as `--embed-provider`, and asks the service the same way: the
//! same specification, the same checks, limits and log lines.
//!
//! ```no_run
//! use engram::embed::{Provider, ProviderKey};
//! use engram::{Database, Options};
//!
//! # fn key_from_somewhere() -> String { String::new() }
//! # fn main() -> Result<(), engram::Error> {
//! // The key in a file, as for a server.
//! let options = Options::durable("./data").embed_provider(
//!     "name=docs,url=https://embed.example/v1,space=bge-m3@1,model=BAAI/bge-m3,ca=./ca.pem,bearer=./key",
//! )?;
//! // Or handed over by the program.
//! let options = options.provider(Provider::with_key(
//!     "name=notes,url=https://embed.example/v1,space=bge-m3@1,model=BAAI/bge-m3,ca=./ca.pem",
//!     ProviderKey::bearer(key_from_somewhere()),
//! )?);
//! let db = Database::open(options)?;
//! db.session()?.run("MATCH (n:Note) SET n.meaning = ai.text.embed(n.text, 'notes')", ())?;
//! # Ok(()) }
//! ```
//!
//! THE TEXTS LEAVE THE MACHINE: every text a statement asks a vector for is
//! sent to the host the specification names, and to no other, for a redirect is
//! not followed. It is `https`, verified against the authority in `ca`, or
//! `http` to this machine alone. A proxy the environment names (`HTTPS_PROXY`)
//! carries what is `https`, sealed to the service; it learns the host and how
//! much is sent.
//!
//! The specification is `key=value` pairs with commas between: `name`, `url`,
//! `space` and `model`, and where wanted `ca`, one of `key`, `secret` with
//! `label`, and `bearer` (each names a file), `timeout-ms` (10000), `batch`
//! (texts a request, 64), `inflight` (requests at once, 8) and `rate` (texts a
//! second, 500). Its files are read once, as it is given.
//!
//! A statement waits for the service on the thread that runs it, for
//! `timeout-ms` a request at most. With one worker ([`Options::workers`](crate::Options::workers))
//! other statements wait for a standby worker's turn meanwhile, or for the
//! answer where there is none.
//!
//! # A function of your own
//!
//! A closure ([`Options::embedder_fn`](crate::Options::embedder_fn)), or a type
//! that is an [`Embedder`] ([`Options::embedder`](crate::Options::embedder)).
//! What it does with the text is the program's: the database itself sends it
//! nowhere.
//!
//! ```no_run
//! use engram::{Database, Options};
//!
//! # fn main() -> Result<(), engram::Error> {
//! let options = Options::durable("./data").embedder_fn("words", "words@1", |texts| {
//!     // Your model here: one vector for each text, all of one length.
//!     Ok(texts.iter().map(|t| vec![t.len() as f32, 1.0]).collect())
//! })?;
//! let db = Database::open(options)?;
//! let mut session = db.session()?;
//! session.run("CREATE VECTOR INDEX notes FOR (n:Note) ON n.meaning", ())?;
//! session.run("CREATE (n:Note {text: 'tea at four'}) SET n.meaning = ai.text.embed(n.text, 'words')", ())?;
//! # Ok(()) }
//! ```
//!
//! ## How it is called
//!
//! * **On threads the database keeps for it**, never on yours and never on one
//!   that runs statements, each with a stack of 8 MiB; and from up to 64 at
//!   once, as many as statements ask it. A model that takes one caller at a
//!   time needs a lock of its own.
//! * **With no lock of the database held.** Other statements go on meanwhile,
//!   on the graph that asks too.
//! * **Once for each different text of a statement**, those of an
//!   `ai.text.embedBatch` together, in calls of some 4 MiB of texts and vectors
//!   at most. What it answered is kept while the
//!   statement runs, up to 64 MiB of it, also where one that writes lost a race
//!   and is run again: a function that answers one text differently each time is
//!   asked once. A statement whose text is another at each run asks at each.
//! * **Until the statement ends.** One that runs out of time, or whose
//!   database closes, stops waiting. Nothing can end the function from
//!   outside, so its call goes on, and what it answers is thrown away. While
//!   16 such calls of one function stand, or hold 64 MiB, it is not called
//!   again. A statement that runs on several threads may leave one for each.
//!
//! ## What a failure of it does
//!
//! It fails the one statement that asked, and nothing else.
//!
//! | what happens | the statement's error |
//! |---|---|
//! | it answers [`EmbedError::Unavailable`] | [`ErrorCode::ProviderUnavailable`], which may be tried again |
//! | it answers [`EmbedError::Refused`] | [`ErrorCode::Argument`], of `ai.text.embedBatch` [`ErrorCode::Semantic`], with its reason |
//! | it panics | the same, saying that it panicked and not what it said |
//! | another number of vectors than texts, vectors of different lengths, one of more than 4,096 coordinates, one that is empty, not a number or infinite, or of another space than was asked for | the same, saying which |
//!
//! The reason it gives goes to whoever ran the statement, over Bolt too, and
//! up to 1,024 bytes of it: put nothing there that they may not read. A
//! program built with `panic = "abort"` ends when it panics, as it does
//! anywhere.
//!
//! ## What it may not do
//!
//! Call back into the database that calls it: from its own thread every call
//! on a session of that database, a new session and a close are refused with
//! [`ErrorCode::Busy`], since the worker that would answer may be the one that
//! waits. Another database is another matter, as long as nothing there waits
//! for this one. A call from a thread the function starts, or through a driver,
//! is not seen for what it is: a function that waits for one may wait until its
//! statement runs out of time. It should not hold a
//! [`Database`](crate::Database) of its own either: the database holds the
//! function, so neither would ever be let go of. Where the last handle does go
//! inside the function, the database is closed on a thread of its own once the
//! function has returned, however long that takes: its directory is free a
//! little later, and a program
//! that ends before that ends the close too, and loses nothing that was
//! acknowledged.
//!
//! ## When it is let go of
//!
//! A [`Database::close`](crate::Database::close) that succeeds has waited for
//! every call to return, and there is none after it. While one has not
//! returned the close is [`ErrorCode::CloseIncomplete`], names it, and keeps
//! the data directory; closing again waits again.

use std::sync::Arc;

pub use engram_graph::embed::{EmbedError, Embedded, Embedder, HashEmbedder, MAX_DIMENSION};
pub use engram_server::embed::ProviderKey;

use crate::error::{Error, ErrorCode};

/// An embedding service outside the process, as its specification describes it:
/// see the module. Two databases opened with one share its limits.
#[derive(Clone)]
pub struct Provider {
    pub(crate) name: String,
    pub(crate) host: String,
    /// The files the specification names, which no statement may read.
    pub(crate) files: Vec<std::path::PathBuf>,
    pub(crate) asks: Arc<dyn Embedder>,
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Provider").field("name", &self.name).field("host", &self.host).finish()
    }
}

impl Provider {
    /// The service `spec` describes. Its files are read now, and one that
    /// cannot be used is refused now
    /// ([`ErrorCode::BadOptionValue`]), saying why. Nothing is sent.
    pub fn new(spec: &str) -> Result<Provider, Error> {
        Provider::made(spec, None)
    }

    /// [`Provider::new`], with the credential handed over: `spec` names no file
    /// for one.
    pub fn with_key(spec: &str, key: ProviderKey) -> Result<Provider, Error> {
        Provider::made(spec, Some(key))
    }

    fn made(spec: &str, key: Option<ProviderKey>) -> Result<Provider, Error> {
        let (name, asks) =
            engram_server::embed::provider_from(spec, key).map_err(|why| Error::new(ErrorCode::BadOptionValue, why))?;
        Ok(Provider {
            name,
            host: asks.host().to_string(),
            files: engram_server::embed::files_in_spec(spec),
            asks: Arc::new(asks),
        })
    }

    /// The name statements ask it by.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The host the texts are sent to, with its port.
    pub fn host(&self) -> &str {
        &self.host
    }
}

/// The longest name an embedding function may be given, in bytes.
pub const MAX_EMBEDDER_NAME_BYTES: usize = 128;

/// Refuse a name no embedding function may have.
pub(crate) fn name_is_one(name: &str) -> Result<(), Error> {
    if name == engram_server::built_in::NAME {
        return Err(Error::new(
            ErrorCode::BadOptionValue,
            format!(
                "`{name}` is the embedder the library has of its own (`Options::embed_builtin` in Rust, `embed_builtin` \
                 in C): give your function another name"
            ),
        ));
    }
    if name.is_empty() || name.len() > MAX_EMBEDDER_NAME_BYTES || name.chars().any(engram_observe::is_log_control) {
        return Err(Error::new(
            ErrorCode::BadOptionValue,
            format!(
                "an embedding function's name is 1 to {MAX_EMBEDDER_NAME_BYTES} bytes of text without control \
                 characters"
            ),
        ));
    }
    Ok(())
}

/// The refusal of a call into the database from its own embedding function.
pub(crate) fn called_back() -> Error {
    Error::new(
        ErrorCode::Busy,
        "an embedding function may not call the database that is calling it: a statement waits for the function, \
         and this call could wait for that statement. Nothing was done",
    )
}

/// An embedder made of a closure and the space its vectors are in.
struct OfFunction<F> {
    space: String,
    f: F,
}

pub(crate) fn of_function<F>(space: &str, f: F) -> Arc<dyn Embedder>
where
    F: Fn(&[String]) -> Result<Vec<Vec<f32>>, EmbedError> + Send + Sync + 'static,
{
    Arc::new(OfFunction {
        space: space.to_string(),
        f,
    })
}

impl<F> Embedder for OfFunction<F>
where
    F: Fn(&[String]) -> Result<Vec<Vec<f32>>, EmbedError> + Send + Sync,
{
    fn embed(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        if let Some(asked) = space.filter(|asked| *asked != self.space) {
            return Err(EmbedError::Refused(format!("it serves `{}`, not `{asked}`", self.space)));
        }
        let vectors = (self.f)(texts)?;
        Ok(Embedded {
            space: self.space.clone(),
            vectors,
        })
    }

    fn space(&self) -> Option<String> {
        Some(self.space.clone())
    }
}
