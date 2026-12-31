//! The embedding seam — the remediation plan's D6.
//!
//! `ai.text.embed(text, provider, {space})` and `ai.text.embedBatch` turn text
//! into VECTORs by calling an embedding PROVIDER. The engine performs no I/O
//! (a house rule, with the simulation depending on it), so the provider is an
//! [`Embedder`] installed by name ([`Graph::set_embedder`]) by whoever runs
//! the graph, a server or a program that embeds the database; the engine only
//! calls it and checks what comes back. Without one installed, the functions
//! refuse by name — a graph never guesses a vector.
//!
//! What the engine checks, whatever the provider:
//!
//! * one vector per text, in order;
//! * the SPACE: when the caller names one (`{space: 'bgem3@1'}`), the answer
//!   must be in it — a vector of another space is refused, not used, because
//!   comparing embeddings of two models gives a confident, meaningless score;
//! * every vector of one length, 1 to [`MAX_DIMENSION`], and finite, returned
//!   as a `VECTOR<FLOAT32>`.
//!
//! A statement asks once for one text of one provider and space, however many
//! of its rows want it and however often it is run again ([`across_runs`]);
//! but workers that want it at the same moment may each ask, and what there is
//! no room to keep is asked for again.
//!
//! What it holds for the call, the texts handed over and the vectors handed
//! back, is on the statement's meter; and the entity locks a statement run
//! again after a conflict waits its turn with are given back before a provider
//! is called ([`with_release_before_embedding`]), so nobody waits for a
//! provider but the statement that asked it.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, VectorValue};
use engram_observe::counted;

use crate::Graph;
pub use crate::embed_answers::{AcrossRuns, across_runs};
use crate::interp::RunError;
use crate::stmt_memory::Charge;

/// The most coordinates a provider's vector may have: the most a vector index
/// takes.
pub const MAX_DIMENSION: usize = 4096;

/// How many texts a provider is asked for at first that did not say how long its
/// vectors are: once it answered, the others are on the statement's meter
/// before they are asked for.
const ASKED_FIRST: usize = 256;

/// What a text or a vector takes on the meter beside its own bytes.
const ITEM_BYTES: u64 = 24;

/// What a provider answered: the space its vectors are in, one per text.
#[derive(Debug, Clone, PartialEq)]
pub struct Embedded {
    /// The embedding space, such as `'bgem3@1'`.
    pub space: String,
    /// One vector per text, in the texts' order.
    pub vectors: Vec<Vec<f32>>,
}

/// Why a provider could not answer.
#[derive(Debug, Clone, PartialEq)]
pub enum EmbedError {
    /// The provider is down, slow, or shedding load — its circuit is open, a
    /// timeout passed, a limit was reached. Retrying later can succeed (the
    /// application's move is to fall back to lexical retrieval).
    Unavailable(String),
    /// The request itself was refused: a space the provider does not serve,
    /// an input it will not take. Retrying cannot succeed.
    Refused(String),
}

impl std::fmt::Display for EmbedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EmbedError::Unavailable(why) => write!(f, "the embedding provider is unavailable: {why}"),
            EmbedError::Refused(why) => write!(f, "the embedding provider refused: {why}"),
        }
    }
}

/// Who is asking, for a provider's audit line: the running statement's
/// principal and coordinate. The adapter installs it around each statement
/// ([`with_embed_caller`]); it rides to morsel workers with the statement, as
/// the access scope does, so a provider called from a worker still knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbedCaller {
    /// The authenticated principal, as `subject@issuer`; `None` on a session
    /// that did not authenticate. The client's text — a LOGON or a token
    /// chose it — so a line carries it only escaped (remediation gate G9).
    pub principal: Option<engram_observe::ClientText>,
    /// The statement's realm.
    pub realm: u32,
    /// The statement's namespace.
    pub namespace: u32,
    /// The connection it arrived on.
    pub connection: u64,
}

thread_local! {
    static CALLER: std::cell::RefCell<Option<Arc<EmbedCaller>>> = const { std::cell::RefCell::new(None) };
}

/// Run `f` with `caller` as the statement's [`EmbedCaller`]. The previous
/// one is restored however `f` ends.
pub fn with_embed_caller<R>(caller: Option<Arc<EmbedCaller>>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Option<Arc<EmbedCaller>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(prev) = self.0.take() {
                CALLER.with(|c| *c.borrow_mut() = prev);
            }
        }
    }
    let _restore = Restore(Some(CALLER.with(|c| c.replace(caller))));
    f()
}

/// The running statement's [`EmbedCaller`], if the adapter installed one.
pub fn current_embed_caller() -> Option<Arc<EmbedCaller>> {
    CALLER.with(|c| c.borrow().clone())
}

/// What gives back what a statement holds that others may wait for.
pub type Release = Arc<dyn Fn() + Send + Sync>;

thread_local! {
    static RELEASE: std::cell::RefCell<Option<Release>> = const { std::cell::RefCell::new(None) };
}

/// Run `f`, and call `release` before each call of a provider in it: a
/// provider may take as long as it likes, and what `release` gives back must
/// not be waited for that long. The previous one is restored however `f` ends.
pub fn with_release_before_embedding<R>(release: Release, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Release>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let prev = self.0.take();
            RELEASE.with(|c| *c.borrow_mut() = prev);
        }
    }
    let _restore = Restore(RELEASE.with(|c| c.replace(Some(release))));
    f()
}

/// Give back what the statement holds that others may wait for.
fn release_what_is_held() {
    let release = RELEASE.with(|c| c.borrow().clone());
    if let Some(release) = release {
        release();
    }
}

/// The morsel executor, carrying to each worker who asks and what is given
/// back before a provider is called; and, on a graph that has one (`asks`),
/// what providers answered the statement.
pub(crate) fn carried(inner: Arc<dyn crate::ScopedExec>, asks: bool) -> Arc<dyn crate::ScopedExec> {
    let inner: Arc<dyn crate::ScopedExec> = match RELEASE.with(|c| c.borrow().clone()) {
        Some(release) => Arc::new(CarryRelease { inner, release }),
        None => inner,
    };
    let inner: Arc<dyn crate::ScopedExec> = match asks.then(crate::embed_answers::current).flatten() {
        Some(answers) => Arc::new(crate::embed_answers::CarryAnswers { inner, answers }),
        None => inner,
    };
    match current_embed_caller() {
        Some(caller) => Arc::new(CarryCaller { inner, caller }),
        None => inner,
    }
}

struct CarryRelease {
    inner: Arc<dyn crate::ScopedExec>,
    release: Release,
}

impl crate::ScopedExec for CarryRelease {
    fn width(&self) -> usize {
        self.inner.width()
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let release = &self.release;
        self.inner.for_each(n, &|i| with_release_before_embedding(Arc::clone(release), || f(i)));
    }
}

/// Carries the statement's [`EmbedCaller`] to every morsel worker.
struct CarryCaller {
    inner: Arc<dyn crate::ScopedExec>,
    caller: Arc<EmbedCaller>,
}

impl crate::ScopedExec for CarryCaller {
    fn width(&self) -> usize {
        self.inner.width()
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let caller = &self.caller;
        self.inner.for_each(n, &|i| with_embed_caller(Some(Arc::clone(caller)), || f(i)));
    }
}

/// Why [`embed_values`] gave no vectors.
#[derive(Debug)]
pub(crate) enum EmbedFailure {
    /// The provider could not answer now; a retry later can succeed.
    Unavailable(String),
    /// The call, its configuration or the provider's answer was wrong;
    /// retrying cannot help.
    Invalid(String),
    /// The statement was told to stop, or is past its share of the memory.
    Ended(RunError),
}

impl From<RunError> for EmbedFailure {
    fn from(e: RunError) -> EmbedFailure {
        EmbedFailure::Ended(e)
    }
}

/// An embedding provider, installed by name ([`Graph::set_embedder`]).
///
/// It is called from as many threads at once as statements ask it.
pub trait Embedder: Send + Sync {
    /// Embed `texts`, in order, into `space` when one is named (a provider
    /// refuses a space it does not serve), else into its default space.
    fn embed(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError>;

    /// [`Embedder::embed`], answered in parts: `take` is handed how many texts
    /// were asked for, the next ones in order, and what was answered them. The
    /// first part is of at most `first` texts, so that the asker learns how
    /// long the vectors are before the others are asked for; where `take` says
    /// no, nothing more is asked for, and that is no error.
    ///
    /// A part is one call of [`Embedder::embed`] here. A provider that bounds
    /// its calls answers this itself, and takes the whole list for ONE call.
    fn embed_in_parts(
        &self,
        texts: &[String],
        space: Option<&str>,
        first: usize,
        take: &mut dyn FnMut(usize, Embedded) -> bool,
    ) -> Result<(), EmbedError> {
        let (few, others) = texts.split_at(first.max(1).min(texts.len()));
        for part in [few, others] {
            if !part.is_empty() && !take(part.len(), self.embed(part, space)?) {
                break;
            }
        }
        Ok(())
    }

    /// How many coordinates each of its vectors has, where it can say so
    /// before it is asked for one: then the vectors are on the statement's
    /// meter before they are made, and one of another length is refused.
    fn dimension(&self) -> Option<usize> {
        None
    }

    /// The space it answers in when none is named, where it can say so before
    /// it is asked: then a search with a text it would embed is refused over an
    /// index of another space before the text is sent, and an answer in another
    /// space than this is refused.
    fn space(&self) -> Option<String> {
        None
    }

    /// How many times its vectors stand in memory while it answers, for the
    /// statement's meter: more than once where it copies them.
    fn copies(&self) -> usize {
        1
    }
}

impl Graph {
    /// Install (or, with `None`, remove) the embedding provider `name` — the
    /// `provider` argument of `ai.text.embed`. A server installs these from
    /// its configuration, an embedded database from its options; tests install
    /// their own.
    pub fn set_embedder(&self, name: &str, e: Option<Arc<dyn Embedder>>) {
        let mut map = self.embedders.borrow_mut();
        match e {
            Some(e) => {
                map.insert(name.to_string(), e);
            }
            None => {
                map.remove(name);
            }
        }
    }

    /// The installed provider `name`.
    pub(crate) fn embedder(&self, name: &str) -> Option<Arc<dyn Embedder>> {
        self.embedders.borrow().get(name).cloned()
    }
}

/// What `n` vectors of `dimension` coordinates take.
fn vectors_bytes(n: usize, dimension: usize) -> u64 {
    (n as u64).saturating_mul((dimension as u64).saturating_mul(4).saturating_add(ITEM_BYTES))
}

/// Embed `texts` with `provider` under `config` (`{space}`), checked as the
/// module describes: one `VECTOR<FLOAT32>` per text, or why not.
pub(crate) fn embed_values(
    graph: &Graph,
    texts: &[String],
    provider: &str,
    config: &BTreeMap<String, Value>,
) -> Result<Vec<Value>, EmbedFailure> {
    use EmbedFailure::Invalid;
    for k in config.keys() {
        if k != "space" {
            return Err(Invalid(format!("`{k}` is not a configuration key (space)")));
        }
    }
    let space = match config.get("space") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) if !s.is_empty() => Some(s.as_str()),
        Some(other) => return Err(Invalid(format!("`space` must be a non-empty string, got {other:?}"))),
    };
    let Some(e) = graph.embedder(provider) else {
        return Err(Invalid(format!(
            "no embedding provider `{provider}` is installed: a server is given one with `--embed-provider`, and a \
             program that embeds the database names one, or gives its own, as it opens it (`Options::embed_provider` \
             and `Options::embedder` in Rust, `embed_provider` and `engram_options_set_embedder` in C)"
        )));
    };
    // What this statement was answered before, in an earlier row or run, is not
    // asked for again. Looked for BEFORE the locks others wait for are given
    // back (`ask`), and they are only where something is asked: a statement run
    // again that has all its answers keeps its place among those it races.
    let answers = crate::embed_answers::current();
    let mut vectors = match &answers {
        Some(answers) => answers.known(provider, space, texts),
        None => vec![None; texts.len()],
    };
    let mut wanted: Vec<String> = Vec::new();
    let mut at: BTreeMap<&str, usize> = BTreeMap::new();
    for (text, vector) in texts.iter().zip(&vectors) {
        if vector.is_none() && !at.contains_key(text.as_str()) {
            at.insert(text, wanted.len());
            wanted.push(text.clone());
        }
    }
    if !wanted.is_empty() {
        let mut answered = Vec::new();
        let ended = ask(&*e, &wanted, space, &mut answered);
        // Kept though the others were not answered: a text is paid for once.
        if let Some(answers) = &answers {
            for (text, vector) in wanted.iter().zip(&answered) {
                answers.keep(provider, space, text, vector);
            }
        }
        ended?;
        for (text, vector) in texts.iter().zip(&mut vectors) {
            if vector.is_none() {
                *vector = at.get(text.as_str()).map(|i| Arc::clone(&answered[*i]));
            }
        }
    }
    // Answered at different times, they are still one batch's: of one length.
    let mut lengths = vectors.iter().flatten().map(|v| v.len());
    if let Some(first) = lengths.next() {
        if let Some(other) = lengths.find(|n| *n != first) {
            return Err(Invalid(format!(
                "the provider answered this statement a vector of {first} coordinates and one of {other}"
            )));
        }
    }
    Ok(vectors.into_iter().flatten().map(Value::Vector).collect())
}

/// Ask `e` for `texts`, and measure what comes back: one of `vectors` for each
/// text, or for the first of them where it ended before the last.
fn ask(
    e: &dyn Embedder,
    texts: &[String],
    space: Option<&str>,
    vectors: &mut Vec<Arc<VectorValue>>,
) -> Result<(), EmbedFailure> {
    use EmbedFailure::Invalid;
    let known = e.dimension();
    if known.is_some_and(|d| d == 0 || d > MAX_DIMENSION) {
        return Err(Invalid(format!("the provider's vectors must have 1 to {MAX_DIMENSION} coordinates")));
    }
    let handed: u64 = texts.iter().map(|t| t.len() as u64 + ITEM_BYTES).sum();
    let mut charge = Charge::new();
    crate::cancel::check()?;
    charge.set(handed.saturating_add(known.map_or(0, |d| vectors_bytes(texts.len(), d).saturating_mul(e.copies() as u64))))?;
    // Nobody waits for the provider but this statement.
    release_what_is_held();
    vectors.reserve(texts.len());
    let mut length = known;
    // Until an answer says how long the vectors are, few are asked for.
    let first = if known.is_none() { ASKED_FIRST } else { texts.len() };
    let mut measured = |asked: usize, out: Embedded| -> Result<(), EmbedFailure> {
        // A statement that was ended while it waited says that, whatever came back.
        crate::cancel::check()?;
        let from = vectors.len();
        let to = from.saturating_add(asked);
        // Nothing of what came back is taken on trust.
        if out.vectors.len() != asked || to > texts.len() {
            return Err(Invalid(format!("the provider answered {} vectors for {asked} texts", out.vectors.len())));
        }
        let said = if space.is_none() { e.space() } else { None };
        if let Some(want) = space.or(said.as_deref()) {
            if out.space != want {
                return Err(Invalid(format!(
                    "the provider answered in space `{}`, not the `{want}` {}",
                    out.space.chars().take(128).collect::<String>(),
                    if space.is_some() { "asked for" } else { "it says it answers in" }
                )));
            }
        }
        let dimension = length.or_else(|| out.vectors.first().map(Vec::len)).unwrap_or(0);
        for (i, v) in out.vectors.iter().enumerate() {
            let i = from + i;
            if v.is_empty() || v.iter().any(|x| !x.is_finite()) {
                return Err(Invalid(format!("the provider's vector {i} is empty or not finite")));
            }
            if v.len() > MAX_DIMENSION {
                return Err(Invalid(format!(
                    "the provider's vector {i} has {} coordinates, more than the {MAX_DIMENSION} a vector may have",
                    v.len()
                )));
            }
            if v.len() != dimension {
                return Err(Invalid(format!(
                    "the provider's vector {i} has {} coordinates where {dimension} were expected",
                    v.len()
                )));
            }
        }
        // What is still to be asked for is on the meter before it is.
        let stand = if to < texts.len() { e.copies() as u64 } else { 1 };
        charge.set(handed.saturating_add(vectors_bytes(texts.len(), dimension).saturating_mul(stand)))?;
        length = Some(dimension);
        let answered: Vec<Arc<VectorValue>> = out.vectors.into_iter().map(|v| Arc::new(VectorValue::F32(v))).collect();
        if let Some(answers) = crate::embed_answers::current() {
            answers.1.note(&answered, &out.space);
        }
        vectors.extend(answered);
        Ok(())
    };
    crate::cancel::check()?;
    let mut ended = Ok(());
    let asked = e.embed_in_parts(texts, space, first, &mut |asked, out| {
        ended = measured(asked, out);
        ended.is_ok()
    });
    ended?;
    crate::cancel::check()?;
    asked.map_err(|e| match e {
        EmbedError::Unavailable(_) => {
            counted!("graph.embed calls the provider could not answer");
            EmbedFailure::Unavailable(format!("{e}; retry later, or fall back to lexical search"))
        }
        EmbedError::Refused(_) => Invalid(e.to_string()),
    })?;
    if vectors.len() != texts.len() {
        return Err(Invalid(format!("the provider answered {} vectors for {} texts", vectors.len(), texts.len())));
    }
    counted!("graph.embed calls");
    Ok(())
}

/// A provider that needs no network: each text's vector is a normalised
/// bag of its words, each word hashed to a coordinate — so texts sharing
/// words are near. For tests, the simulation, and trying the surface out;
/// its space names the dimension, `hash-<dim>@1`.
pub struct HashEmbedder {
    dim: usize,
}

impl HashEmbedder {
    /// A hash provider of `dim` dimensions.
    #[must_use]
    pub fn new(dim: usize) -> HashEmbedder {
        HashEmbedder { dim: dim.max(1) }
    }

    /// Its space: `hash-<dim>@1`.
    #[must_use]
    pub fn space(&self) -> String {
        format!("hash-{}@1", self.dim)
    }
}

impl Embedder for HashEmbedder {
    fn embed(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        let own = self.space();
        if let Some(s) = space {
            if s != own {
                return Err(EmbedError::Refused(format!("this provider serves `{own}`, not `{s}`")));
            }
        }
        let vectors = texts
            .iter()
            .map(|t| {
                let mut v = vec![0f32; self.dim];
                for w in t
                    .split(|c: char| !c.is_alphanumeric())
                    .filter(|w| !w.is_empty())
                {
                    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                    for b in w.to_lowercase().bytes() {
                        h ^= u64::from(b);
                        h = h.wrapping_mul(0x0000_0100_0000_01B3);
                    }
                    let sign = if h >> 63 == 0 { 1.0 } else { -1.0 };
                    v[(h % self.dim as u64) as usize] += sign;
                }
                let n = v.iter().map(|x| x * x).sum::<f32>().sqrt();
                if n == 0.0 {
                    // An empty text is one fixed direction, never a zero vector.
                    v[0] = 1.0;
                } else {
                    for x in &mut v {
                        *x /= n;
                    }
                }
                v
            })
            .collect();
        Ok(Embedded { space: own, vectors })
    }

    fn space(&self) -> Option<String> {
        Some(HashEmbedder::space(self))
    }
}

#[cfg(test)]
mod caller_tests {
    use super::*;

    /// Real threads, as the server's pool uses: a morsel worker has none of
    /// the statement's thread-locals unless they are carried to it.
    struct Threads;

    impl crate::ScopedExec for Threads {
        fn width(&self) -> usize {
            4
        }

        fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
            std::thread::scope(|s| {
                for i in 0..n {
                    s.spawn(move || f(i));
                }
            });
        }
    }

    #[test]
    fn the_caller_rides_to_every_morsel_worker_and_is_gone_after_the_statement() {
        let g = Graph::new(engram_store::Store::new(), engram_key::Realm(3), engram_key::Namespace(4));
        g.set_exec(Some(Arc::new(Threads)));
        let caller = Arc::new(EmbedCaller {
            principal: Some("p@i".into()),
            realm: 3,
            namespace: 4,
            connection: 9,
        });
        let seen = std::sync::Mutex::new(Vec::new());
        with_embed_caller(Some(Arc::clone(&caller)), || {
            let exec = g.exec().expect("installed");
            exec.for_each(4, &|_| seen.lock().expect("lock").push(current_embed_caller()));
        });
        let seen = seen.into_inner().expect("lock");
        assert_eq!(seen.len(), 4);
        assert!(seen.iter().all(|c| c.as_deref() == Some(&*caller)), "{seen:?}");
        assert_eq!(current_embed_caller(), None, "restored after the statement");
    }
}
