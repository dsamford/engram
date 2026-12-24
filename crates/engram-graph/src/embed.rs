//! The embedding seam — the remediation plan's D6.
//!
//! `ai.text.embed(text, provider, {space})` and `ai.text.embedBatch` turn text
//! into VECTORs by calling an embedding PROVIDER. The engine performs no I/O
//! (a house rule, with the simulation depending on it), so the provider is an
//! [`Embedder`] the SERVER installs by name ([`Graph::set_embedder`]); the
//! engine only calls it and checks what comes back. Without one installed,
//! the functions refuse by name — a graph never guesses a vector.
//!
//! What the engine checks, whatever the provider:
//!
//! * one vector per text, in order;
//! * the SPACE: when the caller names one (`{space: 'bgem3@1'}`), the answer
//!   must be in it — a vector of another space is refused, not used, because
//!   comparing embeddings of two models gives a confident, meaningless score;
//! * every vector non-empty and finite, returned as a `VECTOR<FLOAT32>`.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, VectorValue};
use engram_observe::counted;

use crate::Graph;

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

/// Carries the statement's [`EmbedCaller`] to every morsel worker.
pub(crate) struct CarryCaller {
    pub(crate) inner: Arc<dyn crate::ScopedExec>,
    pub(crate) caller: Arc<EmbedCaller>,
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
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum EmbedFailure {
    /// The provider could not answer now; a retry later can succeed.
    Unavailable(String),
    /// The call, its configuration or the provider's answer was wrong;
    /// retrying cannot help.
    Invalid(String),
}

/// An embedding provider, installed by the server ([`Graph::set_embedder`]).
pub trait Embedder: Send + Sync {
    /// Embed `texts`, in order, into `space` when one is named (a provider
    /// refuses a space it does not serve), else into its default space.
    fn embed(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError>;
}

impl Graph {
    /// Install (or, with `None`, remove) the embedding provider `name` — the
    /// `provider` argument of `ai.text.embed`. The server installs these from
    /// its configuration; tests install their own.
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
        return Err(Invalid(format!("no embedding provider `{provider}` is installed")));
    };
    let out = e.embed(texts, space).map_err(|e| match e {
        EmbedError::Unavailable(_) => {
            counted!("graph.embed calls the provider could not answer");
            EmbedFailure::Unavailable(format!("{e}; retry later, or fall back to lexical search"))
        }
        EmbedError::Refused(_) => Invalid(e.to_string()),
    })?;
    if out.vectors.len() != texts.len() {
        return Err(Invalid(format!(
            "the provider answered {} vectors for {} texts",
            out.vectors.len(),
            texts.len()
        )));
    }
    if let Some(want) = space {
        if out.space != want {
            return Err(Invalid(format!(
                "the provider answered in space `{}`, not the `{want}` asked for",
                out.space
            )));
        }
    }
    let mut values = Vec::with_capacity(out.vectors.len());
    for (i, v) in out.vectors.into_iter().enumerate() {
        if v.is_empty() || v.iter().any(|x| !x.is_finite()) {
            return Err(Invalid(format!("the provider's vector {i} is empty or not finite")));
        }
        values.push(Value::Vector(Arc::new(VectorValue::F32(v))));
    }
    counted!("graph.embed calls");
    Ok(values)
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
