//! The space a vector came from, held against the space of the index it is searched with.
//!
//! Two models may answer vectors of one length, and then nothing but the space tells them apart:
//! the scores of one's vector among the other's are in an order that means nothing. An index says
//! its space (`engram.space`), and a provider the space it answers in. A vector search is held to
//! the two in two places ([`query`]):
//!
//! - AHEAD, where the search's vector is the call of `ai.text.embed` itself: by the space the call
//!   names, or the one its provider says it answers in ([`Embedder::space`]). Nothing is sent.
//! - AFTER, by the space the provider answered in, wherever in the statement the vector was made.
//!
//! So is a hybrid search's vector, ahead where its spec is written out ([`sources_ahead`]), and so are
//! two vectors handed to `vector.similarity.cosine` or `.euclidean` where providers answered both
//! ([`of_one_space`]). No other function asks: `engram.maxsim` and whatever takes a list of numbers
//! compare what they are given, and a vector is stored whatever its space.
//!
//! So are two vectors handed to `vector.similarity.cosine` or `.euclidean` ([`of_one_space`]),
//! where a provider answered both. No other function asks: `engram.maxsim` and whatever takes a
//! list of numbers compare what they are given, and a vector is stored whatever its space.
//!
//! HOW FAR A VECTOR IS FOLLOWED: as long as it is the very one a provider answered, in this
//! statement. A value is handed on by its [`Arc`], through `WITH`, `UNWIND`, a list, a map or a
//! subquery, and [`Spaces`] knows it by its place in memory. What is computed from it is another
//! vector, and so is one read from a property, or sent as a parameter: of those nothing is known,
//! and nothing is refused. Nor is a vector past [`MOST_FOLLOWED`] at once.
//!
//! [`Embedder::space`]: crate::embed::Embedder::space

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use engram_cypher::{Expr, Value, VectorValue};
use engram_observe::counted;

use crate::Graph;
use crate::interp::RunError;
use crate::schema::IndexDef;

/// The most vectors a statement follows at once: some 100 bytes each.
const MOST_FOLLOWED: usize = 1 << 16;

/// The most of a space's name a refusal repeats, in characters.
const MOST_SAID: usize = 128;

/// The spaces of the vectors a statement was answered.
#[derive(Default)]
pub(crate) struct Spaces(Mutex<Met>);

#[derive(Default)]
struct Met {
    /// By the vector's place in memory. The weak reference keeps the place
    /// from being given to another for as long as it is here.
    of: BTreeMap<usize, (Weak<VectorValue>, Arc<str>)>,
    /// How many there may be before those that are gone are looked for.
    look_at: usize,
    /// How many more are passed over before it is asked again whether there is
    /// room.
    pass: usize,
}

impl Spaces {
    /// `vectors` came from `space`.
    pub(crate) fn note(&self, vectors: &[Arc<VectorValue>], space: &str) {
        let space: Arc<str> = space.into();
        let mut met = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for v in vectors {
            if met.pass > 0 {
                met.pass -= 1;
                continue;
            }
            if met.of.len() >= met.look_at {
                met.of.retain(|_, (v, _)| v.strong_count() > 0);
                met.look_at = (met.of.len() * 2).clamp(1024, MOST_FOLLOWED);
            }
            if met.of.len() >= MOST_FOLLOWED {
                counted!("graph.embed times a statement held more vectors than it follows");
                met.pass = MOST_FOLLOWED;
                continue;
            }
            met.of.insert(Arc::as_ptr(v) as usize, (Arc::downgrade(v), Arc::clone(&space)));
        }
    }

    /// The space `v` came from, where it is known.
    fn of(&self, v: &Arc<VectorValue>) -> Option<Arc<str>> {
        let met = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        met.of.get(&(Arc::as_ptr(v) as usize)).map(|(_, space)| Arc::clone(space))
    }
}

/// The text `e` is, where that takes no evaluation: written out, or a parameter.
fn text<'a>(e: &'a Expr, params: &'a BTreeMap<String, Value>) -> Option<&'a str> {
    match e {
        Expr::Str(s) => Some(s),
        Expr::Param(p) => match params.get(p) {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        },
        _ => None,
    }
}

/// The space the vector of the search's `FOR` will be in, where it is a call of `ai.text.embed`
/// that tells it before it is made.
fn ahead(graph: &Graph, e: &Expr, params: &BTreeMap<String, Value>) -> Option<String> {
    let Expr::Call { name, args, .. } = e else {
        return None;
    };
    if name != "ai.text.embed" {
        return None;
    }
    match args.get(2) {
        None => {}
        Some(Expr::Map(entries)) => {
            if let Some((_, named)) = entries.iter().find(|(k, _)| k == "space") {
                return text(named, params).map(str::to_string);
            }
        }
        Some(_) => return None,
    }
    graph.embedder(text(args.get(1)?, params)?)?.space()
}

/// Refuses a query of space `asked` over an index that declares another.
fn agree(index: &str, def: Option<IndexDef>, asked: &str) -> Result<(), RunError> {
    let Some(IndexDef::Vector { config, .. }) = def else {
        return Ok(());
    };
    match config.space {
        Some(held) if held != asked => {
            let said = |s: &str| s.chars().take(MOST_SAID).collect::<String>();
            counted!("graph.vector searches refused for a vector of another space");
            Err(RunError::Semantic(format!(
                "the index `{index}` holds vectors of space `{}`, and the query is embedded in `{}`: their scores are \
                 not comparable",
                said(&held),
                said(asked)
            )))
        }
        _ => Ok(()),
    }
}

/// The vector to search `index` with, `e` as `eval` finds it, where it is of the index's space or
/// nothing is known of its own. `def` is the index's definition, asked for only where a space is.
pub(crate) fn query(
    graph: &Graph,
    index: &str,
    def: &dyn Fn() -> Result<Option<IndexDef>, RunError>,
    e: &Expr,
    params: &BTreeMap<String, Value>,
    eval: impl FnOnce() -> Result<Value, RunError>,
) -> Result<Value, RunError> {
    if let Some(asked) = ahead(graph, e, params) {
        agree(index, def()?, &asked)?;
    }
    let v = eval()?;
    came_from(index, def, &v)?;
    Ok(v)
}

/// Refuses `a` and `b` to be compared where providers answered them in two spaces, both named.
pub(crate) fn of_one_space(a: &Arc<VectorValue>, b: &Arc<VectorValue>) -> Result<(), String> {
    let Some(answers) = crate::embed_answers::met() else {
        return Ok(());
    };
    match (answers.1.of(a), answers.1.of(b)) {
        (Some(a), Some(b)) if a != b => {
            let said = |s: &str| s.chars().take(MOST_SAID).collect::<String>();
            counted!("graph.vectors of two spaces not compared");
            Err(format!(
                "one vector is of space `{}` and the other of `{}`: how alike they are means nothing",
                said(&a),
                said(&b)
            ))
        }
        _ => Ok(()),
    }
}

/// The entry `key` of the map `e` writes out: the last of the name, as the map's own.
fn entry<'a>(e: &'a Expr, key: &str) -> Option<&'a Expr> {
    match e {
        Expr::Map(entries) => entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

/// Refuses the hybrid search `spec` writes out where a vector of its sources says ahead that it
/// will be of another space than its index, which `held` looks up: before any of its texts is sent.
pub(crate) fn sources_ahead(
    graph: &Graph,
    spec: &Expr,
    params: &BTreeMap<String, Value>,
    held: &dyn Fn(&str) -> Result<Option<IndexDef>, RunError>,
) -> Result<(), RunError> {
    let Some(Expr::List(sources)) = entry(spec, "sources") else {
        return Ok(());
    };
    for source in sources {
        let searches = match entry(source, "vector") {
            Some(Expr::List(many)) => many.as_slice(),
            Some(one) => std::slice::from_ref(one),
            None => continue,
        };
        for search in searches {
            let index = entry(search, "index").and_then(|e| text(e, params));
            let (Some(index), Some(q)) = (index, entry(search, "query")) else {
                continue;
            };
            if let Some(asked) = ahead(graph, q, params) {
                agree(index, held(index)?, &asked)?;
            }
        }
    }
    Ok(())
}

/// Refuses `v` as a query over `index` where a provider answered it in another space.
pub(crate) fn came_from(
    index: &str,
    def: &dyn Fn() -> Result<Option<IndexDef>, RunError>,
    v: &Value,
) -> Result<(), RunError> {
    let Value::Vector(v) = v else {
        return Ok(());
    };
    match crate::embed_answers::met().and_then(|answers| answers.1.of(v)) {
        Some(asked) => agree(index, def()?, &asked),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector(x: f32) -> Arc<VectorValue> {
        Arc::new(VectorValue::F32(vec![x]))
    }

    /// A vector is known by itself and not by what it holds; those gone make room, and those that
    /// stand are no more than the bound.
    #[test]
    fn a_vector_is_known_by_itself_and_no_more_are_followed_than_the_bound() {
        let spaces = Spaces::default();
        let one = vector(1.0);
        spaces.note(std::slice::from_ref(&one), "m@1");
        assert_eq!(spaces.of(&Arc::clone(&one)).as_deref(), Some("m@1"));
        assert_eq!(spaces.of(&vector(1.0)), None, "a vector equal to it is another one");

        for _ in 0..MOST_FOLLOWED + 10 {
            spaces.note(&[vector(2.0)], "n@1");
        }
        let last = vector(3.0);
        spaces.note(std::slice::from_ref(&last), "n@1");
        assert_eq!(spaces.of(&last).as_deref(), Some("n@1"), "vectors that are gone left no room");
        assert_eq!(spaces.of(&one).as_deref(), Some("m@1"));

        let many: Vec<_> = (0..MOST_FOLLOWED + 10).map(|i| vector(i as f32)).collect();
        spaces.note(&many, "m@1");
        let held = spaces.0.lock().expect("held").of.len();
        assert!(held <= MOST_FOLLOWED, "{held} vectors are followed at once");
    }
}
