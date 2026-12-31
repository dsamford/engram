//! How hard one vector search looks: `engram.vector.search`'s options `exact`
//! and `efSearch`.
//!
//! A search of a large cosine index walks a graph of neighbours and keeps the
//! best few hundred it has met: most of the nearest, and not surely all.
//!
//! * `exact: true` compares the question with every vector the index holds, or
//!   with every one its filter lets pass, and answers the nearest there are. The cost grows with the index.
//! * `efSearch: n` keeps the best `n` it has met, 1 to [`MOST_EF`]: more finds
//!   more and takes longer, fewer the reverse. Where the index is small enough to
//!   be compared whole, or compares whole in any case, it changes nothing.
//!
//! Neo4j has no such choice for one search, in `SEARCH` or in its procedures, so
//! both stand only where Engram's own options map is.

use std::collections::BTreeMap;

use engram_cypher::{Expr, Value};

use crate::interp::{RunError, whole_number};

/// The most `efSearch` may be: what `vector.hnsw.ef_construction` may be.
pub const MOST_EF: usize = 3200;

/// How hard a search looks. The default is the index's own way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Look {
    /// Every vector is compared.
    pub exact: bool,
    /// How many of the best are kept on the way, where one was asked for.
    pub ef: Option<usize>,
}

impl Look {
    /// Take the option `key`, whether it is one of the two.
    pub(crate) fn take(&mut self, key: &str, value: &Value) -> Result<bool, RunError> {
        match (key, value) {
            ("exact", Value::Bool(b)) => self.exact = *b,
            ("exact" | "efSearch", Value::Null) => {}
            ("exact", other) => {
                return Err(RunError::Semantic(format!("the vector search exact must be a boolean, got {}", other.type_name())));
            }
            // A whole float too, as `k` is taken: some drivers have no other number.
            ("efSearch", other) => match whole_number(other) {
                Some(n) if (1..=MOST_EF as i64).contains(&n) => self.ef = Some(n as usize),
                Some(n) => {
                    return Err(RunError::Semantic(format!("the vector search efSearch is 1 to {MOST_EF}, got {n}")));
                }
                None => {
                    return Err(RunError::Semantic(format!(
                        "the vector search efSearch must be an integer, got {}",
                        other.type_name()
                    )));
                }
            },
            _ => return Ok(false),
        }
        if self.exact && self.ef.is_some() {
            return Err(RunError::Semantic("a vector search is exact or has an efSearch: an exact one compares every vector".into()));
        }
        Ok(true)
    }

    /// How wide a walk for `k` candidates keeps.
    pub(crate) fn beam(self, k: usize) -> usize {
        self.ef.unwrap_or_else(|| crate::hnsw::beam(k))
    }
}

/// What `EXPLAIN` adds to a call of `engram.vector.search` with `options`: which
/// of the two it asks for, where they are written out or are a parameter's. Not
/// how the index is read: that hangs on its size and its measure.
pub(crate) fn said(options: Option<&Expr>, params: &BTreeMap<String, Value>) -> Option<String> {
    let given = |v: &Expr| match v {
        Expr::Bool(b) => Some(Value::Bool(*b)),
        Expr::Int(n) => Some(Value::Int(*n)),
        Expr::Float(f) => Some(Value::Float(*f)),
        Expr::Param(p) => params.get(p).cloned(),
        _ => None,
    };
    let entries: Vec<(&str, Value)> = match options? {
        Expr::Map(m) => m.iter().filter_map(|(k, v)| Some((k.as_str(), given(v)?))).collect(),
        Expr::Param(p) => match params.get(p)? {
            Value::Map(m) => m.iter().map(|(k, v)| (k.as_str(), v.clone())).collect(),
            _ => return None,
        },
        _ => return None,
    };
    let mut look = Look::default();
    for (k, v) in &entries {
        // What a run would refuse, `EXPLAIN` does not describe.
        look.take(k, v).ok()?;
    }
    match look {
        Look { exact: true, .. } => Some("asked for: exact".to_string()),
        Look { ef: Some(n), .. } => Some(format!("asked for: efSearch {n}")),
        _ => None,
    }
}
