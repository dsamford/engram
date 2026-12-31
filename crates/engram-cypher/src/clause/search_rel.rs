//! What a `MATCH … SEARCH` searches: the nodes of a single node pattern, or
//! the relationships of a single relationship between two nodes the pattern
//! says nothing of.
//!
//! ```cypher
//! MATCH (n:Note) SEARCH n IN (FULLTEXT INDEX notes FOR 'late' LIMIT 5) RETURN n
//! MATCH ()-[r:SENT]->() SEARCH r IN (FULLTEXT INDEX sent_notes FOR 'late' LIMIT 5) RETURN r
//! ```
//!
//! A relationship is found once, whichever way the pattern draws it and with
//! no arrow too: the search answers relationships, not the paths they lie on.
//! So the pattern's direction asks nothing. A name, a label or a property of
//! either end would ask something of a node no search has read, and is
//! refused.

use super::*;

/// What stands before SEARCH.
const SEARCHED: &str = "a single node pattern, or a single relationship between nodes without a name, a label or a \
                        property (`()-[r:T]->()`), before SEARCH";

/// The part of a pattern that a SEARCH binds.
pub(super) struct Searched {
    /// Whether it is a relationship.
    pub(super) on_relationships: bool,
    /// Its variable, if the pattern names one.
    pub(super) var: Option<String>,
    /// Its labels, all of which a node has, or its types, one of which a
    /// relationship is of.
    names: Vec<String>,
    /// Its property map.
    pub(super) props: Option<Expr>,
}

impl Searched {
    /// What `pattern` has a SEARCH bind, or what is expected of it.
    pub(super) fn of(pattern: &Pattern) -> Result<Searched, &'static str> {
        let path = match pattern.paths.as_slice() {
            [path] if path.var.is_none() && path.shortest.is_none() => path,
            _ => return Err(SEARCHED),
        };
        match path.hops.as_slice() {
            [] => Ok(Searched {
                on_relationships: false,
                var: path.start.var.clone(),
                names: path.start.labels.clone(),
                props: path.start.props.clone(),
            }),
            [(rel, end)] => {
                let silent = |n: &NodePattern| n.var.is_none() && n.labels.is_empty() && n.props.is_none();
                if rel.length.is_some() || !silent(&path.start) || !silent(end) {
                    return Err(SEARCHED);
                }
                Ok(Searched {
                    on_relationships: true,
                    var: rel.var.clone(),
                    names: rel.types.clone(),
                    props: rel.props.clone(),
                })
            }
            _ => Err(SEARCHED),
        }
    }

    /// The test of its labels or types, on `var`: `None` where it has none.
    pub(super) fn named(&self, var: &str) -> Option<Expr> {
        let has = |labels: Vec<String>| Expr::HasLabels { of: Box::new(Expr::Var(var.to_string())), labels };
        if self.on_relationships {
            return Expr::join(self.names.iter().map(|t| has(vec![t.clone()])), Expr::Or);
        }
        (!self.names.is_empty()).then(|| has(self.names.clone()))
    }
}
