//! Labels, types and property names chosen at run time: `(n:$($label))`,
//! `-[:$($type)]->`, `SET n:$(row.kind)`, `SET n[$key] = 1`, `REMOVE n[$key]`.
//!
//! A clause that holds one is a clause of its own, [`NamedClause`], and not a
//! [`Clause::Match`] or a [`Clause::Create`] with something missing: whatever
//! reads those never meets a name it does not know. The names are worked out,
//! put in, and what comes out is the ordinary clause, as if they had been
//! written. A name goes into this TREE as it is, one name whatever it holds,
//! and is never text to be parsed.

use super::{Clause, NodePattern, PathPattern, RemoveItem, SetItem};
use crate::ast::Expr;
use crate::value::Value;

/// A clause with names still open.
#[derive(Debug, Clone, PartialEq)]
pub struct NamedClause {
    /// The clause as written, the open names left out: a label is not there,
    /// a relationship has no type, a property's name is empty. To be read
    /// only with [`NamedClause::places`] beside it.
    pub clause: Clause,
    /// The open names, in the order written.
    pub places: Vec<NamePlace>,
    /// The procedure whose call was read as this clause, by its name in the
    /// catalogue: a session that is denied it is refused, and whatever else
    /// is asked of the clause is asked as if it had been written.
    pub called: Option<&'static str>,
}

/// One open name.
#[derive(Debug, Clone, PartialEq)]
pub struct NamePlace {
    /// Where it goes.
    pub at: NameAt,
    /// Whether every name it gives is asked, or one of them.
    pub which: Which,
    /// What gives it.
    pub name: Expr,
    /// Where it stands in the statement's text: no other place's number.
    pub nth: usize,
}

/// Begins the hidden variable of a node that `$any( … )` is asked of and the
/// statement gives no name: one for each place, so that no two are joined.
pub const ANY_OF: &str = "\u{0}any";

/// `$( … )` and `$all( … )`, or `$any( … )`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// Every name of the list.
    All,
    /// Any name of the list: in a `MATCH` alone.
    Any,
}

/// The place of an open name in its clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameAt {
    /// A label of a node: of the pattern's `path`, its `node`th.
    Label {
        /// The path, counted from 0.
        path: usize,
        /// The node in it, the start being 0.
        node: usize,
    },
    /// The type of a relationship: of `path`, its `hop`th.
    Type {
        /// The path, counted from 0.
        path: usize,
        /// The relationship in it, counted from 0.
        hop: usize,
    },
    /// A label given by item `item` of a SET.
    SetLabel(SetOf, usize),
    /// The property item `item` of a SET writes.
    SetKey(SetOf, usize),
    /// A label item `0` of a REMOVE takes away.
    RemoveLabel(usize),
    /// The property item `0` of a REMOVE takes away.
    RemoveKey(usize),
}

/// Which list of SET items a place is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOf {
    /// A `SET` clause's.
    Set,
    /// A `MERGE`'s `ON CREATE SET`.
    OnCreate,
    /// A `MERGE`'s `ON MATCH SET`.
    OnMatch,
}

/// Why a value gives no name. Never says the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoName {
    /// Null, or a list that holds one.
    Null(&'static str),
    /// Neither a string nor a list of strings.
    NotText(&'static str, &'static str),
    /// The empty string.
    Empty(&'static str),
    /// Not the one name a relationship or a property has.
    NotOne(&'static str),
    /// A place its clause does not have: none a parser makes.
    Nowhere,
}

impl std::fmt::Display for NoName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoName::Null(what) => write!(f, "{what} chosen by an expression must not be null"),
            NoName::NotText(what, got) => write!(f, "{what} chosen by an expression must be a string, got {got}"),
            NoName::Empty(what) => write!(f, "{what} chosen by an expression must not be the empty string"),
            NoName::NotOne(what) => write!(f, "{what} chosen by an expression must be exactly one name"),
            NoName::Nowhere => write!(f, "a name chosen by an expression has no place in its clause"),
        }
    }
}

impl NameAt {
    /// What the place holds, for a refusal.
    pub fn what(self) -> &'static str {
        match self {
            NameAt::Label { .. } | NameAt::SetLabel(..) | NameAt::RemoveLabel(_) => "a label",
            NameAt::Type { .. } => "a relationship type",
            NameAt::SetKey(..) | NameAt::RemoveKey(_) => "a property name",
        }
    }

    /// Whether it is a property's name.
    pub fn is_key(self) -> bool {
        matches!(self, NameAt::SetKey(..) | NameAt::RemoveKey(_))
    }
}

/// The names `v` gives for the place `at`: a string is one, a list of strings
/// each, and an empty list none. A list is no property's name.
pub fn names_given(at: NameAt, v: &Value) -> Result<Vec<String>, NoName> {
    let what = at.what();
    let one = |v: &Value| match v {
        Value::Str(s) if s.is_empty() => Err(NoName::Empty(what)),
        Value::Str(s) => Ok(s.clone()),
        Value::Null => Err(NoName::Null(what)),
        other => Err(NoName::NotText(what, other.type_name())),
    };
    match v {
        Value::List(items) if !at.is_key() => items.iter().map(one).collect(),
        v => Ok(vec![one(v)?]),
    }
}

/// `names` once each, in order.
fn once_each(names: &[String]) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    names.iter().filter(|n| seen.insert(n.as_str())).cloned().collect()
}

fn node_of(path: &mut PathPattern, node: usize) -> Option<&mut NodePattern> {
    match node.checked_sub(1) {
        None => Some(&mut path.start),
        Some(hop) => path.hops.get_mut(hop).map(|(_, n)| n),
    }
}

fn and(where_: &mut Option<Expr>, more: Expr) {
    *where_ = Some(match where_.take() {
        None => more,
        Some(w) => Expr::And(Box::new(w), Box::new(more)),
    });
}

impl NamedClause {
    /// Put `names` in at `place`: one of [`NamedClause::places`], taken off
    /// them by the caller.
    pub fn put_in(&mut self, place: &NamePlace, names: &[String]) -> Result<(), NoName> {
        let names = once_each(names);
        let what = place.at.what();
        let only = |names: Vec<String>| {
            let mut names = names.into_iter();
            match (names.next(), names.next()) {
                (Some(n), None) => Ok(n),
                _ => Err(NoName::NotOne(what)),
            }
        };
        match (&mut self.clause, place.at) {
            (Clause::Match { pattern, where_, .. }, NameAt::Label { path, node }) => {
                let n = pattern.paths.get_mut(path).and_then(|p| node_of(p, node)).ok_or(NoName::Nowhere)?;
                match (place.which, names.len()) {
                    (Which::All, _) | (Which::Any, 1) => n.labels.extend(names),
                    // One of none is asked for: nothing is.
                    (Which::Any, 0) => and(where_, Expr::Bool(false)),
                    (Which::Any, _) => {
                        // The names of the engine's own begin with NUL, which
                        // no variable of a statement does.
                        let var = n.var.get_or_insert_with(|| format!("{ANY_OF}{}", place.nth)).clone();
                        let tests = names.into_iter().map(|l| Expr::HasLabels {
                            of: Box::new(Expr::Var(var.clone())),
                            labels: vec![l],
                        });
                        if let Some(any) = Expr::join(tests, Expr::Or) {
                            and(where_, any);
                        }
                    }
                }
            }
            (Clause::Match { pattern, where_, .. }, NameAt::Type { path, hop }) => {
                let (r, _) = pattern.paths.get_mut(path).and_then(|p| p.hops.get_mut(hop)).ok_or(NoName::Nowhere)?;
                if names.is_empty() {
                    return Err(NoName::NotOne(what));
                }
                // A relationship has one type: of two asked together, none has both.
                if place.which == Which::All && names.len() > 1 {
                    and(where_, Expr::Bool(false));
                }
                r.types = names;
            }
            (Clause::Create { pattern }, NameAt::Label { path, node }) => {
                let n = pattern.paths.get_mut(path).and_then(|p| node_of(p, node)).ok_or(NoName::Nowhere)?;
                n.labels.extend(names);
            }
            (Clause::Create { pattern }, NameAt::Type { path, hop }) => {
                let (r, _) = pattern.paths.get_mut(path).and_then(|p| p.hops.get_mut(hop)).ok_or(NoName::Nowhere)?;
                r.types = vec![only(names)?];
            }
            (Clause::Merge { path: p, .. }, NameAt::Label { path: 0, node }) => {
                node_of(p, node).ok_or(NoName::Nowhere)?.labels.extend(names);
            }
            (Clause::Merge { path: p, .. }, NameAt::Type { path: 0, hop }) => {
                p.hops.get_mut(hop).ok_or(NoName::Nowhere)?.0.types = vec![only(names)?];
            }
            (Clause::Set { items }, NameAt::SetLabel(SetOf::Set, i))
            | (Clause::Merge { on_create: items, .. }, NameAt::SetLabel(SetOf::OnCreate, i))
            | (Clause::Merge { on_match: items, .. }, NameAt::SetLabel(SetOf::OnMatch, i)) => match items.get_mut(i) {
                Some(SetItem::Labels { labels, .. }) => labels.extend(names),
                _ => return Err(NoName::Nowhere),
            },
            (Clause::Set { items }, NameAt::SetKey(SetOf::Set, i))
            | (Clause::Merge { on_create: items, .. }, NameAt::SetKey(SetOf::OnCreate, i))
            | (Clause::Merge { on_match: items, .. }, NameAt::SetKey(SetOf::OnMatch, i)) => match items.get_mut(i) {
                Some(SetItem::Prop { key, .. }) => *key = only(names)?,
                _ => return Err(NoName::Nowhere),
            },
            (Clause::Remove { items }, NameAt::RemoveLabel(i)) => match items.get_mut(i) {
                Some(RemoveItem::Labels { labels, .. }) => labels.extend(names),
                _ => return Err(NoName::Nowhere),
            },
            (Clause::Remove { items }, NameAt::RemoveKey(i)) => match items.get_mut(i) {
                Some(RemoveItem::Prop { key, .. }) => *key = only(names)?,
                _ => return Err(NoName::Nowhere),
            },
            _ => return Err(NoName::Nowhere),
        }
        Ok(())
    }
}

/// Whether a clause of `clauses` holds an open name, at any depth of a `CALL`
/// body or a `FOREACH`. None is in a subquery inside an expression: the
/// parser takes none there.
pub fn holds_an_open_name(clauses: &[Clause]) -> bool {
    clauses.iter().any(|c| match c {
        Clause::Named(_) => true,
        Clause::CallSubquery { query, .. } => query.arms().iter().any(|a| holds_an_open_name(&a.clauses)),
        Clause::Foreach { updates, .. } => holds_an_open_name(updates),
        Clause::Match { .. }
        | Clause::MatchPaths(_)
        | Clause::Search(_)
        | Clause::Unwind { .. }
        | Clause::With { .. }
        | Clause::Return { .. }
        | Clause::Create { .. }
        | Clause::Merge { .. }
        | Clause::Set { .. }
        | Clause::Remove { .. }
        | Clause::Delete { .. }
        | Clause::CallProcedure { .. }
        | Clause::Use { .. }
        | Clause::Finish => false,
    })
}
