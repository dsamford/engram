//! APOC's procedures that write, each written as the Cypher it stands for: the body of a `CALL (*) { … }`. The rights
//! asked of a write, the constraints, what a commit is held to, what may be encrypted and how new names are bounded
//! are asked of that Cypher, and there is no rule of theirs here.
//!
//! | procedure | is read as |
//! |---|---|
//! | `apoc.create.node(labels, props) YIELD node` | `CREATE (node:$(labels) props) RETURN node` |
//! | `apoc.create.relationship(a, type, props, b) YIELD rel` | `CREATE (a)-[rel:$(type) props]->(b) RETURN rel` |
//! | `apoc.create.addLabels(nodes, labels) YIELD node` | `UNWIND nodes AS node SET node:$(labels) RETURN node` |
//! | `apoc.merge.node(labels, {id: x}, c, m) YIELD node` | `MERGE (node:$(labels) {id: x}) ON CREATE SET node += c ON MATCH SET node += m RETURN node` |
//! | `apoc.merge.relationship(a, type, {k: x}, c, b, m) YIELD rel` | the same of `(a)-[rel:$(type) {k: x}]->(b)` |
//!
//! What a MERGE looks for decides what its commit is held to, so the names of its properties stand in the call: a map
//! written out, whose values may come from anywhere.

use crate::ast::Expr;
use crate::stmt::{
    Clause, NameAt, NamePlace, NamedClause, NodePattern, PathPattern, Pattern, ProjItem, Projection, Query, RelDir,
    RelPattern, SetItem, SetOf, SingleQuery, Which,
};

/// The column a call takes, by the name its procedure gives it and the one the statement does.
type Yields = [(String, Option<String>)];

/// The name of what a call makes where the statement asks for none: no statement writes one that begins so.
const MADE: &str = "\u{0}made";

fn node(var: &str) -> NodePattern {
    NodePattern { var: Some(var.to_string()), labels: Vec::new(), props: None }
}

fn path(start: NodePattern, hops: Vec<(RelPattern, NodePattern)>) -> PathPattern {
    PathPattern { var: None, shortest: None, start, hops }
}

fn hop(var: &str, props: Option<Expr>) -> RelPattern {
    RelPattern { var: Some(var.to_string()), types: Vec::new(), dir: RelDir::Out, props, length: None, each: None }
}

fn named(called: &'static str, clause: Clause, at: NameAt, name: Expr) -> Clause {
    let places = vec![NamePlace { at, which: Which::All, name, nth: 0 }];
    Clause::Named(Box::new(NamedClause { clause, places, called: Some(called) }))
}

fn projection(star: bool, items: Vec<(Expr, &str)>) -> Projection {
    let items = items.into_iter().map(|(expr, name)| ProjItem { expr, alias: Some(name.to_string()), text: None }).collect();
    Projection { distinct: false, star, items, order: Vec::new(), skip: None, limit: None }
}

/// A map of properties as a pattern takes it: none for a null that is written.
fn props(e: Expr) -> Option<Expr> {
    (!matches!(e, Expr::Null)).then_some(e)
}

/// What an `ON CREATE` or an `ON MATCH` sets, from a map that may be left out.
fn set(var: &str, more: Option<Expr>) -> Vec<SetItem> {
    match more {
        None | Some(Expr::Null) => Vec::new(),
        Some(Expr::Map(entries)) if entries.is_empty() => Vec::new(),
        Some(value) => vec![SetItem::Merge { var: var.to_string(), value }],
    }
}

/// The two nodes a relationship is made between, each by a name: its own, or one a WITH gives it before.
fn ends(from: Expr, to: Expr, before: &mut Vec<Clause>) -> (String, String) {
    let mut given = Vec::new();
    let mut name_of = |e: Expr, name: &'static str| match e {
        Expr::Var(v) => v,
        e => {
            given.push((e, name));
            name.to_string()
        }
    };
    let out = (name_of(from, "\u{0}from"), name_of(to, "\u{0}to"));
    if !given.is_empty() {
        before.push(Clause::With { proj: projection(true, given), where_: None });
    }
    out
}

const REL: &str = "rel";
const TAKES_NODE: &str = "YIELD node, or no YIELD, after this procedure";
const TAKES_REL: &str = "YIELD rel, or no YIELD, after this procedure";
const IDENTITY: &str =
    "a map written out for the properties a merge looks for, such as {id: row.id}: their names decide what its commit is held to";
const NAMES: &str = "no subquery and no pattern in the labels or the type (find them in a WITH before)";

/// The body `name(args)` stands for, with its imports: `None` for another procedure; what it takes, for a refusal.
pub(crate) fn read(
    name: &str,
    args: &mut Vec<Expr>,
    yields: &Yields,
    where_: &mut Option<Expr>,
) -> Result<Option<Query>, &'static str> {
    let (called, column, wrong_column, counts, takes) = match name {
        "apoc.create.node" => ("apoc.create.node", "node", TAKES_NODE, 2..=2, "the labels and the properties: apoc.create.node(['Person'], {name: 'Ada'})"),
        "apoc.create.relationship" => {
            ("apoc.create.relationship", REL, TAKES_REL, 4..=4, "a node, a type, the properties and a node: apoc.create.relationship(a, 'KNOWS', {}, b)")
        }
        "apoc.create.addlabels" => ("apoc.create.addlabels", "node", TAKES_NODE, 2..=2, "nodes and labels: apoc.create.addLabels(n, ['Person'])"),
        "apoc.merge.node" => ("apoc.merge.node", "node", TAKES_NODE, 2..=4, "labels and a map to look for, and what to set when it is made and when it is found"),
        "apoc.merge.relationship" => {
            ("apoc.merge.relationship", REL, TAKES_REL, 5..=6, "a node, a type, a map to look for, what to set when it is made, a node, and what to set when it is found")
        }
        _ => return Ok(None),
    };
    if !counts.contains(&args.len()) {
        return Err(takes);
    }
    let made = match yields {
        [] => MADE,
        [(asked, alias)] if asked == column => alias.as_deref().unwrap_or(asked),
        _ => return Err(wrong_column),
    };
    let mut args = std::mem::take(args).into_iter();
    let mut next = || args.next().unwrap_or(Expr::Null);
    let mut clauses = Vec::new();
    let label = NameAt::Label { path: 0, node: 0 };
    let kind = NameAt::Type { path: 0, hop: 0 };
    let creates = |p: PathPattern| Clause::Create { pattern: Pattern { paths: vec![p] } };
    let (names, clause) = match name {
        "apoc.create.node" => {
            let (labels, map) = (next(), next());
            (labels, (creates(path(NodePattern { props: props(map), ..node(made) }, Vec::new())), label))
        }
        "apoc.create.relationship" => {
            let (from, kind_of, map, to) = (next(), next(), next(), next());
            let (from, to) = ends(from, to, &mut clauses);
            (kind_of, (creates(path(node(&from), vec![(hop(made, props(map)), node(&to))])), kind))
        }
        "apoc.create.addlabels" => {
            let (nodes, labels) = (next(), next());
            // One node, or a list of them.
            let all = Expr::Call { name: "apoc.coll.flatten".to_string(), distinct: false, args: vec![Expr::List(vec![nodes])], star: false };
            clauses.push(Clause::Unwind { expr: all, alias: made.to_string() });
            let items = vec![SetItem::Labels { var: made.to_string(), labels: Vec::new() }];
            (labels, (Clause::Set { items }, NameAt::SetLabel(SetOf::Set, 0)))
        }
        "apoc.merge.node" => {
            let (labels, identity) = (next(), next());
            if !matches!(identity, Expr::Map(_)) {
                return Err(IDENTITY);
            }
            let (on_create, on_match) = (set(made, Some(next())), set(made, Some(next())));
            let path = path(NodePattern { props: Some(identity), ..node(made) }, Vec::new());
            (labels, (Clause::Merge { path, on_create, on_match }, label))
        }
        _ => {
            let (from, kind_of, identity) = (next(), next(), next());
            let identity = match identity {
                Expr::Map(entries) if entries.is_empty() => None,
                map @ Expr::Map(_) => Some(map),
                _ => return Err(IDENTITY),
            };
            let (on_create, to) = (set(made, Some(next())), next());
            let on_match = set(made, Some(next()));
            let (from, to) = ends(from, to, &mut clauses);
            let path = path(node(&from), vec![(hop(made, identity), node(&to))]);
            (kind_of, (Clause::Merge { path, on_create, on_match }, kind))
        }
    };
    if names.has_subquery() {
        return Err(NAMES);
    }
    clauses.push(named(called, clause.0, clause.1, names));
    if where_.is_some() {
        clauses.push(Clause::With { proj: projection(true, Vec::new()), where_: where_.take() });
    }
    if !yields.is_empty() {
        clauses.push(Clause::Return { proj: projection(false, vec![(Expr::Var(made.to_string()), made)]) });
    }
    Ok(Some(Query::Single(SingleQuery { clauses })))
}

/// The procedure `c` is a call of that asks for none of what it makes.
fn asks_for_nothing(c: &Clause) -> Option<&'static str> {
    let Clause::CallSubquery { query, .. } = c else { return None };
    match query.as_ref() {
        Query::Single(q) => match q.clauses.last() {
            Some(Clause::Named(n)) => n.called,
            _ => None,
        },
        Query::Union { .. } => None,
    }
}

/// Whether `c` is a call of one of these with no `YIELD`.
pub(crate) fn is_a_bare_call(c: &Clause) -> bool {
    asks_for_nothing(c).is_some()
}

/// A call that ends its statement answers what it makes, as any procedure's does there: `clauses` with the `YIELD` and
/// the `RETURN` it goes without.
pub(crate) fn answer_what_is_made(clauses: &mut Vec<Clause>) {
    let Some(called) = clauses.last().and_then(asks_for_nothing) else { return };
    let column = if called.ends_with("relationship") { REL } else { "node" };
    if let Some(Clause::CallSubquery { query, .. }) = clauses.last_mut() {
        if let Query::Single(q) = query.as_mut() {
            q.clauses.push(Clause::Return { proj: projection(false, vec![(Expr::Var(MADE.to_string()), column)]) });
        }
    }
    clauses.push(Clause::Return { proj: projection(false, vec![(Expr::Var(column.to_string()), column)]) });
}

/// What to write in the place of one of APOC's functions and procedures that are not here. By the name alone, the same
/// for every session: it says nothing of a graph or a configuration.
pub fn instead_of(name: &str) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    let begins = |p: &str| name.starts_with(p);
    Some(match name.as_str() {
        "apoc.periodic.iterate" | "apoc.periodic.commit" => "CALL { … } IN TRANSACTIONS, which takes its statement written out",
        "apoc.case" | "apoc.when" => "CASE, or a CALL { … } for each case",
        "apoc.util.md5" => "apoc.util.sha256",
        "apoc.create.setproperty" | "apoc.create.setrelproperty" => "SET n[key] = value",
        "apoc.create.removelabels" => "REMOVE n:$(labels)",
        "apoc.merge.node.eager" => "apoc.merge.node",
        "apoc.merge.relationship.eager" => "apoc.merge.relationship",
        _ if begins("apoc.cypher.") || begins("apoc.do.") => "CALL (x) { … }, which takes its statement written out",
        _ if begins("apoc.load.") || begins("apoc.import.") => "LOAD CSV, or rows as a parameter with UNWIND",
        _ if begins("apoc.export.") => "engram.export.nodes, engram.export.relationships or engram.export.file",
        _ if begins("apoc.trigger.") => "the change feed, db.cdc.query",
        _ if begins("apoc.path.") => "a MATCH with quantified paths or SHORTEST",
        _ if begins("apoc.meta.") || begins("apoc.schema.") => "SHOW INDEXES, SHOW CONSTRAINTS and db.labels()",
        _ if begins("apoc.temporal.") => "apoc.date.format and apoc.date.parse, or the date and time functions",
        _ => return None,
    })
}
