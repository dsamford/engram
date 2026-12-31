//! A `MATCH` OF REPEATED PATHS (`engram_cypher`'s [`MatchPaths`]): what of it is held for
//! its transaction's commit, what may be written in one, and its walk ([`run`]).
//!
//! WHAT IT READS, as the commit is told it.
//!
//! A path is walked from its first node, a node at a time, and three things say what
//! an answer rests on:
//!
//! - THE START. A node made meanwhile that the walk would have begun at is a start it
//!   never saw. Held as a [`Clause::Match`]'s is: by labels and map where nothing else
//!   is asked ([`note_start`]), and by what the conditions fix it by where something is
//!   ([`hold_by_condition`]).
//! - WHAT LEAVES EACH NODE THE WALK STOOD AT, whether it led anywhere or not
//!   ([`note_step`]): a relationship made there meanwhile is a step it never saw.
//!   Every other node of a path is reached over one, so no other node needs to be held
//!   by what it looks like.
//! - EACH NODE AND RELATIONSHIP IT READ ([`read_node`], [`read_relationship`]), those a
//!   label, a map or a condition turned down with the others: a change of one could let
//!   the walk past it.
//!
//! FOUND NOTHING. All three are the same for a path that was found and for one that was
//! not, a selector or none: a search that ends with nothing has stood at every node it
//! could reach. What is left is the start under a condition, held where the statement
//! writes, and where it only reads where the clause found no row.

use engram_cypher::stmt::{MatchPaths, PathGroup, PathMatch, PathSelector, PathSight, PathStep, VarLength};

use super::*;

mod memory;
mod path_modes;
use memory::{Meter, Offered, in_list, in_tree};
use path_modes::Making;

/// The first node as every path begins at it: what the path's own first node says, and
/// where a repeated part that can't be left out comes next, what that part's first node
/// says too. Of its map the entries that name nothing: the others are read as the walk
/// asks them.
pub(super) fn start_of(path: &PathMatch) -> NodePattern {
    let mut start = path.start.clone();
    let Some((PathStep::Group(group), _)) = path.steps.first() else {
        return start;
    };
    if group.min == 0 {
        return start;
    }
    for l in &group.start.labels {
        if !start.labels.contains(l) {
            start.labels.push(l.clone());
        }
    }
    let Some(Expr::Map(theirs)) = &group.start.props else {
        return start;
    };
    let theirs: Vec<(String, Expr)> = theirs.iter().filter(|(_, e)| names_nothing(e)).cloned().collect();
    start.props = match start.props.take() {
        None if theirs.is_empty() => None,
        None => Some(Expr::Map(theirs)),
        // A key both ask for stays as the path's own node asks it: a map holds a
        // key once.
        Some(Expr::Map(mut own)) => {
            for (k, e) in theirs {
                if !own.iter().any(|(have, _)| *have == k) {
                    own.push((k, e));
                }
            }
            Some(Expr::Map(own))
        }
        own => own,
    };
    start
}

/// The clause as a pattern of old, for the rules that read only where a path starts and
/// whether it needs a relationship: a repeated part stands as a hop of its length. It
/// answers nothing and is matched by nothing.
pub(super) fn as_a_pattern(clause: &MatchPaths) -> Pattern {
    let hop = |step: &PathStep| match step {
        PathStep::Hop(rel) => rel.clone(),
        PathStep::Group(group) => RelPattern {
            var: None,
            types: Vec::new(),
            dir: RelDir::Undirected,
            props: None,
            length: Some(VarLength { min: Some(group.min), max: group.max }),
            each: None,
        },
    };
    let paths = clause.paths.iter().map(|p| PathPattern {
        var: p.var.clone(),
        shortest: None,
        start: start_of(p),
        hops: p.steps.iter().map(|(step, node)| (hop(step), node.clone())).collect(),
    });
    Pattern { paths: paths.collect() }
}

/// What every row of the clause meets: its WHERE and each path's own condition. A
/// repeated part's is asked under names of its own and is not among them.
pub(super) fn conditions(clause: &MatchPaths) -> Option<Expr> {
    let all = clause.where_.iter().chain(clause.paths.iter().filter_map(|p| p.where_.as_ref()));
    Expr::join(all.cloned(), Expr::And)
}

/// Whether a path of it may be of no relationship at all.
fn may_be_its_start_alone(path: &PathMatch) -> bool {
    path.steps.iter().all(|(step, _)| match step {
        PathStep::Hop(rel) => rel.length.is_some_and(|l| l.min == Some(0)),
        PathStep::Group(group) => group.min == 0,
    })
}

/// The types the first relationship of a path may have; none for any.
fn first_types(path: &PathMatch) -> Vec<String> {
    let mut types = Vec::new();
    for (step, _) in &path.steps {
        let (rel, may_be_left_out) = match step {
            PathStep::Hop(rel) => (Some(rel), rel.length.is_some_and(|l| l.min == Some(0))),
            PathStep::Group(group) => (group.hops.first().map(|(rel, _)| rel), group.min == 0),
        };
        match rel {
            Some(rel) if !rel.types.is_empty() => types.extend(rel.types.iter().cloned()),
            _ => return Vec::new(),
        }
        if !may_be_left_out {
            break;
        }
    }
    types
}

/// THE START of `path` for the row `row`, before it is walked. A node the row binds is
/// read and not scanned for. `under_a_condition`: the clause or the path has one, and
/// the start is held by [`hold_by_condition`] instead; a map the row gives values to is
/// held here either way.
///
/// A START THAT SAYS NOTHING is every node, and no node made meanwhile is a start of a
/// path but by a relationship made with it, from it or to it. So what is held is every
/// relationship a path could begin with, by its type. A path that may be of no
/// relationship begins and ends at any node, and any node is held.
pub(super) fn note_start(
    graph: &Graph,
    path: &PathMatch,
    under_a_condition: bool,
    row: &Row,
    params: &BTreeMap<String, Value>,
) -> Result<(), RunError> {
    let start = start_of(path);
    if !graph.records_hop_reads() || start.var.as_deref().is_some_and(|v| row.contains_key(v)) {
        return Ok(());
    }
    let says_nothing = start.labels.is_empty()
        && match &start.props {
            None => true,
            Some(Expr::Map(entries)) => entries.is_empty(),
            Some(_) => false,
        };
    if says_nothing && !may_be_its_start_alone(path) {
        graph.note_hop_type_walk(&first_types(path));
        return Ok(());
    }
    let by_the_row = match &start.props {
        Some(Expr::Map(entries)) => entries.iter().any(|(_, e)| {
            !matches!(e, Expr::Bool(_) | Expr::Int(_) | Expr::Float(_) | Expr::Str(_) | Expr::Param(_))
        }),
        _ => false,
    };
    if by_the_row {
        return note_row_restriction(graph, &start, row, params, false, StartWhere::UnderAWhere);
    }
    if !under_a_condition {
        graph.note_restriction(&start, params);
    }
    Ok(())
}

/// THE STARTS of the clause by what its conditions fix them by, an equality or a list,
/// with everything else they ask of the node alone ([`wheres_asked`]). For a statement
/// that writes, before the clause runs; for one that only reads, where the clause found
/// no row. `bound`: the names bound before it; `after`: the clauses after it.
///
/// A start fixed by neither, by a range or by its label alone, is not held under a
/// condition, as a [`Clause::Match`]'s is not.
pub(super) fn hold_by_condition(
    graph: &Graph,
    clause: &MatchPaths,
    bound: &dyn Fn(&str) -> bool,
    after: &[Clause],
    params: &BTreeMap<String, Value>,
) {
    if !graph.records_hop_reads() {
        return;
    }
    if let Some(all) = conditions(clause) {
        wheres_asked(graph, &as_a_pattern(clause), &all, after, bound, params)
            .iter()
            .for_each(|a| a.hold(graph, None));
    }
}

/// THE WALK STANDS AT `at` and looks for `rel` to `node`: what leaves `at` by it is a
/// range the transaction read, whatever comes of the look. Said before the look, so that
/// a search that stops early has said it too. `row` holds what the row and the path have
/// bound so far, and none of a repeated part's own names.
///
/// A relationship to a node that is not `node` by its labels and map is no step, and
/// refuses nothing. One of a length is walked past any node, and all of its type are held.
pub(super) fn note_step(
    graph: &Graph,
    at: u64,
    rel: &RelPattern,
    node: &NodePattern,
    row: &Row,
    params: &BTreeMap<String, Value>,
) -> Result<(), RunError> {
    if !graph.records_hop_reads() {
        return Ok(());
    }
    let dir = match rel.dir {
        RelDir::Out => Dir::Out,
        RelDir::In => Dir::In,
        RelDir::Undirected => Dir::Both,
    };
    let types = (!rel.types.is_empty()).then_some(rel.types.as_slice());
    note_hop_expansion(graph, at, dir, types, node, row, params, rel.length.is_none())
}

/// Node `id` with all it holds, the read noted before anything is asked of it: one that
/// is turned down is read as one that is taken.
pub(super) fn read_node(graph: &Graph, id: u64) -> Result<Value, RunError> {
    graph.node(id)?.ok_or(RunError::Graph(GraphError::Missing("node", id)))
}

/// Relationship `id`, as [`read_node`]. `None` where another's commit took it since
/// its node's relationships were listed.
pub(super) fn read_relationship(graph: &Graph, id: u64) -> Result<Option<crate::RelRow>, RunError> {
    graph.rel(id).map_err(RunError::from)
}

/// The names the clause binds, each with its kind as `validate_single` writes one: `p` a
/// path, `n` a node, `r` a relationship, `v` a value. A repeated part's are lists.
pub(super) fn kinds(clause: &MatchPaths) -> Vec<(String, char)> {
    let mut out = Vec::new();
    let node = |n: &NodePattern| n.var.clone().map(|v| (v, 'n'));
    for p in &clause.paths {
        out.extend(p.var.clone().map(|v| (v, 'p')));
        out.extend(node(&p.start));
        for (step, end) in &p.steps {
            match step {
                PathStep::Hop(r) => {
                    out.extend(r.var.clone().map(|v| (v, if r.length.is_none() { 'r' } else { 'v' })));
                }
                PathStep::Group(g) => out.extend(g.names().map(|v| (v.clone(), 'v'))),
            }
            out.extend(node(end));
        }
    }
    out
}

/// `outside`, the kinds of the names around a repeated part, as they are inside it: its
/// own names are single there.
pub(super) fn kinds_inside(outside: &BTreeMap<String, char>, group: Option<&PathGroup>) -> BTreeMap<String, char> {
    let mut out = outside.clone();
    if let Some(g) = group {
        let nodes = std::iter::once(&g.start).chain(g.hops.iter().map(|(_, n)| n));
        out.extend(nodes.filter_map(|n| n.var.clone()).map(|v| (v, 'n')));
        out.extend(g.hops.iter().filter_map(|(r, _)| r.var.clone()).map(|v| (v, 'r')));
    }
    out
}

/// What `q` may not write in a MATCH of repeated paths, by its names and maps alone.
///
/// A NAME INSIDE A REPEATED PART IS ITS OWN. It is one node or relationship there and a
/// list outside, so it is bound nowhere else: not before the clause, not beside the part
/// and not in another. And what the part asks reads its own names and those bound before
/// the clause: a node of the same MATCH outside the part has no value yet that a
/// repetition could be asked by, whichever end the walk begins at.
pub(super) fn check(q: &SingleQuery) -> Result<(), RunError> {
    if !q.clauses.iter().any(|c| matches!(c, Clause::MatchPaths(_))) {
        return Ok(());
    }
    let mut bound: BTreeSet<String> = BTreeSet::new();
    for clause in &q.clauses {
        if let Clause::MatchPaths(m) = clause {
            check_clause(m, &bound)?;
        }
        bind_clause(clause, &mut bound);
    }
    Ok(())
}

/// [`check`] of one clause. `bound`: the names bound before it.
fn check_clause(m: &MatchPaths, bound: &BTreeSet<String>) -> Result<(), RunError> {
    let refused = |what: String| Err(RunError::Semantic(what));
    let own: Vec<&String> = m.paths.iter().flat_map(PathMatch::own_names).collect();
    path_modes::check_ends(m)?;
    if m.paths.len() > 1 && m.paths.iter().any(|p| p.selector.is_some()) {
        return refused("a MATCH that chooses among paths (SHORTEST, ANY) holds one path".to_string());
    }
    for v in m.paths.iter().filter_map(|p| p.var.as_ref()) {
        if bound.contains(v) || own.iter().filter(|o| **o == v).count() > 1 {
            return refused(format!("Variable `{v}` already bound (VariableAlreadyBound)"));
        }
    }
    let mut inside: BTreeSet<&String> = BTreeSet::new();
    for g in m.paths.iter().flat_map(PathMatch::groups) {
        if g.hops.is_empty() {
            return refused("a part that is repeated needs a relationship".to_string());
        }
        let here: BTreeSet<&String> = g.names().collect();
        for v in &here {
            if bound.contains(*v) || own.contains(v) || inside.contains(v) {
                return refused(format!(
                    "`{v}` is a name of a repeated part and is bound outside it too: inside it is one of what it is \
                     outside a list of, so it must be the part's alone (VariableAlreadyBound)"
                ));
            }
        }
        inside.extend(here);
    }
    // A name of a relationship stands once, whatever may recur: Neo4j refuses a second.
    let mut rels: BTreeSet<&String> = BTreeSet::new();
    for (step, _) in m.paths.iter().flat_map(|p| &p.steps) {
        let named: Vec<&String> = match step {
            PathStep::Hop(r) => r.var.iter().collect(),
            PathStep::Group(g) => g.hops.iter().filter_map(|(r, _)| r.var.as_ref()).collect(),
        };
        for v in named {
            if !rels.insert(v) {
                return refused(format!(
                    "relationship `{v}` is traversed twice in one pattern (RelationshipUniquenessViolation)"
                ));
            }
        }
    }
    for (e, group) in m.exprs() {
        let Some(g) = group else { continue };
        let mut read = Vec::new();
        if expr_mentions(e, &mut read).is_none() {
            // One that writes is refused for that, by name.
            if exists_subquery_updates(e) {
                continue;
            }
            return refused(
                "a repeated part asks by a subquery whose names cannot all be told: it may read its own names and \
                 those bound before the MATCH, so write out what the subquery returns"
                    .to_string(),
            );
        }
        let beside = |v: &String| {
            (own.contains(&v) || inside.contains(v)) && !bound.contains(v) && !g.names().any(|n| n == v)
        };
        if let Some(v) = read.iter().find(|v| beside(v)) {
            return refused(format!(
                "a repeated part reads `{v}`, which the same MATCH binds outside it: it reads its own names and \
                 those bound before the MATCH"
            ));
        }
    }
    if m.maps().iter().any(|(e, _)| matches!(e, Expr::Param(_))) {
        return refused(
            "a parameter may not be a node/relationship predicate in MATCH (InvalidParameterUse)".to_string(),
        );
    }
    Ok(())
}

/// Whether `e` is the same for the whole statement: it names nothing, draws nothing and
/// asks the graph nothing.
fn names_nothing(e: &Expr) -> bool {
    let mut free = Vec::new();
    free_vars(e, &mut Vec::new(), &mut free);
    free.is_empty() && !contains_opaque(e) && !e.draws()
}

/// The clause over `rows`, each row with every way its paths are walked from it.
///
/// ONE PATH AFTER ANOTHER, each from its first node, a relationship at a time
/// ([`Walk`]); no relationship twice among the paths of a row, but where the clause lets
/// them recur ([`path_modes::gone_over`]). A path is begun from its
/// last node where that one alone is known or sought, and what it binds is turned round
/// ([`turned`]).
///
/// A SELECTOR CHOOSES FIRST. It takes its paths for each pair of a first and a last node,
/// the shortest first, among those the path itself allows; the clause's WHERE is asked of
/// what it took, and a path it drops is replaced by no other.
///
/// `after`: the clauses after it. `writes`: whether the statement it is in may write,
/// which decides when what its conditions ask is held ([`hold_by_condition`]).
pub(super) fn run(
    graph: &Graph,
    clause: &MatchPaths,
    rows: Vec<Row>,
    after: &[Clause],
    writes: bool,
    params: &BTreeMap<String, Value>,
) -> Result<Vec<Row>, RunError> {
    let Some(first) = rows.first().cloned() else {
        return Ok(rows);
    };
    // Said of a whole statement before it runs; a subquery's body is met here first.
    check_clause(clause, &first.keys().cloned().collect())?;
    let (walked, turns) = begun_where_known(clause, &first, params);
    let bound = |v: &str| first.contains_key(v);
    if writes {
        hold_by_condition(graph, &walked, &bound, after, params);
    }
    let under_a_condition = conditions(&walked).is_some();
    let mut hows: Vec<How> = Vec::new();
    for (path, turns) in walked.paths.iter().zip(turns) {
        hows.push(How { turns, takes: Takes::of(graph, path, params)?, under_a_condition });
    }
    let mut out: Vec<Row> = Vec::new();
    let mut held = crate::stmt_memory::Charge::new();
    let mut any = false;
    for row in rows {
        let before = out.len();
        // The rows of the paths walked so far, each with the relationships it is of, and
        // their charge, which goes down as the next path is walked from each.
        let mut so_far = (vec![(row.clone(), Vec::<u64>::new())], crate::stmt_memory::Charge::new());
        for (at, path) in walked.paths.iter().enumerate() {
            let last = at + 1 == walked.paths.len();
            let mut next: Vec<(Row, Vec<u64>)> = Vec::new();
            let mut holds = crate::stmt_memory::Charge::new();
            let (bases, mut standing) = so_far;
            let mut left = bases.len();
            for (base, used) in bases {
                standing.rows(left, || 0)?;
                left -= 1;
                let mut keep = |found: Row, rels: Vec<u64>| -> Result<(), RunError> {
                    if last {
                        if let Some(w) = &walked.where_ {
                            if !where_keeps(graph, w, &found, params)? {
                                return Ok(());
                            }
                        }
                        held_check(graph, &mut held, out.len() + 1, || crate::stmt_memory::row_bytes(&found))?;
                        out.push(found);
                    } else {
                        let rels = path_modes::gone_over(path, rels, &used);
                        held_check(graph, &mut holds, next.len() + 1, || {
                            crate::stmt_memory::row_bytes(&found) + 8 * rels.len() as u64
                        })?;
                        next.push((found, rels));
                    }
                    Ok(())
                };
                walk_from(graph, &walked, path, hows[at], &base, &used, params, &mut keep)?;
            }
            so_far = (next, holds);
        }
        any |= out.len() > before;
        if out.len() == before && walked.optional {
            let mut none = row;
            for v in clause.binds() {
                if !none.contains_key(v) {
                    none.insert(v.clone(), Value::Null);
                }
            }
            held_check(graph, &mut held, out.len() + 1, || crate::stmt_memory::row_bytes(&none))?;
            out.push(none);
        }
    }
    if !writes && !any {
        hold_by_condition(graph, &walked, &bound, after, params);
    }
    Ok(out)
}

/// How many a selector takes of the paths between two nodes.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Takes {
    Paths(u64),
    Lengths(u64),
}

impl Takes {
    /// Nothing is reserved for the count: it is what a search stops at, and one longer
    /// than any search can be is as good as none.
    fn of(graph: &Graph, path: &PathMatch, params: &BTreeMap<String, Value>) -> Result<Option<Takes>, RunError> {
        let (k, whole_lengths) = match &path.selector {
            None => return Ok(None),
            Some(PathSelector::Paths(k)) => (k, false),
            Some(PathSelector::Lengths(k)) => (k, true),
        };
        match eval_expr(graph, k, &Row::new(), params)? {
            Value::Int(n) if n > 0 && whole_lengths => Ok(Some(Takes::Lengths(n.unsigned_abs()))),
            Value::Int(n) if n > 0 => Ok(Some(Takes::Paths(n.unsigned_abs()))),
            other => Err(RunError::Semantic(format!(
                "SHORTEST and ANY take a positive number of paths, got {}",
                match other {
                    Value::Int(n) => n.to_string(),
                    _ => "a value that is no integer".to_string(),
                }
            ))),
        }
    }

    fn count(self) -> u64 {
        match self {
            Takes::Paths(k) | Takes::Lengths(k) => k,
        }
    }
}

/// How a path is walked, the same for every row of its clause.
#[derive(Debug, Clone, Copy)]
struct How {
    /// It was turned: what it binds is told the other way round.
    turns: bool,
    takes: Option<Takes>,
    /// The clause has a condition ([`note_start`]).
    under_a_condition: bool,
}

/// `path` written from its other end: the same paths, met last node first.
fn turned(path: &PathMatch) -> PathMatch {
    let back = |r: &RelPattern| RelPattern {
        dir: match r.dir {
            RelDir::Out => RelDir::In,
            RelDir::In => RelDir::Out,
            RelDir::Undirected => RelDir::Undirected,
        },
        ..r.clone()
    };
    // The nodes in their order, and the steps between them.
    let mut nodes: Vec<&NodePattern> = std::iter::once(&path.start).chain(path.steps.iter().map(|(_, n)| n)).collect();
    nodes.reverse();
    let steps = path.steps.iter().rev().map(|(step, _)| match step {
        PathStep::Hop(r) => PathStep::Hop(back(r)),
        PathStep::Group(g) => {
            let mut inner: Vec<&NodePattern> = std::iter::once(&g.start).chain(g.hops.iter().map(|(_, n)| n)).collect();
            inner.reverse();
            let hops = g.hops.iter().rev().map(|(r, _)| back(r)).zip(inner[1..].iter().map(|n| (*n).clone()));
            PathStep::Group(Box::new(PathGroup { start: inner[0].clone(), hops: hops.collect(), ..g.as_ref().clone() }))
        }
    });
    PathMatch { start: nodes[0].clone(), steps: steps.zip(nodes[1..].iter().map(|n| (*n).clone())).collect(), ..path.clone() }
}

/// `clause` with each path begun where it is known best, and which were turned. A path
/// is turned where its last node is bound, or sought by a value, or held by a label, and
/// its first node is known by less.
///
/// Not where a map of it reads a name the driving row has no value for: a map is asked as
/// the walk comes to it, and reads what stands before it. Nor where a list of its
/// relationships is bound before, which is in the order it was written.
fn begun_where_known(clause: &MatchPaths, row: &Row, params: &BTreeMap<String, Value>) -> (MatchPaths, Vec<bool>) {
    let mut walked = clause.clone();
    let mut bound: BTreeSet<String> = row.keys().cloned().collect();
    let mut turns = Vec::new();
    for (at, path) in clause.paths.iter().enumerate() {
        let known = |p: &PathMatch| {
            let start = start_of(p);
            let var = start.var.as_deref();
            if var.is_some_and(|v| bound.contains(v)) {
                return 3;
            }
            let by_its_map = matches!(&start.props, Some(Expr::Map(entries)) if !entries.is_empty());
            let sought = by_its_map || var.is_some_and(|v| !sought_by(clause, path, v, params).is_empty());
            match (start.labels.is_empty(), sought) {
                (_, true) => 2,
                (false, false) => 1,
                (true, false) => 0,
            }
        };
        let one = MatchPaths { optional: false, paths: vec![path.clone()], where_: None, seen: None };
        let readable = one.maps().iter().all(|(e, _)| {
            let mut read = Vec::new();
            // An embedding is asked for where the path as written comes to it.
            expr_mentions(e, &mut read).is_some() && read.iter().all(|v| row.contains_key(v)) && !e.asks_a_provider()
        });
        // A list of relationships bound before is in the order it was written.
        let a_list_bound = path.steps.iter().any(|(step, _)| match step {
            PathStep::Hop(r) => r.length.is_some() && r.var.as_ref().is_some_and(|v| bound.contains(v)),
            PathStep::Group(_) => false,
        });
        let back = turned(path);
        let turn = readable && !a_list_bound && known(&back) > known(path);
        if turn {
            walked.paths[at] = back;
        }
        turns.push(turn);
        bound.extend(path.own_names().cloned());
    }
    (walked, turns)
}

/// What the clause's and the path's conditions say of the node `var` alone that finds it:
/// a label, or a property or its identity equal to a value or in a list. Each is asked of
/// a node without a chance to fail, so that asking it before anything else tells nothing
/// of a node the session may not see; and each is of the first or the last node alone,
/// so that no pair a selector chooses for loses one of its paths by it.
fn sought_by(clause: &MatchPaths, path: &PathMatch, var: &str, params: &BTreeMap<String, Value>) -> Vec<Expr> {
    fn value(e: &Expr) -> bool {
        match e {
            Expr::Int(_) | Expr::Float(_) | Expr::Str(_) | Expr::Bool(_) | Expr::Param(_) => true,
            Expr::List(all) => all.iter().all(value),
            _ => false,
        }
    }
    let is_var = |e: &Expr| matches!(e, Expr::Var(v) if v == var);
    let own = |e: &Expr| match e {
        Expr::Prop(of, _) => is_var(of),
        Expr::Call { name, args, .. } => matches!(name.as_str(), "id" | "elementid") && args.iter().all(is_var) && args.len() == 1,
        _ => false,
    };
    let list = |e: &Expr| match e {
        Expr::List(all) => all.iter().all(value),
        Expr::Param(p) => matches!(params.get(p), Some(Value::List(_))),
        _ => false,
    };
    let finds = |e: &Expr| match e {
        Expr::Bin(BinOp::Eq, a, b) => (own(a) && value(b)) || (value(a) && own(b)),
        Expr::In(a, b) => own(a) && list(b),
        Expr::HasLabels { of, .. } => is_var(of),
        _ => false,
    };
    let wheres = clause.where_.iter().chain(path.where_.iter());
    wheres.flat_map(Expr::conjuncts).filter(|c| finds(c)).cloned().collect()
}

/// A node pattern of a walk, and whether its map reads a name.
struct Pat {
    pat: NodePattern,
    reads: bool,
}

impl Pat {
    fn of(pat: &NodePattern) -> Pat {
        let reads = match &pat.props {
            Some(Expr::Map(entries)) => !entries.iter().all(|(_, e)| names_nothing(e)),
            Some(_) => true,
            None => false,
        };
        Pat { pat: pat.clone(), reads }
    }

    fn asks(&self) -> bool {
        !self.pat.labels.is_empty() || self.pat.props.is_some()
    }
}

/// One relationship of a leg and the node after it.
struct LegHop {
    rel: RelPattern,
    node: Pat,
    dir: Dir,
    /// Its types as the graph holds them; `None` for any.
    tokens: Option<Vec<u32>>,
    /// `node` as the range of a step is noted by it: of its map the entries that read no
    /// name. Fewer hold more.
    noted: NodePattern,
}

/// What a leg binds outside itself.
#[derive(Clone, Copy, PartialEq)]
enum Binds {
    /// The one relationship.
    One,
    /// The relationships it is long.
    Length,
    /// A list for each of its names, one entry a repetition.
    Lists,
}

/// A step of a path as it is walked: `hops`, repeated `min` to `max` times.
struct Leg<'c> {
    /// The first node of a repetition.
    first: Option<Pat>,
    hops: Vec<LegHop>,
    min: u64,
    max: Option<u64>,
    where_: Option<&'c Expr>,
    /// The node after it; `None` for one relationship, whose node is its hop's.
    end: Option<Pat>,
    binds: Binds,
    /// A name stands twice in a repetition, and is the same node both times.
    joins: bool,
}

fn legs<'c>(graph: &Graph, path: &'c PathMatch) -> Vec<Leg<'c>> {
    let nothing = NodePattern { var: None, labels: Vec::new(), props: None };
    let hop = |rel: &RelPattern, node: &NodePattern| {
        let mut noted = node.clone();
        if let Some(Expr::Map(entries)) = &mut noted.props {
            entries.retain(|(_, e)| names_nothing(e));
        }
        LegHop {
            rel: RelPattern { length: None, ..rel.clone() },
            node: Pat::of(node),
            dir: match rel.dir {
                RelDir::Out => Dir::Out,
                RelDir::In => Dir::In,
                RelDir::Undirected => Dir::Both,
            },
            tokens: graph.type_tokens_peek(&rel.types),
            noted,
        }
    };
    let leg = |(step, end): &'c (PathStep, NodePattern)| match step {
        PathStep::Hop(r) => match r.length {
            None => Leg {
                first: None,
                hops: vec![hop(r, end)],
                min: 1,
                max: Some(1),
                where_: None,
                end: None,
                binds: Binds::One,
                joins: false,
            },
            Some(l) => Leg {
                first: None,
                hops: vec![hop(r, &nothing)],
                min: l.min.unwrap_or(1),
                max: l.max,
                where_: None,
                end: Some(Pat::of(end)),
                binds: Binds::Length,
                joins: false,
            },
        },
        PathStep::Group(g) => {
            let names: Vec<&String> = g.names().collect();
            let once: BTreeSet<&String> = names.iter().copied().collect();
            Leg {
                first: Some(Pat::of(&g.start)),
                hops: g.hops.iter().map(|(r, n)| hop(r, n)).collect(),
                min: g.min,
                max: g.max,
                where_: g.where_.as_ref(),
                end: Some(Pat::of(end)),
                binds: Binds::Lists,
                joins: once.len() < names.len(),
            }
        }
    };
    path.steps.iter().map(leg).collect()
}

/// The place a relationship takes in a path: a hop of a repetition of a leg.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Place {
    leg: usize,
    repetition: u64,
    hop: usize,
}

/// A node a path has come to, the relationship it came over and the link before it. The
/// first link of a walk is its first node, and has neither.
struct Link {
    before: usize,
    place: Option<Place>,
    rel: u64,
    node: u64,
    /// Each as it was read, once something was asked of it.
    rel_read: Option<Value>,
    node_read: Option<Value>,
    /// What the two hold, as the walk's meter counts it.
    read_bytes: u64,
}

impl Link {
    /// What one is charged as it is made: itself, and its number in the lists of the links
    /// made and of those to go on from.
    const BYTES: u64 = (std::mem::size_of::<Link>() + 4 * std::mem::size_of::<usize>()) as u64;

    fn new(before: usize, place: Option<Place>, rel: u64, node: u64) -> Link {
        Link { before, place, rel, node, rel_read: None, node_read: None, read_bytes: 0 }
    }
}

/// THE WALK of one path from one row. Its paths are links in one list, each naming the
/// one before it, so a path is as deep as its links and nothing here calls itself: a long
/// path costs a longer list and no stack.
///
/// WHAT IS ASKED, AND WHEN. Of a relationship, that no path of the row has it, and of its
/// other node, that the path has not passed it, as the path's mode says. Then
/// whether the session may see it and the node it leads to. Then its map, the node's
/// labels and map, and where the node ends a repetition, that repetition's condition. So
/// nothing the statement wrote is asked of what the session may
/// not see, and nothing of a path past the first thing that turns it down.
struct Walk<'w> {
    graph: &'w Graph,
    params: &'w BTreeMap<String, Value>,
    path: &'w PathMatch,
    legs: &'w [Leg<'w>],
    seen: Option<&'w PathSight>,
    /// The row it is walked from, the paths before it among its names.
    base: &'w Row,
    /// The relationships of those paths.
    used: &'w [u64],
    links: Vec<Link>,
    held: crate::stmt_memory::Charge,
    /// What was read for the links there are, each value from when it is read.
    reads: Meter,
    /// What the row that is made of a path has copied of those.
    making: Making,
}

impl Walk<'_> {
    fn node(&mut self, at: usize) -> Result<&Value, RunError> {
        if self.links[at].node_read.is_none() {
            let read = read_node(self.graph, self.links[at].node)?;
            self.count_read(at, &read)?;
            self.links[at].node_read = Some(read);
        }
        Ok(self.links[at].node_read.as_ref().unwrap_or(&Value::Null))
    }

    /// The relationship of link `at`. `None` where another's commit took it since its
    /// node's were listed: a path over it is no path, as a MATCH of a length drops one
    /// whose record is gone. A transaction reads as of one moment and meets none.
    fn rel(&mut self, at: usize) -> Result<Option<&Value>, RunError> {
        if self.links[at].rel_read.is_none() {
            let Some(read) = read_relationship(self.graph, self.links[at].rel)? else {
                return Ok(None);
            };
            let read = read.to_value();
            self.count_read(at, &read)?;
            self.links[at].rel_read = Some(read);
        }
        Ok(self.links[at].rel_read.as_ref())
    }

    /// Whether the session may see `value`, by `sight`'s condition on it.
    fn may_see(&self, sight: Option<&(String, Expr)>, value: &Value) -> Result<bool, RunError> {
        let Some((name, asks)) = sight else {
            return Ok(true);
        };
        let mut row = Row::new();
        row.insert(name.clone(), value.clone());
        where_keeps(self.graph, asks, &row, self.params)
    }

    fn node_may_be_seen(&mut self, at: usize) -> Result<bool, RunError> {
        let Some(sight) = self.seen.and_then(|s| s.node.as_ref()) else {
            return Ok(true);
        };
        let node = self.node(at)?.clone();
        self.may_see(Some(sight), &node)
    }

    /// Whether the node of link `at` is one of `pat`, its map read on `row`.
    fn fits(&mut self, at: usize, pat: &NodePattern, row: &Row) -> Result<bool, RunError> {
        let (graph, params) = (self.graph, self.params);
        node_satisfies(graph, self.node(at)?, pat, row, params)
    }

    /// The links of the path that ends at `at`, from its first node.
    fn chain(&self, at: usize) -> Vec<usize> {
        let mut out = vec![at];
        let mut here = at;
        while self.links[here].place.is_some() {
            here = self.links[here].before;
            out.push(here);
        }
        out.reverse();
        out
    }

    /// The names of the repetition that link `at` is in, as far as it has come, over the
    /// row. `None` where a name in it stands for two nodes, or for one that is gone.
    fn repetition(&mut self, at: usize) -> Result<Option<Row>, RunError> {
        let mut row = self.base.clone();
        let Some(place) = self.links[at].place else {
            return Ok(Some(row));
        };
        let mut hops = vec![at];
        let mut here = at;
        for _ in 0..place.hop {
            here = self.links[here].before;
            hops.push(here);
        }
        hops.reverse();
        let first = self.links[here].before;
        let leg = &self.legs[place.leg];
        let mut named: Vec<(String, usize, bool)> = Vec::new();
        named.extend(leg.first.iter().filter_map(|p| p.pat.var.clone()).map(|v| (v, first, true)));
        for (h, i) in leg.hops.iter().zip(&hops) {
            named.extend(h.rel.var.clone().map(|v| (v, *i, false)));
            named.extend(h.node.pat.var.clone().map(|v| (v, *i, true)));
        }
        let mut own: BTreeSet<String> = BTreeSet::new();
        for (v, i, is_node) in named {
            let value = if is_node { Some(self.node(i)?.clone()) } else { self.rel(i)?.cloned() };
            let Some(value) = value else {
                return Ok(None);
            };
            if !own.insert(v.clone()) && row.get(&v).is_some_and(|have| !same_entity(have, &value)) {
                return Ok(None);
            }
            row.insert(v, value);
        }
        Ok(Some(row))
    }

    /// Where a path that stands at link `at` may go on, and whether it may end there.
    fn moves(&mut self, at: usize) -> Result<(Vec<Place>, bool), RunError> {
        let (legs, base) = (self.legs, self.base);
        let (mut leg, mut done) = match self.links[at].place {
            None => (0, 0),
            Some(p) if p.hop + 1 < legs[p.leg].hops.len() => {
                return Ok((vec![Place { hop: p.hop + 1, ..p }], false));
            }
            Some(p) => (p.leg, p.repetition + 1),
        };
        let mut out = Vec::new();
        loop {
            if leg == legs.len() {
                return Ok((out, true));
            }
            let (min, max) = (legs[leg].min, legs[leg].max);
            if max.is_none_or(|m| done < m) {
                let begins = match legs[leg].first.as_ref().filter(|p| p.asks()) {
                    Some(p) => self.fits(at, &p.pat, base)?,
                    None => true,
                };
                if begins {
                    out.push(Place { leg, repetition: done, hop: 0 });
                }
            }
            if done < min {
                return Ok((out, false));
            }
            if let Some(p) = legs[leg].end.as_ref().filter(|p| p.asks()) {
                // A map that asks for a name reads the path's so far, this leg's names among them.
                let fits = if p.reads {
                    match self.bound(at, leg + 1)? {
                        Some((names, _)) => self.fits(at, &p.pat, &names)?,
                        None => false,
                    }
                } else {
                    self.fits(at, &p.pat, base)?
                };
                if !fits {
                    return Ok((out, false));
                }
            }
            leg += 1;
            done = 0;
        }
    }

    /// The links one relationship on from `at` that may stand at `to`.
    fn steps(&mut self, at: usize, to: Place) -> Result<Vec<usize>, RunError> {
        let from = self.links[at].node;
        let hop = &self.legs[to.leg].hops[to.hop];
        note_step(self.graph, from, &hop.rel, &hop.noted, self.base, self.params)?;
        if matches!(&hop.tokens, Some(t) if t.is_empty()) {
            return Ok(Vec::new());
        }
        let offered = Offered::of(self.graph, from, hop.dir, &hop.tokens)?;
        let before = self.looked_back_at(at);
        let mut taken: Vec<u64> = before.iter().skip(1).map(|i| self.links[*i].rel).collect();
        taken.extend_from_slice(self.used);
        taken.sort_unstable();
        let passed = self.not_again(&before);
        let mut out = Vec::new();
        for e in &offered.all {
            crate::cancel::check()?;
            if taken.binary_search(&e.rel).is_ok() {
                continue;
            }
            if passed.binary_search(&e.peer).is_ok() {
                continue;
            }
            self.links.push(Link::new(at, Some(to), e.rel, e.peer));
            let made = self.links.len() - 1;
            if self.stands(made, to)? {
                held_check(self.graph, &mut self.held, self.links.len(), || Link::BYTES)?;
                out.push(made);
            } else {
                self.keep_links(made);
            }
        }
        Ok(out)
    }

    /// Whether link `made` may stand at `to`: the order of [`Walk`].
    fn stands(&mut self, made: usize, to: Place) -> Result<bool, RunError> {
        let (graph, params, base) = (self.graph, self.params, self.base);
        let leg = &self.legs[to.leg];
        let hop = &leg.hops[to.hop];
        // One bound before is that one alone. A repeated part's names are bound nowhere else.
        let elsewhere = |v: &Option<String>, id: u64| match v.as_ref().and_then(|v| base.get(v)) {
            Some(Value::Node { id: have, .. } | Value::Rel { id: have, .. }) => *have != id,
            Some(_) => true,
            None => false,
        };
        let (rel, node) = (self.links[made].rel, self.links[made].node);
        if leg.binds == Binds::One && (elsewhere(&hop.rel.var, rel) || elsewhere(&hop.node.pat.var, node)) {
            return Ok(false);
        }
        let sight = self.seen.and_then(|s| s.rel.as_ref());
        let mut read = None;
        if sight.is_some() || hop.rel.props.is_some() {
            // One another's commit took since its node's were listed is no step.
            let Some(rel) = read_relationship(graph, rel)? else {
                return Ok(false);
            };
            let value = rel.to_value();
            if !self.may_see(sight, &value)? {
                return Ok(false);
            }
            self.count_read(made, &value)?;
            self.links[made].rel_read = Some(value);
            read = Some(rel);
        }
        if !self.node_may_be_seen(made)? {
            return Ok(false);
        }
        if let (Some(rel), true) = (&read, hop.rel.props.is_some()) {
            let Some(names) = self.names_before(made, to)? else {
                return Ok(false);
            };
            if !rel_satisfies(graph, rel, &hop.rel.props, &names, params)? {
                return Ok(false);
            }
        }
        if hop.node.asks() {
            let fits = if hop.node.reads {
                match self.names_before(made, to)? {
                    Some(names) => self.fits(made, &hop.node.pat, &names)?,
                    None => false,
                }
            } else {
                self.fits(made, &hop.node.pat, base)?
            };
            if !fits {
                return Ok(false);
            }
        }
        let where_ = leg.where_.filter(|_| to.hop + 1 == leg.hops.len());
        if where_.is_none() && !leg.joins {
            return Ok(true);
        }
        let Some(names) = self.repetition(made)? else {
            return Ok(false);
        };
        where_.map_or(Ok(true), |w| where_keeps(graph, w, &names, params))
    }

    /// What a map at link `made` may read: in a repeated part its own names before that
    /// link, in the path the path's. `None` where a name among them stands for two.
    fn names_before(&mut self, made: usize, to: Place) -> Result<Option<Row>, RunError> {
        let before = self.links[made].before;
        let leg = &self.legs[to.leg];
        if leg.binds != Binds::Lists {
            return Ok(self.bound(before, to.leg)?.map(|(row, _)| row));
        }
        if to.hop > 0 {
            return self.repetition(before);
        }
        let mut row = self.base.clone();
        if let Some(v) = leg.first.as_ref().and_then(|p| p.pat.var.clone()) {
            row.insert(v, self.node(before)?.clone());
        }
        Ok(Some(row))
    }

    /// The row with what the path that ends at link `at` binds in its first `legs` legs,
    /// and its relationships. `None` where a name bound already is another node, another
    /// relationship or another list, or where a relationship it names is gone.
    fn bound(&mut self, at: usize, legs: usize) -> Result<Option<(Row, Vec<u64>)>, RunError> {
        let chain = self.chain(at);
        self.making.again()?;
        let mut row = self.base.clone();
        let mut names: Vec<(String, Value)> = Vec::new();
        if let Some(v) = self.path.start.var.clone() {
            names.push((v, self.node(chain[0])?.clone()));
        }
        // Where the leg before ended.
        let mut ended = chain[0];
        let mut rest = &chain[1..];
        for l in 0..legs {
            let of_it = rest.iter().take_while(|i| self.links[**i].place.is_some_and(|p| p.leg == l)).count();
            let (own, others) = rest.split_at(of_it);
            rest = others;
            let binds = self.legs[l].binds;
            let end = match binds {
                Binds::One => self.legs[l].hops[0].node.pat.var.clone(),
                _ => self.legs[l].end.as_ref().and_then(|p| p.pat.var.clone()),
            };
            match binds {
                Binds::One | Binds::Length => {
                    if let Some(v) = self.legs[l].hops[0].rel.var.clone() {
                        let mut rels = Vec::with_capacity(own.len());
                        for i in own {
                            let Some(rel) = self.rel(*i)? else {
                                return Ok(None);
                            };
                            rels.push(rel.clone());
                            self.count_copies(&[*i], 1)?;
                        }
                        let one = binds == Binds::One;
                        let value = if one { rels.pop().unwrap_or(Value::Null) } else { Value::List(rels.into()) };
                        names.push((v, value));
                    }
                }
                Binds::Lists => match self.lists(l, own, ended)? {
                    Some(lists) => names.extend(lists),
                    None => return Ok(None),
                },
            }
            ended = own.last().copied().unwrap_or(ended);
            if let Some(v) = end {
                names.push((v, self.node(ended)?.clone()));
            }
        }
        for (v, value) in names {
            match row.get(&v) {
                Some(have) if !same_entity(have, &value) => return Ok(None),
                Some(_) => {}
                None => {
                    row.insert(v, value);
                }
            }
        }
        let rels = chain[1..].iter().map(|i| self.links[*i].rel).collect();
        Ok(Some((row, rels)))
    }

    /// The names of the repeated part `l` as lists over the links `own`, which begin at
    /// link `from`. `None` where a relationship it names is gone.
    fn lists(&mut self, l: usize, own: &[usize], from: usize) -> Result<Option<Vec<(String, Value)>>, RunError> {
        let first = self.legs[l].first.as_ref().and_then(|p| p.pat.var.clone());
        let hops: Vec<(Option<String>, Option<String>)> =
            self.legs[l].hops.iter().map(|h| (h.rel.var.clone(), h.node.pat.var.clone())).collect();
        let mut out: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for v in first.iter().chain(hops.iter().flat_map(|(r, n)| r.iter().chain(n))) {
            out.insert(v.clone(), Vec::new());
        }
        let mut begins = from;
        let named: usize = hops.iter().map(|(r, node)| usize::from(r.is_some()) + usize::from(node.is_some())).sum();
        for (n, repetition) in own.chunks(hops.len()).enumerate() {
            // A name that stands twice in a repetition is one entry of its list.
            let mut add = |v: &String, value: Value| {
                if let Some(list) = out.get_mut(v).filter(|list| list.len() == n) {
                    list.push(value);
                }
            };
            if let Some(v) = &first {
                add(v, self.node(begins)?.clone());
            }
            for ((r, node), i) in hops.iter().zip(repetition) {
                if let Some(v) = r {
                    let Some(rel) = self.rel(*i)? else {
                        return Ok(None);
                    };
                    add(v, rel.clone());
                }
                if let Some(v) = node {
                    add(v, self.node(*i)?.clone());
                }
            }
            if first.is_some() {
                self.count_copies(&[begins], 1)?;
            }
            if named > 0 {
                self.count_copies(repetition, named)?;
            }
            begins = repetition.last().copied().unwrap_or(begins);
        }
        Ok(Some(out.into_iter().map(|(v, list)| (v, Value::List(list.into()))).collect()))
    }

    /// The path that ends at link `at` as its row, where it may: its names agree with those
    /// bound before, and its own condition holds. `turns`: it was walked from its last node.
    fn whole(&mut self, at: usize, turns: bool) -> Result<Option<(Row, Vec<u64>)>, RunError> {
        let Some((mut row, rels)) = self.bound(at, self.legs.len())? else {
            return Ok(None);
        };
        if turns {
            let lists: Vec<String> = self
                .path
                .steps
                .iter()
                .flat_map(|(step, _)| match step {
                    PathStep::Hop(r) if r.length.is_some() => r.var.iter().cloned().collect::<Vec<_>>(),
                    PathStep::Hop(_) => Vec::new(),
                    PathStep::Group(g) => g.names().cloned().collect(),
                })
                .filter(|v| !self.base.contains_key(v))
                .collect();
            for v in lists {
                if let Some(Value::List(list)) = row.get(&v) {
                    let back: Vec<Value> = list.iter().rev().cloned().collect();
                    row.insert(v, Value::List(back.into()));
                }
            }
        }
        if let Some(v) = &self.path.var {
            let mut trail: Vec<Value> = Vec::with_capacity(2 * rels.len() + 1);
            for i in self.chain(at) {
                if self.links[i].place.is_some() {
                    let Some(rel) = self.rel(i)? else {
                        return Ok(None);
                    };
                    trail.push(rel.clone());
                }
                trail.push(self.node(i)?.clone());
                self.count_copies(&[i], 2)?;
            }
            if turns {
                trail.reverse();
            }
            row.insert(v.clone(), Value::Path(trail.into()));
        }
        if let Some(w) = &self.path.where_ {
            if !where_keeps(self.graph, w, &row, self.params)? {
                return Ok(None);
            }
        }
        // What takes the row counts what it holds.
        self.making.again()?;
        Ok(Some((row, rels)))
    }

    /// EVERY PATH, one after another: the links past the one taken up are those of paths
    /// already told, and are let go. What is charged goes down with them: a charge counts
    /// the links there are ([`crate::stmt_memory::Charge::rows`]), and so does the row
    /// budget.
    fn every(&mut self, turns: bool, keep: Keep<'_>) -> Result<(), RunError> {
        let last = self.last_node();
        let mut open = vec![0usize];
        while let Some(at) = open.pop() {
            crate::cancel::check()?;
            self.keep_links(at + 1);
            let (places, ends) = self.moves(at)?;
            if ends && last.is_none_or(|l| l == self.links[at].node) {
                if let Some((row, rels)) = self.whole(at, turns)? {
                    keep(row, rels)?;
                }
            }
            for to in places {
                open.extend(self.steps(at, to)?);
            }
        }
        Ok(())
    }

    /// THE SHORTEST BETWEEN EACH FIRST AND LAST NODE, all of one length before any longer:
    /// `takes` of them for each last node. Among those of one length the first met, the
    /// relationships of a node in the order of their ids, so an answer repeats itself.
    ///
    /// It ends where nothing is left to walk, or where the one last node there can be has
    /// what it takes.
    ///
    /// NO LONGER WAY TO A NODE where one is enough ([`Walk::one_way_to_a_node_is_enough`]).
    /// Not back to the first node over relationships that may be walked both ways: the
    /// shortest way back is none of the shortest ways out with a step to it, which may be
    /// the relationship just walked. So the first node is looked for apart, where a path
    /// may end at it at all, by the shortest way on from each of its relationships
    /// ([`Ways::Back`]).
    fn shortest(&mut self, takes: Takes, turns: bool, keep: Keep<'_>) -> Result<(), RunError> {
        let start = self.links[0].node;
        let last = self.last_node();
        if !self.one_way_to_a_node_is_enough(takes) {
            return self.by_length(takes, turns, last, Ways::All, keep);
        }
        let [leg] = self.legs else {
            return self.by_length(takes, turns, last, Ways::All, keep);
        };
        let back_by_itself = leg.min == 0 || leg.hops.iter().all(|h| h.dir != Dir::Both);
        if back_by_itself || self.comes_back_by_itself() {
            return self.by_length(takes, turns, last, Ways::First, keep);
        }
        if last != Some(start) {
            self.by_length(takes, turns, last, Ways::FirstAndNotBack, &mut *keep)?;
        }
        let may_end_there = match &leg.end {
            Some(end) if end.asks() => self.fits(0, &end.pat, self.base)?,
            _ => true,
        };
        if may_end_there && last.is_none_or(|l| l == start) {
            self.keep_links(1);
            self.by_length(takes, turns, Some(start), Ways::Back, keep)?;
        }
        Ok(())
    }

    /// [`Walk::shortest`]'s search. `last`: the one node a path may end at, where there is
    /// one.
    fn by_length(
        &mut self,
        takes: Takes,
        turns: bool,
        last: Option<u64>,
        ways: Ways,
        keep: Keep<'_>,
    ) -> Result<(), RunError> {
        let start = self.links[0].node;
        // By last node, how many paths or lengths were taken.
        let mut taken: BTreeMap<u64, u64> = BTreeMap::new();
        // By node, the length it was first come to at; on the way back, for each
        // relationship the ways began with.
        let mut met: BTreeMap<(u64, u64), u64> = BTreeMap::new();
        let mut level: Vec<(usize, u64)> = vec![(0, 0)];
        let mut length = 0u64;
        // What all of these hold, those of a length with them.
        let mut tables = Meter::new();
        while !level.is_empty() {
            let mut on: Vec<(usize, u64, Place)> = Vec::new();
            let mut reached: BTreeSet<u64> = BTreeSet::new();
            let standing = in_list(&level) + in_tree::<((u64, u64), u64)>(met.len());
            for (at, began) in level {
                crate::cancel::check()?;
                let node = self.links[at].node;
                let (places, ends) = self.moves(at)?;
                let wanted = last.is_none_or(|l| l == node) && taken.get(&node).is_none_or(|n| *n < takes.count());
                if ends && wanted {
                    if let Some((row, rels)) = self.whole(at, turns)? {
                        keep(row, rels)?;
                        match takes {
                            Takes::Paths(_) => *taken.entry(node).or_default() += 1,
                            Takes::Lengths(_) => {
                                reached.insert(node);
                            }
                        }
                    }
                }
                // Back at its first node, a path that need not pass a node twice ends.
                if ways == Ways::All || length == 0 || node != start {
                    on.extend(places.into_iter().map(|to| (at, began, to)));
                }
                let ended = in_tree::<(u64, u64)>(taken.len()) + in_tree::<u64>(reached.len());
                tables.to(standing + in_list(&on) + ended)?;
            }
            for node in reached {
                *taken.entry(node).or_default() += 1;
            }
            if last.is_some_and(|l| taken.get(&l).is_some_and(|n| *n >= takes.count())) {
                return Ok(());
            }
            length += 1;
            level = Vec::new();
            let standing = in_list(&on) + in_tree::<(u64, u64)>(taken.len());
            for (at, began, to) in on {
                for made in self.steps(at, to)? {
                    let node = self.links[made].node;
                    let began = if ways == Ways::Back && length == 1 { self.links[made].rel } else { began };
                    if ways == Ways::FirstAndNotBack && node == start {
                        continue;
                    }
                    if ways != Ways::All && node != start {
                        // Another way as long is another shortest path to all behind it.
                        match met.get(&(began, node)) {
                            Some(first) if *first < length || matches!(takes, Takes::Paths(_)) => continue,
                            Some(_) => {}
                            None => {
                                met.insert((began, node), length);
                            }
                        }
                    }
                    level.push((made, began));
                    tables.to(standing + in_list(&level) + in_tree::<((u64, u64), u64)>(met.len()))?;
                }
            }
        }
        Ok(())
    }

    /// The one node a path can end at, where a name bound before says it.
    fn last_node(&self) -> Option<u64> {
        let end = self.path.steps.last().map(|(_, n)| n)?.var.as_ref()?;
        if self.path.start.var.as_ref() == Some(end) {
            return Some(self.links[0].node);
        }
        match self.base.get(end) {
            Some(Value::Node { id, .. }) => Some(*id),
            _ => None,
        }
    }

    /// WHETHER A NODE MET BEFORE NEED NOT BE COME TO AGAIN by a longer way: one step
    /// alone, a repeated relationship that may be walked once, and the shortest wanted and
    /// no more. What is asked is then asked of a relationship and its two nodes, whatever
    /// way led there, so whatever a longer way goes on to the shorter one does too, within
    /// any upper bound; and a shortest way passes no node twice, and so no relationship:
    /// it is one whatever the path's mode is.
    ///
    /// NOT WHERE ANYTHING ASKS BY THE WAY and not by the node: the path's own condition;
    /// the map of its last node where it reads a name, a list as long as the way among
    /// them; a list of relationships bound before; another path's relationships.
    fn one_way_to_a_node_is_enough(&self, takes: Takes) -> bool {
        let [leg] = self.legs else {
            return false;
        };
        let [hop] = leg.hops.as_slice() else {
            return false;
        };
        let bound_before = |v: &Option<String>| v.as_ref().is_some_and(|v| self.base.contains_key(v));
        let the_end_asks_by_the_way = leg.end.as_ref().is_some_and(|p| p.reads);
        takes.count() == 1
            && leg.min <= 1
            && self.path.where_.is_none()
            && !the_end_asks_by_the_way
            && !bound_before(&hop.rel.var)
            && self.used.is_empty()
    }
}

/// Which ways to a node a search by length goes.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Ways {
    All,
    /// The first met, and those as long where all of the shortest are wanted.
    First,
    /// [`Ways::First`], and none back to the first node.
    FirstAndNotBack,
    /// [`Ways::First`] of the ways that begin with the same relationship, each
    /// relationship of the first node for itself: the ways back to the first node over
    /// relationships that may be walked both ways.
    ///
    /// RIGHT WHERE [`Walk::one_way_to_a_node_is_enough`] IS, and there alone: one step, a
    /// repeated relationship that may be walked once, under any upper bound; one path or
    /// one length; no condition of the path's own, no name read by the last node's map, no
    /// list bound before, no path beside it. Then what is asked is asked of a relationship
    /// and its two nodes in the direction it is walked, and of no way.
    ///
    /// WHY. Take a shortest way back that begins with the relationship `e`. What follows
    /// `e` passes no node twice: the stretch between the two times could be left out, what
    /// is left would begin with `e` still, and every relationship of it would be asked what
    /// it was. It may not go over `e` again, which every way that began with it has taken,
    /// and it ends where it comes to the first node. So it is a shortest way from the far end of
    /// `e` to the first node without `e`, and of those ways the first to come to a node is
    /// enough, and all as long for all of the shortest. The first node is not walked on
    /// from. A node is met at most once for each relationship of the first node, and by two of
    /// them, where what is asked holds both ways, only if there is a way back, which ends the
    /// search.
    Back,
}

/// What takes a path found: its row and its relationships.
type Keep<'k> = &'k mut dyn FnMut(Row, Vec<u64>) -> Result<(), RunError>;

/// Whether two values are one node, one relationship, or lists of the same.
fn same_entity(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Node { id: a, .. }, Value::Node { id: b, .. }) | (Value::Rel { id: a, .. }, Value::Rel { id: b, .. }) => a == b,
        (Value::List(a), Value::List(b)) => a.len() == b.len() && a.iter().zip(b.iter()).all(|(a, b)| same_entity(a, b)),
        _ => false,
    }
}

/// `path` walked from the row `base`: from each node it may begin at that the session may
/// see. `used`: the relationships of the paths before it.
#[allow(clippy::too_many_arguments)]
fn walk_from(
    graph: &Graph,
    clause: &MatchPaths,
    path: &PathMatch,
    how: How,
    base: &Row,
    used: &[u64],
    params: &BTreeMap<String, Value>,
    keep: Keep<'_>,
) -> Result<(), RunError> {
    note_start(graph, path, how.under_a_condition, base, params)?;
    let legs = legs(graph, path);
    let ids = starts(graph, clause, path, how, base, params)?;
    let mut begun = Meter::new();
    begun.to(in_list(&ids))?;
    for id in ids {
        crate::cancel::check()?;
        let first = Link::new(0, None, 0, id);
        let mut walk = Walk {
            graph,
            params,
            path,
            legs: &legs,
            seen: clause.seen.as_ref(),
            base,
            used,
            links: vec![first],
            held: crate::stmt_memory::Charge::new(),
            reads: Meter::new(),
            making: Making::new(),
        };
        if !walk.node_may_be_seen(0)? {
            continue;
        }
        match how.takes {
            None => walk.every(how.turns, &mut *keep)?,
            Some(takes) => walk.shortest(takes, how.turns, &mut *keep)?,
        }
    }
    Ok(())
}

/// The nodes `path` may begin at from the row `base`, found as a MATCH's start is: by a
/// name bound before, an index, a label or every node. Each once.
fn starts(
    graph: &Graph,
    clause: &MatchPaths,
    path: &PathMatch,
    how: How,
    base: &Row,
    params: &BTreeMap<String, Value>,
) -> Result<Vec<u64>, RunError> {
    let mut start = start_of(path);
    let var = start.var.get_or_insert_with(|| "\u{0}first".to_string()).clone();
    let where_ = Expr::join(sought_by(clause, path, &var, params), Expr::And);
    // What the start is told apart by, and no more of it: it is read whole as it is walked.
    let mut demand: BTreeMap<String, VarDemand> = BTreeMap::new();
    demand.insert(var.clone(), VarDemand::Props(BTreeSet::new()));
    if let Some(w) = &where_ {
        collect_demand(w, &mut Vec::new(), &mut demand);
    }
    let alone = PathPattern { var: None, shortest: None, start, hops: Vec::new() };
    let site = if how.under_a_condition { StartWhere::UnderAWhere } else { StartWhere::NoWhere };
    let pattern = Pattern { paths: vec![alone] };
    let rows = match_pattern_rows(graph, &pattern, where_.as_ref(), vec![base.clone()], params, Some(&demand), site)?;
    let mut ids: Vec<u64> = rows
        .iter()
        .filter_map(|r| match r.get(&var) {
            Some(Value::Node { id, .. }) => Some(*id),
            _ => None,
        })
        .collect();
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// Where each path of the clause begins, for its plan: the first node, what the
/// conditions find it by, and whether the path is walked from its last one. `bound`: the
/// names bound before it.
pub(crate) fn begins_at(
    clause: &MatchPaths,
    bound: &BTreeSet<String>,
    params: &BTreeMap<String, Value>,
) -> Vec<(PathPattern, Option<Expr>, bool)> {
    let mut row = Row::new();
    for v in bound {
        row.insert(v.clone(), Value::Null);
    }
    let (walked, turns) = begun_where_known(clause, &row, params);
    let begins = |(path, turns): (&PathMatch, bool)| {
        let start = start_of(path);
        let var = start.var.clone();
        let by = var.map(|v| sought_by(clause, path, &v, params)).unwrap_or_default();
        (PathPattern { var: None, shortest: None, start, hops: Vec::new() }, Expr::join(by, Expr::And), turns)
    };
    walked.paths.iter().zip(turns).map(begins).collect()
}

#[cfg(test)]
#[path = "match_paths_clause_tests.rs"]
mod clause_tests;

#[cfg(test)]
#[path = "match_paths_walk_tests.rs"]
mod walk_tests;

#[cfg(test)]
mod tests {
    use engram_cypher::stmt::PathSelector;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    use super::*;

    fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
        let stmt = engram_cypher::parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
    }

    /// Three `Item`s in a row by `NEXT`, `k` from 0, the first `a`'s; and a `Box`.
    fn graph() -> Graph {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        run(
            &g,
            "CREATE (:Item {k: 0, owner: 'a'})-[:NEXT]->(:Item {k: 1, owner: 'b'})-[:NEXT]->(:Item {k: 2, owner: 'b'}), \
             (:Box {k: 0})",
        );
        g.set_precision_locking(true);
        g
    }

    /// The ids of [`graph`]'s, asked for before the transaction, which a statement of
    /// its own would tell more than the read held here does.
    struct Ids {
        middle: u64,
        last: u64,
        /// The relationship from the first `Item`.
        first_next: u64,
    }

    fn ids(g: &Graph) -> Ids {
        let one = |src: &str| match run(g, src)[0][0] {
            Value::Int(i) => u64::try_from(i).expect("an id"),
            ref other => panic!("{other:?}"),
        };
        Ids {
            middle: one("MATCH (n:Item {k: 1}) RETURN id(n) AS i"),
            last: one("MATCH (n:Item {k: 2}) RETURN id(n) AS i"),
            first_next: one("MATCH (:Item {k: 0})-[r:NEXT]->() RETURN id(r) AS i"),
        }
    }

    type Reads<'r> = &'r dyn Fn(&Graph, &Ids);

    /// Whether a transaction that read by `reads` and then wrote is refused where
    /// `beside` was committed between its reads and its commit.
    fn refused(reads: Reads, beside: &str) -> bool {
        let g = graph();
        let ids = ids(&g);
        let (txn, ()) = g.with_txn(g.open_txn(), || {
            reads(&g, &ids);
            run(&g, "CREATE (:Kept)");
        });
        run(&g, beside);
        match g.commit_owned(txn) {
            Ok(()) => false,
            Err(GraphError::TxnConflict) => true,
            Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
        }
    }

    fn verdicts(what: &str, reads: Reads, cases: &[(&str, bool)]) {
        for (beside, refuses) in cases {
            assert_eq!(refused(reads, beside), *refuses, "{what}: refused beside `{beside}`");
        }
    }

    fn node(var: Option<&str>, labels: &[&str], props: &[(&str, Expr)]) -> NodePattern {
        NodePattern {
            var: var.map(str::to_string),
            labels: labels.iter().map(|l| (*l).to_string()).collect(),
            props: (!props.is_empty()).then(|| Expr::Map(props.iter().map(|(k, e)| ((*k).to_string(), e.clone())).collect())),
        }
    }

    fn next() -> RelPattern {
        RelPattern { var: None, types: vec!["NEXT".to_string()], dir: RelDir::Out, props: None, length: None, each: None }
    }

    /// `start ((first)-[:NEXT]->()){min,} ()`, under a selector.
    fn repeated(start: NodePattern, first: NodePattern, min: u64) -> PathMatch {
        let group = PathGroup { start: first, hops: vec![(next(), node(None, &[], &[]))], min, max: None, where_: None };
        PathMatch {
            var: None,
            selector: Some(PathSelector::Paths(Expr::Int(1))),
            mode: Default::default(),
            start,
            steps: vec![(PathStep::Group(Box::new(group)), node(None, &[], &[]))],
            where_: None,
        }
    }

    fn is(var: &str, prop: &str, v: &str) -> Expr {
        let prop = Expr::Prop(Box::new(Expr::Var(var.to_string())), prop.to_string());
        Expr::Bin(engram_cypher::BinOp::Eq, Box::new(prop), Box::new(Expr::Str(v.to_string())))
    }

    fn noted(path: &PathMatch, under_a_condition: bool, cases: &[(&str, bool)], what: &str) {
        let reads = |g: &Graph, _: &Ids| {
            note_start(g, path, under_a_condition, &Row::new(), &BTreeMap::new()).expect("noted");
        };
        verdicts(what, &reads, cases);
    }

    /// THE START, by its label and map: of the path's own first node, and of a repeated
    /// part's where the part can't be left out.
    #[test]
    fn a_node_made_that_a_path_would_begin_at_refuses_the_commit() {
        let none = || node(None, &[], &[]);
        let nine = || node(None, &["Item"], &[("k", Expr::Int(9))]);
        let made = "CREATE (:Item {k: 9})";
        let cases = [(made, true), ("CREATE (:Item {k: 8})", false), ("CREATE (:Box {k: 9})", false)];
        noted(&repeated(nine(), none(), 1), false, &cases, "the path's own");
        noted(&repeated(none(), nine(), 1), false, &cases, "the repeated part's");
        let half = repeated(node(None, &["Item"], &[]), node(None, &[], &[("k", Expr::Int(9))]), 1);
        noted(&half, false, &cases, "both together");
        // Left out, the part says nothing of the start, and any node is a path.
        let left_out = [(made, true), ("CREATE (:Box {k: 9})", true)];
        noted(&repeated(none(), nine(), 0), false, &left_out, "a part that may be left out");
        // Under a condition the map alone holds nothing.
        noted(&repeated(nine(), none(), 1), true, &[(made, false)], "under a condition");
    }

    /// A START THAT SAYS NOTHING is held by the relationships a path could begin with.
    #[test]
    fn a_relationship_a_path_would_begin_with_refuses_the_commit() {
        noted(
            &repeated(node(None, &[], &[]), node(None, &[], &[]), 1),
            false,
            &[
                ("CREATE (:Item {k: 9})-[:NEXT]->(:Item {k: 10})", true),
                ("MATCH (b:Box) CREATE (:Item {k: 9})-[:NEXT]->(b)", true),
                ("CREATE (:Item {k: 9})-[:OTHER]->(:Item {k: 10})", false),
                ("CREATE (:Item {k: 9})", false),
            ],
            "any start",
        );
    }

    /// THE START BY A CONDITION, the clause's or the path's own, with the rest of what
    /// it asks of the node.
    #[test]
    fn a_node_made_that_the_conditions_fix_refuses_the_commit() {
        let made = "CREATE (:Item {k: 9, owner: 'c', kind: 'x'})";
        for own in [false, true] {
            let mut path = repeated(node(Some("a"), &["Item"], &[]), node(None, &[], &[]), 1);
            let all = Expr::And(Box::new(is("a", "owner", "c")), Box::new(is("a", "kind", "x")));
            let where_ = if own {
                path.where_ = Some(all);
                None
            } else {
                Some(all)
            };
            let clause = MatchPaths { optional: false, paths: vec![path], where_, seen: None };
            let by = |bound: bool| {
                let clause = clause.clone();
                move |g: &Graph, _: &Ids| hold_by_condition(g, &clause, &|_| bound, &[], &BTreeMap::new())
            };
            verdicts(
                if own { "the path's own" } else { "the clause's" },
                &by(false),
                &[
                    (made, true),
                    ("MATCH (n:Item {k: 2}) SET n.owner = 'c', n.kind = 'x'", true),
                    ("CREATE (:Item {k: 9, owner: 'c', kind: 'y'})", false),
                    ("CREATE (:Item {k: 9, owner: 'd', kind: 'x'})", false),
                    ("CREATE (:Box {k: 9, owner: 'c', kind: 'x'})", false),
                ],
            );
            // Bound before the clause: read there, and no scan here.
            verdicts("a start already bound", &by(true), &[(made, false)]);
        }
    }

    /// WHAT LEAVES A NODE THE WALK STOOD AT, where nothing did.
    #[test]
    fn a_relationship_made_where_the_walk_found_none_refuses_the_commit() {
        let to_a_box = "MATCH (n:Item {k: 2}), (b:Box) CREATE (n)-[:NEXT]->(b)";
        let to_an_item = "MATCH (n:Item {k: 2}) CREATE (n)-[:NEXT]->(:Item {k: 3})";
        let of_another_type = "MATCH (n:Item {k: 2}) CREATE (n)-[:OTHER]->(:Item {k: 3})";
        let elsewhere = "MATCH (n:Item {k: 0}) CREATE (n)-[:NEXT]->(:Item {k: 3})";
        let step = |rel: RelPattern| {
            move |g: &Graph, ids: &Ids| {
                let item = node(None, &["Item"], &[]);
                note_step(g, ids.last, &rel, &item, &Row::new(), &BTreeMap::new()).expect("noted");
            }
        };
        verdicts(
            "one hop to an Item",
            &step(next()),
            &[(to_an_item, true), (to_a_box, false), (of_another_type, false), (elsewhere, false)],
        );
        // Past any node on the way to an Item.
        let long = RelPattern { length: Some(VarLength { min: Some(1), max: None }), ..next() };
        verdicts(
            "a hop of a length",
            &step(long),
            &[(to_an_item, true), (to_a_box, true), (of_another_type, false), (elsewhere, false)],
        );
    }

    /// A NODE OR A RELATIONSHIP THAT WAS READ AND TURNED DOWN.
    #[test]
    fn a_change_of_what_was_turned_down_refuses_the_commit() {
        let a_node = |g: &Graph, ids: &Ids| {
            read_node(g, ids.middle).expect("read");
        };
        verdicts(
            "a node",
            &a_node,
            &[
                ("MATCH (n:Item {k: 1}) SET n.owner = 'a'", true),
                ("MATCH (n:Item {k: 1}) SET n:Box", true),
                ("MATCH (n:Item {k: 1}) DETACH DELETE n", true),
                ("MATCH (n:Box) SET n.owner = 'a'", false),
            ],
        );
        let a_relationship = |g: &Graph, ids: &Ids| {
            assert!(read_relationship(g, ids.first_next).expect("read").is_some());
        };
        verdicts(
            "a relationship",
            &a_relationship,
            &[("MATCH (:Item {k: 0})-[r]->() SET r.w = 1", true), ("MATCH (:Item {k: 1})-[r]->() SET r.w = 1", false)],
        );
    }

    /// THE STATEMENT'S OWN NOTE, made before any road is chosen: the start of a clause
    /// that asks nothing.
    #[test]
    fn a_statement_holds_the_start_of_its_repeated_paths_before_it_runs() {
        let started = |start: NodePattern, where_: Option<Expr>| {
            let clause = MatchPaths {
                optional: false,
                paths: vec![repeated(start, node(None, &[], &[]), 1)],
                where_,
                seen: None,
            };
            let q = Query::Single(SingleQuery { clauses: vec![Clause::MatchPaths(Box::new(clause))] });
            move |g: &Graph, _: &Ids| note_query_restrictions(g, &q, &BTreeMap::new())
        };
        let nine = || node(Some("a"), &["Item"], &[("k", Expr::Int(9))]);
        let made = "CREATE (:Item {k: 9})";
        verdicts("before it runs", &started(nine(), None), &[(made, true), ("CREATE (:Item {k: 8})", false)]);
        verdicts("one that asks", &started(nine(), Some(is("a", "owner", "a"))), &[(made, false)]);
    }
}
