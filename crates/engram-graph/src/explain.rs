//! `EXPLAIN` and `PROFILE` (ledger L-2195): a statement's plan, as Neo4j's
//! drivers read one, in engram's own words.
//!
//! engram decides per path as it runs (the seed rules, the pipeline's
//! ordering search and folds, the columnar walk, the recognisers), so the
//! plan is assembled from the statement as parsed and from the same deciding
//! functions run in a describing mode that returns the decision instead of
//! acting on it. Nothing here runs the statement, writes, takes a lock, or
//! builds an index: [`describe`] reads the catalogue's metadata and counts,
//! and nothing else.
//!
//! What the plan says is held to what the session may see (the security
//! session's review of L-2195, point 2): an index or constraint the session's
//! scope hides is never named, an anchor on a hidden label or a denied
//! property is described as if no index served it, and a count is given only
//! where the scope hides no label, since a count over a label includes the
//! nodes another label hides.
//!
//! A decision made per row or per statement at execution (the bound-end
//! reversal, the `EXISTS` memos, the seed's probe of competing keys) is named
//! as the rule it is, "decided at execution", never as made.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::stmt::{
    Clause, MatchPaths, NodePattern, OnError, PathGroup, PathMatch, PathPattern, PathSelector, PathStep, Pattern, Projection,
    Query, RelDir, RelPattern, RemoveItem, SchemaCmd, SearchKind, SetItem, Shortest, SingleQuery,
};
use engram_cypher::stmt::PathMode;
use engram_cypher::{Expr, Stmt, Value};

use crate::Graph;
use crate::interp::{Attempt, DeclaredSeek, RunError, SeedWon};

mod levels;
pub use levels::PLAN_LEVELS_MAX;

/// One operator of a plan: what Bolt carries as a `plan` (or `profile`)
/// map, `{operatorType, args, identifiers, children}`.
#[derive(Debug, Clone, PartialEq)]
pub struct PlanOperator {
    /// Neo4j's operator name where engram does what it names
    /// (`NodeIndexSeek`, `Expand(All)`, `EagerAggregation`), else engram's.
    pub operator: String,
    /// engram's words for what the operator does and why: `args.Details`.
    pub details: Option<String>,
    /// `args.EstimatedRows`, where engram has an estimate the session may
    /// see.
    pub estimated_rows: Option<f64>,
    /// The variables bound once it has run, sorted.
    pub identifiers: Vec<String>,
    /// Its inputs: one for most operators, two for `Apply`,
    /// `CartesianProduct`, `Union` and `Foreach`.
    pub children: Vec<PlanOperator>,
    /// What ran, under `PROFILE`.
    pub ran: Option<Ran>,
    /// How many operators deep it is, itself the first ([`PLAN_LEVELS_MAX`]).
    pub(crate) levels: u32,
}

/// What `PROFILE` read of an operator's run. engram fuses operators as it
/// runs, so time and rows are measured where a stage is: at the root, for
/// now; an operator nothing measured carries zeros, as Neo4j's drivers read
/// a missing figure.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Ran {
    /// The rows it produced.
    pub rows: u64,
    /// Its wall time, in nanoseconds.
    pub time_ns: u64,
    /// Store reads: gets, projected gets and the rows scans resolved.
    pub db_hits: u64,
    /// Block cache hits.
    pub page_cache_hits: u64,
    /// Block cache misses: blocks read from the disk.
    pub page_cache_misses: u64,
    /// The engine counters the run moved that name a decision (a seed, a
    /// recogniser, a memo, a fast path), as `(name, count)`: what engram
    /// did, said in its own words.
    pub decisions: Vec<(String, u64)>,
    /// At the root: the recogniser that claimed the query, by what it is, where
    /// one did (its `interp::CLAIMED_*` counter moved).
    pub claimed: Vec<String>,
    /// At an anchor: how often each kind of attempt answered, as
    /// `(operator, count)`. A seed runs once per row of a correlated
    /// pattern, so one anchor may win by a seek for most rows and by its
    /// label's scan for a few.
    pub won: Vec<(String, u64)>,
}

/// What a statement does, as Bolt's `type` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementKind {
    /// `"r"`: it reads.
    Read,
    /// `"w"`: it writes and reads nothing.
    Write,
    /// `"rw"`: it reads and writes.
    ReadWrite,
    /// `"s"`: a schema command.
    Schema,
}

impl StatementKind {
    /// Bolt's word for it.
    pub fn word(self) -> &'static str {
        match self {
            StatementKind::Read => "r",
            StatementKind::Write => "w",
            StatementKind::ReadWrite => "rw",
            StatementKind::Schema => "s",
        }
    }
}

/// A statement's plan.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// The columns the statement returns, as running it names them.
    pub columns: Vec<String>,
    /// What it does.
    pub kind: StatementKind,
    /// The root: `ProduceResults`.
    pub root: PlanOperator,
}

/// How `PROFILE` names each kind of start's wins, keyed by the kind whose
/// counter every seed site moves when an attempt of it answers
/// ([`SeedWon::counter`]): the name `PROFILE` reads is by construction the
/// one that fired, and the order is [`Attempt`]'s.
const WON: [(SeedWon, &str); 13] = [
    (SeedWon::Empty, "EmptyRow"),
    (SeedWon::NoMember, "EmptyRow (a label holds no node)"),
    (SeedWon::ById, "NodeByIdSeek"),
    (SeedWon::Marker, "NodeUniqueIndexSeek"),
    (SeedWon::Declared, "NodeIndexSeek"),
    (SeedWon::MostSelective, "NodeIndexSeek (the most selective)"),
    (SeedWon::Undeclared, "NodeIndexSeek (an undeclared key's index)"),
    (SeedWon::Trigram, "NodeIndexSeek (a trigram index)"),
    (SeedWon::ExistsEnd, "Argument (an existence probe's end)"),
    (SeedWon::FarEnd, "NodeByLabelScan (a hop's few far ends)"),
    (SeedWon::Rels, "RelationshipTypeScan"),
    (SeedWon::Label, "NodeByLabelScan"),
    (SeedWon::AllNodes, "AllNodesScan"),
];

/// `stmt`'s plan, run as the statement would be: under the session's access
/// scope and federation, which the caller installs. Nothing is run.
pub fn describe(graph: &Graph, stmt: &Stmt, params: &BTreeMap<String, Value>) -> Result<Plan, RunError> {
    match stmt {
        Stmt::Query(q) => {
            let walk = Walk {
                graph,
                params,
                foreign: std::cell::Cell::new(false),
                writes: q.may_write(),
            };
            let (body, columns) = walk.query(q, None, &BTreeSet::new())?;
            let kind = if !q.may_write() {
                StatementKind::Read
            } else if query_reads(q) {
                StatementKind::ReadWrite
            } else {
                StatementKind::Write
            };
            let body = if columns.is_empty() {
                op("EmptyResult", None, &BTreeSet::new(), vec![body])
            } else {
                body
            };
            let root = PlanOperator {
                operator: "ProduceResults".into(),
                details: (!columns.is_empty()).then(|| columns.join(", ")),
                estimated_rows: None,
                identifiers: columns.clone(),
                levels: body.levels + 1,
                children: vec![body],
                ran: None,
            };
            Ok(Plan { columns, kind, root })
        }
        Stmt::Schema(cmd) => {
            let leaf = op(schema_operator(cmd), None, &BTreeSet::new(), Vec::new());
            Ok(Plan {
                columns: Vec::new(),
                kind: StatementKind::Schema,
                root: PlanOperator {
                    operator: "ProduceResults".into(),
                    details: None,
                    estimated_rows: None,
                    identifiers: Vec::new(),
                    levels: leaf.levels + 1,
                    children: vec![leaf],
                    ran: None,
                },
            })
        }
        Stmt::Admin(_) => Err(RunError::Unsupported(
            "EXPLAIN and PROFILE describe a query or a schema command; an administrative statement is not planned"
                .into(),
        )),
    }
}

/// `plan` as `PROFILE` answers it: the root carries the rows the statement
/// returned, its engine wall time and the store and block cache counters its
/// run moved; the decisions it made are named at the root, and at the
/// anchor too where the plan has one.
///
/// `restricted`: the statement ran under an access scope that hides
/// something. Its store reads, block cache figures and decisions then go
/// unsaid: a scan's reads count the nodes the scope hides, and a seed's
/// counter tells that an index or constraint served a label the session may
/// not see. Its rows and time are what the client has already.
pub fn profile(
    mut plan: Plan,
    rows: u64,
    time_ns: u64,
    counters: &BTreeMap<String, u64>,
    restricted: bool,
) -> Plan {
    let empty = BTreeMap::new();
    let counters = if restricted { &empty } else { counters };
    let sum = |names: &[&str]| names.iter().filter_map(|n| counters.get(*n)).sum::<u64>();
    let decisions: Vec<(String, u64)> = counters
        .iter()
        .filter(|(name, _)| is_decision(name))
        .map(|(name, n)| (name.clone(), *n))
        .collect();
    let won: Vec<(String, u64)> = WON
        .iter()
        .filter_map(|(kind, said)| counters.get(kind.counter()).filter(|n| **n > 0).map(|n| (said.to_string(), *n)))
        .collect();
    // One anchor: the wins are its. Several: the root's decisions name them,
    // as which anchor won which is not counted apart.
    let mut anchors = Vec::new();
    collect_anchors(&mut plan.root, &mut anchors);
    if let [anchor] = anchors.as_mut_slice() {
        anchor.ran = Some(Ran {
            won,
            ..Ran::default()
        });
    }
    fill_zeros(&mut plan.root);
    plan.root.ran = Some(Ran {
        rows,
        time_ns,
        db_hits: sum(&["store.gets", "store.projected gets", "store.scan rows resolved"]),
        page_cache_hits: sum(&["paged.block cache hit", "paged.block cache scan hit"]),
        page_cache_misses: sum(&["paged.block cache miss", "paged.block cache scan miss"]),
        decisions,
        claimed: counters
            .iter()
            .filter(|(name, n)| **n > 0 && name.starts_with(CLAIMED))
            .map(|(name, _)| name[CLAIMED.len()..].to_string())
            .collect(),
        won: Vec::new(),
    });
    plan
}

/// The words every recogniser's claim counter begins with
/// (`interp::CLAIMED_*`).
const CLAIMED: &str = "interp.recogniser claimed: ";

/// The operators that find a path's start.
const ANCHOR_OPERATORS: &[&str] = &[
    "NodeIndexSeek",
    "NodeUniqueIndexSeek",
    "NodeByIdSeek",
    "NodeByLabelScan",
    "AllNodesScan",
    "EmptyRow",
    "RelationshipTypeScan",
];

fn collect_anchors<'a>(node: &'a mut PlanOperator, out: &mut Vec<&'a mut PlanOperator>) {
    if ANCHOR_OPERATORS.contains(&node.operator.as_str()) {
        out.push(node);
        return;
    }
    for child in &mut node.children {
        collect_anchors(child, out);
    }
}

fn fill_zeros(node: &mut PlanOperator) {
    if node.ran.is_none() {
        node.ran = Some(Ran::default());
    }
    for child in &mut node.children {
        fill_zeros(child);
    }
}

/// Whether a counter names a decision the engine made, as opposed to work
/// it did: the seed's, a recogniser's, a memo's, a fast path's, a fold's.
/// A recogniser's claim is not among them: `Ran::claimed` names it.
fn is_decision(name: &str) -> bool {
    !name.starts_with(CLAIMED)
        && (name.starts_with("interp.")
            || name.starts_with("pipeline.")
            || name.starts_with("columnar.")
            || name.starts_with("vectorized.")
            || name.contains("fast path")
            || name.contains("recogni")
            || name.contains("memo"))
}

/// Whether the query reads the graph anywhere: a `MATCH`, a search, or a
/// procedure or subquery call (which may read).
fn query_reads(q: &Query) -> bool {
    let arms: Vec<&SingleQuery> = match q {
        Query::Single(s) => vec![s],
        Query::Union { arms, .. } => arms.iter().collect(),
    };
    arms.iter().any(|a| clauses_read(&a.clauses))
}

fn clauses_read(clauses: &[Clause]) -> bool {
    clauses.iter().any(|c| match c {
        Clause::Match { .. }
        | Clause::MatchPaths(_)
        | Clause::Search(_)
        | Clause::CallProcedure { .. }
        | Clause::Merge { .. } => true,
        Clause::CallSubquery { query, .. } => query_reads(query),
        Clause::Foreach { updates, .. } => clauses_read(updates),
        Clause::Named(n) => clauses_read(std::slice::from_ref(&n.clause)),
        _ => false,
    })
}

fn schema_operator(cmd: &SchemaCmd) -> &'static str {
    match cmd {
        SchemaCmd::CreateVectorIndex { .. } => "CreateVectorIndex",
        SchemaCmd::CreateFulltextIndex { .. } => "CreateFulltextIndex",
        SchemaCmd::CreateTrigramIndex { .. } => "CreateTrigramIndex",
        SchemaCmd::CreateSparseIndex { .. } => "CreateSparseIndex",
        SchemaCmd::CreateUnsupportedIndex { .. } | SchemaCmd::CreatePointIndex { .. } => "CreateIndex",
        SchemaCmd::CreateRangeIndex { .. } => "CreateIndex",
        SchemaCmd::CreateConstraint { .. } => "CreateConstraint",
        SchemaCmd::Show { .. } => "ShowSchema",
        SchemaCmd::Transactions(cmd) if cmd.terminate => "TerminateTransactions",
        SchemaCmd::Transactions(_) => "ShowTransactions",
        SchemaCmd::DropIndex { .. } => "DropIndex",
        SchemaCmd::DropConstraint { .. } => "DropConstraint",
    }
}

/// Whether `name` is the engine's own, which begins with NUL: none is shown.
fn is_the_engines(name: &str) -> bool {
    name.starts_with('\u{0}')
}

fn op(name: &str, details: Option<String>, scope: &BTreeSet<String>, children: Vec<PlanOperator>) -> PlanOperator {
    PlanOperator {
        operator: name.to_string(),
        details: details.map(engram_cypher::clause::csv_functions_as_written),
        estimated_rows: None,
        identifiers: scope.iter().filter(|v| !is_the_engines(v)).cloned().collect(),
        levels: levels::over(&children),
        children,
        ran: None,
    }
}

/// Attempts as `Op(details) else Op(details)`.
fn chain(shown: &[(&'static str, String, Option<f64>)]) -> String {
    shown.iter().map(|(op, d, _)| format!("{op}({d})")).collect::<Vec<_>>().join(" else ")
}

fn argument(scope: &BTreeSet<String>) -> PlanOperator {
    let shown = || scope.iter().filter(|v| !is_the_engines(v));
    op("Argument", shown().next().is_some().then(|| join(shown())), scope, Vec::new())
}

fn join<'a>(names: impl Iterator<Item = &'a String>) -> String {
    names.map(String::as_str).collect::<Vec<_>>().join(", ")
}

/// An expression as Cypher, as a column is named; a subquery or a pattern
/// in it as the shape it is.
///
/// A CONNECTIVE UNDER ONE THAT BINDS TIGHTER IS WRITTEN IN PARENTHESES
/// (ledger L-2712): `a AND (b OR c)` was described as `a AND b OR c`, which is
/// another predicate. Here and not in `render_expr`, by which an answer's
/// columns are named.
fn text(e: &Expr) -> String {
    /// How tightly a connective binds; anything else binds tighter than all.
    fn binds(e: &Expr) -> u8 {
        match e {
            Expr::Or(..) => 0,
            Expr::Xor(..) => 1,
            Expr::And(..) => 2,
            Expr::Not(..) => 3,
            _ => 4,
        }
    }
    fn under(outer: &Expr, e: &Expr) -> String {
        let inner = connective(e)
            .or_else(|| crate::interp::render_expr(e))
            .unwrap_or_else(|| "?".to_string());
        if binds(e) < binds(outer) { format!("({inner})") } else { inner }
    }
    fn connective(e: &Expr) -> Option<String> {
        match e {
            Expr::Or(a, b) => Some(format!("{} OR {}", under(e, a), under(e, b))),
            Expr::Xor(a, b) => Some(format!("{} XOR {}", under(e, a), under(e, b))),
            Expr::And(a, b) => Some(format!("{} AND {}", under(e, a), under(e, b))),
            Expr::Not(a) => Some(format!("NOT {}", under(e, a))),
            _ => None,
        }
    }
    connective(e)
        .or_else(|| crate::interp::render_expr(e))
        .unwrap_or_else(|| "a subquery or pattern expression".to_string())
}

fn node_text(n: &NodePattern) -> String {
    let mut s = String::from("(");
    if let Some(v) = &n.var {
        s.push_str(v);
    }
    for l in &n.labels {
        s.push(':');
        s.push_str(l);
    }
    if let Some(p) = &n.props {
        s.push(' ');
        s.push_str(&text(p));
    }
    s.push(')');
    s
}

fn rel_text(r: &RelPattern) -> String {
    let mut inner = String::new();
    if let Some(v) = &r.var {
        inner.push_str(v);
    }
    if !r.types.is_empty() {
        inner.push(':');
        inner.push_str(&r.types.join("|"));
    }
    if let Some(len) = r.length {
        inner.push('*');
        match (len.min, len.max) {
            (Some(a), Some(b)) if a == b => inner.push_str(&a.to_string()),
            (a, b) => {
                if let Some(a) = a {
                    inner.push_str(&a.to_string());
                }
                if a.is_some() || b.is_some() {
                    inner.push_str("..");
                }
                if let Some(b) = b {
                    inner.push_str(&b.to_string());
                }
            }
        }
    }
    if let Some(p) = &r.props {
        inner.push(' ');
        inner.push_str(&text(p));
    }
    let body = if inner.is_empty() { String::new() } else { format!("[{inner}]") };
    match r.dir {
        RelDir::Out => format!("-{body}->"),
        RelDir::In => format!("<-{body}-"),
        RelDir::Undirected => format!("-{body}-"),
    }
}

fn path_text(p: &PathPattern) -> String {
    let mut s = node_text(&p.start);
    for (r, n) in &p.hops {
        s.push_str(&rel_text(r));
        s.push_str(&node_text(n));
    }
    let s = match p.shortest {
        Some(Shortest::One) => format!("shortestPath({s})"),
        Some(Shortest::All) => format!("allShortestPaths({s})"),
        None => s,
    };
    match &p.var {
        Some(v) => format!("{v} = {s}"),
        None => s,
    }
}

/// `shortestPath(..)` written as an expression, as the statement writes it: without the name
/// the parser gave its path ([`Expr::as_shortest_path`]).
pub(crate) fn shortest_path_text(p: &PathPattern) -> String {
    path_text(&PathPattern { var: None, ..p.clone() })
}

/// A path of a MATCH of repeated paths, as Cypher writes it.
fn repeated_path_text(p: &PathMatch) -> String {
    let mut s = node_text(&p.start);
    for (step, node) in &p.steps {
        match step {
            PathStep::Hop(r) => s.push_str(&rel_text(r)),
            PathStep::Group(g) => {
                s.push_str(" (");
                s.push_str(&node_text(&g.start));
                for (r, n) in &g.hops {
                    s.push_str(&rel_text(r));
                    s.push_str(&node_text(n));
                }
                if let Some(w) = &g.where_ {
                    s.push_str(" WHERE ");
                    s.push_str(&text(w));
                }
                match g.max {
                    Some(max) if max == g.min => s.push_str(&format!("){{{max}}} ")),
                    Some(max) => s.push_str(&format!("){{{},{max}}} ", g.min)),
                    None => s.push_str(&format!("){{{},}} ", g.min)),
                }
            }
        }
        s.push_str(&node_text(node));
    }
    if let Some(w) = &p.where_ {
        s = format!("({s} WHERE {})", text(w));
    }
    if let Some(v) = &p.var {
        s = format!("{v} = {s}");
    }
    let mode = match p.mode {
        PathMode::Trail => String::new(),
        other => format!("{} ", other.word()),
    };
    match &p.selector {
        Some(PathSelector::Paths(k)) => format!("SHORTEST {} {mode}{s}", text(k)),
        Some(PathSelector::Lengths(k)) => format!("SHORTEST {} {mode}GROUPS {s}", text(k)),
        None => format!("{mode}{s}"),
    }
}

fn pattern_text(p: &Pattern) -> String {
    p.paths.iter().map(path_text).collect::<Vec<_>>().join(", ")
}

fn bind_path(p: &PathPattern, scope: &mut BTreeSet<String>) {
    scope.extend(p.var.iter().cloned());
    scope.extend(p.start.var.iter().cloned());
    for (r, n) in &p.hops {
        scope.extend(r.var.iter().cloned());
        scope.extend(n.var.iter().cloned());
    }
}

/// The plan's walk over one statement.
struct Walk<'g> {
    graph: &'g Graph,
    params: &'g BTreeMap<String, Value>,
    /// Under `USE NAMESPACE` another namespace: its catalogue is that
    /// graph's, read here through none, so its anchors name no index and no
    /// count.
    foreign: std::cell::Cell<bool>,
    /// The statement writes: its starts are found by the matcher a writing
    /// statement takes.
    writes: bool,
}

impl Walk<'_> {
    /// A query's plan below `ProduceResults`, and its columns.
    fn query(
        &self,
        q: &Query,
        input: Option<PlanOperator>,
        scope: &BTreeSet<String>,
    ) -> Result<(PlanOperator, Vec<String>), RunError> {
        match q {
            Query::Single(s) => self.single(s, input, scope),
            Query::Union { all, arms } => {
                let mut plan: Option<PlanOperator> = None;
                let mut columns = Vec::new();
                for (i, arm) in arms.iter().enumerate() {
                    levels::borne(plan.as_ref())?;
                    let foreign = self.foreign.get();
                    let (arm_plan, arm_columns) = self.single(arm, input.clone(), scope)?;
                    self.foreign.set(foreign);
                    if i == 0 {
                        columns = arm_columns;
                    }
                    let names: BTreeSet<String> = columns.iter().cloned().collect();
                    plan = Some(match plan {
                        None => arm_plan,
                        Some(left) => op("Union", None, &names, vec![left, arm_plan]),
                    });
                }
                let names: BTreeSet<String> = columns.iter().cloned().collect();
                let plan = plan.unwrap_or_else(|| argument(scope));
                let plan = if *all {
                    plan
                } else {
                    op("Distinct", Some(join(columns.iter())), &names, vec![plan])
                };
                Ok((plan, columns))
            }
        }
    }

    fn single(
        &self,
        sq: &SingleQuery,
        input: Option<PlanOperator>,
        outer: &BTreeSet<String>,
    ) -> Result<(PlanOperator, Vec<String>), RunError> {
        let mut scope = outer.clone();
        let mut cur = input;
        let mut columns = Vec::new();
        for clause in &sq.clauses {
            cur = Some(self.clause(clause, cur, &mut scope, &mut columns)?);
        }
        let mut plan = cur.unwrap_or_else(|| argument(&scope));
        // Whatever holds this query puts more over it.
        levels::borne(Some(&plan))?;
        // A recogniser that may answer the query by its shape (`may_claim`,
        // the cascade's own tests, in its order): named as "may", since one
        // whose shape matches can still decline on the data, and the next
        // claims. Not across a namespace, whose graph this is not.
        if !self.foreign.get() {
            if let Some(claimed) = crate::interp::may_claim(self.graph, sq)? {
                let what = claimed.strip_prefix(CLAIMED).unwrap_or(claimed);
                let first = if claimed == crate::interp::CLAIMED_PIPELINE && crate::pipeline::may_make_a_list_first(self.graph, sq)? {
                    ", the list of its first clause made first".to_string()
                } else if claimed == crate::interp::CLAIMED_PIPELINE {
                    crate::pipeline::told_of_its_first_rows(self.graph, sq, self.params)?
                } else {
                    String::new()
                };
                let note = format!("may be answered by {what}{first}, decided at execution");
                plan.details = Some(match plan.details.take() {
                    Some(d) => format!("{d}; {note}"),
                    None => note,
                });
            }
        }
        Ok((plan, columns))
    }

    fn clause(
        &self,
        clause: &Clause,
        cur: Option<PlanOperator>,
        scope: &mut BTreeSet<String>,
        columns: &mut Vec<String>,
    ) -> Result<PlanOperator, RunError> {
        crate::cancel::check()?;
        levels::borne(cur.as_ref())?;
        let input = |cur: Option<PlanOperator>, scope: &BTreeSet<String>| cur.unwrap_or_else(|| argument(scope));
        Ok(match clause {
            Clause::Match { optional, pattern, where_ } => {
                let mut inner = scope.clone();
                let (start, beside) = if *optional { (None, cur) } else { (cur, None) };
                let mut sub = start;
                for path in &pattern.paths {
                    sub = Some(self.path(path, where_.as_ref(), sub, &mut inner)?);
                }
                let mut sub = sub.unwrap_or_else(|| argument(&inner));
                if let Some(w) = where_ {
                    // A correlated EXISTS the run plans as a semi-seek is
                    // named so, by the rule the run plans by (ledger
                    // L-2481); another namespace's catalogue is not this
                    // graph's to ask.
                    let semi = (!self.foreign.get()).then(|| crate::interp::semi_seek_filter_text(self.graph, w)).flatten();
                    sub = op("Filter", Some(semi.unwrap_or_else(|| text(w))), &inner, vec![sub]);
                }
                *scope = inner;
                if *optional {
                    let opt = op("Optional", None, scope, vec![sub]);
                    match beside {
                        Some(c) => op("Apply", None, scope, vec![c, opt]),
                        None => opt,
                    }
                } else {
                    sub
                }
            }
            Clause::MatchPaths(m) => self.match_paths(m, cur, scope)?,
            // The clause with each name as it was written, `$(kind)`: a plan
            // is of the statement, and names no value of a parameter.
            Clause::Named(n) => {
                let mut shown = engram_cypher::NamedClause { clause: n.clause.clone(), places: Vec::new(), called: None };
                for p in &n.places {
                    let as_written = match p.which {
                        engram_cypher::Which::All => format!("$({})", text(&p.name)),
                        engram_cypher::Which::Any => format!("$any({})", text(&p.name)),
                    };
                    shown.put_in(p, &[as_written]).map_err(|e| RunError::Semantic(e.to_string()))?;
                }
                return self.clause(&shown.clause, cur, scope, columns);
            }
            Clause::Unwind { expr, alias } => {
                scope.insert(alias.clone());
                op("Unwind", Some(format!("{} AS {alias}", text(expr))), scope, vec![input(cur, scope)])
            }
            Clause::With { proj, where_ } => {
                let mut plan = self.projection(proj, input(cur, scope), scope, None);
                if let Some(w) = where_ {
                    plan = op("Filter", Some(text(w)), scope, vec![plan]);
                }
                plan
            }
            Clause::Return { proj } => self.projection(proj, input(cur, scope), scope, Some(columns)),
            Clause::Create { pattern } => {
                for p in &pattern.paths {
                    bind_path(p, scope);
                }
                op("Create", Some(pattern_text(pattern)), scope, vec![input(cur, scope)])
            }
            Clause::Merge { path, on_create, on_match } => {
                let sought = self.merge_sought(path, scope)?;
                bind_path(path, scope);
                let mut details = path_text(path);
                if !on_create.is_empty() {
                    details.push_str(" ON CREATE SET ");
                    details.push_str(&set_items_text(on_create));
                }
                if !on_match.is_empty() {
                    details.push_str(" ON MATCH SET ");
                    details.push_str(&set_items_text(on_match));
                }
                details.push_str(&sought);
                op("Merge", Some(details), scope, vec![input(cur, scope)])
            }
            Clause::Set { items } => {
                let mut plan = input(cur, scope);
                for item in items {
                    levels::borne(Some(&plan))?;
                    let name = match item {
                        SetItem::Prop { .. } => "SetProperty",
                        SetItem::Replace { .. } | SetItem::Merge { .. } => "SetPropertiesFromMap",
                        SetItem::Labels { .. } => "SetLabels",
                    };
                    plan = op(name, Some(set_items_text(std::slice::from_ref(item))), scope, vec![plan]);
                }
                plan
            }
            Clause::Remove { items } => {
                let mut plan = input(cur, scope);
                for item in items {
                    levels::borne(Some(&plan))?;
                    let (name, details) = match item {
                        RemoveItem::Prop { base, key } => ("RemoveProperty", format!("{}.{key}", text(base))),
                        RemoveItem::Labels { var, labels } => ("RemoveLabels", format!("{var}:{}", labels.join(":"))),
                    };
                    plan = op(name, Some(details), scope, vec![plan]);
                }
                plan
            }
            Clause::Delete { detach, exprs } => op(
                if *detach { "DetachDelete" } else { "Delete" },
                Some(exprs.iter().map(text).collect::<Vec<_>>().join(", ")),
                scope,
                vec![input(cur, scope)],
            ),
            Clause::Foreach { var, source, updates } => {
                let lhs = input(cur, scope);
                let mut inner = scope.clone();
                inner.insert(var.clone());
                let mut body: Option<PlanOperator> = None;
                let mut ignored = Vec::new();
                for u in updates {
                    body = Some(self.clause(u, body, &mut inner, &mut ignored)?);
                }
                let body = body.unwrap_or_else(|| argument(&inner));
                op("Foreach", Some(format!("{var} IN {}", text(source))), scope, vec![lhs, body])
            }
            Clause::Finish => op("EmptyResult", None, scope, vec![input(cur, scope)]),
            Clause::Use { namespace } => {
                self.foreign.set(*namespace != self.graph.namespace().0);
                let plan = input(cur, scope);
                PlanOperator {
                    details: Some(match plan.details {
                        Some(d) => format!("{d}; USE NAMESPACE {namespace}"),
                        None => format!("USE NAMESPACE {namespace}"),
                    }),
                    ..plan
                }
            }
            Clause::CallSubquery { query, batches, imports, optional } => {
                let lhs = input(cur, scope);
                let imported: BTreeSet<String> = if imports.is_empty() {
                    scope.clone()
                } else {
                    imports.iter().cloned().collect()
                };
                let foreign = self.foreign.get();
                let (body, returned) = self.query(query, Some(argument(&imported)), &imported)?;
                self.foreign.set(foreign);
                scope.extend(returned);
                let body = if *optional { op("Optional", None, scope, vec![body]) } else { body };
                scope.extend(batches.as_ref().and_then(|b| b.status.clone()));
                op(
                    if batches.is_some() { "TransactionApply" } else { "Apply" },
                    // Nothing of `CONCURRENT`: the batches run one after another.
                    batches.as_ref().map(|b| {
                        let on_error = match b.on_error {
                            OnError::Fail => "",
                            OnError::Continue => " ON ERROR CONTINUE",
                            OnError::Break => " ON ERROR BREAK",
                        };
                        let then = match (b.retries, b.on_error) {
                            (false, _) => on_error,
                            (true, OnError::Fail) => " ON ERROR RETRY",
                            (true, OnError::Continue) => " ON ERROR RETRY THEN CONTINUE",
                            (true, OnError::Break) => " ON ERROR RETRY THEN BREAK",
                        };
                        format!("IN TRANSACTIONS{then}")
                    }),
                    scope,
                    vec![lhs, body],
                )
            }
            Clause::Search(s) => {
                // An optional search starts from what is in scope, beside the
                // plan so far, as an optional match does.
                let (start, beside) = if s.optional { (None, cur) } else { (cur, None) };
                let mut inner = scope.clone();
                inner.extend(s.binds().cloned());
                let name = match s.kind {
                    SearchKind::Vector => "VectorIndexSearch",
                    SearchKind::Fulltext => "FulltextIndexSearch",
                };
                let kind = match s.kind {
                    SearchKind::Vector => "VECTOR",
                    SearchKind::Fulltext => "FULLTEXT",
                };
                // The index is the one the statement names: its own text.
                let mut details = format!("{} IN ({kind} INDEX {} FOR {} LIMIT {})", s.var, s.index, text(&s.query), text(&s.limit));
                if let Some(score) = &s.score {
                    details.push_str(&format!(" SCORE AS {score}"));
                }
                let mut search = op(name, Some(details), &inner, vec![start.unwrap_or_else(|| argument(scope))]);
                if let Some(post) = &s.post {
                    search = op("Filter", Some(text(post)), &inner, vec![search]);
                }
                *scope = inner;
                if s.optional {
                    let opt = op("Optional", None, scope, vec![search]);
                    match beside {
                        Some(c) => op("Apply", None, scope, vec![c, opt]),
                        None => opt,
                    }
                } else {
                    search
                }
            }
            Clause::CallProcedure { name, args, yields, where_ } => {
                for (y, alias) in yields {
                    scope.insert(alias.clone().unwrap_or_else(|| y.clone()));
                }
                let mut details = format!("{name}({})", args.iter().map(text).collect::<Vec<_>>().join(", "));
                if !yields.is_empty() {
                    let ys: Vec<String> = yields
                        .iter()
                        .filter(|(_, alias)| !alias.as_deref().is_some_and(is_the_engines))
                        .map(|(y, a)| match a {
                            Some(a) => format!("{y} AS {a}"),
                            None => y.clone(),
                        })
                        .collect();
                    details.push_str(&format!(" YIELD {}", ys.join(", ")));
                }
                if name == "engram.vector.search" {
                    if let Some(said) = crate::search_effort::said(args.get(3), self.params) {
                        details.push_str(&format!("; {said}"));
                    }
                }
                let mut plan = op("ProcedureCall", Some(details), scope, vec![input(cur, scope)]);
                if let Some(w) = where_ {
                    plan = op("Filter", Some(text(w)), scope, vec![plan]);
                }
                plan
            }
        })
    }

    /// A MATCH of repeated paths: each path's start as a `MATCH`'s is found, then the
    /// walk, then the clause's WHERE, which is asked of what a selector chose.
    fn match_paths(
        &self,
        m: &MatchPaths,
        cur: Option<PlanOperator>,
        scope: &mut BTreeSet<String>,
    ) -> Result<PlanOperator, RunError> {
        // An optional one starts from what is in scope, beside the plan so far.
        let (mut sub, beside) = if m.optional { (None, cur) } else { (cur, None) };
        let mut inner = scope.clone();
        let begins = crate::interp::begins_at(m, scope, self.params);
        for (p, (start, by, turned)) in m.paths.iter().zip(begins) {
            let found = self.path(&start, by.as_ref(), sub, &mut inner)?;
            inner.extend(p.own_names().chain(p.groups().flat_map(PathGroup::names)).cloned());
            let name = match (&p.selector, p.mode) {
                (Some(_), _) => "StatefulShortestPath",
                (None, PathMode::Trail) => "Repeat(Trail)",
                (None, PathMode::Acyclic) => "Repeat(Acyclic)",
                (None, PathMode::Walk) => "Repeat(Walk)",
            };
            let from = if turned { ", walked from its last node" } else { "" };
            sub = Some(op(name, Some(format!("{}{from}", repeated_path_text(p))), &inner, vec![found]));
        }
        let mut sub = sub.unwrap_or_else(|| argument(&inner));
        if let Some(w) = &m.where_ {
            sub = op("Filter", Some(text(w)), &inner, vec![sub]);
        }
        *scope = inner;
        if !m.optional {
            return Ok(sub);
        }
        let opt = op("Optional", None, scope, vec![sub]);
        Ok(match beside {
            Some(c) => op("Apply", None, scope, vec![c, opt]),
            None => opt,
        })
    }

    /// How a MERGE of one node by a map of several keys finds it, for its
    /// details (ledger L-2755): the attempts a `MATCH` of the same node is
    /// described by. Nothing for any other MERGE.
    fn merge_sought(&self, p: &PathPattern, scope: &BTreeSet<String>) -> Result<String, RunError> {
        let several = matches!(&p.start.props, Some(Expr::Map(entries)) if entries.len() > 1);
        let bound: Vec<String> = scope.iter().cloned().collect();
        if self.foreign.get() || !several || !p.hops.is_empty() || p.start.var.as_ref().is_some_and(|v| bound.contains(v)) {
            return Ok(String::new());
        }
        let mut attempts =
            crate::interp::anchor_attempts(self.graph, p, None, &bound, &crate::interp::Row::new(), self.params)?;
        crate::interp::with_the_narrowest_of_its_map(self.graph, p, self.params, &mut attempts)?;
        if !attempts.iter().any(|a| matches!(a, Attempt::NarrowestOf { .. })) {
            return Ok(String::new());
        }
        let shown = self.shown(p.start.var.as_deref().unwrap_or_default(), &node_text(&p.start), &attempts);
        Ok(if shown.is_empty() { String::new() } else { format!("; its node found by {}", chain(&shown)) })
    }

    /// One path of a `MATCH`: found from its start, then each hop expanded.
    fn path(
        &self,
        p: &PathPattern,
        where_: Option<&Expr>,
        input: Option<PlanOperator>,
        scope: &mut BTreeSet<String>,
    ) -> Result<PlanOperator, RunError> {
        levels::borne(input.as_ref())?;
        let start_bound = p.start.var.as_ref().is_some_and(|v| scope.contains(v));
        let mut plan = if start_bound {
            input.unwrap_or_else(|| argument(scope))
        } else {
            // The names bound before the start: a start among them has no
            // anchor of its own.
            let bound: Vec<String> = scope.iter().cloned().collect();
            scope.extend(p.start.var.iter().cloned());
            let leaf = self.anchor(p, where_, &bound, scope)?;
            match input {
                None => leaf,
                Some(i) => op("CartesianProduct", None, scope, vec![i, leaf]),
            }
        };
        if p.shortest.is_some() {
            bind_path(p, scope);
            return Ok(op("ShortestPath", Some(path_text(p)), scope, vec![plan]));
        }
        let mut from = p.start.var.clone().unwrap_or_default();
        for (r, n) in &p.hops {
            levels::borne(Some(&plan))?;
            let into = n.var.as_ref().is_some_and(|v| scope.contains(v));
            scope.extend(r.var.iter().cloned());
            scope.extend(n.var.iter().cloned());
            let name = match (r.length.is_some(), into) {
                (true, false) => "VarLengthExpand(All)",
                (true, true) => "VarLengthExpand(Into)",
                (false, false) => "Expand(All)",
                (false, true) => "Expand(Into)",
            };
            let details = format!("({from}){}{}", rel_text(r), node_text(n));
            plan = op(name, Some(details), scope, vec![plan]);
            from = n.var.clone().unwrap_or_default();
        }
        scope.extend(p.var.iter().cloned());
        Ok(plan)
    }

    /// The operator a path's start is found by: its attempts in order, as the
    /// seed reads them from the catalogue's metadata (`anchor_attempts`, the
    /// list execution runs), the first the operator and the rest its
    /// fallbacks, each held to what the session may see. An attempt on an
    /// index or constraint the session's scope hides is left out, so neither
    /// its name nor its existence is told; a count is given only where the
    /// scope hides no label. Under `USE NAMESPACE` another namespace, whose
    /// catalogue this graph does not hold, the label's walk is named and
    /// nothing else.
    fn anchor(
        &self,
        p: &PathPattern,
        where_: Option<&Expr>,
        bound: &[String],
        scope: &BTreeSet<String>,
    ) -> Result<PlanOperator, RunError> {
        let attempts = if self.foreign.get() {
            vec![match p.start.labels.first() {
                Some(label) => Attempt::LabelScan { label: label.clone() },
                None => Attempt::AllNodes,
            }]
        } else {
            let mut attempts =
                crate::interp::anchor_attempts(self.graph, p, where_, bound, &crate::interp::Row::new(), self.params)?;
            if self.writes {
                crate::interp::with_the_narrowest_of_its_map(self.graph, p, self.params, &mut attempts)?;
            }
            attempts
        };
        Ok(self.render_attempts(p, scope, &attempts))
    }

    /// [`Walk::anchor`]'s operator for `attempts`.
    fn render_attempts(&self, p: &PathPattern, scope: &BTreeSet<String>, attempts: &[Attempt]) -> PlanOperator {
        let var = p.start.var.clone().unwrap_or_default();
        let start = node_text(&p.start);
        let mut shown = self.shown(&var, &start, attempts);
        let (name, details, estimate) = match shown.len() {
            0 => (
                "NodeByLabelScan",
                match p.start.labels.first() {
                    Some(label) => format!("{var}:{label}"),
                    None => start,
                },
                None,
            ),
            1 => shown.remove(0),
            _ => (shown[0].0, format!("{}, the first that answers", chain(&shown)), None),
        };
        PlanOperator {
            estimated_rows: estimate,
            ..op(name, Some(details), scope, Vec::new())
        }
    }

    /// `(operator, details, estimate)` for each of `attempts` the session may
    /// see, in order.
    fn shown(&self, var: &str, start: &str, attempts: &[Attempt]) -> Vec<(&'static str, String, Option<f64>)> {
        let foreign = self.foreign.get();
        // Counts only where the scope hides no label: a label's count holds
        // the nodes another label hides. Never across a namespace.
        let counts = !foreign && crate::access::current().is_none_or(|s| s.labels.is_all());
        let sees = |label: &str, props: &[String]| {
            !foreign && crate::access::sees_schema(false, &[label.to_string()], props)
        };
        let seek = |d: &DeclaredSeek| {
            let built = if d.built { "" } else { ", built on its first probe" };
            format!("RANGE INDEX {} FOR {var}:{}({}){built}", d.index, d.label, d.key)
        };
        let mut shown: Vec<(&'static str, String, Option<f64>)> = Vec::new();
        for attempt in attempts {
            match attempt {
                Attempt::Empty => shown.push((
                    "EmptyRow",
                    format!("{start}: a map entry is null, so nothing matches; no label is read"),
                    Some(0.0),
                )),
                // A label's emptiness is a count: told only where the scope
                // hides no label.
                Attempt::NoMember { label } if counts => shown.push((
                    "EmptyRow",
                    format!("{var}:{label} holds no node, so nothing is sought"),
                    Some(0.0),
                )),
                Attempt::ById => shown.push(("NodeByIdSeek", start.to_string(), None)),
                Attempt::Trigram { index, label, key } if sees(label, std::slice::from_ref(key)) => {
                    shown.push(("NodeIndexSeek", format!("TRIGRAM INDEX {index} FOR {var}:{label}({key})"), None));
                }
                // The probe's own reversed path, from the EXISTS pattern's
                // constant end: its attempts are named after it.
                Attempt::ExistsEnd { probe } => {
                    let inner = self.shown("", "()", probe);
                    let probe = if inner.is_empty() { String::new() } else { format!("; the probe: {}", chain(&inner)) };
                    shown.push((
                        "Argument",
                        format!("seeded from the outer row's end where its probe answers, decided at execution{probe}"),
                        None,
                    ));
                }
                Attempt::FarEnd { end, label, types } if sees(label, &[]) && crate::access::sees_schema(true, types, &[]) => {
                    let of = if types.is_empty() { String::new() } else { format!(" of [:{}]", types.join("|")) };
                    shown.push((
                        "NodeByLabelScan",
                        format!(
                            "the hop's far end {end}:{label}, those the WHERE holds it to, and their own relationships{of}, \
                             where they cost less than the walk after it, decided by reading them at execution"
                        ),
                        None,
                    ));
                }
                Attempt::Rels { types } if !foreign && crate::access::sees_schema(true, types, &[]) => {
                    shown.push(("RelationshipTypeScan", format!("[:{}]", types.join("|")), None));
                }
                Attempt::Marker { constraint, label, keys } if sees(label, keys) => shown.push((
                    "NodeUniqueIndexSeek",
                    format!("UNIQUE {var}:{label}({}) by the markers of the constraint {constraint}", keys.join(", ")),
                    Some(1.0),
                )),
                Attempt::Declared(d) if sees(&d.label, std::slice::from_ref(&d.key)) => {
                    shown.push(("NodeIndexSeek", seek(d), None));
                }
                Attempt::MostSelectiveOf(ds) => {
                    let visible: Vec<String> =
                        ds.iter().filter(|d| sees(&d.label, std::slice::from_ref(&d.key))).map(seek).collect();
                    match visible.len() {
                        0 => {}
                        1 => shown.push(("NodeIndexSeek", visible.into_iter().next().unwrap_or_default(), None)),
                        _ => shown.push((
                            "NodeIndexSeek",
                            format!("the most selective of {}, decided by probing each at execution", visible.join("; ")),
                            None,
                        )),
                    }
                }
                // The label's index where the start names a label at most an
                // eighth of the partition, else the partition's: a partition's
                // index is held to the key alone, as SHOW INDEXES holds one.
                Attempt::UndeclaredSeek { label, key, built }
                    if match label {
                        Some(l) => sees(l, std::slice::from_ref(key)),
                        None => !foreign && crate::access::sees_schema(false, &[], std::slice::from_ref(key)),
                    } =>
                {
                    let how = if *built { "built" } else { "built on first use past the 512-node floor" };
                    let on = match label {
                        Some(l) => format!("{var}:{l}({key})"),
                        None => format!("every node's .{key}"),
                    };
                    shown.push(("NodeIndexSeek", format!("the index engram keeps for {on}, its key undeclared, {how}"), None));
                }
                // The keys the session may see, in the map's order: PROFILE names
                // the one a row was sought by, by its place there.
                Attempt::NarrowestOf { label, keys } => {
                    let on: Vec<String> = keys
                        .iter()
                        .filter(|(key, _)| sees(label, std::slice::from_ref(key)))
                        .map(|(key, built)| {
                            format!("{var}:{label}({key}), {}", if *built { "built" } else { "built once its reads have paid for it" })
                        })
                        .collect();
                    if !on.is_empty() {
                        shown.push((
                            "NodeIndexSeek",
                            format!(
                                "the index engram keeps for the key that names the fewest, chosen at run time a row at a \
                                 time, of the undeclared {}; past the 512-node floor",
                                on.join("; ")
                            ),
                            None,
                        ));
                    }
                }
                Attempt::LabelScan { label } => {
                    let estimate = counts.then(|| self.graph.count_label_nodes(label) as f64);
                    shown.push(("NodeByLabelScan", format!("{var}:{label}"), estimate));
                }
                Attempt::AllNodes => {
                    let estimate = counts.then(|| self.graph.count_all_nodes() as f64);
                    shown.push(("AllNodesScan", start.to_string(), estimate));
                }
                // Hidden from the session: left out.
                Attempt::Marker { .. }
                | Attempt::Declared(_)
                | Attempt::UndeclaredSeek { .. }
                | Attempt::NoMember { .. }
                | Attempt::Trigram { .. }
                | Attempt::FarEnd { .. }
                | Attempt::Rels { .. } => {}
            }
        }
        shown
    }

    /// `WITH` or `RETURN`: its projection or aggregation, then `DISTINCT`,
    /// `ORDER BY`, `SKIP` and `LIMIT`. `columns` is `RETURN`'s, named as
    /// running the statement names them.
    fn projection(
        &self,
        proj: &Projection,
        input: PlanOperator,
        scope: &mut BTreeSet<String>,
        columns: Option<&mut Vec<String>>,
    ) -> PlanOperator {
        let names: Vec<String> = proj
            .items
            .iter()
            .enumerate()
            .map(|(i, it)| {
                it.alias
                    .clone()
                    .or_else(|| it.text.clone())
                    .unwrap_or_else(|| crate::interp::column_name(&it.expr, i))
            })
            .collect();
        let is_a_with = columns.is_none();
        let before = scope.clone();
        let mut after: BTreeSet<String> = if proj.star { before.clone() } else { BTreeSet::new() };
        after.extend(names.iter().cloned());
        if let Some(columns) = columns {
            *columns = if proj.star {
                // `RETURN *` names the variables in scope, sorted, then the
                // items written after it.
                let mut c: Vec<String> = before.iter().filter(|v| !names.contains(v) && !is_the_engines(v)).cloned().collect();
                c.extend(names.iter().cloned());
                c
            } else {
                names.clone()
            };
        }
        let items: Vec<String> = proj
            .items
            .iter()
            .zip(&names)
            .filter(|(_, name)| !is_the_engines(name))
            .map(|(it, name)| {
                // One nobody wrote is said to be that.
                if let Some(kept) = it.hands_on().filter(|_| is_a_with) {
                    return format!("[{kept}, kept from around the body]");
                }
                let t = text(&it.expr);
                if &t == name { t } else { format!("{t} AS {name}") }
            })
            .collect();
        let aggregates = proj.items.iter().any(|it| crate::interp::contains_aggregate(&it.expr));
        let mut plan = if aggregates {
            op("EagerAggregation", Some(items.join(", ")), &after, vec![input])
        } else if items.is_empty() {
            input
        } else {
            op("Projection", Some(items.join(", ")), &after, vec![input])
        };
        *scope = after;
        if proj.distinct && !aggregates {
            plan = op("Distinct", Some(join(scope.iter())), scope, vec![plan]);
        }
        let order = (!proj.order.is_empty()).then(|| {
            proj.order
                .iter()
                .map(|o| format!("{} {}", text(&o.expr), if o.desc { "DESC" } else { "ASC" }))
                .collect::<Vec<_>>()
                .join(", ")
        });
        match (&order, &proj.skip, &proj.limit) {
            (Some(order), skip, Some(limit)) => {
                let limit = match skip {
                    Some(skip) => format!("{} + {}", text(skip), text(limit)),
                    None => text(limit),
                };
                plan = op("Top", Some(format!("{order} LIMIT {limit}")), scope, vec![plan]);
                if let Some(skip) = skip {
                    plan = op("Skip", Some(text(skip)), scope, vec![plan]);
                }
            }
            _ => {
                if let Some(order) = order {
                    plan = op("Sort", Some(order), scope, vec![plan]);
                }
                if let Some(skip) = &proj.skip {
                    plan = op("Skip", Some(text(skip)), scope, vec![plan]);
                }
                if let Some(limit) = &proj.limit {
                    plan = op("Limit", Some(text(limit)), scope, vec![plan]);
                }
            }
        }
        plan
    }
}

fn set_items_text(items: &[SetItem]) -> String {
    items
        .iter()
        .map(|item| match item {
            SetItem::Prop { base, key, value } => format!("{}.{key} = {}", text(base), text(value)),
            SetItem::Replace { var, value } => format!("{var} = {}", text(value)),
            SetItem::Merge { var, value } => format!("{var} += {}", text(value)),
            SetItem::Labels { var, labels } => format!("{var}:{}", labels.join(":")),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use engram_cypher::stmt::{NodePattern, PathPattern};
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    use super::{Attempt, DeclaredSeek, Walk};
    use crate::Graph;
    use crate::access::{AccessScope, Visibility, with_access};

    fn set(xs: &[&str]) -> BTreeSet<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    fn start(label: &str) -> PathPattern {
        PathPattern {
            var: None,
            shortest: None,
            start: NodePattern {
                var: Some("n".into()),
                labels: vec![label.into()],
                props: None,
            },
            hops: Vec::new(),
        }
    }

    fn seek(index: &str, label: &str, key: &str) -> DeclaredSeek {
        DeclaredSeek {
            index: index.into(),
            key: key.into(),
            label: label.into(),
            built: true,
        }
    }

    /// What the anchor says under `scope`: (operator, details, estimate).
    fn rendered(
        g: &Graph,
        scope: Option<AccessScope>,
        label: &str,
        attempts: &[Attempt],
    ) -> (String, String, Option<f64>) {
        let params = BTreeMap::new();
        let walk = Walk {
            graph: g,
            params: &params,
            foreign: std::cell::Cell::new(false),
            writes: false,
        };
        let op = with_access(scope.map(Arc::new), || walk.render_attempts(&start(label), &BTreeSet::new(), attempts));
        (op.operator, op.details.unwrap_or_default(), op.estimated_rows)
    }

    fn graph() -> Graph {
        let g = Graph::new(Store::new(), Realm(7), Namespace(1));
        for q in ["CREATE (:Person {name: 'a'})", "CREATE (:Person {name: 'b'})", "CREATE (:Person:Secret {code: 1})"] {
            crate::run_stmt(&g, &engram_cypher::parse_any(q).expect("parses"), BTreeMap::new()).expect("runs");
        }
        g
    }

    /// The security session's point 2: an index or constraint the scope
    /// hides is never named, nor its existence told by the operator, and no
    /// count is given under a scope that hides a label.
    #[test]
    fn an_anchor_names_nothing_the_scope_hides() {
        let g = graph();
        let hides_secret = AccessScope {
            labels: Visibility {
                only: None,
                hidden: set(&["Secret"]),
            },
            ..AccessScope::default()
        };
        let attempts = [
            Attempt::Marker {
                constraint: "c_secret_code".into(),
                label: "Secret".into(),
                keys: vec!["code".into()],
            },
            Attempt::Declared(seek("ix_secret_code", "Secret", "code")),
            Attempt::MostSelectiveOf(vec![seek("ix_secret_a", "Secret", "a"), seek("ix_secret_b", "Secret", "b")]),
            Attempt::UndeclaredSeek {
                label: Some("Secret".into()),
                key: "code".into(),
                built: true,
            },
            Attempt::LabelScan { label: "Secret".into() },
        ];
        let (op, details, estimate) = rendered(&g, Some(hides_secret.clone()), "Secret", &attempts);
        assert_eq!((op.as_str(), details.as_str(), estimate), ("NodeByLabelScan", "n:Secret", None));
        // A visible label's count is withheld too: Person's holds the hidden
        // Secret person.
        let (_, _, estimate) =
            rendered(&g, Some(hides_secret), "Person", &[Attempt::LabelScan { label: "Person".into() }]);
        assert_eq!(estimate, None);
        // A denied property's index is left out; the label's is kept.
        let no_salary = AccessScope {
            denied_props: set(&["salary"]),
            ..AccessScope::default()
        };
        let (op, details, _) = rendered(
            &g,
            Some(no_salary),
            "Person",
            &[
                Attempt::Declared(seek("ix_person_salary", "Person", "salary")),
                Attempt::Declared(seek("ix_person_name", "Person", "name")),
            ],
        );
        assert_eq!(op, "NodeIndexSeek");
        assert!(!details.contains("salary"), "{details}");
        assert!(details.contains("ix_person_name"), "{details}");
    }

    /// One counter per kind, each the one `PROFILE` names that kind's wins
    /// by.
    #[test]
    fn each_kind_of_attempt_counts_its_wins_by_its_own_name() {
        let kinds = [
            Attempt::Empty,
            Attempt::NoMember { label: "L".into() },
            Attempt::ById,
            Attempt::Marker {
                constraint: "c".into(),
                label: "L".into(),
                keys: vec!["k".into()],
            },
            Attempt::Declared(seek("i", "L", "k")),
            Attempt::MostSelectiveOf(vec![seek("i", "L", "k")]),
            Attempt::UndeclaredSeek {
                label: Some("L".into()),
                key: "k".into(),
                built: true,
            },
            Attempt::Trigram {
                index: "t".into(),
                label: "L".into(),
                key: "k".into(),
            },
            Attempt::ExistsEnd { probe: Vec::new() },
            Attempt::FarEnd {
                end: "c".into(),
                label: "L".into(),
                types: vec!["T".into()],
            },
            Attempt::Rels { types: vec!["T".into()] },
            Attempt::LabelScan { label: "L".into() },
            Attempt::AllNodes,
        ];
        let names: BTreeSet<&str> = kinds.iter().map(|a| a.kind().counter()).collect();
        assert_eq!(names.len(), kinds.len(), "two kinds share a counter");
        for (attempt, (kind, _)) in kinds.iter().zip(super::WON) {
            assert_eq!(attempt.kind(), kind, "WON is not in Attempt's order");
        }
    }

    #[test]
    fn an_anchor_renders_its_attempts_in_order_with_the_counts_it_may_see() {
        let g = graph();
        let (op, details, estimate) = rendered(
            &g,
            None,
            "Person",
            &[
                Attempt::Marker {
                    constraint: "c_person_email".into(),
                    label: "Person".into(),
                    keys: vec!["email".into()],
                },
                Attempt::MostSelectiveOf(vec![
                    seek("ix_person_name", "Person", "name"),
                    DeclaredSeek {
                        built: false,
                        ..seek("ix_person_city", "Person", "city")
                    },
                ]),
                Attempt::LabelScan { label: "Person".into() },
            ],
        );
        assert_eq!(op, "NodeUniqueIndexSeek");
        assert_eq!(estimate, None, "a chain's estimate is its winner's, which execution decides");
        assert_eq!(
            details,
            "NodeUniqueIndexSeek(UNIQUE n:Person(email) by the markers of the constraint c_person_email) else \
             NodeIndexSeek(the most selective of RANGE INDEX ix_person_name FOR n:Person(name); RANGE INDEX \
             ix_person_city FOR n:Person(city), built on its first probe, decided by probing each at execution) \
             else NodeByLabelScan(n:Person), the first that answers"
        );
        let (op, details, estimate) = rendered(&g, None, "Person", &[Attempt::LabelScan { label: "Person".into() }]);
        assert_eq!((op.as_str(), details.as_str(), estimate), ("NodeByLabelScan", "n:Person", Some(3.0)));
        let (op, _, estimate) = rendered(&g, None, "Person", &[Attempt::Empty]);
        assert_eq!((op.as_str(), estimate), ("EmptyRow", Some(0.0)));
        let (op, details, _) = rendered(
            &g,
            None,
            "Person",
            &[Attempt::UndeclaredSeek {
                label: Some("Person".into()),
                key: "name".into(),
                built: false,
            }],
        );
        assert_eq!(op, "NodeIndexSeek");
        assert!(details.ends_with("undeclared, built on first use past the 512-node floor"), "{details}");
    }
}
