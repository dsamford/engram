//! The statement AST — patterns and clauses.
//!
//! Shapes follow the corpus census: multi-label nodes, multi-type
//! relationships (`[:A|B|C]`), undirected matches, variable-length paths
//! (mostly bounded, four unbounded), one `shortestPath`, `MERGE` with both
//! `ON` arms, `FOREACH` as the conditional-write idiom (212 sites),
//! `EXISTS {}` / `COUNT {}` subquery expressions, `CALL {}` subqueries.

pub mod named;
mod path_mode;

pub use named::{ANY_OF, NameAt, NamePlace, NamedClause, NoName, SetOf, Which};
pub use path_mode::PathMode;

use engram_observe::counted;

use crate::ast::Expr;

/// A node pattern: `(var:Label1:Label2 {props})`.
#[derive(Debug, Clone, PartialEq)]
pub struct NodePattern {
    /// The bound variable, if named.
    pub var: Option<String>,
    /// Labels, in source order. Multi-label is an AND in MATCH.
    pub labels: Vec<String>,
    /// The property map — a map literal or a parameter.
    pub props: Option<Expr>,
}

/// Relationship direction, from the source text's arrows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelDir {
    /// `-[]->`
    Out,
    /// `<-[]-`
    In,
    /// `-[]-`
    Undirected,
}

/// A variable-length specifier: `*`, `*2`, `*1..3`, `*..5`, `*2..`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarLength {
    /// Lower bound, if written.
    pub min: Option<u64>,
    /// Upper bound, if written.
    pub max: Option<u64>,
}

/// A relationship pattern: `-[var:TYPE|OTHER*1..2 {props}]->`.
#[derive(Debug, Clone, PartialEq)]
pub struct RelPattern {
    /// The bound variable, if named.
    pub var: Option<String>,
    /// Types, in source order, as written. Multi-type is an OR, and a set:
    /// a type written twice is matched as one (the engine resolves the
    /// names to a set of tokens, ledger L-2290). Kept as written because
    /// `CREATE` and `MERGE` refuse a pattern that names more than one,
    /// the same one twice included.
    pub types: Vec<String>,
    /// Direction.
    pub dir: RelDir,
    /// The property map.
    pub props: Option<Expr>,
    /// Variable-length, if any. `Some(VarLength{None,None})` is bare `*`.
    pub length: Option<VarLength>,
    /// A per-relationship predicate LIFTED from the enclosing `WHERE`, as
    /// `(bound name, predicate)` — never written in source, and never parsed.
    ///
    /// `WHERE all(e IN r WHERE e.timestamp > $t)` over a variable-length `r`
    /// is true of a path only if it is true of EVERY relationship on it, so a
    /// candidate edge that fails it cannot appear in any surviving path and
    /// the walk need not continue through it. Recording the predicate on the
    /// pattern is what lets the expansion see it: the matcher is handed a
    /// `RelPattern`, never the clause's `WHERE`.
    ///
    /// The lift COPIES: the original `WHERE` stays exactly as written and is
    /// still evaluated on the finished rows. So this can only ever remove work
    /// that provably yields nothing — an engine that ignores the field returns
    /// the same rows as one that honours it, which is what makes it safe to
    /// apply in one matcher and not another.
    pub each: Option<(String, Expr)>,
}

/// Which shortest paths a `shortestPath(…)` / `allShortestPaths(…)` wrapper
/// asks for.
///
/// An enum and not a second boolean beside `shortest`, because two booleans
/// admit a state — "all, but not shortest" — that has no meaning, and every
/// site that reads them would have to know which combinations are real. The
/// selector is one question with two answers, so it is one field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortest {
    /// `shortestPath(…)` — ONE path of minimum length, as Neo4j returns.
    One,
    /// `allShortestPaths(…)` — EVERY path of minimum length.
    ///
    /// Not the same question, and the difference is not a `LIMIT`: a graph
    /// with three equally short routes returns three rows here and one for
    /// [`Shortest::One`], so a caller cannot recover this from that.
    All,
}

/// One path: a node, then rel-node hops; possibly named, possibly wrapped in
/// `shortestPath(…)` or `allShortestPaths(…)`.
#[derive(Debug, Clone, PartialEq)]
pub struct PathPattern {
    /// `p = …`
    pub var: Option<String>,
    /// The shortest-path wrapper, if any.
    pub shortest: Option<Shortest>,
    /// The first node.
    pub start: NodePattern,
    /// The hops.
    pub hops: Vec<(RelPattern, NodePattern)>,
}

/// A comma-separated pattern list (one MATCH/CREATE's worth).
#[derive(Debug, Clone, PartialEq)]
pub struct Pattern {
    /// The paths.
    pub paths: Vec<PathPattern>,
}

/// `MATCH` of a pattern that repeats a part of itself written in brackets, or that
/// has a selector before a path: `MATCH (a) ((x)-[r]->(y) WHERE x.v < y.v){2,5} (b)`,
/// `MATCH SHORTEST 2 (a)-[:R]->+(b)`. A `MATCH` of anything else is a
/// [`Clause::Match`].
#[derive(Debug, Clone, PartialEq)]
pub struct MatchPaths {
    /// OPTIONAL?
    pub optional: bool,
    /// The paths. One only where it has a selector.
    pub paths: Vec<PathMatch>,
    /// The clause's own WHERE: what of the paths found is kept. A selector has
    /// chosen by then.
    pub where_: Option<Expr>,
    /// What the session may see of the graph, where it may not see all of it.
    pub seen: Option<PathSight>,
}

/// One path of a [`MatchPaths`]: a node, then steps, each to the node after it.
#[derive(Debug, Clone, PartialEq)]
pub struct PathMatch {
    /// `p = …`
    pub var: Option<String>,
    /// Which of the paths between two nodes are taken; all of them without one.
    pub selector: Option<PathSelector>,
    /// What may stand twice in it.
    pub mode: PathMode,
    /// The first node. One that says nothing where a repeated part begins the path.
    pub start: NodePattern,
    /// The steps. A repeated part ends at the node after it, one that says nothing
    /// where the next step is a repeated part too.
    pub steps: Vec<(PathStep, NodePattern)>,
    /// A condition on what is searched, `((a)-[:R]->+(b) WHERE …)`: a path that
    /// fails it is none a selector could take.
    pub where_: Option<Expr>,
}

/// A step of a [`PathMatch`].
#[allow(clippy::large_enum_variant)] // a handful a statement, each beside a node pattern as large
#[derive(Debug, Clone, PartialEq)]
pub enum PathStep {
    /// A relationship, of a length or of none.
    Hop(RelPattern),
    /// A part in brackets, repeated.
    Group(Box<PathGroup>),
}

/// `((x)-[r:R]->(y) WHERE …){min,max}`: a path written once and walked `min` to `max`
/// times, each repetition beginning where the one before it ended.
///
/// Inside it a name is one node or one relationship, of the repetition; outside it is
/// the list of them, one a repetition.
#[derive(Debug, Clone, PartialEq)]
pub struct PathGroup {
    /// The first node of a repetition.
    pub start: NodePattern,
    /// Its hops: one at least, each of one relationship.
    pub hops: Vec<(RelPattern, NodePattern)>,
    /// The fewest repetitions.
    pub min: u64,
    /// The most, or no bound.
    pub max: Option<u64>,
    /// Asked of each repetition.
    pub where_: Option<Expr>,
}

/// Which of the paths between one first and one last node a path takes, the shortest
/// before any longer.
#[derive(Debug, Clone, PartialEq)]
pub enum PathSelector {
    /// This many paths: `SHORTEST k`, `ANY k`, `ANY SHORTEST`, `ANY`.
    Paths(Expr),
    /// All the paths of this many lengths: `SHORTEST k GROUPS`, `ALL SHORTEST`.
    Lengths(Expr),
}

/// What a node and a relationship must be for the session to see them, each as a name
/// and a condition on it; `None` where every one may be seen. The engine writes it for
/// a session that may not see all, and the parser never.
///
/// It is asked of every node and relationship the walk meets before anything else is:
/// one that may not be seen is not there. So a selector chooses among the paths the
/// session sees, and no condition of the statement is asked of a hidden node.
#[derive(Debug, Clone, PartialEq)]
pub struct PathSight {
    /// Of a node.
    pub node: Option<(String, Expr)>,
    /// Of a relationship.
    pub rel: Option<(String, Expr)>,
}

impl PathGroup {
    /// The names it binds, each to one node or one relationship inside it.
    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.start.var.iter().chain(self.hops.iter().flat_map(|(r, n)| r.var.iter().chain(n.var.iter())))
    }
}

impl PathMatch {
    /// Its parts in brackets.
    pub fn groups(&self) -> impl Iterator<Item = &PathGroup> {
        self.steps.iter().filter_map(|(step, _)| match step {
            PathStep::Group(g) => Some(g.as_ref()),
            PathStep::Hop(_) => None,
        })
    }

    /// The names it binds outside its repeated parts.
    pub fn own_names(&self) -> impl Iterator<Item = &String> {
        self.var.iter().chain(self.start.var.iter()).chain(self.steps.iter().flat_map(|(step, node)| {
            let rel = match step {
                PathStep::Hop(r) => r.var.as_ref(),
                PathStep::Group(_) => None,
            };
            rel.into_iter().chain(node.var.iter())
        }))
    }
}

/// An expression of a [`MatchPaths`], and the repeated part it stands in, whose names
/// are single there.
pub type PathExpr<'m> = (&'m Expr, Option<&'m PathGroup>);

impl MatchPaths {
    /// The names the clause binds: its paths', and each repeated part's as a list.
    pub fn binds(&self) -> impl Iterator<Item = &String> {
        self.paths.iter().flat_map(|p| p.own_names().chain(p.groups().flat_map(PathGroup::names)))
    }

    /// The maps of its nodes and relationships.
    pub fn maps(&self) -> Vec<PathExpr<'_>> {
        let mut out: Vec<PathExpr<'_>> = Vec::new();
        for p in &self.paths {
            out.extend(p.start.props.iter().map(|e| (e, None)));
            for (step, node) in &p.steps {
                match step {
                    PathStep::Hop(r) => out.extend(r.props.iter().map(|e| (e, None))),
                    PathStep::Group(g) => {
                        let g = g.as_ref();
                        out.extend(g.start.props.iter().map(|e| (e, Some(g))));
                        for (r, n) in &g.hops {
                            out.extend(r.props.iter().chain(n.props.iter()).map(|e| (e, Some(g))));
                        }
                    }
                }
                out.extend(node.props.iter().map(|e| (e, None)));
            }
        }
        out
    }

    /// Its conditions: each repeated part's, each path's own, and the clause's.
    pub fn wheres(&self) -> Vec<PathExpr<'_>> {
        fn each(r: &RelPattern) -> Option<&Expr> {
            r.each.as_ref().map(|(_, e)| e)
        }
        let mut out: Vec<PathExpr<'_>> = Vec::new();
        for p in &self.paths {
            for (step, _) in &p.steps {
                match step {
                    PathStep::Hop(r) => out.extend(each(r).map(|e| (e, None))),
                    PathStep::Group(g) => {
                        let g = g.as_ref();
                        out.extend(g.hops.iter().filter_map(|(r, _)| each(r)).chain(g.where_.iter()).map(|e| (e, Some(g))));
                    }
                }
            }
            out.extend(p.where_.iter().map(|e| (e, None)));
        }
        out.extend(self.where_.iter().map(|e| (e, None)));
        out
    }

    /// Every expression the statement wrote in it: its maps, its conditions and its
    /// selectors' counts. Not [`MatchPaths::seen`], which the engine wrote.
    pub fn exprs(&self) -> Vec<PathExpr<'_>> {
        let mut out = self.maps();
        out.extend(self.wheres());
        out.extend(self.paths.iter().filter_map(|p| match &p.selector {
            Some(PathSelector::Paths(k) | PathSelector::Lengths(k)) => Some((k, None)),
            None => None,
        }));
        out
    }
}

/// A projection item: `expr AS alias` (alias mandatory in WITH for
/// non-variables — enforced by the parser, because an unnamed column is
/// unreferenceable downstream).
#[derive(Debug, Clone, PartialEq)]
pub struct ProjItem {
    /// The expression.
    pub expr: Expr,
    /// The alias, if written.
    pub alias: Option<String>,
    /// The VERBATIM source text of the expression, captured by the parser and
    /// used as the column name when there is no alias (openCypher names an
    /// unaliased column by its exact source, preserving case/spacing/parens that
    /// a re-render cannot reproduce). `None` for synthetic items built by the
    /// engine's own rewrites, which fall back to a rendered name.
    pub text: Option<String>,
}

impl ProjItem {
    /// A synthetic projection item (no captured source text) — the constructor
    /// engine rewrites use so they need not spell out `text: None`.
    pub fn synthetic(expr: Expr, alias: Option<String>) -> ProjItem {
        ProjItem {
            expr,
            alias,
            text: None,
        }
    }
}

/// One ORDER BY key.
#[derive(Debug, Clone, PartialEq)]
pub struct OrderItem {
    /// The key expression.
    pub expr: Expr,
    /// Descending?
    pub desc: bool,
}

/// The shared projection body of RETURN and WITH.
#[derive(Debug, Clone, PartialEq)]
pub struct Projection {
    /// `DISTINCT`.
    pub distinct: bool,
    /// `*` — carry every variable. May be combined with items (`RETURN *, x`).
    pub star: bool,
    /// The items.
    pub items: Vec<ProjItem>,
    /// ORDER BY keys.
    pub order: Vec<OrderItem>,
    /// SKIP.
    pub skip: Option<Expr>,
    /// LIMIT.
    pub limit: Option<Expr>,
}

/// A SET clause item.
#[derive(Debug, Clone, PartialEq)]
pub enum SetItem {
    /// `n.prop = expr` — the target is the property chain's base + key.
    Prop {
        /// The base expression (usually a variable).
        base: Expr,
        /// The property name.
        key: String,
        /// The value.
        value: Expr,
    },
    /// `n = expr` — replace all properties.
    Replace {
        /// The variable.
        var: String,
        /// The map.
        value: Expr,
    },
    /// `n += expr` — merge properties.
    Merge {
        /// The variable.
        var: String,
        /// The map.
        value: Expr,
    },
    /// `n:Label1:Label2`.
    Labels {
        /// The variable.
        var: String,
        /// The labels.
        labels: Vec<String>,
    },
}

/// A REMOVE clause item.
#[derive(Debug, Clone, PartialEq)]
pub enum RemoveItem {
    /// `n.prop`.
    Prop {
        /// The base expression.
        base: Expr,
        /// The property name.
        key: String,
    },
    /// `n:Label`.
    Labels {
        /// The variable.
        var: String,
        /// The labels.
        labels: Vec<String>,
    },
}

/// `IN [[n] CONCURRENT] TRANSACTIONS [OF n ROWS] [ON ERROR ..] [REPORT STATUS AS s]` behind a
/// CALL's braces: its rows a batch a
/// transaction (ledger L-2211). Every expression of it is the statement's and no row's: the
/// parser takes none that reads the graph, and a name of a row is unknown to it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Batches {
    /// `CONCURRENT`: how many may run at once is said, here or by `at_once`.
    pub concurrent: bool,
    /// The `n` before `CONCURRENT`.
    pub at_once: Option<Expr>,
    /// `OF n ROWS`: the rows each transaction takes; `None` for Neo4j's default, 1,000.
    pub rows: Option<Expr>,
    /// `ON ERROR ..`: what becomes of the statement where a batch fails.
    pub on_error: OnError,
    /// `ON ERROR RETRY ..`: a batch another session's commit undid is tried again until the
    /// statement's time for it is up, and only then does `on_error` decide.
    pub retries: bool,
    /// The seconds of `RETRY [FOR] n SECONDS`; `None` for the default.
    pub retry_for: Option<Expr>,
    /// `REPORT STATUS AS s`: the name each row's batch is told by.
    pub status: Option<String>,
}

/// What a `CALL { .. } IN TRANSACTIONS` does with a batch that fails, which is
/// undone whole in every case: `ON ERROR ..`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnError {
    /// The statement ends with the error; the batches before it stand.
    #[default]
    Fail,
    /// Its rows go on, with null for what the body returns, and the next batch
    /// runs.
    Continue,
    /// Its rows go on so, and every row after them; no further batch runs.
    Break,
}

impl Batches {
    /// Every expression of it: what reads, checks or holds a clause's expressions reads, checks
    /// and holds these.
    pub fn exprs(&self) -> impl Iterator<Item = &Expr> {
        let Batches { concurrent: _, at_once, rows, on_error: _, retries: _, retry_for, status: _ } = self;
        at_once.iter().chain(rows).chain(retry_for)
    }

    /// [`Batches::exprs`], to be rewritten.
    pub fn exprs_mut(&mut self) -> impl Iterator<Item = &mut Expr> {
        let Batches { concurrent: _, at_once, rows, on_error: _, retries: _, retry_for, status: _ } = self;
        at_once.iter_mut().chain(rows).chain(retry_for)
    }
}

/// One clause.
#[derive(Debug, Clone, PartialEq)]
pub enum Clause {
    /// MATCH / OPTIONAL MATCH.
    Match {
        /// OPTIONAL?
        optional: bool,
        /// The pattern.
        pattern: Pattern,
        /// WHERE, if present.
        where_: Option<Expr>,
    },
    /// UNWIND expr AS var.
    Unwind {
        /// The list expression.
        expr: Expr,
        /// The introduced variable.
        alias: String,
    },
    /// WITH — projection plus optional WHERE.
    With {
        /// The projection.
        proj: Projection,
        /// WHERE after the projection.
        where_: Option<Expr>,
    },
    /// RETURN.
    Return {
        /// The projection.
        proj: Projection,
    },
    /// CREATE.
    Create {
        /// The pattern.
        pattern: Pattern,
    },
    /// MERGE, with its ON arms.
    Merge {
        /// The single path to merge. Its nodes' and relationships'
        /// properties are map literals: the parser refuses any other
        /// expression there ([`crate::ParseError::MergeParameterMap`]).
        path: PathPattern,
        /// ON CREATE SET items.
        on_create: Vec<SetItem>,
        /// ON MATCH SET items.
        on_match: Vec<SetItem>,
    },
    /// SET.
    Set {
        /// The items.
        items: Vec<SetItem>,
    },
    /// REMOVE.
    Remove {
        /// The items.
        items: Vec<RemoveItem>,
    },
    /// DELETE / DETACH DELETE.
    Delete {
        /// DETACH?
        detach: bool,
        /// What to delete.
        exprs: Vec<Expr>,
    },
    /// FOREACH (var IN expr | updates).
    Foreach {
        /// The bound variable.
        var: String,
        /// The list.
        source: Expr,
        /// The update clauses.
        updates: Vec<Clause>,
    },
    /// `USE NAMESPACE n`: the query it begins reads namespace `n` — the
    /// statement's own, a system namespace, or another of its tenant's. Only
    /// ever a query's first clause (federation, security milestone §7).
    Use {
        /// The namespace.
        namespace: u32,
    },
    /// `FINISH`: the statement ends here, everything before it done, and
    /// answers no row and no column. Only ever a statement's last clause, and
    /// only after a clause a statement could not end with: after an update it
    /// says nothing, and the parser leaves it out.
    Finish,
    /// CALL [(imports)] { subquery } [IN .. TRANSACTIONS ..].
    CallSubquery {
        /// The subquery.
        query: Box<Query>,
        /// `IN TRANSACTIONS` and what follows it; `None` for a CALL of the
        /// statement's own transaction.
        batches: Option<Box<Batches>>,
        /// The Cypher-5 scoped import list (`CALL (a, b) { … }`); empty for
        /// the classic form, which imports via WITH inside.
        imports: Vec<String>,
        /// `OPTIONAL CALL`: a row its body gives none for stays, with a null
        /// for each column the body returns, as after an `OPTIONAL MATCH`.
        optional: bool,
    },
    /// `MATCH (v…) SEARCH v IN (… INDEX name FOR expr …) [SCORE AS s]` —
    /// Cypher 25's search clause together with the MATCH it belongs to.
    /// Boxed: it is the largest clause and the rarest.
    Search(Box<Search>),
    /// `MATCH` of a pattern that repeats a part in brackets, or that chooses among its
    /// paths. A clause of its own, and boxed as a SEARCH is: whatever answers a
    /// [`Clause::Match`] never meets it.
    MatchPaths(Box<MatchPaths>),
    /// A clause with a label, a type or a property name chosen at run time,
    /// `(n:$($label))` ([`named`]). A clause of its own, as those are: none
    /// that reads a pattern meets one with a name it does not know. A run puts
    /// in the names its parameters give before anything else reads the
    /// statement, so what is left of these there takes a name from a row.
    Named(Box<NamedClause>),
    /// CALL proc.name(args) [YIELD a, b AS c] [WHERE …].
    CallProcedure {
        /// Dot-joined lower-cased name.
        name: String,
        /// Arguments.
        args: Vec<Expr>,
        /// YIELD items as (name, alias).
        yields: Vec<(String, Option<String>)>,
        /// WHERE after YIELD.
        where_: Option<Expr>,
    },
}

/// What follows a SHOW listing — Neo4j's
/// `YIELD {* | col [AS alias], …} [ORDER BY …] [SKIP n] [LIMIT n] [WHERE …]`
/// and the clauses after it, or a bare `WHERE …`. It runs as a query over the
/// listing's rows: the YIELD as a `WITH`, whose shape it shares.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ShowTail {
    /// `YIELD`'s columns as `(column, alias)`; `None` for `YIELD *`: every
    /// column, in the listing's order. Without a `YIELD` they are the few the
    /// listing then answers (`clause/catalogue.rs`).
    pub yields: Option<Vec<(String, Option<String>)>>,
    /// `ORDER BY`.
    pub order: Vec<OrderItem>,
    /// `SKIP`.
    pub skip: Option<Expr>,
    /// `LIMIT`.
    pub limit: Option<Expr>,
    /// `WHERE`.
    pub where_: Option<Expr>,
    /// The clauses after the YIELD (a RETURN, typically); empty when the
    /// yielded columns are the result.
    pub rest: Vec<Clause>,
}

impl ShowTail {
    /// Why this tail may not run, if it may not.
    ///
    /// A tail reshapes the listing it follows: `WITH`, `UNWIND` and `RETURN`
    /// over the listed rows, with their `WHERE`, `ORDER BY`, `SKIP` and
    /// `LIMIT`. Nothing in it reads or writes the graph — no pattern,
    /// procedure call, subquery or update, and no graph-dependent expression
    /// anywhere ([`Expr::has_subquery`]: `EXISTS {}`, `COUNT {}`, a pattern
    /// predicate or a pattern comprehension). A SHOW is judged everywhere as
    /// the read-only listing it is — by the Bolt server's authorization and
    /// read access mode, by the nested-run check, by the engine's access
    /// enforcer and column check — and a tail that could reach the graph
    /// would run past every one of those judgements. So would one that sends
    /// a text to an embedding provider. The parser refuses such
    /// a tail, and the engine holds a tail to this again before it runs it.
    pub fn refusal(&self) -> Option<&'static str> {
        let mut does = Effects::default();
        self.order.iter().for_each(|o| does.expr(&o.expr));
        [&self.skip, &self.limit, &self.where_].into_iter().for_each(|e| does.opt(e.as_ref()));
        self.rest.iter().for_each(|c| does.clause(c));
        if does.functions.contains("ai.text.embed") {
            return Some("a SHOW tail that sends nothing to an embedding provider: no ai.text.embed in a listing's tail");
        }
        let reads = |e: &Expr| e.has_subquery();
        let projects = |p: &Projection| {
            p.items.iter().any(|i| reads(&i.expr))
                || p.order.iter().any(|o| reads(&o.expr))
                || p.skip.as_ref().is_some_and(reads)
                || p.limit.as_ref().is_some_and(reads)
        };
        let mut graph = self.order.iter().any(|o| reads(&o.expr))
            || self.skip.as_ref().is_some_and(reads)
            || self.limit.as_ref().is_some_and(reads)
            || self.where_.as_ref().is_some_and(reads);
        for clause in &self.rest {
            graph |= match clause {
                Clause::With { proj, where_ } => projects(proj) || where_.as_ref().is_some_and(reads),
                Clause::Return { proj } => projects(proj),
                Clause::Unwind { expr, .. } => reads(expr),
                _ => {
                    return Some(
                        "a SHOW tail of WITH, UNWIND and RETURN only: a tail reshapes the listing, and \
                         reads and writes nothing of the graph",
                    );
                }
            };
        }
        graph.then_some(
            "a SHOW tail that reads nothing of the graph: no EXISTS or COUNT subquery, pattern \
             predicate or pattern comprehension in a listing's tail",
        )
    }
}

/// Which kind of index a [`Search`] asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchKind {
    /// `VECTOR INDEX`.
    Vector,
    /// `FULLTEXT INDEX`.
    Fulltext,
}

/// A comparison a filtered vector search applies INSIDE the index — the
/// operators Neo4j's `SEARCH … WHERE` allows: `=`, `<`, `>`, `<=`, `>=` and
/// `IN`, joined by AND.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterOp {
    /// `=`
    Eq,
    /// `<`
    Lt,
    /// `>`
    Gt,
    /// `<=`
    Le,
    /// `>=`
    Ge,
    /// `IN`
    In,
}

impl FilterOp {
    /// The operator for its Cypher spelling, or `None`.
    #[must_use]
    pub fn parse(s: &str) -> Option<FilterOp> {
        Some(match s.trim().to_ascii_uppercase().as_str() {
            "=" => FilterOp::Eq,
            "<" => FilterOp::Lt,
            ">" => FilterOp::Gt,
            "<=" => FilterOp::Le,
            ">=" => FilterOp::Ge,
            "IN" => FilterOp::In,
            _ => return None,
        })
    }
}

/// One predicate of a vector SEARCH's in-index WHERE: `v.<prop> <op> <operand>`,
/// with the binding variable's property always on the left (a reversed
/// comparison is flipped by the parser).
#[derive(Debug, Clone, PartialEq)]
pub struct SearchFilter {
    /// The property of the binding variable.
    pub prop: String,
    /// The comparison.
    pub op: FilterOp,
    /// What it is compared with, evaluated against the INPUT row; it never
    /// mentions the binding variable.
    pub operand: Expr,
}

/// Cypher 25's SEARCH clause, as Neo4j defines it, with the MATCH it
/// belongs to:
///
/// ```text
/// [OPTIONAL] MATCH (v:Label {…}) [WHERE …]
///   SEARCH v IN ({VECTOR|FULLTEXT} INDEX name FOR expr
///                [WHERE filter] [SKIP|OFFSET n] LIMIT k)
///   [SCORE AS score] [WHERE …]
/// ```
///
/// A CLAUSE, not a procedure call, on purpose: its OPTIONAL form keeps a
/// null row, a restricted session may run it where it may not call a
/// procedure, and a statement ending in it must still end in RETURN.
///
/// In place of the node a relationship may stand, `()-[r:T]->()`, between two
/// nodes the pattern says nothing of: `v` is then a relationship, found once
/// whichever way it is drawn, and the index is one over relationships.
///
/// Per input row the index answers its top `limit` for `query` among the
/// rows passing `filters` (tested inside the index); the MATCH's labels,
/// property map and WHERE clauses — before or after SEARCH, `post` holds
/// them all — then filter those rows, as Neo4j documents: they never widen
/// the search.
#[derive(Debug, Clone, PartialEq)]
pub struct Search {
    /// `OPTIONAL MATCH`: a row with nothing left binds nulls.
    pub optional: bool,
    /// Whether what it binds is a relationship, and no node.
    pub on_relationships: bool,
    /// The binding variable: the MATCH's single node, or its single
    /// relationship.
    pub var: String,
    /// The index kind.
    pub kind: SearchKind,
    /// The index name.
    pub index: String,
    /// The `FOR` expression, evaluated per input row; never mentions `var`.
    pub query: Expr,
    /// The in-index WHERE (vector searches only).
    pub filters: Vec<SearchFilter>,
    /// `SKIP` / `OFFSET` (fulltext searches only).
    pub skip: Option<Expr>,
    /// `LIMIT`: how many rows the index returns.
    pub limit: Expr,
    /// `SCORE AS`: the variable the score binds, if any.
    pub score: Option<String>,
    /// The post-filter: the MATCH's labels, or its type, and its properties,
    /// and both WHEREs.
    pub post: Option<Expr>,
}

impl Search {
    /// The variables the clause binds: the node or relationship, then the
    /// score.
    pub fn binds(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.var).chain(self.score.iter())
    }

    /// The expressions evaluated against each INPUT row, before the search:
    /// the query, the limit, the skip and the filter operands.
    pub fn input_exprs(&self) -> impl Iterator<Item = &Expr> {
        std::iter::once(&self.query)
            .chain(std::iter::once(&self.limit))
            .chain(self.skip.iter())
            .chain(self.filters.iter().map(|f| &f.operand))
    }
}

/// The body of an `EXISTS { … }` / `COUNT { … }` subquery expression.
#[derive(Debug, Clone, PartialEq)]
pub enum SubqueryBody {
    /// A bare pattern with an optional WHERE.
    Pattern {
        /// The pattern.
        pattern: Pattern,
        /// The filter.
        where_: Option<Expr>,
        /// Whether it was written as a pattern predicate, `WHERE (a)-->(b:B|C)`,
        /// and no `EXISTS { … }`. The parser writes one with a condition of its
        /// own as the EXISTS that holds it. It answers as that does, but may
        /// name no variable that is not bound already, as no pattern predicate
        /// may.
        bare: bool,
    },
    /// A full subquery.
    Query(SingleQuery),
}

/// The body of a `COLLECT { … }`, or of a `COUNT { … }` over a `UNION`: a
/// query whose every arm ends in a `RETURN` of named columns, and what is made
/// of its rows. Kept apart from [`SubqueryBody`], whose readers look for a
/// pattern they can answer another way: nothing answers this but a run.
#[derive(Debug, Clone, PartialEq)]
pub struct RowsBody {
    /// What the rows are made into.
    pub gives: Gives,
    /// The query. It writes nothing, and begins with no `USE`.
    pub query: Query,
}

/// What a subquery's rows are made into ([`RowsBody`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gives {
    /// `COLLECT`: the list of their one column's values, nulls among them.
    List,
    /// `COUNT`: how many there are.
    Count,
}

/// A single (non-UNION) query: clauses in order.
#[derive(Debug, Clone, PartialEq)]
pub struct SingleQuery {
    /// The clauses.
    pub clauses: Vec<Clause>,
}

/// A whole query.
#[derive(Debug, Clone, PartialEq)]
pub enum Query {
    /// No UNION.
    Single(SingleQuery),
    /// UNION arms. `all` applies uniformly — mixing `UNION` and `UNION ALL`
    /// is a parse refusal, as in Neo4j.
    Union {
        /// Keep duplicates?
        all: bool,
        /// The arms, in order.
        arms: Vec<SingleQuery>,
    },
}

/// A schema command — the DDL half of the surface (294 constraint sites in
/// the corpus, ~44 vector indexes).
#[derive(Debug, Clone, PartialEq)]
pub enum SchemaCmd {
    /// `CREATE VECTOR INDEX name FOR (n:Label) ON n.prop [WITH [n.a, …]]
    /// [OPTIONS {…}]`.
    CreateVectorIndex {
        /// The index name.
        name: String,
        /// `IF NOT EXISTS`.
        if_not_exists: bool,
        /// The labels, `FOR (n:A|B)` (Neo4j 2026): a node with ANY of them.
        /// A conjunction `FOR (n:A:B)` is a SYNTAX error in Cypher, and a real
        /// deployment's vector indexes silently failed on exactly that for
        /// months, so its refusal is load-bearing.
        labels: Vec<String>,
        /// The property.
        prop: String,
        /// The `WITH [n.a, …]` list: the ADDITIONAL properties a filtered
        /// search may test inside the index (Neo4j 2026.01). Empty without one.
        with: Vec<String>,
        /// The OPTIONS map, uninterpreted here.
        options: Option<Expr>,
        /// The relationship form, `FOR ()-[r:T|U]-()`: `labels` then holds
        /// relationship TYPES, and the index covers relationships of any of
        /// them (`db.index.vector.queryRelationships`).
        on_relationships: bool,
    },
    /// `CREATE FULLTEXT INDEX name FOR (n:L1|L2) ON EACH [n.p1, n.p2]
    /// [OPTIONS {…}]`.
    CreateFulltextIndex {
        /// The index name.
        name: String,
        /// `IF NOT EXISTS`.
        if_not_exists: bool,
        /// The labels (fulltext allows several, OR-combined).
        labels: Vec<String>,
        /// The properties.
        props: Vec<String>,
        /// The OPTIONS map, uninterpreted here.
        options: Option<Expr>,
        /// The relationship form, `FOR ()-[r:T|U]-()`: `labels` then holds
        /// relationship TYPES, and the index is over the relationships of any
        /// of them (`db.index.fulltext.queryRelationships`).
        on_relationships: bool,
    },
    /// `CREATE TRIGRAM INDEX <name> FOR (n:Label) ON (n.prop)`.
    ///
    /// One label and one property, unlike the fulltext form's lists. A trigram
    /// index is a per-property inverted structure; spanning several would make
    /// the write hook read the whole node on every write to any of them, which
    /// is the cost the fulltext index pays and this one does not need to.
    CreateTrigramIndex {
        /// The index's name.
        name: String,
        /// Whether `IF NOT EXISTS` was given.
        if_not_exists: bool,
        /// The label.
        label: String,
        /// The property.
        prop: String,
    },
    /// `CREATE SPARSE INDEX name [IF NOT EXISTS] FOR (n:Label) ON (n.prop)
    /// [WITH [n.a, …]] [OPTIONS {…}]` — Engram's inverted index over a SPARSE
    /// property (learned sparse retrieval, D8). `SPARSE` is a soft keyword:
    /// not reserved, so it stays a usable name everywhere else.
    CreateSparseIndex {
        /// The index's name.
        name: String,
        /// Whether `IF NOT EXISTS` was given.
        if_not_exists: bool,
        /// The label.
        label: String,
        /// The property holding SPARSE values.
        prop: String,
        /// The `WITH [n.a, …]` list: the additional properties a search may
        /// filter on inside the index, as a vector index declares them.
        with: Vec<String>,
        /// The OPTIONS map, uninterpreted here.
        options: Option<Expr>,
    },
    /// `CREATE POINT INDEX [name] [IF NOT EXISTS] FOR (n:Label) ON (n.prop)
    /// [OPTIONS {…}]`: a node's points by where they are.
    CreatePointIndex {
        /// The index's name, if given.
        name: Option<String>,
        /// Whether `IF NOT EXISTS` was given.
        if_not_exists: bool,
        /// The label.
        label: String,
        /// The property.
        prop: String,
        /// The OPTIONS map, uninterpreted here.
        options: Option<Expr>,
    },
    /// `CREATE LOOKUP INDEX …`, or a relationship `CREATE POINT INDEX …` or
    /// `CREATE TEXT INDEX …`: a Neo4j index Engram has nothing to build for.
    /// Read whole, so that running it refuses it by name with the reason
    /// rather than as a syntax error. (A node `CREATE TEXT INDEX` is a
    /// [`SchemaCmd::CreateTrigramIndex`].)
    CreateUnsupportedIndex {
        /// The index type, as Neo4j names it: `POINT`, `LOOKUP` or `TEXT`.
        kind: String,
        /// The index's name, if given.
        name: Option<String>,
        /// Whether it was declared over relationships.
        on_relationships: bool,
    },
    /// `CREATE [RANGE] INDEX [name] FOR (n:Label) ON (n.p…)` — or the
    /// relationship form `FOR ()-[r:TYPE]-() ON (r.p…)`.
    CreateRangeIndex {
        /// The index name, if given.
        name: Option<String>,
        /// `IF NOT EXISTS`.
        if_not_exists: bool,
        /// The label — or the relationship TYPE for the rel form.
        label: String,
        /// The properties.
        props: Vec<String>,
        /// Whether this indexes relationships rather than nodes.
        on_relationships: bool,
    },
    /// `CREATE CONSTRAINT [name] FOR (n:Label) REQUIRE n.prop IS UNIQUE|IS NOT NULL|IS :: T`,
    /// or the relationship form `FOR ()-[r:TYPE]-() REQUIRE r.prop IS …`.
    CreateConstraint {
        /// The constraint name, if given.
        name: Option<String>,
        /// `IF NOT EXISTS`.
        if_not_exists: bool,
        /// The label — or the relationship TYPE for the rel form.
        label: String,
        /// The properties — one for the plain forms, several for the
        /// composite `REQUIRE (a, b) IS UNIQUE` / `IS NODE KEY` forms.
        props: Vec<String>,
        /// What is required.
        kind: ConstraintKind,
        /// The type required: `Some` for [`ConstraintKind::Typed`], and for
        /// no other kind.
        of_type: Option<crate::types::constraint::PropertyType>,
        /// Whether this constrains relationships rather than nodes. The scope
        /// is carried all the way to enforcement — a rel constraint validated
        /// against the node population (or the reverse) would silently never
        /// fire, certifying an integrity rule that holds over the wrong set.
        on_relationships: bool,
    },
    /// `SHOW <subject> …` — parsed (it IS the language). INDEXES and
    /// CONSTRAINTS answer from the catalogue; every other subject refuses by
    /// name at execution until implemented.
    Show {
        /// The first word after SHOW (CONSTRAINTS, INDEXES, PROCEDURES…),
        /// or `INDEXES` for `SHOW VECTOR INDEXES` and its kind.
        subject: String,
        /// The index type a `SHOW <type> INDEXES` narrows to, upper-case
        /// (`VECTOR`, `RANGE`, `FULLTEXT`, …), or the kind a `SHOW <kind>
        /// CONSTRAINTS` does (`NODE KEY`, `clause/show_kinds.rs`); `None` for
        /// every one.
        kind: Option<String>,
        /// Whether anything followed the subject (YIELD/WHERE/RETURN…).
        tail: bool,
        /// The tail, parsed. `None` with `tail` set means it did not parse as
        /// one, and the executor must refuse rather than answer with the
        /// projection silently ignored.
        then: Option<Box<ShowTail>>,
    },
    /// `SHOW TRANSACTIONS` and `TERMINATE TRANSACTIONS`: asked of the server
    /// that runs them. A graph refuses it.
    Transactions(Box<crate::clause::TransactionsCmd>),
    /// `DROP INDEX name [IF EXISTS]`.
    DropIndex {
        /// The name.
        name: String,
        /// `IF EXISTS`.
        if_exists: bool,
    },
    /// `DROP CONSTRAINT name [IF EXISTS]`.
    DropConstraint {
        /// The name.
        name: String,
        /// `IF EXISTS`.
        if_exists: bool,
    },
}

/// What a constraint requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstraintKind {
    /// `IS UNIQUE` — null components exempt a row (Neo4j's rule).
    Unique,
    /// `IS NOT NULL` (existence).
    NotNull,
    /// `IS NODE KEY` — every property required AND the tuple unique.
    NodeKey,
    /// `IS :: T` — the property, where there is one, is of a type.
    Typed,
}

/// The kind of index a planner hint names: `USING INDEX`, which any kind
/// answers, or `USING RANGE INDEX` (`BTREE` alike), `TEXT INDEX`, `POINT
/// INDEX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexHintKind {
    /// `USING INDEX`: an index of any kind on the label and properties.
    Any,
    /// `USING RANGE INDEX` or `USING BTREE INDEX`.
    Range,
    /// `USING TEXT INDEX`.
    Text,
    /// `USING POINT INDEX`.
    Point,
}

/// A planner hint naming an index: `USING [kind] INDEX [SEEK] v:Label(p, …)`
/// ([`crate::index_hints`]). Engram's planner chooses its own seeks and runs
/// the statement without it; one naming an index the graph does not hold is
/// refused by name, as Neo4j refuses it (ledger L-2124).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexHint {
    /// The kind of index named.
    pub kind: IndexHintKind,
    /// The variable it names.
    pub var: String,
    /// The label, or a relationship's type, it names.
    pub label: String,
    /// The properties, in the order named.
    pub props: Vec<String>,
    /// Whether its MATCH gives the variable that label or type: its pattern,
    /// or a label predicate on the variable conjoined at its WHERE's top, as
    /// Neo4j reads a hint (ledger L-2144).
    pub on_pattern: bool,
    /// Whether the variable is a relationship in its MATCH's pattern, and
    /// `label` its type: the population, and the scope's dimension, the
    /// hint is judged in, as an index's are.
    pub on_relationships: bool,
    /// The namespace its MATCH reads, as the `USE NAMESPACE` opening its
    /// query, or a query around it, names: `None` for the statement's own.
    /// The hint is looked up in that namespace's graph, the one its arm runs
    /// on, under the session's scope there.
    pub namespace: Option<u32>,
}

impl std::fmt::Display for IndexHint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self.kind {
            IndexHintKind::Any => "",
            IndexHintKind::Range => "RANGE ",
            IndexHintKind::Text => "TEXT ",
            IndexHintKind::Point => "POINT ",
        };
        write!(f, "USING {kind}INDEX {}:{}({})", self.var, self.label, self.props.join(", "))
    }
}

/// Any statement: a query, or a schema command.
#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    /// A query.
    Query(Query),
    /// A schema command.
    Schema(SchemaCmd),
    /// An administrative statement — the security catalogue's DDL, run by
    /// the server's administration and never by the graph.
    Admin(crate::admin::AdminCmd),
}

impl Stmt {
    /// Whether it may wait to try a batch again: `CALL { .. } IN TRANSACTIONS ON ERROR RETRY`,
    /// which stands at a statement's own level alone.
    pub fn retries_its_batches(&self) -> bool {
        let Stmt::Query(Query::Single(q)) = self else {
            return false;
        };
        q.clauses.iter().any(|c| matches!(c, Clause::CallSubquery { batches: Some(b), .. } if b.retries))
    }

    /// Whether this statement CAN write — decided from its syntax, before
    /// it runs. `false` is a promise: no clause in it, at any nesting, is an
    /// updating clause, and no procedure it calls is one that mutates.
    /// Anything the predicate cannot vouch for answers `true`; the cost of a
    /// wrong `true` is a transaction begin, the cost of a wrong `false` is a
    /// write outside the transaction that should have carried it.
    pub fn may_write(&self) -> bool {
        match self {
            Stmt::Query(q) => q.may_write(),
            // DDL writes through its own path, directly, whether or not a
            // transaction is open — a transaction wrapped around it would
            // carry an empty write-set (nothing to validate, nothing a
            // ROLLBACK could undo) and buy only overhead. `false` here means
            // "run it plainly", exactly as it ran before statements became
            // transactions; it does NOT claim DDL is a read.
            Stmt::Schema(_) => false,
            // Administration writes the security catalogue through its own
            // capability, never through a graph transaction.
            Stmt::Admin(_) => false,
        }
    }
}

/// What a statement does to its graph, read from its syntax at every nesting
/// — a `CALL` body, a union arm, a `FOREACH`, an `EXISTS` or `COUNT`
/// subquery, a pattern comprehension (remediation plan H3). The server's
/// authorization asks the session for each thing this says the statement
/// needs, so a call or a delete nested anywhere is decided like one at the
/// top.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Effects {
    /// Every procedure it calls, by lower-cased, dot-joined name.
    pub procedures: std::collections::BTreeSet<String>,
    /// Every call, with the form of each argument: what an adapter needs to
    /// authorize a statement text a call runs (`engram.snapshot.run`) before
    /// it runs. In the order the walk meets them.
    pub calls: Vec<(String, Vec<ArgForm>)>,
    /// Whether it deletes: a `DELETE` or `DETACH DELETE`.
    pub deletes: bool,
    /// Whether it writes otherwise: a `CREATE`, `MERGE`, `SET` or `REMOVE`.
    pub writes: bool,
    /// Every function it calls, by lower-cased, dot-joined name: a lane that
    /// evaluates without the graph declines a statement calling one only the
    /// graph can answer (`elementid` over imported identities, ledger L-2348).
    pub functions: std::collections::BTreeSet<String>,
}

/// The form of one procedure argument, as far as it can be known before the
/// statement runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgForm {
    /// A string literal.
    Text(String),
    /// A parameter, by name.
    Param(String),
    /// Anything else: its value is known only as the statement runs.
    Other,
}

impl ArgForm {
    fn of(e: &Expr) -> ArgForm {
        match e {
            Expr::Str(s) => ArgForm::Text(s.clone()),
            Expr::Param(p) => ArgForm::Param(p.clone()),
            _ => ArgForm::Other,
        }
    }
}

impl Effects {
    fn query(&mut self, q: &Query) {
        match q {
            Query::Single(s) => self.single(s),
            Query::Union { arms, .. } => arms.iter().for_each(|a| self.single(a)),
        }
    }

    fn single(&mut self, q: &SingleQuery) {
        q.clauses.iter().for_each(|c| self.clause(c));
    }

    fn clause(&mut self, c: &Clause) {
        match c {
            Clause::Match { pattern, where_, .. } => {
                self.pattern(pattern);
                self.opt(where_.as_ref());
            }
            Clause::Unwind { expr, .. } => self.expr(expr),
            Clause::With { proj, where_ } => {
                self.projection(proj);
                self.opt(where_.as_ref());
            }
            Clause::Return { proj } => self.projection(proj),
            Clause::Create { pattern } => {
                self.writes = true;
                self.pattern(pattern);
            }
            Clause::Merge { path, on_create, on_match } => {
                self.writes = true;
                self.path(path);
                on_create.iter().chain(on_match).for_each(|i| self.set_item(i));
            }
            Clause::Set { items } => {
                self.writes = true;
                items.iter().for_each(|i| self.set_item(i));
            }
            Clause::Remove { items } => {
                self.writes = true;
                for i in items {
                    if let RemoveItem::Prop { base, .. } = i {
                        self.expr(base);
                    }
                }
            }
            Clause::Delete { exprs, .. } => {
                self.deletes = true;
                exprs.iter().for_each(|e| self.expr(e));
            }
            Clause::Foreach { source, updates, .. } => {
                self.expr(source);
                updates.iter().for_each(|u| self.clause(u));
            }
            Clause::Use { .. } | Clause::Finish => {}
            // A SEARCH reads its index; what it evaluates is its query, its
            // in-index filters' operands, its window and its post-filter.
            Clause::Search(s) => {
                self.expr(&s.query);
                s.filters.iter().for_each(|f| self.expr(&f.operand));
                self.opt(s.skip.as_ref());
                self.expr(&s.limit);
                self.opt(s.post.as_ref());
            }
            Clause::MatchPaths(m) => m.exprs().into_iter().for_each(|(e, _)| self.expr(e)),
            Clause::Named(n) => {
                n.places.iter().for_each(|p| self.expr(&p.name));
                self.procedures.extend(n.called.map(str::to_string));
                self.clause(&n.clause);
            }
            Clause::CallSubquery { query, batches, .. } => {
                self.query(query);
                batches.iter().flat_map(|b| b.exprs()).for_each(|e| self.expr(e));
            }
            Clause::CallProcedure { name, args, where_, .. } => {
                self.procedures.insert(name.clone());
                self.calls.push((name.clone(), args.iter().map(ArgForm::of).collect()));
                args.iter().for_each(|a| self.expr(a));
                self.opt(where_.as_ref());
            }
        }
    }

    fn set_item(&mut self, i: &SetItem) {
        match i {
            SetItem::Prop { base, value, .. } => {
                self.expr(base);
                self.expr(value);
            }
            SetItem::Replace { value, .. } | SetItem::Merge { value, .. } => self.expr(value),
            SetItem::Labels { .. } => {}
        }
    }

    fn projection(&mut self, p: &Projection) {
        // `reads`: what the statement asks, and no `count` that nobody wrote.
        p.items.iter().for_each(|i| self.expr(i.reads()));
        p.order.iter().for_each(|o| self.expr(&o.expr));
        self.opt(p.skip.as_ref());
        self.opt(p.limit.as_ref());
    }

    fn pattern(&mut self, p: &Pattern) {
        p.paths.iter().for_each(|x| self.path(x));
    }

    fn path(&mut self, p: &PathPattern) {
        self.opt(p.start.props.as_ref());
        for (r, n) in &p.hops {
            self.opt(r.props.as_ref());
            if let Some((_, e)) = &r.each {
                self.expr(e);
            }
            self.opt(n.props.as_ref());
        }
    }

    fn opt(&mut self, e: Option<&Expr>) {
        if let Some(e) = e {
            self.expr(e);
        }
    }

    /// Exhaustive on purpose: a new expression that can hold a subquery must
    /// say so here, or a call inside it would go unasked.
    fn expr(&mut self, e: &Expr) {
        match e {
            Expr::Null
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Float(_)
            | Expr::Str(_)
            | Expr::Param(_)
            | Expr::Var(_) => {}
            Expr::List(xs) => xs.iter().for_each(|x| self.expr(x)),
            Expr::Call { name, args, .. } => {
                self.functions.insert(name.clone());
                args.iter().for_each(|x| self.expr(x));
            }
            Expr::Map(kv) => kv.iter().for_each(|(_, x)| self.expr(x)),
            Expr::Prop(a, _) | Expr::Not(a) | Expr::Neg(a) => self.expr(a),
            Expr::IsNull { of, .. } | Expr::HasLabels { of, .. } => self.expr(of),
            Expr::Index(a, b)
            | Expr::Bin(_, a, b)
            | Expr::And(a, b)
            | Expr::Or(a, b)
            | Expr::Xor(a, b)
            | Expr::In(a, b) => {
                self.expr(a);
                self.expr(b);
            }
            Expr::Slice { of, from, to } => {
                self.expr(of);
                self.opt(from.as_deref());
                self.opt(to.as_deref());
            }
            Expr::Case { subject, arms, otherwise } => {
                self.opt(subject.as_deref());
                for (w, t) in arms {
                    self.expr(w);
                    self.expr(t);
                }
                self.opt(otherwise.as_deref());
            }
            Expr::ListComp { source, filter, map, .. } => {
                self.expr(source);
                self.opt(filter.as_deref());
                self.opt(map.as_deref());
            }
            Expr::Reduce { init, source, step, .. } => {
                self.expr(init);
                self.expr(source);
                self.expr(step);
            }
            Expr::ListPredicate { source, filter, .. } => {
                self.expr(source);
                self.expr(filter);
            }
            Expr::MapProjection { of, items } => {
                self.expr(of);
                for it in items {
                    if let crate::ast::MapProjectionItem::Entry(_, x) = it {
                        self.expr(x);
                    }
                }
            }
            Expr::PatternPredicate(path) => self.path(path),
            Expr::PatternComp { path, filter, map } => {
                self.path(path);
                self.opt(filter.as_deref());
                self.expr(map);
            }
            Expr::ExistsSub(body) | Expr::CountSub(body) => match body.as_ref() {
                SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                    self.pattern(pattern);
                    self.opt(where_.as_ref());
                }
                SubqueryBody::Query(q) => self.single(q),
            },
            Expr::RowsSub(body) => self.query(&body.query),
        }
    }
}

impl Stmt {
    /// What this statement does to its graph ([`Effects`]): nothing for a
    /// schema command or an administrative statement, which are decided by
    /// what they are.
    pub fn effects(&self) -> Effects {
        match self {
            Stmt::Query(q) => q.effects(),
            Stmt::Schema(_) | Stmt::Admin(_) => Effects::default(),
        }
    }
}

impl Effects {
    /// Whether an embedding provider is among what it calls.
    pub fn asks_a_provider(&self) -> bool {
        self.functions.contains("ai.text.embed") || self.procedures.contains("ai.text.embedbatch")
    }
}

/// [`Expr::asks_a_provider`] of a subquery, a pattern predicate or a pattern
/// comprehension: of everything it holds.
pub(crate) fn subquery_asks_a_provider(e: &Expr) -> bool {
    counted!("cypher.a subquery's names were gathered to tell whether it asks a provider");
    let mut does = Effects::default();
    does.expr(e);
    does.asks_a_provider()
}

/// Whether a subquery, a pattern predicate or a pattern comprehension calls
/// `rand()` or `randomUUID()` anywhere in it: [`Expr::draws`] of what it
/// holds. False for any other expression.
pub(crate) fn subquery_draws(e: &Expr) -> bool {
    match e {
        Expr::ExistsSub(body) | Expr::CountSub(body) => match body.as_ref() {
            SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                pattern.paths.iter().any(PathPattern::draws) || where_.as_ref().is_some_and(Expr::draws)
            }
            SubqueryBody::Query(q) => q.draws(),
        },
        Expr::RowsSub(body) => body.query.arms().iter().any(SingleQuery::draws),
        Expr::PatternPredicate(path) => path.draws(),
        Expr::PatternComp { path, filter, map } => {
            path.draws() || filter.as_deref().is_some_and(Expr::draws) || map.draws()
        }
        _ => false,
    }
}

impl PathPattern {
    /// Whether an inline map or a hop's own predicate draws ([`Expr::draws`]).
    pub fn draws(&self) -> bool {
        self.start.props.as_ref().is_some_and(Expr::draws)
            || self.hops.iter().any(|(r, n)| {
                r.props.as_ref().is_some_and(Expr::draws)
                    || r.each.as_ref().is_some_and(|(_, e)| e.draws())
                    || n.props.as_ref().is_some_and(Expr::draws)
            })
    }
}

impl Projection {
    /// Whether an item, a sort key, the SKIP or the LIMIT draws.
    pub fn draws(&self) -> bool {
        self.items.iter().any(|i| i.expr.draws())
            || self.order.iter().any(|o| o.expr.draws())
            || self.skip.as_ref().is_some_and(Expr::draws)
            || self.limit.as_ref().is_some_and(Expr::draws)
    }
}

impl Clause {
    /// Whether anything this clause evaluates draws ([`Expr::draws`]). The
    /// clauses of a read allocate nothing: this is asked of every statement.
    pub fn draws(&self) -> bool {
        match self {
            Clause::Match { pattern, where_, .. } => {
                pattern.paths.iter().any(PathPattern::draws) || where_.as_ref().is_some_and(Expr::draws)
            }
            Clause::Unwind { expr, .. } => expr.draws(),
            Clause::With { proj, where_ } => proj.draws() || where_.as_ref().is_some_and(Expr::draws),
            Clause::Return { proj } => proj.draws(),
            other => {
                let does = other.effects();
                does.functions.contains("rand")
                    || does.functions.contains("randomuuid")
                    // Read as often as it stands there, and never kept.
                    || does.procedures.contains(crate::clause::LOAD_CSV)
            }
        }
    }
}

impl SingleQuery {
    /// Whether any clause draws ([`Clause::draws`]).
    pub fn draws(&self) -> bool {
        self.clauses.iter().any(Clause::draws)
    }
}

impl Clause {
    /// What this clause does, at every nesting ([`Effects`]).
    pub fn effects(&self) -> Effects {
        let mut e = Effects::default();
        e.clause(self);
        e
    }
}

impl SingleQuery {
    /// What this part of a query does, at every nesting ([`Effects`]).
    pub fn effects(&self) -> Effects {
        let mut e = Effects::default();
        e.single(self);
        e
    }
}

impl Query {
    /// What this query does to its graph, at every nesting ([`Effects`]).
    pub fn effects(&self) -> Effects {
        let mut e = Effects::default();
        e.query(self);
        e
    }

    /// The single procedure call this query is, when it is nothing else —
    /// `CALL p(…) [YIELD …] [WHERE …]`, optionally followed by one `RETURN` —
    /// so a procedure that acts on the whole server can be called by a
    /// session bound to no graph.
    pub fn lone_call(&self) -> Option<&str> {
        let Query::Single(q) = self else {
            return None;
        };
        match q.clauses.as_slice() {
            [Clause::CallProcedure { name, .. }] | [Clause::CallProcedure { name, .. }, Clause::Return { .. }] => {
                Some(name)
            }
            _ => None,
        }
    }

    /// Every namespace a `USE NAMESPACE` in this query names, in its first
    /// clause, a union arm's, or a `CALL` body's at any depth.
    pub fn namespaces_used(&self) -> std::collections::BTreeSet<u32> {
        let mut out = std::collections::BTreeSet::new();
        self.collect_uses(&mut out);
        out
    }

    fn collect_uses(&self, out: &mut std::collections::BTreeSet<u32>) {
        let arms: &[SingleQuery] = match self {
            Query::Single(q) => std::slice::from_ref(q),
            Query::Union { arms, .. } => arms,
        };
        for q in arms {
            for c in &q.clauses {
                match c {
                    Clause::Use { namespace } => {
                        out.insert(*namespace);
                    }
                    Clause::CallSubquery { query, .. } => query.collect_uses(out),
                    _ => {}
                }
            }
        }
    }

    /// Its arms in order: the one query, or a union's.
    pub fn arms(&self) -> &[SingleQuery] {
        match self {
            Query::Single(q) => std::slice::from_ref(q),
            Query::Union { arms, .. } => arms,
        }
    }

    /// See [`Stmt::may_write`].
    pub fn may_write(&self) -> bool {
        match self {
            Query::Single(q) => q.may_write(),
            Query::Union { arms, .. } => arms.iter().any(SingleQuery::may_write),
        }
    }
}

impl SingleQuery {
    /// See [`Stmt::may_write`].
    pub fn may_write(&self) -> bool {
        self.clauses.iter().any(Clause::may_write)
    }
}

impl Clause {
    /// See [`Stmt::may_write`]. A `CALL { … }` subquery answers for its
    /// body; a procedure call answers `false` only for the read-only
    /// families (`db.index.*` lookups, the schema listings) — every other
    /// procedure is treated as a writer, including all of `apoc.*`.
    pub fn may_write(&self) -> bool {
        match self {
            Clause::Match { .. }
            | Clause::Search(_)
            | Clause::MatchPaths(_)
            | Clause::Unwind { .. }
            | Clause::With { .. }
            | Clause::Use { .. }
            | Clause::Finish
            | Clause::Return { .. } => false,
            Clause::Create { .. }
            | Clause::Merge { .. }
            | Clause::Set { .. }
            | Clause::Remove { .. }
            | Clause::Delete { .. }
            | Clause::Foreach { .. } => true,
            Clause::CallSubquery { query, .. } => query.may_write(),
            Clause::Named(n) => n.clause.may_write(),
            Clause::CallProcedure { name, .. } => !procedure_is_read_only(name),
        }
    }
}

/// Whether a procedure leaves the graph unchanged, by (lower-cased,
/// dot-joined) name.
///
/// This used to be a hand-kept allow-list of names and two PREFIXES, which is
/// a classification by spelling: anything under `db.index.` counted as
/// read-only whether it existed or not, so a future
/// `db.index.fulltext.createNodeIndex` would have been admitted to a read
/// transaction by its ancestors' name. It also listed `db.info`, which has no
/// implementation at all — it parsed, passed the check, and then refused at
/// run time.
///
/// The catalogue answers instead, from the same declaration the interpreter
/// dispatches on, so a procedure cannot be classified one way and implemented
/// another. **An unknown name is not read-only** — the same fail-closed
/// direction the allow-list had, now for the whole surface rather than for
/// whatever the list happened to omit.
fn procedure_is_read_only(name: &str) -> bool {
    engram_proc::is_read_only(name)
}
