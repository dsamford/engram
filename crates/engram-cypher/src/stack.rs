//! The statement's stack budget — what the parser refuses so that everything
//! it ACCEPTS can be run.
//!
//! # The contract
//!
//! Any statement the parser accepts can be parsed, executed and dropped on a
//! thread with [`MIN_PARSER_STACK_BYTES`](crate::MIN_PARSER_STACK_BYTES) of
//! stack. A stack overflow is not a panic: it aborts the PROCESS, every session
//! with it, and nothing at the session boundary can catch it. The statement
//! text arrives from the wire, so the only place that can keep the contract is
//! the one that decides what a statement IS.
//!
//! # Why one budget rather than one limit per construct
//!
//! The first defence was a limit on expression NESTING
//! ([`MAX_EXPR_DEPTH`](crate::parser::MAX_EXPR_DEPTH)), and it was sized
//! against the parser's own recursion. That left every other recursion in the
//! engine without a bound, and each was a dead process:
//!
//! | what recursed                                | per unit, DEBUG | died at (4 MiB, debug) | died at (4 MiB, release) |
//! |----------------------------------------------|----------------:|-----------------------:|-------------------------:|
//! | evaluating one more expression level         |        ~37 KiB  | 109 operators in a row |                    2,830 |
//! | `MATCH` after `MATCH` (streamed, so nested)  |        ~49 KiB  |             82 clauses |                      579 |
//! | `OPTIONAL MATCH` after `OPTIONAL MATCH`      |        ~62 KiB  |             64 clauses |                      403 |
//! | `WITH` / `UNWIND` after one another          |     13–18 KiB   |            303 clauses |                    2,519 |
//! | comma-separated one-hop paths in one `MATCH` |  ~1.7 KiB a PAIR|               49 paths |                        — |
//! | one more hop in a path bound to a variable   |        ~14 KiB  |               272 hops |                    1,304 |
//! | one more hop in an anonymous path            |         ~4 KiB  |             1,177 hops |                        — |
//! | `CALL { CALL { … } }`, in the PARSER         |        ~24 KiB  |             177 levels |                    1,304 |
//! | `FOREACH (… | FOREACH (… | …))`, the same    |        ~22 KiB  |             192 levels |                    1,524 |
//!
//! (Measured on 2026-10-01, rustc 1.95.0, x86-64 Windows, by running each
//! shape at growing sizes in a process of its own until the process died. The
//! release column is the same measurement on an optimised build, which is what
//! a deployment runs: every row of it is a statement of a few kilobytes that
//! killed the server.)
//!
//! `1 + 1 + 1 + …` is the first row. The ladder parses it iteratively, so the
//! nesting limit never saw it — but it built a LEFT-DEEP tree one level per
//! operator, and everything that walks an expression recurses once per level:
//! the evaluator, the planner's passes, `Clone` (1.8 KiB a level in debug) and
//! `Drop` itself (160 bytes a level, 26,000 operators). A 5,000-term chain,
//! which the hostile suite asserted PARSES, could not be evaluated, cloned or
//! — a few times longer — even dropped.
//!
//! These are not independent. They are frames on ONE stack, and they stack: a
//! statement's clauses stream into one another, so the tenth `MATCH` runs
//! inside the nine before it; its pattern recurses per hop inside that; its
//! `WHERE` is evaluated inside the deepest hop; and an `EXISTS { … }` in that
//! `WHERE` starts the whole thing again one query further in. A limit per
//! construct cannot be both generous and safe, because the worst accepted
//! statement spends every limit at once: sixty-four nested expression levels
//! take 2.4 of the 4 MiB and forty `OPTIONAL MATCH` clauses take another 2.4
//! — two statements the declared stack runs, and one it does not.
//! So the bound is on the SUM: the parser estimates, as it parses,
//! the stack the statement will need, in bytes, from the measured weights
//! below, and refuses a statement whose estimate passes
//! [`MAX_STATEMENT_STACK_BYTES`]. A statement that spends little on one
//! construct may spend more on another, which is what real statements do.
//!
//! # The model
//!
//! Two running figures, both in bytes of an unoptimised build's stack:
//!
//! * [`Parser::tall`](crate::parser::Parser) — the most that EVALUATING any one
//!   expression parsed so far would need. A maximum: one expression is
//!   evaluated at a time, and its frames are gone before the next one's.
//! * [`Parser::held`](crate::parser::Parser) — what the clauses and patterns
//!   parsed so far keep occupied WHILE what follows them runs. A sum.
//!
//! A query's estimate is `held + tall`. A query nested in another — a
//! `CALL { … }` body, a `FOREACH` body, an `EXISTS { … }` / `COUNT { … }`
//! subquery, a pattern predicate or comprehension — is estimated on its own
//! and then counts, with [`STACK_PER_NESTED_QUERY`] on top, as part of the
//! expression or clause that contains it.
//!
//! A statement is also charged for the expressions the INTERPRETER builds from
//! it, which are in no tree the parser made: the predicate that keeps the
//! relationships of comma-separated paths apart ([`STACK_PER_REL_PAIR`]), the
//! conjunction of an equality per key that a pattern property map becomes
//! (`Parser::conjoined`), the test per label that `n:A:B` becomes. Every such
//! chain is joined SHALLOW (`Expr::join`: a balanced tree, `log2` of its
//! operands tall), so what there is to charge is a handful of levels and not
//! one per operand; a pass that folded its operands into a left-deep tree
//! instead built, from a `WHERE` the parser had estimated at thirteen levels,
//! one five thousand deep.
//!
//! And the charge never FALLS as a statement grows: a chain long enough to be
//! built shallow is charged at least what the longest chain built as written
//! is ([`CHAIN_SPINE_MAX`]), so nothing refused is accepted by adding to it.
//!
//! Debug weights are used on purpose. They are several times the release ones
//! (the evaluator's frame is 37 KiB unoptimised and 1.5 KiB optimised), so the
//! estimate is conservative for a deployed build by that factor; but the suite
//! runs unoptimised, a parser that accepted a different language in the two
//! builds would make every test of it a test of something else, and the
//! declared stack exists precisely so the unoptimised build is safe.
//!
//! # What the estimate does not cover
//!
//! Depth that only exists at RUN time — a value nested by a `reduce` step — is
//! the evaluator's to bound (`eval::MAX_VALUE_DEPTH`); the parser cannot see
//! it. And the weights are measurements of the plans this engine chooses
//! today: `tests/the_deepest_statement_of_every_shape_is_answered_not_a_crash`
//! in `engram-graph` runs the deepest accepted statement of each shape on the
//! declared stack, so a frame that grows past its weight fails a test rather
//! than a server.

use crate::ast::{BinOp, Expr};
use crate::parser::{ParseError, Parser};
use crate::stmt::PathPattern;

/// The most stack, in bytes, a statement may be estimated to need.
///
/// Three quarters of [`MIN_PARSER_STACK_BYTES`](crate::MIN_PARSER_STACK_BYTES).
/// The quarter left over — 1 MiB — is for what the estimate does not model:
/// the frames between the thread's entry and the statement (a Bolt session's
/// are about 150 KiB unoptimised), a scalar function's own frame at the leaf of
/// an expression, and the difference between the plan a shape was measured
/// under and the plan it gets.
///
/// It cannot be much lower without refusing what the engine already answered:
/// 64 nested lists — the nesting limit, and 24 more than the openCypher TCK's
/// deepest literal — evaluate in 2.5 MiB.
pub(crate) const MAX_STATEMENT_STACK_BYTES: u32 = 3 * 1024 * 1024;

/// One more level of an expression's tree: one frame of the evaluator.
///
/// Measured: between 36.6 KiB (a call, a `CASE`, a map, `NOT`) and 37.9 KiB (a
/// list literal, whose elements are evaluated through an iterator's frames
/// too) per level, as the slope between the deepest survivor on a 1 MiB stack
/// and on a 2 MiB one.
pub(crate) const STACK_PER_EXPR_LEVEL: u32 = 40 * 1024;

/// A query run inside another, on top of what the query itself needs: the
/// interpreter's frames between the expression or clause that starts it and
/// its first clause.
///
/// Measured: 22.8 KiB per level of `CALL (v) { … }`, 21.3 KiB per `FOREACH`
/// body, about 20 KiB per `EXISTS { MATCH … }` (56.9 KiB a level, of which
/// 36.6 is the evaluator's frame for the predicate) and 6 KiB per pattern
/// comprehension (42.7 a level, likewise). The `MATCH` such a body holds is
/// charged separately, so those two are charged high.
pub(crate) const STACK_PER_NESTED_QUERY: u32 = 24 * 1024;

/// A `MATCH` or `OPTIONAL MATCH` clause, before its hops: the clauses after it
/// run inside its row loop.
///
/// Measured: 48.8 KiB per `MATCH (n:P {id: 0})`, with or without a `WHERE`
/// and whether or not it binds a new variable.
pub(crate) const STACK_PER_MATCH: u32 = 52 * 1024;

/// One hop of a path pattern: the expansion recurses per hop, and what follows
/// the pattern runs inside the last.
///
/// Measured: 14.3 KiB per hop when the path is bound to a variable, when the
/// match is optional or when the hop is variable-length; 3.8 KiB per hop of an
/// anonymous required path, 4.3 with a `WHERE` over its nodes. Charged at the
/// dearest, because the parser does not know which executor a path will get —
/// and 62.1 KiB measured per `MATCH (a)-[:T]->(b)` clause is this plus
/// [`STACK_PER_MATCH`].
pub(crate) const STACK_PER_HOP: u32 = 15 * 1024;

/// A clause that projects or unwinds rows — `WITH`, `UNWIND`, `RETURN`, a
/// procedure `CALL`, a `CALL { … }` (on top of what its body needs): what
/// follows it runs inside its row loop.
///
/// Measured: 13.2 KiB per `WITH v` and per `UNWIND [1] AS x`, and 18.3 KiB
/// per `WITH` that aggregates, sorts or de-duplicates (`WITH count(v) AS v`,
/// `WITH DISTINCT v`, `WITH v ORDER BY v LIMIT 5`). Charged at the dearest.
///
/// The clauses that WRITE — `CREATE`, `MERGE`, `SET`, `REMOVE`, `DELETE`,
/// `FOREACH` — are not charged: the interpreter materialises their rows
/// rather than streaming through them, and 20,000 of each in one statement
/// were measured to run on the declared stack. So were 2,500 procedure calls,
/// which are charged anyway, because that they do not nest is a property of
/// one plan and not of the clause.
pub(crate) const STACK_PER_CLAUSE: u32 = 20 * 1024;

/// One pair of relationship patterns in different comma-separated paths of
/// one `MATCH`: the interpreter keeps each pair apart with a predicate of its
/// own (`enforce_clause_rel_uniqueness`), conjoined — a tree the INTERPRETER
/// builds, which the parser never sees, and then clones.
///
/// When this was measured that tree was a level per pair. It is joined
/// shallow now (`Expr::join`, as every chain the interpreter builds is), so
/// the weight is more than the tree costs to walk; it is left as measured,
/// because the predicates are still one per pair to build, clone and test
/// on every row, and no smaller figure has been measured.
///
/// Measured: `MATCH (a0)-[:T]->(b0), (a1)-[:T]->(b1), …` survived 34 paths on
/// a 2 MiB stack and 49 on the declared 4 MiB — 561 pairs and 1,176, so about
/// 1.7 KiB a pair between them, which is what cloning one level of an
/// expression costs unoptimised (1.8 KiB). The growth is in the PAIRS: the
/// paths themselves, without a relationship to keep apart, cost a `MATCH`
/// each and no more (80 on the declared stack).
pub(crate) const STACK_PER_REL_PAIR: u32 = 2 * 1024;

/// How many operators a chain keeps as the left-deep tree it was written as.
///
/// `a AND b AND c` is `And(And(a, b), c)`: one level of tree, and so one frame
/// of everything that walks it, per operator. Up to this many, the tree is
/// built exactly as it always was — the shape the planner's recognisers were
/// written against — and is charged a level per operator. Past it, the chain is
/// built SHALLOW instead (see `Parser::join` and `Parser::fold`), because a
/// long chain is long and not deep: 5,000 conjuncts are thirteen levels of a
/// balanced tree.
///
/// Ten is the longest chain in the corpus: of the 7,250 distinct statements
/// in the vendored openCypher TCK, the benchmark catalogues and this
/// repository's suites (surveyed 2026-10-01, and counted in
/// `tests/a_long_operator_chain_is_built_shallow_not_refused.rs`), the longest
/// connective chain is ten operators (`Boolean1.feature`) and the longest
/// arithmetic one four. So every chain anyone has written is still the tree
/// it always was, and nothing longer is.
///
/// It was 32, and that made the budget NON-MONOTONIC: a chain of thirty-two
/// operators was charged thirty-two levels (1.25 MiB) and one of thirty-three
/// six, so a statement was refused for thirty-three groups of thirty-three
/// terms and accepted for thirty-four of thirty-four. Two things close that.
/// The spine is short, so the most a short chain can cost is 400 KiB. And a
/// long chain is charged AT LEAST what the longest short one is
/// ([`Parser::long_chain`]): past the spine the charge can only grow with
/// the chain, so whatever the budget refuses it goes on refusing.
pub(crate) const CHAIN_SPINE_MAX: usize = 10;

/// Join the operands of one associative chain, in order: left-deep while the
/// chain is at most `spine` operators long, BALANCED past it.
///
/// This is the one place the shape of a chain is decided. The parser joins
/// what a statement writes through it (`Parser::join`, carrying each
/// operand's stack estimate beside it, with [`CHAIN_SPINE_MAX`] for `spine`),
/// and every pass that takes a chain apart and puts it back together joins
/// through it again ([`Expr::join`](crate::ast::Expr::join), with no spine
/// at all) — because a pass that re-joined with a plain fold rebuilt the
/// left-deep tree the parser had just avoided, a level per operand, and the
/// statement that parsed shallow overflowed the stack when it was evaluated.
///
/// The balanced tree is built by pairing neighbours, round after round. Each
/// round halves the row and keeps the operands in source order, so the
/// leaves of the finished tree read left to right exactly as the chain was
/// given: `⌈log2 n⌉` levels for `n` operands, thirteen for 5,000.
///
/// `None` for no operands; the operand itself for one.
pub(crate) fn join_chain<T>(
    terms: Vec<T>,
    spine: usize,
    mut pair: impl FnMut(T, T) -> T,
) -> Option<T> {
    if terms.len() <= spine + 1 {
        return terms.into_iter().reduce(pair);
    }
    let mut row = terms;
    while row.len() > 1 {
        let mut next = Vec::with_capacity(row.len().div_ceil(2));
        let mut operands = row.into_iter();
        while let Some(left) = operands.next() {
            next.push(match operands.next() {
                Some(right) => pair(left, right),
                None => left,
            });
        }
        row = next;
    }
    row.pop()
}

/// How many operands the interpreter conjoins from the property maps of
/// `paths`: an equality per key of every node and relationship map, and the
/// `WHERE` they are joined to as one more. None when no pattern has a map.
pub(crate) fn conjoined_terms<'a>(paths: impl IntoIterator<Item = &'a PathPattern>) -> usize {
    let keys = |props: &Option<Expr>| match props {
        Some(Expr::Map(entries)) => entries.len(),
        _ => 0,
    };
    let mut terms = 0usize;
    for path in paths {
        terms = terms.saturating_add(keys(&path.start.props));
        for (rel, node) in &path.hops {
            terms = terms.saturating_add(keys(&rel.props)).saturating_add(keys(&node.props));
        }
    }
    if terms == 0 { 0 } else { terms.saturating_add(1) }
}

/// The function a long arithmetic chain is folded by — see `Parser::fold`.
///
/// The capital letter is the point. Every function name the parser reads from
/// a statement is lower-cased (`call_name_ahead`), so this one cannot be
/// written: it names a node only the parser builds, and a statement cannot
/// call it with arguments of its own choosing.
pub(crate) const FOLD_FN: &str = "engram.Fold";

/// The function `a || b || …` is written as: one call over the operands, in
/// order, however many. Its capital letter keeps a statement from naming it,
/// as [`FOLD_FN`]'s does.
pub(crate) const CONCAT_FN: &str = "engram.Concat";

/// The function `trim(LEADING 'x' FROM s)` is written as: the side, the one
/// character and the text. A capital letter keeps a statement from naming it.
pub(crate) const TRIM_FN: &str = "engram.Trim";

/// The character an operator is written as in [`FOLD_FN`]'s operator string.
/// Only the six arithmetic operators are ever folded.
pub(crate) fn fold_operator(op: BinOp) -> char {
    match op {
        BinOp::Add => '+',
        BinOp::Sub => '-',
        BinOp::Mul => '*',
        BinOp::Div => '/',
        BinOp::Mod => '%',
        BinOp::Pow => '^',
        other => unreachable!("{other:?} is not an arithmetic operator, and only those are folded"),
    }
}

/// The operator a character of [`FOLD_FN`]'s operator string stands for.
pub(crate) fn fold_operator_of(c: char) -> Option<BinOp> {
    Some(match c {
        '+' => BinOp::Add,
        '-' => BinOp::Sub,
        '*' => BinOp::Mul,
        '/' => BinOp::Div,
        '%' => BinOp::Mod,
        '^' => BinOp::Pow,
        _ => return None,
    })
}

/// The cursor and the two running estimates, as they stood where a
/// speculative parse or a nested query began.
pub(crate) struct Mark {
    /// How many conditions stood lifted out of patterns ([`Parser::lifted`]).
    pub(crate) lifted: usize,
    at: usize,
    held: u32,
    tall: u32,
}

impl Parser<'_> {
    /// Refuse a statement estimated past [`MAX_STATEMENT_STACK_BYTES`].
    ///
    /// Called wherever either figure grows, so the refusal is positioned at
    /// the construct that crossed the line and nothing taller than the budget
    /// is ever BUILT — a tree too tall to evaluate is also too tall to drop.
    pub(crate) fn within_stack(&self) -> Result<(), ParseError> {
        let estimate = self.held.saturating_add(self.tall);
        if estimate > MAX_STATEMENT_STACK_BYTES {
            return self.refuse(&format!(
                "a statement that can be evaluated on the engine's stack: this one is estimated \
                 past the limit of {MAX_STATEMENT_STACK_BYTES} bytes (MAX_STATEMENT_STACK_BYTES), \
                 counting its expression levels, its clauses and the hops of its patterns"
            ));
        }
        Ok(())
    }

    /// The estimate of the query just parsed, leaving both figures at zero
    /// for the next one: the arms of a `UNION` are each estimated from nothing.
    pub(crate) fn take_estimate(&mut self) -> u32 {
        std::mem::take(&mut self.held).saturating_add(std::mem::take(&mut self.tall))
    }

    /// Charge one matched path — that of a pattern predicate or a pattern
    /// comprehension — as [`Parser::hold_matched`] charges those of a clause.
    pub(crate) fn hold_matched_path(&mut self, path: &PathPattern) -> Result<(), ParseError> {
        let hops = u32::try_from(path.hops.len()).unwrap_or(u32::MAX);
        self.hold(STACK_PER_MATCH.saturating_add(hops.saturating_mul(STACK_PER_HOP)))
    }

    /// The estimate of a chain built SHALLOW — one longer than
    /// [`CHAIN_SPINE_MAX`] — whose shallow tree comes to `built` and whose
    /// tallest operand is `tallest`.
    ///
    /// Never less than the dearest SHORT chain over that operand: a spine of
    /// [`CHAIN_SPINE_MAX`] levels. The tree that is built is shallower than
    /// that until the chain is a thousand operands long, so this charges more
    /// than the chain needs — on purpose. A short chain is charged a level
    /// per operator, and if a long one were charged only its own few levels a
    /// statement refused at ten operators would be accepted at eleven; with
    /// the floor, the charge never falls as a chain grows.
    pub(crate) fn long_chain(built: u32, tallest: u32) -> u32 {
        let spine = u32::try_from(CHAIN_SPINE_MAX).unwrap_or(u32::MAX);
        built.max(tallest.saturating_add(spine.saturating_mul(STACK_PER_EXPR_LEVEL)))
    }

    /// Charge the conjunction the INTERPRETER builds from `terms` operands the
    /// statement did not write as a chain — an equality per key of a
    /// pattern's property map, joined to the clause's `WHERE` — on top of the
    /// tallest expression parsed since `beside` was set aside.
    ///
    /// Each operand is a comparison over a property (two levels above the
    /// value it compares with), and `Expr::join` puts `terms` of them under
    /// `⌈log2 terms⌉` levels of `AND`. A map is one level of the statement's
    /// tree however many keys it has, so without this a wide map was a tree
    /// the budget never counted.
    pub(crate) fn conjoined(&mut self, terms: usize, beside: u32) -> Result<(), ParseError> {
        if terms > 0 {
            let levels = 2 + terms.next_power_of_two().trailing_zeros();
            self.tall = self.tall.saturating_add(levels.saturating_mul(STACK_PER_EXPR_LEVEL));
        }
        self.tall = self.tall.max(beside);
        self.within_stack()
    }

    /// Charge `bytes` that stay occupied while the rest of the query runs.
    pub(crate) fn hold(&mut self, bytes: u32) -> Result<(), ParseError> {
        self.held = self.held.saturating_add(bytes);
        self.within_stack()
    }

    /// The node just built sits one level above the taller of `left` — its
    /// left operand, set aside before the right one was parsed — and the right
    /// operand, whose estimate is in `tall`.
    ///
    /// For a node with no right operand (`a.b`, `x IS NULL`), `tall` is the
    /// operand's and `left` is 0.
    pub(crate) fn link(&mut self, left: u32) -> Result<(), ParseError> {
        self.tall = self.tall.max(left).saturating_add(STACK_PER_EXPR_LEVEL);
        self.within_stack()
    }

    /// As [`Parser::link`], for a node whose other children were parsed
    /// through `expr` — which has already counted the level above them.
    pub(crate) fn above(&mut self, left: u32) -> Result<(), ParseError> {
        self.tall = self.tall.max(left.saturating_add(STACK_PER_EXPR_LEVEL));
        self.within_stack()
    }

    /// Remember the cursor and set both estimates aside, starting a fresh
    /// account: for a parse that may be abandoned ([`Parser::rewind`]) or that
    /// turns out to be a query of its own ([`Parser::close_nested`]).
    pub(crate) fn mark(&mut self) -> Mark {
        Mark {
            lifted: self.lifted.len(),
            at: self.at,
            held: std::mem::take(&mut self.held),
            tall: std::mem::take(&mut self.tall),
        }
    }

    /// Abandon what was parsed since `mark`: the cursor and both estimates go
    /// back to where they stood. The estimates must go back with the cursor —
    /// the trial's nodes were thrown away, so a statement must not be charged
    /// for them, and the trial may have failed half way through an account.
    pub(crate) fn rewind(&mut self, mark: Mark) {
        self.at = mark.at;
        self.held = mark.held;
        self.tall = mark.tall;
        self.lifted.truncate(mark.lifted);
    }

    /// What was parsed since `mark` is a query nested in the one being parsed:
    /// its whole estimate, and the frames that start it, are part of the
    /// expression or clause that contains it.
    pub(crate) fn close_nested(&mut self, mark: Mark) -> Result<(), ParseError> {
        let inner = self
            .held
            .saturating_add(self.tall)
            .saturating_add(STACK_PER_NESTED_QUERY);
        self.held = mark.held;
        self.tall = mark.tall.max(inner);
        self.within_stack()
    }

    /// Parse a query that runs inside the one being parsed — a `CALL { … }`
    /// body, a `FOREACH` body, an `EXISTS { … }` / `COUNT { … }` subquery.
    ///
    /// Two bounds, for two stacks. The PARSER's own recursion is bounded by the
    /// nesting limit it shares with expressions (`descend`): a `CALL { … }`
    /// re-entered the grammar at `query()` and a `FOREACH` body at the clause
    /// loop, neither through that limit, so `CALL { CALL { CALL { …` recursed
    /// until the process died — 177 levels on the declared stack, in the
    /// parser, before anything ran. The INTERPRETER's is bounded by the
    /// estimate, of which the nested query is one term.
    pub(crate) fn nested<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ParseError>,
    ) -> Result<T, ParseError> {
        let mark = self.mark();
        // Closed whether it parsed or not: a trial that failed inside one is
        // read again as something else.
        self.inner += 1;
        let parsed = self.descend(f);
        self.inner -= 1;
        let parsed = parsed?;
        self.close_nested(mark)?;
        Ok(parsed)
    }
}
