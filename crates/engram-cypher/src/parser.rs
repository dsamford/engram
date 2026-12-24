//! The expression parser — recursive descent, one function per precedence
//! level, positions on every refusal.
//!
//! The level ladder follows openCypher's grammar (loosest first):
//! `OR` → `XOR` → `AND` → `NOT` → comparison (CHAINED: `1 < x < 10` is the
//! conjunction) → string/list/null operators (`STARTS WITH`, `IN`,
//! `IS NULL`, `=~` — these bind TIGHTER than `=`) → `+ -` → `* / %` → `^` →
//! unary `-` → postfix (`.prop`, `[i]`, `[a..b]`) → atoms.

use engram_observe::{counted, sometimes};

use crate::ast::{BinOp, Expr};
use crate::stack::{CHAIN_SPINE_MAX, FOLD_FN, STACK_PER_EXPR_LEVEL, fold_operator, join_chain};
use crate::token::{LexError, Token, TokenKind, tokenize};

/// Why a parse refused. Always positioned, always names what was expected —
/// "expected X, found Y at byte N" is the whole contract.
#[derive(Debug, Clone, PartialEq)]
pub enum ParseError {
    /// The tokenizer refused.
    Lex(LexError),
    /// The parser refused.
    Unexpected {
        /// What the grammar wanted here.
        expected: String,
        /// What it found.
        found: String,
        /// Byte offset.
        at: usize,
    },
    /// A map literal with one key twice — refused rather than last-wins,
    /// because `{a: 1, a: 2}` is always a bug at the call site.
    DuplicateMapKey {
        /// The key.
        key: String,
        /// Byte offset of the second occurrence.
        at: usize,
    },
    /// A `MERGE` node or relationship whose properties are a parameter, or
    /// any other expression than a map literal: refused before anything
    /// runs, whatever the parameter holds, in Neo4j's words (ledger L-2528).
    /// A `MERGE` matches on its map's entries and creates with them, so each
    /// is written out (`{k: $m.k}`). `CREATE` takes a parameter there.
    MergeParameterMap {
        /// Byte offset of the properties.
        at: usize,
    },
}

/// What [`ParseError::MergeParameterMap`] says: Neo4j's words.
const MERGE_PARAMETER_MAP: &str =
    "Parameter maps cannot be used in `MERGE` patterns (use a literal map instead, e.g. `{id: $param.id}`)";

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::Lex(e) => write!(f, "{e}"),
            ParseError::Unexpected {
                expected,
                found,
                at,
            } => {
                write!(f, "expected {expected}, found {found} at byte {at}")
            }
            ParseError::DuplicateMapKey { key, at } => {
                write!(f, "duplicate map key `{key}` at byte {at}")
            }
            ParseError::MergeParameterMap { at } => write!(f, "{MERGE_PARAMETER_MAP} at byte {at}"),
        }
    }
}

impl std::error::Error for ParseError {}

impl From<LexError> for ParseError {
    fn from(e: LexError) -> Self {
        ParseError::Lex(e)
    }
}

/// Parse one expression; the whole input must be consumed.
pub fn parse_expression(src: &str) -> Result<Expr, ParseError> {
    let mut p = Parser::new(src)?;
    let e = p.expr()?;
    p.expect_eof()?;
    counted!("cypher.expressions parsed");
    Ok(e)
}

/// The deepest expression nesting the parser will build.
///
/// # Why 64, measured rather than guessed
///
/// Two numbers bound this from opposite sides, and both were measured:
///
/// - **The floor is 40.** `expressions/literals/Literals7.feature` and
///   `Literals8.feature` in the vendored openCypher TCK nest list literals 40
///   deep. A limit at or below that costs conformance, so anything under ~48 is
///   not available. (For contrast, the deepest expression in a 3,547-statement
///   real application corpus is **5** — the TCK is deliberately adversarial and
///   real queries are nowhere near it.)
/// - **The ceiling is the stack.** The descent ladder is ~12 frames per nesting
///   level, and an unoptimised build's frames are large: on a 1 MiB stack a
///   DEBUG build overflows between 30 and 40 levels — i.e. before a limit of 128
///   could ever fire. A release build clears 128 comfortably.
///
/// 64 sits above the conformance floor with margin and below anything
/// pathological. But note what that arithmetic means: the limit is only a
/// defence if the stack is big enough for it to be reached. In debug that is
/// ~2 MiB. **A caller that parses on a thread it spawned must give that thread
/// an explicit stack size** — the server does, precisely so this limit is a
/// guarantee rather than a coincidence of whatever the platform defaulted to.
pub(crate) const MAX_EXPR_DEPTH: u32 = 64;

/// The stack a thread must have for `MAX_EXPR_DEPTH` to be reachable rather
/// than academic. Derived from the measurement above (~12 frames per level,
/// unoptimised) with a factor of two of headroom.
pub const MIN_PARSER_STACK_BYTES: usize = 4 * 1024 * 1024;

pub(crate) struct Parser<'a> {
    pub(crate) src: &'a str,
    pub(crate) tokens: Vec<Token>,
    pub(crate) at: usize,
    /// Whether a BARE relationship pattern (`(a)-[:R]->(b)`) is a legal value in
    /// the position currently being parsed. It is a predicate, so it is allowed
    /// in WHERE and other predicate spots (the default) but NOT as a RETURN/WITH
    /// projection item, an ORDER BY / SKIP / LIMIT key, or a SET right-hand side
    /// — openCypher raises `UnexpectedSyntax` there. `exists((a)-[:R]->(b))` and
    /// `exists { … }` stay legal everywhere (their own parser branches don't
    /// consult this flag).
    pub(crate) allow_bare_pattern: bool,
    /// Expression nesting currently open. See [`MAX_EXPR_DEPTH`].
    pub(crate) depth: u32,
    /// The stack, in bytes, that EVALUATING the tallest expression parsed
    /// since this was last set aside is estimated to need — a maximum, because
    /// one expression is evaluated at a time. See [`crate::stack`].
    ///
    /// The ladder keeps one invariant about it: every rung is ENTERED with it
    /// at zero and returns with it at the estimate of the expression it
    /// parsed. So a rung that parses a second operand sets the first one's
    /// figure aside before it does (`std::mem::take`), and `deeper` — through
    /// which every nested expression is parsed — sets aside whatever its
    /// siblings came to and takes the maximum afterwards.
    pub(crate) tall: u32,
    /// The stack, in bytes, that the clauses and patterns parsed so far in the
    /// query being parsed keep occupied while what FOLLOWS them runs — a sum,
    /// because a statement's clauses stream into one another. See
    /// [`crate::stack`].
    pub(crate) held: u32,
    /// A clause the one just parsed DESUGARED into two: the WITH form that puts
    /// ORDER BY / SKIP / LIMIT after its WHERE parses as that WITH plus a `WITH *`
    /// carrying the tail. `clause()` returns the first and leaves the second here;
    /// every clause-sequence loop drains it (`clause_into`).
    pub(crate) pending: Option<crate::stmt::Clause>,
    /// What each SPECULATIVE parse of a path found, by where it was tried —
    /// see [`Parser::trial_path`], which is the only thing that reads or
    /// writes it.
    trials: std::collections::BTreeMap<usize, Trial>,
    /// The planner hints that name an index, in the order read
    /// ([`crate::parse_any_hinted`]): the statement runs without them, and a
    /// server asks whether each names an index its graph holds.
    pub(crate) hints: Vec<crate::stmt::IndexHint>,
    /// The namespace the query being read reads, as the `USE NAMESPACE`
    /// opening it, or a query around it, names: `None` for the statement's
    /// own. Each index hint is recorded with it, so a server looks the hint
    /// up in the graph its arm runs on, never the session's own.
    pub(crate) use_namespace: Option<u32>,
    /// How many times a path was actually parsed speculatively, as opposed to
    /// answered from `trials`: what the tests of [`Parser::trial_path`] count.
    #[cfg(test)]
    pub(crate) paths_tried: u64,
    /// How many atoms were parsed, re-parses included: the parser's work.
    #[cfg(test)]
    pub(crate) atoms: u64,
}

/// What a speculative parse of a path at one place came to.
enum Trial {
    /// No path with a relationship in it: not a path at all, or a lone node —
    /// which is what a parenthesised expression looks like to a path parser.
    NotAPath,
    /// A path with at least one relationship, and the parser as it stood
    /// when it had read it.
    Path {
        path: crate::stmt::PathPattern,
        /// The cursor after the path.
        at: usize,
        /// The two stack estimates after the path, from an account that was
        /// empty before it (see `Parser::mark`).
        held: u32,
        tall: u32,
    },
}

/// The parser's tokens as a type's words (ledger L-2359): identifiers and
/// keywords as names, upper-cased, and `<`, `>`, `|`; any other token ends
/// the type, which the grammar leaves unread.
struct TypeTokens<'p, 'a> {
    p: &'p mut Parser<'a>,
}

impl crate::types::Words for TypeTokens<'_, '_> {
    fn peek(&self, n: usize) -> Option<crate::types::Word> {
        use crate::types::Word;
        match self.p.peek_at(n) {
            TokenKind::Ident(s) => Some(Word::Name(s.to_ascii_uppercase())),
            TokenKind::Keyword(k) => Some(Word::Name((*k).to_string())),
            TokenKind::Lt => Some(Word::Sym('<')),
            TokenKind::Gt => Some(Word::Sym('>')),
            TokenKind::Pipe => Some(Word::Sym('|')),
            _ => None,
        }
    }

    fn bump(&mut self) {
        self.p.bump();
    }
}

impl<'a> Parser<'a> {
    pub(crate) fn new(src: &'a str) -> Result<Parser<'a>, ParseError> {
        Ok(Parser {
            src,
            tokens: tokenize(src)?,
            at: 0,
            allow_bare_pattern: true,
            depth: 0,
            tall: 0,
            held: 0,
            pending: None,
            trials: std::collections::BTreeMap::new(),
            hints: Vec::new(),
            use_namespace: None,
            #[cfg(test)]
            paths_tried: 0,
            #[cfg(test)]
            atoms: 0,
        })
    }

    /// Parse a path at the cursor SPECULATIVELY, and remember what was found
    /// there: `Some` for a path with a relationship in it — the only kind any
    /// caller commits to — and `None` for anything else, with the cursor
    /// wherever the attempt left it (every caller rewinds).
    ///
    /// # Why it remembers
    ///
    /// `(` opens a parenthesised expression or a pattern (`WHERE (a)-->(b)`),
    /// and only what follows tells which; so does `[(`, and `exists((`. The
    /// parser tries the pattern and, when no relationship follows, rewinds
    /// and parses the expression. But a node pattern holds an EXPRESSION —
    /// its property map — so trying `({a: X})` as a pattern parses `X`, and
    /// parsing it again as an expression parses `X` again; and `X` may be
    /// `({a: Y})`, which does the same to `Y`. Every level of nesting
    /// doubled the work (tripled it under `[(`, which tries the path twice):
    /// measured unoptimised on 2026-10-01, `RETURN ({a: ({a: … 1 … })})`
    /// took 5.7 s at twenty levels and 20 s at twenty-two, and
    /// `RETURN [({a: [({a: … })]})]` 145 s at sixteen — a statement of 150
    /// bytes, well inside the nesting limit and the stack budget, on a worker
    /// that cannot be interrupted while it parses.
    ///
    /// A trial is a function of where it starts: the tokens are fixed and the
    /// stack account is empty (every caller has just called
    /// [`Parser::mark`], which the two `debug_assert`s hold it to). So its
    /// outcome can be remembered, and a place is tried once. The expression
    /// is still parsed again after a failed trial — but with every trial
    /// inside it already answered, which makes the whole parse quadratic in
    /// the nesting at worst, not exponential: sixty levels are a few thousand
    /// steps.
    ///
    /// The one thing a trial reads besides its place is how deeply the parser
    /// is nested (`depth`, against the nesting limit), and that is NOT part of
    /// the key, on purpose. The same place is reached at more than one depth
    /// — `exists((…))` tries the inner `(` itself and then again, one level
    /// further in, as its argument — and keyed by depth each route would try
    /// everything inside it afresh, which is the doubling again. It is sound
    /// to leave out because a place is always tried FIRST by the shallowest
    /// route to it (the trial comes before the descent it stands in for): a
    /// trial that failed for the depth it was at fails at any greater one,
    /// and one that succeeded is reused without recursing at all, so the
    /// parser never descends past the limit to rebuild it.
    pub(crate) fn trial_path(&mut self) -> Option<crate::stmt::PathPattern> {
        debug_assert_eq!(self.held, 0, "a trial starts from an empty account");
        debug_assert_eq!(self.tall, 0, "a trial starts from an empty account");
        let here = self.at;
        match self.trials.get(&here) {
            Some(Trial::NotAPath) => return None,
            Some(Trial::Path {
                path,
                at,
                held,
                tall,
            }) => {
                let path = path.clone();
                (self.at, self.held, self.tall) = (*at, *held, *tall);
                return Some(path);
            }
            None => {}
        }
        #[cfg(test)]
        {
            self.paths_tried += 1;
        }
        let found = match self.path_pattern() {
            Ok(path) if !path.hops.is_empty() => Some(path),
            _ => None,
        };
        let outcome = match &found {
            Some(path) => Trial::Path {
                path: path.clone(),
                at: self.at,
                held: self.held,
                tall: self.tall,
            },
            None => Trial::NotAPath,
        };
        self.trials.insert(here, outcome);
        found
    }

    /// Parse an expression in a VALUE position, where a bare relationship
    /// pattern is illegal (a projection item, ORDER BY key, or SET RHS). The
    /// previous setting is restored so a nested predicate (a comprehension /
    /// subquery WHERE) can re-permit it.
    pub(crate) fn value_expr(&mut self) -> Result<Expr, ParseError> {
        let saved = self.allow_bare_pattern;
        self.allow_bare_pattern = false;
        let r = self.expr();
        self.allow_bare_pattern = saved;
        r
    }

    /// Fix 104: parse an expression in a PREDICATE position — the WHERE of
    /// a list comprehension, a pattern comprehension or a list predicate —
    /// where a bare relationship pattern is a predicate whatever position
    /// the comprehension itself sits in. The production chat unread query
    /// wrote `size([x IN msgs WHERE (x)-[:DRIFTS_TO]->(u)])` in its RETURN
    /// and was refused as UnexpectedSyntax, the one corpus statement engram
    /// could not run at all.
    pub(crate) fn predicate_expr(&mut self) -> Result<Expr, ParseError> {
        let saved = self.allow_bare_pattern;
        self.allow_bare_pattern = true;
        let r = self.expr();
        self.allow_bare_pattern = saved;
        r
    }

    pub(crate) fn peek(&self) -> &TokenKind {
        &self.tokens[self.at].kind
    }

    pub(crate) fn peek_at(&self, n: usize) -> &TokenKind {
        &self.tokens[(self.at + n).min(self.tokens.len() - 1)].kind
    }

    pub(crate) fn pos(&self) -> usize {
        self.tokens[self.at].at
    }

    /// Where the last token taken ends: just past its last character, before
    /// any space or comment that follows it. `pos()` is where the NEXT token
    /// begins, so source text cut at `pos()` takes in a comment between the
    /// two.
    pub(crate) fn prev_end(&self) -> usize {
        self.at.checked_sub(1).map_or(0, |i| self.tokens[i].end)
    }

    pub(crate) fn bump(&mut self) -> TokenKind {
        let t = self.tokens[self.at].kind.clone();
        if self.at + 1 < self.tokens.len() {
            self.at += 1;
        }
        t
    }

    pub(crate) fn eat(&mut self, k: &TokenKind) -> bool {
        if self.peek() == k {
            self.bump();
            true
        } else {
            false
        }
    }

    pub(crate) fn eat_kw(&mut self, kw: &str) -> bool {
        if matches!(self.peek(), TokenKind::Keyword(k) if *k == kw) {
            self.bump();
            true
        } else {
            false
        }
    }

    pub(crate) fn refuse<T>(&self, expected: &str) -> Result<T, ParseError> {
        sometimes!("cypher.parse refused", true);
        Err(ParseError::Unexpected {
            expected: expected.to_string(),
            found: format!("{:?}", self.peek()),
            at: self.pos(),
        })
    }

    pub(crate) fn expect(&mut self, k: &TokenKind, expected: &str) -> Result<(), ParseError> {
        if self.eat(k) {
            Ok(())
        } else {
            self.refuse(expected)
        }
    }

    pub(crate) fn expect_eof(&self) -> Result<(), ParseError> {
        if matches!(self.peek(), TokenKind::Eof) {
            Ok(())
        } else {
            self.refuse("end of input")
        }
    }

    /// A name-position token as text: identifiers as written; keywords by
    /// re-slicing the SOURCE, so `{count: 1}` keeps the user's spelling
    /// rather than the canonical upper-case.
    pub(crate) fn name_token(&mut self, expected: &str) -> Result<String, ParseError> {
        let at = self.pos();
        match self.peek().clone() {
            TokenKind::Ident(s) => {
                self.bump();
                Ok(s)
            }
            TokenKind::Keyword(k) => {
                self.bump();
                Ok(self.src[at..at + k.len()].to_string())
            }
            _ => self.refuse(expected),
        }
    }

    // ── The ladder ──────────────────────────────────────────────────────

    /// Parse an expression, bounded in nesting depth.
    ///
    /// This is the ONE choke point for expression recursion: every nested
    /// construct — a parenthesised expression, a list or map literal, function
    /// arguments, `CASE`, a comprehension, a subquery predicate — re-enters the
    /// grammar here. Guarding it therefore bounds the whole cycle
    /// (`expr → … → atom → expr`), where guarding each call site individually
    /// would leave a hole the first time a construct is added.
    ///
    /// Without this, `RETURN ((((…1…))))` at 200k parens recursed 200k frames
    /// before reaching a token that could even be rejected, and a Rust stack
    /// overflow is `abort()`, not a catchable panic — so an unauthenticated
    /// client killed the whole server, and every other session on it, with one
    /// string. The query text arrives from the wire with no length limit.
    pub(crate) fn expr(&mut self) -> Result<Expr, ParseError> {
        self.deeper(Self::or_expr)
    }

    /// Run one grammar rule one level deeper, refusing past [`MAX_EXPR_DEPTH`].
    ///
    /// EVERY recursive entry point goes through here. That is not tidiness: the
    /// first version of this guard sat only in `expr`, on the reasoning that
    /// every nested construct re-enters the grammar there — which is true of
    /// brackets and false of the ladder's own rungs. `not_expr` and `unary`
    /// recurse into THEMSELVES without passing `expr`, so `RETURN ----…1` and
    /// `RETURN NOT NOT …` sailed past the limit and still overflowed the stack,
    /// at one byte per level — cheaper than the bracket attack the guard was
    /// written for. A single helper makes the next rung that recurses fail
    /// loudly rather than silently reopening the hole.
    ///
    /// The second version still missed two things, and this is the third.
    /// The CLAUSE grammar re-enters itself too — a `CALL { … }` body, a
    /// `FOREACH` body — and did so through neither `expr` nor this, so clause
    /// nesting had no bound at all (`Parser::nested` now brings it here). And
    /// nesting is not the only way a tree gets tall: see [`Parser::deeper`].
    pub(crate) fn descend<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ParseError>,
    ) -> Result<T, ParseError> {
        if self.depth >= MAX_EXPR_DEPTH {
            return self.refuse("an expression nested no deeper than the limit");
        }
        self.depth += 1;
        let r = f(self);
        // Decrement on BOTH paths. An early `?` here would poison the parser's
        // depth for the rest of the statement, turning one refused expression
        // into a spurious refusal of every later one.
        self.depth -= 1;
        r
    }

    /// Parse an expression NESTED IN ANOTHER: one level deeper for the parser
    /// ([`Parser::descend`]), and one level taller for whatever will walk the
    /// tree ([`crate::stack`]).
    ///
    /// The two are different quantities and were taken for one. The nesting
    /// limit counts how often the PARSER re-entered itself; what the
    /// evaluator, `Clone` and `Drop` recurse on is the HEIGHT OF THE TREE, and
    /// a tree gets tall without the parser nesting at all — `1 + 1 + 1 + …` is
    /// parsed by a loop and is a tree as deep as it is long — or twice as fast
    /// as it nests: `reduce(a = 0, x IN xs | a + reduce(…))` is two levels of
    /// tree per level of nesting, so at 62 levels the parser accepted a
    /// statement the evaluator overflowed the declared stack on.
    ///
    /// So the height is accounted as the tree is built: what the siblings
    /// parsed so far came to is set aside, the nested expression is parsed
    /// from zero, the node that holds it is one level above it, and the taller
    /// of the two is carried on.
    fn deeper<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ParseError>,
    ) -> Result<T, ParseError> {
        let beside = std::mem::take(&mut self.tall);
        let r = self.descend(f);
        // On BOTH paths, as the depth is: a trial parse that fails inside a
        // nested expression is rewound by its caller, but nothing may leave
        // the siblings' figure lost in between.
        self.tall = self.tall.saturating_add(STACK_PER_EXPR_LEVEL).max(beside);
        let parsed = r?;
        self.within_stack()?;
        Ok(parsed)
    }

    fn or_expr(&mut self) -> Result<Expr, ParseError> {
        self.connective("OR", Self::xor_expr, Expr::Or)
    }

    fn xor_expr(&mut self) -> Result<Expr, ParseError> {
        self.connective("XOR", Self::and_expr, Expr::Xor)
    }

    fn and_expr(&mut self) -> Result<Expr, ParseError> {
        self.connective("AND", Self::not_expr, Expr::And)
    }

    /// One rung of `OR` / `XOR` / `AND`: operands of the rung below, joined by
    /// `word`.
    fn connective(
        &mut self,
        word: &'static str,
        operand: fn(&mut Self) -> Result<Expr, ParseError>,
        node: fn(Box<Expr>, Box<Expr>) -> Expr,
    ) -> Result<Expr, ParseError> {
        let first = operand(self)?;
        if !matches!(self.peek(), TokenKind::Keyword(k) if *k == word) {
            // The common case, and the hot one: no operator, no chain, and the
            // operand's estimate is already where the rung above expects it.
            return Ok(first);
        }
        let mut terms = vec![(first, std::mem::take(&mut self.tall))];
        while self.eat_kw(word) {
            let term = operand(self)?;
            terms.push((term, std::mem::take(&mut self.tall)));
        }
        self.join(terms, node)
    }

    /// Join the operands of one `AND` / `OR` / `XOR` chain, in order.
    ///
    /// A chain of at most [`CHAIN_SPINE_MAX`] operators is built left-deep,
    /// exactly as written: `And(And(a, b), c)`. A longer one is built as a
    /// BALANCED tree over the same operands in the same order —
    /// `And(And(a, b), And(c, d))` — which is as shallow as a tree of them can
    /// be: thirteen levels for 5,000 operands, where the left-deep tree is
    /// 5,000 and takes 109 to overflow the declared stack.
    ///
    /// # Why regrouping these three is sound, and only these
    ///
    /// Three-valued `AND`, `OR` and `XOR` are associative: however the
    /// operands are grouped, the value is the same. And the evaluator reads
    /// the operands of either tree in the same order — left to right — and
    /// holds each to being a boolean as soon as it has read it, so the first
    /// operand that fails to evaluate, or is not a boolean, raises the same
    /// error from either tree. A graph-dependent operand is skipped once the
    /// operands to its left have decided the connective, in either tree, and
    /// ONLY such an operand: the scalar operands that share a subtree with
    /// it in the balanced tree are still evaluated (`eval::settle_decided`),
    /// as they are in the left-deep one, where each is a node's right side.
    /// `tests/a_chain_answers_the_same_at_every_length.rs` holds the two
    /// trees to the same answer, refusals included, over drawn chains.
    ///
    /// The long chain is charged AT LEAST what the dearest short one is (see
    /// `Parser::long_chain`), so the budget never accepts a longer chain
    /// where it refused a shorter.
    ///
    /// Arithmetic is NOT regrouped, because it is not associative: integer
    /// overflow is raised per step, floats round per step, and `1 + 2 + 'a'`
    /// is `'3a'` where `1 + (2 + 'a')` is `'12a'`. See [`Parser::fold`].
    fn join(
        &mut self,
        terms: Vec<(Expr, u32)>,
        node: fn(Box<Expr>, Box<Expr>) -> Expr,
    ) -> Result<Expr, ParseError> {
        let long = terms.len() > CHAIN_SPINE_MAX + 1;
        let tallest = terms.iter().map(|(_, tall)| *tall).max().unwrap_or(0);
        // The shape is `join_chain`'s, and each node it makes is one level
        // above the taller of the two it joins.
        let (e, tall) = join_chain(terms, CHAIN_SPINE_MAX, |(l, lt), (r, rt)| {
            (
                node(Box::new(l), Box::new(r)),
                lt.max(rt).saturating_add(STACK_PER_EXPR_LEVEL),
            )
        })
        .expect("a chain has a first operand");
        self.tall = if long {
            counted!("cypher.long connective chains built balanced");
            // Never charged less than the dearest short chain: see `long_chain`.
            Self::long_chain(tall, tallest)
        } else {
            tall
        };
        self.within_stack()?;
        Ok(e)
    }

    fn not_expr(&mut self) -> Result<Expr, ParseError> {
        if self.eat_kw("NOT") {
            // Self-recursive rung: costs one keyword per level and never
            // re-enters `expr`, so it needs its own depth accounting.
            return Ok(Expr::Not(Box::new(self.deeper(Self::not_expr)?)));
        }
        self.comparison()
    }

    /// Chained comparison: `a < b <= c` is `a < b AND b <= c` — openCypher's
    /// reading, with the middle expression duplicated rather than re-evaluated
    /// lazily (expressions here are pure).
    fn comparison(&mut self) -> Result<Expr, ParseError> {
        let first = self.string_list_null()?;
        // Each operand with its estimate: a leg `b <= c` is one level above
        // the taller of the two.
        let mut legs: Vec<(BinOp, Expr, u32)> = Vec::new();
        let mut first_tall = 0;
        loop {
            let op = match self.peek() {
                TokenKind::Eq => BinOp::Eq,
                TokenKind::Neq => BinOp::Neq,
                TokenKind::Lt => BinOp::Lt,
                TokenKind::Le => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::Ge => BinOp::Ge,
                _ => break,
            };
            self.bump();
            if legs.is_empty() {
                first_tall = std::mem::take(&mut self.tall);
            }
            let rhs = self.string_list_null()?;
            legs.push((op, rhs, std::mem::take(&mut self.tall)));
        }
        match legs.len() {
            // No comparison: the operand's estimate was never set aside.
            0 => Ok(first),
            1 => {
                let (op, rhs, tall) = legs.pop().expect("one leg");
                self.tall = tall;
                self.link(first_tall)?;
                Ok(Expr::Bin(op, Box::new(first), Box::new(rhs)))
            }
            _ => {
                let mut lhs = first;
                let mut lhs_tall = first_tall;
                let mut conjuncts = Vec::with_capacity(legs.len());
                for (op, rhs, tall) in legs {
                    let leg = Expr::Bin(op, Box::new(lhs), Box::new(rhs.clone()));
                    conjuncts.push((leg, lhs_tall.max(tall).saturating_add(STACK_PER_EXPR_LEVEL)));
                    lhs = rhs;
                    lhs_tall = tall;
                }
                // The conjunction of the legs is an `AND` chain like any
                // other: left-deep while it is short, balanced when it is not.
                self.join(conjuncts, Expr::And)
            }
        }
    }

    /// The string, list and null operators. A chain of them is left-deep and
    /// stays so — `a IN b IN c` threads a value through, so it cannot be
    /// regrouped, and nobody writes a long one — which makes each operator a
    /// level of tree, charged as one.
    fn string_list_null(&mut self) -> Result<Expr, ParseError> {
        let mut e = self.additive()?;
        loop {
            if self.eat_kw("IN") {
                let left = std::mem::take(&mut self.tall);
                let rhs = self.additive()?;
                self.link(left)?;
                e = Expr::In(Box::new(e), Box::new(rhs));
            } else if self.eat_kw("STARTS") {
                if !self.eat_kw("WITH") {
                    return self.refuse("WITH after STARTS");
                }
                e = self.string_op(BinOp::StartsWith, e)?;
            } else if self.eat_kw("ENDS") {
                if !self.eat_kw("WITH") {
                    return self.refuse("WITH after ENDS");
                }
                e = self.string_op(BinOp::EndsWith, e)?;
            } else if self.eat_kw("CONTAINS") {
                e = self.string_op(BinOp::Contains, e)?;
            } else if self.eat(&TokenKind::RegexMatch) {
                e = self.string_op(BinOp::Regex, e)?;
            } else if self.eat_kw("IS") {
                let negated = self.eat_kw("NOT");
                if self.at_type_colons() {
                    e = self.type_predicate(e, negated)?;
                    continue;
                }
                if !self.eat_kw("NULL") {
                    return self.refuse("NULL after IS");
                }
                self.link(0)?;
                e = Expr::IsNull {
                    of: Box::new(e),
                    negated,
                };
            } else if self.at_type_colons() {
                e = self.type_predicate(e, false)?;
            } else {
                return Ok(e);
            }
        }
    }

    /// Whether `::` comes next: a type predicate's (ledger L-2359). A label
    /// predicate's single colon is taken by [`Parser::postfix`] before here.
    fn at_type_colons(&self) -> bool {
        matches!(self.peek(), TokenKind::Colon) && matches!(self.peek_at(1), TokenKind::Colon)
    }

    /// `e :: T`, `e IS :: T` or `e IS NOT :: T` at its `::` (ledger L-2359):
    /// the internal call [`crate::types::TYPE_PREDICATE`] on the value and the
    /// type's canonical text, under NOT for `IS NOT ::`.
    fn type_predicate(&mut self, e: Expr, negated: bool) -> Result<Expr, ParseError> {
        self.bump();
        self.bump();
        let spec = match crate::types::parse_type(&mut TypeTokens { p: self }) {
            Ok(spec) => spec,
            Err(expected) => return self.refuse(&expected),
        };
        self.link(0)?;
        let call = Expr::Call {
            name: crate::types::TYPE_PREDICATE.to_string(),
            distinct: false,
            args: vec![e, Expr::Str(spec.canonical())],
            star: false,
        };
        Ok(if negated { Expr::Not(Box::new(call)) } else { call })
    }

    /// The right operand of a string operator whose word has been consumed,
    /// and the node over both.
    fn string_op(&mut self, op: BinOp, left: Expr) -> Result<Expr, ParseError> {
        let left_tall = std::mem::take(&mut self.tall);
        let rhs = self.additive()?;
        self.link(left_tall)?;
        Ok(Expr::Bin(op, Box::new(left), Box::new(rhs)))
    }

    fn additive(&mut self) -> Result<Expr, ParseError> {
        self.arithmetic(Self::multiplicative, |t| match t {
            TokenKind::Plus => Some(BinOp::Add),
            TokenKind::Minus => Some(BinOp::Sub),
            _ => None,
        })
    }

    fn multiplicative(&mut self) -> Result<Expr, ParseError> {
        self.arithmetic(Self::power, |t| match t {
            TokenKind::Star => Some(BinOp::Mul),
            TokenKind::Slash => Some(BinOp::Div),
            TokenKind::Percent => Some(BinOp::Mod),
            _ => None,
        })
    }

    fn power(&mut self) -> Result<Expr, ParseError> {
        // Left-associative, matching the openCypher grammar's flat list.
        self.arithmetic(Self::unary, |t| match t {
            TokenKind::Caret => Some(BinOp::Pow),
            _ => None,
        })
    }

    /// One arithmetic rung: operands of the rung below, joined left to right
    /// by whichever of the rung's operators `operator` recognises.
    fn arithmetic(
        &mut self,
        operand: fn(&mut Self) -> Result<Expr, ParseError>,
        operator: fn(&TokenKind) -> Option<BinOp>,
    ) -> Result<Expr, ParseError> {
        let first = operand(self)?;
        let Some(mut op) = operator(self.peek()) else {
            return Ok(first);
        };
        let first_tall = std::mem::take(&mut self.tall);
        let mut legs: Vec<(BinOp, Expr, u32)> = Vec::new();
        loop {
            self.bump();
            let rhs = operand(self)?;
            legs.push((op, rhs, std::mem::take(&mut self.tall)));
            match operator(self.peek()) {
                Some(next) => op = next,
                None => break,
            }
        }
        self.fold(first, first_tall, legs)
    }

    /// Build one arithmetic chain: `first`, then each operator with its right
    /// operand, applied left to right.
    ///
    /// A chain of at most [`CHAIN_SPINE_MAX`] operators is the left-deep tree
    /// it always was — `Bin(Add, Bin(Add, a, b), c)`. A longer one is built
    /// FLAT: one call of [`FOLD_FN`] whose arguments are the operators, as a
    /// string of one character each, and then the operands in order. The
    /// evaluator applies them left to right through the same `bin` an
    /// `Expr::Bin` goes through, so every step is the step the tree would have
    /// taken — the same overflow check, the same rounding, the same
    /// concatenation, the same refusal.
    ///
    /// # Why a call, of all things
    ///
    /// The left-deep tree is the problem, not the evaluator: every walk of an
    /// expression recurses per level — evaluation, the planner's passes,
    /// `Clone`, `Drop` — so `1 + 1 + …` with 5,000 terms, which the hostile
    /// suite asserted PARSES, could be neither evaluated (109 terms overflow
    /// the declared stack unoptimised, 2,830 optimised) nor cloned (2,360) nor,
    /// a little longer, dropped (26,000). Bounding the chain at what can be
    /// evaluated would refuse statements that suite, and this engine's users,
    /// were promised. A chain has to be representable SHALLOW.
    ///
    /// It cannot be regrouped the way `AND` is ([`Parser::join`]): arithmetic
    /// is not associative. What is left is a node with many children — and the
    /// tree already has one whose meaning every pass over it knows: a scalar
    /// function of its arguments. A fold IS that. So no pass has to learn a
    /// new node: the variables a chain reads, the aggregates inside it, the
    /// subqueries it holds are found in a call's arguments exactly as they are
    /// found in any call's.
    ///
    /// But a pass that asks what an expression IS, rather than what it reads,
    /// has to be told: a fold is arithmetic, and wherever such a pass asks
    /// for `Expr::Bin` it asks [`Expr::as_fold`] too — the checks that refuse
    /// `1 + 1` as a `DELETE` target or as a grouping key, the column a
    /// projection is named by.
    ///
    /// # What differs
    ///
    /// Nothing a statement can observe. The evaluator does not evaluate the
    /// fold as a call — arguments first, then the function — but as the chain
    /// it is: each operand when its step is reached, each step through `bin`
    /// (`eval::fold_chain`). So of two operands that would each refuse, the
    /// one reported is the one the tree reports; what the chain builds is
    /// charged once, by the step that builds it; and no refusal names the
    /// fold's function. `tests/a_chain_answers_the_same_at_every_length.rs`
    /// holds a fold to the tree's answer over chains drawn at random.
    fn fold(
        &mut self,
        first: Expr,
        first_tall: u32,
        legs: Vec<(BinOp, Expr, u32)>,
    ) -> Result<Expr, ParseError> {
        if legs.len() <= CHAIN_SPINE_MAX {
            let (mut e, mut tall) = (first, first_tall);
            for (op, rhs, t) in legs {
                e = Expr::Bin(op, Box::new(e), Box::new(rhs));
                tall = tall.max(t).saturating_add(STACK_PER_EXPR_LEVEL);
            }
            self.tall = tall;
            self.within_stack()?;
            return Ok(e);
        }
        counted!("cypher.long arithmetic chains built flat");
        let mut operators = String::with_capacity(legs.len());
        let mut args = Vec::with_capacity(legs.len() + 2);
        // The operator string goes first; its slot is filled once it is built.
        args.push(Expr::Null);
        args.push(first);
        let mut tall = first_tall;
        for (op, rhs, t) in legs {
            operators.push(fold_operator(op));
            args.push(rhs);
            tall = tall.max(t);
        }
        args[0] = Expr::Str(operators);
        // The call is one level above its tallest operand, and the fold's own
        // frame is one more while it runs — and, like any chain built
        // shallow, it is never charged less than the dearest short chain
        // (see `long_chain`).
        self.tall = Self::long_chain(tall.saturating_add(2 * STACK_PER_EXPR_LEVEL), tall);
        self.within_stack()?;
        Ok(Expr::Call {
            name: FOLD_FN.to_string(),
            distinct: false,
            args,
            star: false,
        })
    }

    fn unary(&mut self) -> Result<Expr, ParseError> {
        if self.eat(&TokenKind::Minus) {
            // Self-recursive rung: ONE BYTE per level, the cheapest stack
            // attack in the grammar. See `deeper`.
            return Ok(Expr::Neg(Box::new(self.deeper(Self::unary)?)));
        }
        if self.eat(&TokenKind::Plus) {
            let e = self.deeper(Self::unary)?;
            // Unary plus builds no node, so the level `deeper` counted for
            // one is given back.
            self.tall = self.tall.saturating_sub(STACK_PER_EXPR_LEVEL);
            return Ok(e);
        }
        self.postfix()
    }

    /// The postfix chain: `.prop`, `[i]`, `[a..b]`, `:Label`, `{.a, k: v}`.
    /// Each wraps what is to its left, so each is a level of tree; like the
    /// string operators it threads a value through and cannot be regrouped,
    /// so a chain of them is bounded by the statement's stack budget and by
    /// nothing gentler.
    fn postfix(&mut self) -> Result<Expr, ParseError> {
        let mut e = self.atom()?;
        loop {
            // `n:Label` — the label predicate, tightest-binding postfix.
            if matches!(self.peek(), TokenKind::Colon)
                && matches!(self.peek_at(1), TokenKind::Ident(_) | TokenKind::Keyword(_))
            {
                let mut labels = Vec::new();
                while self.eat(&TokenKind::Colon) {
                    labels.push(self.name_token("a label")?);
                }
                // One node, but the columnar scan tests a label at a time and
                // conjoins the tests (`Expr::join`): a level of `AND` per
                // doubling of the labels, which the statement did not write.
                let conjoined = labels.len().next_power_of_two().trailing_zeros();
                self.tall = self.tall.saturating_add(conjoined.saturating_mul(STACK_PER_EXPR_LEVEL));
                self.link(0)?;
                e = Expr::HasLabels {
                    of: Box::new(e),
                    labels,
                };
                continue;
            }
            // `n {.a, .*, k: v, var}` — a map projection.
            if matches!(self.peek(), TokenKind::LBrace) {
                let left = std::mem::take(&mut self.tall);
                e = self.map_projection(e)?;
                self.above(left)?;
                continue;
            }
            if self.eat(&TokenKind::Dot) {
                let key = self.name_token("a property name after `.`")?;
                self.link(0)?;
                e = Expr::Prop(Box::new(e), key);
            } else if self.eat(&TokenKind::LBracket) {
                let left = std::mem::take(&mut self.tall);
                if self.eat(&TokenKind::DotDot) {
                    // [..b] or [..]
                    let to = if matches!(self.peek(), TokenKind::RBracket) {
                        None
                    } else {
                        Some(Box::new(self.expr()?))
                    };
                    self.expect(&TokenKind::RBracket, "`]` closing a slice")?;
                    e = Expr::Slice {
                        of: Box::new(e),
                        from: None,
                        to,
                    };
                } else {
                    let first = self.expr()?;
                    if self.eat(&TokenKind::DotDot) {
                        let to = if matches!(self.peek(), TokenKind::RBracket) {
                            None
                        } else {
                            Some(Box::new(self.expr()?))
                        };
                        self.expect(&TokenKind::RBracket, "`]` closing a slice")?;
                        e = Expr::Slice {
                            of: Box::new(e),
                            from: Some(Box::new(first)),
                            to,
                        };
                    } else {
                        self.expect(&TokenKind::RBracket, "`]` closing an index")?;
                        e = Expr::Index(Box::new(e), Box::new(first));
                    }
                }
                self.above(left)?;
            } else {
                return Ok(e);
            }
        }
    }

    /// The FUNCTION NAME at the cursor, if one is there: `name (. name)* (`,
    /// joined and lower-cased, with the number of tokens it spans (up to, not
    /// including, the `(`). Nothing is consumed.
    ///
    /// Any segment may be a RESERVED word, as in Neo4j: its own
    /// `vector.similarity.cosine` opens with `VECTOR`, which this tokenizer
    /// reserves for `CREATE VECTOR INDEX`, and `engram.bits.and` ends with
    /// `AND`. That is safe because a dotted name running into `(` can only be
    /// a call — a property access is never followed by `(` — so no operator
    /// or clause word is misread. `None` when the tokens do not end in `(`.
    fn call_name_ahead(&self) -> Option<(String, usize)> {
        let segment = |t: &TokenKind| match t {
            TokenKind::Ident(s) => Some(s.clone()),
            TokenKind::Keyword(k) => Some((*k).to_string()),
            _ => None,
        };
        let mut parts = vec![segment(self.peek())?];
        let mut len = 1;
        while matches!(self.peek_at(len), TokenKind::Dot) {
            let Some(next) = segment(self.peek_at(len + 1)) else {
                break;
            };
            parts.push(next);
            len += 2;
        }
        matches!(self.peek_at(len), TokenKind::LParen)
            .then(|| (parts.join(".").to_lowercase(), len))
    }

    /// Consume the `len` tokens of a function name (see `call_name_ahead`)
    /// and parse the call.
    fn call_named(&mut self, name: String, len: usize) -> Result<Expr, ParseError> {
        for _ in 0..len {
            self.bump();
        }
        self.call_args(name)
    }

    fn atom(&mut self) -> Result<Expr, ParseError> {
        let e = self.atom_node()?;
        // A leaf is one level of tree. A node whose children were parsed
        // through `expr` has had its own level counted there, above the
        // tallest of them, and this changes nothing for it.
        self.tall = self.tall.max(STACK_PER_EXPR_LEVEL);
        Ok(e)
    }

    fn atom_node(&mut self) -> Result<Expr, ParseError> {
        #[cfg(test)]
        {
            self.atoms += 1;
        }
        match self.peek().clone() {
            // A NAMESPACED function whose first segment is a reserved word —
            // `vector.similarity.cosine(a, b)`. A keyword followed by `.name`
            // and `(` has no other reading in an expression, so this is taken
            // before any keyword's own form; a keyword followed by `.` and no
            // call (`count.total`, a soft keyword used as a variable) falls
            // through to the arms below exactly as before.
            TokenKind::Keyword(_)
                if matches!(self.peek_at(1), TokenKind::Dot)
                    && self.call_name_ahead().is_some() =>
            {
                let (name, len) = self.call_name_ahead().expect("checked by the guard");
                self.call_named(name, len)
            }
            TokenKind::Int(v) => {
                self.bump();
                Ok(Expr::Int(v))
            }
            TokenKind::Float(v) => {
                self.bump();
                Ok(Expr::Float(v))
            }
            TokenKind::Str(s) => {
                self.bump();
                Ok(Expr::Str(s))
            }
            TokenKind::Param(p) => {
                self.bump();
                Ok(Expr::Param(p))
            }
            TokenKind::Keyword("TRUE") => {
                self.bump();
                Ok(Expr::Bool(true))
            }
            TokenKind::Keyword("FALSE") => {
                self.bump();
                Ok(Expr::Bool(false))
            }
            TokenKind::Keyword("NULL") => {
                self.bump();
                Ok(Expr::Null)
            }
            TokenKind::Keyword("CASE") => self.case_expr(),
            TokenKind::Keyword("ALL")
                if matches!(self.peek_at(1), TokenKind::LParen)
                    && matches!(self.peek_at(2), TokenKind::Ident(_))
                    && matches!(self.peek_at(3), TokenKind::Keyword("IN")) =>
            {
                self.list_predicate(crate::ast::ListPredicateKind::All)
            }
            TokenKind::Keyword("COUNT") if matches!(self.peek_at(1), TokenKind::LParen) => {
                // count(...) — the keyword doubling as the aggregate's name.
                self.bump();
                self.call_args("count".to_string())
            }
            TokenKind::Keyword("EXISTS") if matches!(self.peek_at(1), TokenKind::LParen) => {
                self.bump();
                // `exists((a)-[:R]->(b))` is the PATTERN predicate, not the
                // property-null test — rewritten here so the evaluator never
                // has to guess which one a boolean argument meant.
                let trial = self.mark();
                self.bump(); // (
                if let Some(path) = self.trial_path() {
                    if self.eat(&TokenKind::RParen) {
                        return self.pattern_predicate(trial, path);
                    }
                }
                self.rewind(trial);
                self.call_args("exists".to_string())
            }
            TokenKind::Keyword("EXISTS") if matches!(self.peek_at(1), TokenKind::LBrace) => {
                self.bump();
                self.bump();
                let body = self.nested(Self::subquery_body)?;
                self.expect(&TokenKind::RBrace, "`}` closing EXISTS")?;
                // The predicate itself is a level above the query it runs.
                self.link(0)?;
                Ok(Expr::ExistsSub(Box::new(body)))
            }
            TokenKind::Keyword("COUNT") if matches!(self.peek_at(1), TokenKind::LBrace) => {
                self.bump();
                self.bump();
                let body = self.nested(Self::subquery_body)?;
                self.expect(&TokenKind::RBrace, "`}` closing COUNT")?;
                self.link(0)?;
                Ok(Expr::CountSub(Box::new(body)))
            }
            // SOFT keywords fall back to plain variables when their
            // structural form does not follow — the corpus aliases
            // `count(*) AS count` and then writes `WHERE count > 1`, which
            // is legal Cypher (only clause words are truly reserved).
            TokenKind::Keyword(
                "COUNT" | "EXISTS" | "SHOW" | "VECTOR" | "FULLTEXT" | "TRIGRAM" | "OPTIONS"
                | "EACH" | "INDEX" | "CONSTRAINT" | "REQUIRE" | "YIELD" | "BY" | "ON" | "KEY"
                | "ALL",
            ) => {
                // A soft keyword directly followed by `(` names a function —
                // Cypher 25's `vector(…)` constructor is one. The structural
                // forms that share a keyword (`count(…)`, `exists(…)`,
                // `all(x IN …)`) were claimed by the arms above.
                if let Some((name, len)) = self.call_name_ahead() {
                    return self.call_named(name, len);
                }
                let name = self.name_token("a variable")?;
                Ok(Expr::Var(name))
            }
            TokenKind::LParen => {
                // A bare pattern is a PREDICATE (`WHERE (a)-[:R]->()`). Try a
                // path parse; a RELATIONSHIP commits it, anything else
                // backtracks to a parenthesised expression — the same rule
                // pattern comprehensions use.
                let trial = self.mark();
                if let Some(path) = self.trial_path() {
                    // ACCEPTED IN VALUE POSITION TOO, as of the SNB
                    // Interactive parse ledger.
                    //
                    // Strict openCypher calls this `UnexpectedSyntax` and
                    // this used to refuse it, naming `exists(...)` as the
                    // remedy. But LDBC's PUBLISHED IC7 text is
                    //
                    //     not((liker)-[:KNOWS]-(person)) AS isNew
                    //
                    // in its RETURN, Neo4j accepts it, and it was the ONE
                    // statement of the twenty in the Interactive catalogue
                    // that this engine could not read. Refusing the
                    // benchmark's own query text to uphold a stricter
                    // reading of the grammar buys nothing: a pattern
                    // predicate evaluates to a BOOLEAN through the same
                    // `exists` hook wherever it appears (`eval.rs`), so a
                    // projection can hold one exactly as a `WHERE` can.
                    //
                    // `allow_bare_pattern` is kept because it still
                    // distinguishes the positions for anything that needs
                    // to; it no longer gates the parse.
                    let _ = self.allow_bare_pattern;
                    return self.pattern_predicate(trial, path);
                }
                self.rewind(trial);
                self.bump();
                let e = self.expr()?;
                self.expect(&TokenKind::RParen, "`)`")?;
                // Parentheses group and build no node: the level `expr`
                // counted for one is given back, so `((((1))))` is as tall as
                // `1` — which is what it is to everything that walks it.
                self.tall = self.tall.saturating_sub(STACK_PER_EXPR_LEVEL);
                Ok(e)
            }
            TokenKind::LBracket => self.list_or_comprehension(),
            TokenKind::LBrace => self.map_literal(),
            TokenKind::Ident(name) => {
                if name.eq_ignore_ascii_case("reduce")
                    && matches!(self.peek_at(1), TokenKind::LParen)
                {
                    return self.reduce_expr();
                }
                let lp = match name.to_ascii_lowercase().as_str() {
                    "any" => Some(crate::ast::ListPredicateKind::Any),
                    "none" => Some(crate::ast::ListPredicateKind::None),
                    "single" => Some(crate::ast::ListPredicateKind::Single),
                    _ => None,
                };
                if let Some(kind) = lp {
                    if matches!(self.peek_at(1), TokenKind::LParen)
                        && matches!(self.peek_at(2), TokenKind::Ident(_))
                        && matches!(self.peek_at(3), TokenKind::Keyword("IN"))
                    {
                        return self.list_predicate(kind);
                    }
                }
                // A (dotted) function name? Scanned without consuming unless
                // it lands on a call; a later segment may be a reserved word
                // (`engram.bits.and(…)`, `apoc.coll.contains(…)`).
                if let Some((call, len)) = self.call_name_ahead() {
                    return self.call_named(call, len);
                }
                self.bump();
                Ok(Expr::Var(name))
            }
            _ => self.refuse("an expression"),
        }
    }

    /// The pattern predicate a trial parse turned out to be. The pattern runs
    /// as a query of its own — an expansion per hop, inside the evaluator's
    /// frame for the predicate — so its hops and the frames that start it are
    /// part of this expression's estimate (see [`crate::stack`]).
    fn pattern_predicate(
        &mut self,
        trial: crate::stack::Mark,
        path: crate::stmt::PathPattern,
    ) -> Result<Expr, ParseError> {
        self.hold_matched_path(&path)?;
        self.conjoined(crate::stack::conjoined_terms([&path]), 0)?;
        self.close_nested(trial)?;
        self.link(0)?;
        Ok(Expr::PatternPredicate(Box::new(path)))
    }

    /// Arguments after the name; the caller has consumed up to (not
    /// including) `(`.
    fn call_args(&mut self, name: String) -> Result<Expr, ParseError> {
        self.expect(&TokenKind::LParen, "`(` opening arguments")?;
        if self.eat(&TokenKind::Star) {
            self.expect(&TokenKind::RParen, "`)` after `*`")?;
            return Ok(Expr::Call {
                name,
                distinct: false,
                args: vec![],
                star: true,
            });
        }
        let distinct = self.eat_kw("DISTINCT");
        let mut args = Vec::new();
        if !matches!(self.peek(), TokenKind::RParen) {
            loop {
                args.push(self.expr()?);
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RParen, "`)` closing arguments")?;
        // Cypher 25 writes a vector metric as a bare KEYWORD —
        // `vector_distance(a, b, COSINE)`, `vector_norm(v, EUCLIDEAN)` — and
        // Neo4j's grammar reads it as the string `'COSINE'`, never as a
        // variable (a variable named `cosine` in scope does not change it).
        // So does this, case-insensitively as a keyword is. Any other
        // argument is left to evaluate: a string metric is accepted too, and
        // an unknown bare word stays a variable the semantic check refuses.
        let metric_at = match (name.as_str(), args.len()) {
            ("vector_distance", 3) => Some(2),
            ("vector_norm", 2) => Some(1),
            _ => None,
        };
        if let Some(i) = metric_at {
            if let Expr::Var(v) = &args[i] {
                let keyword = v.to_ascii_uppercase();
                if matches!(
                    keyword.as_str(),
                    "EUCLIDEAN" | "EUCLIDEAN_SQUARED" | "MANHATTAN" | "COSINE" | "DOT" | "HAMMING"
                ) {
                    args[i] = Expr::Str(keyword);
                }
            }
        }
        // `vector(value, dimension, INTEGER)` — the coordinate TYPE is a bare
        // keyword too, by the same rule.
        if name == "vector" && args.len() == 3 {
            if let Expr::Var(v) = &args[2] {
                let keyword = v.to_ascii_uppercase();
                if crate::eval::vector_coordinate_type(&keyword).is_some() {
                    args[2] = Expr::Str(keyword);
                }
            }
        }
        // `engram.matrix(rows, dimension, FLOAT16)` — the code type is a bare
        // keyword too.
        if name == "engram.matrix" && args.len() == 3 {
            if let Expr::Var(v) = &args[2] {
                let keyword = v.to_ascii_uppercase();
                if matches!(keyword.as_str(), "FLOAT16" | "INTEGER8" | "INT8" | "BINARY") {
                    args[2] = Expr::Str(keyword);
                }
            }
        }
        // `nullIf(a, b)` IS `CASE WHEN a = b THEN null ELSE a END` (ledger
        // L-2644), written so here as the reference implementation rewrites
        // it before planning: every road, the type check and EXPLAIN take it
        // as that CASE, `a = b` is Cypher's equality (null on either side is
        // unknown, so `a` is answered; NaN equals nothing; `1 = 1.0`; lists
        // element by element), and `a` is evaluated again where the two
        // differ, as there. The comparison is one level more than a call.
        if name == "nullif" && args.len() == 2 {
            let b = args.pop().expect("two arguments");
            let a = args.pop().expect("two arguments");
            self.link(0)?;
            return Ok(Expr::Case {
                subject: None,
                arms: vec![(Expr::Bin(BinOp::Eq, Box::new(a.clone()), Box::new(b)), Expr::Null)],
                otherwise: Some(Box::new(a)),
            });
        }
        Ok(Expr::Call {
            name,
            distinct,
            args,
            star: false,
        })
    }

    fn case_expr(&mut self) -> Result<Expr, ParseError> {
        self.bump(); // CASE
        let subject = if matches!(self.peek(), TokenKind::Keyword("WHEN")) {
            None
        } else {
            Some(Box::new(self.expr()?))
        };
        let mut arms = Vec::new();
        while self.eat_kw("WHEN") {
            let when = self.expr()?;
            if !self.eat_kw("THEN") {
                return self.refuse("THEN after WHEN");
            }
            arms.push((when, self.expr()?));
        }
        if arms.is_empty() {
            return self.refuse("at least one WHEN arm");
        }
        let otherwise = if self.eat_kw("ELSE") {
            Some(Box::new(self.expr()?))
        } else {
            None
        };
        if !self.eat_kw("END") {
            return self.refuse("END closing CASE");
        }
        Ok(Expr::Case {
            subject,
            arms,
            otherwise,
        })
    }

    /// The rest of a pattern comprehension whose path a trial parse has read:
    /// `[WHERE p] | e ]`.
    ///
    /// The filter and the map are evaluated INSIDE the pattern's expansion —
    /// per match, with the hops' frames beneath them — so they are parsed
    /// inside the trial's account, and the whole of it is closed as one nested
    /// query (see [`crate::stack`]).
    fn pattern_comprehension(
        &mut self,
        trial: crate::stack::Mark,
        path: crate::stmt::PathPattern,
    ) -> Result<Expr, ParseError> {
        let filter = if self.eat_kw("WHERE") {
            Some(Box::new(self.predicate_expr()?))
        } else {
            None
        };
        self.expect(&TokenKind::Pipe, "`|` before the comprehension expression")?;
        let map = Box::new(self.expr()?);
        self.expect(&TokenKind::RBracket, "`]` closing a pattern comprehension")?;
        self.hold_matched_path(&path)?;
        self.conjoined(crate::stack::conjoined_terms([&path]), 0)?;
        self.close_nested(trial)?;
        self.link(0)?;
        Ok(Expr::PatternComp {
            path: Box::new(path),
            filter,
            map,
        })
    }

    fn list_or_comprehension(&mut self) -> Result<Expr, ParseError> {
        self.bump(); // [
        // A pattern comprehension `[ (n)-[:T]->(m) … | e ]`? Try a path parse
        // with backtracking; commit only if a RELATIONSHIP followed (that is
        // what distinguishes it from a parenthesized expression in a list).
        if matches!(self.peek(), TokenKind::LParen) {
            let trial = self.mark();
            if let Some(path) = self.trial_path() {
                if matches!(self.peek(), TokenKind::Pipe | TokenKind::Keyword("WHERE")) {
                    return self.pattern_comprehension(trial, path);
                }
            }
            self.rewind(trial);
        }
        // A pattern comprehension that BINDS the path: `[p = (n)-[:T]->() | e]`.
        if let (TokenKind::Ident(pv), TokenKind::Eq) =
            (self.peek().clone(), self.peek_at(1).clone())
        {
            let trial = self.mark();
            self.bump(); // p
            self.bump(); // =
            if let Some(mut path) = self.trial_path() {
                if matches!(self.peek(), TokenKind::Pipe | TokenKind::Keyword("WHERE")) {
                    path.var = Some(pv);
                    return self.pattern_comprehension(trial, path);
                }
            }
            self.rewind(trial);
        }
        // `[x IN xs …]` — two-token lookahead decides.
        if let (TokenKind::Ident(var), TokenKind::Keyword("IN")) =
            (self.peek().clone(), self.peek_at(1).clone())
        {
            self.bump();
            self.bump();
            let source = self.expr()?;
            let filter = if self.eat_kw("WHERE") {
                Some(Box::new(self.predicate_expr()?))
            } else {
                None
            };
            let map = if self.eat(&TokenKind::Pipe) {
                Some(Box::new(self.expr()?))
            } else {
                None
            };
            self.expect(&TokenKind::RBracket, "`]` closing a comprehension")?;
            return Ok(Expr::ListComp {
                var,
                source: Box::new(source),
                filter,
                map,
            });
        }
        let mut items = Vec::new();
        if !matches!(self.peek(), TokenKind::RBracket) {
            loop {
                items.push(self.expr()?);
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RBracket, "`]` closing a list")?;
        Ok(Expr::List(items))
    }

    fn map_literal(&mut self) -> Result<Expr, ParseError> {
        self.bump(); // {
        let mut entries: Vec<(String, Expr)> = Vec::new();
        if !matches!(self.peek(), TokenKind::RBrace) {
            loop {
                let at = self.pos();
                let key = self.name_token("a map key")?;
                if entries.iter().any(|(k, _)| *k == key) {
                    return Err(ParseError::DuplicateMapKey { key, at });
                }
                self.expect(&TokenKind::Colon, "`:` after a map key")?;
                entries.push((key, self.expr()?));
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RBrace, "`}` closing a map")?;
        Ok(Expr::Map(entries))
    }

    fn reduce_expr(&mut self) -> Result<Expr, ParseError> {
        self.bump(); // reduce
        self.expect(&TokenKind::LParen, "`(` after reduce")?;
        let acc = self.name_token("the accumulator variable")?;
        self.expect(&TokenKind::Eq, "`=` after the accumulator")?;
        let init = self.expr()?;
        self.expect(&TokenKind::Comma, "`,` after the initial value")?;
        let var = self.name_token("the bound variable")?;
        if !self.eat_kw("IN") {
            return self.refuse("IN after the bound variable");
        }
        let source = self.expr()?;
        self.expect(&TokenKind::Pipe, "`|` before the step expression")?;
        let step = self.expr()?;
        self.expect(&TokenKind::RParen, "`)` closing reduce")?;
        Ok(Expr::Reduce {
            acc,
            init: Box::new(init),
            var,
            source: Box::new(source),
            step: Box::new(step),
        })
    }

    /// `any/all/none/single(var IN list WHERE predicate)`.
    fn list_predicate(&mut self, kind: crate::ast::ListPredicateKind) -> Result<Expr, ParseError> {
        self.bump(); // the quantifier word
        self.expect(&TokenKind::LParen, "`(`")?;
        let var = self.name_token("the bound variable")?;
        if !self.eat_kw("IN") {
            return self.refuse("IN after the bound variable");
        }
        let source = self.expr()?;
        if !self.eat_kw("WHERE") {
            return self.refuse("WHERE (a list predicate needs one)");
        }
        let filter = self.predicate_expr()?;
        self.expect(&TokenKind::RParen, "`)` closing the predicate")?;
        Ok(Expr::ListPredicate {
            kind,
            var,
            source: Box::new(source),
            filter: Box::new(filter),
        })
    }

    /// `expr {.a, .*, k: v, var}` — the caller has NOT consumed the brace.
    fn map_projection(&mut self, of: Expr) -> Result<Expr, ParseError> {
        use crate::ast::MapProjectionItem as Item;
        self.bump(); // {
        let mut items = Vec::new();
        if !matches!(self.peek(), TokenKind::RBrace) {
            loop {
                if self.eat(&TokenKind::Dot) {
                    if self.eat(&TokenKind::Star) {
                        items.push(Item::AllProperties);
                    } else {
                        items.push(Item::Property(self.name_token("a property name")?));
                    }
                } else {
                    let name = self.name_token("a projection item")?;
                    if self.eat(&TokenKind::Colon) {
                        items.push(Item::Entry(name, self.expr()?));
                    } else {
                        items.push(Item::Variable(name));
                    }
                }
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RBrace, "`}` closing the map projection")?;
        Ok(Expr::MapProjection {
            of: Box::new(of),
            items,
        })
    }
}

#[cfg(test)]
mod trial_parses {
    //! The speculative path parses (`Parser::trial_path`) do their work once
    //! per place: these count the work, so that a parser which re-parses what
    //! a trial already read fails here rather than by taking a minute.

    use super::*;

    /// The shapes whose trial parse nests: `open` repeated, a `1`, then
    /// `close` repeated. Each tries a path at a `(` that holds an expression
    /// (a property map), which holds the next level.
    const SHAPES: [(&str, &str, &str); 8] = [
        ("a parenthesised map", "({a: ", "})"),
        ("a parenthesised map in a list", "[({a: ", "})]"),
        ("a parenthesised map in exists()", "exists(({a: ", "}))"),
        ("a parenthesised map after a name and =, in a list", "[p = ({a: ", "})]"),
        ("a pattern in a list", "[(a {x: ", "})-->()]"),
        ("a pattern in exists(), and more", "exists((a {x: ", "})-->() AND true)"),
        ("a pattern after a name and =, in a list", "[p = (a {x: ", "})-->()]"),
        ("a pattern predicate", "(a {x: ", "})-->()"),
    ];

    /// Parse `src` as an expression on the declared stack: whether it parsed,
    /// how many atoms were parsed (re-parses included) and how many paths
    /// were tried rather than answered from memory.
    #[allow(clippy::disallowed_methods)] // a test sizing its own stack
    fn work(src: String) -> (bool, u64, u64) {
        std::thread::Builder::new()
            .stack_size(MIN_PARSER_STACK_BYTES)
            .spawn(move || {
                let mut p = Parser::new(&src).expect("lexes");
                let parsed = p.expr().and_then(|_| p.expect_eof());
                (parsed.is_ok(), p.atoms, p.paths_tried)
            })
            .expect("spawn")
            .join()
            .expect("the parser must answer, not overflow the stack")
    }

    /// THE CANARY. Before a trial was remembered, each level of these shapes
    /// doubled the atoms parsed (tripled them, for the ones that try a path
    /// at two places): at twenty levels a parenthesised map took a million
    /// atoms where it now takes a few hundred. The bound is quadratic and
    /// generous; what it cannot be met by is an exponent.
    #[test]
    fn nesting_costs_a_polynomial_amount_of_work_not_an_exponential() {
        for (what, open, close) in SHAPES {
            let mut accepted = 0;
            let mut before: Option<u64> = None;
            for levels in 1..=70usize {
                let src = format!("{}1{}", open.repeat(levels), close.repeat(levels));
                let tokens = Parser::new(&src).expect("lexes").tokens.len() as u64;
                let (parsed, atoms, paths) = work(src);
                accepted += usize::from(parsed);
                let n = levels as u64;
                assert!(
                    atoms <= 8 * (n + 2) * (n + 2),
                    "{what}, {levels} levels: {atoms} atoms parsed"
                );
                // A place is tried at most once, and there are fewer places
                // than tokens.
                assert!(paths <= tokens, "{what}, {levels} levels: {paths} paths tried over {tokens} tokens");
                // And one level more never doubles the work.
                if let Some(before) = before {
                    assert!(
                        atoms <= before + 16 * (n + 2),
                        "{what}: {before} atoms at {} levels, {atoms} at {levels}",
                        levels - 1
                    );
                }
                before = Some(atoms);
            }
            // The limits were reached from both sides: some depths parse, and
            // the deepest are refused (by the nesting limit or the stack
            // budget), and refusing is as cheap as parsing.
            assert!(accepted >= 5, "{what}: only {accepted} depths parsed");
            assert!(accepted < 70, "{what}: nothing bounded the nesting");
            eprintln!(
                "{what}: {accepted} depths parse, and seventy levels are refused after {} atoms",
                before.unwrap_or(0)
            );
        }
    }

    /// Remembering a trial changes how often a path is parsed, never what the
    /// expression is: a pattern is still a pattern wherever one was
    /// recognised, and a parenthesised expression still an expression.
    #[test]
    fn what_a_trial_finds_is_what_it_always_found() {
        let parsed = |src: &str| crate::parse_expression(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
        let is_pattern_predicate = |e: &Expr| matches!(e, Expr::PatternPredicate(p) if p.hops.len() == 1);
        // A bare pattern is a predicate, in each place a trial looks for one.
        assert!(is_pattern_predicate(&parsed("(a)-[:R]->(b)")));
        assert!(is_pattern_predicate(&parsed("exists((a)-[:R]->(b))")));
        assert!(matches!(parsed("NOT (a)-[:R]->(b)"), Expr::Not(p) if is_pattern_predicate(&p)));
        assert!(matches!(parsed("[(a)-[:R]->(b)]"), Expr::List(items) if is_pattern_predicate(&items[0])));
        assert!(matches!(
            parsed("exists((a)-[:R]->(b) AND true)"),
            Expr::Call { name, args, .. } if name == "exists"
                && matches!(&args[0], Expr::And(l, _) if is_pattern_predicate(l))
        ));
        // A comprehension over one, bound or not.
        assert!(matches!(parsed("[(a)-[:R]->(b) | b.x]"), Expr::PatternComp { path, .. } if path.var.is_none()));
        assert!(matches!(
            parsed("[p = (a)-[:R]->(b) WHERE b.x > 1 | p]"),
            Expr::PatternComp { path, filter: Some(_), .. } if path.var.as_deref() == Some("p")
        ));
        // And what only looks like one at its first token is an expression.
        assert_eq!(parsed("(1)"), Expr::Int(1));
        assert_eq!(parsed("(a)"), Expr::Var("a".to_string()));
        assert_eq!(parsed("[(a)]"), Expr::List(vec![Expr::Var("a".to_string())]));
        assert_eq!(
            parsed("({a: ({a: 1})})"),
            Expr::Map(vec![("a".to_string(), Expr::Map(vec![("a".to_string(), Expr::Int(1))]))])
        );
        assert!(matches!(parsed("exists(n.x)"), Expr::Call { name, .. } if name == "exists"));
        assert!(matches!(
            parsed("[p = (a)]"),
            Expr::List(items) if matches!(&items[0], Expr::Bin(BinOp::Eq, _, _))
        ));
        // The same place is read as both: a path that is tried, found, and
        // not committed to by the first caller is the pattern the next one
        // takes it for.
        assert!(matches!(
            parsed("[(a {x: [(b)-[:R]->(c)]})-[:S]->(d), (a {x: 1})]"),
            Expr::List(items) if is_pattern_predicate(&items[0]) && !is_pattern_predicate(&items[1])
        ));
    }
}
