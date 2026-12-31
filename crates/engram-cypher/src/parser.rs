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
use crate::stmt::{Gives, RowsBody};
use crate::stack::{CHAIN_SPINE_MAX, CONCAT_FN, FOLD_FN, TRIM_FN, STACK_PER_EXPR_LEVEL, fold_operator, join_chain};
use crate::token::{LexError, TokenKind, Tokens};

mod words;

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
    /// What stands before the statement after `CYPHER` names a version, an
    /// option or a value there is none of ([`crate::tokens_of_statement`]).
    Option {
        /// What is wrong with it, in Neo4j's words.
        says: String,
        /// Its byte offset.
        at: usize,
    },
    /// A constraint asks a property for a type no constraint takes
    /// (`REQUIRE n.x IS :: ANY`), in Neo4j's words, and what is wrong with it.
    InvalidPropertyType {
        /// Whether it is a relationship's property.
        on_relationships: bool,
        /// The type, by its canonical names.
        of_type: String,
        /// Why no constraint takes it: a sentence.
        why: String,
        /// Byte offset of the type.
        at: usize,
    },
    /// The names from around the statement's bodies are to be handed on by more `WITH`s than one statement may have made
    /// for it ([`crate::clause::NAMES_HANDED_ON_MOST`]).
    HandedOnTooOften {
        /// How often they may be.
        most: usize,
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
            ParseError::Option { says, at } => write!(f, "{says} (at byte {at})"),
            ParseError::MergeParameterMap { at } => write!(f, "{MERGE_PARAMETER_MAP} at byte {at}"),
            ParseError::HandedOnTooOften { most } => write!(
                f,
                "a CALL's names are handed on through too many WITHs: {most} times at the most in one statement, each name \
                 by each WITH (use fewer names from outside in the body, or fewer WITHs)"
            ),
            ParseError::InvalidPropertyType { on_relationships, of_type, why, at } => {
                let entity = if *on_relationships { "relationship" } else { "node" };
                write!(
                    f,
                    "Failed to create {entity} property type constraint: Invalid property type `{of_type}`. {why} \
                     (at byte {at})"
                )
            }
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

/// What one statement's parse may copy of what it has parsed, whatever its
/// length (see [`Parser::copy_of`]).
const COPIED_BYTES_FLOOR: usize = 64 * 1024;

/// And what it may copy besides for each byte of its text. An operand of two
/// bytes (`a,`) parses to a node of some hundred bytes with its name, in a
/// vector up to twice as long as it holds, so a byte of text is a hundred or so
/// bytes of tree at the most, and a statement that copies every operand it has
/// once, tried as a pattern first, stays under this.
const COPIED_BYTES_PER_TEXT_BYTE: usize = 256;

pub(crate) struct Parser<'a> {
    pub(crate) src: &'a str,
    pub(crate) tokens: Tokens,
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
    /// How many queries that run inside another are open around the place
    /// being read ([`Parser::nested`]).
    pub(crate) inner: u32,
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
    /// The tokens, by place, whose name holds a character of the engine's own
    /// names and was read as a stored one's
    /// ([`Parser::no_name_of_the_engines`]).
    stored_names: std::collections::BTreeSet<usize>,
    /// The bytes of parsed operands copied so far: [`Parser::copy_of`]'s.
    copied: usize,
    /// Where a CALL in a form only a STANDALONE call may have was read, until
    /// its query is seen to hold nothing else (`Parser::standalone_calls_stand_alone`).
    pub(crate) standalone: Option<&'static str>,
    /// The conditions read inside the patterns parsed so far that no WHERE
    /// holds yet: a label expression other than names that are all required,
    /// and a pattern's own WHERE. Whoever parses a pattern takes those pushed
    /// since it began, and conjoins them with the WHERE it reads.
    pub(crate) lifted: Vec<Expr>,
    /// The names chosen by expressions in the clause being read, and where in
    /// it each goes (`crate::stmt::named`).
    pub(crate) open_names: Vec<crate::stmt::NamePlace>,
    /// Where the element about to be read stands in its clause, for a name in
    /// it: set right before each, and taken by it. `None` where a name may
    /// not be chosen: a pattern inside an expression, or one that repeats a
    /// part of itself.
    pub(crate) name_at: Option<crate::stmt::NameAt>,
    /// Whether a `|` after a label ends the expression being read: in the
    /// WHERE of a comprehension, whose `|` opens what it answers. Not inside
    /// brackets of any kind there, which every nested expression is.
    bar_ends: bool,
    /// The planner hints that name an index, in the order read
    /// ([`crate::parse_any_hinted`]): the statement runs without them, and a
    /// server asks whether each names an index its graph holds.
    pub(crate) hints: Vec<crate::stmt::IndexHint>,
    /// The namespace the query being read reads, as the `USE NAMESPACE`
    /// opening it, or a query around it, names: `None` for the statement's
    /// own. Each index hint is recorded with it, so a server looks the hint
    /// up in the graph its arm runs on, never the session's own.
    pub(crate) use_namespace: Option<u32>,
    /// What the query being read is the body of, and what one opened next
    /// would be: which variables a LET finds given already.
    pub(crate) body: crate::clause::Body,
    pub(crate) next_body: crate::clause::Body,
    /// What `linenumber()` and `file()` stand for here
    /// (`crate::clause::csv_place`), how many LOAD CSVs were read, and what
    /// was asked of their records.
    pub(crate) csv_place: crate::clause::CsvPlace,
    pub(crate) csv_read: u32,
    pub(crate) csv_asked: std::collections::BTreeSet<String>,
    /// The variables the LETs inside expressions gave, and where, until the
    /// clause around each is read (`Parser::lets_inside`).
    pub(crate) inner_lets: Vec<(String, usize)>,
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
        path: Box<crate::stmt::PathPattern>,
        /// The conditions lifted out of it.
        lifted: Vec<Expr>,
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

/// Whether `name` holds a character the engine's own names begin with.
fn marked_as_the_engines(name: &str) -> bool {
    name.contains(['\0', '\u{1}'])
}

impl<'a> Parser<'a> {
    /// A parser of the statement `src`, past the `CYPHER` and the options
    /// before it.
    pub(crate) fn of_statement(src: &'a str) -> Result<Parser<'a>, ParseError> {
        crate::options::end(src)?;
        Ok(Parser::over(src, Tokens::of_statement(src)?))
    }

    pub(crate) fn new(src: &'a str) -> Result<Parser<'a>, ParseError> {
        Ok(Parser::over(src, Tokens::of(src)?))
    }

    fn over(src: &'a str, tokens: Tokens) -> Parser<'a> {
        Parser {
            src,
            tokens,
            at: 0,
            allow_bare_pattern: true,
            depth: 0,
            inner: 0,
            tall: 0,
            held: 0,
            pending: None,
            trials: std::collections::BTreeMap::new(),
            stored_names: std::collections::BTreeSet::new(),
            copied: 0,
            standalone: None,
            lifted: Vec::new(),
            open_names: Vec::new(),
            name_at: None,
            bar_ends: false,
            hints: Vec::new(),
            use_namespace: None,
            body: crate::clause::Body::Whole,
            next_body: crate::clause::Body::Whole,
            csv_place: crate::clause::CsvPlace::None,
            csv_read: 0,
            csv_asked: std::collections::BTreeSet::new(),
            inner_lets: Vec::new(),
            #[cfg(test)]
            paths_tried: 0,
            #[cfg(test)]
            atoms: 0,
        }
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
                lifted,
                at,
                held,
                tall,
            }) => {
                let path = crate::stmt::PathPattern::clone(path);
                self.lifted.extend(lifted.iter().cloned());
                (self.at, self.held, self.tall) = (*at, *held, *tall);
                return Some(path);
            }
            None => {}
        }
        #[cfg(test)]
        {
            self.paths_tried += 1;
        }
        let before = self.lifted.len();
        let found = match self.path_pattern() {
            Ok(path) if !path.hops.is_empty() => Some(path),
            _ => {
                self.lifted.truncate(before);
                None
            }
        };
        let outcome = match &found {
            Some(path) => Trial::Path {
                path: Box::new(path.clone()),
                lifted: self.lifted[before..].to_vec(),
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
            self.no_name_of_the_engines()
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
                if marked_as_the_engines(&s) {
                    self.stored_names.insert(self.at);
                }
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

    /// The name of a variable or an alias, read as [`Parser::name_token`]
    /// reads one. EVERY variable the parser takes comes through here.
    pub(crate) fn variable_token(&mut self, expected: &str) -> Result<String, ParseError> {
        let at = self.at;
        let name = self.name_token(expected)?;
        self.names_a_variable(at);
        Ok(name)
    }

    /// The name token at `at` turned out to be a variable's.
    fn names_a_variable(&mut self, at: usize) {
        self.stored_names.remove(&at);
    }

    /// No name of the statement is one the engine gives (ledger L-2764). The
    /// engine names what a statement leaves without a name, each such name
    /// beginning with U+0000 or U+0001. So a quoted name that holds one of
    /// them is refused, unless it was read as what a graph may have stored
    /// under it: a label, a type, a property key, an index's name
    /// ([`Parser::name_token`]), which is read however it is spelled.
    ///
    /// ASKED ONCE, OF THE TOKENS, AS THE STATEMENT ENDS. A place that takes a
    /// variable and says nothing of it is refused here, and not let through; a
    /// path tried and rolled back leaves only what the same token is in the
    /// reading that stood.
    fn no_name_of_the_engines(&self) -> Result<(), ParseError> {
        let refused = self.tokens.onward(0).enumerate().find(|(i, t)| {
            matches!(&t.kind, TokenKind::Ident(name) if marked_as_the_engines(name)) && !self.stored_names.contains(i)
        });
        match refused {
            Some((_, t)) => Err(ParseError::Unexpected {
                expected: "a variable name without the characters U+0000 and U+0001".into(),
                found: "a name that holds one".into(),
                at: t.at,
            }),
            None => Ok(()),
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
        let bar_ends = std::mem::replace(&mut self.bar_ends, false);
        let r = self.deeper(Self::or_expr);
        self.bar_ends = bar_ends;
        r
    }

    /// The WHERE of a comprehension: a predicate ([`Parser::predicate_expr`])
    /// that a `|` ends, after a label too. `[x IN xs WHERE x:A | x.name]` is a
    /// filter and what it answers, never the labels `A|x`; `(x:A|B)` in its
    /// own parentheses is the two.
    fn comprehension_filter(&mut self) -> Result<Expr, ParseError> {
        let bare = std::mem::replace(&mut self.allow_bare_pattern, true);
        let bar_ends = std::mem::replace(&mut self.bar_ends, true);
        let r = self.deeper(Self::or_expr);
        self.allow_bare_pattern = bare;
        self.bar_ends = bar_ends;
        r
    }

    /// A copy of a parsed operand, for a form that is written by using one
    /// twice: the ONE place the parser copies an expression.
    ///
    /// The bytes copied are counted over the whole statement and held to a
    /// bound in proportion to its text, before the copy is made. The nesting
    /// and stack limits hold a tree's height, and say nothing of its size.
    pub(crate) fn copy_of(&mut self, e: &Expr) -> Result<Expr, ParseError> {
        let bytes = crate::cache::expr_bytes(e).saturating_add(std::mem::size_of::<Expr>());
        let bound = COPIED_BYTES_FLOOR.saturating_add(self.src.len().saturating_mul(COPIED_BYTES_PER_TEXT_BYTE));
        self.copied = self.copied.saturating_add(bytes);
        if self.copied > bound {
            return self.refuse(&format!(
                "a statement whose repeated operands stay under {bound} bytes (chained comparisons and nullIf() \
                 nested in one another)"
            ));
        }
        Ok(e.clone())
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
                let last = legs.len() - 1;
                for (i, (op, rhs, tall)) in legs.into_iter().enumerate() {
                    // The next leg's left side; the last leg has none after it.
                    let next = if i == last { Expr::Null } else { self.copy_of(&rhs)? };
                    let leg = Expr::Bin(op, Box::new(std::mem::replace(&mut lhs, next)), Box::new(rhs));
                    conjuncts.push((leg, lhs_tall.max(tall).saturating_add(STACK_PER_EXPR_LEVEL)));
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
                if self.eat_type_word() {
                    e = self.type_predicate(e, negated)?;
                    continue;
                }
                if let Some(form) = self.eat_normal_form() {
                    e = self.normalized_test(e, form, negated)?;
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
                self.eat_type_word();
                e = self.type_predicate(e, false)?;
            } else {
                return Ok(e);
            }
        }
    }

    /// Whether `::` comes next: a type predicate's (ledger L-2359). A label
    /// predicate's single colon is taken by [`Parser::postfix`] before here.
    pub(crate) fn at_type_colons(&self) -> bool {
        matches!(self.peek(), TokenKind::Colon) && matches!(self.peek_at(1), TokenKind::Colon)
    }

    /// Take the `::` or the word `TYPED` that opens a type, if one is next.
    pub(crate) fn eat_type_word(&mut self) -> bool {
        if self.at_type_colons() {
            self.bump();
            self.bump();
            return true;
        }
        if matches!(self.peek(), TokenKind::Ident(w) if w.eq_ignore_ascii_case("TYPED")) {
            self.bump();
            return true;
        }
        false
    }

    /// `e :: T`, `e IS :: T`, `e IS TYPED T` or one of them with `NOT`, past
    /// the word that opens its type (ledger L-2359): the internal call [`crate::types::TYPE_PREDICATE`] on the value and the
    /// type's canonical text, under NOT for `IS NOT ::`.
    fn type_predicate(&mut self, e: Expr, negated: bool) -> Result<Expr, ParseError> {
        let spec = self.type_spec()?;
        self.link(0)?;
        let call = Expr::Call {
            name: crate::types::TYPE_PREDICATE.to_string(),
            distinct: false,
            args: vec![e, Expr::Str(spec.canonical())],
            star: false,
        };
        Ok(if negated { Expr::Not(Box::new(call)) } else { call })
    }

    /// The type at the cursor, past the word that opens it.
    pub(crate) fn type_spec(&mut self) -> Result<crate::types::TypeSpec, ParseError> {
        match crate::types::parse_type(&mut TypeTokens { p: self }) {
            Ok(spec) => Ok(spec),
            Err(expected) => self.refuse(&expected),
        }
    }

    /// Take `[NFC | NFD | NFKC | NFKD] NORMALIZED`, if it comes next: the
    /// form's name, NFC where none is written.
    fn eat_normal_form(&mut self) -> Option<&'static str> {
        let word = |t: &TokenKind, w: &str| matches!(t, TokenKind::Ident(x) if x.eq_ignore_ascii_case(w));
        if word(self.peek(), "NORMALIZED") {
            self.bump();
            return Some("NFC");
        }
        let form = ["NFC", "NFD", "NFKC", "NFKD"].into_iter().find(|f| word(self.peek(), f))?;
        if !word(self.peek_at(1), "NORMALIZED") {
            return None;
        }
        self.bump();
        self.bump();
        Some(form)
    }

    /// `e IS [NOT] [form] NORMALIZED`, past its words: the internal call
    /// [`crate::unicode::NORMALIZED_TEST`] on the value and the form's name,
    /// under NOT for `IS NOT`.
    fn normalized_test(&mut self, e: Expr, form: &str, negated: bool) -> Result<Expr, ParseError> {
        self.link(0)?;
        let call = Expr::Call {
            name: crate::unicode::NORMALIZED_TEST.to_string(),
            distinct: false,
            args: vec![e, Expr::Str(form.to_string())],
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
        let plus_or_minus = |t: &TokenKind| match t {
            TokenKind::Plus => Some(BinOp::Add),
            TokenKind::Minus => Some(BinOp::Sub),
            _ => None,
        };
        let mut e = self.arithmetic(Self::multiplicative, plus_or_minus)?;
        // `||` binds as `+` and `-` do, left to right.
        while matches!(self.peek(), TokenKind::Concat) {
            e = self.concatenation(e)?;
            e = self.arithmetic_from(e, Self::multiplicative, plus_or_minus)?;
        }
        Ok(e)
    }

    /// `first || b || …`, its first `||` next: a call of [`CONCAT_FN`] over the
    /// operands, one level over the tallest of them however many there are.
    fn concatenation(&mut self, first: Expr) -> Result<Expr, ParseError> {
        let mut args = vec![first];
        let mut tallest = std::mem::take(&mut self.tall);
        while self.eat(&TokenKind::Concat) {
            args.push(self.multiplicative()?);
            tallest = tallest.max(std::mem::take(&mut self.tall));
        }
        self.link(tallest)?;
        Ok(Expr::Call {
            name: CONCAT_FN.to_string(),
            distinct: false,
            args,
            star: false,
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
        self.arithmetic_from(first, operand, operator)
    }

    /// [`Parser::arithmetic`] past its first operand, whose estimate is in
    /// `tall`.
    fn arithmetic_from(
        &mut self,
        first: Expr,
        operand: fn(&mut Self) -> Result<Expr, ParseError>,
        operator: fn(&TokenKind) -> Option<BinOp>,
    ) -> Result<Expr, ParseError> {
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
            if self.eat(&TokenKind::LeastInt) {
                return Ok(Expr::Int(i64::MIN));
            }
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
                && matches!(
                    self.peek_at(1),
                    TokenKind::Ident(_)
                        | TokenKind::Keyword(_)
                        | TokenKind::Bang
                        | TokenKind::Percent
                        | TokenKind::LParen
                )
            {
                let labels = match self.label_expression(!self.bar_ends, false)?.names() {
                    Ok(names) => names,
                    Err(expression) => {
                        let subject = e;
                        let left = std::mem::take(&mut self.tall);
                        e = self.label_test(&subject, &expression, false)?;
                        self.tall = self
                            .tall
                            .saturating_add(left)
                            .saturating_add(expression.levels().saturating_mul(STACK_PER_EXPR_LEVEL));
                        self.within_stack()?;
                        continue;
                    }
                };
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
            // Its `-` takes away from what stands before it: `0 - 9223372036854775808`.
            TokenKind::LeastInt => Err(ParseError::Lex(LexError::BadNumber {
                at: self.pos(),
                text: i64::MIN.unsigned_abs().to_string(),
            })),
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
                    && self.a_variable_is_at(2)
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
                let (bodies, _) = self.nested(Self::subquery_bodies)?;
                self.expect(&TokenKind::RBrace, "`}` closing EXISTS")?;
                // The predicate itself is a level above the query it runs.
                self.link(0)?;
                // A union has a row where one of its arms has, repeated rows
                // or not: an EXISTS of each.
                let tall = std::mem::take(&mut self.tall);
                let arms = bodies.into_iter().map(|b| (Expr::ExistsSub(Box::new(b)), tall)).collect();
                self.join(arms, Expr::Or)
            }
            TokenKind::Keyword("COUNT") if matches!(self.peek_at(1), TokenKind::LBrace) => {
                self.bump();
                self.bump();
                let (bodies, all) = self.nested(Self::subquery_bodies)?;
                self.expect(&TokenKind::RBrace, "`}` closing COUNT")?;
                self.link(0)?;
                // A UNION counts each row once, whichever side it is from:
                // the arms' rows are told apart together.
                if bodies.len() > 1 && !all {
                    let query = self.gathered(bodies, all)?;
                    return Ok(Expr::RowsSub(Box::new(RowsBody { gives: Gives::Count, query })));
                }
                // UNION ALL has the rows of every arm: the sum of their counts.
                let tall = std::mem::take(&mut self.tall);
                let mut counts = bodies.into_iter().map(|b| Expr::CountSub(Box::new(b)));
                let first = counts.next().expect("a COUNT has a body");
                let legs: Vec<(BinOp, Expr, u32)> = counts.map(|c| (BinOp::Add, c, tall)).collect();
                self.fold(first, tall, legs)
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
                let name = self.variable_token("a variable")?;
                Ok(Expr::Var(name))
            }
            TokenKind::Keyword("SHORTESTPATH" | "ALLSHORTESTPATHS") => self.shortest_path_expression(),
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
                        && self.a_variable_is_at(2)
                        && matches!(self.peek_at(3), TokenKind::Keyword("IN"))
                    {
                        return self.list_predicate(kind);
                    }
                }
                if self.begins_collect() {
                    self.bump();
                    self.bump();
                    let query = self.nested(Self::collect_body)?;
                    self.expect(&TokenKind::RBrace, "`}` closing COLLECT")?;
                    self.link(0)?;
                    return Ok(Expr::RowsSub(Box::new(RowsBody { gives: Gives::List, query })));
                }
                // A (dotted) function name? Scanned without consuming unless
                // it lands on a call; a later segment may be a reserved word
                // (`engram.bits.and(…)`, `apoc.coll.contains(…)`).
                if let Some((call, len)) = self.call_name_ahead() {
                    return self.call_named(call, len);
                }
                let name = self.variable_token("a variable")?;
                Ok(Expr::Var(name))
            }
            // A sort's words and `END` name a variable too, and no function.
            TokenKind::Keyword(_) if self.a_variable_is_at(0) && !matches!(self.peek_at(1), TokenKind::LParen) => {
                let name = self.variable_token("a variable")?;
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
        let lifted = self.lifted.split_off(trial.lifted);
        self.hold_matched_path(&path)?;
        self.conjoined(crate::stack::conjoined_terms([&path]) + lifted.len(), 0)?;
        self.close_nested(trial)?;
        self.link(0)?;
        // A pattern with conditions of its own is the EXISTS that holds them.
        Ok(match Expr::join(lifted, Expr::And) {
            None => Expr::PatternPredicate(Box::new(path)),
            where_ => Expr::ExistsSub(Box::new(crate::stmt::SubqueryBody::Pattern {
                pattern: crate::stmt::Pattern { paths: vec![path] },
                where_,
                bare: true,
            })),
        })
    }

    /// The sum of `COUNT { path }` for each of `paths`, made by the parser and
    /// charged to the statement's stack as ones that were written.
    fn counts_of(&mut self, paths: Vec<crate::stmt::PathPattern>) -> Result<Expr, ParseError> {
        let mut counts = Vec::with_capacity(paths.len());
        for path in paths {
            let trial = self.mark();
            self.hold_matched_path(&path)?;
            self.conjoined(crate::stack::conjoined_terms([&path]), 0)?;
            self.close_nested(trial)?;
            counts.push(Expr::CountSub(Box::new(crate::stmt::SubqueryBody::Pattern {
                pattern: crate::stmt::Pattern { paths: vec![path] },
                where_: None,
                bare: false,
            })));
        }
        // As many levels of `+` as a balanced tree of them has, and the count's own.
        let sums = counts.len().next_power_of_two().trailing_zeros();
        self.tall = self.tall.saturating_add(sums.saturating_mul(STACK_PER_EXPR_LEVEL));
        self.link(0)?;
        Ok(Expr::join(counts, |a, b| Expr::Bin(BinOp::Add, a, b)).expect("a degree has a part"))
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
        // Neo4j's other names for a function are read as the function, before
        // anything asks which it is: an aggregate under either name is one.
        let name = match other_name_of(&name) {
            Some(known) => known.to_string(),
            None => name,
        };
        if matches!(self.peek(), TokenKind::RParen) {
            if let Some(of_the_record) = self.of_the_csv_record(&name)? {
                self.bump();
                return Ok(of_the_record);
            }
        }
        if name == "trim" {
            if let Some(call) = self.trim_from()? {
                return Ok(call);
            }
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
        if name.starts_with("apoc.") {
            match crate::apoc::graph::read(&name, &mut args) {
                Ok(None) => {}
                Ok(Some(crate::apoc::graph::Read::As(e))) => {
                    self.link(0)?;
                    return Ok(e);
                }
                Ok(Some(crate::apoc::graph::Read::Counts(paths))) => return self.counts_of(paths),
                Err(takes) => return self.refuse(takes),
            }
        }
        // `normalize(text, NFKC)`: the form is a bare keyword too, and by the
        // same rule no variable.
        if name == "normalize" && args.len() == 2 {
            if let Expr::Var(v) = &args[1] {
                if crate::unicode::Form::of(v).is_some() {
                    args[1] = Expr::Str(v.to_ascii_uppercase());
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
            let compared = self.copy_of(&a)?;
            return Ok(Expr::Case {
                subject: None,
                arms: vec![(Expr::Bin(BinOp::Eq, Box::new(compared), Box::new(b)), Expr::Null)],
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

    /// `trim([LEADING | TRAILING | BOTH] [character] FROM text)` past its `(`,
    /// or `None`, with nothing taken, where this is the plain `trim(text)`.
    /// The words are names everywhere else, and here where no text follows
    /// them: `trim(both)` trims a variable.
    fn trim_from(&mut self) -> Result<Option<Expr>, ParseError> {
        let is = |t: &TokenKind, word: &str| matches!(t, TokenKind::Ident(w) if w.eq_ignore_ascii_case(word));
        let side = ["LEADING", "TRAILING", "BOTH"].into_iter().find(|w| is(self.peek(), w)).filter(|_| {
            // What may follow a side: `FROM`, or the start of an expression
            // that a variable of that name could not be followed by.
            matches!(
                self.peek_at(1),
                TokenKind::Ident(_) | TokenKind::Str(_) | TokenKind::Param(_) | TokenKind::Keyword("NULL" | "CASE")
            )
        });
        if side.is_none() && !self.a_from_is_ahead() {
            return Ok(None);
        }
        if side.is_some() {
            self.bump();
        }
        let side = side.unwrap_or("BOTH");
        let character = if is(self.peek(), "FROM") { None } else { Some(self.expr()?) };
        if !is(self.peek(), "FROM") {
            return self.refuse("FROM before the text to trim");
        }
        self.bump();
        let text = self.expr()?;
        self.expect(&TokenKind::RParen, "`)` closing arguments")?;
        let (name, args) = match character {
            Some(c) => (TRIM_FN, vec![Expr::Str(side.to_string()), c, text]),
            None => match side {
                "LEADING" => ("ltrim", vec![text]),
                "TRAILING" => ("rtrim", vec![text]),
                _ => ("btrim", vec![text]),
            },
        };
        Ok(Some(Expr::Call {
            name: name.to_string(),
            distinct: false,
            args,
            star: false,
        }))
    }

    /// Whether a `FROM` stands in the argument list the cursor is in, outside
    /// any bracket inside it: `trim('x' FROM s)`. A variable of that name is
    /// one where an operand is, so it counts only after an operand's end.
    fn a_from_is_ahead(&self) -> bool {
        let mut depth = 0usize;
        let mut before: Option<&TokenKind> = None;
        for t in self.tokens.onward(self.at) {
            match &t.kind {
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth += 1,
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => match depth.checked_sub(1) {
                    Some(d) => depth = d,
                    None => return false,
                },
                TokenKind::Ident(w) if depth == 0 && w.eq_ignore_ascii_case("FROM") => {
                    if matches!(
                        before,
                        Some(
                            TokenKind::Str(_)
                                | TokenKind::Ident(_)
                                | TokenKind::Param(_)
                                | TokenKind::RParen
                                | TokenKind::RBracket
                                | TokenKind::Keyword("NULL" | "END")
                        )
                    ) {
                        return true;
                    }
                }
                TokenKind::Eof => return false,
                _ => {}
            }
            before = Some(&t.kind);
        }
        false
    }

    fn case_expr(&mut self) -> Result<Expr, ParseError> {
        self.bump(); // CASE
        let subject = if matches!(self.peek(), TokenKind::Keyword("WHEN")) {
            None
        } else {
            Some(Box::new(self.expr()?))
        };
        let subject = match subject {
            Some(subject) if self.case_is_extended() => return self.extended_case(*subject),
            subject => subject,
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

    /// Whether the simple CASE whose first WHEN is next has an arm Neo4j's
    /// EXTENDED form alone allows: one that opens with an operator, or lists
    /// several tests. Looked for over this CASE's own tokens, so one without
    /// is built as it always was.
    fn case_is_extended(&self) -> bool {
        let mut depth = 0usize;
        let mut in_when = false;
        for (i, t) in self.tokens.onward(self.at).enumerate() {
            let next = self.peek_at(i + 1);
            match &t.kind {
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth += 1,
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => match depth.checked_sub(1) {
                    Some(d) => depth = d,
                    None => return false,
                },
                TokenKind::Keyword("CASE") => depth += 1,
                TokenKind::Keyword("END") => match depth.checked_sub(1) {
                    Some(d) => depth = d,
                    None => return false,
                },
                TokenKind::Keyword("WHEN") if depth == 0 => {
                    if Self::opens_a_case_test(next) {
                        return true;
                    }
                    in_when = true;
                }
                TokenKind::Keyword("THEN") if depth == 0 => in_when = false,
                TokenKind::Comma if depth == 0 && in_when => return true,
                TokenKind::Eof => return false,
                _ => {}
            }
        }
        false
    }

    /// Whether `t` after a WHEN opens a test of the subject and not a value.
    fn opens_a_case_test(t: &TokenKind) -> bool {
        matches!(
            t,
            TokenKind::Eq
                | TokenKind::Neq
                | TokenKind::Lt
                | TokenKind::Le
                | TokenKind::Gt
                | TokenKind::Ge
                | TokenKind::RegexMatch
                | TokenKind::Keyword("IS" | "STARTS" | "ENDS")
        )
    }

    /// Neo4j's extended simple CASE, past its subject: `WHEN` takes one test
    /// or several between commas, each a value, or an operator and its value
    /// (`= <> < <= > >= STARTS WITH, ENDS WITH, =~`), or `IS [NOT] NULL` or
    /// `IS [NOT] TYPED T`. An arm is taken where one of its tests is true.
    ///
    /// It is written as the searched CASE it stands for, the subject in each
    /// test: `CASE x WHEN > 3, IS NULL THEN …` is `CASE WHEN x > 3 OR x IS NULL
    /// THEN …`, so whatever reads an expression, the rules on encrypted columns
    /// included, reads the comparisons themselves. A subject that draws
    /// (`rand()`) is drawn once: it is bound by a comprehension over a list of
    /// it alone.
    fn extended_case(&mut self, subject: Expr) -> Result<Expr, ParseError> {
        let bound = subject.draws();
        // The bound form's variable stands around the arms, so it must be a
        // name no arm reads: one no statement may write.
        let name = "\u{0}case".to_string();
        let (tested, source) = if bound {
            (Expr::Var(name.clone()), Some(subject))
        } else {
            (subject, None)
        };
        let mut arms = Vec::new();
        while self.eat_kw("WHEN") {
            let mut tests = Vec::new();
            loop {
                let of = self.copy_of(&tested)?;
                tests.push(self.case_test(of)?);
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
            // As many levels of OR as a balanced tree of the tests has.
            let ors = tests.len().next_power_of_two().trailing_zeros();
            self.tall = self.tall.saturating_add(ors.saturating_mul(STACK_PER_EXPR_LEVEL));
            self.within_stack()?;
            let when = Expr::join(tests, Expr::Or).expect("at least one test");
            if !self.eat_kw("THEN") {
                return self.refuse("THEN after WHEN");
            }
            arms.push((when, self.expr()?));
        }
        let otherwise = if self.eat_kw("ELSE") {
            Some(Box::new(self.expr()?))
        } else {
            None
        };
        if !self.eat_kw("END") {
            return self.refuse("END closing CASE");
        }
        // Each test is a level over the subject, which was counted under the
        // CASE alone.
        self.link(0)?;
        let case = Expr::Case {
            subject: None,
            arms,
            otherwise,
        };
        let Some(subject) = source else {
            return Ok(case);
        };
        // `[s IN [subject] | CASE …][0]`: two levels more.
        self.link(0)?;
        self.link(0)?;
        Ok(Expr::Index(
            Box::new(Expr::ListComp {
                var: name,
                source: Box::new(Expr::List(vec![subject])),
                filter: None,
                map: Some(Box::new(case)),
            }),
            Box::new(Expr::Int(0)),
        ))
    }

    /// One test of an extended CASE on its subject `of`.
    fn case_test(&mut self, of: Expr) -> Result<Expr, ParseError> {
        let op = match self.peek() {
            TokenKind::Neq => BinOp::Neq,
            TokenKind::Lt => BinOp::Lt,
            TokenKind::Le => BinOp::Le,
            TokenKind::Gt => BinOp::Gt,
            TokenKind::Ge => BinOp::Ge,
            TokenKind::RegexMatch => BinOp::Regex,
            TokenKind::Keyword("STARTS") => BinOp::StartsWith,
            TokenKind::Keyword("ENDS") => BinOp::EndsWith,
            TokenKind::Keyword("IS") => return self.case_is_test(of),
            // `= v`, and a value alone, which is compared by `=`.
            TokenKind::Eq => BinOp::Eq,
            _ => {
                let value = self.expr()?;
                return Ok(Expr::Bin(BinOp::Eq, Box::new(of), Box::new(value)));
            }
        };
        self.bump();
        if matches!(op, BinOp::StartsWith | BinOp::EndsWith) && !self.eat_kw("WITH") {
            return self.refuse("WITH after STARTS or ENDS");
        }
        // The operand of a comparison, as `x > …` reads one: `WHEN > 3 AND y`
        // is refused, for the test ends at the 3.
        let value = self.deeper(Self::string_list_null)?;
        Ok(Expr::Bin(op, Box::new(of), Box::new(value)))
    }

    /// `IS [NOT] NULL`, `IS [NOT] TYPED T` or `IS [NOT] [form] NORMALIZED` in an extended CASE. Neo4j does
    /// not take the `::` form there, and neither does this.
    fn case_is_test(&mut self, of: Expr) -> Result<Expr, ParseError> {
        self.bump(); // IS
        let negated = self.eat_kw("NOT");
        if self.eat_kw("NULL") {
            return Ok(Expr::IsNull {
                of: Box::new(of),
                negated,
            });
        }
        if let Some(form) = self.eat_normal_form() {
            return self.normalized_test(of, form, negated);
        }
        if self.at_type_colons() || !self.eat_type_word() {
            return self.refuse("NULL, TYPED or NORMALIZED after IS in a CASE");
        }
        self.type_predicate(of, negated)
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
        let lifted = self.lifted.split_off(trial.lifted);
        let conditions = lifted.len();
        let filter = if self.eat_kw("WHERE") {
            Some(Box::new(self.comprehension_filter()?))
        } else {
            None
        };
        self.expect(&TokenKind::Pipe, "`|` before the comprehension expression")?;
        let map = Box::new(self.expr()?);
        self.expect(&TokenKind::RBracket, "`]` closing a pattern comprehension")?;
        self.hold_matched_path(&path)?;
        self.conjoined(crate::stack::conjoined_terms([&path]) + conditions, 0)?;
        self.close_nested(trial)?;
        self.link(0)?;
        let filter = Expr::join(lifted.into_iter().chain(filter.map(|f| *f)), Expr::And).map(Box::new);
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
        if self.a_variable_is_at(0) && matches!(self.peek_at(1), TokenKind::Eq) {
            let trial = self.mark();
            let pv = self.variable_token("a path variable")?;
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
        if self.a_variable_is_at(0) && matches!(self.peek_at(1), TokenKind::Keyword("IN")) {
            let var = self.variable_token("the bound variable")?;
            self.bump(); // IN
            let source = self.expr()?;
            let filter = if self.eat_kw("WHERE") {
                Some(Box::new(self.comprehension_filter()?))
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
        let acc = self.variable_token("the accumulator variable")?;
        self.expect(&TokenKind::Eq, "`=` after the accumulator")?;
        let init = self.expr()?;
        self.expect(&TokenKind::Comma, "`,` after the initial value")?;
        let var = self.variable_token("the bound variable")?;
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
        let var = self.variable_token("the bound variable")?;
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
                    // A key where a colon follows it, else a variable.
                    let at = self.at;
                    let name = self.name_token("a projection item")?;
                    if self.eat(&TokenKind::Colon) {
                        items.push(Item::Entry(name, self.expr()?));
                    } else {
                        self.names_a_variable(at);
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

/// The function Neo4j's `name` is another name of, in lower case: GQL's names,
/// and those Cypher 25 has added beside its own.
pub(crate) fn other_name_of(name: &str) -> Option<&'static str> {
    Some(match name {
        "upper" => "toupper",
        "lower" => "tolower",
        "ceiling" => "ceil",
        "ln" => "log",
        "path_length" => "length",
        "collect_list" => "collect",
        "percentile_cont" => "percentilecont",
        "percentile_disc" => "percentiledisc",
        "stdev_samp" => "stdev",
        "stdev_pop" => "stdevp",
        // Two of APOC's that are another function under its own name. As that function each is drawn, or read off
        // the statement's clock, by the rules that hold for it.
        "apoc.create.uuid" => "randomuuid",
        "apoc.date.currenttimestamp" => "timestamp",
        _ => return None,
    })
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

    /// A LONG STATEMENT IS READ IN TIME WITH ITS LENGTH. An unnamed pattern
    /// with a condition is given a hidden name, and so is a drawn CASE's
    /// subject. Each looked through the whole statement for one like it, so
    /// four times the text was sixteen times the looks.
    #[test]
    #[allow(clippy::disallowed_methods)] // a test sizing its own stack
    fn a_statement_four_times_as_long_takes_four_times_the_looks() {
        /// The looks at a token that reading `one`, written `n` times over,
        /// takes. Whether the stack budget lets it through is not asked.
        fn looks((open, one, close): (&'static str, &'static str, &'static str), n: usize) -> u64 {
            std::thread::Builder::new()
                .stack_size(MIN_PARSER_STACK_BYTES)
                .spawn(move || {
                    let src = format!("{open}{}{close}", vec![one; n].join(", "));
                    let mut p = Parser::new(&src).expect("lexes");
                    let _ = p.query().and_then(|_| p.expect_eof());
                    assert_eq!(p.at + 1, p.tokens.len(), "{one}: not read to its end");
                    p.tokens.looked()
                })
                .expect("spawn")
                .join()
                .expect("the parser must answer, not overflow the stack")
        }
        for shape in [
            ("RETURN [", "[(:!A)-->() | 1]", "] AS x"),
            ("RETURN [", "[()-[:!R]->() | 1]", "] AS x"),
            ("RETURN [", "[()-[:!R]->{1,3}() | 1]", "] AS x"),
            ("RETURN [", "CASE rand() WHEN > 1 THEN 1 END", "] AS x"),
            ("RETURN [", "trim('x' FROM 'y')", "] AS x"),
            ("RETURN [", "[(:A|B&!C WHERE true)-->(:%) | 1]", "] AS x"),
            ("RETURN [", "[(a)-[r:!R WHERE r.x = 1]->(b WHERE b:A|B) | 1]", "] AS x"),
            ("MATCH (n) RETURN [", "n:A|!B", "] AS x"),
            ("MATCH (n) RETURN [", "CASE n.x WHEN IS NULL, 1, > 2 THEN 1 WHEN STARTS WITH 'a' THEN 2 END", "] AS x"),
            ("MATCH (n) RETURN [", "n {.x, y: [(n)-->(:!A) | 1], z: n.a || 'b'}", "] AS x"),
            ("MATCH (n) RETURN [", "n.x IS TYPED LIST<INTEGER | STRING>", "] AS x"),
            ("RETURN [", "EXISTS { MATCH (:!A) RETURN 1 AS x UNION MATCH (:!B) RETURN 1 AS x OFFSET 1 }", "] AS x"),
            (
                "RETURN [",
                "COUNT { MATCH (:!A) CALL { MATCH (:!B) CALL { MATCH (:!C) RETURN 1 AS z } RETURN 1 AS y } RETURN 1 AS x }",
                "] AS x",
            ),
            ("RETURN [", "COUNT { CALL db.labels() YIELD label RETURN label }", "] AS x"),
        ] {
            let (short, long) = (looks(shape, 500), looks(shape, 2_000));
            assert!(long <= 5 * short, "{shape:?}: {short} looks, and {long} at four times the length");
        }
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
