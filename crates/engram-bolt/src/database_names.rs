//! A database's name in a statement's shape and digest: a mark, as a literal
//! is.
//!
//! A tenant names its databases as it likes, so a name is its text and not
//! the operator's to read. Every place a statement is written down for one
//! (the slow line, a trace, `/statement-shapes`, a digest on the audit trail)
//! goes through [`crate::session::masked_tokens`], and so through this.
//!
//! In a statement the parser takes, a name is found by its place. In one it
//! refuses there may be no place to go by: the commonest slip is in the very
//! word a name is told by, `CREAT DATABASE harbor`. So of a text that looks
//! like such a slip ([`is_a_slip`]) no word is kept from the first the
//! language does not have, nor any after `DATABASE` or `USE`.

use engram_cypher::{SchemaCmd, Stmt, Token, TokenKind};

use crate::session::Masked;

/// What a database's name is masked as: a class of its own, so a digest tells
/// it from a string.
const NAME: u8 = b'd';

/// The words an administrative statement on databases begins with, or one
/// that says what it does on one: a grant, or a column statement.
const FIRST: [&str; 10] =
    ["CREATE", "DROP", "START", "STOP", "ALTER", "SHOW", "GRANT", "DENY", "REVOKE", "ROTATE"];

/// The words that can follow `DATABASE` where no name does, as in `SHOW HOME
/// DATABASE YIELD`.
const NO_NAME: [&str; 7] = ["YIELD", "WHERE", "RETURN", "ORDER", "SKIP", "LIMIT", "IF"];

/// Words a statement, or a query inside one, begins with. A text that begins
/// with another is asked of the parser, so one left out here costs a parse.
const OPENS: [&str; 26] = [
    "MATCH", "OPTIONAL", "CREATE", "MERGE", "RETURN", "WITH", "UNWIND", "CALL", "SET", "REMOVE", "DELETE", "DETACH",
    "FOREACH", "LOAD", "USE", "SHOW", "DROP", "ALTER", "START", "STOP", "GRANT", "DENY", "REVOKE", "ROTATE",
    "TERMINATE", "FINISH",
];

/// Words of a statement on databases that are no keywords of the language,
/// kept in the shape of one that is refused while nothing before them is
/// unknown.
const KEPT: [&str; 13] = [
    "EXPLAIN", "PROFILE", "NAMESPACE", "REPLACE", "ON", "GRAPH", "GRAPHS", "HOME", "DEFAULT", "READ", "WRITE",
    "DATABASE", "DATABASES",
];

/// What a word that may be a name is masked as.
const MAY_BE_A_NAME: u8 = b'w';

/// The word at token `i` of a text, where it is one.
fn word_at(text: &[Token], i: usize) -> Option<&str> {
    match text.get(i).map(|t| &t.kind) {
        Some(TokenKind::Ident(s)) => Some(s),
        Some(TokenKind::Keyword(k)) => Some(k),
        _ => None,
    }
}

fn any_of(w: Option<&str>, words: &[&str]) -> bool {
    w.is_some_and(|w| words.iter().any(|x| x.eq_ignore_ascii_case(w)))
}

/// Whether a statement, or a query inside one, that begins at token `i` may
/// begin with a slip: with no word the language opens one with, before or
/// after its `USE`, or as an administrative statement, whose next words only
/// the parser can tell.
fn may_slip_at(text: &[Token], i: usize) -> bool {
    let kind = |i: usize| text.get(i).map(|t| &t.kind);
    let mut i = i;
    while any_of(word_at(text, i), &["EXPLAIN", "PROFILE"]) {
        i += 1;
    }
    if any_of(word_at(text, i), &["USE"]) {
        i += 2;
        if matches!(kind(i), Some(TokenKind::Int(_))) {
            // `USE NAMESPACE n`.
            i += 1;
        }
        while kind(i) == Some(&TokenKind::Dot) && word_at(text, i + 1).is_some() {
            i += 2;
        }
    }
    let first = word_at(text, i);
    if !any_of(first, &OPENS) {
        return !matches!(kind(i), None | Some(TokenKind::Eof));
    }
    // `CREATE p = (…)` is a query's.
    any_of(first, &FIRST) && word_at(text, i + 1).is_some() && kind(i + 2) != Some(&TokenKind::Eq)
}

/// What the engine lists of itself after `SHOW`.
const LISTED: [&str; 6] = ["INDEX", "INDEXES", "CONSTRAINT", "CONSTRAINTS", "FUNCTIONS", "PROCEDURES"];

/// Whether `query` is a statement that is run. The parser takes a `SHOW` of
/// anything, with whatever words after it, for the engine to refuse by its
/// name as it runs: that is a refusal here, `SHOW DATABSE harbor`'s too.
fn is_taken(query: &str) -> bool {
    match engram_cypher::parse_any(query) {
        Ok(Stmt::Schema(SchemaCmd::Show { subject, tail, then, .. })) => {
            any_of(Some(subject.as_str()), &LISTED) && (!tail || then.is_some())
        }
        taken => taken.is_ok(),
    }
}

/// Whether `text`, the tokens of `query`, is refused by the parser and may
/// name a database where no name is looked for. The parser is asked only
/// where the text gives cause: it, or a query inside it, may begin with a
/// slip, or a word follows `DATABASE`.
pub(crate) fn is_a_slip(query: &str, text: &[Token]) -> bool {
    let inside = |i: usize| {
        let before = |n: usize| i.checked_sub(n).and_then(|at| text.get(at)).map(|t| &t.kind);
        let opens = match before(1) {
            Some(TokenKind::LBrace | TokenKind::Keyword("UNION")) => true,
            Some(TokenKind::Keyword("ALL" | "DISTINCT")) => before(2) == Some(&TokenKind::Keyword("UNION")),
            _ => false,
        };
        opens && word_at(text, i).is_some() && word_at(text, i + 1).is_some() && may_slip_at(text, i)
    };
    let named = |i: usize| any_of(word_at(text, i), &["DATABASE"]) && word_at(text, i + 1).is_some();
    let cause = may_slip_at(text, 0) || (0..text.len()).any(|i| named(i) || inside(i));
    // An `EXPLAIN` or a `PROFILE` before it is not the parser's to read.
    let query = engram_cypher::plan_prefix(query).map_or(query, |(_, rest)| rest);
    cause
        && match engram_cypher::use_database::databases_named(query) {
            Ok(Some(named)) => !is_taken(&named.text),
            Ok(None) => !is_taken(query),
            Err(_) => true,
        }
}

/// Have every word of `tokens`, a slip's, be a mark that may be a name: from
/// the first the language does not have, and after `DATABASE` or `USE`.
pub(crate) fn mask_a_slip(tokens: &mut [Masked]) {
    let mut rest = false;
    for t in tokens {
        let seen = Some(&*t);
        let unknown =
            matches!(seen, Some(Masked::Kept(TokenKind::Ident(_)))) && !is_one_of(seen, &OPENS) && !is_one_of(seen, &KEPT);
        let named_next = is_one_of(seen, &["DATABASE", "DATABASES", "USE"]);
        let named = matches!(t, Masked::Kept(TokenKind::Ident(_) | TokenKind::Keyword(_) | TokenKind::Param(_)));
        if named && (rest || unknown) {
            *t = Masked::Literal(MAY_BE_A_NAME);
        }
        rest |= unknown || named_next;
    }
}

fn word(t: Option<&Masked>) -> Option<&str> {
    match t {
        Some(Masked::Kept(TokenKind::Ident(s))) => Some(s),
        Some(Masked::Kept(TokenKind::Keyword(k))) => Some(k),
        _ => None,
    }
}

fn is(t: Option<&Masked>, w: &str) -> bool {
    word(t).is_some_and(|t| t.eq_ignore_ascii_case(w))
}

fn is_one_of(t: Option<&Masked>, words: &[&str]) -> bool {
    words.iter().any(|w| is(t, w))
}

/// Whether a database's name begins at token `i`.
fn begins_at(tokens: &[Masked], i: usize) -> bool {
    let back = |n: usize| i.checked_sub(n).and_then(|at| tokens.get(at));
    let here = tokens.get(i);
    if word(here).is_none() {
        return false;
    }
    if is(back(1), "DATABASE") {
        // Where nothing but a name can stand, a name may be any word: second
        // in the statement, after `OR REPLACE`, and after a graph's numbers.
        let named = i == 2
            || (i == 4 && is(tokens.get(2), "REPLACE"))
            || matches!(back(2), Some(Masked::Literal(b'i')));
        return is_one_of(tokens.first(), &FIRST) && (named || !is_one_of(here, &NO_NAME));
    }
    if !is(back(1), "USE") {
        return false;
    }
    // Where a `USE` can stand, and `USE NAMESPACE n` is another thing.
    let opens = match back(2) {
        None | Some(Masked::Kept(TokenKind::LBrace)) => true,
        before => is_one_of(before, &["UNION", "ALL", "DISTINCT", "EXPLAIN", "PROFILE"]),
    };
    opens && !(is(here, "NAMESPACE") && matches!(tokens.get(i + 1), Some(Masked::Literal(b'i'))))
}

/// Have each database's name in `tokens` be a mark, one for the whole of a
/// name with dots in it.
pub(crate) fn mask(tokens: &mut Vec<Masked>) {
    let mut i = 0;
    while i < tokens.len() {
        if begins_at(tokens, i) {
            let mut past = i + 1;
            while matches!(tokens.get(past), Some(Masked::Kept(TokenKind::Dot))) && word(tokens.get(past + 1)).is_some() {
                past += 2;
            }
            tokens.drain(i + 1..past);
            tokens[i] = Masked::Literal(NAME);
        }
        i += 1;
    }
}
