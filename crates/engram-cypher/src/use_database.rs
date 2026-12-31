//! `USE name`: the database a statement says it is for.
//!
//! It is read from the text before the statement is parsed, as an `EXPLAIN`
//! is, and taken out of it: which graph a statement runs on is decided before
//! any of it is planned, and the statement after it is any the server runs, a
//! query, a schema command or a listing, parsed and cached as itself.
//!
//! `USE` stands at the head of the statement and governs all of it. It may
//! stand again at the head of a subquery's body or of an arm of a `UNION`,
//! where it can only say what is so already: one statement reads one
//! database. Whoever runs the statement holds those names to that
//! ([`DatabasesNamed::inner`]).
//!
//! `USE NAMESPACE n` is another thing, a read of another namespace, and stays
//! in the text for the parser: `NAMESPACE` and a whole number are never taken
//! for a database's name.

use crate::token::{Token, TokenKind};

/// The databases a statement names, and the statement without them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabasesNamed {
    /// The one at its head, as written: `None`, it says none.
    pub head: Option<String>,
    /// Those at the head of a body or of an arm of a `UNION`, as written.
    pub inner: Vec<String>,
    /// The statement, with a space for each byte of what was taken out, so an
    /// error's place in it is its place in what was sent.
    pub text: String,
}

/// The databases `src` names in `USE` clauses. `Ok(None)`: none, and `src` is
/// the statement as it is, whatever is wrong with it. `Err`: a `USE` that
/// cannot be taken, and why.
pub fn databases_named(src: &str) -> Result<Option<DatabasesNamed>, String> {
    if !says_use(src) {
        return Ok(None);
    }
    // Text that is no Cypher is the parser's to refuse.
    let Ok(tokens) = crate::tokens_of_statement(src) else {
        return Ok(None);
    };
    let mut head = None;
    let mut inner = Vec::new();
    let mut text = src.as_bytes().to_vec();
    for i in (0..tokens.len()).filter(|i| opens_with_use(&tokens, *i)) {
        let Some((name, past)) = name_at(src, &tokens, i + 1) else {
            continue;
        };
        let after = tokens.get(past).map(|t| &t.kind);
        if after == Some(&TokenKind::LParen) {
            return Err(format!(
                "USE {name}(...): a database is named by its name; the graph functions are of composite databases, \
                 which this server has none of"
            ));
        }
        if matches!(
            after,
            None | Some(TokenKind::Eof | TokenKind::Semicolon | TokenKind::RBrace | TokenKind::Keyword("UNION"))
        ) {
            return Err("a clause is expected after USE and a database's name: it says where the query runs, and runs \
                        nothing itself"
                .into());
        }
        text[tokens[i].at..tokens[past - 1].end].fill(b' ');
        if i == 0 {
            head = Some(name);
        } else {
            inner.push(name);
        }
    }
    if head.is_none() && inner.is_empty() {
        return Ok(None);
    }
    // Whole tokens were overwritten, each byte with a space.
    let text = String::from_utf8(text).map_err(|_| "the statement is not UTF-8 text".to_string())?;
    Ok(Some(DatabasesNamed { head, inner, text }))
}

/// Whether `USE` stands in `src` as a word of its own: asked of every
/// statement, so it reads the bytes once and lexes nothing.
fn says_use(src: &str) -> bool {
    let b = src.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80;
    b.windows(3).enumerate().any(|(i, w)| {
        w.eq_ignore_ascii_case(b"USE")
            && (i == 0 || !word(b[i - 1]))
            && b.get(i + 3).is_some_and(|c| !word(*c))
    })
}

fn is_word(t: Option<&Token>, w: &str) -> bool {
    match t.map(|t| &t.kind) {
        Some(TokenKind::Ident(s)) => s.eq_ignore_ascii_case(w),
        Some(TokenKind::Keyword(k)) => k.eq_ignore_ascii_case(w),
        _ => false,
    }
}

/// Whether token `i` is a `USE` where one can stand, and names a database:
/// first in the statement, in a body, or in an arm of a `UNION`.
fn opens_with_use(tokens: &[Token], i: usize) -> bool {
    if !is_word(tokens.get(i), "USE") {
        return false;
    }
    let back = |n: usize| i.checked_sub(n).and_then(|at| tokens.get(at));
    let first = match back(1).map(|t| &t.kind) {
        None | Some(TokenKind::LBrace | TokenKind::Keyword("UNION")) => true,
        Some(TokenKind::Keyword("ALL" | "DISTINCT")) => is_word(back(2), "UNION"),
        _ => false,
    };
    let namespace = is_word(tokens.get(i + 1), "NAMESPACE")
        && matches!(tokens.get(i + 2).map(|t| &t.kind), Some(TokenKind::Int(_)));
    first && !namespace
}

/// The name that begins at token `i`, a word or words with dots between, and
/// the token after it. `None`: no name begins there, as after the key `use`
/// of a map.
fn name_at(src: &str, tokens: &[Token], i: usize) -> Option<(String, usize)> {
    let word = |i: usize| match tokens.get(i).map(|t| (&t.kind, t)) {
        Some((TokenKind::Ident(s), _)) => Some(s.clone()),
        Some((TokenKind::Keyword(_), t)) => src.get(t.at..t.end).map(str::to_string),
        _ => None,
    };
    let mut name = word(i)?;
    let mut past = i + 1;
    while matches!(tokens.get(past).map(|t| &t.kind), Some(TokenKind::Dot)) {
        let Some(more) = word(past + 1) else { break };
        name.push('.');
        name.push_str(&more);
        past += 2;
    }
    Some((name, past))
}
