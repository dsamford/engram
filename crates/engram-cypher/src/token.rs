//! The Cypher tokenizer.
//!
//! Hand-written, position-carrying, and COMPLETE for the corpus's surface —
//! the tokenizer is the one layer everything above re-uses, so a gap here is
//! a gap in every clause. Keywords are recognised case-insensitively but
//! carried as their canonical spelling; identifiers keep theirs (Cypher
//! variables are case-sensitive, keywords are not).

use engram_observe::sometimes;

/// A token with its byte offset — every refusal upstream names a position,
/// and this is where positions come from.
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    /// The token.
    pub kind: TokenKind,
    /// Byte offset of the token's first character in the source.
    pub at: usize,
    /// Byte offset just past the token's last character: where what follows
    /// it begins, before any space or comment. A projection's column takes
    /// its text from `at` of its first token to `end` of its last, so a
    /// comment after the expression is not part of its name.
    pub end: usize,
}

/// A statement's tokens, as the parser reads them.
///
/// Their list is private to this type, so that a parse cannot look at one
/// without the test build counting it: work that grows with the square of a
/// statement's length is found by the count, and not by waiting for it.
pub(crate) struct Tokens {
    all: Vec<Token>,
    #[cfg(test)]
    looked: std::cell::Cell<u64>,
}

impl Tokens {
    pub(crate) fn of(src: &str) -> Result<Tokens, LexError> {
        Ok(Tokens::from(tokenize(src)?))
    }

    /// Those of a statement ([`crate::tokens_of_statement`]).
    pub(crate) fn of_statement(src: &str) -> Result<Tokens, LexError> {
        Ok(Tokens::from(crate::tokens_of_statement(src)?))
    }

    fn from(all: Vec<Token>) -> Tokens {
        Tokens {
            all,
            #[cfg(test)]
            looked: std::cell::Cell::new(0),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.all.len()
    }

    /// Those from the one at `at` on.
    pub(crate) fn onward(&self, at: usize) -> impl Iterator<Item = &Token> {
        (at..self.all.len()).map(|i| &self[i])
    }

    /// How many looks at a token there have been, the same one's counted each.
    #[cfg(test)]
    pub(crate) fn looked(&self) -> u64 {
        self.looked.get()
    }
}

impl std::ops::Index<usize> for Tokens {
    type Output = Token;

    fn index(&self, i: usize) -> &Token {
        #[cfg(test)]
        self.looked.set(self.looked.get() + 1);
        &self.all[i]
    }
}

/// The token kinds.
#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    /// An identifier or non-keyword word (case preserved). Backtick-quoted
    /// identifiers arrive here with the backticks removed.
    Ident(String),
    /// A reserved word, canonicalised to upper case.
    Keyword(&'static str),
    /// A string literal, unescaped.
    Str(String),
    /// An integer literal.
    Int(i64),
    /// `9223372036854775808` right after a `-`, or the same in hex or octal: one past the greatest integer, and with its sign the least. No other
    /// sign makes an integer of it, so it is no [`TokenKind::Int`].
    LeastInt,
    /// A float literal.
    Float(f64),
    /// A parameter: `$name` or `$0`.
    Param(String),
    /// `$` before a `(`: a name chosen by an expression, `(n:$(x))`.
    Dollar,

    // Punctuation and operators.
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `[`
    LBracket,
    /// `]`
    RBracket,
    /// `{`
    LBrace,
    /// `}`
    RBrace,
    /// `,`
    Comma,
    /// `:`
    Colon,
    /// `;`
    Semicolon,
    /// `.`
    Dot,
    /// `..`
    DotDot,
    /// `|`
    Pipe,
    /// `||`
    Concat,
    /// `&`, in a label expression.
    Amp,
    /// `!`, in a label expression.
    Bang,
    /// `+`
    Plus,
    /// `-`
    Minus,
    /// `*`
    Star,
    /// `/`
    Slash,
    /// `%`
    Percent,
    /// `^`
    Caret,
    /// `=`
    Eq,
    /// `<>`
    Neq,
    /// `<`
    Lt,
    /// `>`
    Gt,
    /// `<=`
    Le,
    /// `>=`
    Ge,
    /// `=~`
    RegexMatch,
    /// `+=`
    PlusEq,
    /// `->`
    ArrowRight,
    /// `<-`
    ArrowLeft,
    /// End of input.
    Eof,
}

/// The reserved words — everything the parser dispatches on. Not every SQL
/// keyword: a word absent here is a legal identifier, which is how Cypher
/// treats e.g. `count` in `count(x)` (function names are identifiers).
const KEYWORDS: &[&str] = &[
    "MATCH",
    "OPTIONAL",
    "WHERE",
    "RETURN",
    "WITH",
    "UNWIND",
    "CREATE",
    "MERGE",
    "SET",
    "REMOVE",
    "DELETE",
    "DETACH",
    "ORDER",
    "BY",
    "SKIP",
    "LIMIT",
    "ASC",
    "ASCENDING",
    "DESC",
    "DESCENDING",
    "AND",
    "OR",
    "XOR",
    "NOT",
    "IN",
    "STARTS",
    "ENDS",
    "CONTAINS",
    "IS",
    "NULL",
    "TRUE",
    "FALSE",
    "CASE",
    "WHEN",
    "THEN",
    "ELSE",
    "END",
    "DISTINCT",
    "AS",
    "UNION",
    "ALL",
    "FOREACH",
    "CALL",
    "YIELD",
    "EXISTS",
    "COUNT",
    "ON",
    "USING",
    "INDEX",
    "CONSTRAINT",
    "FOR",
    "REQUIRE",
    "UNIQUE",
    "SHORTESTPATH",
    "ALLSHORTESTPATHS",
    "DROP",
    "IF",
    "VECTOR",
    "FULLTEXT",
    "TRIGRAM",
    "EACH",
    "OPTIONS",
    "SHOW",
];

/// Why the tokenizer refused. Every variant carries the byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LexError {
    /// A string or backtick quote that never closes.
    Unterminated {
        /// What was open.
        what: &'static str,
        /// Where it opened.
        at: usize,
    },
    /// A number that does not parse (overflow, malformed exponent…).
    BadNumber {
        /// Where it started.
        at: usize,
        /// The offending text.
        text: String,
    },
    /// A character no token starts with.
    BadChar {
        /// The character.
        ch: char,
        /// Where.
        at: usize,
    },
    /// A `$` with no parameter name after it.
    EmptyParam {
        /// Where.
        at: usize,
    },
}

impl LexError {
    /// The byte offset the refusal names: everything before it lexed.
    pub fn at(&self) -> usize {
        match self {
            LexError::Unterminated { at, .. }
            | LexError::BadNumber { at, .. }
            | LexError::BadChar { at, .. }
            | LexError::EmptyParam { at } => *at,
        }
    }
}

/// `text` made safe to write into a log line: every control character, every
/// character that reorders a line, and the backslash written as an escape.
/// It is `engram_observe::escape_for_log`, re-exported for the crates that
/// name a statement's parts in a line.
///
/// A statement is the client's text: a `\r` in it rewrites the line an
/// operator's terminal shows, and an escape sequence recolours or clears it
/// (remediation gate G9). So is every name a client chose, so the escape is
/// the observability crate's, which every crate depends on: one escape for
/// the parser, the wire, the engine, the server and the audit trail.
pub use engram_observe::escape_for_log;

impl std::fmt::Display for LexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LexError::Unterminated { what, at } => {
                write!(f, "unterminated {what} starting at byte {at}")
            }
            LexError::BadNumber { at, text } => write!(f, "malformed number `{text}` at byte {at}"),
            LexError::BadChar { ch, at } => write!(f, "unexpected character `{ch}` at byte {at}"),
            LexError::EmptyParam { at } => write!(f, "`$` with no parameter name at byte {at}"),
        }
    }
}

impl std::error::Error for LexError {}

/// Tokenize a whole source string.
pub fn tokenize(src: &str) -> Result<Vec<Token>, LexError> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let at = i;
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => {
                i += 1;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let open = i;
                i += 2;
                loop {
                    if i + 1 >= b.len() {
                        return Err(LexError::Unterminated {
                            what: "block comment",
                            at: open,
                        });
                    }
                    if b[i] == b'*' && b[i + 1] == b'/' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            b'\'' | b'"' => {
                let quote = c;
                let open = i;
                i += 1;
                let mut s = String::new();
                loop {
                    let Some(&ch) = b.get(i) else {
                        return Err(LexError::Unterminated {
                            what: "string",
                            at: open,
                        });
                    };
                    if ch == quote {
                        i += 1;
                        break;
                    }
                    if ch == b'\\' {
                        let Some(&esc) = b.get(i + 1) else {
                            return Err(LexError::Unterminated {
                                what: "string",
                                at: open,
                            });
                        };
                        // The escape set the corpus uses. An unknown escape is
                        // carried through VERBATIM (backslash kept) rather
                        // than guessed at — openCypher's behaviour, and the
                        // one that never silently rewrites a regex.
                        match esc {
                            b'\\' => s.push('\\'),
                            b'\'' => s.push('\''),
                            b'"' => s.push('"'),
                            b'n' => s.push('\n'),
                            b'r' => s.push('\r'),
                            b't' => s.push('\t'),
                            b'b' => s.push('\u{0008}'),
                            b'f' => s.push('\u{000C}'),
                            // `\uXXXX` (4 hex) and `\UXXXXXXXX` (8 hex) — a
                            // Unicode code point. A malformed one is an error, not
                            // a verbatim carry-through (unlike an unknown letter).
                            b'u' | b'U' => {
                                let digits = if esc == b'u' { 4 } else { 8 };
                                let hex = b.get(i + 2..i + 2 + digits);
                                let ch = hex
                                    .and_then(|h| std::str::from_utf8(h).ok())
                                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                                    .and_then(char::from_u32);
                                match ch {
                                    Some(c) => {
                                        s.push(c);
                                        i += 2 + digits;
                                        continue;
                                    }
                                    None => {
                                        return Err(LexError::BadNumber {
                                            at: i,
                                            text: format!(
                                                "\\{}{}",
                                                esc as char,
                                                hex.map(|h| String::from_utf8_lossy(h).into_owned())
                                                    .unwrap_or_default()
                                            ),
                                        });
                                    }
                                }
                            }
                            other if other.is_ascii() => {
                                s.push('\\');
                                s.push(other as char);
                            }
                            // Verbatim means the whole CHARACTER after the
                            // backslash, not its first byte. A byte cast of a
                            // UTF-8 lead byte is the wrong character, and a
                            // two-byte step lands inside the next one — where the
                            // re-slice below panicked (found by the fuzzing lane).
                            // `i + 1` follows an ASCII backslash, so it is a
                            // character boundary of `src`.
                            _ => {
                                let ch = src[i + 1..]
                                    .chars()
                                    .next()
                                    .expect("a byte follows the backslash, so a character does");
                                s.push('\\');
                                s.push(ch);
                                i += 1 + ch.len_utf8();
                                continue;
                            }
                        }
                        i += 2;
                        continue;
                    }
                    // Multi-byte UTF-8 passes through byte-wise; re-slice at
                    // the end of the run for correctness.
                    let start = i;
                    while i < b.len() && b[i] != quote && b[i] != b'\\' {
                        i += 1;
                    }
                    s.push_str(std::str::from_utf8(&b[start..i]).expect("source was a str"));
                }
                out.push(Token {
                    kind: TokenKind::Str(s),
                    at,
                    end: i,
                });
            }
            b'`' => {
                // A quoted name, to its closing backtick; a doubled backtick
                // inside it is one backtick of the name, as Neo4j reads
                // `a``b` as a`b (ledger L-2387).
                let open = i;
                i += 1;
                let mut name = String::new();
                let mut start = i;
                loop {
                    while i < b.len() && b[i] != b'`' {
                        i += 1;
                    }
                    if i >= b.len() {
                        return Err(LexError::Unterminated {
                            what: "backtick identifier",
                            at: open,
                        });
                    }
                    name.push_str(std::str::from_utf8(&b[start..i]).expect("source was a str"));
                    if b.get(i + 1) == Some(&b'`') {
                        name.push('`');
                        i += 2;
                        start = i;
                        continue;
                    }
                    i += 1;
                    break;
                }
                out.push(Token {
                    kind: TokenKind::Ident(name),
                    at,
                    end: i,
                });
            }
            b'$' => {
                i += 1;
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                if start == i && b.get(i) == Some(&b'(') {
                    out.push(Token {
                        kind: TokenKind::Dollar,
                        at,
                        end: i,
                    });
                    continue;
                }
                if start == i {
                    return Err(LexError::EmptyParam { at });
                }
                let name = std::str::from_utf8(&b[start..i])
                    .expect("ascii")
                    .to_string();
                out.push(Token {
                    kind: TokenKind::Param(name),
                    at,
                    end: i,
                });
            }
            b'0'..=b'9' => {
                let signed = matches!(out.last(), Some(Token { kind: TokenKind::Minus, .. }));
                let (kind, next) = lex_number(src, i, signed)?;
                out.push(Token { kind, at, end: next });
                i = next;
            }
            b'.' if b.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                let (kind, next) = lex_number(src, i, false)?;
                out.push(Token { kind, at, end: next });
                i = next;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                let word = std::str::from_utf8(&b[start..i]).expect("ascii");
                let upper = word.to_ascii_uppercase();
                match KEYWORDS.iter().find(|k| **k == upper) {
                    Some(k) => out.push(Token {
                        kind: TokenKind::Keyword(k),
                        at,
                        end: i,
                    }),
                    None => out.push(Token {
                        kind: TokenKind::Ident(word.to_string()),
                        at,
                        end: i,
                    }),
                }
            }
            _ => {
                let (kind, len) = match (c, b.get(i + 1).copied()) {
                    (b'<', Some(b'=')) => (TokenKind::Le, 2),
                    (b'<', Some(b'>')) => (TokenKind::Neq, 2),
                    (b'<', Some(b'-')) => (TokenKind::ArrowLeft, 2),
                    (b'>', Some(b'=')) => (TokenKind::Ge, 2),
                    (b'=', Some(b'~')) => (TokenKind::RegexMatch, 2),
                    (b'+', Some(b'=')) => (TokenKind::PlusEq, 2),
                    (b'-', Some(b'>')) => (TokenKind::ArrowRight, 2),
                    (b'.', Some(b'.')) => (TokenKind::DotDot, 2),
                    (b'|', Some(b'|')) => (TokenKind::Concat, 2),
                    (b'(', _) => (TokenKind::LParen, 1),
                    (b')', _) => (TokenKind::RParen, 1),
                    (b'[', _) => (TokenKind::LBracket, 1),
                    (b']', _) => (TokenKind::RBracket, 1),
                    (b'{', _) => (TokenKind::LBrace, 1),
                    (b'}', _) => (TokenKind::RBrace, 1),
                    (b',', _) => (TokenKind::Comma, 1),
                    (b':', _) => (TokenKind::Colon, 1),
                    (b';', _) => (TokenKind::Semicolon, 1),
                    (b'.', _) => (TokenKind::Dot, 1),
                    (b'|', _) => (TokenKind::Pipe, 1),
                    (b'&', _) => (TokenKind::Amp, 1),
                    (b'!', _) => (TokenKind::Bang, 1),
                    (b'+', _) => (TokenKind::Plus, 1),
                    (b'-', _) => (TokenKind::Minus, 1),
                    (b'*', _) => (TokenKind::Star, 1),
                    (b'/', _) => (TokenKind::Slash, 1),
                    (b'%', _) => (TokenKind::Percent, 1),
                    (b'^', _) => (TokenKind::Caret, 1),
                    (b'=', _) => (TokenKind::Eq, 1),
                    (b'<', _) => (TokenKind::Lt, 1),
                    (b'>', _) => (TokenKind::Gt, 1),
                    _ => {
                        sometimes!("cypher.lex refused", true);
                        return Err(LexError::BadChar {
                            ch: src[i..].chars().next().expect("in bounds"),
                            at,
                        });
                    }
                };
                out.push(Token { kind, at, end: i + len });
                i += len;
            }
        }
    }
    out.push(Token {
        kind: TokenKind::Eof,
        at: b.len(),
        end: b.len(),
    });
    Ok(out)
}

/// The parameters a statement's text names: every `$name` outside a comment,
/// a string and a backtick identifier, as it stands, once for each time it
/// is named. They are the [`TokenKind::Param`] tokens of [`tokenize`], in
/// their order, without a token being made (ledger L-2288).
///
/// A server asks this of every statement it is sent, to refuse one that
/// names a parameter its client did not send before any of it runs. The
/// statement it asks of is parsed already, most often by a cache that kept
/// the statement and no token, and a statement's parameters are a property
/// of its text: whatever of it a run would evaluate.
///
/// What it skips is what [`tokenize`] reads as one token or as none: a
/// line comment to its line's end, a block comment to its `*/`, a string to
/// its closing quote with a backslash taking the byte after it, a backtick
/// identifier to its closing backtick (a doubled one inside it passed over).
/// Nothing else `tokenize` reads holds a
/// `$`, a quote, a backtick or a `/`, so everything else is passed a byte
/// at a time.
///
/// Of a text [`tokenize`] refuses it answers the names that stand before
/// the fault and ends there: such a statement is refused for its syntax, and
/// nobody asks. It reads bytes, slices only at ASCII, and does not panic
/// whatever it is given.
#[must_use]
pub fn parameter_names(src: &str) -> ParameterNames<'_> {
    ParameterNames { src, at: 0 }
}

/// The iterator [`parameter_names`] answers with.
#[derive(Debug, Clone)]
pub struct ParameterNames<'a> {
    src: &'a str,
    /// The byte the next name is looked for from; the text's length once it
    /// has ended.
    at: usize,
}

impl<'a> Iterator for ParameterNames<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let src = self.src;
        let b = src.as_bytes();
        let mut i = self.at;
        while i < b.len() {
            match b[i] {
                b'/' if b.get(i + 1) == Some(&b'/') => {
                    while i < b.len() && b[i] != b'\n' {
                        i += 1;
                    }
                }
                b'/' if b.get(i + 1) == Some(&b'*') => {
                    i += 2;
                    loop {
                        if i + 1 >= b.len() {
                            // Unterminated: `tokenize` refuses the text.
                            self.at = b.len();
                            return None;
                        }
                        if b[i] == b'*' && b[i + 1] == b'/' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                quote @ (b'\'' | b'"') => {
                    i += 1;
                    loop {
                        match b.get(i) {
                            // Unterminated.
                            None => {
                                self.at = b.len();
                                return None;
                            }
                            Some(&c) if c == quote => {
                                i += 1;
                                break;
                            }
                            // An escape: the backslash and the byte after
                            // it. `tokenize` takes more where the escape is
                            // longer (`\uXXXX`, a character of several
                            // bytes), and what it takes more of is hex
                            // digits or the later bytes of one character,
                            // none of which closes a string or opens an
                            // escape, so passing them a byte at a time ends
                            // at the same quote.
                            Some(b'\\') => i += 2,
                            Some(_) => i += 1,
                        }
                    }
                }
                b'`' => {
                    // To the closing backtick, a doubled one inside the name
                    // passed over, as `tokenize` reads it (ledger L-2387).
                    i += 1;
                    loop {
                        while i < b.len() && b[i] != b'`' {
                            i += 1;
                        }
                        if i >= b.len() {
                            // Unterminated.
                            self.at = b.len();
                            return None;
                        }
                        if b.get(i + 1) == Some(&b'`') {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                }
                b'$' => {
                    let start = i + 1;
                    let mut end = start;
                    while end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'_') {
                        end += 1;
                    }
                    if end == start && b.get(end) == Some(&b'(') {
                        // `$(`, a name chosen by an expression: no parameter's.
                        i = end;
                        continue;
                    }
                    if end == start {
                        // A `$` with no name: `tokenize` refuses the text.
                        self.at = b.len();
                        return None;
                    }
                    self.at = end;
                    // `$` and the name's bytes are ASCII: both ends are
                    // character boundaries.
                    return Some(&src[start..end]);
                }
                _ => i += 1,
            }
        }
        self.at = b.len();
        None
    }
}

/// Past the digits of a number from `i`, `digit` telling them: one `_` may stand between two of them (`1_000`), and
/// before the first where `leading`, as after `0x` and `0o`.
fn past_digits(b: &[u8], mut i: usize, leading: bool, digit: impl Fn(&u8) -> bool) -> usize {
    let from = i;
    loop {
        if b.get(i).is_some_and(&digit) {
            i += 1;
        } else if b.get(i) == Some(&b'_') && (leading || i > from) && b.get(i + 1).is_some_and(&digit) {
            i += 2;
        } else {
            return i;
        }
    }
}

/// The digits of `text` without what sets them apart.
fn without_underscores(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains('_') { text.replace('_', "").into() } else { text.into() }
}

/// The integer whose digits these are, `signed` where a `-` stands before it. None where there is none: one past the
/// greatest has no sign but that.
fn integer(digits: &str, radix: u32, signed: bool) -> Option<TokenKind> {
    match i64::from_str_radix(digits, radix) {
        Ok(v) => Some(TokenKind::Int(v)),
        // As a number and not as a text: zeros may stand before it.
        Err(_) if signed && u64::from_str_radix(digits, radix) == Ok(i64::MIN.unsigned_abs()) => Some(TokenKind::LeastInt),
        Err(_) => None,
    }
}

/// Lex a number starting at `start`. Handles ints, floats, exponents, hex
/// (`0x…`) and octal (`0o…`), a `_` between their digits. `signed`: a `-`
/// stands before it. Returns the token and the index after it.
fn lex_number(src: &str, start: usize, signed: bool) -> Result<(TokenKind, usize), LexError> {
    let b = src.as_bytes();
    let mut i = start;

    if b[i] == b'0' && matches!(b.get(i + 1), Some(b'x') | Some(b'X')) {
        i += 2;
        let digits = i;
        i = past_digits(b, i, true, u8::is_ascii_hexdigit);
        let kind = integer(&without_underscores(&src[digits..i]), 16, signed);
        return kind.map(|k| (k, i)).ok_or_else(|| LexError::BadNumber {
            at: start,
            text: src[start..i].to_string(),
        });
    }
    if b[i] == b'0' && matches!(b.get(i + 1), Some(b'o') | Some(b'O')) {
        i += 2;
        let digits = i;
        i = past_digits(b, i, true, |c| (b'0'..=b'7').contains(c));
        let kind = integer(&without_underscores(&src[digits..i]), 8, signed);
        return kind.map(|k| (k, i)).ok_or_else(|| LexError::BadNumber {
            at: start,
            text: src[start..i].to_string(),
        });
    }

    let mut is_float = false;
    i = past_digits(b, i, false, u8::is_ascii_digit);
    // A fractional part — but NOT `..` (the range operator) and not a
    // property access like `1 .foo` (which is a lex-then-parse error anyway;
    // digits after the dot are what commits us).
    if i < b.len() && b[i] == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
        is_float = true;
        i = past_digits(b, i + 1, false, u8::is_ascii_digit);
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        let mut j = i + 1;
        if j < b.len() && (b[j] == b'+' || b[j] == b'-') {
            j += 1;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            is_float = true;
            i = past_digits(b, j, false, u8::is_ascii_digit);
        }
    }
    let text = &src[start..i];
    let digits = without_underscores(text);
    if is_float {
        let v: f64 = digits.parse().map_err(|_| LexError::BadNumber {
            at: start,
            text: text.to_string(),
        })?;
        // Rust parses a too-large magnitude to ±inf without erroring; openCypher
        // refuses it (FloatingPointOverflow) — the source has no `inf` literal.
        if v.is_infinite() {
            return Err(LexError::BadNumber {
                at: start,
                text: text.to_string(),
            });
        }
        Ok((TokenKind::Float(v), i))
    } else {
        // Integer overflow is a REFUSAL, not a silent float: a literal that
        // does not fit i64 quietly becoming imprecise is how ids corrupt.
        integer(&digits, 10, signed)
            .map(|kind| (kind, i))
            .ok_or_else(|| LexError::BadNumber { at: start, text: text.to_string() })
    }
}
