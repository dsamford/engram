//! The one place a statement reaches a log line (remediation gate G9).
//!
//! A statement is the client's text. Its literals are user data — the value a
//! policy protects, a password in a `WHERE`, a list of ids — and a control
//! character in it is a forged log line: a `\r` rewrites the line an
//! operator's terminal shows, an escape sequence recolours or clears it. The
//! posture review found both reaching stderr, for any client, from the
//! resident-set growth report and the trace diagnostics.
//!
//! So a diagnostic names a statement by its SHAPE ([`statement_shape`]): the
//! tokens the audit digest is taken over — [`crate::session`]'s normaliser,
//! not a second tokenizer — with every literal a `?`, a list of literals one
//! placeholder carrying its length, comments dropped, and every control
//! character in an identifier escaped. A parameter is shown by name; its value
//! is not in the text at all, and nothing here is handed one.
//!
//! [`StatementForm::Text`] writes the text itself, control characters still
//! escaped — only where the configuration file says so by name
//! (`trace_statement_text` under `[diagnostics]`, a weakened default).
//!
//! What a line says before its statement is a [`LineHead`]: the
//! diagnostic's own words and the numbers it reports, never text a client
//! sent, so the statement's rendering is the only client text a line holds.
//!
//! `cargo xtask hygiene` refuses an `eprintln!`/`println!` that formats a
//! statement anywhere in `engram-bolt`, `engram-server`, `engram-graph` or
//! `engram-cypher` but [`log_statement`], so this stays the one site.

use engram_cypher::{TokenKind, escape_for_log};

use crate::session::{Masked, masked_prefix, masked_tokens, statement_digest};

/// How a log line names its statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementForm {
    /// Its shape: every literal a placeholder.
    Shape,
    /// Its shape, then the first eight bytes of its audit digest in hex — the
    /// `statement` field of an audit record of the same statement begins with
    /// them, so a log line can be matched to the trail without its text.
    ShapeAndDigest,
    /// Its text, control characters escaped. Its literals appear: written
    /// only under `trace_statement_text`, a weakened default.
    Text,
}

/// What a [`StatementLine`] says before its statement: the diagnostic's own
/// words, and the numbers it reports — a connection, a count, a size, a
/// time. It is built only from `&'static str`s and numbers, so nothing a
/// client sent reaches a line through its head: the statement is the one
/// client text a line carries, and [`StatementLine::new`] renders it by its
/// [`StatementForm`].
///
/// ```
/// use engram_bolt::{LineHead, StatementForm, StatementLine};
/// let head = LineHead::new("[bolt] conn ").number(7).words(" RUN ");
/// let line = StatementLine::new(head, "RETURN 'hunter2'", StatementForm::Shape, 100);
/// assert_eq!(line.as_str(), "[bolt] conn 7 RUN RETURN ?");
/// ```
///
/// A head made from a statement, or any text that is not the server's own,
/// does not build:
///
/// ```compile_fail,E0597
/// use engram_bolt::LineHead;
/// fn head_of(query: &str) -> LineHead {
///     let words = format!("[bolt] RUN {query} ");
///     LineHead::new(&words)
/// }
/// ```
///
/// ```compile_fail,E0308
/// use engram_bolt::{StatementForm, StatementLine};
/// fn line_of(query: &str) -> StatementLine {
///     StatementLine::new(&format!("[bolt] RUN {query} "), query, StatementForm::Shape, 100)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineHead(String);

impl LineHead {
    /// A head that begins with `words`.
    pub fn new(words: &'static str) -> LineHead {
        LineHead(String::new()).words(words)
    }

    /// `words` next, escaped as a line's every part is.
    #[must_use]
    pub fn words(mut self, words: &'static str) -> LineHead {
        self.0.push_str(&escape_for_log(words));
        self
    }

    /// A whole number next.
    #[must_use]
    pub fn number(mut self, n: u64) -> LineHead {
        use std::fmt::Write as _;
        let _ = write!(self.0, "{n}");
        self
    }

    /// A measure next, to `places` decimal places.
    #[must_use]
    pub fn decimal(mut self, x: f64, places: usize) -> LineHead {
        use std::fmt::Write as _;
        let _ = write!(self.0, "{x:.places$}");
        self
    }
}

/// A log line that names a statement. Made only by [`StatementLine::new`],
/// which renders the statement it is given by a [`StatementForm`], so
/// [`log_statement`] takes no text that has not been through it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementLine(String);

impl StatementLine {
    /// `head` — the diagnostic's own words and numbers — then `query` as
    /// `form` renders it, cut to `limit` characters (the digest is never
    /// cut).
    pub fn new(head: LineHead, query: &str, form: StatementForm, limit: usize) -> StatementLine {
        let statement = match form {
            StatementForm::Shape => clip(statement_shape(query), limit),
            StatementForm::ShapeAndDigest => {
                let digest: String = statement_digest(query)[..8]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                format!("{} (digest {digest})", clip(statement_shape(query), limit))
            }
            StatementForm::Text => clip(escape_for_log(query), limit),
        };
        StatementLine(format!("{}{statement}", head.0))
    }

    /// `head` alone, the whole line: one about something that names no
    /// statement — an open transaction, by its connection — written beside
    /// the lines that do, as they are. A head holds no client text.
    ///
    /// ```
    /// use engram_bolt::{LineHead, StatementLine};
    /// let line = StatementLine::head_only(LineHead::new("[bolt] conn ").number(7).words(" idle"));
    /// assert_eq!(line.as_str(), "[bolt] conn 7 idle");
    /// ```
    pub fn head_only(head: LineHead) -> StatementLine {
        StatementLine(head.0)
    }

    /// The line.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for StatementLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Write `line` to the server's log (stderr). The one function that prints a
/// statement.
pub fn log_statement(line: &StatementLine) {
    engram_observe::log_line!("{}", line.0);
}

/// `s`, cut to `limit` characters with an ellipsis when it was longer.
fn clip(s: String, limit: usize) -> String {
    match s.char_indices().nth(limit) {
        None => s,
        Some((at, _)) => format!("{}…", &s[..at]),
    }
}

/// `query`'s shape: its tokens with every string, integer, float and boolean
/// literal a `?`, a list of literals `[?×n]`, comments dropped, keywords in their
/// canonical spelling, and an identifier that is not a plain name quoted in
/// backticks with its control characters escaped. Two runs of one statement
/// with different literals share a shape, as they share a digest.
///
/// A statement that does not lex is shown as the shape of the part that did,
/// and the byte the lexer refused at — never as its text.
pub fn statement_shape(query: &str) -> String {
    match masked_tokens(query) {
        Ok(tokens) => render(&tokens),
        Err(e) => {
            let (prefix, at) = masked_prefix(query, &e);
            let lexed = render(&prefix);
            if lexed.is_empty() {
                format!("<does not lex at byte {at}>")
            } else {
                format!("{lexed} <does not lex from byte {at}>")
            }
        }
    }
}

/// What a rendered token is, for the spacing between two of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Piece {
    /// `(`, `[` or `{`.
    Open(u8),
    /// `)`, `]` or `}`.
    Close,
    /// `,` or `;`.
    Comma,
    /// `.` or `..`.
    Dot,
    /// `:`.
    Colon,
    /// `-`, `->` or `<-` — a pattern's arrows as well as subtraction.
    Dash,
    /// An identifier: a variable, label, property or function name.
    Name,
    /// A list of literals, `[?×n]`.
    List,
    /// A keyword, a parameter or a literal's placeholder.
    Word,
    /// Any other operator.
    Op,
}

/// The rendering of masked tokens, spaced the way Cypher is usually written:
/// `(a:Person {name: ?})-[:KNOWS]->(b)`, `count(n)`, `n.age > ?`.
fn render(tokens: &[Masked]) -> String {
    let mut out = String::new();
    let mut prev: Option<Piece> = None;
    // The brackets open around the next token: a `:` inside `{` is a map's,
    // followed by a space; anywhere else it is a label's or a type's.
    let mut open: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let (text, piece, used): (String, Piece, usize) = match &tokens[i] {
            Masked::Literal(_) => ("?".into(), Piece::Word, 1),
            Masked::Kept(TokenKind::LBracket) => match literal_list(&tokens[i..]) {
                Some((n, used)) => (format!("[?×{n}]"), Piece::List, used),
                None => ("[".into(), Piece::Open(b'['), 1),
            },
            Masked::Kept(TokenKind::Eof) => break,
            Masked::Kept(k) => {
                let (text, piece) = token_text(k);
                (text, piece, 1)
            }
        };
        if let Some(p) = prev {
            if spaced(p, piece, open.last().copied()) {
                out.push(' ');
            }
        }
        out.push_str(&text);
        match piece {
            Piece::Open(b) => open.push(b),
            Piece::Close => {
                open.pop();
            }
            _ => {}
        }
        prev = Some(piece);
        i += used;
    }
    out
}

/// Whether a space goes between `prev` and `next`, with `top` the innermost
/// open bracket.
fn spaced(prev: Piece, next: Piece, top: Option<u8>) -> bool {
    use Piece::*;
    match (prev, next) {
        (Open(_), _) | (_, Close) | (_, Comma) | (Dot, _) | (_, Dot) | (_, Colon) => false,
        (Colon, _) => top == Some(b'{'),
        // A call, `count(n)`, and an index, `n.tags[0]`.
        (Name, Open(b'(')) | (Name, Open(b'[')) | (Name, List) | (Close, List) => false,
        // A pattern's arrows: `(a)-[:KNOWS]->(b)`, `(a)--(b)`.
        (Close, Dash) | (Dash, Open(_)) | (Dash, Dash) => false,
        _ => true,
    }
}

/// A `[` that opens a list of literals — each an optional sign and a literal,
/// comma-separated, closed by `]` — as `(its length, tokens it spans)`.
fn literal_list(tokens: &[Masked]) -> Option<(usize, usize)> {
    let (mut i, mut n) = (1usize, 0usize);
    loop {
        if matches!(tokens.get(i), Some(Masked::Kept(TokenKind::Minus | TokenKind::Plus))) {
            i += 1;
        }
        if !matches!(tokens.get(i), Some(Masked::Literal(_))) {
            return None;
        }
        n += 1;
        i += 1;
        match tokens.get(i) {
            Some(Masked::Kept(TokenKind::Comma)) => i += 1,
            Some(Masked::Kept(TokenKind::RBracket)) => return Some((n, i + 1)),
            _ => return None,
        }
    }
}

/// How one kept token is written.
fn token_text(k: &TokenKind) -> (String, Piece) {
    use Piece::*;
    let p = |s: &str, piece: Piece| (s.to_string(), piece);
    match k {
        TokenKind::Ident(s) => {
            let plain = s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if plain {
                (s.clone(), Name)
            } else {
                // A backtick in the name doubled, as the lexer reads one back
                // (ledger L-2387): a shape's text lexes to its own tokens.
                (format!("`{}`", escape_for_log(&s.replace('`', "``"))), Name)
            }
        }
        // Masked before they get here; a placeholder regardless. A boolean
        // is a literal the lexer spells as a keyword.
        TokenKind::Str(_)
        | TokenKind::Int(_)
        | TokenKind::LeastInt
        | TokenKind::Float(_)
        | TokenKind::Keyword("TRUE" | "FALSE") => {
            p("?", Word)
        }
        // The reserved words that are called like functions — `COUNT(*)`,
        // `EXISTS(n.x)`, `ALL(x IN …)` — sit against their `(` as a name does.
        TokenKind::Keyword(kw @ ("COUNT" | "EXISTS" | "ALL" | "SHORTESTPATH" | "ALLSHORTESTPATHS")) => p(kw, Name),
        TokenKind::Keyword(kw) => p(kw, Word),
        // A parameter's name is ASCII letters, digits and `_` (the lexer's
        // rule); its value is not in the statement.
        TokenKind::Param(name) => (format!("${name}"), Word),
        TokenKind::LParen => p("(", Open(b'(')),
        TokenKind::LBracket => p("[", Open(b'[')),
        TokenKind::LBrace => p("{", Open(b'{')),
        TokenKind::RParen => p(")", Close),
        TokenKind::RBracket => p("]", Close),
        TokenKind::RBrace => p("}", Close),
        TokenKind::Comma => p(",", Comma),
        TokenKind::Semicolon => p(";", Comma),
        TokenKind::Colon => p(":", Colon),
        TokenKind::Dot => p(".", Dot),
        TokenKind::DotDot => p("..", Dot),
        TokenKind::Minus => p("-", Dash),
        TokenKind::ArrowRight => p("->", Dash),
        TokenKind::ArrowLeft => p("<-", Dash),
        TokenKind::Pipe => p("|", Op),
        TokenKind::Concat => p("||", Op),
        TokenKind::Amp => p("&", Op),
        TokenKind::Bang => p("!", Op),
        TokenKind::Dollar => p("$", Op),
        TokenKind::Plus => p("+", Op),
        TokenKind::Star => p("*", Op),
        TokenKind::Slash => p("/", Op),
        TokenKind::Percent => p("%", Op),
        TokenKind::Caret => p("^", Op),
        TokenKind::Eq => p("=", Op),
        TokenKind::Neq => p("<>", Op),
        TokenKind::Lt => p("<", Op),
        TokenKind::Gt => p(">", Op),
        TokenKind::Le => p("<=", Op),
        TokenKind::Ge => p(">=", Op),
        TokenKind::RegexMatch => p("=~", Op),
        TokenKind::PlusEq => p("+=", Op),
        TokenKind::Eof => p("", Op),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_literal_is_a_placeholder_and_the_rest_of_the_statement_is_kept() {
        let cases = [
            (
                "MATCH (a:Person {name: 'Ada'})-[:KNOWS*1..3]->(b) WHERE b.age >= 42.5 RETURN b.name, count(*) LIMIT 10",
                "MATCH (a:Person {name: ?})-[:KNOWS * ?..?]->(b) WHERE b.age >= ? RETURN b.name, COUNT(*) LIMIT ?",
            ),
            ("MATCH (n) WHERE n.id IN [1, -2, 3.5, 'x'] RETURN n", "MATCH (n) WHERE n.id IN [?×4] RETURN n"),
            ("RETURN [] AS e, [[1], [2, 3]] AS nested", "RETURN [] AS e, [[?×1], [?×2]] AS nested"),
            ("MATCH (n) WHERE n.id = $id SET n += $props", "MATCH (n) WHERE n.id = $id SET n += $props"),
            ("RETURN n.tags[0], (a)<-[r]-(b)", "RETURN n.tags[?×1], (a)<-[r]-(b)"),
            ("RETURN toUpper(n.name) AS u, size($xs) + 1", "RETURN toUpper(n.name) AS u, size($xs) + ?"),
            // A boolean is a literal the lexer spells as a keyword; `NULL` is
            // kept, because `IS NULL` is syntax and a null carries no value.
            (
                "MATCH (u {admin: true, mfa: FALSE}) WHERE u.x IS NULL AND u.y = null RETURN [true, false] AS b",
                "MATCH (u {admin: ?, mfa: ?}) WHERE u.x IS NULL AND u.y = NULL RETURN [?×2] AS b",
            ),
        ];
        for (q, shape) in cases {
            assert_eq!(statement_shape(q), shape, "{q}");
        }
    }

    #[test]
    fn a_comment_is_dropped_and_an_identifier_is_escaped() {
        assert_eq!(
            statement_shape("/* engram:trace */ /* the token is s3cret */ RETURN 1 AS `a\r\u{1b}[2Kb`, 2 AS `two words`"),
            "RETURN ? AS `a\\r\\u{1b}[2Kb`, ? AS `two words`"
        );
        assert_eq!(statement_shape("RETURN 1 // s3cret\n AS x"), "RETURN ? AS x");
        // A C1 control and a right-to-left override, which reorders what an
        // operator reads, are escaped as well as C0.
        assert_eq!(statement_shape("RETURN 1 AS `a\u{85}\u{202e}b\\c`"), "RETURN ? AS `a\\u{85}\\u{202e}b\\\\c`");
        // A backtick in the name is doubled, as the lexer reads it back
        // (ledger L-2387): the shape's name lexes to the statement's own.
        let shape = statement_shape("RETURN 1 AS `a``b`");
        assert_eq!(shape, "RETURN ? AS `a``b`");
        let name = shape.rsplit_once(" AS ").expect("the alias").1;
        let tokens = engram_cypher::tokenize(name).expect("the shape's name lexes");
        let kinds: Vec<&TokenKind> = tokens.iter().map(|t| &t.kind).collect();
        assert_eq!(kinds, [&TokenKind::Ident("a`b".into()), &TokenKind::Eof], "one name");
    }

    #[test]
    fn a_statement_that_does_not_lex_is_shown_as_the_part_that_did() {
        assert_eq!(
            statement_shape("MATCH (n {password: 'hunter2"),
            "MATCH (n {password: <does not lex from byte 20>"
        );
        assert_eq!(statement_shape("'hunter2"), "<does not lex at byte 0>");
        assert_eq!(statement_shape("RETURN 1 AS x \u{1b}[2K"), "RETURN ? AS x <does not lex from byte 14>");
    }

    /// The digest beside such a shape describes the same part, so a line
    /// about one unlexable statement is not a line about every one.
    #[test]
    fn a_statement_that_does_not_lex_is_digested_as_the_part_that_did() {
        let d = statement_digest;
        assert_ne!(d("MATCH (n {password: 'hunter2"), d("RETURN 'hunter2"), "two prefixes, two digests");
        assert_eq!(
            d("MATCH (n {password: 'hunter2"),
            d("MATCH (n {password: 'swordfish"),
            "the part that lexed is masked as any statement is"
        );
        assert_eq!(d("RETURN 1 AS x \u{1b}[2K"), d("RETURN 22 AS x \u{1b}"));
        assert_ne!(
            d("MATCH (n {password: 'hunter2"),
            d("MATCH (n {password: "),
            "no statement that lexes shares the digest of one that does not"
        );
    }

    #[test]
    fn a_line_carries_the_statement_in_the_form_asked_for() {
        let q = "MATCH (u {password: 'hunter2'})\r\nRETURN u";
        let shape = StatementLine::new(LineHead::new("[t] "), q, StatementForm::Shape, 100);
        assert_eq!(shape.as_str(), "[t] MATCH (u {password: ?}) RETURN u");
        let digest: String = statement_digest(q)[..8].iter().map(|b| format!("{b:02x}")).collect();
        let with_digest = StatementLine::new(LineHead::new("[t] "), q, StatementForm::ShapeAndDigest, 6);
        assert_eq!(with_digest.as_str(), format!("[t] MATCH … (digest {digest})"), "the shape is cut, the digest is not");
        // The text, only when asked for, and still escaped.
        let text = StatementLine::new(LineHead::new("[t] "), q, StatementForm::Text, 100);
        assert_eq!(text.as_str(), "[t] MATCH (u {password: 'hunter2'})\\r\\nRETURN u");
        assert!(!text.as_str().chars().any(char::is_control));
        // Two runs of one statement with different literals share a shape.
        let other = StatementLine::new(LineHead::new("[t] "), "MATCH (u {password: 'swordfish'})\nRETURN u", StatementForm::Shape, 100);
        assert_eq!(other, shape);
    }

    /// A head is the diagnostic's own words and numbers: text a client sent
    /// does not build one (the compile-fail examples on [`LineHead`]), so a
    /// statement's literals reach a line by no path but its rendering, which
    /// masks them.
    #[test]
    fn a_statement_lines_head_carries_no_client_literal() {
        let q = "MATCH (u {password: 'hunter2'}) RETURN u";
        let head = LineHead::new("[t] conn ")
            .number(7)
            .words(" — ")
            .decimal(1.23456, 3)
            .words(" ms\r: ");
        for form in [StatementForm::Shape, StatementForm::ShapeAndDigest] {
            let line = StatementLine::new(head.clone(), q, form, 100);
            assert!(!line.as_str().contains("hunter2"), "a literal reached the line through its head: {line:?}");
            assert!(
                line.as_str().starts_with("[t] conn 7 — 1.235 ms\\r: MATCH (u {password: ?}) RETURN u"),
                "{line:?}"
            );
            assert!(!line.as_str().chars().any(char::is_control), "{line:?}");
        }
    }
}
