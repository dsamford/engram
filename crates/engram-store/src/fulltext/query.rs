//! The reader of a full-text question: a text in the language of Lucene's classic query parser, into a tree.
//!
//! It is written after that parser's grammar (`QueryParser.jj` and `QueryParserBase` of Lucene 9.11, OR between words
//! where nothing is said), its corners included:
//!
//! - AND and OR have no precedence. Each clause carries a mark, and an AND marks the clause before it and the one after
//!   as required: `a OR b AND c` requires `b` and `c`, and `a` only adds to the score.
//! - A clause without a word in it (`$`, `-` alone between two words) is not there: an AND after it marks the one before.
//! - `a/b` is no question: a `/` opens a regular expression.
//!
//! Reading says nothing of what can be answered: the tree has every form the language has but regular expressions, and
//! whoever asks it of an index refuses the ones it has no answer for. A refusal here names a place in the text, and
//! neither the text nor a field.
//!
//! A text with none of the language's signs is read by [`crate::term::Question`] as it stands ([`has_signs`]).

use std::collections::BTreeSet;
use std::sync::Arc;

use super::analyzers::{Analyzer, Step};
use crate::term::Pace;

/// How deep parentheses nest.
pub const DEPTH_MAX: usize = 64;

/// What a clause takes beside the bytes of its text: its place in a list that doubles as it grows.
const CLAUSE_BYTES: u64 = 2 * std::mem::size_of::<(Occur, Asked)>() as u64;

/// What a different word takes while they are counted, beside its bytes.
const WORD_BYTES: usize = 64;

/// What a clause asks of a document that is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Occur {
    /// It holds.
    Must,
    /// It adds to the score, and one of these holds where no clause is a [`Occur::Must`].
    Should,
    /// It doesn't hold.
    Not,
}

/// A question or a part of one, and what its score is multiplied by.
#[derive(Debug, Clone, PartialEq)]
pub struct Asked {
    /// 1 where nothing is written.
    pub boost: f32,
    /// What is asked.
    pub what: What,
}

/// What a part of a question asks.
#[derive(Debug, Clone, PartialEq)]
pub enum What {
    /// Every document of the index: `*:*`.
    Every,
    /// Clauses in parentheses, or the whole question. Never empty.
    Group(Vec<(Occur, Asked)>),
    /// One thing looked for in a field, or in each of the index's where none is named.
    Leaf {
        /// The field as written, which the index may not have.
        field: Option<Arc<str>>,
        /// The thing.
        leaf: Leaf,
    },
}

/// What is looked for in a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leaf {
    /// Any word of a text that has at least one: `rust`, and `semi_final`, which is two.
    Words(String),
    /// The words of a text, at least two, in their order.
    Phrase {
        /// The text between the quotes.
        text: String,
        /// How many places the words may be moved by.
        slop: u32,
    },
    /// Words that begin so, lowercased: `lat*`.
    Prefix(String),
    /// Words of this shape: `l?te`, `*ate`, `*`.
    Shape(Vec<Sign>),
    /// Words that few letters turn into this one: `late~`.
    Near {
        /// The word, lowercased.
        word: String,
        /// How many letters may differ, 0 to 2.
        edits: u8,
    },
    /// Words between two: `[a TO b]`, `{a TO *}`.
    Between {
        /// The least, lowercased: `None` for no end.
        from: Option<String>,
        /// The greatest.
        to: Option<String>,
        /// Whether `from` itself is one.
        with_from: bool,
        /// Whether `to` itself is one.
        with_to: bool,
    },
}

/// One sign of a [`Leaf::Shape`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sign {
    /// This letter.
    One(char),
    /// `?`: any one letter.
    Any,
    /// `*`: any letters, or none.
    Many,
}

/// Why a text was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unread<E> {
    /// It is not in the language.
    Wrong {
        /// The place, in characters, the first being 1.
        at: usize,
        /// What is wrong there.
        what: &'static str,
    },
    /// It asks for more different words than the caller lets it.
    TooManyWords,
    /// What the caller answered with.
    Ended(E),
}

/// Whether `text` holds a sign of the language or one of its words, so that it is to be read here. Where it doesn't,
/// its words are what it asks, each for itself.
#[must_use]
pub fn has_signs(text: &str) -> bool {
    text.contains(['+', '-', '!', '(', ')', ':', '^', '[', ']', '"', '{', '}', '~', '*', '?', '\\', '/'])
        || text.split(is_space).any(|w| matches!(w, "AND" | "OR" | "NOT" | "&&" | "||"))
}

/// Read `text`. `None`: it is in the language and asks for nothing, as `$` does. Of `most` different words, where that
/// is given, one more ends the reading where it stands: a beginning, `lat*`, is one, and a word repeated is.
///
/// # Errors
/// [`Unread`].
pub fn read<E>(text: &str, most: Option<usize>, pace: &mut Pace<'_, E>) -> Result<Option<Asked>, Unread<E>> {
    read_by(Analyzer::default(), text, most, pace)
}

/// [`read`], the words of `text` being those `by` makes of it: what has none by it is not there, as `the` where stop
/// words are passed over, and a beginning (`Lat*`) is lowercased where words are.
///
/// # Errors
/// [`Unread`].
pub fn read_by<E>(
    by: Analyzer,
    text: &str,
    most: Option<usize>,
    pace: &mut Pace<'_, E>,
) -> Result<Option<Asked>, Unread<E>> {
    let next = Token { kind: Kind::End, start: 0, end: 0 };
    let mut reader = Reader { by, text, next, most: most.unwrap_or(usize::MAX), words: BTreeSet::new(), pace };
    reader.go_to(0)?;
    let asked = reader.query(None, 0)?;
    if reader.next.kind != Kind::End {
        return Err(reader.wrong(reader.next.start, "this closes nothing"));
    }
    Ok(asked)
}

/// The words of `asked` as one text, where it asks for nothing but words, each for itself in every field: `rust\-lang`
/// asks what `rust lang` does, and is answered the same way, to the last bit of a score.
#[must_use]
pub fn plain(asked: &Asked) -> Option<String> {
    fn add(asked: &Asked, out: &mut String) -> bool {
        asked.boost == 1.0
            && match &asked.what {
                What::Leaf { field: None, leaf: Leaf::Words(words) } => {
                    out.push(' ');
                    out.push_str(words);
                    true
                }
                What::Group(clauses) => clauses.iter().all(|(occur, a)| *occur == Occur::Should && add(a, out)),
                _ => false,
            }
    }
    let mut out = String::new();
    add(asked, &mut out).then_some(out)
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{3000}')
}

/// Whether `c` begins a term, a `\` apart, which takes the character after it along.
fn begins_a_term(c: char) -> bool {
    !is_space(c)
        && !matches!(c, '+' | '-' | '!' | '(' | ')' | ':' | '^' | '[' | ']' | '"' | '{' | '}' | '~' | '*' | '?' | '\\' | '/')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    And,
    Or,
    Not,
    Plus,
    Minus,
    /// A `+`, `-` or `!` with a space after it: a term without a word.
    Alone,
    Open,
    Close,
    Colon,
    Star,
    Caret,
    Quoted,
    Term,
    Tilde,
    Prefix,
    Shape,
    /// `[` or `{`.
    Range,
    End,
}

#[derive(Debug, Clone, Copy)]
struct Token {
    kind: Kind,
    /// Where it stands, in bytes.
    start: usize,
    end: usize,
}

struct Reader<'t, 'p, 'h, E> {
    by: Analyzer,
    text: &'t str,
    /// The token to be read next.
    next: Token,
    /// How many different words may be asked for.
    most: usize,
    /// Those asked for so far: none where any number may be.
    words: BTreeSet<String>,
    pace: &'p mut Pace<'h, E>,
}

/// How a clause is joined to the one before it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Joined {
    Beside,
    And,
    Or,
}

impl<E> Reader<'_, '_, '_, E> {
    fn wrong(&self, at: usize, what: &'static str) -> Unread<E> {
        Unread::Wrong { at: self.text[..at].chars().count() + 1, what }
    }

    fn image(&self, t: Token) -> &str {
        &self.text[t.start..t.end]
    }

    fn holds(&mut self, bytes: usize) -> Result<(), Unread<E>> {
        self.pace.holds(bytes as u64).map_err(Unread::Ended)
    }

    /// Read the token at `at`, to be the next.
    fn go_to(&mut self, at: usize) -> Result<(), Unread<E>> {
        self.pace.steps(1).map_err(Unread::Ended)?;
        self.next = self.token(at)?;
        Ok(())
    }

    /// The next token, passed.
    fn take(&mut self) -> Result<Token, Unread<E>> {
        let t = self.next;
        self.go_to(t.end)?;
        Ok(t)
    }

    /// The token that begins at `at` or after the space there: the longest there is, as a generated lexer takes it.
    fn token(&self, at: usize) -> Result<Token, Unread<E>> {
        let rest = &self.text[at..];
        let start = at + (rest.len() - rest.trim_start_matches(is_space).len());
        let rest = &self.text[start..];
        let mut chars = rest.chars();
        let token = |kind, len| Ok(Token { kind, start, end: start + len });
        let Some(first) = chars.next() else {
            return token(Kind::End, 0);
        };
        match first {
            '(' => token(Kind::Open, 1),
            ')' => token(Kind::Close, 1),
            ':' => token(Kind::Colon, 1),
            '^' => token(Kind::Caret, 1),
            '[' | '{' => token(Kind::Range, 1),
            '+' | '-' | '!' => match chars.next().filter(|c| is_space(*c)) {
                Some(space) => token(Kind::Alone, 1 + space.len_utf8()),
                None => token(if first == '+' { Kind::Plus } else if first == '-' { Kind::Minus } else { Kind::Not }, 1),
            },
            ']' | '}' => Err(self.wrong(start, "this closes no range (write a backslash before it to look for the text)")),
            '/' if rest[1..].contains('/') => Err(self.wrong(start, "regular expressions are not supported")),
            '/' => Err(self.wrong(start, "a `/` opens a regular expression (write a backslash before it)")),
            '"' => {
                let mut escaped = false;
                for (i, c) in rest.char_indices().skip(1) {
                    match c {
                        _ if escaped => escaped = false,
                        '\\' => escaped = true,
                        '"' => return token(Kind::Quoted, i + 1),
                        _ => {}
                    }
                }
                Err(self.wrong(start, "this quote is not closed"))
            }
            '~' => {
                let (len, _) = self.term_length(start + 1, false);
                token(Kind::Tilde, 1 + len)
            }
            _ => {
                let (len, wild) = self.term_length(start, true);
                if len == 0 {
                    // A `\` with nothing after it: every other character begins one.
                    return Err(self.wrong(start, "a backslash at the end stands before nothing"));
                }
                let image = &rest[..len];
                let kind = match image {
                    "AND" | "&&" => Kind::And,
                    "OR" | "||" => Kind::Or,
                    "NOT" => Kind::Not,
                    "*" => Kind::Star,
                    _ if !wild.any => Kind::Term,
                    _ if wild.ends_in_the_only_star && first != '*' => Kind::Prefix,
                    _ => Kind::Shape,
                };
                token(kind, len)
            }
        }
    }

    /// How long the characters of a term go on from `at`, `*` and `?` among them where `shapes`.
    fn term_length(&self, at: usize, shapes: bool) -> (usize, Wild) {
        let rest = &self.text[at..];
        let mut wild = Wild { any: false, ends_in_the_only_star: false };
        let mut chars = rest.char_indices();
        let mut len = 0;
        while let Some((i, c)) = chars.next() {
            // A term begins with no `+` or `-`: whoever asks for one has looked at its first character.
            let taken = match c {
                '\\' => match chars.next() {
                    Some((_, after)) => 1 + after.len_utf8(),
                    None => break,
                },
                '*' | '?' if shapes => {
                    wild.ends_in_the_only_star = c == '*' && !wild.any;
                    wild.any = true;
                    len = i + 1;
                    continue;
                }
                '+' | '-' => 1,
                c if begins_a_term(c) => c.len_utf8(),
                _ => break,
            };
            wild.ends_in_the_only_star = false;
            len = i + taken;
        }
        (len, wild)
    }

    /// Clauses up to the end or to a `)`, which is left standing.
    fn query(&mut self, field: Option<&Arc<str>>, depth: usize) -> Result<Option<Asked>, Unread<E>> {
        let mut clauses: Vec<(Occur, Asked)> = Vec::new();
        let mut first = true;
        // Whether the first clause has no mark before it, and is there.
        let mut unmarked = false;
        while first || !matches!(self.next.kind, Kind::End | Kind::Close) {
            let joined = match self.next.kind {
                Kind::And if !first => Joined::And,
                Kind::Or if !first => Joined::Or,
                _ => Joined::Beside,
            };
            if joined != Joined::Beside {
                self.take()?;
            }
            let mark = match self.next.kind {
                Kind::Plus => Occur::Must,
                Kind::Minus | Kind::Not => Occur::Not,
                _ => Occur::Should,
            };
            if mark != Occur::Should {
                self.take()?;
            }
            let asked = self.clause(field, depth)?;
            if joined == Joined::And {
                if let Some((occur, _)) = clauses.last_mut().filter(|(o, _)| *o != Occur::Not) {
                    *occur = Occur::Must;
                }
            }
            if first {
                unmarked = mark == Occur::Should && asked.is_some();
            }
            if let Some(asked) = asked {
                let occur = if joined == Joined::And && mark == Occur::Should { Occur::Must } else { mark };
                clauses.push((occur, asked));
            }
            first = false;
        }
        // One clause with nothing before it is the question itself. A `NOT` alone finds nothing, and stays one.
        if clauses.len() == 1 && unmarked {
            return Ok(clauses.pop().map(|(_, asked)| asked));
        }
        Ok((!clauses.is_empty()).then_some(Asked { boost: 1.0, what: What::Group(clauses) }))
    }

    fn clause(&mut self, around: Option<&Arc<str>>, depth: usize) -> Result<Option<Asked>, Unread<E>> {
        let mut named: Option<Arc<str>> = None;
        if matches!(self.next.kind, Kind::Term | Kind::Star) && self.token(self.next.end)?.kind == Kind::Colon {
            let name = self.take()?;
            self.take()?;
            let name = self.unescaped(name.start, name.end)?;
            self.holds(name.len())?;
            named = Some(name.into());
        }
        let field = named.as_ref().or(around);
        if self.next.kind != Kind::Open {
            return self.term(field);
        }
        if depth == DEPTH_MAX {
            return Err(self.wrong(self.next.start, "parentheses nest at most 64 deep"));
        }
        let open = self.take()?;
        let mut asked = self.query(field, depth + 1)?;
        if self.next.kind != Kind::Close {
            return Err(self.wrong(open.start, "this parenthesis is not closed"));
        }
        self.take()?;
        if let Some(boost) = self.boost()? {
            asked = asked.map(|a| Asked { boost: a.boost * boost, ..a });
        }
        Ok(asked)
    }

    /// `^2`, if it stands here.
    fn boost(&mut self) -> Result<Option<f32>, Unread<E>> {
        if self.next.kind != Kind::Caret {
            return Ok(None);
        }
        let at = self.next.end;
        let rest = &self.text[at..];
        let digits = |from: usize| rest[from..].bytes().take_while(u8::is_ascii_digit).count();
        let mut len = digits(0);
        if len > 0 && rest[len..].starts_with('.') && digits(len + 1) > 0 {
            len += 1 + digits(len + 1);
        }
        let boost = rest[..len].parse::<f32>().ok().filter(|b| b.is_finite());
        let boost = boost.ok_or_else(|| self.wrong(at, "a number belongs right after `^`, such as ^2 or ^0.5"))?;
        self.go_to(at + len)?;
        Ok(Some(boost))
    }

    /// What stands after `~`, if one stands here: empty where it stands alone.
    fn tilde(&mut self) -> Result<Option<Token>, Unread<E>> {
        if self.next.kind != Kind::Tilde {
            return Ok(None);
        }
        let t = self.take()?;
        Ok(Some(Token { start: t.start + 1, ..t }))
    }

    fn term(&mut self, field: Option<&Arc<str>>) -> Result<Option<Asked>, Unread<E>> {
        let t = self.next;
        match t.kind {
            Kind::Range => return self.range(field),
            Kind::Term | Kind::Star | Kind::Prefix | Kind::Shape | Kind::Alone | Kind::Quoted => {}
            Kind::End => return Err(self.wrong(t.start, "the question ends where a word belongs")),
            _ => {
                return Err(self.wrong(t.start, "a word belongs here (write a backslash before a sign to look for it as text)"));
            }
        }
        self.take()?;
        let mut boost = self.boost()?;
        let near = self.tilde()?;
        if boost.is_none() && near.is_some() {
            boost = self.boost()?;
        }
        self.holds(t.end - t.start)?;
        let leaf = match t.kind {
            Kind::Quoted => {
                let text = self.unescaped(t.start + 1, t.end - 1)?;
                let slop = near.and_then(|n| number(self.image(n))).unwrap_or(0.0);
                // To the whole number toward zero, and to the greatest there is.
                if slop as i32 <= -1 {
                    return Err(self.wrong(t.start, "the number after a phrase's `~` is not below 0"));
                }
                match self.by.steps(&text).filter(|s| matches!(s, Step::Word(_))).take(2).count() {
                    0 => None,
                    1 => Some(Leaf::Words(text)),
                    _ => Some(Leaf::Phrase { text, slop: slop as i32 as u32 }),
                }
            }
            Kind::Star if field.is_some_and(|f| &**f == "*") => {
                self.holds(CLAUSE_BYTES as usize)?;
                return Ok(Some(Asked { boost: boost.unwrap_or(1.0), what: What::Every }));
            }
            Kind::Star | Kind::Shape => {
                // Held to be text that can be unescaped, and then read as it is written.
                self.unescaped(t.start, t.end)?;
                self.holds((t.end - t.start) * std::mem::size_of::<Sign>())?;
                Some(Leaf::Shape(shape(self.image(t), self.by.lowercases())))
            }
            Kind::Prefix => Some(Leaf::Prefix(self.as_words_are(self.unescaped(t.start, t.end - 1)?))),
            _ => {
                let end = if t.kind == Kind::Alone { t.start + 1 } else { t.end };
                let text = self.unescaped(t.start, end)?;
                match near {
                    Some(n) => {
                        let word = if self.by.lowercases() { text.to_lowercase() } else { text };
                        let asked = number(self.image(n)).unwrap_or(2.0);
                        let edits = edits(asked, &word)
                            .ok_or_else(|| self.wrong(n.start, "after `~` belong 0, 1, 2 or a likeness between 0 and 1"))?;
                        Some(Leaf::Near { word, edits })
                    }
                    None => self.by.finds_a_word(&text).then_some(Leaf::Words(text)),
                }
            }
        };
        self.leaf(field, leaf, boost)
    }

    /// `word`, one of those asked for.
    fn count(&mut self, word: String) -> Result<(), Unread<E>> {
        self.pace.steps(1).map_err(Unread::Ended)?;
        let bytes = word.len() + WORD_BYTES;
        if self.words.insert(word) {
            self.holds(bytes)?;
        }
        if self.words.len() > self.most { Err(Unread::TooManyWords) } else { Ok(()) }
    }

    /// `text`, by which words are looked up letter by letter, lowercased where they are.
    fn as_words_are(&self, text: String) -> String {
        if self.by.lowercases() { lowercase(&text) } else { text }
    }

    fn count_words(&mut self, leaf: &Leaf) -> Result<(), Unread<E>> {
        if self.most == usize::MAX {
            return Ok(());
        }
        match leaf {
            Leaf::Words(text) | Leaf::Phrase { text, slop: _ } => {
                for step in self.by.steps(text) {
                    if let Step::Word(word) = step {
                        self.count(word)?;
                    }
                }
                Ok(())
            }
            Leaf::Prefix(start) => self.count(format!("{start}*")),
            // One each, however many words they open to.
            leaf => self.count(format!("{leaf:?}")),
        }
    }

    fn leaf(&mut self, field: Option<&Arc<str>>, leaf: Option<Leaf>, boost: Option<f32>) -> Result<Option<Asked>, Unread<E>> {
        let Some(leaf) = leaf else {
            return Ok(None);
        };
        self.count_words(&leaf)?;
        self.holds(CLAUSE_BYTES as usize)?;
        Ok(Some(Asked { boost: boost.unwrap_or(1.0), what: What::Leaf { field: field.cloned(), leaf } }))
    }

    /// `[a TO b]`: an end is a run of characters without a space, or stands between quotes, and `*` is no end.
    fn range(&mut self, field: Option<&Arc<str>>) -> Result<Option<Asked>, Unread<E>> {
        let open = self.next;
        let with_from = self.image(open) == "[";
        let wrong = "a range is written [a TO b], or with { } where an end is left out of it";
        let (from, at) = self.range_end(open.end, wrong)?;
        let (to_word, at) = self.range_end(at, wrong)?;
        if self.image(to_word) != "TO" {
            return Err(self.wrong(to_word.start, wrong));
        }
        let (to, at) = self.range_end(at, wrong)?;
        let rest = &self.text[at..];
        let close = at + (rest.len() - rest.trim_start_matches(is_space).len());
        let with_to = match self.text[close..].chars().next() {
            Some(']') => true,
            Some('}') => false,
            _ => return Err(self.wrong(close, wrong)),
        };
        self.go_to(close + 1)?;
        let boost = self.boost()?;
        self.holds(from.end - from.start + (to.end - to.start))?;
        let leaf = Leaf::Between { from: self.end_of_range(from)?, to: self.end_of_range(to)?, with_from, with_to };
        self.leaf(field, Some(leaf), boost)
    }

    /// One word inside a range, and where it ends: one in quotes is a [`Kind::Quoted`].
    fn range_end(&self, at: usize, wrong: &'static str) -> Result<(Token, usize), Unread<E>> {
        let rest = &self.text[at..];
        let start = at + (rest.len() - rest.trim_start_matches(is_space).len());
        let rest = &self.text[start..];
        let run = rest.find([' ', ']', '}']).unwrap_or(rest.len());
        // The last quote that may close it: the first with no `\` before it.
        let mut quoted = 0;
        if rest.starts_with('"') {
            for (i, _) in rest.match_indices('"').filter(|(i, _)| *i > 1) {
                quoted = i + 1;
                if rest.as_bytes()[i - 1] != b'\\' {
                    break;
                }
            }
        }
        let (kind, len) = if quoted > 0 && quoted >= run { (Kind::Quoted, quoted) } else { (Kind::Term, run) };
        if len == 0 {
            return Err(self.wrong(start, wrong));
        }
        Ok((Token { kind, start, end: start + len }, start + len))
    }

    fn end_of_range(&self, t: Token) -> Result<Option<String>, Unread<E>> {
        match t.kind {
            Kind::Quoted => self.unescaped(t.start + 1, t.end - 1).map(|s| Some(self.as_words_are(s))),
            _ if self.image(t) == "*" => Ok(None),
            _ => self.unescaped(t.start, t.end).map(|s| Some(self.as_words_are(s))),
        }
    }

    /// The text from `start` to `end` without its backslashes: each stands before a character that is meant as it is, or
    /// before `u` and four hexadecimal digits.
    fn unescaped(&self, start: usize, end: usize) -> Result<String, Unread<E>> {
        let mut out = String::with_capacity(end - start);
        // The first half of a character written as two `\u`.
        let mut half: Option<u32> = None;
        let mut chars = self.text[start..end].char_indices();
        while let Some((i, c)) = chars.next() {
            let mut said = c;
            if c == '\\' {
                let Some((_, after)) = chars.next() else {
                    return Err(self.wrong(start + i, "a backslash at the end stands before nothing"));
                };
                said = after;
                if after == 'u' {
                    let mut code = 0;
                    for _ in 0..4 {
                        let digit = chars.next().and_then(|(_, d)| d.to_digit(16));
                        code = code * 16 + digit.ok_or_else(|| self.wrong(start + i, "four hexadecimal digits belong after \\u"))?;
                    }
                    if let Some(high) = half.take() {
                        if (0xDC00..0xE000).contains(&code) {
                            out.pop();
                            code = 0x1_0000 + ((high - 0xD800) << 10) + (code - 0xDC00);
                        }
                    }
                    if (0xD800..0xDC00).contains(&code) {
                        half = Some(code);
                    }
                    // A half without its other one is no character, and no part of a word.
                    out.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
                    continue;
                }
            }
            half = None;
            out.push(said);
        }
        Ok(out)
    }
}

/// What the `*` and `?` of a term are.
#[derive(Clone, Copy)]
struct Wild {
    any: bool,
    /// There is one, a `*`, and nothing after it.
    ends_in_the_only_star: bool,
}

/// Lowercase letter by letter: the end of a beginning is no end of a word, where a sigma has a form of its own.
fn lowercase(s: &str) -> String {
    s.chars().flat_map(char::to_lowercase).collect()
}

/// The signs of a term as written, `lower` where words are lowercased. A character behind a backslash stays as it is,
/// capital or not, as Lucene's source has it.
fn shape(image: &str, lower: bool) -> Vec<Sign> {
    let mut out = Vec::new();
    let mut chars = image.chars();
    while let Some(c) = chars.next() {
        match c {
            '*' if out.last() == Some(&Sign::Many) => {}
            '*' => out.push(Sign::Many),
            '?' => out.push(Sign::Any),
            '\\' => out.extend(chars.next().map(Sign::One)),
            c if lower => out.extend(c.to_lowercase().map(Sign::One)),
            c => out.push(Sign::One(c)),
        }
    }
    out
}

/// The number after a `~`, or `None` where none stands there: whatever it is then is passed over.
fn number(image: &str) -> Option<f32> {
    let digits = image.strip_suffix(['f', 'F', 'd', 'D']).unwrap_or(image);
    digits.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.' | b'e' | b'E')).then(|| digits.parse().ok())?
}

/// How many letters of `word` may differ for the number `asked` after its `~`: a number of letters from 1 on, and below
/// it how much of the word has to stay.
fn edits(asked: f32, word: &str) -> Option<u8> {
    if asked < 0.0 || (asked >= 1.0 && asked.fract() != 0.0) || asked > i32::MAX as f32 {
        return None;
    }
    if asked >= 1.0 {
        return Some(if asked >= 2.0 { 2 } else { 1 });
    }
    if asked == 0.0 {
        return Some(0);
    }
    let differ = (1.0 - f64::from(asked)) * word.chars().count() as f64;
    Some(if differ >= 2.0 { 2 } else { differ as u8 })
}
