//! The analyzers a full-text index may name: how a text is taken apart into the words it is found by.
//!
//! An index is built, carried on, scanned and asked by ONE of them, its own, which its row in the catalogue names. A
//! question may name another for its own text alone ([`ReadBy`]): the index's words are what they are.
//!
//! | name | its words |
//! |---|---|
//! | `standard-no-stop-words` | runs of letters and digits, lowercased ([`crate::text`]); where none is named |
//! | `standard` | words by Unicode's rule, so `don't`, `3.14` and `a_b` are each one, lowercased, no stop words |
//! | `english` | those of `standard` without a `'s`, no stop words, and each cut to its stem by Porter's rules |
//! | `simple` | runs of letters, lowercased |
//! | `stop` | those of `simple`, no stop words |
//! | `whitespace` | what stands between spaces, as written |
//! | `keyword` | the whole text, as written |
//!
//! # A stop word leaves its place
//!
//! `"lord of rings"` is `lord`, any one word, `rings`. So a text is taken in [`Step`]s, and a stop word is one of them.
//!
//! # Unicode's rule, and what is left out of it
//!
//! Words are parted as the word boundaries of UAX #29 part them, by the ranges of characters named here: the standard
//! library knows letters and digits and no more. A mark of a script not named here parts the word it stands in.

use std::collections::BTreeMap;

use super::porter;
use crate::text;

/// How a text is taken apart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Analyzer {
    /// `standard-no-stop-words`, and `engram-alnum-lowercase`: [`crate::text`].
    #[default]
    Plain,
    /// `standard`.
    Standard,
    /// `stop`.
    Stop,
    /// `simple`.
    Simple,
    /// `whitespace`.
    Whitespace,
    /// `keyword`.
    Keyword,
    /// `english`.
    English,
}

/// An analyzer's name, and what a list of them says of it.
#[derive(Debug, Clone, Copy)]
pub struct Named {
    /// As an index's options write it.
    pub name: &'static str,
    /// What it names.
    pub analyzer: Analyzer,
    /// What it does with a text.
    pub says: &'static str,
}

/// Every name there is, in order.
pub const NAMES: [Named; 8] = [
    Named {
        name: "english",
        analyzer: Analyzer::English,
        says: "English: words by Unicode's rule, lowercased, without a possessive 's and without stop words, each cut to \
               its stem, so that running and runs are found by run.",
    },
    Named {
        name: "engram-alnum-lowercase",
        analyzer: Analyzer::Plain,
        says: "Another name of standard-no-stop-words, and the one SHOW INDEXES writes for it.",
    },
    Named { name: "keyword", analyzer: Analyzer::Keyword, says: "The whole text as one word, as it is written." },
    Named { name: "simple", analyzer: Analyzer::Simple, says: "Runs of letters, lowercased. A digit parts words." },
    Named {
        name: "standard",
        analyzer: Analyzer::Standard,
        says: "Words by Unicode's rule, lowercased, without stop words.",
    },
    Named {
        name: "standard-no-stop-words",
        analyzer: Analyzer::Plain,
        says: "The default: runs of letters and digits, lowercased. Every other character parts words.",
    },
    Named { name: "stop", analyzer: Analyzer::Stop, says: "Runs of letters, lowercased, without stop words." },
    Named {
        name: "whitespace",
        analyzer: Analyzer::Whitespace,
        says: "What stands between spaces, as it is written: capitals and punctuation count.",
    },
];

/// The words `standard`, `stop` and `english` pass over, in order.
pub const STOP_WORDS: [&str; 33] = [
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "if", "in", "into", "is", "it", "no", "not", "of", "on",
    "or", "such", "that", "the", "their", "then", "there", "these", "they", "this", "to", "was", "will", "with",
];

/// The analyzers of one question.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReadBy {
    /// The index's own, by which every document is read.
    pub documents: Analyzer,
    /// The one the question's text is read by.
    pub question: Analyzer,
}

impl From<Analyzer> for ReadBy {
    /// Both by one: a question that names none.
    fn from(analyzer: Analyzer) -> ReadBy {
        ReadBy { documents: analyzer, question: analyzer }
    }
}

/// One step through a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// No word: what stands between two.
    Between,
    /// The place of a word that is passed over.
    Stopped,
    /// A word, as it is looked up.
    Word(String),
}

impl Analyzer {
    /// The one `name` names, if one is.
    #[must_use]
    pub fn named(name: &str) -> Option<Analyzer> {
        NAMES.iter().find(|n| n.name == name).map(|n| n.analyzer)
    }

    /// Its name in an index's row.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Analyzer::Plain => "standard-no-stop-words",
            Analyzer::Standard => "standard",
            Analyzer::Stop => "stop",
            Analyzer::Simple => "simple",
            Analyzer::Whitespace => "whitespace",
            Analyzer::Keyword => "keyword",
            Analyzer::English => "english",
        }
    }

    /// The words it passes over.
    #[must_use]
    pub fn stop_words(self) -> &'static [&'static str] {
        match self {
            Analyzer::Standard | Analyzer::Stop | Analyzer::English => &STOP_WORDS,
            Analyzer::Plain | Analyzer::Simple | Analyzer::Whitespace | Analyzer::Keyword => &[],
        }
    }

    /// Whether its words are lowercased, and so what is asked of them by their letters, `lat*`.
    #[must_use]
    pub fn lowercases(self) -> bool {
        !matches!(self, Analyzer::Whitespace | Analyzer::Keyword)
    }

    /// Whether a word of it may hold a space, so that two texts joined by one are not the words of both.
    #[must_use]
    pub fn keeps_spaces(self) -> bool {
        self == Analyzer::Keyword
    }

    /// `text` of a document, taken step by step: one character that is in no word is a step, so whoever takes them one
    /// at a time is never long without one but for the length of a word.
    #[must_use]
    pub fn steps(self, text: &str) -> Steps<'_> {
        Steps { analyzer: self, rest: text, over: false, apart: false }
    }

    /// `text` of a question of plain words, whose words are parted by spaces before each is read: `red fox` asks a
    /// `keyword` index for `red` and for `fox`.
    #[must_use]
    pub fn steps_of_words(self, text: &str) -> Steps<'_> {
        Steps { apart: self.keeps_spaces(), ..self.steps(text) }
    }

    /// Whether `text` has a word.
    #[must_use]
    pub fn finds_a_word(self, text: &str) -> bool {
        self.steps(text).any(|step| matches!(step, Step::Word(_)))
    }

    /// The different words of `text` with how often each stands in it, ascending, and how many it has in all, those
    /// passed over not counted.
    #[must_use]
    pub fn term_freqs(self, text: &str) -> (Vec<(String, u32)>, u32) {
        if self == Analyzer::Plain {
            return text::term_freqs(text);
        }
        let mut words: BTreeMap<String, u32> = BTreeMap::new();
        let mut len = 0u32;
        for step in self.steps(text) {
            if let Step::Word(word) = step {
                len = len.saturating_add(1);
                *words.entry(word).or_insert(0) += 1;
            }
        }
        (words.into_iter().collect(), len)
    }

    /// `piece` as it is looked up.
    fn word(self, piece: &str) -> Step {
        let word = match self {
            Analyzer::Plain => return Step::Word(piece.to_lowercase()),
            Analyzer::Whitespace | Analyzer::Keyword => return Step::Word(piece.to_string()),
            Analyzer::English => lowercase(without_possessive(piece)),
            Analyzer::Standard | Analyzer::Stop | Analyzer::Simple => lowercase(piece),
        };
        if self.stop_words().binary_search(&word.as_str()).is_ok() {
            return Step::Stopped;
        }
        Step::Word(if self == Analyzer::English { porter::stem(&word) } else { word })
    }
}

/// A text taken apart ([`Analyzer::steps`]).
#[derive(Debug, Clone)]
pub struct Steps<'t> {
    analyzer: Analyzer,
    rest: &'t str,
    /// Whether the last piece of a text of [`Analyzer::Plain`] was given.
    over: bool,
    /// Whether spaces part the words of [`Analyzer::Keyword`].
    apart: bool,
}

impl Iterator for Steps<'_> {
    type Item = Step;

    fn next(&mut self) -> Option<Step> {
        if self.analyzer == Analyzer::Plain {
            // As `text::pieces` steps: the character that parts two words is passed with the one before it.
            if self.over {
                return None;
            }
            let end = self.rest.find(|c: char| !c.is_alphanumeric());
            let piece = &self.rest[..end.unwrap_or(self.rest.len())];
            match end.and_then(|at| self.rest[at..].chars().next().map(|c| at + c.len_utf8())) {
                Some(after) => self.rest = &self.rest[after..],
                None => self.over = true,
            }
            return Some(if piece.is_empty() { Step::Between } else { self.analyzer.word(piece) });
        }
        let first = self.rest.chars().next()?;
        let run = |of: fn(char) -> bool| self.rest.find(|c: char| !of(c)).unwrap_or(self.rest.len());
        let (len, is_word) = match self.analyzer {
            Analyzer::Keyword if !self.apart => (self.rest.len(), true),
            Analyzer::Keyword => (run(|c| !parts_a_question(c)), true),
            Analyzer::Whitespace => (run(|c| !is_space(c)), true),
            Analyzer::Simple | Analyzer::Stop => (run(char::is_alphabetic), true),
            Analyzer::Plain | Analyzer::Standard | Analyzer::English => piece_by_unicode(self.rest),
        };
        let len = if len == 0 { first.len_utf8() } else { len };
        let (piece, rest) = self.rest.split_at(len);
        let is_word = is_word && self.begins_a_word(first);
        self.rest = rest;
        Some(if is_word { self.analyzer.word(piece) } else { Step::Between })
    }
}

impl Steps<'_> {
    /// Whether a word may begin with `c`: one that can't is passed alone.
    fn begins_a_word(&self, c: char) -> bool {
        match self.analyzer {
            Analyzer::Keyword => !self.apart || !parts_a_question(c),
            Analyzer::Whitespace => !is_space(c),
            Analyzer::Simple | Analyzer::Stop => c.is_alphabetic(),
            // `piece_by_unicode` says so itself.
            Analyzer::Plain | Analyzer::Standard | Analyzer::English => true,
        }
    }
}

/// Lowercase letter by letter, as a beginning asked for (`lat*`) is: a sigma has no other form at a word's end.
fn lowercase(s: &str) -> String {
    s.chars().flat_map(char::to_lowercase).collect()
}

/// A space of a text, as Java tells one: a space that joins two words (U+00A0) is none, and four signs that part
/// records are.
fn is_space(c: char) -> bool {
    matches!(c, '\u{1c}'..='\u{1f}') || (c.is_whitespace() && !matches!(c, '\u{85}' | '\u{a0}' | '\u{2007}' | '\u{202f}'))
}

/// A space of the query language ([`super::query`]).
fn parts_a_question(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{3000}')
}

/// `word` without the `'s` it ends in.
fn without_possessive(word: &str) -> &str {
    let owner = word.strip_suffix(['s', 'S']).and_then(|w| w.strip_suffix(['\'', '\u{2019}', '\u{ff07}']));
    owner.unwrap_or(word)
}

/// What a character is to a word, by Unicode's rule.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Letter,
    Digit,
    Katakana,
    /// A word of its own: a Chinese character, a letter of Hiragana.
    Alone,
    /// `_` and its like, which join whatever they stand between.
    Joins,
    /// Joins two letters: `:`.
    BetweenLetters,
    /// Joins two digits: `,`.
    BetweenDigits,
    /// Joins two letters or two digits: `.` and `'`.
    BetweenEither,
    /// Belongs to the character before it.
    Mark,
    Other,
}

fn class_of(c: char) -> Class {
    match c {
        '_' | '\u{203f}' | '\u{2040}' | '\u{2054}' | '\u{fe33}' | '\u{fe34}' | '\u{fe4d}'..='\u{fe4f}' | '\u{ff3f}' => Class::Joins,
        '.' | '\'' | '\u{2018}' | '\u{2019}' | '\u{2024}' | '\u{fe52}' | '\u{ff07}' | '\u{ff0e}' => Class::BetweenEither,
        ':' | '\u{b7}' | '\u{387}' | '\u{5f4}' | '\u{2027}' | '\u{fe13}' | '\u{fe55}' | '\u{ff1a}' => Class::BetweenLetters,
        ',' | ';' | '\u{37e}' | '\u{589}' | '\u{60c}' | '\u{60d}' | '\u{66c}' | '\u{7f8}' | '\u{2044}' | '\u{fe10}' | '\u{fe14}'
        | '\u{fe50}' | '\u{fe54}' | '\u{ff0c}' | '\u{ff1b}' => Class::BetweenDigits,
        c if is_mark(c) => Class::Mark,
        '\u{30a1}'..='\u{30fa}' | '\u{30fc}'..='\u{30ff}' | '\u{31f0}'..='\u{31ff}' | '\u{3031}'..='\u{3035}' | '\u{309b}'
        | '\u{309c}' | '\u{30a0}' | '\u{32d0}'..='\u{32fe}' | '\u{3300}'..='\u{3357}' | '\u{ff66}'..='\u{ff9d}' => Class::Katakana,
        '\u{3041}'..='\u{3096}' | '\u{309d}'..='\u{309f}' | '\u{3005}' | '\u{3007}' | '\u{3021}'..='\u{3029}'
        | '\u{3038}'..='\u{303b}' | '\u{2e80}'..='\u{2fd5}' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}'
        | '\u{f900}'..='\u{faff}' | '\u{1b000}'..='\u{1b2fb}' | '\u{20000}'..='\u{323af}' => Class::Alone,
        c if c.is_alphabetic() => Class::Letter,
        // A digit, and neither a fraction nor a number in a ring, which are in no word.
        c if c.is_numeric() && !is_other_number(c) => Class::Digit,
        _ => Class::Other,
    }
}

/// A number that is no digit: `²`, `½`, `①`.
fn is_other_number(c: char) -> bool {
    matches!(c, '\u{b2}' | '\u{b3}' | '\u{b9}' | '\u{bc}'..='\u{be}' | '\u{2070}'..='\u{218b}' | '\u{2460}'..='\u{2793}'
        | '\u{3192}'..='\u{3195}' | '\u{3220}'..='\u{32bf}')
}

/// A mark that belongs to the character before it, and the signs that are seen as nothing: accents written apart, the
/// points of Hebrew and Arabic, the signs of the Indian scripts, Thai and Lao that are no letters.
fn is_mark(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{300}'..='\u{36f}' | '\u{483}'..='\u{489}' | '\u{591}'..='\u{5bd}' | '\u{5bf}' | '\u{5c1}' | '\u{5c2}'
        | '\u{5c4}' | '\u{5c5}' | '\u{5c7}' | '\u{610}'..='\u{61a}' | '\u{64b}'..='\u{65f}' | '\u{670}' | '\u{6d6}'..='\u{6dc}'
        | '\u{6df}'..='\u{6e4}' | '\u{6e7}' | '\u{6e8}' | '\u{6ea}'..='\u{6ed}' | '\u{93c}' | '\u{94d}' | '\u{951}'..='\u{954}'
        | '\u{9bc}' | '\u{9cd}' | '\u{a3c}' | '\u{a4d}' | '\u{abc}' | '\u{acd}' | '\u{b3c}' | '\u{b4d}' | '\u{bcd}' | '\u{c4d}'
        | '\u{cbc}' | '\u{ccd}' | '\u{d4d}' | '\u{dca}' | '\u{e47}'..='\u{e4e}' | '\u{eba}' | '\u{ec8}'..='\u{ecd}'
        | '\u{1037}' | '\u{1039}' | '\u{103a}' | '\u{17c9}'..='\u{17d3}' | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
        | '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{20d0}'..='\u{20f0}'
        | '\u{3099}' | '\u{309a}' | '\u{fe00}'..='\u{fe0f}' | '\u{fe20}'..='\u{fe2f}' | '\u{feff}' | '\u{ff9e}' | '\u{ff9f}'
        | '\u{e0100}'..='\u{e01ef}')
}

/// How long the first piece of `text` is, and whether it is a word: a run of `_` alone is a piece and none.
fn piece_by_unicode(text: &str) -> (usize, bool) {
    // The last character that is no mark: `None` before the first.
    let mut last: Option<Class> = None;
    let (mut end, mut is_word) = (0, false);
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        let class = class_of(c);
        let joined = match (last, class) {
            (Some(_), Class::Mark) => {
                end = at + c.len_utf8();
                continue;
            }
            (None, Class::Alone) => {
                (last, end, is_word) = (Some(Class::Alone), at + c.len_utf8(), true);
                continue;
            }
            // Nothing but its marks goes with one that stands alone.
            (Some(Class::Alone), _) => false,
            (None | Some(Class::Joins), Class::Letter | Class::Digit | Class::Katakana | Class::Joins) => true,
            (Some(Class::Letter | Class::Digit), Class::Letter | Class::Digit | Class::Joins) => true,
            (Some(Class::Katakana), Class::Katakana | Class::Joins) => true,
            (Some(before @ (Class::Letter | Class::Digit)), between) => {
                let may_join = match between {
                    Class::BetweenEither => true,
                    Class::BetweenLetters => before == Class::Letter,
                    Class::BetweenDigits => before == Class::Digit,
                    _ => false,
                };
                // The one after it is looked at here and read by the next turn.
                may_join && chars.clone().next().is_some_and(|(_, after)| class_of(after) == before)
            }
            _ => false,
        };
        if !joined {
            break;
        }
        is_word |= matches!(class, Class::Letter | Class::Digit | Class::Katakana);
        if matches!(class, Class::BetweenEither | Class::BetweenLetters | Class::BetweenDigits) {
            // Its two neighbours are of one kind, and `last` is that kind still.
            continue;
        }
        (last, end) = (Some(class), at + c.len_utf8());
    }
    (end, is_word)
}
