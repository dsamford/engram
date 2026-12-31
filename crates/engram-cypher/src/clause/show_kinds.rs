//! The kinds `SHOW … CONSTRAINTS` narrows its listing to:
//!
//! ```text
//! SHOW [ALL
//!     | [NODE | REL[ATIONSHIP]] [PROPERTY] UNIQUE[NESS]
//!     | [NODE | REL[ATIONSHIP]] KEY
//!     | [NODE | REL[ATIONSHIP]] [PROPERTY] EXIST[ENCE]
//!     | [NODE | REL[ATIONSHIP]] PROPERTY TYPE] CONSTRAINT[S]
//! ```
//!
//! A kind has one text, whatever synonyms it was asked by: `NODE` or
//! `RELATIONSHIP` where one was named, and then `UNIQUENESS`, `KEY`, `EXISTENCE`
//! or `TYPE`.

use super::*;

/// The most words before `CONSTRAINTS`.
const WORDS: usize = 3;

impl Parser<'_> {
    /// The kind of constraints a `SHOW` whose first word was `first`, read
    /// already, asks for, and how many words follow up to and with
    /// `CONSTRAINTS`. The kind is `None` for `ALL`. `None`, for a subject that
    /// is no kind of theirs; nothing is read either way.
    pub(super) fn constraints_of_a_kind(&self, first: &str) -> Option<(Option<String>, usize)> {
        let word = |n: usize| match self.peek_at(n) {
            TokenKind::Ident(w) => w.to_ascii_uppercase(),
            TokenKind::Keyword(w) => (*w).to_string(),
            _ => String::new(),
        };
        let mut words = vec![first.to_ascii_uppercase()];
        let mut ahead = 0;
        while !matches!(word(ahead).as_str(), "CONSTRAINT" | "CONSTRAINTS") {
            words.push(word(ahead));
            ahead += 1;
            if ahead == WORDS {
                return None;
            }
        }
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let (of, what) = match words.as_slice() {
            ["ALL"] => return Some((None, ahead + 1)),
            ["NODE", what @ ..] => ("NODE ", what),
            ["REL" | "RELATIONSHIP", what @ ..] => ("RELATIONSHIP ", what),
            what => ("", what),
        };
        let what = match what {
            ["UNIQUE" | "UNIQUENESS"] | ["PROPERTY", "UNIQUE" | "UNIQUENESS"] => "UNIQUENESS",
            ["KEY"] => "KEY",
            ["EXIST" | "EXISTENCE"] | ["PROPERTY", "EXIST" | "EXISTENCE"] => "EXISTENCE",
            ["PROPERTY", "TYPE"] => "TYPE",
            _ => return None,
        };
        Some((Some(format!("{of}{what}")), ahead + 1))
    }
}
