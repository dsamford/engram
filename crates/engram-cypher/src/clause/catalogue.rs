//! What `SHOW FUNCTIONS`, `SHOW PROCEDURES`, `SHOW INDEXES` and `SHOW CONSTRAINTS`
//! are asked for:
//!
//! ```text
//! SHOW [ALL | BUILT IN | USER DEFINED] FUNCTION[S] [EXECUTABLE [BY CURRENT USER]] [tail]
//! SHOW PROCEDURE[S] [EXECUTABLE [BY CURRENT USER]] [tail]
//! SHOW [type] INDEX[ES] [tail]
//! SHOW [kind] CONSTRAINT[S] [tail]
//! ```
//!
//! The tail is any `SHOW`'s. Without a `YIELD` each answers a few of its
//! columns, as Neo4j does, which is the `YIELD` of those: so the engine is
//! always asked for the whole listing, and never for fewer columns.
//!
//! `EXECUTABLE` asks for what the session may call, which is what each lists
//! without it.

use super::*;

/// The columns of `SHOW FUNCTIONS` without a `YIELD`.
const OF_FUNCTIONS: &[&str] = &["name", "category", "description"];

/// The columns of `SHOW PROCEDURES` without a `YIELD`.
const OF_PROCEDURES: &[&str] = &["name", "description", "mode", "worksOnSystem"];

/// The columns of `SHOW INDEXES` without a `YIELD`.
const OF_INDEXES: &[&str] = &[
    "id",
    "name",
    "state",
    "populationPercent",
    "type",
    "entityType",
    "labelsOrTypes",
    "properties",
    "indexProvider",
    "owningConstraint",
    "lastRead",
    "readCount",
];

/// The columns of `SHOW CONSTRAINTS` without a `YIELD`.
const OF_CONSTRAINTS: &[&str] =
    &["id", "name", "type", "entityType", "labelsOrTypes", "properties", "ownedIndex", "propertyType"];

/// A listing with columns a `YIELD` alone gives.
#[derive(Clone, Copy)]
pub(super) struct Catalogued {
    /// The columns it answers without a `YIELD`.
    few: &'static [&'static str],
    /// Whether a `YIELD` follows.
    yields: bool,
}

impl Parser<'_> {
    /// Whether the word `n` tokens on is `word`, reserved or not.
    fn word_ahead(&self, n: usize, word: &str) -> bool {
        match self.peek_at(n) {
            TokenKind::Ident(w) => w.eq_ignore_ascii_case(word),
            TokenKind::Keyword(w) => w.eq_ignore_ascii_case(word),
            _ => false,
        }
    }

    /// The rest of a `SHOW`'s subject after its first word, `subject`, up to the
    /// tail, where it is the functions or the procedures: the two are then
    /// `FUNCTIONS` or `PROCEDURES`, and which functions. The indexes are read
    /// already and stay as they are; so do the constraints, but for their kind
    /// (`show_kinds.rs`). `None`, with nothing read, for any other subject.
    pub(super) fn catalogued(
        &mut self,
        subject: &mut String,
        kind: &mut Option<String>,
    ) -> Result<Option<Catalogued>, ParseError> {
        if let Some((which, words)) = self.constraints_of_a_kind(subject) {
            *subject = "CONSTRAINTS".to_string();
            *kind = which;
            for _ in 0..words {
                self.bump();
            }
        }
        let functions = |p: &Self, n: usize| p.word_ahead(n, "FUNCTIONS") || p.word_ahead(n, "FUNCTION");
        let (which, words) = match subject.to_ascii_uppercase().as_str() {
            "PROCEDURES" | "PROCEDURE" => {
                self.executable()?;
                *subject = "PROCEDURES".to_string();
                return Ok(Some(Catalogued { few: OF_PROCEDURES, yields: self.word_ahead(0, "YIELD") }));
            }
            "INDEXES" | "INDEX" => {
                return Ok(Some(Catalogued { few: OF_INDEXES, yields: self.word_ahead(0, "YIELD") }));
            }
            "CONSTRAINTS" | "CONSTRAINT" => {
                return Ok(Some(Catalogued { few: OF_CONSTRAINTS, yields: self.word_ahead(0, "YIELD") }));
            }
            "FUNCTIONS" | "FUNCTION" => (None, 0),
            "ALL" if functions(self, 0) => (None, 1),
            "BUILT" if self.word_ahead(0, "IN") && functions(self, 1) => (Some("BUILT IN"), 2),
            "USER" if self.word_ahead(0, "DEFINED") && functions(self, 1) => (Some("USER DEFINED"), 2),
            _ => return Ok(None),
        };
        *subject = "FUNCTIONS".to_string();
        *kind = which.map(str::to_string);
        for _ in 0..words {
            self.bump();
        }
        self.executable()?;
        Ok(Some(Catalogued { few: OF_FUNCTIONS, yields: self.word_ahead(0, "YIELD") }))
    }

    /// `EXECUTABLE [BY CURRENT USER]`, where it stands.
    fn executable(&mut self) -> Result<(), ParseError> {
        if !self.word_ahead(0, "EXECUTABLE") {
            return Ok(());
        }
        self.bump();
        if !self.word_ahead(0, "BY") {
            return Ok(());
        }
        self.bump();
        if !(self.word_ahead(0, "CURRENT") && self.word_ahead(1, "USER")) {
            return self.refuse("CURRENT USER after EXECUTABLE BY (another user's rights are not shown)");
        }
        self.bump();
        self.bump();
        Ok(())
    }

    /// The listing `of`, with its tail `then`; `unread`, where what follows is
    /// none, which is refused as it runs.
    pub(super) fn listing(
        of: Catalogued,
        subject: String,
        kind: Option<String>,
        unread: bool,
        then: Option<Box<ShowTail>>,
    ) -> SchemaCmd {
        if unread {
            return SchemaCmd::Show { subject, kind, tail: true, then: None };
        }
        let mut then = then.unwrap_or_default();
        if !of.yields {
            then.yields = Some(of.few.iter().map(|c| ((*c).to_string(), None)).collect());
        }
        SchemaCmd::Show { subject, kind, tail: true, then: Some(then) }
    }
}
