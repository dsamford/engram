//! What a `MATCH` says of how often a path may pass a node or a relationship:
//!
//! ```cypher
//! MATCH REPEATABLE ELEMENTS (a)-[:R]->{1,6}(b)
//! MATCH p = ALL SHORTEST ACYCLIC (a)-[:R]-+(b)
//! ```
//!
//! NO WALK IS ENDLESS BY WHAT IS WRITTEN: under `REPEATABLE ELEMENTS` every repetition has
//! an upper bound, a selector or none, or the statement is refused here.

use super::*;
use crate::stmt::{PathMatch, PathMode};

/// The words of the path modes there are.
const MODES: [&str; 3] = ["WALK", "TRAIL", "ACYCLIC"];

/// What the `MATCH` that is read has said so far.
#[derive(Debug, Default)]
pub(super) struct Said {
    /// `REPEATABLE ELEMENTS`.
    repeatable: bool,
    /// The path mode a path of it was given.
    mode: Option<&'static str>,
}

impl Said {
    /// The mode of a path that was given the word `own`, or none.
    pub(super) fn mode(&self, own: Option<&str>) -> PathMode {
        match own {
            _ if self.repeatable => PathMode::Walk,
            Some("ACYCLIC") => PathMode::Acyclic,
            // No relationship may stand twice in the MATCH, so a WALK is a TRAIL.
            _ => PathMode::Trail,
        }
    }

    /// Whether a path given the word `own` may hold a relationship with a `*` inside it.
    pub(super) fn takes_a_star(&self, own: Option<&str>) -> bool {
        !self.repeatable && own.is_none()
    }
}

impl Parser<'_> {
    /// `DIFFERENT RELATIONSHIPS`, which says what a MATCH does anyway, `REPEATABLE
    /// ELEMENTS`, or neither. Where the word is a path's name, it is that.
    pub(super) fn how_relationships_repeat(&mut self) -> Result<Said, ParseError> {
        let mut said = Said::default();
        if matches!(self.peek_at(1), TokenKind::Eq) {
            return Ok(said);
        }
        if self.ident_is("REPEATABLE") {
            self.bump();
            if self.one_of(&["ELEMENT"]) {
                let _ = self.one_of(&["BINDINGS"]);
            } else if !self.one_of(&["ELEMENTS"]) {
                return self.refuse("ELEMENTS after REPEATABLE");
            }
            said.repeatable = true;
        } else if self.ident_is("DIFFERENT") {
            self.bump();
            if !self.one_of(&["RELATIONSHIP", "RELATIONSHIPS"]) {
                return self.refuse("RELATIONSHIPS after DIFFERENT");
            }
            let _ = self.one_of(&["BINDINGS"]);
        }
        Ok(said)
    }

    /// The path mode that is next, if one is.
    pub(super) fn path_mode(&mut self, said: &mut Said) -> Result<Option<&'static str>, ParseError> {
        if self.ident_is("SIMPLE") {
            return self.refuse("WALK, TRAIL or ACYCLIC as a path mode (SIMPLE is not supported)");
        }
        let Some(word) = MODES.into_iter().find(|w| self.ident_is(w)) else {
            return Ok(None);
        };
        if said.repeatable && word != "WALK" {
            return self.refuse("WALK, the one path mode that goes with REPEATABLE ELEMENTS");
        }
        if said.mode.is_some_and(|other| other != word) {
            return self.refuse("one path mode for all the paths of a MATCH");
        }
        self.bump();
        said.mode = Some(word);
        Ok(Some(word))
    }

    /// Refuses a path that may recur without end.
    pub(super) fn has_an_end(&self, path: &PathMatch) -> Result<(), ParseError> {
        if path.mode == PathMode::Walk && !path.is_bounded() {
            return self.refuse("an upper bound for each repetition under REPEATABLE ELEMENTS (`{1,5}`)");
        }
        Ok(())
    }
}
