//! Names chosen by an expression where a label, a type or a property name is
//! written: `$( … )`, `$all( … )` and `$any( … )`, and `n[ … ]` in a SET or a
//! REMOVE ([`crate::stmt::named`]).

use super::*;
use crate::stmt::{NamePlace, NamedClause, Which};

impl Parser<'_> {
    /// Whether a chosen name begins here: `$(`, `$all(` or `$any(`. `$all` alone
    /// is a parameter, which stands for no name.
    pub(crate) fn name_is_chosen(&self) -> bool {
        self.name_is_chosen_at(0)
    }

    pub(crate) fn name_is_chosen_at(&self, n: usize) -> bool {
        matches!(self.peek_at(n + 1), TokenKind::LParen)
            && match self.peek_at(n) {
                TokenKind::Dollar => true,
                TokenKind::Param(p) => p.eq_ignore_ascii_case("all") || p.eq_ignore_ascii_case("any"),
                _ => false,
            }
    }

    /// A chosen name, from its `$`: kept for the clause, to go in `at`.
    /// `finds`: of a MATCH, which may ask for any of a list.
    pub(crate) fn chosen_name(&mut self, at: Option<NameAt>, finds: bool) -> Result<(), ParseError> {
        let which = match self.peek() {
            TokenKind::Param(p) if p.eq_ignore_ascii_case("any") => Which::Any,
            _ => Which::All,
        };
        let Some(at) = at else {
            return self.refuse(
                "a name written out here (`$( … )` for a label or a type is read in the pattern of a MATCH, CREATE or \
                 MERGE, and not in a pattern inside an expression or one that repeats a part)",
            );
        };
        if which == Which::Any && !finds {
            return self.refuse("`$( … )` where a name is given (`$any( … )` asks for one of several, in a MATCH)");
        }
        self.bump();
        self.expect(&TokenKind::LParen, "`(` after `$`")?;
        let name = self.naming()?;
        self.expect(&TokenKind::RParen, "`)` closing a chosen name")?;
        if matches!(self.peek(), TokenKind::Amp | TokenKind::Pipe) {
            return self.refuse("no `&` or `|` beside a chosen name (give a list to `$( … )`, or to `$any( … )` in a MATCH)");
        }
        self.open_names.push(NamePlace { at, which, name, nth: self.at });
        Ok(())
    }

    /// The expression that gives a name: of the row alone, and reading nothing
    /// of the graph to find it.
    fn naming(&mut self) -> Result<Expr, ParseError> {
        // Apart from what stands around it: a name is worked out by itself.
        let beside = std::mem::take(&mut self.tall);
        let name = self.expr()?;
        self.tall = self.tall.max(beside);
        if name.has_subquery() {
            return self.refuse("no subquery and no pattern in the expression that chooses a name (find it in a WITH before)");
        }
        Ok(name)
    }

    /// The chosen labels of a node, one after another and between written ones,
    /// from a `:` before one that is chosen.
    pub(super) fn chosen_labels(
        &mut self,
        at: Option<NameAt>,
        used: PatternUse,
        labels: &mut Vec<String>,
    ) -> Result<(), ParseError> {
        if !(matches!(self.peek(), TokenKind::Colon) && self.name_is_chosen_at(1)) {
            return Ok(());
        }
        while self.eat(&TokenKind::Colon) {
            if self.name_is_chosen() {
                self.chosen_name(at, used.finds())?;
            } else {
                labels.push(self.name_token("a label")?);
            }
        }
        if matches!(self.peek(), TokenKind::Amp | TokenKind::Pipe) {
            return self.refuse("`:` between labels where one of them is chosen by `$( … )`");
        }
        Ok(())
    }

    /// Whether a name has been chosen for `at` already.
    pub(crate) fn a_name_was_chosen_at(&self, at: Option<NameAt>) -> bool {
        at.is_some_and(|at| self.open_names.iter().any(|p| p.at == at))
    }

    /// `[key]` after the variable of a SET or a REMOVE.
    pub(crate) fn property_named(&mut self, at: NameAt) -> Result<(), ParseError> {
        self.expect(&TokenKind::LBracket, "`[` before the property's name")?;
        let name = self.naming()?;
        self.expect(&TokenKind::RBracket, "`]` after the property's name")?;
        self.open_names.push(NamePlace { at, which: Which::All, name, nth: self.at });
        Ok(())
    }

    /// `clause`, which held the chosen names `places`: as it is where it held
    /// none, and a clause of its own where it did.
    pub(crate) fn with_its_names(&self, clause: Clause, places: Vec<NamePlace>) -> Result<Clause, ParseError> {
        if places.is_empty() {
            return Ok(clause);
        }
        match clause {
            Clause::Match { .. } | Clause::Create { .. } | Clause::Merge { .. } | Clause::Set { .. } | Clause::Remove { .. } => {
                Ok(Clause::Named(Box::new(NamedClause { clause, places, called: None })))
            }
            _ => self.refuse("names written out in this clause (`$( … )` is read in MATCH, CREATE, MERGE, SET and REMOVE)"),
        }
    }
}
