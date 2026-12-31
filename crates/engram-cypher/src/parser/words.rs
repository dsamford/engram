//! The words of the language that name a variable as they stand:
//! `MATCH (order:Order) RETURN order.total`. Neo4j lets any word do so.
//!
//! These are the words that no expression and no name can be mistaken for: an
//! expression that begins with one of them had no reading before, so no
//! statement that parsed is read another way. The words that begin a clause
//! or stand before an operand (`SET`, `WITH`, `LIMIT`, `AND`) are not among
//! them and are written in backticks: [`crate::clause::what_its_clauses_do`]
//! tells a write from a read by where those stand, with no parse, and must
//! not be misled by a variable of that name.

use super::Parser;
use crate::token::TokenKind;

/// Whether `word`, upper-cased as a keyword is, names a variable without
/// backticks.
fn is_a_variables_name_too(word: &str) -> bool {
    matches!(
        word,
        "ORDER" | "ASC" | "ASCENDING" | "DESC" | "DESCENDING" | "END" | "STARTS" | "ENDS" | "CONTAINS"
    )
}

impl Parser<'_> {
    /// Whether the token `n` ahead names a variable where one may stand: an
    /// identifier, or one of the words above.
    pub(crate) fn a_variable_is_at(&self, n: usize) -> bool {
        match self.peek_at(n) {
            TokenKind::Ident(_) => true,
            TokenKind::Keyword(word) => is_a_variables_name_too(word),
            _ => false,
        }
    }
}
