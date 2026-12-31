//! The two statements on the transactions a server runs:
//!
//! ```text
//! SHOW TRANSACTION[S] [ids] [YIELD ... | WHERE ...]
//! TERMINATE TRANSACTION[S] ids [YIELD ...]
//! ```
//!
//! `ids` is one or more strings, a list of them, or a parameter holding a
//! string or a list of strings. The tail is any `SHOW`'s.
//!
//! What they are asked of is the server's and no graph's, so an engine that is
//! handed one refuses it. Neither begins inside another statement.

use super::*;

/// The transactions a statement names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactionIds {
    /// By their ids, as written.
    Written(Vec<String>),
    /// By what this parameter holds.
    Param(String),
}

/// `SHOW TRANSACTIONS` or `TERMINATE TRANSACTIONS`.
#[derive(Debug, Clone, PartialEq)]
pub struct TransactionsCmd {
    /// Whether the transactions named are stopped, rather than listed.
    pub terminate: bool,
    /// Which: `None`, a `SHOW` of every one the session may see. A `TERMINATE`
    /// always says.
    pub ids: Option<TransactionIds>,
    /// Whether a `YIELD` follows, which reaches every column. A bare `WHERE`
    /// reaches those shown without one.
    pub yields: bool,
    /// The tail, held to [`ShowTail::refusal`].
    pub then: Option<Box<ShowTail>>,
}

fn is_word(t: &TokenKind, word: &str) -> bool {
    match t {
        TokenKind::Ident(w) => w.eq_ignore_ascii_case(word),
        TokenKind::Keyword(w) => w.eq_ignore_ascii_case(word),
        _ => false,
    }
}

/// Whether a statement of these words, its first two, is one on transactions.
fn opens(first: &TokenKind, second: &TokenKind) -> bool {
    (is_word(first, "SHOW") || is_word(first, "TERMINATE"))
        && (is_word(second, "TRANSACTIONS") || is_word(second, "TRANSACTION"))
}

/// Whether the statement at `p`'s cursor is one on transactions. No query
/// begins with a name, so `TERMINATE TRANSACTIONS` takes nothing from the query
/// language.
pub(super) fn starts(p: &Parser<'_>) -> bool {
    opens(p.peek(), p.peek_at(1))
}

/// The longest text [`asks_of_transactions_alone`] says yes to.
const SHORT_TEXT_BYTES: usize = 4 * 1024;

/// Whether `src` is a statement on transactions that takes no longer than the
/// server has transactions: short, and followed by nothing, or by a tail that
/// only picks, compares and orders columns. A tail that calls a function, reads
/// a parameter, reckons or unwinds may take as long as its client wrote it to,
/// and is not one. Judged from one lex, with no parse; the server's reader asks
/// it of every text it is sent, so a text that begins otherwise is told by its
/// first letters.
pub fn asks_of_transactions_alone(src: &str) -> bool {
    let head = &src[crate::options::past_space(src, crate::options::end(src).unwrap_or(0))..];
    let begins = |word: &str| head.get(..word.len()).is_some_and(|h| h.eq_ignore_ascii_case(word));
    if src.len() > SHORT_TEXT_BYTES || !(begins("SHOW") || begins("TERMINATE")) {
        return false;
    }
    let Ok(tokens) = crate::tokens_of_statement(src) else {
        return false;
    };
    let kinds: Vec<&TokenKind> = tokens.iter().map(|t| &t.kind).collect();
    if !(kinds.len() > 1 && opens(kinds[0], kinds[1])) {
        return false;
    }
    let Some(tail) = kinds.iter().position(|k| is_word(k, "YIELD") || is_word(k, "WHERE")) else {
        return true;
    };
    kinds[tail..].iter().enumerate().all(|(i, k)| match k {
        // `[x IN xs WHERE ...]` walks its list once for each row.
        TokenKind::LBracket => !kinds.get(tail + i + 2).is_some_and(|k| is_word(k, "IN")),
        TokenKind::Keyword(w) => !w.eq_ignore_ascii_case("UNWIND"),
        TokenKind::Ident(_)
        | TokenKind::Str(_)
        | TokenKind::Int(_)
        | TokenKind::Float(_)
        | TokenKind::RBracket
        | TokenKind::Comma
        | TokenKind::Semicolon
        | TokenKind::Star
        | TokenKind::Eq
        | TokenKind::Neq
        | TokenKind::Lt
        | TokenKind::Gt
        | TokenKind::Le
        | TokenKind::Ge
        | TokenKind::Eof => true,
        _ => false,
    })
}

impl Parser<'_> {
    /// The statement [`starts`] found.
    pub(super) fn transactions_cmd(&mut self) -> Result<TransactionsCmd, ParseError> {
        let terminate = is_word(self.peek(), "TERMINATE");
        self.bump();
        self.bump();
        let ends = |p: &Self| matches!(p.peek(), TokenKind::Eof | TokenKind::Semicolon);
        let tail = |p: &Self| is_word(p.peek(), "YIELD") || is_word(p.peek(), "WHERE");
        let ids = if ends(self) || tail(self) { None } else { Some(self.transaction_ids()?) };
        if terminate && ids.is_none() {
            return self.refuse("the id of a transaction after TERMINATE TRANSACTIONS");
        }
        let yields = is_word(self.peek(), "YIELD");
        let then = if ends(self) {
            None
        } else if terminate && !yields {
            return self.refuse("YIELD after the ids of TERMINATE TRANSACTIONS");
        } else {
            let from = self.at;
            let read = self.show_tail()?;
            if let Some(why) = read.refusal() {
                self.at = from;
                return self.refuse(why);
            }
            Some(Box::new(read))
        };
        Ok(TransactionsCmd { terminate, ids, yields, then })
    }

    fn transaction_ids(&mut self) -> Result<TransactionIds, ParseError> {
        if let TokenKind::Param(name) = self.peek().clone() {
            self.bump();
            return Ok(TransactionIds::Param(name));
        }
        let listed = self.eat(&TokenKind::LBracket);
        let mut ids = Vec::new();
        if !(listed && matches!(self.peek(), TokenKind::RBracket)) {
            loop {
                let TokenKind::Str(id) = self.peek().clone() else {
                    return self.refuse("the id of a transaction, as a string or in a parameter");
                };
                self.bump();
                ids.push(id);
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
        }
        if listed {
            self.expect(&TokenKind::RBracket, "`]` after the ids")?;
        }
        Ok(TransactionIds::Written(ids))
    }
}
