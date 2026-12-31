//! An adjacency table is built for the hops that go without it once their walks of the store have cost
//! what its build does: rent, then buy, as a table of degrees is ([`crate::degree_rent`]).
//!
//! It was built once enough nodes had been asked about since the last change, whatever they and the table
//! held: the first hop after a thousand others walked every relationship of the graph for three nodes,
//! or asked the build thread to, which pays that walk all the same.
//!
//! WHAT IS PAID. Each visit that walks the store because no table serves it adds what it read, a span for
//! each type and the rows, to the account of its side and types. A hop that knows how many nodes it is
//! about to visit adds their spans in the asking. The build walks every relationship of the graph once,
//! for one type too, and is due when the account has come to that.
//!
//! NOTHING IS TOUCHED WHERE A TABLE SERVES: the account is looked at past every current table, where the
//! store is walked next, and written after that walk.
//!
//! AN ACCOUNT OUTLIVES A CHANGE OF ITS TYPES, as a table does, which is repaired and not built anew. It
//! begins again when a build ends or was asked of the build thread. A graph below [`AT_ONCE`] pays
//! nothing: its tables are built when they are asked for, as ever, in some tens of milliseconds.
//!
//! A TABLE PAST THE ENTRY BUDGET is not begun, by the relationships counted of its types: a build finds
//! that out at the budget's last entry, keeps nothing, and the next hop would do it again.

use std::sync::Arc;

use engram_observe::counted;

use crate::degree_rent::{Rent, SPAN_ROWS};
use crate::{Dir, Graph, few_starts};

/// The rows of a build that is not waited for.
const AT_ONCE: u64 = 1 << 16;

/// Whether a caller that finds no table has one built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admit {
    No,
    Yes,
    /// Once it is paid for, `spans` more of the store's about to be opened for want of it.
    IfPaid { spans: u64 },
}

impl From<bool> for Admit {
    fn from(yes: bool) -> Admit {
        if yes { Admit::Yes } else { Admit::No }
    }
}

impl Admit {
    /// For a hop's visit: once enough was asked of any table, and this one is paid for.
    pub(crate) fn once(enough_was_asked: bool, spans: usize) -> Admit {
        if enough_was_asked { Admit::IfPaid { spans: spans as u64 } } else { Admit::No }
    }
}

/// A build that is paid for, for one at a time; its account begins again however it ends.
pub(crate) struct Bought(Arc<Rent>);

impl Drop for Bought {
    fn drop(&mut self) {
        self.0.ends();
    }
}

/// How many spans a visit of one side opens.
fn spans_of(type_tokens: &Option<Vec<u32>>) -> u64 {
    type_tokens.as_ref().map_or(1, |t| t.len().max(1)) as u64
}

impl Graph {
    /// The account of a side's table of these types: of a transaction's view, its graph's.
    fn hop_rent(&self, tag: u8, type_tokens: &Option<Vec<u32>>) -> Arc<Rent> {
        let key = (tag, type_tokens.clone().unwrap_or_default());
        match self.view_parent.get().and_then(std::sync::Weak::upgrade) {
            Some(graph) => graph.hop_rents.of(&key),
            None => self.hop_rents.of(&key),
        }
    }

    /// Whether the table of a side and types that no slot holds is built, or asked for, by a caller that
    /// `admit`s so, and what is to be held until it was.
    pub(crate) fn table_admitted(&self, tag: u8, type_tokens: &Option<Vec<u32>>, admit: Admit) -> (bool, Option<Bought>) {
        let spans = match admit {
            Admit::No => return (false, None),
            Admit::Yes => return (true, None),
            Admit::IfPaid { spans } => spans.saturating_mul(spans_of(type_tokens)),
        };
        // A gate held open builds at the first. A few nodes' hop is turned away where a build would begin.
        if self.degree_table_after.get() == 0 || few_starts::theirs_alone() {
            return (true, None);
        }
        // A view takes the table its graph holds.
        let of_its_graph = self.view_parent.get().and_then(std::sync::Weak::upgrade);
        if of_its_graph.is_some_and(|graph| graph.holds_adj_table(tag, type_tokens)) {
            return (true, None);
        }
        let rent = self.hop_rent(tag, type_tokens);
        rent.is_priced(|| self.degree_table_rows(Dir::Out));
        if rent.price() <= AT_ONCE {
            return (true, None);
        }
        if !rent.due_with(spans.saturating_mul(SPAN_ROWS), || self.degree_table_rows(Dir::Out)) {
            return (false, None);
        }
        // Of several that find it paid for, one builds; the others walk on.
        if !rent.is_claimed_now() {
            return (false, None);
        }
        let bought = Bought(rent);
        let most = self.adj_table_max_entries.get() as u64;
        if self.counts_held(|st| Graph::edges_in(st, type_tokens)).is_some_and(|n| n > most) {
            counted!("graph.adjacency table not begun: its relationships are past the entry budget");
            return (false, None);
        }
        counted!("graph.adjacency table was paid for by the walks without it");
        (true, Some(bought))
    }

    /// A visit walked the store for want of a side's table of these types, and read `rows`.
    pub(crate) fn pay_for_a_walk(&self, tag: u8, type_tokens: &Option<Vec<u32>>, rows: u64) {
        if matches!(self.degree_table_after.get(), 0 | u64::MAX) || self.in_txn_with_writes() {
            return;
        }
        self.hop_rent(tag, type_tokens).pay(rows.saturating_add(spans_of(type_tokens).saturating_mul(SPAN_ROWS)));
    }
}
