//! The values of relationships' properties a statement asked for and nobody had kept: read, put
//! into its answer, and kept for the next one where there is room.
//!
//! WHAT STANDS IS ON THE METER ([`Standing`]): the answer, what was gathered for it until that is
//! in the answer, and the column being made to be kept until it is the graph's. Beside the answer
//! there is one of the two at a time.
//!
//! KEEPING IS NO PART OF ANSWERING. Whether a column may be kept is asked before it is made, and
//! one there is no room for, in the graph's budget or beside its statement, is not made.

use engram_cypher::Value;
use engram_observe::counted;

use crate::stmt_memory::{self, Charge};
use crate::{
    ColumnFamily, Graph, GraphError, KeptRelProp, RelPropHeld, RelPropMemo, not_a_column_each, one_column_each, reclaim,
    rel_prop_charge, statement_view, value_heap_bytes,
};

/// One relationship's place in a column gathered or kept.
const SLOT: usize = std::mem::size_of::<(u64, Value)>();

/// What the values of `values` hold beside their places.
fn heap_of<'v>(values: impl Iterator<Item = &'v Value>) -> usize {
    values.map(value_heap_bytes).sum()
}

/// What a read of relationships' values holds now, on its statement's meter.
struct Standing {
    charge: Charge,
    bytes: u64,
}

impl Standing {
    fn begun() -> Standing {
        Standing { charge: Charge::new(), bytes: 0 }
    }

    /// `bytes` more stand, or the statement is refused, or stopped.
    fn more(&mut self, bytes: usize) -> Result<(), GraphError> {
        self.bytes = self.bytes.saturating_add(bytes as u64);
        self.charge.set(self.bytes).map_err(stmt_memory::graph_err)
    }

    /// `bytes` of them went.
    fn less(&mut self, bytes: usize) -> Result<(), GraphError> {
        self.bytes = self.bytes.saturating_sub(bytes as u64);
        self.charge.set(self.bytes).map_err(stmt_memory::graph_err)
    }

    /// Whether its statement may hold `bytes` more.
    fn has_room_for(&self, bytes: usize) -> bool {
        !self.charge.would_pass_its_share(self.bytes.saturating_add(bytes as u64))
    }
}

impl RelPropHeld {
    /// What it holds: the column asked for, and which relationships are lacking and where.
    fn holds(&self) -> usize {
        self.out.capacity() * std::mem::size_of::<Value>()
            + heap_of(self.out.iter())
            + self.missing.capacity() * std::mem::size_of::<u64>()
            + self.miss_at.capacity() * std::mem::size_of::<usize>()
    }

    /// Puts what was `gathered`, ascending by id and maybe of more relationships than are lacking,
    /// into the column asked for. Answers the bytes that go with it: its places, and what the
    /// values nobody lacked held.
    fn takes(&mut self, gathered: Vec<(u64, Value)>) -> usize {
        let mut gone = gathered.capacity() * SLOT;
        let mut gathered = gathered.into_iter().peekable();
        for (&id, &at) in self.missing.iter().zip(&self.miss_at) {
            while let Some((_, passed)) = gathered.next_if(|(got, _)| *got < id) {
                gone += value_heap_bytes(&passed);
            }
            if let Some((_, value)) = gathered.next_if(|(got, _)| *got == id) {
                self.out[at] = value;
            }
        }
        gone + gathered.map(|(_, passed)| value_heap_bytes(&passed)).sum::<usize>()
    }

    /// The values kept before, and what they are charged.
    fn kept_before(&self) -> (&[(u64, Value)], usize) {
        self.cached.as_ref().map_or((&[][..], 0), |(values, bytes)| (values.as_slice(), *bytes))
    }

    /// What [`RelPropHeld::whole`] will hold, told without making it.
    fn whole_bytes(&self) -> usize {
        let (_, before) = self.kept_before();
        before + self.missing.len() * SLOT + heap_of(self.miss_at.iter().map(|at| &self.out[*at]))
    }

    /// The values kept before and those just read, as one column.
    fn whole(&self) -> Vec<(u64, Value)> {
        let (before, _) = self.kept_before();
        let mut whole = Vec::with_capacity(before.len() + self.missing.len());
        let mut read = self.missing.iter().zip(&self.miss_at).map(|(id, at)| (*id, self.out[*at].clone())).peekable();
        for (id, value) in before {
            while let Some(one) = read.next_if(|(new, _)| new < id) {
                whole.push(one);
            }
            whole.push((*id, value.clone()));
        }
        whole.extend(read);
        whole
    }
}

impl RelPropMemo {
    /// Whether a column of `bytes` in the place of property `pt`'s fits `budget`.
    fn has_room_for(&self, pt: u32, bytes: usize, budget: usize) -> bool {
        let gives = self.cols.get(&pt).map_or(0, |kept| kept.bytes);
        self.bytes.saturating_sub(gives).saturating_add(bytes) <= budget
    }
}

impl Graph {
    /// The columns `asked` for, each whole already or made whole here: `names` are the properties
    /// of those that aren't, in their order, and `lacking` every relationship one of them lacks,
    /// whose record is read once for all. What is read is kept for the next statement
    /// ([`Graph::keep_rel_prop`]), if nothing was committed since `vintage`.
    pub(super) fn rel_props_made_whole(
        &self,
        asked: Vec<Result<Vec<Value>, RelPropHeld>>,
        names: &[String],
        lacking: Vec<u64>,
        vintage: Option<u64>,
    ) -> Result<Vec<Vec<Value>>, GraphError> {
        let mut stands = Standing::begun();
        let holds = |one: &Result<Vec<Value>, RelPropHeld>| match one {
            Ok(column) => column.capacity() * std::mem::size_of::<Value>() + heap_of(column.iter()),
            Err(held) => held.holds(),
        };
        let ids = lacking.capacity() * std::mem::size_of::<u64>();
        stands.more(asked.iter().map(holds).sum::<usize>() + ids)?;
        self.statement_read_seam();
        if names.len() > 1 {
            counted!("graph.relationship properties read together from one record");
        }
        let (gathered, of_the_gather) = self.column_entries_gather_held(ColumnFamily::Rels, names, &lacking)?;
        drop(lacking);
        stands.less(ids)?;
        // Told here from now on: the gather gives back its own charge first, or it stood twice.
        drop(of_the_gather);
        stands.more(gathered.iter().map(|col| col.capacity() * SLOT + heap_of(col.iter().map(|(_, v)| v))).sum())?;
        let mut gathered = one_column_each(gathered, names.len())?.into_iter();
        let mut out = Vec::with_capacity(asked.len());
        for one in asked {
            out.push(match one {
                Ok(column) => column,
                Err(mut held) => {
                    let Some(column) = gathered.next() else {
                        return Err(not_a_column_each(names.len(), names.len() - 1));
                    };
                    let gone = held.takes(column);
                    stands.less(gone)?;
                    self.keep_rel_prop(&held, vintage, &mut stands)?;
                    held.out
                }
            });
        }
        Ok(out)
    }

    /// Keeps what `held` was made whole of for the next statement, in place of what was kept of the
    /// property before.
    ///
    /// Not where what was read is little against what is kept: it is put in by copying the whole, so
    /// a run of small statements each asking for relationships not yet kept would copy it once
    /// apiece. They are read again next time instead. Not across a refused read, a value's key
    /// unavailable: every value it was not shown reads as absent, and it answers this statement's
    /// failure only. And not where there is no room for it, in the graph's budget, which is the
    /// property columns' own figure, or beside its statement.
    fn keep_rel_prop(&self, held: &RelPropHeld, vintage: Option<u64>, stands: &mut Standing) -> Result<(), GraphError> {
        let (pt, (before, _)) = (held.pt, held.kept_before());
        if held.missing.len().saturating_mul(16) < before.len() {
            counted!("graph.relationship property values not kept: too few to file");
            return Ok(());
        }
        let Some(now) = vintage else {
            return Ok(());
        };
        if !statement_view::keeps() {
            return Ok(());
        }
        let bytes = held.whole_bytes();
        // Read before the memo's lock, which the column cache's never nests inside.
        let budget = self.prop_column_budget();
        let memo = || self.rel_prop_memo.lock().unwrap_or_else(|e| e.into_inner());
        {
            let memo = memo();
            if memo.at != now {
                return Ok(());
            }
            if !memo.has_room_for(pt, bytes, budget) {
                counted!("graph.relationship property values not kept: over budget");
                return Ok(());
            }
        }
        if !stands.has_room_for(bytes) {
            counted!("graph.relationship property values not kept: no room beside their statement");
            return Ok(());
        }
        stands.more(bytes)?;
        let whole = held.whole();
        debug_assert_eq!(bytes, rel_prop_charge(&whole), "a column to keep is not what it was told at");
        counted!("graph.relationship property values made into a column to keep", whole.len() as u64);
        {
            // What the values read now replace: freed after the memo is let go of, being declared
            // before it is taken.
            let mut _replaced = None;
            let mut memo = memo();
            // Asked again: another may have committed, or kept values of its own, as this was made.
            if memo.at == now {
                if memo.has_room_for(pt, bytes, budget) {
                    if !self.is_encrypted_token(pt) && !self.going.goes() {
                        let (gives, was) = memo.cols.get(&pt).map_or((0, 0), |kept| (kept.bytes, kept.hot_stamp));
                        let hot_stamp = if stmt_memory::in_statement() { reclaim::stamped(was) } else { was };
                        let kept = KeptRelProp { values: std::sync::Arc::new(whole), bytes, hot_stamp };
                        _replaced = memo.cols.insert(pt, kept);
                        memo.bytes = memo.bytes.saturating_sub(gives).saturating_add(bytes);
                    }
                    counted!("graph.relationship property values kept for the next statement");
                } else {
                    counted!("graph.relationship property values not kept: over budget");
                }
            }
        }
        // The graph's from here, or gone.
        stands.less(bytes)
    }
}

#[cfg(test)]
mod tests;
