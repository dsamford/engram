//! What may recur in a path that is walked, and what among the paths of its clause
//! ([`PathMode`]).
//!
//! THE MODE IS ASKED AFTER THE STEP IS NOTED. What leaves a node is held for the commit
//! before any relationship of it is looked at ([`note_step`]), so what a mode turns down
//! was read as what it takes. A node stood at again adds nothing to what is held.
//!
//! WHAT ENDS A WALK. Of a TRAIL, that relationships run out; of an ACYCLIC path, that nodes
//! do. Of a WALK, that every repetition has an upper bound: it holds no more links than its
//! hops times that. How many walks there are, and how long under a bound past all use, the
//! statement's memory and its stop end, as they end a MATCH of a length.

use engram_cypher::stmt::PathMode;

use super::*;

/// Refuses a clause whose walks have no end. The parser reads none; a tree that is put
/// together may be one.
pub(super) fn check_ends(m: &MatchPaths) -> Result<(), RunError> {
    if m.paths.iter().any(|p| p.mode == PathMode::Walk && !p.is_bounded()) {
        return Err(RunError::Semantic(
            "REPEATABLE ELEMENTS takes an upper bound for each repetition (`{1,5}`)".to_string(),
        ));
    }
    Ok(())
}

/// The relationships the clause's next path may not go over: those of `path`, just found,
/// and those of the paths before it. None where they may recur.
pub(super) fn gone_over(path: &PathMatch, mut own: Vec<u64>, before: &[u64]) -> Vec<u64> {
    if path.mode == PathMode::Walk {
        return Vec::new();
    }
    own.extend_from_slice(before);
    own
}

/// What the row that is being made of a path holds, on the statement's meter: a WALK's may
/// be longer than its graph is large, so its row is counted as it grows and not when it is
/// whole.
pub(super) struct Making {
    meter: Meter,
    bytes: u64,
}

impl Making {
    pub(super) fn new() -> Making {
        Making {
            meter: Meter::new(),
            bytes: 0,
        }
    }

    /// The row is another's to count, or gone: the next is counted from nothing.
    pub(super) fn again(&mut self) -> Result<(), RunError> {
        self.bytes = 0;
        self.meter.to(0)
    }
}

impl Walk<'_> {
    /// Counts `values` copied for the row from what was read for the links `of`, all of it,
    /// though the row may have taken less; and hears a stop.
    pub(super) fn count_copies(&mut self, of: &[usize], values: usize) -> Result<(), RunError> {
        crate::cancel::check()?;
        let read = of.iter().map(|i| self.links[*i].read_bytes).fold(0u64, u64::saturating_add);
        let own = (values as u64).saturating_mul(std::mem::size_of::<Value>() as u64);
        self.making.bytes = self.making.bytes.saturating_add(read).saturating_add(own);
        self.making.meter.to(self.making.bytes)
    }

    /// The links of the path at `at` that say what its next step may not be: none for a
    /// WALK, whose step costs the same however long it is.
    pub(super) fn looked_back_at(&self, at: usize) -> Vec<usize> {
        match self.path.mode {
            PathMode::Walk => Vec::new(),
            PathMode::Trail | PathMode::Acyclic => self.chain(at),
        }
    }

    /// The nodes a step may not come to, in the order of their ids: of an ACYCLIC path all
    /// those of `before`, its links so far, the first with them.
    pub(super) fn not_again(&self, before: &[usize]) -> Vec<u64> {
        if self.path.mode != PathMode::Acyclic {
            return Vec::new();
        }
        let mut nodes: Vec<u64> = before.iter().map(|i| self.links[*i].node).collect();
        nodes.sort_unstable();
        nodes
    }

    /// Whether the shortest way back to the first node needs no search of its own
    /// ([`Ways::Back`]). It does where a relationship may not be walked back over; a WALK's
    /// may, so its shortest way back is a shortest way to a node and one step more. An
    /// ACYCLIC path has no way back.
    pub(super) fn comes_back_by_itself(&self) -> bool {
        self.path.mode != PathMode::Trail
    }
}
