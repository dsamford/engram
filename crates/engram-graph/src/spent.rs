//! What a statement spent building the structures it reads, or waiting for
//! another's build of one, by kind (ledger L-2710): what the server's slow
//! line says of the time inside "execute".
//!
//! Kept on the statement's own thread, by the clock the server gives
//! ([`set_spent_clock`]); the engine reads none, and with none given nothing
//! is measured. A structure found held costs nothing here: the clock is read
//! where one is missing or stale past its catch-up, or, for the rows of a node
//! no table serves, twice at each read of them from the store. The kinds do not
//! overlap: a composite's component index built inside its derivation counts
//! as an index's, and the rest of the derivation as the composite's.

use std::cell::Cell;
use std::sync::OnceLock;

/// A kind of structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpentOn {
    /// The range index of a property no index declares.
    UndeclaredIndex,
    /// A declared range index.
    DeclaredIndex,
    /// A composite range index.
    Composite,
    /// An adjacency table.
    Adjacency,
    /// A label's membership.
    Membership,
    /// A label's or a type's property columns, gathered for the statement.
    Columns,
    /// A full-text index.
    Term,
    /// A trigram index.
    Trigram,
    /// Every relationship of some types, for a reader of all of them: read
    /// from their adjacency table or, with none, from the graph's whole out
    /// side (ledger L-2782). The table's own build is an adjacency table's.
    RelPopulation,
    /// The rows of the nodes a statement went through, read from the store as
    /// no current adjacency table served them: the gate before a table's
    /// first build, or a table another thread is asked to build (ledger
    /// L-2782).
    AdjacencyWalk,
    /// A commit of its graph that published, for columns the cache holds
    /// (`commit_ends`).
    PublishingCommit,
    /// Its turn to gather a label's columns, which came: for another's gather of
    /// one, or for room beside those in flight (`gather_gate`).
    GatherTurn,
    /// The same, its statement stopped before it came.
    GatherTurnNotHad,
    /// Copies of whole columns the cache holds: one lined up with its label's
    /// members, or one a commit's changes are folded into as another reads it.
    ColumnCopy,
    /// A statement's conditions asked of a walk's members one at a time, every
    /// condition of each, by a projection or a start's filter.
    OneAtATime,
}

/// How many kinds there are.
pub const SPENT_KINDS: usize = 15;

/// Each kind as a line names it, in [`SpentOn`]'s order.
pub const SPENT_NAMES: [&str; SPENT_KINDS] = [
    "undeclared range index",
    "declared range index",
    "composite index",
    "adjacency table",
    "membership",
    "column gather",
    "full-text index",
    "trigram index",
    "relationship population",
    "adjacency rows with no table",
    "a commit that published",
    "its turn to gather",
    "a turn to gather that never came",
    "copies of held columns",
    "conditions asked one node at a time",
];

static CLOCK: OnceLock<Box<dyn Fn() -> u64 + Send + Sync>> = OnceLock::new();

/// Give the clock, in microseconds; the first given is kept.
pub fn set_spent_clock(clock: Box<dyn Fn() -> u64 + Send + Sync>) {
    let _ = CLOCK.set(clock);
}

/// The time spent so far, and the kind it goes on being spent on, if any,
/// since when.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Tally {
    micros: [u64; SPENT_KINDS],
    on: Option<(SpentOn, u64)>,
}

impl Tally {
    /// From `now` the time goes to `on`: what it went to before.
    fn turn(&mut self, on: Option<SpentOn>, now: u64) -> Option<SpentOn> {
        let before = self.on;
        if let Some((kind, since)) = before {
            let micros = &mut self.micros[kind as usize];
            *micros = micros.saturating_add(now.saturating_sub(since));
        }
        self.on = on.map(|kind| (kind, now));
        before.map(|(kind, _)| kind)
    }
}

std::thread_local! {
    static TALLY: Cell<Tally> = const { Cell::new(Tally { micros: [0; SPENT_KINDS], on: None }) };
}

/// The clock given, in microseconds; `None` with none.
pub(crate) fn now_micros() -> Option<u64> {
    #[cfg(test)]
    if let Some(now) = CLOCK_FOR_TEST.with(|c| c.borrow_mut().as_mut().map(|clock| clock())) {
        return Some(now);
    }
    CLOCK.get().map(|clock| clock())
}

#[cfg(test)]
std::thread_local! {
    /// A clock of this thread's own: the process's is given once.
    pub(crate) static CLOCK_FOR_TEST: std::cell::RefCell<Option<Box<dyn FnMut() -> u64>>> =
        const { std::cell::RefCell::new(None) };
}

fn turn(on: Option<SpentOn>) -> Option<SpentOn> {
    let now = CLOCK.get()?();
    TALLY.with(|t| {
        let mut tally = t.get();
        let before = tally.turn(on, now);
        t.set(tally);
        before
    })
}

/// This thread's time goes to a kind until it drops, and then to what it went
/// to before.
pub(crate) struct Spending(Option<SpentOn>);

pub(crate) fn spending(on: SpentOn) -> Spending {
    Spending(turn(Some(on)))
}

impl Spending {
    /// What it was spent on is known only as it ends: `on`.
    pub(crate) fn was(self, on: SpentOn) {
        TALLY.with(|t| {
            let mut tally = t.get();
            tally.on = tally.on.map(|(_, since)| (on, since));
            t.set(tally);
        });
    }
}

impl Drop for Spending {
    fn drop(&mut self) {
        turn(self.0);
    }
}

/// What this thread has spent since this was last asked, in microseconds by
/// kind: asked as a statement begins, to forget what came before it, and as
/// it ends.
pub fn take_spent() -> [u64; SPENT_KINDS] {
    TALLY.with(|t| {
        let mut tally = t.get();
        let spent = std::mem::take(&mut tally.micros);
        t.set(tally);
        spent
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// EACH MICROSECOND IS ONE KIND'S: a build inside another takes its own
    /// time, the outer one the rest, before it and after.
    #[test]
    fn a_build_inside_another_takes_its_own_time_and_the_outer_the_rest() {
        let mut t = Tally::default();
        assert_eq!(t.turn(Some(SpentOn::Composite), 100), None);
        assert_eq!(t.turn(Some(SpentOn::UndeclaredIndex), 130), Some(SpentOn::Composite));
        assert_eq!(t.turn(Some(SpentOn::Composite), 200), Some(SpentOn::UndeclaredIndex));
        assert_eq!(t.turn(None, 205), Some(SpentOn::Composite));
        assert_eq!(t.turn(Some(SpentOn::Columns), 300), None);
        assert_eq!(t.turn(None, 301), Some(SpentOn::Columns));
        let mut want = [0; SPENT_KINDS];
        want[SpentOn::Composite as usize] = 35;
        want[SpentOn::UndeclaredIndex as usize] = 70;
        want[SpentOn::Columns as usize] = 1;
        assert_eq!((t.micros, t.on), (want, None));
        assert_eq!(SPENT_NAMES[SpentOn::Trigram as usize], "trigram index", "the names are not in the kinds' order");
        assert_eq!(SPENT_NAMES[SpentOn::AdjacencyWalk as usize], "adjacency rows with no table");
        assert_eq!(SPENT_NAMES[SpentOn::ColumnCopy as usize], "copies of held columns");
        assert_eq!(SpentOn::OneAtATime as usize, SPENT_KINDS - 1, "a kind has no place");
    }
}
