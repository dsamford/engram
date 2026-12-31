//! A node's degree: read directly while that is cheap, and from a table of
//! every node's once the direct answers have cost what the table does.
//!
//! A degree table is ONE walk of a whole side of the adjacency, whatever its
//! types hold of it and however few nodes are asked of. So the gate asks the
//! price and not only how often: rent, then buy. Each direct answer adds the
//! rows it read to the account of its direction and types, and the table is
//! built once the account has come to the rows the build walks. Until then
//! nobody has paid more than the build; with it, about twice, and at most the
//! last answer's own row more. A statement over four nodes never pays for
//! sixty million relationships because others asked before it.
//!
//! WHAT A ROW IS. A direct answer opens a span for each side and type, which
//! costs as much as walking [`SPAN_ROWS`] rows of a side, and reads the node's
//! rows. A build walks every relationship of the graph once a side, for a
//! table of one type too: the key is `side | node | type`, so a type is no
//! span of its own. The count of relationships is the maintained one, and is
//! never walked for: where none is held (a graph opened over data it did not
//! write, before anything asked its counts) the ids minted bound it.
//!
//! AN ACCOUNT STANDS FOR ONE ADJACENCY EPOCH OF ITS TYPES, as a table does: a
//! relationship written of another type changes neither. It does make the walk
//! longer, so the price is asked again when an account seems full.
//!
//! A STATEMENT THAT WILL ASK OF MANY NODES need not rent first
//! ([`Graph::degrees_asked_of`]): their number and the graph's mean degree say
//! before the first what the direct answers would cost.
//!
//! ONE BUILDS. Of several that find an account full, one claims the build and
//! the others go on reading directly; the account begins again when it ends,
//! also where a stop ended it or its table is not to be kept.
//!
//! WHERE THE GRAPH'S BUILDS HAVE A THREAD OF THEIR OWN ([`Graph::set_adj_build_on_thread`])
//! the one who finds the account full asks that thread for the table, and
//! goes on reading directly: a walk of every relationship is on no
//! statement's thread because others asked before it. A statement that will
//! itself ask of enough nodes to pay for the table still builds it: read
//! directly meanwhile, they would cost it more.
//!
//! The setting `degree_table_after` stays the least number of questions before
//! any table: `0` builds at the first, and `u64::MAX` never builds.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};
use std::sync::atomic::{AtomicBool, AtomicU64};

use engram_observe::{counted, sometimes};

use crate::{DEGREE_TABLE_MAX_ID, DegreeTable, DegreeTables, Dir, Graph, Stats, statement_view};

/// Accounts a graph holds at most; past it they all begin again. Many more
/// than its degree tables: statements that go round more directions and types
/// than there are accounts would never pay for one.
const ACCOUNTS_MAX: usize = 1024;

/// What opening a span costs, in rows of a build's walk. Measured apart: 31
/// rows for a paged store with an unsealed tail and 190 for a resident one
/// (`ADJ_REPAIR_SCAN_ROWS`), and about 67 for a compacted one (195 µs for the
/// two spans of an undirected degree, against 1.45 µs a row walked). Between
/// them, so that no store pays much more than the rule means.
pub(crate) const SPAN_ROWS: u64 = 64;

/// A direction and its sorted types, as a degree table is keyed.
type Key = (u8, Vec<u32>);

/// What the direct answers of each direction and types have read, and the
/// tables asked of the build thread.
pub(crate) struct DegreeRents(arc_swap::ArcSwap<BTreeMap<Key, Arc<Rent>>>, std::sync::Mutex<BTreeSet<Key>>);

impl DegreeRents {
    pub(crate) fn new() -> Self {
        DegreeRents(arc_swap::ArcSwap::from_pointee(BTreeMap::new()), std::sync::Mutex::new(BTreeSet::new()))
    }

    /// The tables asked of the build thread and not taken by it yet.
    fn asked(&self) -> std::sync::MutexGuard<'_, BTreeSet<Key>> {
        self.1.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The account of `key`, opened if there is none.
    pub(crate) fn of(&self, key: &Key) -> Arc<Rent> {
        if let Some(rent) = self.0.load().get(key) {
            return Arc::clone(rent);
        }
        let fresh = Arc::new(Rent::new());
        let mut out = Arc::clone(&fresh);
        self.0.rcu(|old| {
            if let Some(rent) = old.get(key) {
                out = Arc::clone(rent);
                return Arc::clone(old);
            }
            out = Arc::clone(&fresh);
            let mut new = (**old).clone();
            if new.len() >= ACCOUNTS_MAX {
                new.clear();
            }
            new.insert(key.clone(), Arc::clone(&fresh));
            Arc::new(new)
        });
        out
    }
}

/// One account. Relaxed throughout but the claim: it decides when a table is
/// built and never what is answered, so a count torn between two threads
/// moves the build by a question or two.
pub(crate) struct Rent {
    epoch: AtomicU64,
    /// Rows read by the direct answers since the account began.
    read: AtomicU64,
    /// Rows the build walks; `u64::MAX` while it is not known.
    price: AtomicU64,
    building: AtomicBool,
}

impl Rent {
    fn new() -> Self {
        Rent {
            epoch: AtomicU64::new(u64::MAX),
            read: AtomicU64::new(0),
            price: AtomicU64::new(u64::MAX),
            building: AtomicBool::new(false),
        }
    }

    /// Begin again where the types' relationships have changed. The price is
    /// asked once an epoch, and again while it is not known.
    fn stand_at(&self, epoch: u64, price: impl FnOnce() -> Option<u64>) {
        let moved = self.epoch.load(Relaxed) != epoch;
        if moved {
            self.read.store(0, Relaxed);
        }
        if moved || self.price.load(Relaxed) == u64::MAX {
            self.price.store(price().unwrap_or(u64::MAX), Relaxed);
        }
        if moved {
            self.epoch.store(epoch, Relaxed);
        }
    }

    pub(crate) fn pay(&self, rows: u64) {
        self.read.fetch_add(rows, Relaxed);
    }

    /// For an account no epoch begins again: its price asked while it is not known.
    pub(crate) fn is_priced(&self, price: impl FnOnce() -> Option<u64>) {
        if self.price.load(Relaxed) == u64::MAX {
            self.price.store(price().unwrap_or(u64::MAX), Relaxed);
        }
    }

    pub(crate) fn price(&self) -> u64 {
        self.price.load(Relaxed)
    }

    /// [`Rent::due`], with `coming` about to be read besides.
    pub(crate) fn due_with(&self, coming: u64, price: impl FnOnce() -> Option<u64>) -> bool {
        let full = || self.read.load(Relaxed).saturating_add(coming) >= self.price.load(Relaxed);
        if !full() || self.building.load(Relaxed) {
            return false;
        }
        self.price.store(price().unwrap_or(u64::MAX), Relaxed);
        full()
    }

    /// The build, for one at a time, who says when it [`Rent::ends`].
    pub(crate) fn is_claimed_now(&self) -> bool {
        self.building.compare_exchange(false, true, AcqRel, Acquire).is_ok()
    }

    /// However a build ended, the account begins again and the next may claim.
    pub(crate) fn ends(&self) {
        self.read.store(0, Relaxed);
        self.building.store(false, Release);
    }

    /// Whether the direct answers have read what the build would.
    fn paid(&self) -> bool {
        self.read.load(Relaxed) >= self.price.load(Relaxed)
    }

    /// Whether a build is due: the account is full, nobody builds, and it is
    /// still full at the price of now. Relationships of other types leave the
    /// account standing and lengthen the walk.
    fn due(&self, price: impl FnOnce() -> Option<u64>) -> bool {
        if !self.paid() || self.building.load(Relaxed) {
            return false;
        }
        self.price.store(price().unwrap_or(u64::MAX), Relaxed);
        self.paid()
    }

    /// The build, for one at a time.
    fn claim(&self) -> Option<Claim<'_>> {
        // Made only once it is had: one made and dropped would let go of
        // another's.
        if self.building.compare_exchange(false, true, AcqRel, Acquire).is_err() {
            return None;
        }
        Some(Claim(self))
    }
}

/// A build under way. However it ends, the account begins again and the next
/// may claim.
struct Claim<'a>(&'a Rent);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.read.store(0, Relaxed);
        self.0.building.store(false, Release);
    }
}

/// The sides of the adjacency a direction reads.
fn sides_of(dir: Dir) -> &'static [u8] {
    match dir {
        Dir::Out => b"O",
        Dir::In => b"I",
        Dir::Both => b"OI",
    }
}

fn key_of(dir: Dir, type_tokens: &Option<Vec<u32>>) -> Key {
    let tag = match dir {
        Dir::Out => b'O',
        Dir::In => b'I',
        Dir::Both => b'B',
    };
    (tag, type_tokens.clone().unwrap_or_default())
}

/// What a direct answer costs before it has read a row: a span opened for
/// each side and type.
fn opening(dir: Dir, type_tokens: &Option<Vec<u32>>) -> u64 {
    let types = type_tokens.as_ref().map_or(1, |t| t.len().max(1));
    (sides_of(dir).len() as u64).saturating_mul(types as u64).saturating_mul(SPAN_ROWS)
}

/// `node`'s count in `table`, its self-loops once.
fn read_at(table: &DegreeTable, node: u64) -> u64 {
    sometimes!("graph.degree answered from a table", true);
    let idx = node as usize;
    let counts = table.counts.get(idx).copied().unwrap_or(0) as u64;
    let loops = table.loops.get(idx).copied().unwrap_or(0) as u64;
    counts - loops
}

impl Graph {
    /// `count_adjacent`, from the cheapest that is held: a degree table, a
    /// row of an adjacency table (ledger L-2222), else the node's own rows,
    /// until those have cost what a degree table does (this module's rule).
    /// Recorded nowhere: an estimate's read ([`Graph::count_adjacent_memo`]
    /// records an answer's).
    pub(crate) fn degree_memo(&self, node: u64, dir: Dir, type_tokens: &Option<Vec<u32>>) -> u64 {
        // A type never minted has no relationship, and its empty set is the
        // key of every type's table.
        if matches!(type_tokens, Some(t) if t.is_empty()) {
            return 0;
        }
        if self.in_txn_with_writes() {
            // A degree table is committed state; the direct count overlays
            // the transaction's own rows.
            return self.count_adjacent(node, dir, type_tokens);
        }
        // Keyed on the ADJACENCY epoch of these types, not the commit clock: a
        // node or property write leaves every degree table current.
        let epoch = self.adjacency_epoch(type_tokens);
        // The questions count towards the hops' admission too, and stop being
        // counted once they are enough, as the hops' own do.
        let probe_epoch = self.adj_epoch_now();
        let after = self.degree_table_after.get();
        let asked = self.degree_probes.peek(probe_epoch);
        if asked < after {
            self.degree_probes.tick(probe_epoch);
        }
        if node > DEGREE_TABLE_MAX_ID {
            return self.count_adjacent(node, dir, type_tokens);
        }
        // A shut gate takes no degree table, one that is held neither.
        if after != u64::MAX {
            if let Some(n) = self.degree_from_a_degree_table(node, dir, type_tokens, epoch) {
                return n;
            }
        }
        // A transaction's view of its snapshot reads the degree from the
        // adjacency tables it takes from its graph (L-1088): a row's length,
        // where a degree table of its own walks the whole side, once per
        // transaction.
        if asked >= after {
            if let Some(n) = self.view_degree(node, dir, type_tokens) {
                return n;
            }
        }
        // The direct count reads the node's every adjacency key of the types
        // from the store, a body allocated for each, for a figure the
        // adjacency table's row holds as its length (ledger L-2222).
        if let Some(n) = self.degree_from_adj_tables(node, dir, type_tokens, epoch) {
            return n;
        }
        if after == u64::MAX {
            return self.count_adjacent(node, dir, type_tokens);
        }
        if after == 0 {
            // A build stopped part way publishes nothing, and the node's own
            // count answers.
            return match self.degree_table_built(dir, type_tokens, epoch) {
                Some(table) => read_at(&table, node),
                None => self.count_adjacent(node, dir, type_tokens),
            };
        }
        let rent = self.degree_rents.of(&key_of(dir, type_tokens));
        rent.stand_at(epoch, || self.degree_table_rows(dir));
        if asked >= after && rent.due(|| self.degree_table_rows(dir)) {
            let is_for_the_thread = self.adj_build_on_thread.get() && self.view_parent.get().is_none();
            if let Some(_claim) = rent.claim() {
                if is_for_the_thread {
                    // This answer is read directly below, and is the first
                    // the account that begins again is paid.
                    if self.degree_rents.asked().insert(key_of(dir, type_tokens)) {
                        counted!("graph.degree table asked of the build thread");
                    }
                } else {
                    // Another's, published between the look above and the claim.
                    if let Some(n) = self.degree_from_a_degree_table(node, dir, type_tokens, epoch) {
                        return n;
                    }
                    if let Some(table) = self.degree_table_built(dir, type_tokens, epoch) {
                        return read_at(&table, node);
                    }
                }
            }
        }
        let n = self.count_adjacent(node, dir, type_tokens);
        counted!("graph.degree rows read from the nodes' own rows", n);
        rent.pay(n.saturating_add(opening(dir, type_tokens)));
        n
    }

    /// A statement is about to ask the degree of each of `nodes` nodes: build
    /// the table now where their direct answers would read as much as the
    /// build, by the graph's mean degree over the types.
    ///
    /// Nothing is built where a table that answers is held already, for fewer
    /// nodes than the questions any table waits for, nor on a transaction's
    /// view, which takes its graph's adjacency tables. A caller that may stop
    /// at its first rows does not ask.
    pub(crate) fn degrees_asked_of(&self, nodes: usize, dir: Dir, type_tokens: &Option<Vec<u32>>) {
        let after = self.degree_table_after.get();
        if after == 0
            || (nodes as u64) < after
            || matches!(type_tokens, Some(t) if t.is_empty())
            || self.view_parent.get().is_some()
            || self.in_txn_with_writes()
        {
            return;
        }
        let sides = sides_of(dir);
        let Some((price, of_the_types, all_nodes)) = self.counts_held(|st| (st.rels, Graph::edges_in(st, type_tokens), st.nodes)) else {
            return;
        };
        let price = price.saturating_mul(sides.len() as u64);
        let mean = of_the_types.saturating_mul(sides.len() as u64) / all_nodes.max(1);
        let direct = (nodes as u64).saturating_mul(mean.saturating_add(opening(dir, type_tokens)));
        if direct < price {
            return;
        }
        let epoch = self.adjacency_epoch(type_tokens);
        // An adjacency table of the types, or of every type, answers its rows.
        if sides.iter().all(|&tag| self.holds_adj_table(tag, type_tokens) || self.holds_adj_table(tag, &None)) {
            return;
        }
        let rent = self.degree_rents.of(&key_of(dir, type_tokens));
        let Some(_claim) = rent.claim() else {
            return;
        };
        if self.degree_table_held(dir, type_tokens, epoch) {
            return;
        }
        if self.degree_table_built(dir, type_tokens, epoch).is_some() {
            counted!("graph.degree table built before a statement asked it of many nodes");
        }
    }

    /// Build the degree tables asked of the build thread, whose turn this is,
    /// until none is asked or `stop` says so: how many it built.
    pub(crate) fn build_asked_degree_tables(&self, stop: &dyn Fn() -> bool) -> usize {
        let mut built = 0;
        while !stop() {
            let Some(key) = self.degree_rents.asked().pop_first() else {
                break;
            };
            let dir = match key.0 {
                b'O' => Dir::Out,
                b'I' => Dir::In,
                _ => Dir::Both,
            };
            let types = (!key.1.is_empty()).then_some(key.1);
            // Before the walk: what is written beside it is not in the table.
            let epoch = self.adjacency_epoch(&types);
            if !self.degree_table_held(dir, &types, epoch) && self.degree_table_built_until(dir, &types, epoch, stop).is_some() {
                built += 1;
            }
        }
        built
    }

    /// `f` of the maintained counts where they are held: a transaction's view
    /// that has built none reads its graph's. Never built for the asking,
    /// which would walk the whole graph.
    pub(crate) fn counts_held<R>(&self, f: impl FnOnce(&Stats) -> R) -> Option<R> {
        if let Some(graph) = self.view_parent.get().and_then(std::sync::Weak::upgrade) {
            let counts = graph.stats.borrow();
            let answer = counts.as_ref().map(f);
            drop(counts);
            return answer;
        }
        let counts = self.stats.borrow();
        counts.as_ref().map(f)
    }

    /// The rows a degree table's build walks for `dir`: every relationship,
    /// once a side. Where no count is held, as many as relationship ids were
    /// minted, one read, which is never fewer. `None` where the statement's
    /// key view refused that read, which would read as none minted.
    pub(crate) fn degree_table_rows(&self, dir: Dir) -> Option<u64> {
        let rels = match self.counts_held(|st| st.rels) {
            Some(n) => n,
            None => {
                let end = self.minted_end("rel");
                if !statement_view::keeps() {
                    return None;
                }
                end.saturating_sub(1)
            }
        };
        Some(rels.saturating_mul(sides_of(dir).len() as u64))
    }

    /// Whether a degree table of `dir` and the types is held at `epoch`.
    fn degree_table_held(&self, dir: Dir, type_tokens: &Option<Vec<u32>>, epoch: u64) -> bool {
        self.degree_tables.load().get(&key_of(dir, type_tokens)).is_some_and(|(at, _)| *at >= epoch)
    }

    /// `node`'s degree from the degree table held, where it is current.
    ///
    /// Borrowed from the arc-swap guard WITHOUT cloning the inner `Arc`: 16
    /// workers each writing one shared table's refcount is a cache-line
    /// ping-pong that collapses concurrent complex-join reads.
    fn degree_from_a_degree_table(&self, node: u64, dir: Dir, type_tokens: &Option<Vec<u32>>, epoch: u64) -> Option<u64> {
        let tables = self.degree_tables.load();
        if tables.is_empty() {
            return None;
        }
        let (at, table) = tables.get(&key_of(dir, type_tokens))?;
        (*at >= epoch).then(|| read_at(table, node))
    }

    /// Build the degree table of `dir` and the types and publish it at
    /// `epoch`; `None` where a stop ended the walk.
    fn degree_table_built(&self, dir: Dir, type_tokens: &Option<Vec<u32>>, epoch: u64) -> Option<Arc<DegreeTable>> {
        self.degree_table_built_until(dir, type_tokens, epoch, &|| false)
    }

    /// [`Graph::degree_table_built`], ended by `stop` too.
    fn degree_table_built_until(
        &self,
        dir: Dir,
        type_tokens: &Option<Vec<u32>>,
        epoch: u64,
        stop: &dyn Fn() -> bool,
    ) -> Option<Arc<DegreeTable>> {
        let table = Arc::new(self.build_degree_table(dir, type_tokens, stop)?);
        counted!("graph.degree tables built");
        if self.view_parent.get().is_some() {
            Self::note_view_structure(false);
        }
        // Built across a refused read, it counts the edges it was not shown
        // as absent: it answers this statement, and is never kept
        // (remediation plan M26).
        if statement_view::keeps() {
            self.degree_tables.rcu(|old| {
                let mut new: DegreeTables = (**old).clone();
                if new.len() >= 64 {
                    new.clear();
                }
                new.insert(key_of(dir, type_tokens), (epoch, Arc::clone(&table)));
                Arc::new(new)
            });
        }
        Some(table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ONE BUILDS AT A TIME, AND THE ACCOUNT BEGINS AGAIN WHEN IT ENDS.
    #[test]
    fn a_build_is_claimed_by_one_and_the_account_begins_again_when_it_ends() {
        let rent = Rent::new();
        rent.stand_at(7, || Some(100));
        rent.pay(99);
        assert!(!rent.paid(), "ninety-nine rows are not a hundred");
        rent.pay(1);
        assert!(rent.paid(), "a hundred rows are");
        let first = rent.claim();
        assert!(first.is_some(), "nobody builds yet");
        assert!(rent.claim().is_none(), "two build at once: the claim was given twice");
        assert!(rent.claim().is_none(), "two build at once: a claim refused let go of the first's");
        drop(first);
        assert!(!rent.paid(), "the account did not begin again when the build ended");
        assert!(rent.claim().is_some(), "the build that ended is still claimed");
    }

    /// AN ACCOUNT STANDS FOR ONE EPOCH, and one whose price is not known is
    /// never full, and asks again.
    #[test]
    fn an_account_begins_again_at_a_new_epoch_and_is_never_full_without_a_price() {
        let rent = Rent::new();
        rent.stand_at(1, || None);
        rent.pay(1 << 40);
        assert!(!rent.paid(), "an account with no price was full");
        rent.stand_at(1, || Some(10));
        assert!(rent.paid(), "the price is asked again while it is not known, and what was read still counts");
        rent.stand_at(2, || Some(10));
        assert!(!rent.paid(), "rows read before the types changed were counted after");
    }

    /// A BUILD IS DUE AT THE PRICE OF NOW, and for nobody while one builds.
    #[test]
    fn a_build_is_due_at_the_price_of_now_and_for_nobody_while_one_builds() {
        let rent = Rent::new();
        rent.stand_at(1, || Some(10));
        rent.pay(50);
        assert!(!rent.due(|| Some(100)), "a build was due at a price long past");
        rent.pay(50);
        assert!(rent.due(|| Some(100)), "the account is full at the price of now");
        let _claim = rent.claim();
        assert!(!rent.due(|| Some(100)), "a build was due while another built");
    }
}
