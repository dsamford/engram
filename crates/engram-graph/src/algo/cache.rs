//! The `mutate` result cache.
//!
//! # Why a cached result is NEVER auto-invalidated
//!
//! The projection cache and this one have opposite rules, and the difference
//! is the whole design.
//!
//! A projection is a pure function of committed state, so a stale projection
//! is simply a WRONG one and it rebuilds.
//!
//! A `mutate` result is a function of the state at its `as_of` — a measurement
//! of a past graph, not an approximation of the present one. Auto-invalidating
//! it on an epoch change would make it vanish under any concurrent write,
//! which destroys the compute-once-read-many workflow it exists for; and the
//! only available "refresh" would be a silent multi-minute recompute inside
//! what the user wrote as a property read.
//!
//! **So it is explicitly versioned and never implicitly refreshed.** Every
//! read reports `asOf` alongside the graph's current epoch, so drift is
//! visible rather than surprising; `mutate` overwrites; `drop` removes. An
//! eviction under the memory budget makes the next read an ERROR NAMING THE
//! LEVER rather than an empty answer, because an empty answer would read as
//! "the algorithm found nothing".
//!
//! A result its `mutate` asked to keep has a file too (`super::kept`): it may go
//! from memory for want of room and is read again.

use std::collections::BTreeMap;

use engram_observe::counted;

use super::kept::{KeptFiles, may_hold};
use super::modes::{AlgoResult, ComputedFrom};

/// How many bytes of cached results to keep.
pub const CACHE_BYTES: usize = 512 * 1024 * 1024;

/// One cached result.
#[derive(Debug, Clone)]
pub struct Cached {
    /// The result itself.
    pub result: std::sync::Arc<AlgoResult>,
    /// Its size, for the budget.
    pub bytes: usize,
    /// When a statement last read it, as the memory reclaim reckons
    /// (`crate::reclaim::stamped`).
    hot: u64,
}

/// What is said of a result, whether it is in memory or in its file alone.
#[derive(Debug)]
pub(super) struct Known<'a> {
    pub(super) algorithm: &'a str,
    pub(super) as_of: u64,
    pub(super) nodes: u64,
    pub(super) bytes: u64,
    pub(super) from: &'a ComputedFrom,
    /// Whether it stays over a restart.
    pub(super) kept: bool,
}

/// The cache: user-chosen key to result.
///
/// A `BTreeMap`, so eviction and listing are in a deterministic order.
#[derive(Debug, Default)]
pub struct ResultCache {
    entries: BTreeMap<String, Cached>,
    bytes: usize,
    /// The newest statement generation begun when the results computed from
    /// each property were last dropped ([`ResultCache::drop_computed_from`]).
    forgotten: BTreeMap<String, u64>,
    /// The same, when every result was ([`ResultCache::forget_all`]).
    forgotten_all: u64,
    /// The results that have a file, by the same keys.
    pub(super) files: KeptFiles,
}

impl ResultCache {
    /// Publish `result` under `key`, overwriting any previous one.
    ///
    /// Returns the keys evicted to make room. A result larger than the whole
    /// budget is REFUSED rather than allowed to evict everything: emptying the
    /// cache to hold one thing that then does not fit either is strictly worse
    /// than declining.
    /// `budget` is passed in rather than read from [`CACHE_BYTES`] because
    /// the ceiling is settable: the constant is only the default, and the
    /// error below names `ENGRAM_ALGO_CACHE_BYTES` as the way to change it.
    /// Reading the constant here would make that advice false.
    pub fn publish(
        &mut self,
        key: &str,
        result: std::sync::Arc<AlgoResult>,
        budget: usize,
    ) -> Result<Vec<String>, String> {
        ResultCache::takes(&result, budget)?;
        let bytes = result.bytes();
        if let Some(old) = self.entries.remove(key) {
            self.bytes -= old.bytes;
        }
        let mut evicted = Vec::new();
        // Evict what a file gives again before what would be lost, then in
        // ascending vintage, then key — a deterministic order, so a trace of
        // which keys went is reproducible. A result of an earlier run is the
        // oldest there is: its `as_of` is the largest number, and one more is 0.
        while self.bytes + bytes > budget {
            let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(k, c)| (!self.files.holds(k), c.result.as_of.wrapping_add(1), (*k).clone()))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(c) = self.entries.remove(&victim) {
                self.bytes -= c.bytes;
            }
            counted!("algo.result evicted for budget");
            evicted.push(victim);
        }
        self.bytes += bytes;
        self.entries
            .insert(key.to_string(), Cached { result, bytes, hot: read_now(0) });
        counted!("algo.result published");
        Ok(evicted)
    }

    /// Refuse a `result` larger than the whole budget: asked before anything
    /// goes for it.
    pub(super) fn takes(result: &AlgoResult, budget: usize) -> Result<(), String> {
        let bytes = result.bytes();
        if bytes <= budget {
            return Ok(());
        }
        Err(format!(
            "this result is {bytes} bytes, over the whole cache budget of {budget}. \
             Raise ENGRAM_ALGO_CACHE_BYTES, or use `stream` rather than `mutate`."
        ))
    }

    /// Hold `result`, just read from its file, in memory again: only in room
    /// that is free or that other results with a file give, so that a read
    /// loses nobody a result.
    pub(super) fn hold_again(&mut self, key: &str, result: &std::sync::Arc<AlgoResult>, budget: usize) {
        let read_again: usize = self.entries.iter().filter(|(k, _)| self.files.holds(k)).map(|(_, c)| c.bytes).sum();
        if self.bytes - read_again + result.bytes() > budget {
            counted!("algo.kept result not held in memory: no room but what results without a file hold");
            return;
        }
        let _ = self.publish(key, std::sync::Arc::clone(result), budget);
    }

    /// The result held in memory under `key`, for a statement that reads it.
    pub(super) fn read(&mut self, key: &str) -> Option<std::sync::Arc<AlgoResult>> {
        let c = self.entries.get_mut(key)?;
        c.hot = read_now(c.hot);
        Some(std::sync::Arc::clone(&c.result))
    }

    /// What the result under `key` was computed from, in memory or in its
    /// file alone.
    pub(super) fn source(&self, key: &str) -> Option<&ComputedFrom> {
        match self.entries.get(key) {
            Some(c) => Some(&c.result.computed_from),
            None => self.files.get(key).map(|f| &f.header.from),
        }
    }

    /// The results held in memory that a file gives again and nothing else
    /// holds: each one's key, bytes, and when it was last read. What the
    /// memory reclaim may take; a result without a file is not among them,
    /// since it would be lost.
    pub(crate) fn read_again(&self) -> impl Iterator<Item = (&String, u64, u64)> {
        self.entries
            .iter()
            .filter(|(k, c)| self.files.holds(k) && std::sync::Arc::strong_count(&c.result) == 1)
            .map(|(k, c)| (k, c.bytes as u64, c.hot))
    }

    /// How many results are held in memory, and their bytes.
    pub(crate) fn held(&self) -> (usize, usize) {
        (self.entries.len(), self.bytes)
    }

    /// Remove `key`, reporting whether it was there.
    pub fn drop_key(&mut self, key: &str) -> bool {
        match self.entries.remove(key) {
            Some(c) => {
                self.bytes -= c.bytes;
                true
            }
            None => false,
        }
    }

    /// Remove every result that may have been computed from property `name`'s
    /// values: weighted by it, or built from rows by a statement that could
    /// read it. It has just been encrypted, and such a result is computed
    /// from its plaintext. Returns how many went.
    ///
    /// `begun` is the newest statement generation begun now
    /// (`interp::statement_seq_now`): a statement already running read the
    /// property before it was encrypted, and its result is kept out when it
    /// comes to be published ([`ResultCache::forgotten_since`]).
    pub fn drop_computed_from(&mut self, name: &str, begun: u64) -> usize {
        self.forgotten.insert(name.to_string(), begun);
        let before = self.entries.len();
        let mut freed = 0;
        self.entries.retain(|_, c| {
            let from = may_hold(&c.result.computed_from, name);
            if from {
                freed += c.bytes;
            }
            !from
        });
        self.bytes -= freed;
        before - self.entries.len()
    }

    /// Remove every result: the graph's realm was shredded, and its
    /// plaintext must not stay in memory. `begun` as for
    /// [`ResultCache::drop_computed_from`]: a statement already running is
    /// not published after it, and nothing is kept on disk again.
    pub fn forget_all(&mut self, begun: u64) {
        self.files.close();
        self.entries.clear();
        self.bytes = 0;
        self.forgotten_all = begun;
    }

    /// Whether a result computed `from`, by the statement of generation
    /// `statement` (`interp::statement_gen`), may hold the plaintext of a
    /// property whose results were dropped since that statement began — read
    /// before the drop, and published after it, it would outlive the drop
    /// that was to take it (the review of the follow-up L-1329). It is then
    /// not published. A statement's generation is taken as it begins, before
    /// it reads anything, and a drop notes the newest one begun, so a
    /// statement that began before the drop is at or below it. A result
    /// built from rows does not name what its statement read, so any drop
    /// since the statement began keeps it out; generation 0, a call outside
    /// any statement, began before every drop.
    #[must_use]
    pub fn forgotten_since(&self, from: &ComputedFrom, statement: u64) -> bool {
        let since = |begun: u64| begun > 0 && begun >= statement;
        since(self.forgotten_all)
            || match from {
                ComputedFrom::Properties(ps) => ps.iter().any(|p| self.forgotten.get(p).is_some_and(|b| since(*b))),
                ComputedFrom::RowsReadingAllBut(_) => self.forgotten.values().any(|b| since(*b)),
            }
    }

    /// Every result, in memory or in its file alone, in key order.
    pub(super) fn known(&self) -> BTreeMap<&String, Known<'_>> {
        let mut all: BTreeMap<&String, Known<'_>> = self
            .files
            .all()
            .map(|(k, f)| {
                let known = Known {
                    algorithm: &f.header.algorithm,
                    as_of: f.as_of,
                    nodes: f.header.nodes,
                    bytes: f.header.bytes(),
                    from: &f.header.from,
                    kept: true,
                };
                (k, known)
            })
            .collect();
        for (k, c) in &self.entries {
            all.entry(k).or_insert_with(|| Known {
                algorithm: &c.result.algorithm,
                as_of: c.result.as_of,
                nodes: c.result.ids.len() as u64,
                bytes: c.bytes as u64,
                from: &c.result.computed_from,
                kept: false,
            });
        }
        all
    }
}

/// `old` as a read now leaves it: unchanged outside a statement.
fn read_now(old: u64) -> u64 {
    if crate::stmt_memory::in_statement() { crate::reclaim::stamped(old) } else { old }
}
