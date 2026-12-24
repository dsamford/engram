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

use std::collections::BTreeMap;

use engram_observe::counted;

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
        let bytes = result.bytes();
        if bytes > budget {
            return Err(format!(
                "this result is {bytes} bytes, over the whole cache budget of {budget}. \
                 Raise ENGRAM_ALGO_CACHE_BYTES, or use `stream` rather than `mutate`."
            ));
        }
        if let Some(old) = self.entries.remove(key) {
            self.bytes -= old.bytes;
        }
        let mut evicted = Vec::new();
        // Evict in ascending vintage, then key — a deterministic order, so a
        // trace of which keys went is reproducible.
        while self.bytes + bytes > budget {
            let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(k, c)| (c.result.as_of, (*k).clone()))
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
            .insert(key.to_string(), Cached { result, bytes });
        counted!("algo.result published");
        Ok(evicted)
    }

    /// The result under `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<std::sync::Arc<AlgoResult>> {
        self.entries
            .get(key)
            .map(|c| std::sync::Arc::clone(&c.result))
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
            let from = match &c.result.computed_from {
                ComputedFrom::Properties(ps) => ps.iter().any(|p| p == name),
                ComputedFrom::RowsReadingAllBut(unread) => !unread.contains(name),
            };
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
    /// not published after it.
    pub fn forget_all(&mut self, begun: u64) {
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

    /// Every cached result, in key order.
    pub fn list(&self) -> impl Iterator<Item = (&String, &Cached)> {
        self.entries.iter()
    }
}
