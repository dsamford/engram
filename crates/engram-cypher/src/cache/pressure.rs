//! What the statement caches hold together, and what of it they give back while the process is
//! short of memory: a statement let go of is parsed again the next time it is sent.
//!
//! The caches sharing a budget are asked as one. The realms holding the most give first, down to
//! one level, so a realm that holds little loses nothing to one that holds much; and each gives
//! its least recently used statements. ONE THAT RUNS IS PASSED OVER: a statement somebody holds
//! frees nothing when its cache lets go of it, and is parsed again beside itself.
//!
//! LOCKS: a cache's own, then a shard of the ledger, as everywhere here, and one cache's at a
//! time. What goes is freed once the lock is released.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{Freed, Gone, Ledger, Partition, Pool, Scopes, StatementCache, lock};

/// What a realm holds in the caches of one budget.
struct Held {
    realm: u32,
    total: usize,
    /// By the cache's place.
    by_cache: BTreeMap<usize, usize>,
}

/// The level that the realms holding more come down to for `want` bytes: 0 where they hold no
/// more together. `totals` holds the largest first.
fn level(totals: &[usize], want: usize) -> usize {
    let mut sum = 0usize;
    for (at, total) in totals.iter().enumerate() {
        sum = sum.saturating_add(*total);
        let next = totals.get(at + 1).copied().unwrap_or(0);
        // The first so many, each down to the next one's figure, give enough.
        if sum.saturating_sub(next.saturating_mul(at + 1)) >= want {
            return sum.saturating_sub(want) / (at + 1);
        }
    }
    0
}

impl StatementCache {
    /// How many statements every cache sharing this one's budget holds together, and what they
    /// cost as the budget counts them.
    #[must_use]
    pub fn held_together(&self) -> (usize, usize) {
        let mut held = Freed::default();
        for shard in &self.pool.ledger {
            for h in lock(shard).values().flat_map(|l: &Ledger| l.by_cache.values()) {
                held += Freed { bytes: h.bytes, entries: h.entries };
            }
        }
        // Less the room set aside for statements not cached yet.
        let mut aside = Freed::default();
        for member in (0..self.pool.members.len()).filter_map(|m| self.pool.member(m)) {
            lock(&member.scopes).full.values().for_each(|f| aside += f.slack);
        }
        (held.entries.saturating_sub(aside.entries), held.bytes.saturating_sub(aside.bytes))
    }

    /// Give back `want` bytes, or all that no statement running holds: from every cache sharing
    /// this one's budget. How many statements went, and what they cost.
    pub fn give_back(&self, want: usize) -> (usize, usize) {
        let pool = &*self.pool;
        let mut held: Vec<Held> = Vec::new();
        for shard in &pool.ledger {
            held.extend(lock(shard).iter().map(|(realm, l)| {
                let by_cache: BTreeMap<usize, usize> = l.by_cache.iter().map(|(m, h)| (*m, h.bytes)).collect();
                Held { realm: *realm, total: by_cache.values().sum(), by_cache }
            }));
        }
        held.sort_unstable_by(|a, b| b.total.cmp(&a.total).then(a.realm.cmp(&b.realm)));
        let totals: Vec<usize> = held.iter().map(|h| h.total).collect();
        let level = level(&totals, want);
        // Each cache's part of what a realm gives is as what it holds of it.
        let mut asked: BTreeMap<usize, Vec<(u32, usize)>> = BTreeMap::new();
        for h in held.iter().filter(|h| h.total > level) {
            for (place, bytes) in &h.by_cache {
                let part = (((h.total - level) as u128) * (*bytes as u128)).div_ceil(h.total as u128);
                asked.entry(*place).or_default().push((h.realm, usize::try_from(part).unwrap_or(usize::MAX)));
            }
        }
        let mut went = Freed::default();
        for (place, realms) in asked {
            let Some(member) = pool.member(place) else {
                continue;
            };
            let mut gone = Gone::default();
            {
                let mut scopes = lock(&member.scopes);
                for (realm, bytes) in realms {
                    went += scopes.give_back(realm, bytes, pool, place, &mut gone);
                }
            }
            drop(gone);
        }
        (went.entries, went.bytes)
    }
}

impl Scopes {
    /// Give back `bytes` of what this cache, at place `me`, holds of `realm`: its least recently
    /// used scope's statements first, and a scope that has none left with them.
    fn give_back(&mut self, realm: u32, bytes: usize, pool: &Pool, me: usize, gone: &mut Gone) -> Freed {
        // What it set aside of the realm's share is room and no memory: the ledger has it back,
        // and the realm's next miss here goes by the ledger.
        if let Some(f) = self.full.get_mut(&realm) {
            f.local = None;
            let slack = std::mem::take(&mut f.slack);
            if !slack.is_empty() {
                pool.released(realm, me, slack);
            }
        }
        let mut went = Freed::default();
        let namespaces: Vec<u32> = self.by_realm.get(&realm).map(|o| o.values().copied().collect()).unwrap_or_default();
        for namespace in namespaces {
            if went.bytes >= bytes {
                break;
            }
            let scope = (realm, namespace);
            let Some((part, _)) = self.by_scope.get_mut(&scope) else {
                continue;
            };
            let freed = part.give_back(bytes - went.bytes, gone);
            went += freed;
            if part.by_text.is_empty() {
                self.drop_scope_freeing(scope, freed, pool, me, gone);
            } else {
                pool.released(realm, me, freed);
            }
        }
        went
    }
}

impl Partition {
    /// Give back `bytes`, the least recently used first, into `gone`: none that somebody holds.
    fn give_back(&mut self, bytes: usize, gone: &mut Gone) -> Freed {
        let mut freed = Freed::default();
        let mut goes: Vec<u64> = Vec::new();
        for (used, text) in &self.by_use {
            if freed.bytes >= bytes {
                break;
            }
            // Taken up under this cache's lock alone, so one nobody holds now stays so.
            if let Some(e) = self.by_text.get(text).filter(|e| Arc::strong_count(&e.stmt) == 1) {
                freed += Freed { bytes: e.charge, entries: 1 };
                goes.push(*used);
            }
        }
        for used in goes {
            let Some(text) = self.by_use.remove(&used) else {
                continue;
            };
            if let Some(entry) = self.by_text.remove(&text) {
                self.stats.bytes = self.stats.bytes.saturating_sub(text.len());
                self.stats.charged = self.stats.charged.saturating_sub(entry.charge);
                self.stats.evictions += 1;
                gone.statements.push((text, entry));
            }
        }
        freed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LARGE: usize = 1 << 20;

    fn caches(n: usize) -> Vec<StatementCache> {
        StatementCache::new(1_024, LARGE).within(1 << 30).sharing(n)
    }

    fn text(i: usize) -> String {
        format!("MATCH (n:Boat {{k: {i}}}) RETURN n.k AS k")
    }

    #[test]
    fn the_most_come_down_to_one_level() {
        assert_eq!(level(&[100, 60, 10], 0), 100);
        assert_eq!(level(&[100, 60, 10], 40), 60);
        assert_eq!(level(&[100, 60, 10], 60), 50);
        assert_eq!(level(&[100, 60, 10], 170), 0);
        assert_eq!(level(&[100, 60, 10], 1_000), 0);
        assert_eq!(level(&[], 1), 0);
    }

    /// The caches' figure is what they hold; asked for all, they give all but what runs, and
    /// what went is parsed again to the same statement.
    #[test]
    fn all_but_what_runs_goes_and_is_parsed_again() {
        let caches = caches(3);
        for (at, cache) in caches.iter().enumerate() {
            for i in 0..5 {
                cache.parse((7, 1), &text(10 * at + i)).expect("parsed");
            }
        }
        let held = caches[0].held_together();
        assert_eq!((held.0, held.1), (15, caches[0].charged_together()), "the figure is not what the caches hold");
        let runs = caches[1].parse((7, 1), &text(10)).expect("parsed");
        let went = caches[2].give_back(usize::MAX);
        assert_eq!(went.0, 14, "one that runs was let go of, or one that does not stayed");
        assert_eq!(caches[0].held_together(), (1, held.1 - went.1), "what went is counted still");
        let (again, hit) = caches[1].parse_reporting((7, 1), &text(10)).expect("parsed");
        assert!(hit && Arc::ptr_eq(&again, &runs), "the one that runs is held still");
        let (again, hit) = caches[0].parse_reporting((7, 1), &text(0)).expect("parsed");
        assert!(!hit, "the premise: it went");
        assert_eq!(*again, crate::parse_any(&text(0)).expect("parsed"), "parsed again to another statement");
    }

    /// The realm holding little keeps it, and the other gives what it used longest ago.
    #[test]
    fn the_largest_gives_first_and_its_least_recently_used() {
        let cache = caches(1).remove(0);
        cache.parse((1, 1), &text(0)).expect("parsed");
        for i in 0..20 {
            cache.parse((2, 1), &text(i)).expect("parsed");
        }
        cache.parse((2, 1), &text(0)).expect("parsed");
        let one = cache.stats_for((1, 1)).charged;
        let (n, bytes) = cache.give_back(3 * one);
        assert!((3..=4).contains(&n) && bytes >= 3 * one, "{n} statements of {bytes} bytes went for {}", 3 * one);
        let there = |scope, i| cache.holds(scope, &text(i));
        assert!(there((1, 1), 0), "a realm that holds little gave for one that holds much");
        assert!(there((2, 1), 0) && there((2, 1), 19), "one used lately went before one that was not");
        assert!(!there((2, 1), 1) && !there((2, 1), 2));
    }
}
