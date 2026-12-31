//! How often a database is dropped, and when what it held leaves the disk.
//!
//! **A drop costs the whole server.** On a store that does not seal, a dropped
//! database's rows can be read in the files until a purge has written every
//! segment anew, minutes of writing on a large store, whoever's data is in
//! it. So one purge is asked for an interval, for the whole server, and the
//! drops between two are taken by the next. A store that seals asks for none:
//! the key is destroyed at once, and the rows go with the ordinary
//! compaction.
//!
//! What stood on the database as it was dropped may write to it until it has
//! ended. So the clock looks at each drop until nothing stands on it, and then
//! at its rows once more: those that landed late wait for a purge as well.
//!
//! **And a realm drops so many in a day.** Counted from the times the rows of
//! the dropped ones hold, so a restart forgets none. What a key administrator
//! drops, a namespace or a realm with every database of it, is neither held
//! by the bound nor counted: such a row says so, in the byte that says of a
//! database that stands whether it takes writes.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, OnceLock};

use engram_graph::going::{self, What};
use engram_key::{Namespace, Realm};
use engram_store::Store;

use super::{Databases, Listed, NotMade};

/// How many databases a realm drops in a day, unless the configuration says
/// another number.
pub const MOST_DROPS_A_DAY: usize = 100;

/// The most the setting may say: a row kept for each is what they are counted
/// by, and so many are kept ([`super::MOST_DROPPED`]).
pub const MOST_DROPS_A_SETTING_ALLOWS: usize = super::MOST_DROPPED;

/// The minutes between two purges, unless the configuration says others.
pub const PURGE_MINUTES: u64 = 60;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// What the server is told of drops, and what waits for a purge.
#[derive(Debug, Default)]
pub(super) struct Drops {
    most_a_day: OnceLock<usize>,
    every_ms: OnceLock<u64>,
    waiting: Mutex<Waiting>,
    standing: OnceLock<Standing>,
}

/// Ends what stands on a graph that goes, and says how much of it has not
/// ended yet.
pub type EndsWhatStands = Box<dyn Fn(What) -> usize + Send + Sync>;

struct Standing(EndsWhatStands);

impl std::fmt::Debug for Standing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Standing")
    }
}

#[derive(Debug, Default)]
struct Waiting {
    /// The dropped ones whose rows no purge was asked for yet.
    of: BTreeSet<(Realm, Namespace)>,
    /// Those a purge was asked for that is not done: it may be tried again
    /// many times, and their rows can be read until one is.
    asked: BTreeSet<(Realm, Namespace)>,
    /// When the last was asked, in Unix milliseconds.
    asked_ms: Option<u64>,
    /// The unfinished drops nothing stands on any more, their rows looked for
    /// after that: no row of theirs lands from now on.
    ended: BTreeSet<(Realm, Namespace)>,
}

/// How many of the dropped ones a line of the log names.
const NAMED_IN_A_LINE: usize = 5;

impl Waiting {
    /// Say how many there are for the operator's figures.
    fn tell(&self) {
        let waiting = self.of.union(&self.asked).count() as u64;
        crate::counters::DATABASES_AWAITING_PURGE.store(waiting, Ordering::Relaxed);
    }
}

impl Listed {
    /// Whether `realm` may drop one more at `now_ms`; `Err` with when it may.
    pub(super) fn may_drop(&self, realm: Realm, most: usize, now_ms: u64) -> Result<(), NotMade> {
        let went = self.dropping.iter().chain(&self.dropped);
        let mut lately: Vec<u64> = went
            .filter(|(at, when)| at.0 == realm && !self.unheld.contains(*at) && when.saturating_add(DAY_MS) > now_ms)
            .map(|(_, when)| *when)
            .collect();
        if lately.len() < most {
            return Ok(());
        }
        lately.sort_unstable();
        // Once as many are a day old as leave room for one. With no room at
        // all there is no such moment.
        let next_ms = lately.len().checked_sub(most).and_then(|i| lately.get(i)).map(|when| when.saturating_add(DAY_MS));
        Err(NotMade::DropsHeld { most, next_ms })
    }
}

impl Databases {
    /// `[limits] database_drops_per_day` and `dropped_databases_purge_minutes`.
    /// Said once, before anything is served.
    pub fn set_drops(&self, most_a_day: usize, purge_minutes: u64) {
        let _ = self.drops.most_a_day.set(most_a_day);
        let _ = self.drops.every_ms.set(purge_minutes.saturating_mul(60_000));
    }

    /// Who is asked what still stands on a dropped database. Said once the
    /// server has its statements; until then nothing stands on any.
    pub fn set_standing(&self, stands: EndsWhatStands) {
        let _ = self.drops.standing.set(Standing(stands));
    }

    /// Whether the server's maintenance found that nothing stands on the
    /// dropped `(realm, number)`: what a drop goes by, which asks nobody
    /// itself while it holds the list. Where nobody is to be asked, whether
    /// its graph is marked.
    pub(super) fn has_ended(&self, store: &Store, realm: Realm, number: Namespace) -> bool {
        if self.drops.standing.get().is_none() {
            return going::is_marked(store, What::Graph(realm, number));
        }
        let waiting = self.drops.waiting.lock().unwrap_or_else(|e| e.into_inner());
        waiting.ended.contains(&(realm, number))
    }

    /// Whether nothing stands on the dropped `(realm, number)`, and nothing
    /// will: asked of who stands only once its graph is marked, since until
    /// then a statement may begin on it.
    fn nothing_stands_on(&self, store: &Store, realm: Realm, number: Namespace) -> bool {
        let what = What::Graph(realm, number);
        going::is_marked(store, what) && self.drops.standing.get().is_none_or(|s| (s.0)(what) == 0)
    }

    /// Have the unfinished drops whose rows are held wait for a purge, each
    /// looked at until nothing stands on it. While a purge is under way none
    /// is: what it leaves is seen after it.
    fn look_at_unfinished(&self, store: &Store) {
        let unfinished: BTreeSet<(Realm, Namespace)> = self.unfinished().into_iter().collect();
        if unfinished.is_empty() || store.owes_purge_of_dropped_rows() {
            return;
        }
        // Their keys are gone where it does, and no purge is waited for.
        let seals = store.at_rest().is_some();
        let lock = || self.drops.waiting.lock().unwrap_or_else(|e| e.into_inner());
        let looked = {
            let mut waiting = lock();
            waiting.ended.retain(|of| unfinished.contains(of));
            waiting.ended.clone()
        };
        for (realm, number) in unfinished.difference(&looked).copied() {
            // In this order: what still stands may write until it has ended.
            let ended = self.nothing_stands_on(store, realm, number);
            let held = store.may_hold_namespace(realm, number);
            let mut waiting = lock();
            if held && !seals {
                waiting.of.insert((realm, number));
            }
            if ended {
                waiting.ended.insert((realm, number));
            }
            waiting.tell();
        }
    }

    /// How many databases a realm drops in a day.
    pub(super) fn most_drops_a_day(&self) -> usize {
        self.drops.most_a_day.get().copied().unwrap_or(MOST_DROPS_A_DAY)
    }

    /// Whether `realm` may drop one more database now: asked before a drop is
    /// put on the record or filed for a second principal, and again as it
    /// begins ([`Databases::begin_drop`]).
    pub fn may_drop(&self, realm: Realm, now_ms: u64) -> Result<(), NotMade> {
        self.listed.load().may_drop(realm, self.most_drops_a_day(), now_ms)
    }

    /// The rows of `(realm, number)`, dropped, wait for a purge of `store`,
    /// which does not seal; it is asked now where the last is long enough
    /// ago.
    pub fn await_purge(&self, store: &Store, realm: Realm, number: Namespace, now_ms: u64) {
        if store.at_rest().is_some() || !store.may_hold_namespace(realm, number) {
            return;
        }
        {
            let mut waiting = self.drops.waiting.lock().unwrap_or_else(|e| e.into_inner());
            waiting.of.insert((realm, number));
            waiting.tell();
        }
        // Of the others nothing is asked here: a drop holds the list's locks.
        self.ask_where_due(store, now_ms);
    }

    /// End what still stands on the dropped ones, and ask for the purge they
    /// wait for, where any wait and the last was asked an interval ago: called
    /// by the server's maintenance, which finds here what landed after a drop.
    pub fn purge_if_due(&self, store: &Store, now_ms: u64) -> bool {
        self.forget_the_purged(store);
        self.look_at_unfinished(store);
        self.ask_where_due(store, now_ms)
    }

    /// Those a purge was asked for wait no more once none is owed.
    fn forget_the_purged(&self, store: &Store) {
        let mut waiting = self.drops.waiting.lock().unwrap_or_else(|e| e.into_inner());
        // Looked at under the lock a purge is asked for with, so one asked
        // now is owed or not among them yet.
        if !waiting.asked.is_empty() && !store.owes_purge_of_dropped_rows() {
            waiting.asked.clear();
            waiting.tell();
        }
    }

    /// What a line on a purge that failed ends with: whose rows stay in the
    /// files for it, by number as the log says every database, never by name.
    /// Empty where no dropped database waits.
    pub(crate) fn who_waits_for_it(&self) -> String {
        let waiting = self.drops.waiting.lock().unwrap_or_else(|e| e.into_inner());
        let all: BTreeSet<(Realm, Namespace)> = waiting.of.union(&waiting.asked).copied().collect();
        if all.is_empty() {
            return String::new();
        }
        let say = |(realm, number): &(Realm, Namespace)| format!("database {} of realm {}", number.0, realm.0);
        let named: Vec<String> = all.iter().take(NAMED_IN_A_LINE).map(say).collect();
        let more = all.len().saturating_sub(named.len());
        let more = if more > 0 { format!(" and {more} more") } else { String::new() };
        format!(
            ". Until it is done the rows of {} dropped database(s) can be read in the files: {}{more}",
            all.len(),
            named.join(", ")
        )
    }

    /// Ask for the purge that is waited for, where one is due.
    fn ask_where_due(&self, store: &Store, now_ms: u64) -> bool {
        let every = self.drops.every_ms.get().copied().unwrap_or(PURGE_MINUTES * 60_000);
        let mut waiting = self.drops.waiting.lock().unwrap_or_else(|e| e.into_inner());
        // A clock set back is not waited for.
        let too_soon = |at: u64| at <= now_ms && now_ms - at < every;
        if waiting.of.is_empty() || waiting.asked_ms.is_some_and(too_soon) {
            return false;
        }
        store.purge_dropped_rows();
        waiting.asked_ms = Some(now_ms);
        let asked = std::mem::take(&mut waiting.of);
        waiting.asked.extend(asked);
        waiting.tell();
        true
    }
}

/// The graphs a file in `dir` names, whatever kind it is: `KIND-REALM
/// NAMESPACE…`, the two numbers eight hexadecimal digits each. Read once at a
/// start, for all the dropped ones together.
pub(crate) fn graphs_with_files(dir: &std::path::Path) -> BTreeSet<(Realm, Namespace)> {
    let Ok(files) = std::fs::read_dir(dir) else {
        return BTreeSet::new();
    };
    let number = |s: Option<&str>| s.and_then(|s| u32::from_str_radix(s, 16).ok());
    files
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let (_, rest) = name.to_str()?.split_once('-')?;
            Some((Realm(number(rest.get(..8))?), Namespace(number(rest.get(8..16))?)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A database dropped while its graph is made ready, after the door was
    /// asked for it and before it is handed over, is not stood on.
    #[test]
    fn a_database_that_goes_as_it_is_opened_is_not_stood_on() {
        use crate::databases::{Door, NewDatabase};
        use engram_bolt::server::DatabaseDoor as _;
        use engram_store::{NamespaceRegistry, NamespaceRole};
        use std::sync::Arc;

        let store = Store::new();
        let mut registry = NamespaceRegistry::new();
        registry.declare(engram_authz::AUTHZ_NS, NamespaceRole::System).expect("declare");
        let cap = registry.mint_system_write().expect("the one capability");
        let list = Arc::new(Databases::default());
        let make = |name: &str, n: u8| {
            let new = NewDatabase {
                realm: Realm(7),
                home: Namespace(1),
                name,
                now_ms: 1_000,
            };
            let made = list.make(&store, &registry, &cap, new, &mut |b| {
                b.fill(n);
                Ok(())
            });
            made.unwrap_or_else(|e| panic!("{name}: {e:?}")).number
        };
        let (harbor, quarry) = (make("harbor", 3), make("quarry", 5));
        let (of, going) = (store.clone(), Arc::clone(&list));
        let door = Door {
            list: Arc::clone(&list),
            // The seam: it goes just as its graph is ready.
            opens: Arc::new(move |realm: Realm, number: Namespace, _: bool| {
                let graph = Arc::new(engram_graph::Graph::new(of.clone(), realm, number));
                if number == harbor {
                    going.begin_drop(&of, &registry, &cap, realm, number, 2_000).expect("its drop begins");
                }
                Ok(graph)
            }),
        };
        assert!(door.open(Realm(7), quarry).is_ok(), "the control: one that stands is opened");
        assert!(door.stands(Realm(7), harbor), "the control: it stands as it is asked for");
        assert!(door.open(Realm(7), harbor).is_err(), "a database that went as it was opened is stood on");
    }

    /// Every kind of file a graph has beside the segments is found by the one
    /// reading, and nothing else is taken for one.
    #[test]
    fn a_graphs_files_are_found_whatever_they_hold() {
        let dir = std::env::temp_dir().join(format!("engram-graphs-with-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        for name in [
            "idx-0000000780000001-3.idx",
            "derived-0000000780000002-1.der",
            "vec-0000000780000003-00ff.vec",
            "kept-0000000780000004-kept-1.vec",
            "seg-1.seg",
            "engram.wal",
            "idx-zz",
        ] {
            std::fs::write(dir.join(name), b"").expect("write");
        }
        let found = graphs_with_files(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        let of = |n: u32| (Realm(7), Namespace(0x8000_0000 + n));
        assert_eq!(found, BTreeSet::from([of(1), of(2), of(3), of(4)]));
    }
}
