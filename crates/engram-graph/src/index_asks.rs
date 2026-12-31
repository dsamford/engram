//! Undeclared range indexes built off the statements that seek them (ledger
//! L-2709).
//!
//! A seek of a property no index declares builds one, over its label's
//! members or every node, and keeps it. The first statement to ask built it
//! on its own thread, under its own stop: one whose client gave up after
//! half a minute threw away all it had read, and the next began again, so an
//! index that takes longer than a client waits was never had.
//!
//! With a thread to build it ([`Graph::set_index_build_on_thread`]) the
//! statement asks for it and waits, hearing its own stop; the build hears the
//! server's alone, and goes on without its asker. A statement that asks
//! meanwhile waits for the same build. Its room is reserved as a statement's
//! build's is, under the ceiling and its graph's share, on the building
//! thread and given back there: no statement's meter is told it holds it, and
//! none is stopped for it. Declined for room, the askers scan, as they did.
//!
//! A SMALL BUILD STAYS WITH ITS ASKER, one that reads no more records than
//! [`UNDECLARED_BUILD_STAYS_UP_TO`]: on its thread and under its stop, as it
//! was. The build thread has one build at a time of a graph's, so a statement
//! over a label of two thousand nodes waited out one over a million that had
//! begun before it, and gave up on an index it can have in milliseconds; and
//! the first to seek a small one paid the thread's poll besides. Two that want
//! one share its build by the slot's guard, whoever runs it, and one a start
//! had asked for already is found built when the thread comes to it. One
//! stopped part way is handed to the thread, and the next statement has it.
//!
//! OFF BY DEFAULT: a graph with no such thread, a server's without
//! `--index-build-thread` or an embedding's, builds on the statement's
//! thread and under its stop, and so does a transaction's view of its snapshot, whose
//! indexes are its own and end with it.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use engram_observe::counted;

use crate::{Graph, RangeLook, build_budget, counters, range_key};

/// How long an asker waits between looks at its own stop: nothing wakes it
/// for one while the build it waits for has not begun.
const ASKER_LOOKS: Duration = Duration::from_millis(50);

/// The most records a build of an undeclared index reads that the statement
/// seeking it runs itself: its label's members, or every node of the graph.
/// A stated bound: about a second at 20 microseconds a record, some six where
/// each is read alone from a cold disk at 120, and well inside what a client
/// waits either way.
pub(crate) const UNDECLARED_BUILD_STAYS_UP_TO: u64 = 50_000;

/// The indexes asked of the build thread, by their cache keys: each from its
/// first ask until its build has ended.
pub(crate) struct IndexAsks {
    asked: Mutex<BTreeMap<u64, Arc<IndexAsk>>>,
    order: AtomicU64,
    /// [`UNDECLARED_BUILD_STAYS_UP_TO`], but in a test.
    stays_up_to: AtomicU64,
}

impl Default for IndexAsks {
    fn default() -> Self {
        IndexAsks {
            asked: Mutex::default(),
            order: AtomicU64::new(0),
            stays_up_to: AtomicU64::new(UNDECLARED_BUILD_STAYS_UP_TO),
        }
    }
}

impl IndexAsks {
    /// The most records a build reads that stays with its statement.
    pub(crate) fn stays_up_to(&self) -> u64 {
        self.stays_up_to.load(Relaxed)
    }
}

#[cfg(test)]
impl IndexAsks {
    pub(crate) fn is_empty(&self) -> bool {
        self.asked.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    pub(crate) fn set_stays_up_to(&self, records: u64) {
        self.stays_up_to.store(records, Relaxed);
    }
}

/// One index asked for.
struct IndexAsk {
    prop: String,
    label: Option<String>,
    /// Its place among the asks.
    order: u64,
    /// The statements waiting for it now.
    waiting: AtomicUsize,
    ended: Mutex<bool>,
    woken: Condvar,
}

impl IndexAsk {
    /// Wait until its build has ended, however it did: `false` where this
    /// thread's statement was stopped first.
    fn wait(&self) -> bool {
        self.waiting.fetch_add(1, Relaxed);
        let mut ended = self.ended.lock().unwrap_or_else(|e| e.into_inner());
        while !*ended && !crate::cancel::cancel_requested() {
            ended = self.woken.wait_timeout(ended, ASKER_LOOKS).unwrap_or_else(|e| e.into_inner()).0;
        }
        self.waiting.fetch_sub(1, Relaxed);
        *ended
    }
}

/// An ask whose build runs: ended as it drops, a build that unwinds too.
struct Building<'g> {
    graph: &'g Graph,
    key: u64,
    ask: Arc<IndexAsk>,
}

impl Drop for Building<'_> {
    fn drop(&mut self) {
        FOR_A_STATEMENT.with(|b| b.set(false));
        self.graph.index_asks.asked.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.key);
        *self.ask.ended.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.ask.woken.notify_all();
    }
}

std::thread_local! {
    static FOR_A_STATEMENT: Cell<bool> = const { Cell::new(false) };
}

/// Whether this thread builds an index asked of the build thread now: what a
/// statement seeks is sought though no statement runs here.
pub(crate) fn building_for_a_statement() -> bool {
    FOR_A_STATEMENT.with(Cell::get)
}

/// A build of an undeclared index begun: thrown away unless it says it
/// finished, or was handed to the build thread.
pub(crate) struct UndeclaredBuild(bool);

impl UndeclaredBuild {
    pub(crate) fn begun() -> UndeclaredBuild {
        counters::UNDECLARED_INDEX_BUILDS_BEGUN.fetch_add(1, Relaxed);
        UndeclaredBuild(false)
    }

    pub(crate) fn finished(mut self) {
        self.0 = true;
        counters::UNDECLARED_INDEX_BUILDS_FINISHED.fetch_add(1, Relaxed);
    }

    fn handed_over(mut self) {
        self.0 = true;
        counted!("graph.a small undeclared range index build was handed to the build thread as its statement stopped");
        counters::UNDECLARED_INDEX_BUILDS_HANDED_OVER.fetch_add(1, Relaxed);
    }
}

impl Drop for UndeclaredBuild {
    fn drop(&mut self) {
        if !self.0 {
            counted!("graph.an undeclared range index build was thrown away");
            counters::UNDECLARED_INDEX_BUILDS_THROWN_AWAY.fetch_add(1, Relaxed);
        }
    }
}

impl Graph {
    /// Whether a thread builds the undeclared range indexes this graph's
    /// statements seek ([`Graph::build_asked_range_indexes`]). Off by
    /// default: marked without one, a statement would wait for a thread that
    /// never comes.
    pub fn set_index_build_on_thread(&self, on: bool) {
        self.index_build_on_thread.set(on);
    }

    /// Whether the range index of cache key `key`, about to be built, is
    /// asked of the build thread instead: an undeclared one, sought by a
    /// statement that can be stopped, of a graph with that thread.
    pub(crate) fn asks_for_its_build(&self, key: u64) -> bool {
        self.index_build_on_thread.get()
            && crate::cancel::current().is_some()
            && !building_for_a_statement()
            && self.view_ts().is_none()
            && self.incremental_caches.get()
            && self.declared_index_keys().is_some_and(|d| !d.range.contains(&key))
    }

    /// Whether the undeclared range index of `label`, or of every node with
    /// `None`, is small enough that the statement seeking it builds it
    /// ([`UNDECLARED_BUILD_STAYS_UP_TO`]), by counts at hand.
    pub(crate) fn its_build_stays(&self, label: Option<&str>) -> bool {
        let records = match label {
            Some(l) => Some(self.count_label_nodes(l)),
            None => self.partition_rows_kept(),
        };
        let most = self.index_asks.stays_up_to.load(Relaxed);
        records.is_some_and(|n| n <= most)
    }

    /// A build that stayed with its statement ended with it, not for memory:
    /// what it read is given up, and the index asked of the build thread for
    /// the next statement.
    pub(crate) fn hand_over_its_build(&self, build: Option<UndeclaredBuild>, key: u64, prop: &str, label: Option<&str>) {
        if let Some(build) = build {
            self.join_index_ask(key, prop, label);
            build.handed_over();
        }
    }

    fn join_index_ask(&self, key: u64, prop: &str, label: Option<&str>) -> Arc<IndexAsk> {
        let mut asked = self.index_asks.asked.lock().unwrap_or_else(|e| e.into_inner());
        let ask = asked.entry(key).or_insert_with(|| {
            counted!("graph.an undeclared range index was asked of the build thread");
            Arc::new(IndexAsk {
                prop: prop.to_string(),
                label: label.map(str::to_string),
                order: self.index_asks.order.fetch_add(1, Relaxed),
                waiting: AtomicUsize::new(0),
                ended: Mutex::new(false),
                woken: Condvar::new(),
            })
        });
        Arc::clone(ask)
    }

    /// The range index over `prop` (of `label`), asked of the build thread and
    /// waited for: `Declined`, and its seek a scan, where the build was
    /// declined or stopped, this statement was, or half the server's workers
    /// wait already ([`crate::waits`]): it reads its label then, the index
    /// asked for all the same.
    pub(crate) fn range_index_asked_for(
        &self,
        prop: &str,
        label: Option<&str>,
        token: u32,
        label_token: Option<u32>,
        key: u64,
    ) -> RangeLook {
        // An unscoped look asks for the partition's.
        let label = label.filter(|_| label_token.is_some());
        let ask = self.join_index_ask(key, prop, label);
        // Looked at again once asked: a build that ended between the look
        // before this and the ask has let go of the ask it answered.
        if let Some(snap) = self.range_slot(key).load() {
            if snap.at >= self.prop_epoch(token) {
                return RangeLook::Index(Arc::clone(&snap.value.index));
            }
        }
        // Whether the build ended with no index to be had; one that did not
        // wait says so in a count of its own, nothing having been declined.
        let ended = match crate::waits::place() {
            Some(_place) => ask.wait(),
            None => {
                counted!("graph.a statement read its label past the most that wait for an index");
                counters::UNDECLARED_INDEXES_NOT_WAITED_FOR.fetch_add(1, Relaxed);
                false
            }
        };
        let slot = self.range_slot(key);
        if let Some(snap) = slot.load() {
            if snap.at >= self.prop_epoch(token) {
                return RangeLook::Index(Arc::clone(&snap.value.index));
            }
            if let Some(next) = self.range_index_caught_up(token, label_token, &slot, &snap) {
                return RangeLook::Index(next);
            }
        }
        if ended {
            self.note_seek_scanned(&build_budget::IndexSlot::Range(key), false, &|| self.range_key_named(key));
        }
        RangeLook::Declined
    }

    /// Ask the build thread for the undeclared range index over `prop`, of
    /// `label` or of every node with `None`, and wait for nothing: a start's
    /// for one the last run's statements sought. Nothing without the thread,
    /// or where the names were never written.
    pub fn ask_for_range_index(&self, label: Option<&str>, prop: &str) {
        let label_token = label.map(|l| self.token_peek("lbl:", &self.labels, l));
        let (Some(token), false) = (self.token_peek("prop:", &self.props, prop), label_token == Some(None)) else {
            return;
        };
        if self.index_build_on_thread.get() {
            self.join_index_ask(range_key(label_token.flatten(), token), prop, label);
        }
    }

    /// Build every range index asked for, one at a time, those a statement
    /// waits for first and in the asks' order, until none is left or `stop`
    /// says so; how many are had. The build thread's turn. The caller's
    /// cancel flag ([`crate::with_cancel`]), the server's stop, ends one part
    /// way.
    pub fn build_asked_range_indexes(&self, stop: &dyn Fn() -> bool) -> usize {
        let (realm, ns) = self.coordinate();
        engram_store::with_key_view(engram_store::MaintenanceView::graph(realm, ns), || {
            // Those no statement waits for are the quicker ones to make.
            let mut had = self.make_wanted_indexes(stop);
            while !stop() {
                let next = {
                    let asked = self.index_asks.asked.lock().unwrap_or_else(|e| e.into_inner());
                    asked
                        .iter()
                        .min_by_key(|(_, a)| (a.waiting.load(Relaxed) == 0, a.order))
                        .map(|(key, a)| (*key, Arc::clone(a)))
                };
                let Some((key, ask)) = next else { break };
                let building = Building { graph: self, key, ask };
                FOR_A_STATEMENT.with(|b| b.set(true));
                let look = self.range_index_look(&building.ask.prop, building.ask.label.as_deref());
                had += usize::from(matches!(look, RangeLook::Index(_)));
                drop(building);
            }
            had
        })
    }

    /// The undeclared range indexes this graph holds that a statement has
    /// sought, each by its label (`None`: over every node) and property: what
    /// a start asks for again.
    pub fn undeclared_range_indexes_sought(&self) -> Vec<(Option<String>, String)> {
        let Some(declared) = self.declared_index_keys() else {
            return Vec::new();
        };
        let cache = self.range_cache.load();
        cache
            .iter()
            .filter(|(key, slot)| !declared.range.contains(key) && slot.hot_stamp() != 0 && slot.peek().is_some())
            .filter_map(|(key, _)| {
                let (label, prop) = ((key >> 32) as u32, (key & 0xFFFF_FFFF) as u32);
                if self.is_encrypted_token(prop) {
                    return None;
                }
                let label = match label {
                    u32::MAX => None,
                    l => Some(self.token_name("lbl:", l).ok()?),
                };
                Some((label, self.token_name("prop:", prop).ok()?))
            })
            .collect()
    }
}
