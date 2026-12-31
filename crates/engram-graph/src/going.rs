//! The mark of a graph that goes.
//!
//! A graph's keys are destroyed, or it is dropped, while statements run on it, transactions
//! stand open on it and results of it wait to be read. The mark is set before the first key
//! goes, and is asked by whoever would keep, publish or send something of the graph: a cache
//! before it files, a commit once it is fenced, a session before it begins and before it
//! sends a row. So a statement that hears its stop late leaves nothing behind it.
//!
//! There is one mark for each graph of a store, and every handle on the graph has it: the one
//! the server keeps, one it let go of that a session still holds, a view of its past.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::at_rest::NameHasher;

/// What goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    /// Every graph of a realm.
    Realm(Realm),
    /// One graph.
    Graph(Realm, Namespace),
}

impl What {
    /// Whether the graph at `at` goes with it.
    #[must_use]
    pub fn holds(self, at: (Realm, Namespace)) -> bool {
        match self {
            What::Realm(realm) => realm == at.0,
            What::Graph(realm, namespace) => (realm, namespace) == at,
        }
    }
}

/// One graph's mark.
#[derive(Debug)]
pub struct Mark {
    /// The store the graph is in ([`Store::instance`]).
    store: u64,
    at: (Realm, Namespace),
    goes: AtomicBool,
}

impl Mark {
    /// Whether the graph goes, or is gone.
    #[must_use]
    pub fn goes(&self) -> bool {
        self.goes.load(Ordering::Acquire)
    }

    /// The graph it is the mark of.
    #[must_use]
    pub fn coordinate(&self) -> (Realm, Namespace) {
        self.at
    }

    /// The mark of another graph of the same store.
    #[must_use]
    pub fn beside(&self, at: (Realm, Namespace)) -> Arc<Mark> {
        of(self.store, at)
    }
}

/// The marks of the process's graphs.
struct Marks {
    /// By store and graph, while a handle on the graph stands.
    standing: BTreeMap<(u64, (Realm, Namespace)), Weak<Mark>>,
    /// What went, for a handle made afterwards, and how many drops of it stand: an entry of a
    /// few words for each graph or realm dropped, kept for the life of the process.
    going: BTreeMap<(u64, What), u32>,
}

static MARKS: Mutex<Marks> = Mutex::new(Marks { standing: BTreeMap::new(), going: BTreeMap::new() });

fn marks() -> MutexGuard<'static, Marks> {
    MARKS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The mark of the graph at `at` in the store `store`: asked once for each handle on it.
pub(crate) fn of(store: u64, at: (Realm, Namespace)) -> Arc<Mark> {
    let mut marks = marks();
    if let Some(mark) = marks.standing.get(&(store, at)).and_then(Weak::upgrade) {
        return mark;
    }
    marks.standing.retain(|_, mark| mark.strong_count() > 0);
    let goes =
        marks.going.contains_key(&(store, What::Realm(at.0))) || marks.going.contains_key(&(store, What::Graph(at.0, at.1)));
    let mark = Arc::new(Mark { store, at, goes: AtomicBool::new(goes) });
    marks.standing.insert((store, at), Arc::downgrade(&mark));
    mark
}

/// What [`begins`] marked.
#[derive(Debug)]
#[must_use = "where nothing was destroyed after all, the mark is taken back"]
pub struct Going {
    store: u64,
    what: What,
}

/// Mark `what` in `store`: every handle on a graph of it, and every one made from now on.
/// Called once the drop is on the record, and before the first of its keys goes.
pub fn begins(store: &Store, what: What) -> Going {
    let store = store.instance();
    let mut marks = marks();
    let drops = marks.going.entry((store, what)).or_insert(0);
    *drops = drops.saturating_add(1);
    for ((of, at), mark) in &marks.standing {
        if *of == store && what.holds(*at) {
            if let Some(mark) = mark.upgrade() {
                mark.goes.store(true, Ordering::Release);
            }
        }
    }
    Going { store, what }
}

/// Whether `what` itself is marked in `store`.
#[must_use]
pub fn is_marked(store: &Store, what: What) -> bool {
    marks().going.contains_key(&(store.instance(), what))
}

impl Going {
    /// This drop destroyed nothing, and the graphs are served as before. What another drop has
    /// marked stays marked, the same graph's too: one that began while this one ran may be
    /// destroying its keys now.
    pub fn is_called_off(self) {
        let mut marks = marks();
        if let Some(drops) = marks.going.get_mut(&(self.store, self.what)) {
            *drops = drops.saturating_sub(1);
            if *drops > 0 {
                return;
            }
        }
        marks.going.remove(&(self.store, self.what));
        for ((of, at), mark) in &marks.standing {
            let still = marks.going.keys().any(|(store, what)| store == of && what.holds(*at));
            if *of == self.store && self.what.holds(*at) && !still {
                if let Some(mark) = mark.upgrade() {
                    mark.goes.store(false, Ordering::Release);
                }
            }
        }
    }
}

/// A key a graph names things under, once it was asked for: `Some(None)` where names go
/// unkeyed. Let go of with the graph's keys.
#[derive(Default)]
pub(crate) struct KeyHandle(arc_swap::ArcSwapOption<Option<NameHasher>>);

impl KeyHandle {
    pub(crate) fn get(&self) -> Option<Option<NameHasher>> {
        self.0.load().as_deref().cloned()
    }

    /// Keep `key` for the graph `mark` is of, and hand it back. Asked after it is there, so a
    /// drop either finds it or is seen here.
    pub(crate) fn keep(&self, key: Option<NameHasher>, mark: &Mark) -> Option<NameHasher> {
        self.0.store(Some(Arc::new(key.clone())));
        if mark.goes() {
            self.let_go();
        }
        key
    }

    pub(crate) fn let_go(&self) {
        self.0.store(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: (Realm, Namespace) = (Realm(1), Namespace(1));
    const TWO: (Realm, Namespace) = (Realm(1), Namespace(2));

    #[test]
    fn a_mark_is_one_for_all_handles_and_for_those_made_later() {
        let (store, other) = (Store::new(), Store::new());
        let (one, again, two) = (of(store.instance(), ONE), of(store.instance(), ONE), of(store.instance(), TWO));
        let elsewhere = of(other.instance(), ONE);
        let _ = begins(&store, What::Graph(ONE.0, ONE.1));
        assert_eq!((one.goes(), again.goes()), (true, true), "a handle on the graph was not told");
        assert_eq!((two.goes(), elsewhere.goes()), (false, false), "another graph was marked");
        drop((one, again));
        assert!(of(store.instance(), ONE).goes(), "a handle made after the drop was not told");
    }

    #[test]
    fn a_realm_takes_every_graph_and_a_call_off_takes_back_its_own_mark_alone() {
        let store = Store::new();
        let (one, two) = (of(store.instance(), ONE), of(store.instance(), TWO));
        let _ = begins(&store, What::Graph(ONE.0, ONE.1));
        let realm = begins(&store, What::Realm(ONE.0));
        assert_eq!((one.goes(), two.goes()), (true, true));
        realm.is_called_off();
        assert_eq!((one.goes(), two.goes()), (true, false), "the drop before it was called off with it");
        begins(&store, What::Graph(ONE.0, ONE.1)).is_called_off();
        assert!(one.goes(), "a drop asked again called the first one off");
    }

    #[test]
    fn two_drops_of_one_graph_at_once_and_the_first_is_called_off() {
        let store = Store::new();
        let one = of(store.instance(), ONE);
        let what = What::Graph(ONE.0, ONE.1);
        let (first, second) = (begins(&store, what), begins(&store, what));
        first.is_called_off();
        assert!(one.goes(), "a drop that destroyed nothing took back the mark of the one beside it");
        assert!(of(store.instance(), ONE).goes());
        second.is_called_off();
        assert!(!one.goes(), "a graph no drop destroyed stays marked");
    }
}
