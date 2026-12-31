//! The entity locks a statement waits its turn with, once it has lost a race
//! for what it writes and is run again.
//!
//! They only order the losers: a commit is validated whether it holds them or
//! not. So they may be given back at any time, and are before the statement
//! asks an embedding provider, which may take as long as it likes: nobody
//! waits for the provider but the statement that asked it.

use std::sync::{Arc, Mutex, MutexGuard};

use engram_store::LockGuard;

/// The locks held, none until the first is taken.
#[derive(Default)]
pub(crate) struct HeldLocks(Option<Arc<Mutex<Vec<LockGuard>>>>);

fn lock(held: &Mutex<Vec<LockGuard>>) -> MutexGuard<'_, Vec<LockGuard>> {
    held.lock().unwrap_or_else(|e| e.into_inner())
}

/// Give back every lock in `held`.
fn give_back(held: &Mutex<Vec<LockGuard>>) {
    // Taken out first: a lock given back wakes who waits for it.
    let all = std::mem::take(&mut *lock(held));
    drop(all);
}

impl HeldLocks {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.as_ref().is_none_or(|held| lock(held).is_empty())
    }

    pub(crate) fn clear(&mut self) {
        if let Some(held) = &self.0 {
            give_back(held);
        }
    }

    pub(crate) fn push(&mut self, guard: LockGuard) {
        lock(self.0.get_or_insert_default()).push(guard);
    }

    /// Run `f`, which gives every lock back before it calls an embedding
    /// provider.
    pub(crate) fn over<R>(&self, f: impl FnOnce() -> R) -> R {
        match &self.0 {
            None => f(),
            Some(held) => {
                let held = Arc::clone(held);
                engram_graph::embed::with_release_before_embedding(Arc::new(move || give_back(&held)), f)
            }
        }
    }
}

/// They go with the statement, whoever still holds what [`HeldLocks::over`]
/// gave its run.
impl Drop for HeldLocks {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use engram_graph::embed::{EmbedError, Embedded, Embedder};
    use engram_graph::{Graph, run_stmt};

    use super::*;

    /// Says whether the lock was free while it was asked.
    struct Looks {
        locks: Arc<Mutex<Vec<LockGuard>>>,
        free: Arc<Mutex<Vec<bool>>>,
    }

    impl Embedder for Looks {
        fn embed(&self, texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
            self.free.lock().expect("the list").push(lock(&self.locks).is_empty());
            Ok(Embedded { space: "s@1".into(), vectors: vec![vec![1.0]; texts.len()] })
        }
    }

    #[test]
    fn the_locks_of_a_statement_run_again_are_given_back_before_a_provider_is_asked() {
        let g = Graph::new(engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1));
        let mut held = HeldLocks::default();
        assert!(held.is_empty());
        held.push(g.lock_conflict_key(b"a key".to_vec()));
        assert!(!held.is_empty());
        let free = Arc::new(Mutex::new(Vec::new()));
        let locks = Arc::clone(held.0.as_ref().expect("made by the first lock"));
        g.set_embedder("p", Some(Arc::new(Looks { locks, free: Arc::clone(&free) })));

        // A statement that asks no provider keeps them to its end.
        let run = |src: &str| {
            let stmt = engram_cypher::parse_any(src).expect("it parses");
            run_stmt(&g, &stmt, BTreeMap::new()).expect("it runs");
        };
        held.over(|| run("RETURN 1"));
        assert!(!held.is_empty(), "a statement that asks no provider lost its place");

        held.over(|| run("RETURN ai.text.embed('a', 'p')"));
        assert_eq!(*free.lock().expect("the list"), [true], "a provider was asked with an entity lock held");
        assert!(held.is_empty());
        // Free for another: this would wait for ever.
        drop(g.lock_conflict_key(b"a key".to_vec()));
    }

    #[test]
    fn the_locks_go_with_their_statement_whoever_still_knows_of_them() {
        let g = Graph::new(engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1));
        let mut held = HeldLocks::default();
        held.push(g.lock_conflict_key(b"a key".to_vec()));
        let known = Arc::clone(held.0.as_ref().expect("made by the first lock"));
        drop(held);
        assert!(lock(&known).is_empty(), "a statement that ended kept its locks");
    }

    /// Workers that ask at the same moment: one gives the locks back, and
    /// none waits for another or finds one held once it has gone on.
    #[test]
    fn workers_that_ask_at_once_give_the_locks_back_between_them() {
        let g = Graph::new(engram_store::Store::new(), engram_key::Realm(1), engram_key::Namespace(1));
        let mut held = HeldLocks::default();
        for key in [b"a".to_vec(), b"b".to_vec()] {
            held.push(g.lock_conflict_key(key));
        }
        let known = held.0.as_ref().expect("made by the first lock");
        let at_once = std::sync::Barrier::new(4);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    at_once.wait();
                    give_back(known);
                    assert!(lock(known).is_empty(), "a worker went on with a lock held");
                });
            }
        });
        assert!(held.is_empty());
        for key in [b"a".to_vec(), b"b".to_vec()] {
            drop(g.lock_conflict_key(key));
        }
    }
}
