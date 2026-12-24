//! The let-go list (unit B, the remainder of ledger L-2407): what a cache let
//! go of while a statement still held it.
//!
//! A statement reading a whole-label property column holds the cache's own
//! copy (a `WalkColumn::Shared` view, which its meter does not charge). When
//! the cache lets go of the column meanwhile, for room or because a commit
//! retired it, the memory stays until the statement ends, and nothing
//! counted it: the memory line called it unattributed, and the fall when the
//! statement ended was no step's. Each such let-go is filed here, a weak
//! handle and its bytes, so the memory line names what statements still hold
//! after their let-go ([`let_go_held`]), and the memory reclaim counts what
//! they free as it is freed ([`take_let_go_freed`]): pending until the
//! process's memory shows it, as a step's let-go is.
//!
//! A reclaim step never lets go of a column a statement holds (the reclaim's
//! shed keeps one), so what a step counts as let go of alone is never on
//! this list.

use std::any::Any;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// The most let-go structures filed at once: a safety bound on the list's
/// own memory (a weak handle and its figure, about 64 bytes an entry with
/// the handle's allocation) and on the scan each memory line and each
/// reclaim wake makes of it under its lock. What it bounds is the let-gos
/// statements still hold, not columns or tenants: a filed structure leaves
/// the list once its statements end, at the reclaim's next wake, or here
/// once the list is full, so the list holds about what the statements in
/// flight read through the cache's copies at once, a few per statement.
/// Past it a let-go is not filed, and is counted in [`LET_GO_UNFILED`]
/// (`engram_memory_let_go_unfiled_total`): the only effect is an undercount,
/// its bytes named unattributed on the memory line rather than held by
/// statements, and its fall when they end pushed as no one's, as before the
/// list.
const FILED_MOST: usize = 4_096;

/// What a cache let go of that a statement still held: a weak handle on it,
/// and its bytes.
type Filed = (Weak<dyn Any + Send + Sync>, u64);

static LIST: Mutex<Vec<Filed>> = Mutex::new(Vec::new());

/// Let-go structures not filed, the list full of structures statements
/// still hold (its safety bound, 4,096 of them).
pub static LET_GO_UNFILED: AtomicU64 = AtomicU64::new(0);

/// What filed structures freed that the list let go of when it filled,
/// until [`take_let_go_freed`] takes it.
static FREED_UNTAKEN: AtomicU64 = AtomicU64::new(0);

fn list() -> std::sync::MutexGuard<'static, Vec<Filed>> {
    LIST.lock().unwrap_or_else(|e| e.into_inner())
}

/// File `held`, `bytes` of a structure a cache let go of, if a statement
/// still holds it: one handle besides the caller's own. The caller drops its
/// own handle after; once the statements holding it end, it is freed.
/// Whether it was filed.
pub(crate) fn file<T: Any + Send + Sync>(held: &Arc<T>, bytes: u64) -> bool {
    if bytes == 0 || Arc::strong_count(held) <= 1 {
        return false;
    }
    let as_any: Arc<dyn Any + Send + Sync> = Arc::clone(held) as Arc<dyn Any + Send + Sync>;
    let weak = Arc::downgrade(&as_any);
    drop(as_any);
    let mut list = list();
    if list.len() >= FILED_MOST {
        // Full: what statements no longer hold leaves first, its bytes kept
        // for the reclaim to take, so a server whose reclaim never wakes (no
        // memory ceiling) fills the list only with what statements hold.
        let freed = prune(&mut list);
        FREED_UNTAKEN.fetch_add(freed, Ordering::Relaxed);
        if list.len() >= FILED_MOST {
            LET_GO_UNFILED.fetch_add(1, Ordering::Relaxed);
            return false;
        }
    }
    list.push((weak, bytes));
    true
}

/// Take off `list` the structures no statement holds any longer: their
/// bytes.
fn prune(list: &mut Vec<Filed>) -> u64 {
    let mut freed = 0u64;
    list.retain(|(w, bytes)| {
        if w.strong_count() == 0 {
            freed = freed.saturating_add(*bytes);
            false
        } else {
            true
        }
    });
    freed
}

/// The structures filed that statements still hold: how many, and their
/// bytes, for the memory line.
#[must_use]
pub fn let_go_held() -> (usize, u64) {
    list()
        .iter()
        .filter(|(w, _)| w.strong_count() > 0)
        .fold((0usize, 0u64), |(n, b), (_, bytes)| (n + 1, b.saturating_add(*bytes)))
}

/// What the structures filed freed since this was last asked: those no
/// statement holds any longer, taken off the list, with their bytes.
#[must_use]
pub fn take_let_go_freed() -> u64 {
    let freed = prune(&mut list());
    freed.saturating_add(FREED_UNTAKEN.swap(0, Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The list is the process's, and other tests file on it too: each test
    /// reads it by what its own structures do, never by its totals.
    #[test]
    fn a_let_go_a_statement_holds_is_named_until_it_ends_and_then_freed() {
        let column = Arc::new(vec![7u64; 1024]);
        let statement = Arc::clone(&column);
        assert!(file(&column, 8_192), "held by a statement: filed");
        drop(column);
        let named = list().iter().any(|(w, b)| *b == 8_192 && w.strong_count() == 1);
        assert!(named, "named while the statement holds it");
        drop(statement);
        let freed = take_let_go_freed();
        assert!(freed >= 8_192, "its bytes are freed once the statement ends: {freed}");
        let still = list().iter().any(|(w, b)| *b == 8_192 && w.strong_count() == 0);
        assert!(!still, "and it is off the list");
    }

    #[test]
    fn a_let_go_nothing_else_holds_is_not_filed() {
        let column = Arc::new(vec![1u64; 16]);
        assert!(!file(&column, 128), "the cache's own handle alone: nothing to name");
        let statement = Arc::clone(&column);
        assert!(!file(&column, 0), "nor a let-go of no bytes");
        drop(statement);
    }
}
