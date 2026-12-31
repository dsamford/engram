//! The rows first seen with their key, and the rows of two sides that share one,
//! found by sorting keys of one or two ids where there are many of them. A tree
//! keyed by a list of ids makes a list a row and walks to a far place in memory a
//! row; the keys sorted side by side are read from one end to the other.
//!
//! THE ANSWER IS THE TREE'S, row for row and in its order: of the rows with one key
//! the first, as the rows stand; and of a join, for each row of the larger side as
//! it stands, the rows of the smaller with its key as they stand.
//!
//! WHERE SORTING WOULD LOSE is told by counts. Few rows: a small tree lies in the
//! processor's cache whole, and these decline ([`KEYS_IN_A_TREE`]). Many rows of few
//! keys: the first keys are held in such a tree, and only a row whose key is not one
//! of them is sorted. A join whose smaller side is small has the larger asked as it
//! stands, unsorted ([`BUILT_IN_CACHE`]).
//!
//! WHAT IS HELD is on the statement's meter as a memo is: where it would take too
//! much of its share, nothing is refused and the tree is taken.

use std::collections::BTreeSet;

use engram_observe::counted;

use crate::stmt_memory::Charge;
use crate::{RunError, cancel};

/// The keys a tree holds before the rest are sorted: at 16 bytes a key some 24 KiB
/// with its nodes, which a first-level cache of 32 KiB holds.
const KEYS_IN_A_TREE: usize = 1_024;

/// The rows of a join's smaller side up to which each row of the larger searches
/// them as it stands: at 24 bytes a row 384 KiB, within a second-level cache of 512.
const BUILT_IN_CACHE: usize = 16_384;

/// The rows between two looks at the statement's stop.
const LOOKS_EVERY: usize = 4_096;

/// Where each road begins; a test's are small.
#[derive(Clone, Copy, Debug)]
struct Limits {
    tree: usize,
    cache: usize,
}

const LIMITS: Limits = Limits { tree: KEYS_IN_A_TREE, cache: BUILT_IN_CACHE };

/// The rows first seen, in the order the rows stood, charged until dropped.
#[derive(Debug)]
pub(crate) struct FirstSeen {
    /// The rows.
    pub(crate) rows: Vec<usize>,
    _held: Charge,
}

/// What is held for the sort, told as it grows.
#[derive(Debug)]
struct Room {
    held: Charge,
}

impl Room {
    fn new() -> Room {
        Room { held: Charge::new() }
    }

    /// Room for one more in `v`, grown by half where it is full: whether there is.
    fn one_more<T>(&mut self, v: &mut Vec<T>) -> bool {
        if v.len() < v.capacity() {
            return true;
        }
        let more = (v.len() / 2).max(LOOKS_EVERY);
        if !self.held.hold_for_a_memo((more * std::mem::size_of::<T>()) as u64) {
            return false;
        }
        v.reserve_exact(more);
        true
    }

    /// An empty list with room for `n`, or none.
    fn list<T>(&mut self, n: usize) -> Option<Vec<T>> {
        self.held.hold_for_a_memo((n * std::mem::size_of::<T>()) as u64).then(|| Vec::with_capacity(n))
    }

    /// `v` let go of.
    fn drop_list<T>(&mut self, v: Vec<T>) {
        self.held.lower_by((v.capacity() * std::mem::size_of::<T>()) as u64);
    }
}

/// Of `rows`, the first with each key; `None`, for the caller's tree, where they are
/// few or their keys would take too much of the statement's memory.
///
/// # Errors
///
/// A stop of the statement.
pub(crate) fn first_seen<K: Copy + Ord>(
    rows: &[usize],
    key: impl Fn(usize) -> K,
) -> Result<Option<FirstSeen>, RunError> {
    first_seen_within(rows, key, LIMITS)
}

fn first_seen_within<K: Copy + Ord>(
    rows: &[usize],
    key: impl Fn(usize) -> K,
    limits: Limits,
) -> Result<Option<FirstSeen>, RunError> {
    if rows.len() <= limits.tree {
        return Ok(None);
    }
    let mut room = Room::new();
    let mut first: BTreeSet<K> = BTreeSet::new();
    let mut out: Vec<usize> = Vec::new();
    // The rows whose key is none of the first, each with its place in `rows`.
    let mut rest: Vec<(K, usize)> = Vec::new();
    for (place, &row) in rows.iter().enumerate() {
        if place % LOOKS_EVERY == 0 {
            cancel::check()?;
        }
        let k = key(row);
        if first.len() < limits.tree {
            if first.insert(k) {
                if !room.one_more(&mut out) {
                    return Ok(None);
                }
                out.push(row);
            }
        } else if !first.contains(&k) {
            if !room.one_more(&mut rest) {
                counted!("interp.distinct rows not sorted: their keys would take too much of the statement's memory");
                return Ok(None);
            }
            rest.push((k, place));
        }
    }
    if !rest.is_empty() {
        counted!("interp.distinct rows found by sorting", rest.len() as u64);
        rest.sort_unstable();
        cancel::check()?;
        rest.dedup_by_key(|e| e.0);
        // Back into the order they stood in: one bit a place.
        let Some(mut firsts) = room.list::<u64>(rows.len().div_ceil(64)) else { return Ok(None) };
        firsts.resize(rows.len().div_ceil(64), 0);
        for (_, place) in &rest {
            firsts[place / 64] |= 1 << (place % 64);
        }
        room.drop_list(rest);
        for (word, bits) in firsts.iter().enumerate() {
            let mut bits = *bits;
            while bits != 0 {
                if !room.one_more(&mut out) {
                    return Ok(None);
                }
                out.push(rows[word * 64 + bits.trailing_zeros() as usize]);
                bits &= bits - 1;
            }
        }
        room.drop_list(firsts);
    }
    Ok(Some(FirstSeen { rows: out, _held: room.held }))
}

/// [`first_seen`] of one id a row, `ids[row]`: by one bit an id where they lie close
/// enough together that the bits take no more than eight bytes a row.
///
/// # Errors
///
/// A stop of the statement.
pub(crate) fn first_seen_ids(rows: &[usize], ids: &[u64]) -> Result<Option<FirstSeen>, RunError> {
    first_seen_ids_within(rows, ids, LIMITS)
}

fn first_seen_ids_within(rows: &[usize], ids: &[u64], limits: Limits) -> Result<Option<FirstSeen>, RunError> {
    if rows.len() <= limits.tree {
        return Ok(None);
    }
    let (least, most) = rows.iter().fold((u64::MAX, 0), |(least, most), r| (least.min(ids[*r]), most.max(ids[*r])));
    let words = (most - least) / 64 + 1;
    if words > rows.len() as u64 {
        return first_seen_within(rows, |r| ids[r], limits);
    }
    let mut room = Room::new();
    let Some(mut seen) = room.list::<u64>(words as usize) else { return Ok(None) };
    seen.resize(words as usize, 0);
    let mut out: Vec<usize> = Vec::new();
    for (place, &row) in rows.iter().enumerate() {
        if place % LOOKS_EVERY == 0 {
            cancel::check()?;
        }
        let at = ids[row] - least;
        let (word, bit) = (&mut seen[(at / 64) as usize], 1u64 << (at % 64));
        if *word & bit == 0 {
            *word |= bit;
            if !room.one_more(&mut out) {
                return Ok(None);
            }
            out.push(row);
        }
    }
    counted!("interp.distinct rows found by one bit an id");
    room.drop_list(seen);
    Ok(Some(FirstSeen { rows: out, _held: room.held }))
}

/// Hand `emit` each row of `built`, the smaller side, with each row of `asked` that
/// has its key: for each of `asked` as they stand, those of `built` as they stand.
/// `false`, nothing handed over, for the caller's tree, where both are few or the
/// keys would take too much of the statement's memory.
///
/// # Errors
///
/// `emit`'s, or a stop of the statement.
pub(crate) fn matched<K: Copy + Ord>(
    built: &[usize],
    built_key: impl Fn(usize) -> K,
    asked: &[usize],
    asked_key: impl Fn(usize) -> K,
    emit: &mut dyn FnMut(usize, usize) -> Result<(), RunError>,
) -> Result<bool, RunError> {
    matched_within(built, built_key, asked, asked_key, emit, LIMITS)
}

fn matched_within<K: Copy + Ord>(
    built: &[usize],
    built_key: impl Fn(usize) -> K,
    asked: &[usize],
    asked_key: impl Fn(usize) -> K,
    emit: &mut dyn FnMut(usize, usize) -> Result<(), RunError>,
    limits: Limits,
) -> Result<bool, RunError> {
    if built.len().saturating_add(asked.len()) <= limits.tree {
        return Ok(false);
    }
    let mut room = Room::new();
    let Some(mut keys) = room.list::<(K, usize)>(built.len()) else { return Ok(false) };
    keys.extend(built.iter().enumerate().map(|(place, row)| (built_key(*row), place)));
    keys.sort_unstable();
    cancel::check()?;
    // Where each row asked finds the first of its key; past the end, nowhere.
    let begins: Option<Vec<usize>> = if built.len() <= limits.cache {
        None
    } else {
        let (Some(mut asks), Some(mut begins)) =
            (room.list::<(K, usize)>(asked.len()), room.list::<usize>(asked.len()))
        else {
            return Ok(false);
        };
        asks.extend(asked.iter().enumerate().map(|(place, row)| (asked_key(*row), place)));
        asks.sort_unstable();
        cancel::check()?;
        begins.resize(asked.len(), keys.len());
        let mut at = 0;
        for (k, place) in &asks {
            while at < keys.len() && keys[at].0 < *k {
                at += 1;
            }
            begins[*place] = at;
        }
        room.drop_list(asks);
        Some(begins)
    };
    counted!("interp.join rows matched by sorting", asked.len() as u64);
    for (place, &row) in asked.iter().enumerate() {
        if place % LOOKS_EVERY == 0 {
            cancel::check()?;
        }
        let k = asked_key(row);
        let from = match &begins {
            Some(begins) => begins[place],
            None => keys.partition_point(|e| e.0 < k),
        };
        for (_, at) in keys[from..].iter().take_while(|e| e.0 == k) {
            emit(built[*at], row)?;
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::Ordering::Relaxed;

    use super::*;
    use crate::stmt_memory;

    struct Run(u64);

    impl Run {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) % n
        }

        /// Rows in no order, some left out; and two columns of ids below `ids`,
        /// each `apart` from the next, the last id now and then.
        fn side(&mut self, ids: u64, apart: u64) -> (Vec<usize>, Vec<u64>, Vec<u64>) {
            let n = self.below(80) as usize;
            let mut column = |_: u8| -> Vec<u64> {
                (0..n).map(|_| if self.below(30) == 0 { u64::MAX } else { self.below(ids) * apart }).collect()
            };
            let (a, b) = (column(0), column(1));
            let mut rows: Vec<usize> = (0..n).filter(|_| self.below(5) > 0).collect();
            for i in (1..rows.len()).rev() {
                rows.swap(i, self.below(i as u64 + 1) as usize);
            }
            (rows, a, b)
        }
    }

    fn by_a_tree<K: Ord>(rows: &[usize], key: impl Fn(usize) -> K) -> Vec<usize> {
        let mut seen = BTreeSet::new();
        rows.iter().copied().filter(|r| seen.insert(key(*r))).collect()
    }

    #[test]
    fn the_rows_first_seen_are_the_trees_in_its_order() {
        let mut run = Run(5);
        let mut found = 0;
        for case in 0..3_000 {
            let (ids, apart) = (1 + run.below(40), [1, 1_000][run.below(2) as usize]);
            let (rows, a, b) = run.side(ids, apart);
            let limits = Limits { tree: run.below(6) as usize, cache: 0 };
            let what = format!("case {case}, {limits:?}: {rows:?} of {a:?}, {b:?}");
            if let Some(got) = first_seen_within(&rows, |r| (a[r], b[r]), limits).expect("no stop") {
                assert_eq!(got.rows, by_a_tree(&rows, |r| (a[r], b[r])), "the pairs first seen, {what}");
                found += 1;
            }
            if let Some(got) = first_seen_ids_within(&rows, &a, limits).expect("no stop") {
                assert_eq!(got.rows, by_a_tree(&rows, |r| a[r]), "the ids first seen, {what}");
            }
        }
        assert!(found > 2_000, "the premise: {found} were sorted");
    }

    #[test]
    fn the_rows_matched_are_the_trees_in_its_order() {
        let mut run = Run(9);
        let (mut made, mut pairs) = (0, 0);
        for case in 0..3_000 {
            let ids = 1 + run.below(12);
            let (built, a, b) = run.side(ids, 1);
            let (asked, c, d) = run.side(ids, 1);
            let limits = Limits { tree: run.below(4) as usize, cache: [0, 100][run.below(2) as usize] };
            let mut tree: BTreeMap<(u64, u64), Vec<usize>> = BTreeMap::new();
            built.iter().for_each(|r| tree.entry((a[*r], b[*r])).or_default().push(*r));
            let want: Vec<(usize, usize)> =
                asked.iter().flat_map(|r| tree.get(&(c[*r], d[*r])).into_iter().flatten().map(|x| (*x, *r))).collect();
            let mut got = Vec::new();
            let mut emit = |x: usize, y: usize| {
                got.push((x, y));
                Ok(())
            };
            let whole =
                matched_within(&built, |r| (a[r], b[r]), &asked, |r| (c[r], d[r]), &mut emit, limits).expect("no stop");
            assert_eq!(whole, built.len() + asked.len() > limits.tree);
            if whole {
                assert_eq!(got, want, "the rows matched, case {case}, {limits:?}");
                made += 1;
                pairs += want.len();
            }
        }
        assert!(made > 2_000 && pairs > 10_000, "the premise: {made} were sorted, {pairs} rows matched");
    }

    /// Too much of a statement's memory: nothing is refused and nothing handed over.
    #[test]
    fn keys_that_would_take_too_much_of_a_share_are_left_to_the_tree() {
        let _alone = stmt_memory::alone();
        let was = (
            stmt_memory::STATEMENT_POOL.swap(65_536, Relaxed),
            stmt_memory::STATEMENT_SHARE_FLOOR.swap(65_536, Relaxed),
        );
        let rows: Vec<usize> = (0..50_000).collect();
        let ids: Vec<u64> = (0..50_000).map(|i| i * 1_000).collect();
        let meter = stmt_memory::test_meter(9_317);
        let (first, one, joined, handed) = stmt_memory::with_meter(Some(meter), || {
            let mut handed = 0;
            let mut emit = |_: usize, _: usize| {
                handed += 1;
                Ok(())
            };
            let joined = matched(&rows, |r| ids[r], &rows, |r| ids[r], &mut emit);
            (first_seen(&rows, |r| (ids[r], ids[r])), first_seen_ids(&rows, &ids), joined, handed)
        });
        stmt_memory::STATEMENT_POOL.store(was.0, Relaxed);
        stmt_memory::STATEMENT_SHARE_FLOOR.store(was.1, Relaxed);
        assert!(matches!(first, Ok(None)), "keys past the statement's share were sorted all the same");
        assert!(matches!(one, Ok(None)));
        assert!(matches!(joined, Ok(false)) && handed == 0, "{handed} rows handed over");
    }
}
