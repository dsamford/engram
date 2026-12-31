//! The approximate search of `engram.algo.knn.*`, for a call that asks for one:
//! nearest neighbours found by asking the neighbours of neighbours, as NN-Descent
//! does, without looking at every pair.
//!
//! # What it does
//!
//! Each node starts with some drawn at random. In a round every two nodes that
//! are neighbours of one node, or have it for a neighbour, are compared, where one
//! of the two has not been put before that node yet; and each node is compared
//! with a few more drawn at random. It ends when a round changes less than
//! `deltaThreshold` of what is held, or after `maxIterations` rounds.
//!
//! # What it costs
//!
//! How many rounds that takes is known only at its end. What the NEXT round costs
//! is known before it starts, the pairs held already with it: it is added to what
//! was spent, and past the work ceiling the call is refused there. Nothing of what was found is answered.
//!
//! # The same at any width
//!
//! A round PULLS: a node's new neighbours are worked out from the lists as the
//! round before left them, by one worker, and every draw is a function of the
//! seed, the round and the node. So the same call answers the same.

use std::collections::BTreeMap;
use std::ops::Range;

use engram_cypher::Value;
use engram_observe::counted;

use super::knn::{NAME, STEPS};
use super::pairs::number;
use super::proc::whole;
use super::ranking::{Best, Keep, PAIR_BYTES, Rows, Steps, ranked};
use super::run::AlgoError;
use crate::Graph;
use crate::cancel::{cancel_requested, every};
use crate::hnsw::splitmix;
use crate::scoped_exec::ScopedExec;

/// The keys that ask for an approximate search.
const ASKS: [&str; 2] = ["sampleRate", "deltaThreshold"];

/// What an approximate search is asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct Approximate {
    /// `sampleRate`: of the neighbours a node has met since, how many are put
    /// before its others in a round.
    pub sample_rate: f64,
    /// `deltaThreshold`: the part of all that is held a round must change for
    /// another to follow.
    pub delta_threshold: f64,
    /// `maxIterations`: the most rounds.
    pub max_iterations: u32,
    /// `randomJoins`: how many drawn at random a node is compared with in each.
    pub random_joins: u64,
    /// `randomSeed`: which those are. 0 where it is not given, so the same call
    /// has the same answer.
    pub seed: i64,
}

fn given(config: &BTreeMap<String, Value>, key: &str) -> bool {
    !matches!(config.get(key), None | Some(Value::Null))
}

/// Whether the configuration asks for an approximate search.
pub(super) fn asked(config: &BTreeMap<String, Value>) -> bool {
    ASKS.iter().any(|key| given(config, key))
}

/// Why `key` is not taken without one of the two.
pub(super) fn of_no_use(key: &str) -> String {
    format!("`{key}` changes nothing of an exact search: `sampleRate` or `deltaThreshold` asks for an approximate one")
}

/// The approximate search the configuration asks for, `None` where it asks for
/// none: every pair is looked at then.
pub(super) fn parse(config: &BTreeMap<String, Value>) -> Result<Option<Approximate>, String> {
    if !asked(config) {
        return match ["randomJoins", "randomSeed"].into_iter().find(|key| given(config, key)) {
            Some(key) => Err(of_no_use(key)),
            None => Ok(None),
        };
    }
    let part = |key: &str, otherwise: f64| -> Result<f64, String> {
        match number(config, key)? {
            Some(x) if !(0.0..=1.0).contains(&x) => Err(format!("`{key}` must be between 0 and 1, got {x}")),
            x => Ok(x.unwrap_or(otherwise)),
        }
    };
    let count = |key: &str, least: i64, otherwise: i64| -> Result<i64, String> {
        match whole(key, config.get(key))? {
            Some(n) if n < least => Err(format!("`{key}` must be at least {least}, got {n}")),
            n => Ok(n.unwrap_or(otherwise)),
        }
    };
    let sample_rate = part("sampleRate", 0.5)?;
    if sample_rate == 0.0 {
        return Err("`sampleRate` must be above 0: nobody would be put before anybody".into());
    }
    Ok(Some(Approximate {
        sample_rate,
        delta_threshold: part("deltaThreshold", 0.001)?,
        max_iterations: u32::try_from(count("maxIterations", 1, 100)?).unwrap_or(u32::MAX),
        random_joins: count("randomJoins", 0, 10)? as u64,
        seed: count("randomSeed", i64::MIN, 0)?,
    }))
}

impl Approximate {
    /// How many of `most` neighbours are put before the others in a round.
    fn sample(&self, most: usize) -> usize {
        ((self.sample_rate * most as f64).ceil() as usize).clamp(1, most.max(1))
    }

    /// The steps of the first draws alone: `most` for each of `nodes` nodes that
    /// have `width` numbers each and `in_sets` in all their sets. What a search
    /// takes at the least, and known before it starts.
    pub(super) fn least_steps(&self, nodes: u64, most: u64, width: u64, in_sets: u64) -> u64 {
        nodes.saturating_mul(most).saturating_mul(width).saturating_add(in_sets.saturating_mul(most))
    }

    /// The bytes a search holds beside the rows of the round at hand: the lists
    /// of the round before, what of them was put before whom, and who is put
    /// before whom now, both ways about.
    pub(super) fn bytes(&self, nodes: u64, most: u64) -> u64 {
        let sample = self.sample(most as usize) as u64;
        let lists = most.saturating_mul(PAIR_BYTES + 2 * std::mem::size_of::<Met>() as u64).saturating_add(2 * 8 + 4);
        let backward = 2 * (4 * sample + 4);
        let links = (2 * 4u64).saturating_mul(most.saturating_add(3 * sample)).saturating_add(5 * 8);
        nodes.saturating_add(1).saturating_mul(lists.saturating_add(backward).saturating_add(links))
    }
}

/// The nodes a search compares, by their places among one another.
pub(super) struct Compared<'a> {
    /// How many there are.
    pub(super) nodes: usize,
    /// How many numbers each has, but for its sets.
    pub(super) width: u64,
    /// How many a node's sets hold, where there are sets.
    pub(super) in_sets: Option<&'a (dyn Fn(u32) -> u64 + Sync)>,
    /// How alike two are, and the steps that took.
    pub(super) alike: &'a (dyn Fn(u32, u32) -> (f64, usize) + Sync),
}

/// What a search found: each node's best, how many rounds it took, and whether
/// the last of them changed little enough.
pub(super) struct Found {
    pub(super) rows: Rows,
    pub(super) rounds: u32,
    pub(super) converged: bool,
}

impl Rows {
    /// Leave no pair that scores under `cutoff`.
    pub(super) fn only_from(&mut self, cutoff: f64) {
        let (mut from, mut to) = (0usize, 0usize);
        for v in 1..self.starts.len() {
            let end = self.starts[v] as usize;
            for at in from..end {
                if self.scores[at] >= cutoff {
                    self.others[to] = self.others[at];
                    self.scores[to] = self.scores[at];
                    to += 1;
                }
            }
            from = end;
            self.starts[v] = to as u64;
        }
        self.others.truncate(to);
        self.scores.truncate(to);
    }
}

/// Whether a neighbour was put before the node's others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Met {
    Not,
    Now,
    Before,
}

/// Every draw of one round: a number for each two it is asked with, the same
/// each time.
struct Roll(u64);

/// What a draw is for, above every node's number.
const BACK_TO_NEW: u64 = 1 << 40;
const BACK_TO_KNOWN: u64 = 2 << 40;
const CHOSEN: u64 = 3 << 40;

impl Roll {
    fn of(seed: i64, round: u32) -> Roll {
        Roll(splitmix((seed as u64).wrapping_add(u64::from(round).wrapping_mul(0x9E37_79B9_7F4A_7C15))))
    }

    fn number(&self, a: u64, b: u64) -> u64 {
        splitmix(splitmix(self.0 ^ a).wrapping_add(b))
    }

    /// One of `0..n`.
    fn below(&self, a: u64, b: u64, n: u64) -> u64 {
        ((u128::from(self.number(a, b)) * u128::from(n)) >> 64) as u64
    }

    /// The `i`th node drawn for `v` of `n`: `v` itself among them.
    fn node(&self, v: u32, i: u64, n: usize) -> u32 {
        self.below(u64::from(v), i, n as u64) as u32
    }
}

fn span(starts: &[u64], v: u32) -> Range<usize> {
    starts[v as usize] as usize..starts[v as usize + 1] as usize
}

/// For each node, some others.
struct Links {
    starts: Vec<u64>,
    others: Vec<u32>,
}

impl Links {
    fn with_room(nodes: usize, each: usize) -> Links {
        let mut starts = Vec::with_capacity(nodes + 1);
        starts.push(0);
        Links { starts, others: Vec::with_capacity(nodes.saturating_mul(each)) }
    }

    fn none(nodes: usize) -> Links {
        Links { starts: vec![0; nodes + 1], others: Vec::new() }
    }

    fn of(&self, v: u32) -> &[u32] {
        &self.others[span(&self.starts, v)]
    }

    /// The next node's are those pushed since the last: ascending, each once.
    fn close(&mut self) {
        let from = self.starts.last().copied().unwrap_or(0) as usize;
        self.others[from..].sort_unstable();
        let mut to = from;
        for at in from..self.others.len() {
            if to == from || self.others[at] != self.others[to - 1] {
                self.others[to] = self.others[at];
                to += 1;
            }
        }
        self.others.truncate(to);
        self.starts.push(to as u64);
    }

    /// Turned about: for each node, those that have it. `None` once told to stop.
    fn turned(&self) -> Option<Links> {
        let nodes = self.starts.len() - 1;
        let mut starts = vec![0u64; nodes + 1];
        for o in &self.others {
            starts[*o as usize + 1] += 1;
        }
        let mut sum = 0u64;
        for start in &mut starts {
            sum += *start;
            *start = sum;
        }
        let mut next = starts[..nodes].to_vec();
        let mut others = vec![0u32; self.others.len()];
        for v in 0..nodes as u32 {
            if every(v) && cancel_requested() {
                return None;
            }
            for o in self.of(v) {
                let place = &mut next[*o as usize];
                others[*place as usize] = v;
                *place += 1;
            }
        }
        Some(Links { starts, others })
    }
}

/// For each node, some of those that have it for a neighbour: no more than
/// `most`, and each of all that came as likely as any other.
struct Backward {
    most: usize,
    what: u64,
    came: Vec<u32>,
    held: Vec<u32>,
}

impl Backward {
    fn new(nodes: usize, most: usize, what: u64) -> Backward {
        Backward { most, what, came: vec![0; nodes], held: vec![0; nodes * most] }
    }

    fn offer(&mut self, to: u32, from: u32, roll: &Roll) {
        let came = self.came[to as usize];
        let at = if (came as usize) < self.most {
            came as usize
        } else {
            roll.below(self.what | u64::from(to), u64::from(came), u64::from(came) + 1) as usize
        };
        self.came[to as usize] = came + 1;
        if at < self.most {
            self.held[to as usize * self.most + at] = from;
        }
    }

    fn of(&self, v: u32) -> &[u32] {
        let from = v as usize * self.most;
        &self.held[from..from + (self.came[v as usize] as usize).min(self.most)]
    }
}

/// Who is put before whom in a round: for each node, `sample` of its neighbours
/// that were not yet, and as many that have it for one; and beside them those that
/// were. Marks in `met` whom it put. `None` once told to stop.
fn links(found: &Rows, met: &mut [Met], sample: usize, most: usize, roll: &Roll) -> Option<(Links, Links)> {
    let nodes = found.starts.len() - 1;
    let mut back_new = Backward::new(nodes, sample, BACK_TO_NEW);
    let mut back_known = Backward::new(nodes, sample, BACK_TO_KNOWN);
    let mut open: Vec<(u64, usize)> = Vec::new();
    for u in 0..nodes as u32 {
        if every(u) && cancel_requested() {
            return None;
        }
        open.clear();
        let row = span(&found.starts, u);
        for at in row.clone() {
            if met[at] == Met::Not {
                open.push((roll.number(CHOSEN | u64::from(u), (at - row.start) as u64), at));
            } else {
                back_known.offer(found.others[at], u, roll);
            }
        }
        if open.len() > sample {
            open.sort_unstable();
            open.truncate(sample);
        }
        for (_, at) in &open {
            met[*at] = Met::Now;
            back_new.offer(found.others[*at], u, roll);
        }
    }
    let mut new = Links::with_room(nodes, 2 * sample);
    let mut known = Links::with_room(nodes, most + sample);
    for u in 0..nodes as u32 {
        if every(u) && cancel_requested() {
            return None;
        }
        for at in span(&found.starts, u) {
            match met[at] {
                Met::Not => {}
                Met::Now => {
                    new.others.push(found.others[at]);
                    met[at] = Met::Before;
                }
                Met::Before => known.others.push(found.others[at]),
            }
        }
        new.others.extend_from_slice(back_new.of(u));
        known.others.extend_from_slice(back_known.of(u));
        new.close();
        known.close();
    }
    Some((new, known))
}

/// The most steps a round's comparing takes: every two it puts before one
/// another, looked at from both, each new one before the node itself, and `draws`
/// for each node. `None` once told to stop, which is heard among the draws of one
/// node too.
fn round_steps(of: &Compared<'_>, new: &Links, known: &Links, draws: u64, roll: &Roll) -> Option<u64> {
    let mut steps = (of.nodes as u64).saturating_mul(draws).saturating_mul(of.width);
    let mut drawing = Steps::default();
    for u in 0..of.nodes as u32 {
        if every(u) && cancel_requested() {
            return None;
        }
        let (fresh, before) = (new.of(u), known.of(u));
        let (a, b) = (fresh.len() as u64, before.len() as u64);
        steps = steps.saturating_add((a * (a + 2 * b + 1)).saturating_mul(of.width));
        if let Some(in_sets) = of.in_sets {
            let sum = |nodes: &[u32]| nodes.iter().fold(0u64, |sum, v| sum.saturating_add(in_sets(*v)));
            let (of_new, of_known) = (sum(fresh), sum(before));
            let mut drawn = 0u64;
            for i in 0..draws {
                drawn = drawn.saturating_add(in_sets(roll.node(u, i, of.nodes)));
                if drawing.stop_after(1) {
                    return None;
                }
            }
            steps = steps
                .saturating_add(of_new.saturating_mul(2 * (a + b) + 1))
                .saturating_add(of_known.saturating_mul(2 * a))
                .saturating_add(in_sets(u).saturating_mul(a + draws))
                .saturating_add(drawn);
        }
    }
    Some(steps)
}

/// Which of `rows` were put before others already, by `met` of `found`, and how
/// many of them the round brought. `None` once told to stop.
fn brought(found: &Rows, met: &[Met], rows: &Rows) -> Option<(Vec<Met>, u64)> {
    let mut now = Vec::with_capacity(rows.others.len());
    let mut new = 0u64;
    let mut had: Vec<(u32, Met)> = Vec::new();
    for v in 0..rows.starts.len() as u32 - 1 {
        if every(v) && cancel_requested() {
            return None;
        }
        had.clear();
        had.extend(span(&found.starts, v).map(|at| (found.others[at], met[at])));
        had.sort_unstable_by_key(|(o, _)| *o);
        for o in &rows.others[span(&rows.starts, v)] {
            now.push(match had.binary_search_by_key(o, |(other, _)| *other) {
                Ok(at) => had[at].1,
                Err(_) => {
                    new += 1;
                    Met::Not
                }
            });
        }
    }
    Some((now, new))
}

impl Graph {
    /// For each node of `of` the `most` nearest an approximate search finds.
    pub(super) fn knn_descent(
        &self,
        of: &Compared<'_>,
        asked: &Approximate,
        most: usize,
        exec: &dyn ScopedExec,
        workers: usize,
    ) -> Result<Found, AlgoError> {
        let nodes = of.nodes;
        // What is too little alike is let go of at the end: here it leads on.
        let keep = Keep { most, lowest: false, cutoff: f64::NEG_INFINITY };
        let enough = (asked.delta_threshold * nodes as f64 * most as f64) as u64;
        let mut found = Rows { starts: vec![0; nodes + 1], others: Vec::new(), scores: Vec::new() };
        let mut met: Vec<Met> = Vec::new();
        let mut spent = 0u64;
        let mut round = 0u32;
        loop {
            let roll = Roll::of(asked.seed, round);
            let (new, known) = if round == 0 {
                (Links::none(nodes), Links::none(nodes))
            } else {
                links(&found, &mut met, asked.sample(most), most, &roll).ok_or(AlgoError::Cancelled)?
            };
            let draws = if round == 0 { most as u64 } else { asked.random_joins };
            // What a node holds is put in order again with what the round finds.
            let in_order = 1 + u64::from(most.max(1).ilog2());
            spent = spent.saturating_add((found.others.len() as u64).saturating_mul(in_order));
            if of.in_sets.is_some() {
                // Sets are counted draw by draw, and each draw is a step at the
                // least: refused before they are, where those alone are too many.
                self.algo_hold_work(NAME, STEPS, spent.saturating_add((nodes as u64).saturating_mul(draws)))?;
            }
            let ahead = round_steps(of, &new, &known, draws, &roll).ok_or(AlgoError::Cancelled)?;
            spent = spent.saturating_add(ahead);
            self.algo_hold_work(NAME, STEPS, spent)?;
            let beside_new = new.turned().ok_or(AlgoError::Cancelled)?;
            let beside_known = known.turned().ok_or(AlgoError::Cancelled)?;
            // Who was looked at already for the node at hand is marked with it.
            let row = |v: u32, marks: &mut Vec<u32>, best: &mut Best, taken: &mut Steps| {
                let mark = v + 1;
                marks[v as usize] = mark;
                for at in span(&found.starts, v) {
                    marks[found.others[at] as usize] = mark;
                    best.offer(found.others[at], found.scores[at]);
                    if taken.stop_after(1) {
                        return true;
                    }
                }
                let mut stopped = |w: u32| {
                    if std::mem::replace(&mut marks[w as usize], mark) == mark {
                        return taken.stop_after(1);
                    }
                    let (score, walked) = (of.alike)(v, w);
                    best.offer(w, score);
                    taken.stop_after(walked)
                };
                for u in beside_new.of(v) {
                    if stopped(*u) || new.of(*u).iter().any(|w| stopped(*w)) || known.of(*u).iter().any(|w| stopped(*w))
                    {
                        return true;
                    }
                }
                for u in beside_known.of(v) {
                    if new.of(*u).iter().any(|w| stopped(*w)) {
                        return true;
                    }
                }
                (0..draws).any(|i| stopped(roll.node(v, i, nodes)))
            };
            let rows = ranked(nodes, exec, workers, keep, &|| vec![0u32; nodes], &row).ok_or(AlgoError::Cancelled)?;
            let (now, changed) = brought(&found, &met, &rows).ok_or(AlgoError::Cancelled)?;
            found = rows;
            met = now;
            if round > 0 {
                counted!("algo.knn rounds of an approximate search");
                // One whose draws were itself, or one node over and over, holds
                // too few, and is looked for again.
                let full = found.starts.windows(2).all(|s| (s[1] - s[0]) as usize >= most);
                let converged = full && changed <= enough;
                if converged || round >= asked.max_iterations {
                    return Ok(Found { rows: found, rounds: round, converged });
                }
            }
            round += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Backward, Links, Met, Roll, links};
    use crate::algo::ranking::Rows;

    #[test]
    fn links_turned_about_are_the_same_links() {
        let mut one = Links::with_room(4, 3);
        for row in [&[2u32, 1, 2][..], &[], &[1, 3], &[1]] {
            one.others.extend_from_slice(row);
            one.close();
        }
        assert_eq!((one.of(0), one.of(1)), (&[1u32, 2][..], &[][..]), "ascending, each once");
        assert_eq!((one.of(2), one.of(3)), (&[1u32, 3][..], &[1u32][..]));
        let back = one.turned().expect("not stopped");
        assert_eq!((back.of(0), back.of(1)), (&[][..], &[0u32, 2, 3][..]));
        assert_eq!((back.of(2), back.of(3)), (&[0u32][..], &[2u32][..]));
    }

    /// Of a hundred that came for three places, each is held about three times
    /// in a hundred: 300 of 10,000 rounds, whose spread is 17.
    #[test]
    fn each_that_came_is_as_likely_held() {
        let mut held = [0u32; 100];
        for round in 0..10_000 {
            let (mut back, roll) = (Backward::new(1, 3, 0), Roll::of(5, round));
            for from in 0..100 {
                back.offer(0, from, &roll);
            }
            assert_eq!(back.of(0).len(), 3);
            back.of(0).iter().for_each(|v| held[*v as usize] += 1);
        }
        assert!(held.iter().all(|n| (180..=420).contains(n)), "{held:?}");
    }

    /// A neighbour is new to the others once, and known to them from then on.
    #[test]
    fn a_neighbour_is_put_before_the_others_once() {
        let found = Rows { starts: vec![0, 2, 3, 3], others: vec![1, 2, 0], scores: vec![0.5; 3] };
        let mut met = vec![Met::Not; 3];
        let (new, known) = links(&found, &mut met, 1, 2, &Roll::of(0, 1)).expect("not stopped");
        assert_eq!(met.iter().filter(|m| **m == Met::Before).count(), 2, "one of the first node's, and the second's");
        assert!(known.others.is_empty() && new.of(0).contains(&1));
        let (_, known) = links(&found, &mut met, 1, 2, &Roll::of(0, 2)).expect("not stopped");
        assert_eq!(met, [Met::Before; 3]);
        assert_eq!(known.of(1), [0]);
    }
}
