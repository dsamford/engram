//! What a graph keeps of the starts sought by a map of several keys, none of
//! them declared (ledger L-2755): the key that named the fewest nodes last, and
//! what the starts have read since a key with no index was last looked at.
//!
//! Kept by the graph and not by the statement: a batch asks once a row, and a
//! client that sends its rows one statement each asks as often. All of it is a
//! hint. Which key is sought decides what a start costs and never what it
//! answers, so an entry lost, or left by a statement that failed, is harmless.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use engram_cypher::Value;
use engram_observe::counted;

use crate::{Graph, GraphError};

/// A start's map as its hint is kept by: its label's token, and its undeclared
/// keys' tokens in order, so the order they are written in makes no difference.
pub(crate) type MapOfKeys = (u32, Vec<u32>);

/// The hint of one map.
#[derive(Debug, Default, Clone, Copy)]
struct MapSeek {
    /// The key sought last, by its token.
    last: Option<u32>,
    /// The records its starts have read since a key with no index was looked at.
    read: u64,
    /// How many looks in a row ended with no key's index finding room.
    refused: u32,
}

/// Each map's hint, up to [`MAPS_KEPT`] of them.
#[derive(Debug, Default)]
pub(crate) struct MapSeeks(Mutex<BTreeMap<MapOfKeys, MapSeek>>);

/// How many maps a graph keeps a hint of: a stated bound, some 100 KB. A schema
/// has tens of them; past it the first in the tokens' order goes.
const MAPS_KEPT: usize = 1_024;

/// How many members a look at a key with no index reads: enough that a key
/// half the label shares is told from one that names a node, and at most 1 in
/// 32 of the smallest label a seek is asked for (512 members).
pub(crate) const MAP_SAMPLE: usize = 16;

/// How often the reads a look waits for double, at most, while no build finds
/// room: 64 builds' reads.
const REFUSED_DOUBLINGS: u32 = 6;

impl Graph {
    /// The key a start of this map was sought by last, by its token.
    pub(crate) fn map_sought_last(&self, map: &MapOfKeys) -> Option<u32> {
        let kept = self.map_seeks.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.get(map).and_then(|m| m.last)
    }

    /// Change `map`'s hint.
    fn with_map_seek<R>(&self, map: &MapOfKeys, change: impl FnOnce(&mut MapSeek) -> R) -> R {
        let mut kept = self.map_seeks.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(m) = kept.get_mut(map) {
            return change(m);
        }
        if kept.len() >= MAPS_KEPT {
            kept.pop_first();
        }
        change(kept.entry(map.clone()).or_default())
    }

    /// A start of this map is sought by the key of token `key`.
    pub(crate) fn note_map_sought_by(&self, map: &MapOfKeys, key: u32) {
        self.with_map_seek(map, |m| m.last = Some(key));
    }

    /// A start of this map is about to read `reads` records, and a key of it has
    /// no index, whose build reads `build` of them: whether the starts have read
    /// as much as the build would since the last look, this one's included.
    /// Then the count begins again, so a look is paid for by the reads before it.
    /// Twice as much after each look that found no room in a row
    /// ([`Graph::note_map_found_room`]): a refused build may have read its label
    /// up to where it was stopped, and the room is as short at the next row.
    pub(crate) fn map_seek_is_due(&self, map: &MapOfKeys, reads: u64, build: u64) -> bool {
        self.with_map_seek(map, |m| {
            m.read = m.read.saturating_add(reads);
            let due = m.read >= build.saturating_mul(1 << m.refused.min(REFUSED_DOUBLINGS));
            if due {
                m.read = 0;
            }
            due
        })
    }

    /// Whether a look at this map built an index: one of the keys it tried found
    /// room, or every one was refused.
    pub(crate) fn note_map_found_room(&self, map: &MapOfKeys, found: bool) {
        self.with_map_seek(map, |m| m.refused = if found { 0 } else { m.refused.saturating_add(1) });
    }

    /// Of [`MAP_SAMPLE`] members of `label`, spread over it, how many hold each of
    /// `keys` at its value: `(the members read, the matches a key)`. What a key's
    /// index would name, guessed without building it.
    ///
    /// Committed records, read past the active transaction: a guess is no read the
    /// statement stands on, so its commit does not validate it. A record the
    /// statement's key view refuses is not read.
    pub(crate) fn held_in_a_sample(&self, label: &str, keys: &[(&str, &Value)]) -> Result<(usize, Vec<usize>), GraphError> {
        // 2^64 over the golden ratio: the multiples of it spread evenly over the
        // label whatever period its values have.
        const SPREAD: u64 = 0x9E37_79B9_7F4A_7C15;
        counted!("graph.a map's keys were looked at in a sample of the label");
        let members = self.members_committed(Some(label))?;
        let len = members.len() as u128;
        let mut places: Vec<usize> = (0..MAP_SAMPLE as u64)
            .map(|k| ((u128::from(k.wrapping_mul(SPREAD)) * len) >> 64) as usize)
            .collect();
        places.sort_unstable();
        places.dedup();
        let wanted: Vec<_> = keys
            .iter()
            .map(|(key, value)| (self.prop_token_peek(key), Self::equality_probes(value).unwrap_or_default()))
            .collect();
        let mut read = 0usize;
        let mut held = vec![0usize; keys.len()];
        let mut places = places.into_iter().peekable();
        for (at, id) in members.iter().enumerate() {
            match places.peek() {
                None => break,
                Some(&place) if place != at => continue,
                Some(_) => {}
            }
            places.next();
            let Some(record) = self.store.get(&self.nodes, &id.to_be_bytes()) else {
                continue;
            };
            read += 1;
            for ((token, ranges), n) in wanted.iter().zip(held.iter_mut()) {
                let key = token
                    .and_then(|t| engram_store::get_property(&record, engram_store::PropertyId(t)))
                    .and_then(|tagged| engram_store::IndexKey::from_tagged(&tagged));
                if key.is_some_and(|k| ranges.iter().any(|(low, high)| *low <= k && k < *high)) {
                    *n += 1;
                }
            }
        }
        Ok((read, held))
    }
}
