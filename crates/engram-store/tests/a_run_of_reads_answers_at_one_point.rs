#![allow(clippy::disallowed_methods)]
//! A run of point reads answers at one point, whatever is sealed or compacted
//! while it reads (ledger L-2717).
//!
//! The run asked the tail key by key beside the sealed set it began with. A
//! seal in the middle moved the tail into a segment that set does not hold, and
//! every key after it was read as it stood at the seal before: a made row
//! absent, a written one with its old value.
//!
//! What lands in the middle is done by the iterator that hands the run its
//! keys, so each test fails on a store that has the fault, with no hook of its
//! own.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::paged::BlockCache;
use engram_store::{GATHERS_ACROSS_A_SEAL, Gathered, Store, StoredValue};

const KEYS: u32 = 60;
/// The keys up to this one were there at the seal before.
const OLD: u32 = 40;
/// A key deleted in the tail.
const GONE: u32 = 33;

type Rows = Vec<Option<Vec<u8>>>;

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("engram-run-at-a-point-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pfx() -> KeyPrefix {
    KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) }
}

/// A store in memory, or paged into a directory.
struct Rig {
    store: Store,
    paged: Option<(Arc<BlockCache>, Dir)>,
}

impl Rig {
    fn write(&self, keys: std::ops::Range<u32>, generation: u8) {
        for i in keys {
            self.store.put(&pfx(), &i.to_be_bytes(), StoredValue::Plain(vec![generation, i as u8])).expect("put");
        }
    }

    fn seal(&self) {
        self.store.seal().expect("the tail held something to seal");
        if let Some((cache, dir)) = &self.paged {
            self.store.spill_sealed_into(&dir.0, cache).expect("the spill");
        }
    }

    fn compact(&self) {
        let (retired, _) = match &self.paged {
            Some((cache, dir)) => self.store.compact_paged_to_dir(&dir.0, cache).expect("the compaction"),
            None => self.store.compact_all(),
        };
        assert!(retired > 0, "the premise: the compaction retired versions");
    }

    /// [`OLD`] keys in a segment, and in the tail a newer value of every second,
    /// the rest of the keys, and a delete.
    fn new(paged: bool) -> Rig {
        let store = Store::new();
        let mut rig = Rig { store, paged: None };
        rig.write(0..OLD, 1);
        if paged {
            let dir = Dir::new();
            let cache = rig.store.into_paged(&dir.0, 1 << 20).expect("paged");
            rig.paged = Some((cache, dir));
        } else {
            rig.seal();
        }
        for i in (0..OLD).step_by(2) {
            rig.write(i..i + 1, 2);
        }
        rig.write(OLD..KEYS, 2);
        rig.store.delete(&pfx(), &GONE.to_be_bytes());
        rig
    }

    /// Every key at `ts`, each read on its own.
    fn alone(&self, ts: u64) -> Rows {
        (0..KEYS).map(|i| self.store.get_at(&pfx(), &i.to_be_bytes(), ts)).collect()
    }
}

/// The roads of a run: at the clock, at a point of the caller's, projected, and
/// projected through no more of the cache than there is room for.
const ROADS: [&str; 4] = ["now", "at a point", "projected", "projected once"];

/// Every key by one run on `road`, `during` called before each.
fn run(store: &Store, road: &str, ts: u64, during: &dyn Fn(u32)) -> Rows {
    let mut out: Rows = vec![None; KEYS as usize];
    let bodies = (0..KEYS).map(|i| {
        during(i);
        i.to_be_bytes()
    });
    let mut whole = |i: usize, g: Gathered<'_>| match g {
        Gathered::Record(b) => out[i] = Some(b.to_vec()),
        Gathered::Columns(c) => panic!("no value here is sealed in chunks: {c:?}"),
    };
    match road {
        "now" => store.get_many_with(&pfx(), bodies, |i, b| whole(i, Gathered::Record(b))),
        "at a point" => store.get_many_at_with(&pfx(), bodies, ts, |i, b| whole(i, Gathered::Record(b))),
        "projected" => store.get_many_projected_with(&pfx(), bodies, &[1], whole),
        _ => store.get_many_projected_once_with(&pfx(), bodies, &[1], whole),
    }
    out
}

/// Each road over each store, `during` in the middle, held to what every key
/// was as the run began.
fn held_to_its_point(what: &str, during: &dyn Fn(&Rig, u32)) {
    for paged in [false, true] {
        for road in ROADS {
            let rig = Rig::new(paged);
            let ts = rig.store.now_ts();
            let want = rig.alone(ts);
            assert_eq!(want.iter().flatten().count(), KEYS as usize - 1, "the premise: every key but one is there");
            let got = run(&rig.store, road, ts, &|i| during(&rig, i));
            assert_eq!(got, want, "{what}, {road}, paged: {paged}");
            assert_eq!(rig.store.gc_watermark(), rig.store.now_ts(), "the run's pin outlived it");
        }
    }
}

/// Each such run is counted, by the two stores' four roads at least; other
/// tests of this process add to the figure.
#[test]
fn a_seal_in_the_middle_hides_nothing() {
    let before = GATHERS_ACROSS_A_SEAL.load(Ordering::Relaxed);
    held_to_its_point("a run across a seal", &|rig, i| {
        if i == 10 {
            rig.seal();
        }
    });
    let counted = GATHERS_ACROSS_A_SEAL.load(Ordering::Relaxed) - before;
    assert!(counted >= 2 * ROADS.len() as u64, "a run across a seal was not counted: {counted}");
}

/// The second takes what was written since the first, which is above the run's
/// point, and moves the set again.
#[test]
fn two_seals_in_one_run_hide_nothing() {
    held_to_its_point("a run across two seals", &|rig, i| {
        if i == 10 || i == 45 {
            rig.seal();
            rig.write(0..KEYS, 3);
        }
    });
}

/// Every key written again, and a compaction of it all: at the clock it would
/// retire the version the run's point takes of each.
#[test]
fn a_seal_and_a_compaction_in_the_middle_take_nothing_the_point_needs() {
    held_to_its_point("a run across a compaction", &|rig, i| {
        if i == 10 {
            rig.seal();
            rig.write(0..KEYS, 3);
            rig.seal();
            rig.compact();
        }
    });
}

/// A run begun beside an empty tail reads at its point too: what the tail takes
/// meanwhile, and a seal of it, are above.
#[test]
fn a_run_begun_beside_an_empty_tail_reads_at_its_point() {
    for paged in [false, true] {
        for road in ROADS {
            let rig = Rig::new(paged);
            rig.seal();
            let ts = rig.store.now_ts();
            let want = rig.alone(ts);
            let got = run(&rig.store, road, ts, &|i| {
                if i == 10 {
                    rig.write(0..KEYS, 3);
                    rig.seal();
                    rig.compact();
                }
            });
            assert_eq!(got, want, "a run begun beside an empty tail, {road}, paged: {paged}");
        }
    }
}
