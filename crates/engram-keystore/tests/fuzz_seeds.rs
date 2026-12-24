//! The seeds the `key_table_decode` fuzz target starts from: key tables and
//! their ledgers as a key ring writes them — live keys and a column key, held
//! to an anchor outside the host, a shred begun with its keys doomed, a shred
//! finished, a table put back from before a shred, and a table put back that
//! recorded a column generation it lost or a loss it cannot tell — committed
//! as `fuzz/corpus/key_table_decode/*.seed`, and the target's rules
//! (`support/key_table.rs`) held over each of them.
//!
//! A key ring from a seeded generator, over a custodian with a constant root
//! key, makes the tables deterministic, so the committed files are pinned
//! byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[path = "support/key_table.rs"]
mod key_table;

use engram_crypto::{
    Custodian, DeterministicKeyRng, KeyError, KeyId, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, ShredRecord,
};
use engram_key::{Namespace, Realm};
use engram_keystore::FileKeyTable;
use engram_keystore::table::{AnchorRecord, Anchored, GenerationAnchor};
use key_table::{LEDGER, TABLE, frame};

/// A key table's generation recorded in memory, as OpenBao's KV version 2
/// keeps it for a table held to an anchor outside the host: versions counted,
/// a check-and-set write refused when the version it names is not the
/// record's. The seeds record where it is, and nothing of when. It keeps the
/// generation alone, as a record an earlier build wrote does, and tells
/// nothing of column generations (L-1677): so a whole keys directory it
/// catches put back records its loss as untold, a field a seed must hold.
#[derive(Default)]
struct SeedAnchor {
    /// The generation recorded and the record's version.
    record: Mutex<(Option<u64>, u64)>,
}

impl GenerationAnchor for SeedAnchor {
    fn place(&self) -> String {
        "bao:secret/data/engram/key-table".into()
    }
    fn read(&self) -> Result<AnchorRecord, KeyError> {
        let (generation, version) = *self.record.lock().expect("the record");
        Ok(AnchorRecord {
            generation,
            columns_made: None,
            version,
            ours: generation.is_some(),
        })
    }
    fn write(&self, generation: u64, _columns_made: Option<&BTreeMap<Realm, u32>>, version: u64) -> Result<u64, KeyError> {
        let mut record = self.record.lock().expect("the record");
        if version != record.1 {
            return Err(KeyError::Unavailable {
                detail: format!("check-and-set: version {version} named, {} current", record.1),
            });
        }
        *record = (Some(generation), record.1 + 1);
        Ok(record.1)
    }
}

/// `table`, and `ledger` beside it, put back in a directory of their own and
/// opened as a server opens them — then held to `anchor`, which must find the
/// table put back — and the table and its ledger as that open wrote them.
fn reopened(table: &[u8], ledger: &[u8], anchor: Option<&Arc<SeedAnchor>>) -> (Vec<u8>, Vec<u8>) {
    let dir = Dir::new("put-back");
    let path = dir.0.join(TABLE);
    std::fs::write(&path, table).expect("put the table back");
    std::fs::write(dir.0.join(LEDGER), ledger).expect("put the ledger back");
    let t = FileKeyTable::open(&path).expect("a table put back opens");
    if let Some(anchor) = anchor {
        let found = t.anchor(Arc::clone(anchor) as Arc<dyn GenerationAnchor>).expect("held to its anchor");
        assert!(matches!(found, Anchored::Restored { .. }), "the anchor did not find the table put back: {found:?}");
    }
    drop(t);
    files(&dir.0)
}

/// A seed: its file name without `.seed`, and its bytes.
struct Seed {
    name: &'static str,
    bytes: Vec<u8>,
}

/// A directory of its own, removed after the test.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-kt-seeds-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("a directory");
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The table at `dir`, and its ledger, as they are now.
fn files(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    let table = std::fs::read(dir.join(TABLE)).expect("the table");
    let ledger = std::fs::read(dir.join(LEDGER)).expect("the ledger");
    (table, ledger)
}

/// Every seed, from one table a seeded key ring writes, read after each step.
fn seeds() -> Vec<Seed> {
    let dir = Dir::new("write");
    let path = dir.0.join(TABLE);
    let table = Arc::new(FileKeyTable::open(&path).expect("a new table"));
    let custodian = Arc::new(LocalCustodian::new(vec![(1, [4; 32])], Arc::new(DeterministicKeyRng::from_seed(1))));
    let ring = KeyRing::new(
        Arc::clone(&custodian) as Arc<dyn Custodian>,
        Arc::clone(&table) as Arc<dyn KeyTable>,
        Arc::new(DeterministicKeyRng::from_seed(2)),
        KeyRingConfig::default(),
    );
    // Held to an anchor outside the host from the start, so the table and its
    // ledger record where it is.
    let anchor = Arc::new(SeedAnchor::default());
    let held = table.anchor(Arc::clone(&anchor) as Arc<dyn GenerationAnchor>).expect("held to an anchor");
    assert_eq!(held, Anchored::New);
    // Two realms' keys, one rotated, a namespace's own key, a column key,
    // which the ledger records as its realm's newest column generation, a
    // graph's column key recorded as made for a data directory whose
    // catalogue does not name it yet (L-1795), and a directory recorded
    // encrypted at rest.
    ring.provision(Realm(1), 1_000).expect("a realm's key");
    ring.rotate(Realm(1), 2_000).expect("a rotation");
    ring.namespace_key(Realm(1), Namespace(1), 2_500).expect("a namespace's key");
    ring.create_column_key(Realm(1), 2_600).expect("a column key");
    ring.create_column_key_for(Realm(1), Namespace(1), None, 2_650, "/srv/engram/data").expect("a graph's column key");
    ring.provision(Realm(2), 3_000).expect("another realm's key");
    table.record_sealed_directory("/srv/engram/data").expect("a sealed directory");
    let live = files(&dir.0);
    // Realm 2's shred begun, its keys doomed, nothing destroyed yet.
    let doomed: Vec<KeyId> = table.keys(Realm(2)).expect("realm 2's keys");
    table
        .begin_shred(
            Realm(2),
            ShredRecord {
                begun_at_ms: 4_000,
                custodians: vec![custodian.name().to_string()],
                complete: false,
            },
        )
        .expect("a shred begun");
    table.begin_destroy(&doomed, 4_000).expect("its keys doomed");
    let begun = files(&dir.0);
    // The shred finished, one of realm 1's keys destroyed on its own, and a
    // column generation made after `live`, which a table put back from it
    // has lost.
    ring.destroy_realm(Realm(2), 5_000).expect("the shred finished");
    ring.destroy_keys(Realm(1), &[engram_crypto::KeyEpoch(1)], 6_000).expect("a key destroyed");
    ring.create_column_key(Realm(1), 6_500).expect("a column generation made after the live copy");
    // And a graph's column generation recorded as made for the directory,
    // and another whose record its commit settled: both appended.
    ring.create_column_key_for(Realm(1), Namespace(1), None, 6_600, "/srv/engram/data").expect("a graph's column key");
    let landed = ring.create_column_key_for(Realm(1), Namespace(1), None, 6_700, "/srv/engram/data").expect("another");
    ring.settle_column_keys_made(&[landed]).expect("its commit landed");
    let finished = files(&dir.0);
    drop(ring);
    drop(table);
    // `live`'s table put back alone, beside the ledger `finished` left: the
    // open finds it restored and records the column generation it lost.
    let lost = reopened(&live.0, &finished.1, None);
    // The whole keys directory put back from `live`, its ledger with it,
    // which the anchor catches: its record an earlier build's, the
    // generation alone, what the restore lost cannot be told.
    let untold = reopened(&live.0, &live.1, Some(&anchor));
    vec![
        Seed {
            name: "live-keys",
            bytes: frame(&live.0, Some(&live.1)),
        },
        Seed {
            name: "a-shred-begun",
            bytes: frame(&begun.0, Some(&begun.1)),
        },
        Seed {
            name: "a-shred-finished",
            bytes: frame(&finished.0, Some(&finished.1)),
        },
        Seed {
            name: "a-table-without-its-ledger",
            bytes: frame(&finished.0, None),
        },
        // An older table put back beside the ledger of a finished shred: the
        // ledger's tombstones and shred are re-applied, and the table is
        // found restored.
        Seed {
            name: "a-table-put-back-from-before-a-shred",
            bytes: frame(&live.0, Some(&finished.1)),
        },
        // That table as its open wrote it: restored, its streams' fences
        // closed, and the column generation it lost recorded.
        Seed {
            name: "a-table-put-back-that-recorded-a-lost-column-generation",
            bytes: frame(&lost.0, Some(&lost.1)),
        },
        // A whole keys directory put back and caught by its anchor, as its
        // open wrote it: the restore's loss recorded as untold.
        Seed {
            name: "a-keys-directory-put-back-whole-under-an-anchor",
            bytes: frame(&untold.0, Some(&untold.1)),
        },
    ]
}

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/key_table_decode")
}

/// The `.seed` files committed, by name.
fn committed() -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(corpus()) else {
        return out;
    };
    for path in entries.flatten().map(|e| e.path()) {
        if path.extension().is_some_and(|e| e == "seed") {
            let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
            out.insert(name, std::fs::read(&path).expect("read a seed"));
        }
    }
    out
}

/// The seeds the fuzzer starts from are the ones written here, name for name
/// and byte for byte, and the target runs the rule this suite holds them to.
#[test]
fn the_committed_key_table_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> = seeds().into_iter().map(|s| (s.name.to_string(), s.bytes)).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/key_table_decode and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-keystore --test fuzz_seeds -- --ignored write_the_key_table_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/key_table_decode.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("crates/engram-keystore/tests/support/key_table.rs") && text.contains("key_table::key_table_decode("),
        "{} does not run key_table::key_table_decode, the rule its seeds are held to here",
        source.display()
    );
}

/// Every seed keeps the target's rules and opens: a seed that is refused
/// would leave the fuzzer starting from the refusal.
#[test]
fn every_key_table_seed_keeps_its_rules_and_opens() {
    for seed in seeds() {
        let got = key_table::key_table_decode(&seed.bytes).unwrap_or_else(|why| panic!("{}: {why}", seed.name));
        assert!(got.opened, "{} was refused", seed.name);
    }
}

/// The table and the ledger a seed frames.
fn parts(seed: &[u8]) -> (&[u8], &[u8]) {
    let at = 2 + usize::from(u16::from_be_bytes([seed[0], seed[1]]));
    (&seed[2..at], &seed[at..])
}

/// What the put-back seed is for, read as a boot reads it: a table older
/// than its ledger is found restored, the ledger's shred of a realm the table
/// holds live keys of reads as begun, and the ledger's tombstones as
/// destroyed — so the fuzzer starts from a table whose ledger overrides it.
#[test]
fn a_table_put_back_from_before_a_shred_reads_its_ledgers_shred_and_tombstones() {
    let seeds = seeds();
    let put_back = seeds.iter().find(|s| s.name == "a-table-put-back-from-before-a-shred").expect("the seed");
    let (table, ledger) = parts(&put_back.bytes);
    let dir = Dir::new("put-back");
    let path = dir.0.join(TABLE);
    std::fs::write(&path, table).expect("write the table");
    std::fs::write(dir.0.join(LEDGER), ledger).expect("write the ledger");
    let t = FileKeyTable::open_read_only(&path).expect("opens");
    assert!(t.restored(), "a table older than its ledger is found restored");
    let shreds = t.shreds().expect("shreds");
    assert!(shreds.get(&Realm(2)).is_some_and(|r| !r.complete), "the ledger's shred reads as begun: {shreds:?}");
    let keys = t.keys(Realm(2)).expect("realm 2's keys");
    assert!(!keys.is_empty());
    for id in keys {
        assert!(
            matches!(t.get(id).expect("a row"), Some(engram_crypto::KeyRow::Destroyed { .. })),
            "{id} reads live after its realm's shred finished"
        );
    }
}

/// What a seed's table holds of what its formats added last (format 8: the
/// anchors it has written, the column generations a restore lost, and
/// whether a restore lost what cannot be told; L-1225, L-1406; format 9: the
/// changes appended after it, L-1777; format 10: the column generations
/// made for a data directory whose catalogue does not name them yet,
/// L-1795).
#[derive(Debug, Default)]
struct TableFields {
    anchored: usize,
    lost: usize,
    lost_untold: bool,
    changes: usize,
    made_for: usize,
}

/// What a seed's ledger holds of what its formats added last (format 6: the
/// anchors the table has written and each realm's newest column generation;
/// format 7: the generations of the table's changes appended after it), and
/// the generation it reads at: its last appended change's, or its own.
#[derive(Debug, Default)]
struct LedgerFields {
    anchored: usize,
    columns_made: usize,
    changes: usize,
    generation: u64,
}

/// A reader over a table's or a ledger's bytes, as the formats lay them out.
struct Walk<'a>(&'a [u8]);

impl Walk<'_> {
    fn take(&mut self, n: usize) -> &[u8] {
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u16(&mut self) -> usize {
        usize::from(u16::from_be_bytes(self.take(2).try_into().expect("two bytes")))
    }
    fn u32(&mut self) -> usize {
        u32::from_be_bytes(self.take(4).try_into().expect("four bytes")) as usize
    }
    fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.take(8).try_into().expect("eight bytes"))
    }
    /// The frames appended after a file was written whole, to its end: each
    /// a length, its body and a 32-byte check. How many, and the generation
    /// the last one's body begins with.
    fn frames(&mut self) -> (usize, Option<u64>) {
        let (mut n, mut last) = (0, None);
        while !self.0.is_empty() {
            let len = self.u32();
            let mut body = Walk(self.take(len));
            last = Some(body.u64());
            self.take(32);
            n += 1;
        }
        (n, last)
    }
    /// A key id: realm, epoch, and a namespace when its tag says so.
    fn id(&mut self) {
        self.take(8);
        if self.u8() == 1 {
            self.take(4);
        }
    }
    /// A count of names, each a length and its bytes.
    fn names(&mut self) -> usize {
        let n = self.u32();
        for _ in 0..n {
            let len = self.u16();
            self.take(len);
        }
        n
    }
}

/// The fields of the table format the seeds are written in, read from
/// `table`: a seed of another format is refused by name, since the fields a
/// newer format adds need seeds of their own.
fn table_fields(table: &[u8]) -> TableFields {
    assert_eq!(&table[..8], b"ENGRAMKT", "a key table's magic");
    assert_eq!(table[8], 10, "the seeds are written in key table format 10, whose fields this reads: a new format's fields need seeds too");
    let mut w = Walk(&table[17..]);
    for _ in 0..w.u32() {
        w.id();
        let len = w.u32();
        w.take(len);
    }
    for _ in 0..w.u32() {
        w.id();
        w.take(4);
    }
    for _ in 0..w.u32() {
        w.id();
    }
    if w.u8() == 1 {
        w.take(8);
    }
    for _ in 0..w.u32() {
        w.take(4 + 8 + 1);
        w.names();
    }
    for _ in 0..w.u32() {
        w.id();
        w.take(8);
    }
    for _ in 0..3 {
        w.names();
    }
    let anchored = w.names();
    let mut lost = 0;
    for _ in 0..w.u32() {
        w.take(4);
        let ranges = w.u32();
        w.take(8 * ranges);
        lost += ranges;
    }
    let lost_untold = w.u8() == 1;
    let made_for = w.u32();
    for _ in 0..made_for {
        w.id();
        let len = w.u16();
        w.take(len);
    }
    let (changes, _) = w.frames();
    TableFields {
        anchored,
        lost,
        lost_untold,
        changes,
        made_for,
    }
}

/// [`table_fields`] for a ledger, of ledger format 7.
fn ledger_fields(ledger: &[u8]) -> LedgerFields {
    assert_eq!(&ledger[..8], b"ENGRAMKL", "a key table ledger's magic");
    assert_eq!(ledger[8], 7, "the seeds are written in ledger format 7, whose fields this reads: a new format's fields need seeds too");
    let whole = u64::from_be_bytes(ledger[9..17].try_into().expect("eight bytes"));
    let mut w = Walk(&ledger[17..]);
    for _ in 0..w.u32() {
        w.id();
        w.take(8);
    }
    for _ in 0..w.u32() {
        w.take(4 + 8);
        w.names();
    }
    for _ in 0..w.u32() {
        w.id();
        w.take(8);
    }
    for _ in 0..2 {
        w.names();
    }
    let anchored = w.names();
    let columns_made = w.u32();
    w.take(8 * columns_made);
    let (changes, last) = w.frames();
    LedgerFields {
        anchored,
        columns_made,
        changes,
        generation: last.unwrap_or(whole),
    }
}

/// The fuzzer starts from a table and a ledger holding each field their
/// formats added last, so a mutation of one starts from it populated (ledger
/// L-1568): the seeds once held the anchors, the lost column generations,
/// the untold loss and each realm's newest column generation empty or zero,
/// and the fuzzer never began from one that was not.
#[test]
fn the_seeds_start_the_fuzzer_from_every_field_the_formats_added() {
    let seeds = seeds();
    let walked: Vec<(&str, TableFields, Option<LedgerFields>)> = seeds
        .iter()
        .map(|s| {
            let (table, ledger) = parts(&s.bytes);
            (s.name, table_fields(table), (!ledger.is_empty()).then(|| ledger_fields(ledger)))
        })
        .collect();
    let any = |what: &str, holds: &dyn Fn(&TableFields, Option<&LedgerFields>) -> bool| {
        assert!(
            walked.iter().any(|(_, t, l)| holds(t, l.as_ref())),
            "no seed {what}: {walked:#?}"
        );
    };
    any("has a table that records an anchor", &|t, _| t.anchored > 0);
    any("has a table that records a column generation a restore lost", &|t, _| t.lost > 0);
    any("has a table that records a restore's loss as untold", &|t, _| t.lost_untold);
    any("has a ledger that records an anchor", &|_, l| l.is_some_and(|l| l.anchored > 0));
    any("has a ledger that records a realm's newest column generation", &|_, l| l.is_some_and(|l| l.columns_made > 0));
    any("has a table holding changes appended after it", &|t, _| t.changes > 0);
    any("has a table that records a column generation made for a data directory", &|t, _| t.made_for > 0);
    any("has a ledger holding changes' generations appended after it", &|_, l| l.is_some_and(|l| l.changes > 0));
}

/// `table` with its generation, the eight bytes after its magic and format,
/// set to `generation`; a ledger's sits at the same place in it.
fn at_generation(table: &[u8], generation: u64) -> Vec<u8> {
    let mut t = table.to_vec();
    t[9..17].copy_from_slice(&generation.to_be_bytes());
    t
}

/// `table`, and `ledger` beside it, in a directory of their own under `dir`:
/// the table's path.
fn holding(dir: &Dir, tag: &str, table: &[u8], ledger: Option<&[u8]>) -> PathBuf {
    let at = dir.0.join(tag);
    std::fs::create_dir_all(&at).expect("a directory");
    std::fs::write(at.join(TABLE), table).expect("write the table");
    if let Some(ledger) = ledger {
        std::fs::write(at.join(LEDGER), ledger).expect("write the ledger");
    }
    at.join(TABLE)
}

/// A key table or ledger whose generation, one more at every rewrite, is
/// past any a table reaches: the last a `u64` holds, in the table, in its
/// ledger, and as the generation a restore the table records pending was
/// found at. A server's open numbered the next rewrite one past the table's
/// generation, which overflowed (a panic in a build that checks, a
/// generation wrapped to zero in one that does not), and settling the
/// restore did the same. Each is refused by name, to serve and to read, and
/// the target's rules refuse it too. And a table at the last generation
/// below the limit is read, and refused by name the next time it would be
/// written, since that rewrite would be numbered past it.
#[test]
fn a_crafted_key_table_is_refused_never_a_panic() {
    let seeds = seeds();
    let seed = |name: &str| seeds.iter().find(|s| s.name == name).map(|s| parts(&s.bytes)).expect("the seed");
    let dir = Dir::new("crafted");
    let refused = |tag: &str, table: &[u8], ledger: Option<&[u8]>| {
        let path = holding(&dir, tag, table, ledger);
        let served = FileKeyTable::open(&path).map(|_| ()).expect_err(&format!("{tag}: served"));
        let read = FileKeyTable::open_read_only(&path).map(|_| ()).expect_err(&format!("{tag}: read"));
        for e in [served, read] {
            assert!(e.to_string().contains("not one this build wrote"), "{tag}: {e}");
        }
        assert_eq!(key_table::key_table_decode(&frame(table, ledger)), Ok(key_table::Outcome::default()), "{tag}");
    };
    let (finished, ledger) = seed("a-shred-finished");
    refused("a table at the last generation a u64 holds", &at_generation(finished, u64::MAX), None);
    refused("a table at the limit", &at_generation(finished, engram_log::COUNTER_LIMIT), Some(ledger));
    refused("a ledger at the last generation a u64 holds", finished, Some(&at_generation(ledger, u64::MAX)));

    // A restore found pending, as of the generation its ledger had seen: a
    // table put back from before a shred, opened by a server.
    let (live, newer) = seed("a-table-put-back-from-before-a-shred");
    let put_back = holding(&dir, "put back", live, Some(newer));
    drop(FileKeyTable::open(&put_back).expect("a table put back opens"));
    let restored = std::fs::read(&put_back).expect("the table as the open wrote it");
    // As of the generation the ledger reads at: its last appended change's.
    let seen = [&[1u8][..], &ledger_fields(newer).generation.to_be_bytes()[..]].concat();
    let at: Vec<usize> =
        restored.windows(seen.len()).enumerate().filter(|(_, w)| *w == seen.as_slice()).map(|(i, _)| i).collect();
    assert_eq!(at.len(), 1, "the restore pending, as of the ledger's generation, once in the table");
    let mut pending = restored;
    pending[at[0] + 1..at[0] + 9].copy_from_slice(&u64::MAX.to_be_bytes());
    let ledger_now = std::fs::read(put_back.with_file_name(LEDGER)).expect("the ledger");
    refused("a restore pending as of the last generation a u64 holds", &pending, Some(&ledger_now));

    // At the last generation below the limit: read, served while nothing is
    // written, and refused by name where a rewrite must be.
    let last = at_generation(finished, engram_log::COUNTER_LIMIT - 1);
    let path = holding(&dir, "the last", &last, None);
    FileKeyTable::open_read_only(&path).expect("a table at the last generation below the limit reads");
    let e = FileKeyTable::open(&path).map(|_| ()).expect_err("a table at the last generation was written again");
    assert!(e.to_string().contains("the last generation a key table reaches"), "{e}");
    assert_eq!(key_table::key_table_decode(&frame(&last, None)), Ok(key_table::Outcome { opened: true }));
    let short = holding(&dir, "one short", &at_generation(finished, engram_log::COUNTER_LIMIT - 2), None);
    drop(FileKeyTable::open(&short).expect("a table one rewrite short of the last serves"));
    let table = std::fs::read(&short).expect("the table as the open wrote it");
    assert_eq!(table[9..17], (engram_log::COUNTER_LIMIT - 1).to_be_bytes(), "written at the last generation");
    let served = FileKeyTable::open(&short).expect("a table at the last generation serves while it is not written");
    let e = served.record_sealed_directory("/srv/engram/more").expect_err("a table at the last generation was written");
    assert!(e.to_string().contains("the last generation a key table reaches"), "{e}");
}

/// Writes `fuzz/corpus/key_table_decode/*.seed` from the seeds above, and
/// removes any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-keystore --test fuzz_seeds -- --ignored write_the_key_table_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_key_table_fuzz_seeds() {
    let seeds = seeds();
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !seeds.iter().any(|s| s.name == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for seed in &seeds {
        std::fs::write(corpus().join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
