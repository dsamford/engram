#![allow(clippy::disallowed_methods)] // Files and directories of the test's own.
//! A COPY OF THE KEYSTORE DOES NOT GO OUT OF DATE WITHOUT A WORD. Each key that
//! is made, a tenant's first or a rotation's next, is named in the log as one no
//! older copy holds, with nothing of the key; and the metrics and the list a
//! start prints count the keys newer than the last copy that was verified, or
//! say that none is known.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_observe::log::{Level, LogSink, set_sink};
use engram_server::at_rest::{backup_stamp, prepare, record_proof, verify_backup, weakened};
use engram_server::config::SecurityConfig;
use engram_server::metrics::render;
use engram_store::{Store, StoredValue};

/// The log sink and the metrics are the process's: one test at a time.
static ALONE: Mutex<()> = Mutex::new(());

#[derive(Default)]
struct Kept(Mutex<Vec<String>>);

impl LogSink for Kept {
    fn log(&self, _: Level, line: &str) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push(line.to_string());
    }
}

impl Kept {
    /// The lines said of new keys since the last look.
    fn of_new_keys(&self) -> Vec<String> {
        let all = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        all.into_iter().filter(|l| l.contains("[engram-keys]")).collect()
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let r = std::env::temp_dir().join(format!("engram-copy-old-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        for d in ["conf", "data", "backup"] {
            std::fs::create_dir_all(r.join(d)).expect("dir");
        }
        Dir(r)
    }

    fn config(&self) -> SecurityConfig {
        let lit = |p: &str| format!("'{}'", self.0.join(p).display());
        SecurityConfig::parse(&format!(
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n",
            lit("conf/keystore"),
            lit("conf/unlock"),
        ))
        .expect("it parses")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write(store: &Store, realm: u32) {
    let graph = KeyPrefix { realm: Realm(realm), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) };
    store.put(&graph, b"k", StoredValue::Plain(b"v".to_vec())).expect("put");
}

fn copy_of_the_keys(root: &Path) {
    for f in ["keystore", "keystore.table"] {
        std::fs::copy(root.join("conf").join(f), root.join("backup").join(f)).expect("copy");
    }
}

/// The gauge's line, label and value.
fn gauge(store: &Store) -> (String, u64) {
    let text = render(Some(store));
    let line = text
        .lines()
        .find(|l| l.starts_with("engram_keys_newer_than_verified_copy{"))
        .expect("the gauge")
        .to_string();
    let n = line.rsplit(' ').next().and_then(|n| n.parse().ok()).expect("a number");
    (line, n)
}

#[test]
fn every_new_key_is_named_and_counted_until_a_copy_that_holds_it_is_verified() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let log = Arc::new(Kept::default());
    let before = set_sink(Some(Arc::clone(&log) as Arc<dyn LogSink>));
    let root = Dir::new("each");
    let (sec, data) = (root.config(), root.0.join("data"));
    let keys = sec.keys.as_ref().expect("keys");
    let at_rest = prepare(&sec, &data).expect("prepare").at_rest.expect("on");
    let store = Store::with_at_rest(Arc::clone(&at_rest));

    // A tenant's first keys.
    log.of_new_keys();
    write(&store, 7);
    let said = log.of_new_keys();
    assert!(said.iter().any(|l| l.contains("realm 7") && l.contains("made before now")), "a first key was made without a word: {said:?}");
    write(&store, 7);
    assert_eq!(log.of_new_keys(), Vec::<String>::new(), "said again where no key was made");
    // No copy is known of: every live key is counted.
    let (line, all) = gauge(&store);
    assert!(line.contains("none known") && all >= 3, "{line}");

    // A copy, verified as the command does.
    std::thread::sleep(Duration::from_millis(5));
    copy_of_the_keys(&root.0);
    let began = engram_server::unix_ms();
    verify_backup(&root.0.join("backup/keystore"), keys).expect("the copy is whole");
    std::fs::write(backup_stamp(&keys.keystore), began.to_string()).expect("the stamp");
    let (line, newer) = gauge(&store);
    assert!(line.contains("\"verified\"") && newer == 0, "a whole copy is told to lack keys: {line}");
    assert!(weakened(&sec, &data, None, Some(at_rest.ring())).is_empty(), "a start complains of a whole copy");

    // The schedule's rotation: named, counted, and said at the next start.
    std::thread::sleep(Duration::from_millis(5));
    at_rest.rotate(Realm(7)).expect("rotated");
    let said = log.of_new_keys();
    assert!(said.iter().any(|l| l.contains("realm 7 epoch 2")), "a rotation's key was made without a word: {said:?}");
    let (line, newer) = gauge(&store);
    assert_eq!(newer, 1, "a verified copy is taken to hold a key made after it: {line}");
    let list = weakened(&sec, &data, None, Some(at_rest.ring()));
    assert!(
        list.len() == 1 && list[0].contains("1 live key(s) are in no copy") && list[0].contains("the schedule makes the next at 20"),
        "a start says nothing of the key no copy holds: {list:?}"
    );
    assert!(verify_backup(&root.0.join("backup/keystore"), keys).expect_err("the copy is old").contains("realm 7 epoch 2"));

    // Many at once: some by name, then that there are more, and no more lines.
    // Two minutes at most, should one end meanwhile.
    for realm in 100..160 {
        write(&store, realm);
    }
    let said = log.of_new_keys();
    assert!(said.len() <= 2 * 17 && said.iter().any(|l| l.contains("more new keys")), "{} lines: {said:?}", said.len());
    set_sink(before);
}

/// A key asked for before a copy was proven, and in the table only after: its row
/// says the earlier time, and the copy lacks it all the same. And what one ring
/// counted is no answer of the next over the same table.
#[test]
fn the_count_is_of_the_keys_a_copy_lacks_whenever_they_were_asked_for() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let root = Dir::new("meanwhile");
    let (sec, data) = (root.config(), root.0.join("data"));
    let keys = sec.keys.as_ref().expect("keys");
    let opened = || {
        let at_rest = prepare(&sec, &data).expect("prepare").at_rest.expect("on");
        (Store::with_at_rest(Arc::clone(&at_rest)), at_rest)
    };
    let (store, at_rest) = opened();
    write(&store, 7);
    copy_of_the_keys(&root.0);
    let began = engram_server::unix_ms();
    let proof = verify_backup(&root.0.join("backup/keystore"), keys).expect("the copy is whole");
    record_proof(&keys.keystore, began, &proof).expect("the stamp");
    assert_eq!(gauge(&store).1, 0, "a whole copy is told to lack keys");
    assert!(weakened(&sec, &data, None, Some(at_rest.ring())).is_empty(), "a start complains of a whole copy");

    at_rest.ring().provision(Realm(8), began - 1_000).expect("a key");
    let (line, newer) = gauge(&store);
    assert!(line.contains("\"verified\"") && newer == 1, "a key made as the copy was proven is taken to be in it: {line}");
    drop((store, at_rest));

    // Counted as it opens; then a key is made, and nobody asks before it closes.
    let (store, at_rest) = opened();
    assert_eq!(gauge(&store).1, 1);
    at_rest.rotate(Realm(7)).expect("rotated");
    drop((store, at_rest));
    let (store, _at_rest) = opened();
    assert_eq!(gauge(&store).1, 2, "another ring's count was given");
}

/// A stamp says how many keys it names: one that ends before them records nothing,
/// wherever it ends. A moment alone, as 0.3.1 writes it, goes by when a key was made.
#[test]
fn a_stamp_that_was_cut_is_no_proof_and_a_moment_alone_goes_by_the_time() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let root = Dir::new("cut");
    let (sec, data) = (root.config(), root.0.join("data"));
    let keys = sec.keys.as_ref().expect("keys");
    let at_rest = prepare(&sec, &data).expect("prepare").at_rest.expect("on");
    let store = Store::with_at_rest(Arc::clone(&at_rest));
    write(&store, 7);
    let (_, all) = gauge(&store);
    std::thread::sleep(Duration::from_millis(5));
    copy_of_the_keys(&root.0);
    let began = engram_server::unix_ms();
    let proof = verify_backup(&root.0.join("backup/keystore"), keys).expect("the copy is whole");
    let stamp = backup_stamp(&keys.keystore);
    record_proof(&keys.keystore, began, &proof).expect("the stamp");
    let whole = std::fs::read_to_string(&stamp).expect("it was written");
    let (line, newer) = gauge(&store);
    assert!(line.contains("\"verified\"") && newer == 0, "the control, a whole stamp: {line}");
    assert!(proof.proven.len() > 1, "the control: there is more than one name to lose");

    for end in 0..whole.len() {
        std::fs::write(&stamp, &whole[..end]).expect("cut");
        let (line, newer) = gauge(&store);
        assert!(
            line.contains("none known") && newer == all,
            "a stamp that was cut is taken for a proof, at {end} of {}: {line}",
            whole.len()
        );
        let said = weakened(&sec, &data, None, Some(at_rest.ring()));
        assert_eq!(said.len(), 1, "a start says nothing where a stamp was cut at {end}: {said:?}");
    }

    std::fs::write(&stamp, began.to_string()).expect("a moment alone");
    let (line, newer) = gauge(&store);
    assert!(line.contains("\"verified\"") && newer == 0, "a moment alone isn't read: {line}");
    assert!(weakened(&sec, &data, None, Some(at_rest.ring())).is_empty(), "a start complains of a whole copy");
    std::thread::sleep(Duration::from_millis(5));
    at_rest.rotate(Realm(7)).expect("rotated");
    assert_eq!(gauge(&store).1, 1, "a key made after that moment isn't counted");
}

/// The last stamp stands until the next is whole beside it: under a second name it
/// is still what it was. And a stamp takes the place of one that is there.
#[test]
fn a_stamp_is_put_in_the_place_of_the_last_and_never_written_over_it() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let root = Dir::new("placed");
    let sec = root.config();
    let keys = sec.keys.as_ref().expect("keys");
    let _at_rest = prepare(&sec, &root.0.join("data")).expect("prepare").at_rest.expect("on");
    copy_of_the_keys(&root.0);
    let proof = verify_backup(&root.0.join("backup/keystore"), keys).expect("the copy is whole");
    let (stamp, last) = (backup_stamp(&keys.keystore), root.0.join("backup/last"));
    let names = || {
        let mut names: Vec<_> =
            std::fs::read_dir(root.0.join("conf")).expect("the keys").map(|e| e.expect("an entry").file_name()).collect();
        names.sort();
        names
    };
    record_proof(&keys.keystore, 1_000, &proof).expect("the first");
    let first = std::fs::read(&stamp).expect("it was written");
    std::fs::hard_link(&stamp, &last).expect("a second name");
    let before = names();
    record_proof(&keys.keystore, 2_000, &proof).expect("the next, over the first");
    assert_ne!(std::fs::read(&stamp).expect("it was written"), first, "the next was not recorded");
    assert_eq!(std::fs::read(&last).expect("it is there"), first, "the last stamp was written over in its place");
    assert_eq!(names(), before, "a file is left beside it");
}

#[test]
fn a_ring_whose_table_is_in_memory_has_no_copies_to_speak_of() {
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let log = Arc::new(Kept::default());
    let before = set_sink(Some(Arc::clone(&log) as Arc<dyn LogSink>));
    let rng = Arc::new(SystemKeyRng::new());
    let ring = KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [7; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    );
    ring.provision(Realm(1), 1).expect("a key");
    set_sink(before);
    assert_eq!(log.of_new_keys(), Vec::<String>::new());
}
