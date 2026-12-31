//! Encryption at rest for the data directory (security milestone §6.4): the
//! decision, the keys, and the marker that makes it one-way.
//!
//! **On by default for a fresh data directory.** A directory that already
//! holds plaintext keeps working untouched until the configuration opts it in
//! (`at_rest = true` under `[encryption]`); from then on every new write is
//! sealed, and compaction seals the rest as it rewrites them. A directory that
//! has ever been encrypted carries a marker, and refuses to be served with
//! encryption turned off: its sealed values would not open, and its new ones
//! would be written in the clear beside them.
//!
//! **The opt-in adopts what the directory holds** (remediation plan M20). A
//! sealed store refuses a value in the clear and a file written without its
//! keys — a writer without the keys could have put either there — so the one
//! boot that opts a directory in tells the store to adopt its history
//! ([`engram_store::AtRest::set_opting_in`]): the log is closed off with an
//! adoption beacon, and a paged directory's segment files are rewritten under
//! the keys. The marker is written only after that open returns
//! ([`complete_opt_in`]), so a crash before the adoption is durable leaves a
//! directory that is opted in again at the next boot, never a sealed one that
//! refuses its own history.
//!
//! **The key table records the marker too** (remediation plan L6). The marker
//! is a file in the data directory, and a writer without the keys can delete
//! it; without it a boot took the directory for one never encrypted, and
//! served it in plaintext or opted it in again, adopting whatever that writer
//! had put there. So a directory, once sealed, is also recorded — by its
//! canonical path — in the key table beside its keys, where a writer to the
//! directory alone cannot reach. A boot that finds the marker gone from a
//! directory the table records, and the directory holding data, refuses it by
//! name under every setting. A directory marked before the record existed is
//! recorded at its next sealed boot.
//!
//! **A moved directory is known by its files.** The record names the path a
//! directory was encrypted at, so one moved or copied to another path, its
//! marker deleted, is not in it. Its files say what it is wherever it is: a
//! segment file hashed under a sealed store's integrity key, or a keyed
//! beacon or a value sealed at rest in its write-ahead log, none of which a
//! writer without the keys can make, nor remove without what the directory
//! holds ([`engram_store::sealed_at_rest_evidence`]). A directory that holds
//! data, carries no marker and shows any of them is refused by name under
//! every setting — unless the key table records its opt-in begun at this
//! path: the boot that opts a directory in records that before its store
//! adopts what it holds, so a crash before the marker leaves the directory
//! to be opted in again, as it always was.
//!
//! **The keys** are the keystore's. With no `[keys]` configured, one is
//! generated beside the data directory — never inside it — and the boot says,
//! as a weakened default, that its unlock file shares the data's filesystem:
//! that still protects a copy of the data directory, a backup of it, or a
//! replica's files, but not a stolen disk that carries both. For a paged
//! store whose write-ahead log is kept apart, the line also names the log's
//! directory and says whether the unlock file shares its filesystem. A production
//! server configures `[keys]` with split unlock or OpenBao, and
//! `profile = "production"` refuses to generate one (remediation plan M22).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_store::AtRest;

use crate::config::{ConfigError, KeySettings, Profile, SecurityConfig, UnlockSetting};

/// The marker a data directory that has been encrypted at rest carries.
pub const MARKER: &str = "encrypted-at-rest";

/// The line a marker carries for a directory whose values are sealed under
/// keys per namespace (remediation plan NEW-3). A marker without it was
/// written by a build from before them, whose values are sealed under their
/// tenants' keys and open under none of this build's: such a directory is
/// refused at the boot, by name, rather than at the first value it reads.
const MARKER_FORMAT: &str = "format 2: values sealed under keys per namespace";

/// The file in a data directory that witnesses the generation of its key
/// table (the R4 review's F157.b): beside the marker, where a copy of the
/// keys directory does not reach ([`engram_keystore::FileKeyTable::witness`]).
pub const KEY_TABLE_WITNESS: &str = "key-table-witness";

/// The file `engram-server restore` writes into the directory it restores
/// (L-2613): its first start takes the key table as restored, whatever the
/// table shows, unless OpenBao shows it current (`honour_restore_owed`).
pub const KEY_TABLE_RESTORE_OWED: &str = "key-table-restore-owed";

/// The domain the witness's MAC is computed under, inside the store's
/// integrity key: apart from the log's beacons, a backup's manifest and every
/// segment hash, so none can stand for another.
const WITNESS_MAC_DOMAIN: &[u8] = b"engram-key-table-witness-v1\0";

/// The stamp beside a live keystore that records its backup's last
/// successful verification (unix milliseconds).
pub fn backup_stamp(keystore: &Path) -> PathBuf {
    keystore.with_extension("backup-verified")
}

/// The stamp beside a live keystore that records when its root was last
/// rotated (unix milliseconds): the clock `[keys] root_rotation_days`
/// measures (remediation plan M25). The keystore's file format records no
/// time, so the schedule keeps its own.
pub fn root_stamp(keystore: &Path) -> PathBuf {
    keystore.with_extension("root-rotated")
}

/// The word a stamp that names its keys begins with. One without it is a moment
/// alone.
const PROVEN: &str = "proven ";

/// Record beside `keystore` ([`backup_stamp`]) the verification of a copy that
/// began at `began_ms` and found `report`: that moment and the number of keys on
/// the first line, and each key the copy was proven to hold on one of its own.
/// Written beside the last one, synced, and put in its place: the stamp is the one
/// verification's or the other's, whole.
pub fn record_proof(keystore: &Path, began_ms: u64, report: &BackupReport) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut said = format!("{PROVEN}{began_ms} {}\n", report.proven.len());
    for key in &report.proven {
        said.push_str(key);
        said.push('\n');
    }
    let stamp = backup_stamp(keystore);
    let beside = stamp.with_extension("backup-verified.new");
    let placed = std::fs::File::create(&beside)
        .and_then(|mut f| {
            f.write_all(said.as_bytes())?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&beside, &stamp));
    if let Err(e) = placed {
        let _ = std::fs::remove_file(&beside);
        return Err(e);
    }
    engram_log::sync_parent_dir(&stamp)
}

/// What a stamp says of the last copy that was proven whole.
struct Proof<'a> {
    began_ms: u64,
    /// The keys it was found to hold; `None` where the stamp is a moment alone.
    keys: Option<std::collections::BTreeSet<&'a str>>,
}

/// The proof `stamp` records. One that does not hold every line its first one
/// counts, or ends within a line, is none.
fn proof_in(stamp: &str) -> Option<Proof<'_>> {
    let Some(ours) = stamp.strip_prefix(PROVEN) else {
        return Some(Proof { began_ms: stamp.trim().parse().ok()?, keys: None });
    };
    let (first, names) = ours.split_once('\n')?;
    let (began, count) = first.split_once(' ')?;
    let ended = names.is_empty() || names.ends_with('\n');
    if !ended || names.lines().count() != count.parse::<usize>().ok()? {
        return None;
    }
    Some(Proof { began_ms: began.parse().ok()?, keys: Some(names.lines().collect()) })
}

/// How many live keys of `ring` the last copy of its keystore that was proven
/// whole ([`backup_stamp`]) lacks, and when that was. With none proven, `None`
/// and every live key: a copy made by hand can't be seen. By the keys the copy
/// was found to hold, not by when each was made: a key's row says when it was
/// asked for, and a key manager may answer long after. A stamp that names no key
/// goes by that time. The table is walked again only once a key was made or
/// destroyed, or a copy proven.
pub fn keys_newer_than_a_copy(ring: &engram_crypto::KeyRing) -> Result<(Option<u64>, u64), engram_crypto::KeyError> {
    let table = ring.table_file().map(Path::to_path_buf).unwrap_or_default();
    // The table and the stamp lie beside the keystore, under its name.
    let stamp = std::fs::read_to_string(backup_stamp(&table)).unwrap_or_default();
    let proof = proof_in(&stamp);
    let held = |id: engram_crypto::KeyId, made_ms: u64| match &proof {
        None => false,
        Some(Proof { began_ms, keys: None }) => made_ms < *began_ms,
        Some(Proof { keys: Some(names), .. }) => names.contains(id.to_string().as_str()),
    };
    let newer = ring.keys_no_copy_holds(*blake3::hash(stamp.as_bytes()).as_bytes(), &held)?;
    Ok((proof.map(|p| p.began_ms), newer))
}

/// What verifying a keystore backup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupReport {
    /// Realms with a key row.
    pub realms: usize,
    /// Live keys, every one of which was unwrapped.
    pub live: usize,
    /// Of those, the keys OpenBao wraps, unwrapped through it.
    pub remote: usize,
    /// Destroyed keys — tombstones, which is what a shred leaves.
    pub destroyed: usize,
    /// The live keys' names: a realm, a namespace and a generation each, and
    /// nothing of a key.
    pub proven: Vec<String>,
}

/// Prove a backed-up keystore — the keystore file and its key table beside it
/// — recovers EVERY key the live table `keys` names holds, without starting
/// a server or touching a data directory (security milestone §6.1;
/// remediation plan M21). A backup that has never been opened is a hope, not
/// a backup: lose the unlock material or the table and every encrypted realm
/// is gone, by design.
///
/// The backup is opened with the live keys' unlock material, and every live
/// key — each realm's own and its namespaces' — must be in the backup's table
/// and unwrap from it to the live key itself: a copy that unwraps everything
/// it holds proves nothing about a realm made, or a generation rotated, after
/// it was taken. A row OpenBao wraps — every row, with `custodian = "bao"`,
/// or a realm under a customer-held key — is unwrapped through OpenBao. The
/// live keystore and its table are refused as their own backup. Both tables
/// are read only, so this runs beside the server that holds the live one.
pub fn verify_backup(backup: &Path, keys: &KeySettings) -> Result<BackupReport, String> {
    use engram_keystore::{FileKeyTable, Keystore};
    let table_path = backup.with_extension("table");
    let live_table_path = keys.keystore.with_extension("table");
    for (copy, live, what) in [(backup, keys.keystore.as_path(), "keystore"), (&table_path, &live_table_path, "key table")] {
        if engram_keystore::same_file(copy, live).unwrap_or(false) {
            return Err(format!(
                "{} is the live {what}, not a backup of it: verify the copy kept apart from it — a \
                 backup that is the live file is lost with it",
                copy.display()
            ));
        }
    }
    let local = matches!(keys.custodian, crate::config::KeyCustodian::Keystore);
    if local && !backup.is_file() {
        return Err(format!("no keystore at {}", backup.display()));
    }
    if !table_path.is_file() {
        return Err(format!(
            "no key table beside the keystore (expected {}): the keystore alone unwraps nothing",
            table_path.display()
        ));
    }
    // Read only: verifying a backup changes nothing in it.
    let copy_table = || FileKeyTable::open_read_only(&table_path);
    prove(keys, |source| Keystore::open(backup, source, None), copy_table)
}

/// [`verify_backup`] of a copy read from standard input
/// ([`crate::key_copy`]), held in memory alone: the same proof against the same
/// live keys. That it is no copy at all but the live files themselves can't be
/// seen here.
pub fn verify_copy(copy: &crate::key_copy::KeyCopy, keys: &KeySettings) -> Result<BackupReport, String> {
    let missing = |what: &str| format!("the archive on standard input holds no `{what}`, and a copy of the keys is both files");
    let (keystore, table) = names_of(keys);
    let rows = copy.table.as_ref().ok_or_else(|| missing(&table))?;
    if copy.keystore.is_none() && matches!(keys.custodian, crate::config::KeyCustodian::Keystore) {
        return Err(missing(&keystore));
    }
    let roots = copy.keystore.as_ref().map_or(&[][..], |k| k.as_slice());
    prove(
        keys,
        |source| engram_keystore::Keystore::open_copy(roots, source),
        || engram_keystore::FileKeyTable::of_copy(rows),
    )
}

/// What the live keystore and its key table are called, and so their copies.
pub fn names_of(keys: &KeySettings) -> (String, String) {
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    (name(&keys.keystore), name(&keys.keystore.with_extension("table")))
}

/// The proof both roads end in: every live key of `keys` is in the copy and
/// unwraps from it to the live key itself. `copy` opens the copy's keystore with
/// the live unlock material, asked only where a keystore holds the root.
fn prove(
    keys: &KeySettings,
    copy: impl FnOnce(&engram_keystore::UnlockSource) -> Result<engram_keystore::Keystore, engram_keystore::KeystoreError>,
    copy_table: impl FnOnce() -> Result<engram_keystore::FileKeyTable, engram_crypto::KeyError>,
) -> Result<BackupReport, String> {
    use engram_crypto::{Custodian, KeyRng, SystemKeyRng};
    use engram_keystore::{FileKeyTable, Keystore};
    let live_table_path = keys.keystore.with_extension("table");
    if !live_table_path.is_file() {
        return Err(format!(
            "no live key table at {}: a backup is proven against the live keys it must recover, \
             and [keys] names none there",
            live_table_path.display()
        ));
    }
    let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
    let (remote, tenants) = crate::bao::custodians(keys)?;
    // The backup's custodian first, then the live one's: with OpenBao holding
    // the root, the one custodian unwraps both.
    let (from_backup, from_live): (Arc<dyn Custodian>, Arc<dyn Custodian>) = match remote {
        Some(c) => (Arc::clone(&c), c),
        None => {
            let source = crate::audit::unlock_source(&keys.unlock)?;
            let copy =
                copy(&source).map_err(|e| format!("the keystore does not open with the unlock material given: {e}"))?;
            let live = Keystore::open(&keys.keystore, &source, None).map_err(|e| {
                format!("the live keystore {} does not open with the unlock material given: {e}", keys.keystore.display())
            })?;
            (Arc::new(copy.custodian(Arc::clone(&rng))), Arc::new(live.custodian(rng)))
        }
    };
    let copy_table = copy_table().map_err(|e| format!("the key table: {e}"))?;
    // Read only: it takes no lock a live server could be holding.
    let live_table = FileKeyTable::open_read_only(&live_table_path)
        .map_err(|e| format!("the live key table {}: {e}", live_table_path.display()))?;
    let with = |first: Arc<dyn Custodian>| {
        let mut all = vec![first];
        all.extend(tenants.iter().cloned());
        all
    };
    let proof = engram_keystore::prove_backup(&live_table, &with(from_live), &copy_table, &with(from_backup))?;
    Ok(BackupReport {
        realms: proof.realms,
        live: proof.live,
        remote: proof.remote,
        destroyed: proof.destroyed,
        proven: proof.proven.iter().map(ToString::to_string).collect(),
    })
}

/// Whether `dir` already holds data: a segment file, or a WAL with a
/// complete commit — beside the data, or where its marker says it was kept
/// ([`engram_log::wal_path`]). A marker that cannot be read is taken as data:
/// a log whose location is unknown is not a log that is empty. The log is
/// read only as far as its first complete commit
/// ([`engram_log::Wal::holds_a_commit`]): every boot asks this.
pub fn holds_data(dir: &Path) -> bool {
    let Ok(wal) = engram_log::wal_path(dir) else {
        return true;
    };
    if engram_log::Wal::holds_a_commit(&wal) == Some(true) {
        return true;
    }
    std::fs::read_dir(dir).is_ok_and(|rd| {
        rd.flatten().any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("seg-") && n.ends_with(".seg"))
        })
    })
}

/// Where the keys go when no `[keys]` is configured: `DIR.keys/`, a directory
/// BESIDE the data directory — the one `--data-dir .` names, not inside it —
/// so a copy of the data directory never carries them.
pub fn default_keys(dir: &Path) -> KeySettings {
    let keys: PathBuf = crate::config::beside_data(dir, "keys");
    KeySettings {
        keystore: keys.join("keystore"),
        unlock: UnlockSetting::File(keys.join("unlock")),
        allow_colocated_unlock: true,
        verify_backup_within_days: 30,
        rotate_every_days: 90,
        root_rotation_days: 0,
        column_rotation_days: 0,
        bookmark_rotation_days: 90,
        custodian: crate::config::KeyCustodian::Keystore,
        max_resident_keys: crate::config::DEFAULT_MAX_RESIDENT_KEYS,
        tenants: Vec::new(),
        bao: None,
    }
}

/// What a boot decided.
pub struct Decision {
    /// Encryption at rest, when it is on.
    pub at_rest: Option<Arc<AtRest>>,
    /// Lines the boot reports: that it was turned on over plaintext. What it
    /// weakens — a keystore beside the data, a directory left in the clear —
    /// is not here but in [`weakened`] and [`plaintext_weakened`], which the
    /// boot puts in its one list of weakened defaults.
    pub notices: Vec<String>,
    /// Sealing was turned on for a directory that already held data, whose
    /// values stay in the clear until rewritten (the review of #28). Its
    /// store adopts what it holds at this open, and the directory's marker is
    /// written once it has ([`complete_opt_in`]).
    pub held_plaintext: bool,
}

/// Decide encryption at rest for the data directory `dir`, and open its key
/// ring when it is on. Refuses a directory that was encrypted and is now asked
/// to serve in plaintext. For a paged store whose write-ahead log is beside
/// its data; a paged store's log kept apart is [`prepare_with_log_dir`]'s,
/// and a `--data-dir` store's, which is never checkpointed,
/// [`prepare_resident`]'s.
pub fn prepare(sec: &SecurityConfig, dir: &Path) -> Result<Decision, String> {
    prepare_with_log_dir(sec, dir, None)
}

/// [`prepare`] for a paged store whose write-ahead log is kept in `wal_dir`
/// (`--wal-dir`, `wal_dir`), when it is. The log holds sealed values as the
/// segments do, so unlock material is refused on its filesystem as on the
/// data's (`refuse_unlock_beside_the_log`). A `wal_dir` that is `dir` itself
/// keeps the log beside the data, and is taken as none.
pub fn prepare_with_log_dir(sec: &SecurityConfig, dir: &Path, wal_dir: Option<&Path>) -> Result<Decision, String> {
    decide(sec, dir, wal_dir, false)
}

/// [`prepare`] for a store with no paged directory — `--data-dir`, the
/// library's durable storage — whose write-ahead log is its whole history
/// and is never checkpointed. Switched to encryption at rest, such a
/// directory keeps the records from before the switch in the clear in that
/// log for good, so the production profile refuses the switch, by
/// [`PLAINTEXT_LOG`], before anything in the directory or beside it changes
/// (ledger L-798, the owner's decision of 2026-10-17). Elsewhere the boot
/// says what the log keeps, with the count, at every boot
/// ([`plaintext_log_weakened`]).
pub fn prepare_resident(sec: &SecurityConfig, dir: &Path) -> Result<Decision, String> {
    decide(sec, dir, None, true)
}

/// What the production profile refuses, by name, of a `--data-dir`
/// directory whose write-ahead log keeps records from before its switch to
/// encryption at rest in the clear ([`prepare_resident`], and the boot), and
/// what the boot's weakened default names elsewhere
/// ([`plaintext_log_weakened`]).
pub const PLAINTEXT_LOG: &str = "a --data-dir write-ahead log that keeps plaintext from before encryption at rest";

/// Why the production profile refuses [`PLAINTEXT_LOG`], and what to do: in
/// the binary's terms and the library's, which refuses the same directory.
pub const PLAINTEXT_LOG_WHY: &str = "a --data-dir directory's write-ahead log, as a library's durable one's \
     (Options::durable), is its whole history and is never checkpointed, so it keeps every record from before the \
     switch to encryption at rest in the clear for good, where a copied disk, a backup or a replica reads them. Serve \
     the directory as a paged one (--paged-dir, or the library's Options::paged), whose checkpoints drop them, or \
     rebuild it into a fresh directory";

/// The production profile's refusal, as a server boots, of a store whose
/// write-ahead log is never checkpointed and keeps `records` records from
/// before its directory was switched to encryption at rest, their values in
/// the clear ([`PLAINTEXT_LOG`]): a directory switched before, or by a path
/// that did not refuse the switch ([`prepare_resident`]). The boot's error
/// carries it, so the binary refuses it as it refuses every setting the
/// profile does, said as they are and with exit status 2, and a library's
/// program reads it in the open's error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaintextLogRefused {
    /// The records the log keeps with a value in the clear
    /// ([`engram_store::Store::log_records_in_the_clear`]).
    pub records: u64,
}

impl std::fmt::Display for PlaintextLogRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "profile = \"production\" refuses {PLAINTEXT_LOG} ({} record(s) of it hold a value in the clear): \
             {PLAINTEXT_LOG_WHY}",
            self.records
        )
    }
}

impl std::error::Error for PlaintextLogRefused {}

/// [`prepare_with_log_dir`] and [`prepare_resident`]: `resident` for a store
/// whose log is never checkpointed.
fn decide(sec: &SecurityConfig, dir: &Path, wal_dir: Option<&Path>, resident: bool) -> Result<Decision, String> {
    // Before a keystore is generated beside the data, which the production
    // profile refuses (remediation plan M22).
    sec.check_profile().map_err(|e| e.to_string())?;
    let marked = dir.join(MARKER).exists();
    if marked {
        let marker = std::fs::read_to_string(dir.join(MARKER)).map_err(|e| format!("{}: {e}", dir.join(MARKER).display()))?;
        if !marker.lines().any(|l| l.trim() == MARKER_FORMAT) {
            return Err(format!(
                "refusing to serve {}: it was encrypted by a build from before keys per namespace, whose \
                 values are sealed under its tenants' keys, and this build opens none of them. Re-create \
                 the directory with this build (no release wrote one)",
                dir.display()
            ));
        }
    }
    let fresh = !holds_data(dir);
    if !marked {
        refuse_a_recorded_directory_without_its_marker(sec, dir, fresh)?;
    }
    let mut notices = Vec::new();
    let on = match sec.at_rest {
        Some(false) if marked => {
            return Err(format!(
                "refusing to serve {} with encryption at rest off: the directory has been \
                 encrypted, so its sealed values would not open and new ones would be written \
                 in the clear beside them",
                dir.display()
            ));
        }
        Some(on) => on,
        None => marked || fresh,
    };
    if !on {
        // `at_rest = false` the profile refused as the file was read; a
        // directory that already holds plaintext is found here, before its
        // store is opened (the R4 review's F185).
        if sec.profile == Profile::Production {
            return Err(format!(
                "{}: {}",
                dir.display(),
                ConfigError::Profile {
                    setting: "encryption.at_rest unset over a directory that holds plaintext",
                    why: "its values would stay readable on disk, and every new one would be written in the \
                          clear beside them. Set at_rest = true under [encryption]: every new write is then \
                          sealed, and the boot adopts what the directory holds before it serves. In --data-dir \
                          mode, as for a library's durable directory (Options::durable), the profile refuses that \
                          too, since the records from before the switch would stay in the clear in its write-ahead \
                          log, which is never checkpointed: serve the directory as a paged one (--paged-dir, or \
                          the library's Options::paged), or rebuild it",
                }
            ));
        }
        // Left in the clear, which the boot says in its one list of weakened
        // defaults ([`plaintext_weakened`]), not here.
        return Ok(Decision { at_rest: None, notices, held_plaintext: false });
    }
    // Switched now, a --data-dir directory's log would keep what it holds in
    // the clear for good: refused under the production profile before a key
    // is opened or the opt-in recorded, so the directory is left as it was.
    if resident && !marked && !fresh && sec.profile == Profile::Production {
        return Err(format!(
            "{}: {}",
            dir.display(),
            ConfigError::Profile {
                setting: PLAINTEXT_LOG,
                why: PLAINTEXT_LOG_WHY,
            }
        ));
    }
    let keys = match &sec.keys {
        Some(k) => k.clone(),
        None => {
            let k = default_keys(dir);
            // The keys directory is its owner's alone: it holds the keystore,
            // its unlock file and the key table (remediation plan M17). One
            // a build before made open to others is closed to its owner.
            if let Some(parent) = k.keystore.parent() {
                engram_keystore::create_or_close_dir_owner_only(parent, "the keys directory")?;
            }
            k
        }
    };
    // Before the keys open, which a first boot makes the unlock file for.
    // A log beside the data is on the data's filesystem, which the keystore
    // compares unlock material with as the keys open, and refuses by name.
    if let Some(w) = kept_apart(dir, wal_dir) {
        refuse_unlock_beside_the_log(&keys, dir, w)?;
    }
    let ring = crate::audit::open_ring(&keys, Some(dir))?;
    let held_plaintext = !marked && !fresh;
    if held_plaintext {
        // Recorded before the store adopts what the directory holds, from
        // when its files show what a store sealed at rest writes: a crash
        // before the marker leaves a directory the next boot opts in again
        // here, rather than refuse as one whose marker was deleted.
        record_opt_in(&ring, dir)?;
        notices.push(format!(
            "encryption at rest turned ON for {}, which already holds plaintext: every new \
             write is sealed, and this boot adopts what the directory holds before it serves — \
             its WAL is closed off with a keyed beacon, and in --paged-dir mode its segment \
             files are rewritten under the keys; what was written before stays in the clear in \
             the WAL in --data-dir mode",
            dir.display()
        ));
    }
    // A fresh directory is marked now: there is nothing in it to adopt. One
    // that holds plaintext is marked once its store has adopted it — the
    // marker is what makes every later open refuse what is not sealed.
    if !marked && !held_plaintext {
        write_marker(dir)?;
    }
    // And recorded beside its keys, after the marker: a crash between the
    // two leaves a marked directory, which the next boot records. So is one
    // marked by a build from before the record.
    if !held_plaintext {
        record_sealed(&ring, dir)?;
    }
    let at_rest = AtRest::new(ring, Arc::new(crate::unix_ms));
    at_rest.set_opting_in(held_plaintext);
    Ok(Decision {
        at_rest: Some(at_rest),
        notices,
        held_plaintext,
    })
}

/// The weakened default a keystore generated beside the data is, with no
/// `[keys]` configured: its unlock file shares the data's filesystem, so a
/// copy of the data directory is protected and a copy of the whole disk is
/// not. With a paged store's log kept apart in `wal_dir`, the line names the
/// log directory and says whether the unlock file shares its filesystem too:
/// a generated keystore allows unlock material there
/// (`allow_colocated_unlock`), so the refusal a configured keystore meets
/// (`refuse_unlock_beside_the_log`) is not made, and the line says what it
/// would have found.
fn generated_keys_weakened(keys: &KeySettings, wal_dir: Option<&Path>) -> String {
    let lead = format!(
        "keys: no [keys] configured — the data is encrypted at rest under a keystore generated beside it at {}, \
         whose unlock file shares the data's filesystem",
        keys.keystore.parent().unwrap_or(Path::new(".")).display()
    );
    let advice = "Configure [keys] with split unlock or OpenBao for production";
    let Some(w) = wal_dir else {
        return format!("{lead}: a copy of the data directory is protected, a copy of the whole disk is not. {advice}");
    };
    let compared = match nearest_dir(w) {
        None => Err("neither it nor any directory above it is there".to_string()),
        Some(log) => unlock_files(&keys.unlock).iter().try_fold(false, |shared, f| match judged_unlock(f) {
            None => Err(format!("{} is not there, nor its directory", f.display())),
            Some(at) => engram_keystore::same_filesystem(&at, &log)
                .map(|same| shared || same)
                .map_err(|e| e.to_string()),
        }),
    };
    let w = w.display();
    match compared {
        Ok(true) => format!(
            "{lead} and that of its write-ahead log, kept apart in {w}: a copy of the data directory or of the log \
             directory is protected, a copy of the whole disk is not. {advice}"
        ),
        Ok(false) => format!(
            "{lead} — not that of its write-ahead log, kept apart in {w}: a copy of the data directory, or of the \
             log's whole disk, is protected, a copy of the data's whole disk is not. {advice}"
        ),
        Err(e) => format!(
            "{lead}, and could not be compared with that of its write-ahead log, kept apart in {w} ({e}): a copy of \
             the data directory is protected, a copy of the data's whole disk is not, and a copy of the log's may \
             not be either. {advice}"
        ),
    }
}

/// `wal_dir` when it keeps a paged store's log apart from its data directory
/// `dir`. One that is `dir` itself, however it is spelled, has the log put
/// beside the data, as with no log directory (`engram_log::place_wal`), so it
/// is `None`: no log is kept apart to compare unlock material with, or for
/// the keys' weakened default to name. Compared by canonical path, as the
/// binary and the library compare them before they lock a log directory; one
/// that cannot be resolved, not made yet, is apart.
fn kept_apart<'a>(dir: &Path, wal_dir: Option<&'a Path>) -> Option<&'a Path> {
    wal_dir.filter(|w| match (std::fs::canonicalize(w), std::fs::canonicalize(dir)) {
        (Ok(a), Ok(b)) => a != b,
        _ => true,
    })
}

/// The directory `p` is, or the nearest one above it that is there.
/// `Path::new("unlock").parent()` is the empty path: the working directory.
fn nearest_dir(p: &Path) -> Option<PathBuf> {
    p.ancestors()
        .map(|a| if a.as_os_str().is_empty() { Path::new(".") } else { a })
        .find(|a| a.is_dir())
        .map(Path::to_path_buf)
}

/// What unlock material at `file` is compared with a filesystem by: the file,
/// or for one not made yet — the unlock file a first boot or a ceremony
/// creates — the directory it will be made in. `None` when neither is there.
pub(crate) fn judged_unlock(file: &Path) -> Option<PathBuf> {
    if file.exists() {
        Some(file.to_path_buf())
    } else {
        file.parent().and_then(nearest_dir)
    }
}

/// The files of unlock material `unlock` reads: the unlock file, a
/// passphrase's file, the share files. A variable, or OpenBao, keeps none on
/// a filesystem.
fn unlock_files(unlock: &UnlockSetting) -> Vec<PathBuf> {
    let reference = |r: &crate::config::Reference| match r {
        crate::config::Reference::File(p) => Some(p.clone()),
        _ => None,
    };
    match unlock {
        UnlockSetting::File(p) => vec![p.clone()],
        UnlockSetting::Passphrase(r) => reference(r).into_iter().collect(),
        UnlockSetting::Shares(rs) => rs.iter().filter_map(reference).collect(),
        UnlockSetting::Env(_) | UnlockSetting::Remote => Vec::new(),
    }
}

/// Refuse unlock material on the filesystem of `wal_dir`, the write-ahead log
/// a paged store at `dir` keeps apart, as the keystore refuses it on the
/// data's. `allow_colocated_unlock` accepts it, as it does on the data's
/// filesystem: a weakened default.
fn refuse_unlock_beside_the_log(keys: &KeySettings, dir: &Path, wal_dir: &Path) -> Result<(), String> {
    if keys.allow_colocated_unlock {
        return Ok(());
    }
    refuse_unlock_on_the_logs_filesystem(&format!("refusing to serve {}", dir.display()), &unlock_files(&keys.unlock), wal_dir)
}

/// Refuse unlock material read from `files` on the filesystem of the
/// write-ahead log directory `wal_dir`: the log holds every value committed
/// since its last checkpoint, sealed, so a stolen disk holding it and the key
/// would open them. Compared by filesystem, as the data's comparison is
/// ([`engram_keystore::check_not_colocated`]). A file not made yet is judged
/// by the directory it will be made in, and a log directory not made yet by
/// the nearest directory above it. `refusing` leads each refusal, saying what
/// was refused: a boot (`refusing to serve DIR`), or a keystore ceremony told
/// of the log directory (`engram-server keystore … --wal-dir`), which asks
/// this before it makes or opens anything.
pub(crate) fn refuse_unlock_on_the_logs_filesystem(refusing: &str, files: &[PathBuf], wal_dir: &Path) -> Result<(), String> {
    if files.is_empty() {
        return Ok(());
    }
    // No filesystem to compare with is no comparison made: refused.
    let log = nearest_dir(wal_dir).ok_or_else(|| {
        format!(
            "{refusing}: neither the write-ahead log directory {} nor any directory above it is there, so the \
             unlock material cannot be compared with the log's filesystem",
            wal_dir.display()
        )
    })?;
    for file in files {
        // A file that is not there, in a directory that is not there either,
        // is refused by name when the keys open.
        let Some(at) = judged_unlock(file) else { continue };
        match engram_keystore::check_not_colocated(&at, &log) {
            Ok(()) => {}
            Err(engram_keystore::KeystoreError::UnlockFileBesideData { .. }) => {
                return Err(format!(
                    "{refusing}: the unlock material {} is on the filesystem of the write-ahead log directory {}, \
                     which holds the values committed since the last checkpoint, sealed — a stolen disk would carry \
                     them and the key to them together. Keep unlock material off the log's filesystem as off the \
                     data's, or accept it with allow_colocated_unlock under [keys], a weakened default",
                    file.display(),
                    wal_dir.display()
                ));
            }
            Err(e) => {
                return Err(format!(
                    "{refusing}: the unlock material {} could not be compared with the filesystem of the write-ahead \
                     log directory {}: {e}",
                    file.display(),
                    wal_dir.display()
                ));
            }
        }
    }
    Ok(())
}

/// The weakened default a durable store served without encryption at rest
/// is, with `at_rest` left unset (ledger L-788): the data directory `dir`,
/// which already held plaintext and which [`prepare`] left in the clear, or,
/// with no directory named, a store a program opened itself and handed to
/// the boot. Its values are readable on disk, and every new write is made in
/// the clear beside them. The boot puts it in its one list, which it prints
/// and the configuration's audit record carries; the production profile
/// refuses both ([`prepare`], and the boot). `at_rest = false` is the
/// configuration's own weakened default
/// ([`crate::config::SecurityConfig::weakened`]).
pub fn plaintext_weakened(dir: Option<&Path>) -> String {
    let what = dir.map_or_else(|| "the durable store this server was handed".to_string(), |d| d.display().to_string());
    format!(
        "encryption at rest is off for {what}, which holds plaintext: its values are readable on disk, and every \
         new write is made in the clear beside them — set `at_rest = true` under [encryption] to seal every new \
         write; compaction seals the rest as it rewrites them"
    )
}

/// The weakened default a write-ahead log that keeps records from before its
/// directory was switched to encryption at rest is, their values in the
/// clear (ledger L-798): `records` of them
/// ([`engram_store::Store::log_records_in_the_clear`]), in the log of the
/// data directory `dir` — with none named, of the durable store the server
/// was handed. A paged store's log (`checkpointed`) drops them at its next
/// checkpoint; a `--data-dir` log is never checkpointed, so they stay, which
/// the production profile refuses ([`prepare_resident`], and the boot). The
/// boot puts it in its one list, which it prints and the configuration's
/// audit record carries: at every boot, the one that switched the directory
/// included, with the count. `None` for none.
pub fn plaintext_log_weakened(dir: Option<&Path>, records: u64, checkpointed: bool) -> Option<String> {
    if records == 0 {
        return None;
    }
    let what = dir.map_or_else(|| "the durable store this server was handed".to_string(), |d| d.display().to_string());
    Some(if checkpointed {
        format!(
            "a paged write-ahead log that keeps plaintext from before encryption at rest: the log of {what} keeps \
             {records} record(s) from before the switch, their values in the clear and readable on disk, where a \
             copied disk, a backup or a replica reads them, until its next checkpoint drops them"
        )
    } else {
        format!(
            "{PLAINTEXT_LOG}: the log of {what} keeps {records} record(s) from before the switch, their values in the \
             clear, and a --data-dir log, as a library's durable one, is never checkpointed, so they stay readable on \
             disk, where a copied disk, a backup or a replica reads them — serve the directory as a paged one \
             (--paged-dir, or the library's Options::paged), whose checkpoints drop them, or rebuild it into a fresh \
             directory"
        )
    })
}

/// The weakened defaults of a data directory `dir` sealed at rest under `sec`
/// (remediation plan M33): a keystore generated beside the data, whose unlock
/// file shares its filesystem — and, for a paged store whose write-ahead log
/// is kept apart in `wal_dir` (one that is `dir` itself is not), whether it
/// shares the log's too — or a backup
/// of the configured keystore that nobody has verified within
/// `verify_backup_within_days`. The boot puts them in its one list, which it
/// prints and the configuration's audit record carries, so what the boot says
/// of the keys is on the record too. With the `ring`, it says how many keys the
/// copies known of lack, and when the schedule makes the next.
pub fn weakened(
    sec: &SecurityConfig,
    dir: &Path,
    wal_dir: Option<&Path>,
    ring: Option<&engram_crypto::KeyRing>,
) -> Vec<String> {
    let Some(keys) = &sec.keys else {
        return vec![generated_keys_weakened(&default_keys(dir), kept_apart(dir, wal_dir))];
    };
    // A backup nobody has opened is a hope: said until one has been.
    let within = keys.verify_backup_within_days;
    if within == 0 {
        return Vec::new();
    }
    let stamp = std::fs::read_to_string(backup_stamp(&keys.keystore)).ok().and_then(|s| Some(proof_in(&s)?.began_ms));
    let stale = stamp.is_none_or(|t| crate::unix_ms().saturating_sub(t) > within * 86_400_000);
    let newer = ring.and_then(|r| keys_newer_than_a_copy(r).ok()).map_or(0, |(_, newer)| newer);
    if !stale && newer == 0 {
        return Vec::new();
    }
    let lead = if stale {
        format!("no backup of {} has been verified in the last {within} day(s)", keys.keystore.display())
    } else {
        format!("keys were made since a backup of {} was last verified, and it lacks them", keys.keystore.display())
    };
    let next = ring
        .filter(|_| keys.rotate_every_days > 0)
        .and_then(|r| r.next_rotation(keys.rotate_every_days.saturating_mul(86_400_000)).ok().flatten())
        .map(|at| format!("; the schedule makes the next at {} or soon after", engram_audit::rfc3339(at)))
        .unwrap_or_default();
    vec![format!(
        "keys: {lead} — {newer} live key(s) are in no copy this server knows of{next}. Make a copy after every new \
         key, and run `engram-server --config FILE --verify-keystore-backup BACKUP` against it"
    )]
}

/// Finish the opt-in of `dir` once its store has opened over `at_rest` and
/// adopted what the directory held (remediation plan M20): write the one-way
/// marker, and have every later open — of this process too — refuse what is
/// not sealed or covered. A no-op for a directory that was not opting in.
pub fn complete_opt_in(dir: &Path, at_rest: &AtRest) -> Result<(), String> {
    if !at_rest.opting_in() {
        return Ok(());
    }
    write_marker(dir)?;
    record_sealed(at_rest.ring(), dir)?;
    at_rest.set_opting_in(false);
    Ok(())
}

/// The name the key table records the data directory `dir` under: its
/// canonical path, the same however the directory is named — `--data-dir .`,
/// a relative path, a link to it. `None` for a directory that does not
/// exist, which holds nothing to adopt. Administration records the column
/// key generations its statements make under the same name (L-1795).
pub(crate) fn recorded_name(dir: &Path) -> Option<String> {
    std::fs::canonicalize(dir).ok().map(|p| p.to_string_lossy().into_owned())
}

/// Record `dir` encrypted at rest in the key table `ring` keeps (remediation
/// plan L6), unless it is already.
fn record_sealed(ring: &engram_crypto::KeyRing, dir: &Path) -> Result<(), String> {
    let name = recorded_name(dir).ok_or_else(|| format!("{}: the data directory is not there to record", dir.display()))?;
    ring.record_sealed_directory(&name).map_err(|e| {
        format!(
            "recording {} as encrypted at rest in its key table, beside its marker: {e}",
            dir.display()
        )
    })
}

/// Record in the key table `ring` keeps that the opt-in of `dir` has begun
/// (remediation plan L6), unless it already is.
fn record_opt_in(ring: &engram_crypto::KeyRing, dir: &Path) -> Result<(), String> {
    let name = recorded_name(dir).ok_or_else(|| format!("{}: the data directory is not there to record", dir.display()))?;
    ring.record_opt_in(&name).map_err(|e| {
        format!(
            "recording the opt-in of {} to encryption at rest in its key table, before its store adopts what it holds: {e}",
            dir.display()
        )
    })
}

/// Refuse `dir`, whose marker is not there, if the key table its keys are
/// kept in records it encrypted at rest, or if its own files show it was
/// (remediation plan L6): read without the table's lock, before the key ring
/// opens — a boot with encryption off opens none. A directory that holds
/// data is refused whatever the setting: whoever deleted the marker would
/// have it served in plaintext, or opted in again, adopting what it holds.
/// An empty one holds nothing to adopt, and is served encrypted and marked
/// again; with encryption off it is refused, as a marked directory is, where
/// the key table records it.
fn refuse_a_recorded_directory_without_its_marker(sec: &SecurityConfig, dir: &Path, fresh: bool) -> Result<(), String> {
    let Some(name) = recorded_name(dir) else {
        return Ok(());
    };
    let table = sec
        .keys
        .as_ref()
        .map_or_else(|| default_keys(dir).keystore, |k| k.keystore.clone())
        .with_extension("table");
    let recorded = engram_keystore::recorded_sealed_directories(&table).map_err(|e| {
        format!(
            "refusing to serve {}: it carries no {MARKER} marker, and the key table at {} could not say whether \
             the directory was encrypted at rest: {e}",
            dir.display(),
            table.display()
        )
    })?;
    if !recorded.contains(&name) {
        return refuse_a_sealed_directory_without_its_marker(dir, &name, &table, fresh);
    }
    if !fresh {
        engram_observe::counted!("server.refused a data directory whose at-rest marker was deleted");
        engram_observe::sometimes!("server.a data directory whose at-rest marker was deleted was refused");
        return Err(format!(
            "refusing to serve {}: its {MARKER} marker is gone, and the key table at {} records the directory as \
             encrypted at rest. A writer without the keys can delete the marker, and without it this boot would \
             take the directory for one never encrypted — serve it in plaintext, or opt it in again and adopt \
             what it holds. Restore the directory from a backup, or put its marker back if it was removed by \
             mistake: with its marker, a sealed boot refuses anything in it that was not sealed",
            dir.display(),
            table.display()
        ));
    }
    if sec.at_rest == Some(false) {
        return Err(format!(
            "refusing to serve {} with encryption at rest off: the key table at {} records the directory as \
             encrypted at rest, and a directory once encrypted is served only encrypted. Leave `at_rest` unset \
             or true, or serve a plaintext directory at another path",
            dir.display(),
            table.display()
        ));
    }
    Ok(())
}

/// Refuse `dir`, named `name`, whose marker is not there and which the key
/// table at `table` does not record at this path, if it holds data and its
/// own files show that a store sealed at rest wrote them
/// ([`engram_store::sealed_at_rest_evidence`]; remediation plan L6). The
/// table records a directory by the path it was encrypted at, so a directory
/// moved or copied to another path, its marker deleted, is known by its files
/// alone: what a sealed store writes is not written without its keys, nor
/// removed without what it holds. The one directory such files are expected
/// in without a marker is one whose opt-in the table records begun: the boot
/// that opted it in stopped after its store adopted what it held, before it
/// marked it, and it is opted in again.
fn refuse_a_sealed_directory_without_its_marker(dir: &Path, name: &str, table: &Path, fresh: bool) -> Result<(), String> {
    if fresh {
        return Ok(());
    }
    let Some(evidence) = engram_store::sealed_at_rest_evidence(dir) else {
        return Ok(());
    };
    let opted_in = engram_keystore::recorded_opt_ins(table).map_err(|e| {
        format!(
            "refusing to serve {}: it carries no {MARKER} marker and {evidence}, and the key table at {} could not \
             say whether the directory's opt-in to encryption at rest had begun: {e}",
            dir.display(),
            table.display()
        )
    })?;
    if opted_in.contains(name) {
        return Ok(());
    }
    engram_observe::counted!("server.refused a data directory whose at-rest marker was deleted");
    engram_observe::sometimes!("server.a data directory whose at-rest marker was deleted was refused");
    Err(format!(
        "refusing to serve {}: it carries no {MARKER} marker, yet its files were written by a store encrypted at \
         rest: {evidence}. The key table at {} does not record the directory at this path — it records one by \
         the path it was encrypted at — so it was moved or copied here, and its marker deleted. Without the \
         marker this boot would take the directory for one never encrypted: serve it in plaintext, or opt it in \
         again and adopt whatever a writer without the keys put in it. Put its marker back if it was lost on the \
         way and serve it with its keys — with its marker, a sealed boot refuses anything in it that was not \
         sealed — or restore it from a backup",
        dir.display(),
        table.display()
    ))
}

/// Rotate every tenant key older than `period_ms`, then check again every
/// `every` — on a thread of its own, since a rotation writes the key table.
/// Each rotation is recorded in the audit trail when there is one. New writes
/// seal under the new generation at once; compaction re-seals the rest.
pub fn spawn_rotation(
    at_rest: Arc<AtRest>,
    period_ms: u64,
    every: std::time::Duration,
    audit: Option<crate::audit::AuditHandle>,
) {
    // A control of its own that nothing stops: the thread the binary has
    // always had, for the life of the process.
    let ring = Arc::clone(at_rest.ring());
    spawn_rotation_on(&crate::control::Control::new(), ring, Some(at_rest), period_ms, period_ms, every, audit);
}

/// The realms whose key is due a rotation at `now_ms`: every realm's whose
/// current generation is `period_ms` old, but the bookmark key's, which is
/// due at `bookmark_period_ms` (`[keys] bookmark_rotation_days`). A period
/// of `0` rotates nothing.
fn rotation_due(
    ring: &engram_crypto::KeyRing,
    now_ms: u64,
    period_ms: u64,
    bookmark_period_ms: u64,
) -> Result<Vec<engram_key::Realm>, engram_crypto::KeyError> {
    let bookmarks = crate::auth::BOOKMARK_KEY_REALM;
    let mut due = Vec::new();
    if period_ms > 0 {
        due.extend(ring.rotation_due(now_ms, period_ms)?.into_iter().filter(|r| *r != bookmarks));
    }
    if bookmark_period_ms > 0 && ring.rotation_due(now_ms, bookmark_period_ms)?.contains(&bookmarks) {
        due.push(bookmarks);
    }
    Ok(due)
}

/// [`spawn_rotation`], on a thread that is `ctl`'s: it ends when the
/// database is asked to stop, and is joined with the rest. The key
/// bookmarks are sealed under is rotated on `bookmark_period_ms` and every
/// other key on `period_ms`; a period of `0` rotates none.
///
/// Over `ring`, the server's one key ring: through `at_rest` when the store
/// seals with it, so the store's sealers let go of the old generation, and
/// on its own when the server does not encrypt at rest, where it still
/// holds the audit trail's key and the bookmarks'.
///
/// A realm whose keys a customer-held key the configuration no longer
/// declares holds is rotated by nothing — the server's own key would wrap
/// the new generation, and move the realm off its tenant's key — and a key
/// is declared again only by a restart. So the schedule names such a realm
/// once, at the first check that finds it due, and leaves it out of every
/// check after (the R4 review's F184, and its follow-up): the boot names it
/// too, and a warning at every check said nothing new.
///
/// Each rotation waits for its record, for up to ten seconds, as a column
/// key's and the keystore root's do (the owner's decision of 2026-10-17):
/// on this thread of the schedule's own no session waits behind it, and a
/// record offered without a wait is dropped by a trail too full to take it
/// at once, under `fail_closed` too. A record the trail does not take in
/// that time is named in the log, and the rotation stands. A stop cuts the
/// wait short, and ends the check.
pub fn spawn_rotation_on(
    ctl: &Arc<crate::control::Control>,
    ring: Arc<engram_crypto::KeyRing>,
    at_rest: Option<Arc<AtRest>>,
    period_ms: u64,
    bookmark_period_ms: u64,
    every: std::time::Duration,
    audit: Option<crate::audit::AuditHandle>,
) {
    let stop = Arc::clone(ctl);
    // A thread the database cannot run its key policy without: a spawn that
    // fails refuses the boot. It was `let _ =`, and a server whose rotation
    // thread never started rotated nothing and said nothing.
    ctl.must_spawn("key-rotation", None, move || {
        {
            // The realms named as held by a key no longer declared.
            let mut left_out = std::collections::BTreeSet::new();
            loop {
                match rotation_due(&ring, crate::unix_ms(), period_ms, bookmark_period_ms) {
                    Ok(due) => {
                        for realm in due {
                            // A rotation is not begun once the database is
                            // stopping: its record's wait would hold the stop.
                            if stop.stopping() {
                                break;
                            }
                            if let Ok(Some(custodian)) = ring.held_by_unregistered(realm) {
                                if left_out.insert(realm) {
                                    engram_observe::log_warn!(
                                        "[engram-server] realm {} is left out of its key's scheduled rotation: its \
                                         keys are held by the key custodian {custodian:?}, which the configuration \
                                         no longer declares, and a new key would move the realm off it. It is \
                                         rotated again once its key is declared again, from the next start",
                                        realm.0
                                    );
                                }
                                continue;
                            }
                            let rotated = match at_rest.as_ref() {
                                Some(ar) => ar.rotate(realm),
                                None => ring.rotate(realm, crate::unix_ms()),
                            };
                            match rotated {
                                Ok(epoch) => {
                                    crate::counters::KEYS_ROTATED
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    // The record first, then the line that says
                                    // it is done.
                                    let recorded = audit.as_ref().map(|a| {
                                        a.durable_unless(
                                            realm,
                                            None,
                                            None,
                                            engram_audit::AuditEvent::key("rotate", realm, epoch.0),
                                            std::time::Duration::from_secs(10),
                                            &|| stop.stopping(),
                                        )
                                    });
                                    if let Some(Err(e)) = recorded {
                                        engram_observe::log_warn!(
                                            "[engram-server] the key of realm {} rotated to generation {}, and the \
                                             audit trail did not take its record: {e}",
                                            realm.0, epoch.0
                                        );
                                    }
                                    engram_observe::log_line!(
                                        "[engram-server] rotated the key of realm {} to generation {}",
                                        realm.0, epoch.0
                                    );
                                }
                                Err(e) => engram_observe::log_warn!(
                                    "[engram-server] rotating the key of realm {} failed: {e}",
                                    realm.0
                                ),
                            }
                        }
                    }
                    Err(e) => engram_observe::log_warn!("[engram-server] the key rotation check failed: {e}"),
                }
                // Ends with the database: it holds the store's key ring and
                // the audit trail's handle, and neither could close under it.
                if stop.wait(every) {
                    break;
                }
            }
        }
    });
}

/// When the keystore's root was last rotated, as its stamp records it.
fn root_rotated_at(keystore: &Path) -> Option<u64> {
    std::fs::read_to_string(root_stamp(keystore)).ok()?.trim().parse().ok()
}

/// Record that the keystore's root was rotated at `at_ms` — or, the first
/// time a schedule runs, that its clock starts.
pub fn stamp_root_rotation(keystore: &Path, at_ms: u64) -> std::io::Result<()> {
    std::fs::write(root_stamp(keystore), at_ms.to_string())
}

/// Rotate the keystore's root every `period_ms`, checking every `every`
/// (`[keys] root_rotation_days`; remediation plan M25), on a thread that is
/// `ctl`'s. A rotation is [`engram_crypto::KeyRing::rotate_root`]: a new root
/// generation in the keystore file, every key row it wraps rewrapped under
/// it, and the old root forgotten — key rows only, no tenant data. It is
/// recorded in the audit trail, durably, when there is one; a stop cuts the
/// wait for that record short, as it does a tenant key's
/// ([`spawn_rotation_on`]), and no rotation is begun once the database is
/// stopping. The schedule's clock is [`root_stamp`]: a keystore without one
/// starts it at the first check, rather than rotating a root whose age it
/// cannot know.
pub fn spawn_root_rotation_on(
    ctl: &Arc<crate::control::Control>,
    ring: Arc<engram_crypto::KeyRing>,
    keystore: PathBuf,
    period_ms: u64,
    every: std::time::Duration,
    audit: Option<crate::audit::AuditHandle>,
) {
    let stop = Arc::clone(ctl);
    ctl.must_spawn("root-rotation", None, move || {
        loop {
            let now = crate::unix_ms();
            match root_rotated_at(&keystore) {
                None => {
                    if let Err(e) = stamp_root_rotation(&keystore, now) {
                        engram_observe::log_warn!(
                            "[engram-server] the keystore root's rotation schedule could not start its clock at {}: {e}",
                            root_stamp(&keystore).display()
                        );
                    }
                }
                // Not begun once the database is stopping: it rewraps every
                // key row, and its record's wait would hold the stop.
                Some(at) if now.saturating_sub(at) >= period_ms && !stop.stopping() => match ring.rotate_root() {
                    Ok(Some(r)) => {
                        // The record first, then the line that says it is done.
                        let recorded = audit.as_ref().map(|a| {
                            a.durable_unless(
                                engram_authz::SYSTEM_REALM,
                                None,
                                None,
                                engram_audit::AuditEvent::key("rotate root", engram_authz::SYSTEM_REALM, r.root),
                                std::time::Duration::from_secs(10),
                                &|| stop.stopping(),
                            )
                        });
                        if let Err(e) = stamp_root_rotation(&keystore, now) {
                            engram_observe::log_warn!(
                                "[engram-server] the keystore's root rotated, and its stamp {} could not be written \
                                 ({e}): the next check rotates it again",
                                root_stamp(&keystore).display()
                            );
                        }
                        if let Some(Err(e)) = recorded {
                            engram_observe::log_warn!(
                                "[engram-server] the keystore's root rotated to generation {}, and the audit trail \
                                 did not take its record: {e}",
                                r.root
                            );
                        }
                        engram_observe::log_line!(
                            "[engram-server] rotated the keystore's root to generation {}: {} key row(s) rewrapped, \
                             the old root forgotten",
                            r.root,
                            r.rewrapped
                        );
                    }
                    // The custodian rotates its own root: nothing to schedule.
                    Ok(None) => break,
                    Err(e) => engram_observe::log_warn!(
                        "[engram-server] rotating the keystore's root failed, and every root is kept, so every key \
                         still unwraps: {e}. The next check tries again"
                    ),
                },
                Some(_) => {}
            }
            if stop.wait(every) {
                break;
            }
        }
    });
}

/// Rotate every column key whose newest generation is older than
/// `period_ms`, checking every `every` (`[keys] column_rotation_days`), on a
/// thread that is `ctl`'s: [`crate::admin::Administration::rotate_column_keys_due`],
/// each rotation recorded in the audit trail when there is one. A stop cuts
/// a record's wait short, and ends the check before its next key, as it
/// does a tenant key's ([`spawn_rotation_on`]).
pub fn spawn_column_rotation_on(
    ctl: &Arc<crate::control::Control>,
    admin: Arc<crate::admin::Administration>,
    period_ms: u64,
    every: std::time::Duration,
    audit: Option<crate::audit::AuditHandle>,
) {
    let stop = Arc::clone(ctl);
    ctl.must_spawn("column-key-rotation", None, move || {
        loop {
            for said in admin.rotate_column_keys_due(crate::unix_ms(), period_ms, audit.as_ref(), &|| stop.stopping()) {
                match said {
                    Ok(line) => engram_observe::log_line!("[engram-server] {line}"),
                    Err(line) => engram_observe::log_warn!("[engram-server] {line}"),
                }
            }
            if stop.wait(every) {
                break;
            }
        }
    });
}

/// Move the column key generations the boot could not move under their
/// graphs' namespaces' own keys, their key manager not answering (L-1565),
/// trying again every `every` on a thread that is `ctl`'s until none is
/// left: [`crate::admin::Administration::move_column_keys_left`]. Off every
/// statement's path, where a key manager may be waited on. Meanwhile a
/// statement reads such a key's values under the id it was made with, and
/// writes to its properties are refused until it is moved.
pub fn spawn_column_key_moves_on(
    ctl: &Arc<crate::control::Control>,
    admin: Arc<crate::admin::Administration>,
    every: std::time::Duration,
) {
    let stop = Arc::clone(ctl);
    ctl.must_spawn("column-key-moves", None, move || {
        while admin.column_keys_left_unmoved() > 0 {
            if stop.wait(every) {
                break;
            }
            for said in admin.move_column_keys_left(crate::unix_ms()) {
                if admin.column_keys_left_unmoved() == 0 {
                    engram_observe::log_line!("[engram-server] {said}");
                } else {
                    engram_observe::log_warn!("[engram-server] {said}");
                }
            }
        }
    });
}

/// Hold the key table `table`, which `ring` keeps its keys in, to its
/// witness in the data directory `dir` (the R4 review's F157.b;
/// [`engram_keystore::FileKeyTable::witness`]): the table's generation,
/// written there after the table at every change. The ledger beside the
/// table catches the table put back alone; a copy of the whole keys
/// directory puts an older ledger back with it, and only a record outside
/// that directory shows the table older than the last one this server wrote.
/// A table below its witness is treated as restored — every key's fence
/// closed, every live realm moved to a fresh generation before anything is
/// sealed — as one below its ledger is.
///
/// The witness is MACed under the store's integrity key — the system
/// realm's stable key's, which no rotation changes and a copy of the keys
/// directory holds the same; made here if the table holds none yet — so a
/// writer to the data directory alone forges none that would close every
/// key. One that does not verify refuses the boot, by name.
pub(crate) fn witness_key_table(
    ring: &engram_crypto::KeyRing,
    table: &engram_keystore::FileKeyTable,
    dir: &Path,
) -> Result<engram_keystore::table::Witnessed, String> {
    let mac = witness_mac(ring, dir)?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    table.witness(&dir.join(KEY_TABLE_WITNESS), mac).map_err(|e| e.to_string())
}

/// The MAC the key table's witness in the data directory `dir` is written
/// and checked with: under the store's integrity key, which `ring` derives
/// from the system realm's stable key.
fn witness_mac(ring: &engram_crypto::KeyRing, dir: &Path) -> Result<engram_keystore::table::WitnessMac, String> {
    let integrity = ring
        .stable_key(engram_authz::SYSTEM_REALM, crate::unix_ms())
        .map_err(|e| {
            format!(
                "the key table's witness in {} is MACed under the store's integrity key, which could not be had: {e}",
                dir.display()
            )
        })?
        .store_integrity_key();
    Ok(Arc::new(move |body: &[u8]| {
        let mut h = integrity.hasher();
        h.update(WITNESS_MAC_DOMAIN);
        h.update(body);
        *h.finalize().as_bytes()
    }))
}

/// What holding the key table `table` to its witness in the data directory
/// `dir` would find, and nothing more ([`engram_keystore::FileKeyTable::read_witness`]):
/// no fence is closed and nothing is written, the witness included — what a
/// change of the key table's custodian checks before it takes the table and
/// after it has moved it, leaving the witness in the format of the build that
/// served the table last (P-custodian-migration). A witness there is verified
/// under the store's integrity key as `ring` derives it, so read through a
/// ring over the custodian the table was moved to it proves that custodian
/// opens the system realm's stable key; one not there needs no key.
pub(crate) fn read_key_table_witness(
    ring: &engram_crypto::KeyRing,
    table: &engram_keystore::FileKeyTable,
    dir: &Path,
) -> Result<engram_keystore::table::Witnessed, String> {
    let at = dir.join(KEY_TABLE_WITNESS);
    let mac: engram_keystore::table::WitnessMac = if at.exists() {
        witness_mac(ring, dir)?
    } else {
        // Nothing to verify: a witness that is not there is never read.
        Arc::new(|_: &[u8]| [0u8; 32])
    };
    table.read_witness(&at, mac).map_err(|e| e.to_string())
}

/// What the key table's record in OpenBao holds now, at the place the
/// `[keys]` of a server with `custodian = "bao"` names, read and nothing
/// written: the place as the table records it, and the record. `None` for
/// any other custodian. What a change of the key table's custodian reads
/// before it takes the table, to refuse a record another server or an earlier
/// attempt wrote there (P-custodian-migration).
pub(crate) fn read_key_table_anchor(
    keys: &KeySettings,
) -> Result<Option<(String, engram_keystore::table::AnchorRecord)>, String> {
    use engram_keystore::table::GenerationAnchor;
    let crate::config::KeyCustodian::Bao { prefix, anchor_mount, .. } = &keys.custodian else {
        return Ok(None);
    };
    let conn = keys
        .bao
        .as_ref()
        .ok_or_else(|| "OpenBao is named in [keys] but no [bao] connection is configured".to_string())?;
    let anchor = OpenBaoAnchor::new(crate::bao::client(conn)?, anchor_mount, prefix)?;
    let record = anchor.read().map_err(|e| e.to_string())?;
    Ok(Some((anchor.place(), record)))
}

/// What a witness found in the data directory `dir` did with the records of
/// the column generations made for a data directory whose catalogue did not
/// yet name them (L-1854), for the operator's log: `None` when it left them
/// as they were. A start of the directory destroys each generation its
/// records name that its catalogue does not, so the records go with the
/// directory the key table last wrote its witness in, not with its path:
/// a directory moved here takes its own with it, a copy of one still in its
/// place takes none of the original's, and one found in another's place, or
/// found behind the table, lets go of that place's, their generations left
/// live, named by nothing.
pub(crate) fn witnessed_records_said(dir: &Path, found: &engram_keystore::table::Witnessed) -> Option<String> {
    use engram_keystore::table::Witnessed;
    let d = dir.display();
    let written_for = |from: &Option<String>| {
        from.as_deref().map_or_else(|| "another data directory".to_string(), |f| format!("the data directory {f}"))
    };
    let left = |left_live: &usize| match left_live {
        0 => String::new(),
        n => format!(
            "; the {n} column key generation(s) recorded as made for {d} by the directory that was here are left \
             live, named by nothing, since this directory's catalogue is not the one their statements committed to"
        ),
    };
    match found {
        Witnessed::Moved { from, rehomed, left_live } => {
            let rehomed = match rehomed {
                0 => String::new(),
                n => format!(
                    "; the {n} column key generation(s) its statements made there whose catalogue commit was not seen to \
                     land are recorded for {d} now, which its start destroys where its catalogue does not name them"
                ),
            };
            Some(format!(
                "the data directory {d} carries the key table's witness ({KEY_TABLE_WITNESS}) written for {}, which is no \
                 longer there: {d} is that directory, moved here, or a copy of it{rehomed}{}",
                written_for(from),
                left(left_live)
            ))
        }
        Witnessed::Copied { from, left_live } => Some(format!(
            "the data directory {d} carries the key table's witness ({KEY_TABLE_WITNESS}) written for {}, which is not \
             shown to be gone: its place holds a witness written for itself, or could not be read. {d} is taken for a \
             copy of it, and the column key generation(s) that directory's statements made whose catalogue commit was \
             not seen to land are not handed to it, since a copy's catalogue may be older than those commits: they are \
             left with {}, whose next start lets go of them, their generations left live{}",
            written_for(from),
            written_for(from),
            left(left_live)
        )),
        Witnessed::Behind { table, witness, left_live } => Some(format!(
            "the key table's witness in the data directory {d} ({KEY_TABLE_WITNESS}) is at generation {witness}, and the \
             table at generation {table}: the table was written since, by another directory's server or a command, or \
             {d} was put back from an older copy. The {left_live} column key generation(s) recorded as made for {d} whose \
             catalogue commit was not seen to land are left live, named by nothing, since this directory's catalogue may \
             be older than those commits"
        )),
        Witnessed::New | Witnessed::Current | Witnessed::Restored { .. } | Witnessed::Removed { .. } => None,
    }
}

/// The KV version 2 secret in OpenBao a key table's generation is recorded
/// in with `custodian = "bao"` (remediation plan L-1225): at the KV mount
/// `[keys] anchor_mount` names (L-1563), beside the Transit keys the server
/// makes, under the same prefix — `secret/data/engram-realm-key-table` by
/// default — so two servers sharing an OpenBao, which must name their
/// Transit keys apart, record their tables apart too.
pub fn key_table_anchor_path(anchor_mount: &str, transit_prefix: &str) -> String {
    format!("{anchor_mount}/data/{}", key_table_anchor_key(transit_prefix))
}

/// The secret's own name at its mount ([`key_table_anchor_path`]).
fn key_table_anchor_key(transit_prefix: &str) -> String {
    format!("{transit_prefix}key-table")
}

/// A key table's generation, recorded in an OpenBao KV version 2 secret with
/// check-and-set ([`engram_keystore::table::GenerationAnchor`]), beside a
/// mark random to this process: what tells a write of this process's own,
/// whose answer was lost, from another writer's. Each realm's newest column
/// generation ([`encode_anchor_columns`], L-1677) is kept in a secret of its
/// own beside it, `<secret>-columns`, written with check-and-set before the
/// generation whenever a column key was made since (L-1777): about eight
/// bytes a realm that has had one, which a reservation at thousands of
/// tenants sent with every generation. The generation's record says the
/// column generations are kept apart (`columns_apart`); one an earlier build
/// wrote holds them itself, and so does every record a server writes whose
/// OpenBao policy grants it the record alone, as one written for an earlier
/// build may: refused the secret beside it, the server writes them in the
/// record with every generation, as before, and says once that the policy
/// should grant it.
struct OpenBaoAnchor {
    client: Arc<engram_bao::BaoClient>,
    /// The KV version 2 mount, and the secret's name at it: named apart, so
    /// a mount with a `data` segment of its own is never split short.
    mount: String,
    key: String,
    /// Both, as the secret's data path: what the operator is told.
    path: String,
    /// The secret the column generations are kept in, at the same mount.
    columns_key: String,
    /// The version the next check-and-set write of it names, as it was last
    /// read or written.
    columns_version: std::sync::Mutex<u64>,
    /// Whether the column generations are kept in that secret: until OpenBao
    /// refuses this server it, after which they are written in the record.
    apart: std::sync::atomic::AtomicBool,
    /// The column generations as last told, encoded: what a record written
    /// with them carries when no column key was made since.
    told: std::sync::Mutex<String>,
    writer: String,
}

impl OpenBaoAnchor {
    fn new(client: Arc<engram_bao::BaoClient>, mount: &str, transit_prefix: &str) -> Result<OpenBaoAnchor, String> {
        let mut mark = [0u8; 16];
        engram_crypto::KeyRng::fill(&engram_crypto::SystemKeyRng::new(), &mut mark)
            .map_err(|e| format!("the mark the key table's generation is written with in OpenBao: {e}"))?;
        Ok(OpenBaoAnchor {
            client,
            mount: mount.to_string(),
            key: key_table_anchor_key(transit_prefix),
            path: key_table_anchor_path(mount, transit_prefix),
            columns_key: format!("{}-columns", key_table_anchor_key(transit_prefix)),
            columns_version: std::sync::Mutex::new(0),
            apart: std::sync::atomic::AtomicBool::new(true),
            told: std::sync::Mutex::new(String::new()),
            writer: mark.iter().map(|b| format!("{b:02x}")).collect(),
        })
    }

    /// The column generations' secret's data path, for the operator.
    fn columns_path(&self) -> String {
        format!("{}-columns", self.path)
    }

    /// OpenBao refused this server the column generations' secret: from here
    /// they are written in the record, with every generation, and the
    /// operator is told once what to grant.
    fn keep_columns_in_the_record(&self, refused: &engram_bao::BaoError) {
        if self.apart.swap(false, std::sync::atomic::Ordering::AcqRel) {
            engram_observe::counted!("server.key table anchors whose column generations the policy keeps in the record");
            engram_observe::log_warn!(
                "[engram-server] OpenBao refused this server the secret {} ({refused}): the key table's column key \
                 generations are written with its generation at {} at every change, as a build before kept them, \
                 each realm's that has had a column key with every write. Grant the server's policy read and write \
                 of it and its metadata, as of the record's, and the next start keeps them apart",
                self.columns_path(),
                self.path
            );
        }
    }

    /// OpenBao's refusal `e` of a write to the secret at `path`, by name.
    fn refused(path: &str, e: engram_bao::BaoError) -> engram_crypto::KeyError {
        match e {
            engram_bao::BaoError::Refused(d) if d.contains("check-and-set") => {
                engram_observe::counted!("server.key table anchors refused at a check-and-set");
                engram_crypto::KeyError::Unavailable {
                    detail: format!(
                        "the key table's generation in OpenBao at {path} was moved by another writer since this server \
                         last wrote it ({d}): another server holds a key table anchored there, or this server's table \
                         was put back from an older copy. The change is written to the table here and refused: stop \
                         the other server, and the next start of this one treats the table as restored if it is \
                         behind"
                    ),
                }
            }
            e => engram_crypto::KeyError::Unavailable {
                detail: format!("the key table's generation could not be recorded in OpenBao at {path}: {e}"),
            },
        }
    }
}

impl engram_keystore::table::GenerationAnchor for OpenBaoAnchor {
    fn place(&self) -> String {
        format!("OpenBao {}", self.path)
    }

    fn read(&self) -> Result<engram_keystore::table::AnchorRecord, engram_crypto::KeyError> {
        let unavailable = |detail: String| engram_crypto::KeyError::Unavailable { detail };
        let read = self
            .client
            .kv_read_versioned(&self.mount, &self.key)
            .map_err(|e| unavailable(format!("the key table's generation in OpenBao at {}: {e}", self.path)))?;
        // The column generations' secret is read whatever the record says,
        // for the version its next check-and-set names (L-1777): a record
        // deleted and written afresh leaves it standing. Refused it, the
        // server keeps them in the record.
        let columns = match self.client.kv_read_versioned(&self.mount, &self.columns_key) {
            Ok(columns) => {
                *self.columns_version.lock().unwrap_or_else(|e| e.into_inner()) = columns.version;
                columns.fields
            }
            Err(e @ engram_bao::BaoError::Denied(_)) => {
                self.keep_columns_in_the_record(&e);
                None
            }
            Err(e) => {
                return Err(unavailable(format!(
                    "the key table's column key generations in OpenBao at {}: {e}",
                    self.columns_path()
                )));
            }
        };
        let Some(fields) = read.fields else {
            // Never written, or deleted: a delete keeps the secret's
            // version, which the next write names.
            return Ok(engram_keystore::table::AnchorRecord {
                generation: None,
                columns_made: None,
                version: read.version,
                ours: false,
            });
        };
        let generation = fields
            .get("generation")
            .and_then(|g| g.as_str().and_then(|s| s.parse().ok()).or_else(|| g.as_u64()))
            .ok_or_else(|| {
                unavailable(format!(
                    "the secret at {} in OpenBao holds no key-table generation this server wrote, so whether the key \
                     table was put back from an older copy cannot be told",
                    self.path
                ))
            })?;
        let undecodable = |at: String| {
            unavailable(format!(
                "the secret at {at} in OpenBao holds a record of column key generations this server did not write, so \
                 what a rollback lost of them cannot be told"
            ))
        };
        // Each realm's newest column generation (L-1677): in the record, as
        // an earlier build wrote it; apart from it, as this build writes it
        // (L-1777), where a secret removed tells nothing; absent from a
        // record a build before either wrote, which tells nothing of them.
        let columns_made = match (fields.get("columns"), fields.get("columns_apart").and_then(|a| a.as_str())) {
            (Some(c), _) => Some(c.as_str().and_then(decode_anchor_columns).ok_or_else(|| undecodable(self.path.clone()))?),
            (None, Some("1")) => match columns.as_ref().and_then(|f| f.get("columns")) {
                Some(c) => Some(c.as_str().and_then(decode_anchor_columns).ok_or_else(|| undecodable(self.columns_path()))?),
                None => None,
            },
            (None, _) => None,
        };
        if let Some(made) = &columns_made {
            *self.told.lock().unwrap_or_else(|e| e.into_inner()) = encode_anchor_columns(made);
        }
        Ok(engram_keystore::table::AnchorRecord {
            generation: Some(generation),
            columns_made,
            version: read.version,
            ours: fields.get("writer").and_then(|w| w.as_str()) == Some(self.writer.as_str()),
        })
    }

    fn write(
        &self,
        generation: u64,
        columns_made: Option<&std::collections::BTreeMap<engram_key::Realm, u32>>,
        version: u64,
    ) -> Result<u64, engram_crypto::KeyError> {
        // The column generations first, when a column key was made since they
        // were last written: a record of the generation never tells of more
        // than the secret beside it holds.
        if let Some(columns) = columns_made {
            let told = encode_anchor_columns(columns);
            *self.told.lock().unwrap_or_else(|e| e.into_inner()) = told.clone();
            if self.apart.load(std::sync::atomic::Ordering::Acquire) {
                let fields = serde_json::json!({ "columns": told, "writer": self.writer });
                let at = *self.columns_version.lock().unwrap_or_else(|e| e.into_inner());
                match self.client.kv_write_cas(&self.mount, &self.columns_key, fields, at) {
                    Ok(written) => *self.columns_version.lock().unwrap_or_else(|e| e.into_inner()) = written,
                    Err(e @ engram_bao::BaoError::Denied(_)) => self.keep_columns_in_the_record(&e),
                    Err(e) => return Err(Self::refused(&self.columns_path(), e)),
                }
            }
        }
        let fields = if self.apart.load(std::sync::atomic::Ordering::Acquire) {
            serde_json::json!({
                "generation": generation.to_string(),
                "columns_apart": "1",
                "writer": self.writer,
            })
        } else {
            // In the record, as a build before kept them, with every write.
            let told = self.told.lock().unwrap_or_else(|e| e.into_inner()).clone();
            serde_json::json!({
                "generation": generation.to_string(),
                "columns": told,
                "writer": self.writer,
            })
        };
        self.client
            .kv_write_cas(&self.mount, &self.key, fields, version)
            .map_err(|e| Self::refused(&self.path, e))
    }
}

/// Each realm's newest column generation as the key table's record in
/// OpenBao holds it (L-1677): `realm:n` pairs in the order of their realms,
/// comma-separated, `n` counted from a realm's first column generation
/// ([`engram_crypto::COLUMN_EPOCHS`]'s start). About eight bytes a realm
/// that has had a column key — 80 KB at 10,000 such realms — so kept in a
/// secret of its own and written only when a column key was made since it was
/// last written (L-1777), not with every change of the table.
fn encode_anchor_columns(columns: &std::collections::BTreeMap<engram_key::Realm, u32>) -> String {
    let mut out = String::with_capacity(8 * columns.len());
    for (realm, newest) in columns {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(&format!("{}:{}", realm.0, newest.saturating_sub(engram_crypto::COLUMN_EPOCHS.start)));
    }
    out
}

/// What [`encode_anchor_columns`] wrote, or `None` for anything else: a pair
/// that is not two numbers, realms out of order or repeated, a generation
/// past the column generations.
fn decode_anchor_columns(s: &str) -> Option<std::collections::BTreeMap<engram_key::Realm, u32>> {
    let number = |d: &str| d.bytes().all(|b| b.is_ascii_digit()).then(|| d.parse::<u32>().ok()).flatten();
    let mut out = std::collections::BTreeMap::new();
    if s.is_empty() {
        return Some(out);
    }
    let mut last: Option<u32> = None;
    for pair in s.split(',') {
        let (realm, n) = pair.split_once(':')?;
        let (realm, n) = (number(realm)?, number(n)?);
        if last.is_some_and(|l| l >= realm) {
            return None;
        }
        let newest = engram_crypto::COLUMN_EPOCHS.start.checked_add(n).filter(|e| engram_crypto::COLUMN_EPOCHS.contains(e))?;
        out.insert(engram_key::Realm(realm), newest);
        last = Some(realm);
    }
    Some(out)
}

/// Hold the key table `table` to its generation recorded in OpenBao, with
/// `custodian = "bao"` (remediation plan L-1225;
/// [`engram_keystore::FileKeyTable::anchor`]): written there with
/// check-and-set at every change, after the table, its ledger and every
/// witness. A host that rolls back its whole disk puts an older table back
/// with its ledger and its witnesses, which nothing on the disk shows; the
/// record in OpenBao, outside the host, does, and a table behind it is
/// treated as restored — every key's fence closed, every live realm moved to
/// a fresh generation before anything is sealed — as one behind its ledger
/// is. `None` for any other custodian, whose keys a whole-disk rollback can
/// only be kept from by a disk the machine encrypts.
pub(crate) fn anchor_key_table(
    keys: &KeySettings,
    table: &engram_keystore::FileKeyTable,
) -> Result<Option<engram_keystore::table::Anchored>, String> {
    let crate::config::KeyCustodian::Bao { prefix, anchor_mount, .. } = &keys.custodian else {
        return Ok(None);
    };
    let conn = keys
        .bao
        .as_ref()
        .ok_or_else(|| "OpenBao is named in [keys] but no [bao] connection is configured".to_string())?;
    let anchor = OpenBaoAnchor::new(crate::bao::client(conn)?, anchor_mount, prefix)?;
    table.anchor(Arc::new(anchor)).map(Some).map_err(|e| e.to_string())
}

/// [`anchor_key_table`] at a start, saying what it found: a table behind its
/// anchor, or one whose anchor is gone, is a restored table, settled with the
/// rest before anything is served. What it found is handed back, for a
/// restored data directory's mark ([`honour_restore_owed`]): `None` with no
/// anchor.
pub(crate) fn hold_key_table_to_its_anchor(
    keys: &KeySettings,
    table: &engram_keystore::FileKeyTable,
    table_path: &Path,
) -> Result<Option<engram_keystore::table::Anchored>, String> {
    use engram_keystore::table::Anchored;
    let found = anchor_key_table(keys, table)?;
    match &found {
        Some(Anchored::Restored { table: at, anchor }) => engram_observe::log_warn!(
            "[engram-server] the key table at {} is at generation {at}, and OpenBao records it written at generation \
             {anchor}: the table was put back from an older copy — its ledger and witnesses with it, as a whole disk \
             rolled back puts them back. It is treated as a restored table",
            table_path.display()
        ),
        Some(Anchored::Removed { table: at }) => engram_observe::log_warn!(
            "[engram-server] the key table at {} (generation {at}) records writing its generation to OpenBao, and \
             nothing is there now: removed, and whether the table was put back cannot be told. It is treated as a \
             restored table, and the generation is written afresh",
            table_path.display()
        ),
        Some(Anchored::Moved { table: at, from, to }) => engram_observe::log_warn!(
            "[engram-server] the key table at {} (generation {at}) records writing its generation to {}, and the \
             configuration names {to} ([keys] anchor_mount, transit_prefix), where nothing is recorded: a place the \
             table never wrote tells nothing of how far it had got, so whether it was put back — a disk rolled back \
             with its configuration — cannot be told. It is treated as a restored table, and the generation is \
             written at {to} from now on",
            table_path.display(),
            from.join(", ")
        ),
        Some(Anchored::New | Anchored::Current) | None => {}
    }
    Ok(found)
}

/// Write the marker durably: once any value may be sealed, the directory must
/// say so across every later boot.
pub(crate) fn write_marker(dir: &Path) -> Result<(), String> {
    use std::io::Write;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let p = dir.join(MARKER);
    let mut f = std::fs::File::create(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    f.write_all(b"this data directory is encrypted at rest; it is served only with its keys\n")
        .and_then(|()| f.write_all(MARKER_FORMAT.as_bytes()))
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", p.display()))?;
    engram_log::sync_parent_dir(&p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Mark `dir` as restored from a backup (L-2613), durably, with the data a
/// restore writes into it: wherever the restored data is, its mark is too.
pub(crate) fn write_restore_owed(dir: &Path) -> Result<(), String> {
    use std::io::Write;
    let p = dir.join(KEY_TABLE_RESTORE_OWED);
    let mut f = std::fs::File::create(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    f.write_all(
        b"this data directory was restored from a backup: its first start takes its key table as restored, \
          and moves every tenant to a fresh key before anything is sealed, unless OpenBao shows the table current\n",
    )
    .and_then(|()| f.sync_all())
    .map_err(|e| format!("{}: {e}", p.display()))?;
    engram_log::sync_parent_dir(&p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Whether `dir` carries the mark of a restore ([`write_restore_owed`]).
pub(crate) fn restore_owed(dir: &Path) -> bool {
    dir.join(KEY_TABLE_RESTORE_OWED).exists()
}

/// Hold the key table to `dir`'s mark of a restore (L-2613), once its
/// witnesses and its anchor have been read. A directory `engram-server
/// restore` wrote comes with keys that may be older than the last ones the
/// server that wrote it used, and nothing else shows it: the table's ledger
/// is the keys directory's own, and the directory has no witness of its own
/// yet. So the table is taken as restored — its realms moved to fresh keys
/// before anything is sealed, and each column's key closed until it is
/// rotated — unless the anchor in OpenBao has just shown it current, or it
/// was found restored already, told as closely as it could be.
///
/// The mark is let go of once the table holds what it asked for, durably:
/// a crash before that finds it again, and a table taken as restored twice
/// before the key ring settles it is one restore.
pub(crate) fn honour_restore_owed(
    table: &engram_keystore::FileKeyTable,
    table_path: &Path,
    dir: &Path,
    anchored: Option<&engram_keystore::table::Anchored>,
) -> Result<(), String> {
    use engram_crypto::KeyTable as _;
    use engram_keystore::table::Anchored;
    if !restore_owed(dir) {
        return Ok(());
    }
    match anchored {
        _ if table.restored() => {}
        Some(Anchored::Restored { .. } | Anchored::Removed { .. } | Anchored::Moved { .. }) => {}
        Some(Anchored::Current) => engram_observe::log_line!(
            "[engram-server] the data directory {} was restored from a backup ({}), and OpenBao records the key \
             table at {} as current: its keys are the latest, and its realms keep them",
            dir.display(),
            KEY_TABLE_RESTORE_OWED,
            table_path.display()
        ),
        Some(Anchored::New) | None => {
            table.treat_as_restored().map_err(|e| {
                format!(
                    "the data directory {} was restored from a backup ({}), and the key table at {} could not be \
                     taken as restored before anything is sealed: {e}",
                    dir.display(),
                    KEY_TABLE_RESTORE_OWED,
                    table_path.display()
                )
            })?;
            engram_observe::log_warn!(
                "[engram-server] the data directory {} was restored from a backup ({}), and nothing shows the key \
                 table at {} is as new as the keys the backup's writer last used. It is treated as a restored table",
                dir.display(),
                KEY_TABLE_RESTORE_OWED,
                table_path.display()
            );
        }
    }
    let p = dir.join(KEY_TABLE_RESTORE_OWED);
    match std::fs::remove_file(&p) {
        Ok(()) => engram_log::sync_parent_dir(&p).map_err(|e| format!("{}: {e}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use engram_crypto::COLUMN_EPOCHS;
    use engram_key::Realm;

    use super::{decode_anchor_columns, encode_anchor_columns};

    /// The key table's record in OpenBao reads back each realm's newest
    /// column generation as it was written (L-1677), at 10,000 realms each
    /// with a column key — the owner's scale bar for a per-tenant structure
    /// — in about eight bytes a realm, and with none.
    #[test]
    fn the_anchors_column_record_reads_back_what_it_wrote_at_ten_thousand_realms() {
        let columns: BTreeMap<Realm, u32> =
            (1..=10_000u32).map(|r| (Realm(r), COLUMN_EPOCHS.start + r % 7)).collect();
        let record = encode_anchor_columns(&columns);
        assert_eq!(decode_anchor_columns(&record), Some(columns), "the record read back differs");
        assert!(record.len() <= 10 * 10_000, "{} bytes for 10,000 realms", record.len());
        let at_the_end = BTreeMap::from([(Realm(u32::MAX), COLUMN_EPOCHS.end - 1)]);
        assert_eq!(decode_anchor_columns(&encode_anchor_columns(&at_the_end)), Some(at_the_end));
        assert_eq!(decode_anchor_columns(&encode_anchor_columns(&BTreeMap::new())), Some(BTreeMap::new()));
    }

    /// A record of column generations this server did not write is refused,
    /// not read as telling something (L-1677): a pair that is not two
    /// numbers, realms out of order or repeated, or a generation past the
    /// column generations.
    #[test]
    fn an_anchors_column_record_this_server_did_not_write_is_not_read() {
        let past = (COLUMN_EPOCHS.end - COLUMN_EPOCHS.start).to_string();
        for bad in ["3", "x:1", "3:y", "3:1,", ",3:1", "3:1,,4:1", "4:1,3:1", "3:1,3:2", "+3:1", "3:-1", &format!("3:{past}")] {
            assert_eq!(decode_anchor_columns(bad), None, "{bad:?} was read");
        }
    }
}
