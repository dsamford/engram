//! `engram-server keystore init` — the ceremony that creates a keystore
//! (remediation decision D10).
//!
//! A keystore unlocked by k-of-n shares is created here and never at boot.
//! The shares have to leave the process, and a booting server has one way
//! out: stderr, which wherever a platform collects it is one log holding
//! every share — split custody with a single custodian (the posture review's
//! H9). The ceremony writes each share to a file of its own instead, prints
//! only where they went, and proves any k of them open what it made.
//!
//! The other unlock sources a first boot creates — an unlock file, a
//! variable's key, a passphrase — can be created here too, for an operator who
//! would rather make the keystore before the server first runs; none of them
//! puts material on either stream.
//!
//! Two more ceremonies act on a keystore that exists, with no server running
//! (remediation plan M25): `rotate-root` gives it a new root and rewraps every
//! key row under it, forgetting the old root; `change-unlock` moves it to new
//! unlock material — new shares, dealt to files as `init` deals them, or
//! another source — retires the old, and then rotates the root. The live
//! keystore then opens only with the new material, and a copy of it taken
//! before the change, opened with the old, opens no row of the live key
//! table, so a departed custodian's share or a leaked unlock file opens
//! neither. A keystore and key table copied together before the change still
//! hold the tenant keys as they were, and the ceremony says so. Each act is
//! recorded in the audit trail.
//!
//! One more moves the key table between custodians, with no server running
//! (P-custodian-migration): `change-custodian --to bao` rewraps every key row
//! the keystore wraps by OpenBao Transit, and `--to keystore` every row
//! Transit wraps by a new keystore. The keys are the same keys, so nothing
//! sealed under them is rewritten: the rows are moved in one write of the
//! table, each proven to open through the new custodian to the key it was
//! before anything is written, and the table is proven against a copy of
//! itself before the old custodian's material is retired — overwritten with
//! zeros, then removed. A stop at any point leaves the table wholly under one
//! custodian, which one of the two configurations serves; the change run
//! again finishes it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_audit::AuditEvent;
use engram_authz::SYSTEM_REALM;
use engram_bao::{TransitCustodian, TransitKey};
use engram_crypto::{Custodian, KeyId, KeyRing, KeyRingConfig, KeyRng, KeyRow, KeyTable, SystemKeyRng, WrappedKey};
use engram_keystore::{CreateOptions, FileKeyTable, Keystore, Recovery, SecretRef, UnlockSource};

use crate::config::{KeyCustodian, KeySettings, Reference, SecurityConfig, UnlockSetting};

const COMMAND_USAGE: &str = "\
usage: engram-server keystore init (--config FILE | --keystore FILE)
                                   [--split K/N --share-dir DIR | --unlock SOURCE] [--data-dir DATA] [--wal-dir LOG]
       engram-server keystore rotate-root --config FILE [--data-dir DATA] [--wal-dir LOG]
       engram-server keystore change-unlock --config FILE (--to split K/N --share-dir DIR | --to SOURCE)
                                            [--data-dir DATA] [--wal-dir LOG]
       engram-server keystore change-custodian --config CURRENT --target-config TARGET --to bao|keystore
                                               --data-dir DATA [--wal-dir LOG] [--split K/N --share-dir DIR]
       SOURCE is file:PATH, env:NAME, passphrase:file:PATH or passphrase:env:NAME";

/// `engram-server keystore init|rotate-root|change-unlock|change-custodian
/// …`. Starts no server. Returns the process's exit code: 0 when the
/// ceremony was done, 1 when it was not, 2 for a usage error.
pub fn command(args: &[String]) -> i32 {
    let run = match args.first().map(String::as_str) {
        Some("init") => init,
        Some("rotate-root") => rotate_root,
        Some("change-unlock") => change_unlock,
        Some("change-custodian") => change_custodian,
        _ => {
            engram_observe::log::block(engram_observe::log::Level::Info, COMMAND_USAGE);
            return 2;
        }
    };
    run(&args[1..])
}

fn init(args: &[String]) -> i32 {
    let plan = match Plan::read(args) {
        Ok(p) => p,
        Err(e) => {
            engram_observe::log_line!("[engram-server] keystore init: {e}");
            engram_observe::log::block(engram_observe::log::Level::Info, COMMAND_USAGE);
            return 2;
        }
    };
    match plan.run() {
        Ok(said) => {
            report(said);
            0
        }
        Err(e) => {
            engram_observe::log_line!("[engram-server] keystore init: {e}");
            1
        }
    }
}

/// A ceremony's report: its standard output, which is its result — where
/// each file went, never what any of it holds.
fn report(said: Vec<String>) {
    for line in said {
        println!("{line}");
    }
}

/// How the new keystore unlocks.
#[derive(Clone)]
enum How {
    /// Dealt into `n` shares, any `k` of which open it, written into `dir`.
    Split { k: u8, n: u8, dir: PathBuf },
    /// One of the sources a first boot creates.
    Source(UnlockSource),
}

/// What the command line asked for, resolved against the configuration.
struct Plan {
    keystore: PathBuf,
    how: How,
    /// Where the data lives, so an unlock file created beside it is refused.
    data_dir: Option<PathBuf>,
    /// Where a paged store keeps its write-ahead log apart (`--wal-dir`), so
    /// an unlock file created on the log's filesystem is refused as one
    /// beside the data is: a boot over that log refuses it.
    wal_dir: Option<PathBuf>,
    /// How many share references the configuration names, when it does.
    configured_shares: Option<usize>,
}

/// The options `args` gives `keystore <what>`, each once, each one of
/// `allowed`. `--to split K/N` is read as `--to split` and `--split K/N`.
fn read_flags<'a>(args: &'a [String], allowed: &[&str], what: &str) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut flags: Vec<(&str, &str)> = Vec::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let name = flag.as_str();
        if !allowed.contains(&name) {
            // Named back only when it looks like an option: what stands
            // where one belongs may be a secret pasted in the wrong place.
            return Err(if name.starts_with("--") && name.len() <= 32 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                format!("{name:?} is not an option of keystore {what}")
            } else {
                "an argument that is not one of its options was given (not repeated here, in \
                 case it was unlock material)"
                    .to_string()
            });
        }
        let Some(value) = it.next() else {
            return Err(format!("{name} needs a value"));
        };
        if flags.iter().any(|(n, _)| *n == name) {
            return Err(format!("{name} is given twice"));
        }
        flags.push((name, value.as_str()));
        if name == "--to" && value == "split" {
            let Some(kn) = it.next() else {
                return Err("--to split needs K/N, for example --to split 3/5".into());
            };
            flags.push(("--split", kn.as_str()));
        }
    }
    Ok(flags)
}

impl Plan {
    fn read(args: &[String]) -> Result<Plan, String> {
        let flags = read_flags(
            args,
            &["--config", "--keystore", "--split", "--share-dir", "--unlock", "--data-dir", "--wal-dir"],
            "init",
        )?;
        let get = |name: &str| flags.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);

        let config = match get("--config") {
            None => None,
            Some(p) => Some(SecurityConfig::load(Path::new(p)).map_err(|e| e.to_string())?),
        };
        let keys = match &config {
            None => None,
            Some(c) => {
                let k = c.keys.as_ref().ok_or(
                    "the configuration has no [keys]: name the keystore and how it unlocks there, \
                     or give --keystore FILE instead of --config",
                )?;
                if !matches!(k.custodian, KeyCustodian::Keystore) {
                    return Err("[keys] custodian = \"bao\" holds the root key in OpenBao: there is \
                                no keystore to create"
                        .into());
                }
                Some(k)
            }
        };
        let keystore = match (keys, get("--keystore")) {
            (Some(_), Some(_)) => return Err("give --config or --keystore, not both".into()),
            (Some(k), None) => k.keystore.clone(),
            (None, Some(p)) => PathBuf::from(p),
            (None, None) => return Err("name the keystore: --config FILE or --keystore FILE".into()),
        };
        let configured = keys.map(|k| crate::audit::unlock_source(&k.unlock)).transpose()?;

        let split = match (get("--split"), get("--share-dir")) {
            (Some(s), Some(d)) => Some((parse_split(s)?, PathBuf::from(d))),
            (None, None) => None,
            _ => return Err("--split K/N and --share-dir DIR go together".into()),
        };
        let how = match (split, get("--unlock"), configured) {
            (Some(_), Some(_), _) => return Err("give --split or --unlock, not both".into()),
            (Some(((k, n), dir)), None, None | Some(UnlockSource::Split(_))) => How::Split { k, n, dir },
            (Some(_), None, Some(other)) => {
                return Err(format!(
                    "the configuration unlocks with {}, not unlock_shares: the server could not \
                     open a split keystore with it",
                    kind(&other)
                ));
            }
            (None, Some(_), Some(_)) => {
                return Err("with --config the unlock source is the configuration's: --unlock is \
                            for --keystore"
                    .into());
            }
            (None, Some(spec), None) => How::Source(parse_unlock(spec)?),
            (None, None, Some(UnlockSource::Split(_))) => {
                return Err("the configuration unlocks with unlock_shares: give --split K/N \
                            --share-dir DIR, and the shares are written there"
                    .into());
            }
            (None, None, Some(source)) => How::Source(source),
            (None, None, None) => {
                return Err("say how it unlocks: --split K/N --share-dir DIR, or --unlock SOURCE".into());
            }
        };
        let colocated = keys.is_some_and(|k| k.allow_colocated_unlock);
        Ok(Plan {
            keystore,
            how,
            data_dir: get("--data-dir").filter(|_| !colocated).map(PathBuf::from),
            wal_dir: get("--wal-dir").filter(|_| !colocated).map(PathBuf::from),
            configured_shares: keys.and_then(|k| match &k.unlock {
                crate::config::UnlockSetting::Shares(rs) => Some(rs.len()),
                _ => None,
            }),
        })
    }

    /// Create the keystore, and say what was made and where everything went —
    /// never what any of it is.
    fn run(self) -> Result<Vec<String>, String> {
        // Before anything is made, the keys directory included. Shares are
        // dealt to custodians and delivered elsewhere before a boot, so they
        // are compared with the log's filesystem here no more than with the
        // data's: a boot compares them where they are delivered.
        if let (How::Source(source), Some(w)) = (&self.how, &self.wal_dir) {
            let refusing = format!("refusing to create the keystore at {}", self.keystore.display());
            crate::at_rest::refuse_unlock_on_the_logs_filesystem(&refusing, &files_of(source), w)?;
        }
        // A keys directory the ceremony makes is its owner's alone, as the
        // keystore and the key table it will hold are.
        if let Some(parent) = self.keystore.parent().filter(|p| !p.as_os_str().is_empty()) {
            engram_keystore::create_dir_owner_only(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let rng = SystemKeyRng::new();
        let at = self.keystore.display();
        let mut said = vec![format!(
            "created the keystore at {at}. BACK IT UP, separately from the data: with its unlock \
             material it is the only way back into anything sealed under it."
        )];
        match self.how {
            How::Split { k, n, dir } => {
                let opts = CreateOptions {
                    split: (k, n),
                    ..CreateOptions::default()
                };
                let (ks, files) = Keystore::create_split(&self.keystore, &dir, &rng, opts)
                    .map_err(|e| format!("creating the keystore at {at}: {e}"))?;
                drop(ks);
                // The ceremony proves itself: the first K files, read back the
                // way a boot reads them, open what it made.
                let first = UnlockSource::Split(files[..k as usize].iter().cloned().map(SecretRef::File).collect());
                Keystore::open(&self.keystore, &first, None).map_err(|e| {
                    format!("the keystore at {at} was created, and {k} of its shares do not open it: {e}")
                })?;
                said.push(format!(
                    "its unlock key is split into {n} shares, any {k} of which open it — proven \
                     with the first {k}. Each is in a file of its own{}:",
                    if engram_keystore::OWNER_ONLY_FILES {
                        ", readable by its owner only"
                    } else {
                        " (on this platform a file takes what its directory gives, so \
                         restrict the directory to yourself)"
                    }
                ));
                said.extend(files.iter().map(|f| format!("  {}", f.display())));
                said.push(format!(
                    "Give each file to a different custodian and remove it from here. Before the \
                     server boots, deliver at least {k} of them to the paths unlock_shares names \
                     under [keys]; no one custodian can open the keystore alone."
                ));
                if let Some(named) = self.configured_shares.filter(|named| *named < k as usize) {
                    said.push(format!(
                        "NOTE: the configuration's unlock_shares names {named} share(s); the \
                         keystore needs {k}, so name at least {k} before booting"
                    ));
                }
            }
            How::Source(source) => {
                let (_ks, recovery) = Keystore::create(
                    &self.keystore,
                    &source,
                    self.data_dir.as_deref(),
                    &rng,
                    CreateOptions::default(),
                )
                .map_err(|e| format!("creating the keystore at {at}: {e}"))?;
                said.push(match (recovery, &source) {
                    (Recovery::UnlockKey(_), UnlockSource::File(p)) => format!(
                        "its unlock key was written to {}{}; keep that file off the data's \
                         filesystem and back it up",
                        p.display(),
                        if engram_keystore::OWNER_ONLY_FILES {
                            ", readable by its owner only"
                        } else {
                            " (on this platform it takes what its directory gives)"
                        }
                    ),
                    (Recovery::Shares(_), _) => {
                        return Err("a split keystore is created with --split, never here".into());
                    }
                    _ => format!(
                        "it opens with the unlock material it was created from: the same {} \
                         under [keys]",
                        kind(&source)
                    ),
                });
            }
        }
        Ok(said)
    }
}

/// `K/N`, with 2 ≤ K ≤ N ≤ 255.
fn parse_split(s: &str) -> Result<(u8, u8), String> {
    let bad = || format!("--split {s:?}: expected K/N, with 2 <= K <= N <= 255 — for example 3/5");
    let (k, n) = s.split_once('/').ok_or_else(bad)?;
    let (k, n): (u8, u8) = (k.trim().parse().map_err(|_| bad())?, n.trim().parse().map_err(|_| bad())?);
    if k < 2 || n < k {
        return Err(bad());
    }
    Ok((k, n))
}

/// An unlock source other than shares, as `--unlock` names it.
fn parse_unlock(s: &str) -> Result<UnlockSource, String> {
    let secret = |r: &str| {
        if let Some(p) = r.strip_prefix("file:") {
            Some(SecretRef::File(PathBuf::from(p)))
        } else {
            r.strip_prefix("env:").map(|n| SecretRef::Env(n.to_string()))
        }
    };
    // A value that is not a source is never repeated: the commonest mistake
    // is the passphrase or the key itself, typed where its place belongs, and
    // the refusal is read by whoever reads this process's log (the library
    // review's #19).
    if let Some(p) = s.strip_prefix("passphrase:") {
        return secret(p).map(UnlockSource::Passphrase).ok_or_else(|| {
            "--unlock passphrase:…: a passphrase is read from passphrase:file:PATH or \
             passphrase:env:NAME (the value given is not repeated here)"
                .to_string()
        });
    }
    match secret(s) {
        Some(SecretRef::File(p)) => Ok(UnlockSource::File(p)),
        Some(SecretRef::Env(n)) => Ok(UnlockSource::Env(n)),
        None => Err("--unlock: expected file:PATH, env:NAME, passphrase:file:PATH or \
                     passphrase:env:NAME (shares are --split K/N --share-dir DIR); the value \
                     given is not repeated here, in case it was the unlock material itself"
            .to_string()),
    }
}

/// The configuration key a source is.
fn kind(s: &UnlockSource) -> &'static str {
    match s {
        UnlockSource::File(_) => "unlock_file",
        UnlockSource::Env(_) => "unlock_env",
        UnlockSource::Passphrase(_) => "unlock_passphrase",
        UnlockSource::Split(_) => "unlock_shares",
    }
}

// ─── The ceremonies over a keystore that exists (remediation plan M25) ──────

/// What `rotate-root` and `change-unlock` act on: the configuration, its
/// `[keys]`, and the data directory, when one was given — so unlock material
/// beside it is refused, and the act is recorded in its audit trail — and
/// the directory a paged store keeps its write-ahead log in, when one was
/// given, so unlock material on its filesystem is refused too.
struct Existing {
    sec: SecurityConfig,
    keys: KeySettings,
    data_dir: Option<PathBuf>,
    wal_dir: Option<PathBuf>,
}

impl Existing {
    fn read(flags: &[(&str, &str)]) -> Result<Existing, String> {
        let get = |name: &str| flags.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        let path = get("--config").ok_or("name the configuration the server boots with: --config FILE")?;
        let mut sec = SecurityConfig::load(Path::new(path)).map_err(|e| e.to_string())?;
        let keys = sec
            .keys
            .clone()
            .ok_or("the configuration has no [keys]: there is no keystore it names")?;
        if !matches!(keys.custodian, KeyCustodian::Keystore) {
            return Err("[keys] custodian = \"bao\" holds the root key in OpenBao: there is no keystore here — \
                        rotate its Transit keys in OpenBao"
                .into());
        }
        sec.data_dir = get("--data-dir").map(PathBuf::from);
        Ok(Existing {
            data_dir: sec.data_dir.clone(),
            wal_dir: get("--wal-dir").map(PathBuf::from),
            sec,
            keys,
        })
    }

    /// Where unlock material beside the data is refused: the data directory,
    /// unless the configuration allows it there.
    fn guarded(&self) -> Option<&Path> {
        self.data_dir.as_deref().filter(|_| !self.keys.allow_colocated_unlock)
    }

    /// Where unlock material on the log's filesystem is refused: the log
    /// directory, unless the configuration allows it there, as a boot over
    /// that log does.
    fn guarded_log(&self) -> Option<&Path> {
        self.wal_dir.as_deref().filter(|_| !self.keys.allow_colocated_unlock)
    }

    /// The keystore, opened with the configuration's unlock material — never
    /// created: these ceremonies change one that exists.
    fn open(&self) -> Result<Keystore, String> {
        self.open_with(Keystore::open, true)
    }

    /// [`Existing::open`] for `change-unlock`, the one act that also opens a
    /// keystore an earlier build made with an empty passphrase: it moves the
    /// keystore off it ([`Keystore::open_to_change_unlock`]). And the one
    /// that opens it with its current material on the data's or the log's
    /// filesystem (remediation plan L-1405): changing the unlock is how that
    /// material is moved off, so the old material's place is not held
    /// against it here, once the new material's has passed the same check
    /// ([`Existing::refuse_new_material_beside_the_data`], and the log's
    /// before it; for `--to split`, the share directory's,
    /// [`Existing::refuse_new_shares_beside_the_data`]). Every other
    /// command, and a boot, keeps the check.
    fn open_to_change_unlock(&self) -> Result<Keystore, String> {
        self.open_with(Keystore::open_to_change_unlock, false)
    }

    /// Open the keystore with `open`, the old material's place checked
    /// against the data's and the log's filesystems when `where_old_is`.
    fn open_with(&self, open: Opener, where_old_is: bool) -> Result<Keystore, String> {
        let k = &self.keys;
        if !k.keystore.exists() {
            return Err(format!(
                "there is no keystore at {}: `engram-server keystore init` creates one",
                k.keystore.display()
            ));
        }
        let source = crate::audit::unlock_source(&k.unlock)?;
        if let Some(w) = self.guarded_log().filter(|_| where_old_is) {
            let refusing = format!("refusing to open the keystore at {}", k.keystore.display());
            crate::at_rest::refuse_unlock_on_the_logs_filesystem(&refusing, &files_of(&source), w)?;
        }
        open(&k.keystore, &source, self.guarded().filter(|_| where_old_is)).map_err(|e| {
            format!("the keystore at {} does not open with the configuration's unlock material: {e}", k.keystore.display())
        })
    }

    /// Refuse new unlock material `new` on the data's filesystem, by name,
    /// before the keystore is opened (remediation plan L-1405): its old
    /// material's place is not held against `change-unlock`, which is how
    /// material is moved off the data's filesystem, so the new material's
    /// is, first. A file not made yet is judged by the directory it will be
    /// made in. Shares named as a source are delivered elsewhere before a
    /// boot, which compares them there, and a variable has no filesystem;
    /// the shares `--to split` writes are judged where they are written
    /// ([`Existing::refuse_new_shares_beside_the_data`]).
    fn refuse_new_material_beside_the_data(&self, new: &UnlockSource) -> Result<(), String> {
        if matches!(new, UnlockSource::Split(_)) {
            return Ok(());
        }
        self.refuse_new_files_beside_the_data(&files_of(new))
    }

    /// [`Existing::refuse_new_material_beside_the_data`] for the `n` shares
    /// `--to split` writes to `dir`, judged by that directory as files not
    /// made yet are — and on the log's filesystem too, as new material named
    /// as a source is (remediation plan L-1405): the old material's place is
    /// not held against the change to them, so theirs is, first.
    fn refuse_new_shares_beside_the_data(&self, dir: &Path, n: u8) -> Result<(), String> {
        let shares: Vec<PathBuf> = (1..=n).map(|i| dir.join(format!("share-{i}"))).collect();
        if let Some(w) = self.guarded_log() {
            let refusing = format!("refusing to change the unlock of the keystore at {}", self.keys.keystore.display());
            crate::at_rest::refuse_unlock_on_the_logs_filesystem(&refusing, &shares, w)?;
        }
        self.refuse_new_files_beside_the_data(&shares)
    }

    /// Refuse new unlock material read from, or written to, `files` on the
    /// data's filesystem, by name.
    fn refuse_new_files_beside_the_data(&self, files: &[PathBuf]) -> Result<(), String> {
        let Some(data) = self.guarded() else {
            return Ok(());
        };
        let refusing = format!("refusing to change the unlock of the keystore at {}", self.keys.keystore.display());
        for file in files {
            let Some(at) = crate::at_rest::judged_unlock(file) else {
                continue;
            };
            match engram_keystore::check_not_colocated(&at, data) {
                Ok(()) => {}
                Err(engram_keystore::KeystoreError::UnlockFileBesideData { .. }) => {
                    return Err(format!(
                        "{refusing}: the new unlock material {} is on the same filesystem as the data it protects \
                         ({}): a stolen disk would carry the ciphertext and the key to it together. Name material on \
                         another filesystem: the change moves the current material off the data's, and nothing was \
                         changed",
                        file.display(),
                        data.display()
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "{refusing}: the new unlock material {} could not be compared with the data's filesystem ({}): \
                         {e}",
                        file.display(),
                        data.display()
                    ));
                }
            }
        }
        Ok(())
    }

    /// The key table, held as a server holds it — so no server runs while
    /// the ceremony does — and a ring over it, for the audit key.
    ///
    /// A table restored from an older copy is refused: until a start has
    /// moved its realms to fresh keys every key's fence is closed, the audit
    /// key's with them, so the act would be done and its record then refused
    /// — out of the trail. The ceremony does not move them itself: it
    /// registers no tenant's own custodian, and would wrap their realms' new
    /// generations under the keystore.
    ///
    /// The table is held to the witness its data directory keeps, as a boot
    /// holds it (the review of the R4 review's F157.b) — the directory given,
    /// or, given none, each one whose witness the table records writing: a
    /// copy of the whole keys directory puts an older ledger back with its
    /// table, and only the witness shows the table older than the last one
    /// the server wrote. Found so, or the witness removed, every key's fence
    /// is closed and the table reported restored before this refuses — so the
    /// next boot moves its realms — and the ceremony seals nothing on a
    /// rewound fence.
    fn ring(&self, custodian: Arc<dyn engram_crypto::Custodian>) -> Result<Arc<KeyRing>, String> {
        let at = self.keys.keystore.with_extension("table");
        let table = Arc::new(FileKeyTable::open(&at).map_err(|e| {
            format!("the key table: {e} (a server serving this keystore holds it: stop the server first)")
        })?);
        let restored = |how: &str| {
            format!(
                "the key table at {} was restored from an older copy{how}, and its realms have not all been \
                 moved to fresh keys yet: nothing is sealed under a key it held until its realm is, this \
                 ceremony's audit record included. Boot the server — it moves them, and its log says any \
                 it could not — stop it, and run the ceremony again",
                at.display()
            )
        };
        if table.restored() {
            return Err(restored(""));
        }
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            custodian,
            Arc::clone(&table) as Arc<dyn KeyTable>,
            rng,
            KeyRingConfig::default(),
        ));
        // The data directory named, or — none named — every one whose
        // witness the table records writing, where it is still there (the
        // P-keyring follow-up): a ceremony run with no --data-dir is held to
        // the witness as one run with it is.
        let witnessed: Vec<PathBuf> = match self.data_dir.as_deref() {
            Some(d) => vec![d.to_path_buf()],
            None => table.witnesses().iter().filter_map(|w| w.parent().map(Path::to_path_buf)).collect(),
        };
        for dir in witnessed.iter().filter(|d| d.is_dir()) {
            let dir = dir.as_path();
            // A directory restored from a backup and not started over since
            // (L-2613): its first start decides whether the table is taken
            // as restored, and the ceremony seals nothing before it.
            if crate::at_rest::restore_owed(dir) {
                return Err(restored(&format!(
                    ", or may have been — the data directory {} was restored from a backup ({}), with keys that may \
                     be older than the last ones its writer used, and no server has started over it since",
                    dir.display(),
                    crate::at_rest::KEY_TABLE_RESTORE_OWED
                )));
            }
            let found = crate::at_rest::witness_key_table(&ring, &table, dir)?;
            // The records of column generations made for a directory go with
            // the directory the table last wrote its witness in (L-1854).
            if let Some(said) = crate::at_rest::witnessed_records_said(dir, &found) {
                engram_observe::log_warn!("[engram-server] {said}");
            }
            match found {
                engram_keystore::table::Witnessed::Restored { table: found, witness } => {
                    return Err(restored(&format!(
                        " — it is at generation {found}, and the data directory {} records it written at generation \
                         {witness} ({}): the whole keys directory was put back, the table's ledger with it",
                        dir.display(),
                        crate::at_rest::KEY_TABLE_WITNESS
                    )));
                }
                engram_keystore::table::Witnessed::Removed { table: found } => {
                    return Err(restored(&format!(
                        ", or may have been — it is at generation {found}, it records writing its witness in the data \
                         directory {} ({}), and the witness is gone, as it would be removed to hide a restore",
                        dir.display(),
                        crate::at_rest::KEY_TABLE_WITNESS
                    )));
                }
                engram_keystore::table::Witnessed::New
                | engram_keystore::table::Witnessed::Current
                | engram_keystore::table::Witnessed::Moved { .. }
                | engram_keystore::table::Witnessed::Copied { .. }
                | engram_keystore::table::Witnessed::Behind { .. } => {}
            }
        }
        Ok(ring)
    }
}

/// What a ceremony over an existing keystore does, given what it acts on and
/// its options.
type Act = fn(Existing, &[(&str, &str)]) -> Result<Vec<String>, String>;

/// How a ceremony opens the keystore: [`Keystore::open`], or
/// [`Keystore::open_to_change_unlock`].
type Opener = fn(&Path, &UnlockSource, Option<&Path>) -> Result<Keystore, engram_keystore::KeystoreError>;

/// Run a ceremony: its output on stdout, its refusal through the log sink.
fn ceremony(args: &[String], what: &str, allowed: &[&str], act: Act) -> i32 {
    let flags = match read_flags(args, allowed, what) {
        Ok(f) => f,
        Err(e) => {
            engram_observe::log_line!("[engram-server] keystore {what}: {e}");
            engram_observe::log::block(engram_observe::log::Level::Info, COMMAND_USAGE);
            return 2;
        }
    };
    let existing = match Existing::read(&flags) {
        Ok(x) => x,
        Err(e) => {
            engram_observe::log_line!("[engram-server] keystore {what}: {e}");
            engram_observe::log::block(engram_observe::log::Level::Info, COMMAND_USAGE);
            return 2;
        }
    };
    match act(existing, &flags) {
        Ok(said) => {
            report(said);
            0
        }
        Err(e) => {
            engram_observe::log_line!("[engram-server] keystore {what}: {e}");
            1
        }
    }
}

/// `keystore rotate-root`: a new root generation, every key row the keystore
/// wraps rewrapped under it, the old root forgotten — the act
/// `[keys] root_rotation_days` does on a schedule.
fn rotate_root(args: &[String]) -> i32 {
    ceremony(args, "rotate-root", &["--config", "--data-dir", "--wal-dir"], |x, _| {
        let ks = x.open()?;
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let ring = x.ring(Arc::new(ks.into_rotating_custodian(rng)))?;
        let trail = crate::audit::CommandTrail::open(&x.sec, Arc::clone(&ring))?;
        let rotated = ring
            .rotate_root()
            .map_err(|e| format!("the root rotation stopped, and every root is kept, so every key still unwraps: {e}"))?
            .ok_or("the keystore's custodian did not rotate its root")?;
        let at = x.keys.keystore.display();
        let mut said = vec![format!(
            "rotated the root of the keystore at {at} to root generation {}: {} key row(s) rewrapped under it, \
             and the old root forgotten. Back the keystore and its key table up again, together: a keystore \
             backed up before now no longer opens the live table's rows",
            rotated.root, rotated.rewrapped
        )];
        if let Err(e) = crate::at_rest::stamp_root_rotation(&x.keys.keystore, crate::unix_ms()) {
            said.push(format!(
                "NOTE: the rotation's stamp {} could not be written ({e}): a schedule would rotate it again",
                crate::at_rest::root_stamp(&x.keys.keystore).display()
            ));
        }
        if let Some(mut t) = trail {
            t.record(AuditEvent::key("rotate root", SYSTEM_REALM, rotated.root)).map_err(|e| {
                format!("the root rotated to generation {}, and the audit trail did not take its record: {e}", rotated.root)
            })?;
        }
        Ok(said)
    })
}

/// What `--to` asks the keystore to unlock with.
enum To {
    Split { k: u8, n: u8, dir: PathBuf },
    Source(UnlockSource),
}

/// `keystore change-unlock`: the keystore's roots rewrapped under new unlock
/// material, the old material retired, and then the root rotated — so a copy
/// of the keystore taken before the change, opened with the old material,
/// opens no row of the live key table.
fn change_unlock(args: &[String]) -> i32 {
    ceremony(args, "change-unlock", &["--config", "--data-dir", "--wal-dir", "--to", "--share-dir"], |x, flags| {
        let get = |name: &str| flags.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        let to = match (get("--to"), get("--split"), get("--share-dir")) {
            (Some("split"), Some(kn), Some(dir)) => {
                let (k, n) = parse_split(kn)?;
                To::Split { k, n, dir: PathBuf::from(dir) }
            }
            (Some("split"), _, None) => {
                return Err("--to split K/N needs --share-dir DIR, where the shares are written".into());
            }
            (Some(spec), None, None) => To::Source(parse_unlock(spec)?),
            (Some(_), None, Some(_)) => return Err("--share-dir goes with --to split K/N".into()),
            _ => return Err("say what it unlocks with: --to split K/N --share-dir DIR, or --to SOURCE".into()),
        };
        let old = x.keys.unlock.clone();
        // New material read from where the old is retires nothing, and the
        // old files are removed below: a new source that reads one of them
        // under another name would be left with nothing to read. Compared by
        // the file's identity, never its spelling.
        if let To::Source(new) = &to {
            let old_reads = read_from(&crate::audit::unlock_source(&old)?);
            if let Some(r) = read_from(new).iter().find(|n| old_reads.iter().any(|o| same_place(o, n))) {
                return Err(format!(
                    "the new unlock material is read from where the old is — {} — so nothing would be retired: \
                     name a file or variable that does not hold the old material",
                    place(r)
                ));
            }
            // New material on the log's filesystem, or the data's, refused
            // before the keystore is opened: the old material's place is not
            // held against the opening, which is how material is moved off
            // either (remediation plan L-1405), so the new material's is.
            if let Some(w) = x.guarded_log() {
                let refusing = format!("refusing to change the unlock of the keystore at {}", x.keys.keystore.display());
                crate::at_rest::refuse_unlock_on_the_logs_filesystem(&refusing, &files_of(new), w)?;
            }
            x.refuse_new_material_beside_the_data(new)?;
        }
        if let To::Split { n, dir, .. } = &to {
            x.refuse_new_shares_beside_the_data(dir, *n)?;
        }
        // Held open, as a server that rotates its root on a schedule holds
        // it: the unlock is changed through it, and the root rotated after.
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let ks = Arc::new(x.open_to_change_unlock()?.into_rotating_custodian(rng));
        let ring = x.ring(Arc::clone(&ks) as Arc<dyn engram_crypto::Custodian>)?;
        let mut trail = crate::audit::CommandTrail::open(&x.sec, Arc::clone(&ring))?;
        let at = x.keys.keystore.display().to_string();
        let mut said = Vec::new();
        let new_reads: Vec<SecretRef> = match to {
            To::Split { k, n, dir } => {
                let opts = CreateOptions {
                    split: (k, n),
                    ..CreateOptions::default()
                };
                let files = ks
                    .change_unlock_to_split(&dir, opts)
                    .map_err(|e| format!("changing the unlock of the keystore at {at}: {e}"))?;
                // Proven the way a boot reads them: the first K open it. A
                // refusal still says where the shares went: they are the
                // only way in now.
                let first = UnlockSource::Split(files[..k as usize].iter().cloned().map(SecretRef::File).collect());
                if let Err(e) = Keystore::open(&x.keys.keystore, &first, None) {
                    let mut went = vec![format!("the keystore at {at} was rewritten under {n} new shares, in:")];
                    went.extend(files.iter().map(|f| format!("  {}", f.display())));
                    return failed(went, format!("the keystore at {at} was rewritten, and {k} of its new shares do not open it: {e}"));
                }
                said.push(format!(
                    "the keystore at {at} now unlocks with {k} of {n} new shares — proven with the first {k} — and \
                     with nothing it unlocked with before. Each is in a file of its own{}:",
                    if engram_keystore::OWNER_ONLY_FILES {
                        ", readable by its owner only"
                    } else {
                        " (on this platform a file takes what its directory gives, so restrict the directory \
                         to yourself)"
                    }
                ));
                said.extend(files.iter().map(|f| format!("  {}", f.display())));
                said.push(format!(
                    "Give each file to a different custodian and remove it from here. Before the server boots, \
                     replace the unlock setting under [keys] with unlock_shares naming at least {k} of them where \
                     they are delivered."
                ));
                files.into_iter().map(SecretRef::File).collect()
            }
            To::Source(source) => {
                let recovery = ks
                    .change_unlock(&source, x.guarded(), CreateOptions::default())
                    .map_err(|e| format!("changing the unlock of the keystore at {at}: {e}"))?;
                let written = match (&recovery, &source) {
                    (Recovery::UnlockKey(_), UnlockSource::File(p)) => Some(p),
                    _ => None,
                };
                if let Err(e) = Keystore::open(&x.keys.keystore, &source, x.guarded()) {
                    let went = written
                        .map(|p| vec![format!("the keystore at {at} was rewritten under a new key, written to {}", p.display())])
                        .unwrap_or_default();
                    return failed(went, format!("the keystore at {at} was rewritten, and its new unlock material does not open it: {e}"));
                }
                said.push(match written {
                    Some(p) => format!(
                        "the keystore at {at} now unlocks with a new key, written to {}; keep that file off the \
                         data's filesystem and back it up",
                        p.display()
                    ),
                    None => format!("the keystore at {at} now unlocks with the {} given", kind(&source)),
                });
                said.push(format!(
                    "Before the server boots, set {} under [keys] to it, in place of the old unlock setting.",
                    kind(&source)
                ));
                read_from(&source)
            }
        };
        let root = ks.root_epochs().last().copied().unwrap_or(0);
        if let Some(t) = trail.as_mut() {
            if let Err(e) = t.record(AuditEvent::key("change unlock", SYSTEM_REALM, root)) {
                return failed(said, format!("the unlock changed, and the audit trail did not take its record: {e}"));
            }
        }
        // The old material opens nothing now: the files of it this server
        // reads are retired, so a copy left behind is not mistaken for a way
        // in — never one the new material is read from, whatever its name.
        // Overwritten with zeros before they are removed, as a change of
        // custodian retires them (ledger L-2089): the old unlock key opens
        // every copy of the keystore taken before the change, and removed
        // alone it stayed in the blocks a later snapshot of the volume reads.
        for f in retired_files(&old) {
            if new_reads.iter().any(|n| same_place(n, &SecretRef::File(f.clone()))) {
                said.push(format!("NOTE: {} is kept: the new unlock material is read from it", f.display()));
                continue;
            }
            match retire_file(&f) {
                Ok(true) => said.push(format!(
                    "retired the old unlock material at {}, overwritten with zeros and then removed",
                    f.display()
                )),
                Ok(false) => {}
                Err(e) if cannot_write(&e) => said.push(format!(
                    "NOTE: the old unlock material at {} opens nothing now, and the change cannot overwrite or remove \
                     it where it is kept ({e}): remove it from where it is kept",
                    f.display()
                )),
                Err(e) => said.push(format!(
                    "NOTE: the old unlock material at {} opens nothing now, and could not be retired ({e}): remove it",
                    f.display()
                )),
            }
        }
        if matches!(old, UnlockSetting::Passphrase(_) | UnlockSetting::Env(_)) {
            said.push("the old passphrase or variable opens nothing now: remove it from where it is kept".into());
        }
        // A backup of the keystore opens with the material it was taken
        // under, which is retired: the verification on record no longer
        // holds.
        let _ = std::fs::remove_file(crate::at_rest::backup_stamp(&x.keys.keystore));

        // A copy of the keystore from before the change still opens with the
        // old material, and its roots are the live ones: the backups an
        // operator keeps, or a copy taken with a leaked unlock file or a
        // departed custodian's share. A new root, which no such copy holds,
        // keeps every one of them from opening the live key table.
        let rotated = match ring.rotate_root() {
            Ok(Some(r)) => r,
            Ok(None) => return failed(said, "the keystore's custodian did not rotate its root".into()),
            Err(e) => {
                return failed(
                    said,
                    format!(
                        "the unlock changed, and the root rotation that follows it stopped, every root kept ({e}): \
                         until the root is rotated, a copy of the keystore taken before the change, opened with the \
                         old material, still opens the live key table. Run `engram-server keystore rotate-root` with \
                         the same --config and --data-dir"
                    ),
                );
            }
        };
        said.push(format!(
            "rotated its root to generation {}: {} key row(s) rewrapped under it, and the old root forgotten, so a \
             copy of the keystore taken before this change, opened with the old material, opens no row of the live \
             key table. A keystore and key table copied together before now still open with the old material, and \
             hold the tenant keys as they were: destroy such copies, and if the old material may have leaked, also \
             rotate the tenant keys (ROTATE KEYS FOR REALM r)",
            rotated.root, rotated.rewrapped
        ));
        if let Err(e) = crate::at_rest::stamp_root_rotation(&x.keys.keystore, crate::unix_ms()) {
            said.push(format!(
                "NOTE: the rotation's stamp {} could not be written ({e}): a schedule would rotate it again",
                crate::at_rest::root_stamp(&x.keys.keystore).display()
            ));
        }
        if let Some(t) = trail.as_mut() {
            if let Err(e) = t.record(AuditEvent::key("rotate root", SYSTEM_REALM, rotated.root)) {
                return failed(
                    said,
                    format!("the root rotated to generation {}, and the audit trail did not take its record: {e}", rotated.root),
                );
            }
        }
        said.push(
            "Back the keystore up again and verify it (--verify-keystore-backup): a backup taken before now opens \
             only with the old material"
                .into(),
        );
        Ok(said)
    })
}

/// A ceremony stopped after it changed something: what it did is said on
/// its output — where the new shares or unlock file are, which may be the
/// only way in — and `e` is its refusal.
fn failed(said: Vec<String>, e: String) -> Result<Vec<String>, String> {
    report(said);
    Err(e)
}

/// The files of unlock material `u` that this server reads, which a change
/// of unlock retires: an unlock file, or the share files.
fn retired_files(u: &UnlockSetting) -> Vec<PathBuf> {
    match u {
        UnlockSetting::File(p) => vec![p.clone()],
        UnlockSetting::Shares(rs) => rs
            .iter()
            .filter_map(|r| match r {
                Reference::File(p) => Some(p.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The files `s` reads its unlock material from.
fn files_of(s: &UnlockSource) -> Vec<PathBuf> {
    read_from(s)
        .into_iter()
        .filter_map(|r| match r {
            SecretRef::File(p) => Some(p),
            SecretRef::Env(_) => None,
        })
        .collect()
}

/// Where `s` reads its unlock material from: each file and each variable.
fn read_from(s: &UnlockSource) -> Vec<SecretRef> {
    match s {
        UnlockSource::File(p) => vec![SecretRef::File(p.clone())],
        UnlockSource::Env(n) => vec![SecretRef::Env(n.clone())],
        UnlockSource::Passphrase(r) => vec![r.clone()],
        UnlockSource::Split(rs) => rs.clone(),
    }
}

/// Whether `a` and `b` read from one place: one variable, or one file — by
/// the file's identity on its volume ([`engram_keystore::same_file`]), so a
/// relative path, `./`, `..`, a symbolic or hard link, or another case on
/// Windows names the file it names.
fn same_place(a: &SecretRef, b: &SecretRef) -> bool {
    match (a, b) {
        (SecretRef::Env(x), SecretRef::Env(y)) => {
            // A variable's name is matched without regard to case on Windows.
            if cfg!(windows) { x.eq_ignore_ascii_case(y) } else { x == y }
        }
        (SecretRef::File(x), SecretRef::File(y)) => x == y || engram_keystore::same_file(x, y).unwrap_or(false),
        _ => false,
    }
}

/// A place unlock material is read from, as a refusal names it: the path,
/// or the variable's name — never what either holds.
fn place(r: &SecretRef) -> String {
    match r {
        SecretRef::File(p) => p.display().to_string(),
        SecretRef::Env(n) => format!("the variable {n}"),
    }
}

// ─── Moving the key table between the keystore and OpenBao ──────────────────
//
// `keystore change-custodian` (P-custodian-migration). With the server
// stopped, every key row the built-in keystore wraps is rewrapped by OpenBao
// Transit — or, the way back, every row Transit wraps by a new keystore — in
// one write of the key table, and proven against a copy of the table kept
// from before the write before the old custodian's material is retired. The
// keys are the same keys: no value is rewritten.
//
// The order, and what a stop leaves:
//
// - Checks, with nothing written anywhere: OpenBao's login, the table's
//   record there, the Transit keys the rows go under, every row opened
//   through the custodian it names, the data directory's witness, and on
//   the way back the place of the new keystore's unlock material — how it
//   is unlocked, a usage, is settled before any of them. A refusal here
//   leaves every byte as it was. A run after the switch makes
//   the same checks — the record, a row under each key opened through the
//   new custodian, the witness — before it takes the table.
// - The table taken, as a server takes it, and held to its record in
//   OpenBao, before anything is sealed under a key it holds. On the way to
//   OpenBao a record found ahead of the table, or gone from where it wrote
//   it, is not refused by the checks: the keystore's configuration, which
//   serves the table, never reads the record, so the change settles it
//   here — every fence closed, as a restored table's, the generation
//   recorded afresh — and stops, for one start under that configuration.
//   Then the change's start on the audit trail, and a copy of the table
//   kept. Stopped here, the table is wholly under the custodian it was
//   under.
// - The one write: every row moved. Before it the table is under the old
//   custodian, after it under the new — never some rows under each, which
//   no configuration serves.
// - The proof, the change's record, and the old custodian's files retired,
//   the copy kept for the proof first. Stopped here, the table is under the
//   new custodian, and the change run again proves it — every row opened
//   through the new custodian, since a server started meanwhile may have
//   made keys the copy does not hold — records it, and retires what is
//   left; stopped once the retiring had begun, the copy no longer whole, it
//   retires what is left and does nothing else. Unlock material it cannot
//   write where it is kept, even as its owner, is left to its owner, and
//   said.
//
// The witness of the key table the data directory keeps is read and never
// written: the next start writes it, in its own build's format, so a table
// moved by this build is served by the build that served it before.

/// Where `change-custodian` moves the key table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Toward {
    /// From the built-in keystore to OpenBao Transit.
    Bao,
    /// From OpenBao Transit to a new keystore.
    Keystore,
}

impl Toward {
    /// The custodian the rows are moved off, and the one they are moved to,
    /// as the rows name them.
    fn names(self) -> (&'static str, &'static str) {
        match self {
            Toward::Bao => (LOCAL_CUSTODIAN, crate::bao::TRANSIT_CUSTODIAN),
            Toward::Keystore => (crate::bao::TRANSIT_CUSTODIAN, LOCAL_CUSTODIAN),
        }
    }

    /// Each, for the operator.
    fn said(self) -> (&'static str, &'static str) {
        match self {
            Toward::Bao => ("the keystore", "OpenBao"),
            Toward::Keystore => ("OpenBao", "the keystore"),
        }
    }

    /// The change's start and its end, as the audit trail records them.
    fn ops(self) -> (&'static str, &'static str) {
        match self {
            Toward::Bao => ("change custodian to bao begun", "change custodian to bao"),
            Toward::Keystore => ("change custodian to keystore begun", "change custodian to keystore"),
        }
    }
}

/// The name the built-in keystore's custodian records in every row it wraps.
const LOCAL_CUSTODIAN: &str = "keystore";

/// The option naming the configuration that serves the key table before the
/// switch, whichever way it moves: the one the server boots with now.
const SERVES_BEFORE: &str = "--config";

/// The option naming the configuration that serves the key table after the
/// switch, every row under the custodian it names.
const SERVES_AFTER: &str = "--target-config";

/// What `change-custodian` acts on: the configuration the server boots with
/// now, the one it boots with after, each with the `[keys]` it names — or,
/// naming none, the keystore generated beside the data directory, as a boot
/// takes them — and the data directory, whose witness of the key table is
/// checked and whose trail takes the change.
struct Change {
    current: SecurityConfig,
    current_keys: KeySettings,
    target: SecurityConfig,
    target_keys: KeySettings,
    toward: Toward,
    data_dir: PathBuf,
    wal_dir: Option<PathBuf>,
    /// How the new keystore of the way back is unlocked: dealt into shares
    /// by `--split K/N --share-dir DIR` for a target configuration that names
    /// unlock_shares, or else from the target's own unlock source. `None` on
    /// the way to OpenBao.
    back: Option<How>,
    /// The key table both name.
    table: PathBuf,
}

/// The keys `sec` names: its `[keys]`, or the keystore generated beside the
/// data directory `data`, as a boot over it takes them.
fn keys_of(sec: &SecurityConfig, data: &Path) -> KeySettings {
    sec.keys.clone().unwrap_or_else(|| crate::at_rest::default_keys(data))
}

/// Whether `a` and `b` name one file or directory: the same spelling, the
/// same file on its volume ([`engram_keystore::same_file`]), or the same name
/// in one directory, for one not made yet.
fn same_path(a: &Path, b: &Path) -> bool {
    if a == b || engram_keystore::same_file(a, b).unwrap_or(false) {
        return true;
    }
    let resolved = |p: &Path| {
        let parent = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        std::fs::canonicalize(parent).ok().map(|d| d.join(p.file_name().unwrap_or_default()))
    };
    matches!((resolved(a), resolved(b)), (Some(x), Some(y)) if x == y)
}

/// `keystore change-custodian`: the key table moved to OpenBao Transit
/// (`--to bao`) or back to a new keystore (`--to keystore`).
fn change_custodian(args: &[String]) -> i32 {
    let what = "change-custodian";
    let allowed = ["--config", "--target-config", "--to", "--data-dir", "--wal-dir", "--split", "--share-dir"];
    let change = match read_flags(args, &allowed, what).and_then(|flags| Change::read(&flags)) {
        Ok(c) => c,
        Err(e) => {
            engram_observe::log_line!("[engram-server] keystore {what}: {e}");
            engram_observe::log::block(engram_observe::log::Level::Info, COMMAND_USAGE);
            return 2;
        }
    };
    match change.run() {
        Ok(said) => {
            report(said);
            0
        }
        Err(e) => {
            engram_observe::log_line!("[engram-server] keystore {what}: {e}");
            1
        }
    }
}

impl Change {
    /// The two configurations and the data directory, refused by name where
    /// they do not describe one table moving between the two custodians: the
    /// same key table, the same customer-held keys and the same audit trail,
    /// the custodian `--to` names on the target's side and the other on the
    /// current's.
    fn read(flags: &[(&str, &str)]) -> Result<Change, String> {
        let get = |name: &str| flags.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        let toward = match get("--to") {
            Some("bao") => Toward::Bao,
            Some("keystore") => Toward::Keystore,
            Some(_) => return Err("--to names where the key table moves: bao or keystore".into()),
            None => return Err("say where the key table moves: --to bao or --to keystore".into()),
        };
        let data_dir = PathBuf::from(get("--data-dir").ok_or(
            "name the data directory the key table serves: --data-dir DATA. Its witness of the table is checked, its \
             trail takes the change, and with no [keys] its keys are beside it",
        )?);
        let load = |flag: &str, what: &str| -> Result<SecurityConfig, String> {
            let p = get(flag).ok_or_else(|| format!("name {what}: {flag} FILE"))?;
            let mut sec = SecurityConfig::load(Path::new(p)).map_err(|e| format!("{what} {p}: {e}"))?;
            sec.data_dir = Some(data_dir.clone());
            Ok(sec)
        };
        let current = load("--config", "the configuration the server boots with now")?;
        let target = load("--target-config", "the configuration the server boots with after the change")?;
        let (current_keys, target_keys) = (keys_of(&current, &data_dir), keys_of(&target, &data_dir));
        let bao = |k: &KeySettings| matches!(k.custodian, KeyCustodian::Bao { .. });
        let (from_side, to_side) = match toward {
            Toward::Bao => (&current_keys, &target_keys),
            Toward::Keystore => (&target_keys, &current_keys),
        };
        if bao(from_side) {
            return Err(match toward {
                Toward::Bao => "--to bao: the configuration given with --config names custodian = \"bao\" already; \
                                the change moves a key table from the built-in keystore"
                    .into(),
                Toward::Keystore => "--to keystore: the configuration given with --target-config names custodian = \
                                     \"bao\"; it must name the keystore the table moves to"
                    .into(),
            });
        }
        if !bao(to_side) || to_side.bao.is_none() {
            return Err(match toward {
                Toward::Bao => "--to bao: the configuration given with --target-config must name custodian = \"bao\" \
                                under [keys], with its [bao] connection"
                    .into(),
                Toward::Keystore => "--to keystore: the configuration given with --config must name custodian = \
                                     \"bao\" under [keys], with its [bao] connection: the change moves a key table \
                                     from OpenBao"
                    .into(),
            });
        }
        let table = current_keys.keystore.with_extension("table");
        let target_table = target_keys.keystore.with_extension("table");
        if !table.is_file() {
            return Err(format!(
                "there is no key table at {}, which the configuration given with --config names: nothing to move",
                table.display()
            ));
        }
        if !same_path(&table, &target_table) {
            return Err(format!(
                "the two configurations name two key tables, {} and {}: the change moves one table's rows to \
                 another custodian, in place. Name the same keystore under [keys] in both",
                table.display(),
                target_table.display()
            ));
        }
        if current_keys.tenants != target_keys.tenants {
            return Err("[[keys.tenant]] differs between the two configurations: the change moves the server's own \
                        custodian, and every realm under a customer-held key stays under it. Declare the same \
                        customer-held keys in both"
                .into());
        }
        let trail = |sec: &SecurityConfig| sec.audit_place().map(|p| (p.dir, p.beacons));
        let same_trail = match (trail(&current), trail(&target)) {
            (None, None) => true,
            (Some((d1, b1)), Some((d2, b2))) => same_path(&d1, &d2) && same_path(&b1, &b2),
            _ => false,
        };
        if !same_trail {
            return Err("the two configurations keep the audit trail apart, or one keeps none: the change is recorded \
                        in the trail the server keeps, before and after it. Name the same [audit] dir and beacons in \
                        both"
                .into());
        }
        let split = match (get("--split"), get("--share-dir")) {
            (Some(s), Some(d)) => {
                let (k, n) = parse_split(s)?;
                Some((k, n, PathBuf::from(d)))
            }
            (None, None) => None,
            _ => return Err("--split K/N and --share-dir DIR go together".into()),
        };
        // How the way back's keystore is unlocked, settled here with the
        // other usage, before OpenBao is asked anything or the table taken:
        // a --split that does not fit the target's unlock setting is the
        // command line's mistake, and found later it would be refused only
        // once the table had been held to its record in OpenBao.
        let back = match toward {
            Toward::Bao if split.is_some() => {
                return Err("--split deals the unlock key of the keystore the way back makes: it goes with --to keystore".into());
            }
            Toward::Bao => None,
            Toward::Keystore => {
                let configured = crate::audit::unlock_source(&target_keys.unlock)
                    .map_err(|e| format!("the unlock setting of the configuration given with --target-config: {e}"))?;
                Some(match (split, configured) {
                    (Some((k, n, dir)), UnlockSource::Split(_)) => How::Split { k, n, dir },
                    (Some(_), other) => {
                        return Err(format!(
                            "the configuration given with --target-config unlocks with {}, not unlock_shares: --split \
                             deals shares only for a keystore that opens with them",
                            kind(&other)
                        ));
                    }
                    (None, UnlockSource::Split(_)) => {
                        return Err("the configuration given with --target-config unlocks with unlock_shares: give \
                                    --split K/N --share-dir DIR, and the new keystore's shares are written there"
                            .into());
                    }
                    (None, source) => How::Source(source),
                })
            }
        };
        Ok(Change {
            current,
            current_keys,
            target,
            target_keys,
            toward,
            data_dir,
            wal_dir: get("--wal-dir").map(PathBuf::from),
            back,
            table,
        })
    }

    /// The keys naming OpenBao: the target's on the way there, the current's
    /// on the way back.
    fn bao_keys(&self) -> &KeySettings {
        match self.toward {
            Toward::Bao => &self.target_keys,
            Toward::Keystore => &self.current_keys,
        }
    }

    /// The configuration naming the keystore, and its keys.
    fn keystore_keys(&self) -> (&SecurityConfig, &KeySettings) {
        match self.toward {
            Toward::Bao => (&self.current, &self.current_keys),
            Toward::Keystore => (&self.target, &self.target_keys),
        }
    }

    /// The keystore the configuration that names it holds, opened with its
    /// unlock material as `rotate-root` opens it.
    fn open_keystore(&self) -> Result<Keystore, String> {
        let (sec, keys) = self.keystore_keys();
        Existing {
            sec: sec.clone(),
            keys: keys.clone(),
            data_dir: Some(self.data_dir.clone()),
            wal_dir: self.wal_dir.clone(),
        }
        .open()
    }

    /// Where the table is copied before the switch: the proof's other side.
    fn copy_path(&self) -> PathBuf {
        let mut name = self.table.file_name().unwrap_or_default().to_os_string();
        name.push(".before-custodian-change");
        self.table.with_file_name(name)
    }

    /// The files of the custodian the table moved off that are still there
    /// to retire: the copy kept for the proof, and on the way to OpenBao the
    /// keystore, its unlock files and its stamps.
    fn left_to_retire(&self) -> Vec<PathBuf> {
        let mut files = vec![self.copy_path()];
        if self.toward == Toward::Bao {
            files.push(self.current_keys.keystore.clone());
            files.extend(retired_files(&self.current_keys.unlock));
            files.push(crate::at_rest::backup_stamp(&self.current_keys.keystore));
            files.push(crate::at_rest::root_stamp(&self.current_keys.keystore));
        }
        files.into_iter().filter(|f| f.exists()).collect()
    }

    /// Refuse a table that is not ready to move: one restored from an older
    /// copy, whose realms a start moves to fresh keys first, and one whose
    /// destruction a stop left unfinished, which a start finishes — a start
    /// under the configuration the option `serves` names, the one that serves
    /// the table now: the configuration given with --config until the
    /// switch, and the one given with --target-config after it, under which
    /// alone the table's realms are served.
    fn ready(&self, table: &FileKeyTable, serves: &str) -> Result<(), String> {
        if table.restored() {
            return Err(format!(
                "the key table at {} was restored from an older copy, and its realms have not all been moved to fresh \
                 keys yet: nothing is sealed under a key it held until its realm is, this change's audit record \
                 included. Boot the server under the configuration given with {serves} — it moves them, and its log \
                 says any it could not — stop it, and run the change again. Nothing was changed",
                self.table.display()
            ));
        }
        let unfinished = !table.pending_destroys().map_err(|e| e.to_string())?.is_empty()
            || table.shreds().map_err(|e| e.to_string())?.values().any(|r| !r.complete);
        if unfinished {
            return Err(format!(
                "the key table at {} records a destruction a stop left unfinished — a realm's shred, or a key's \
                 drop — whose rows are not wrapped again: boot the server under the configuration given with \
                 {serves}, which finishes it, stop it, and run the change again. Nothing was changed",
                self.table.display()
            ));
        }
        Ok(())
    }

    fn run(self) -> Result<Vec<String>, String> {
        let started = std::time::Instant::now();
        let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (from_name, to_name) = self.toward.names();
        let (from_said, to_said) = self.toward.said();
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());

        // R0. Read only: OpenBao first — its login, the table's record there,
        // its Transit keys — then the table, the keystore and the witness.
        // Nothing is written anywhere until every check has passed.
        let transit = self.transit(&calls)?;
        let tenants = crate::bao::custodians(self.bao_keys()).map_err(|e| format!("{e}. Nothing was changed"))?.1;
        let ro = Arc::new(FileKeyTable::open_read_only(&self.table).map_err(|e| format!("the key table: {e}"))?);
        let rows = live_rows(ro.as_ref()).map_err(|e| format!("the key table: {e}"))?;
        let pending: Vec<KeyId> = rows.iter().filter(|(_, w)| w.custodian == from_name).map(|(id, _)| *id).collect();
        // No row left under the old custodian: the switch was made, and the
        // configuration given with --target-config serves the table now.
        self.ready(&ro, if pending.is_empty() { SERVES_AFTER } else { SERVES_BEFORE })?;
        let tenant_names: Vec<String> = tenants.iter().map(|t| t.name().to_string()).collect();
        if let Some((id, w)) = rows
            .iter()
            .find(|(_, w)| w.custodian != from_name && w.custodian != to_name && !tenant_names.contains(&w.custodian))
        {
            return Err(format!(
                "{id} of the key table at {} is wrapped by the custodian {:?}, which neither configuration declares: \
                 declare its [[keys.tenant]] in both, and run the change again. Nothing was changed",
                self.table.display(),
                w.custodian
            ));
        }
        if pending.is_empty() {
            if self.left_to_retire().is_empty() {
                return Ok(vec![format!(
                    "the key table at {} holds no row {from_said} wraps, and nothing of {from_said}'s is left to \
                     retire: the change to {to_said} was made and is finished. Nothing was done",
                    self.table.display()
                )]);
            }
            if self.retiring_begun() {
                // Stopped while the old custodian's files were retired, or
                // with unlock material it could not overwrite: the change was
                // proven and recorded before the first of them was touched,
                // and what is left is retired, with nothing else done.
                let mut said = vec![format!(
                    "the key table at {} holds no row {from_said} wraps, and the change to {to_said} was proven and \
                     recorded before {from_said}'s files were retired: retiring what is left of them",
                    self.table.display()
                )];
                return match self.retire_left(&mut said) {
                    Ok(()) => Ok(said),
                    Err(e) => failed(said, e),
                };
            }
            // After the switch, with nothing retired yet: the checks a run
            // before it makes, read only, before the table is taken.
            let to = self.checked_after_the_switch(&ro, &rows, &transit, &tenants, &rng)?;
            let generation = ro.generation_found();
            drop(ro);
            let said = vec![format!(
                "the key table at {} holds no row {from_said} wraps: the change to {to_said} was made, and is \
                 finished here",
                self.table.display()
            )];
            return self.after_switch(transit, tenants, to, generation, said, &calls, started);
        }
        if self.toward == Toward::Keystore {
            if rows.iter().any(|(_, w)| w.custodian == LOCAL_CUSTODIAN) {
                return Err(format!(
                    "the key table at {} holds rows under a keystore and under OpenBao both: the way back makes a new \
                     keystore for a table OpenBao holds. Nothing was changed",
                    self.table.display()
                ));
            }
            if self.target_keys.keystore.exists() {
                return Err(format!(
                    "there is a keystore at {} already, and the key table is under OpenBao: the way back makes a new \
                     keystore for the table and never takes one that is there — another table's, or one an earlier \
                     run of this change made and stopped before its switch, which nothing is sealed under. Remove it, \
                     and the unlock material made with it, and run the change again. Nothing was changed",
                    self.target_keys.keystore.display()
                ));
            }
            // The shares are dealt into files of their own, and a share is
            // never overwritten, nor retired by a run that did not deal it:
            // one there may be another keystore's, and the one way into a
            // backup of it. Unlock material of a source of its own is refused
            // here where making the keystore would refuse it, before the
            // table is taken.
            match &self.back {
                Some(How::Split { n, dir, .. }) => {
                    if let Some(f) = (1..=*n).map(|i| dir.join(format!("share-{i}"))).find(|f| f.exists()) {
                        return Err(format!(
                            "{} is there already, and a share is never overwritten: the way back deals the new \
                             keystore's shares into files of their own, and never takes or removes one it did not \
                             deal. Name a --share-dir that holds none of share-1 to share-{n}, or move what is there \
                             away. Nothing was changed",
                            f.display()
                        ));
                    }
                }
                Some(How::Source(source)) => self.refuse_new_unlock_beside_the_data_or_the_log(source)?,
                None => {}
            }
        }
        let transit_dyn: Arc<dyn Custodian> = Arc::clone(&transit) as Arc<dyn Custodian>;
        let from: Arc<dyn Custodian> = match self.toward {
            Toward::Bao => Arc::new(self.open_keystore()?.custodian(Arc::clone(&rng))),
            Toward::Keystore => Arc::clone(&transit_dyn),
        };
        // The table's record in OpenBao: where the table records holding it,
        // or nowhere, and never ahead of it — but on the way there, a record
        // ahead of the table or gone from where it wrote it is the change's
        // own to settle, at W1 below.
        let (place, anchored_here) = self.record_checked(&ro, SERVES_BEFORE, self.toward == Toward::Bao)?;
        let generation = ro.generation_found();
        // The Transit keys the rows go under: none there yet, unless an
        // earlier run of this change, which recorded the table at the same
        // place first, made them.
        if self.toward == Toward::Bao {
            let keys: BTreeSet<String> = pending.iter().map(|id| transit.key_for(*id)).collect();
            for key in &keys {
                let there = transit
                    .has_key(key)
                    .map_err(|e| format!("OpenBao, asked whether the Transit key {key} is there: {e}. Nothing was changed"))?;
                if there && !anchored_here {
                    return Err(format!(
                        "OpenBao holds a Transit key {key} already, and the key table at {} records holding nothing \
                         at {place}: another server's keys are named under the same prefix. Name a transit_prefix of \
                         this table's own. Nothing was changed",
                        self.table.display()
                    ));
                }
            }
        }
        // Every row opens, through the custodian it names: a dry run.
        let by_name = |name: &str| -> Option<Arc<dyn Custodian>> {
            if name == from_name {
                return Some(Arc::clone(&from));
            }
            if name == crate::bao::TRANSIT_CUSTODIAN {
                return Some(Arc::clone(&transit_dyn));
            }
            tenants.iter().find(|t| t.name() == name).cloned()
        };
        for (id, wrapped) in &rows {
            let opened = by_name(&wrapped.custodian).map(|c| c.unwrap(*id, wrapped));
            match opened {
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    return Err(format!(
                        "{id} of the key table does not open through {:?}: {e}. Nothing was changed",
                        wrapped.custodian
                    ));
                }
                None => return Err(format!("{id} of the key table names no custodian configured. Nothing was changed")),
            }
        }
        // And the witness the data directory keeps of the table: read through
        // a ring that knows both custodians, so its integrity key is had
        // whichever wraps the system realm's.
        let ring0 = KeyRing::new(Arc::clone(&from), Arc::clone(&ro) as Arc<dyn KeyTable>, Arc::clone(&rng), KeyRingConfig::default());
        if self.toward == Toward::Bao {
            ring0.register(Arc::clone(&transit_dyn));
        }
        for t in &tenants {
            ring0.register(Arc::clone(t));
        }
        self.held_to_its_witness(&ring0, &ro, SERVES_BEFORE).map_err(|e| format!("{e}. Nothing was changed"))?;
        drop(ring0);
        drop(ro);

        // R1. The table, held as a server holds it: no server runs meanwhile.
        let table = Arc::new(FileKeyTable::open(&self.table).map_err(|e| {
            format!("the key table: {e} (a server serving these keys holds it: stop the server first). Nothing was changed")
        })?);
        if table.generation_found() != generation || table.restored() {
            return Err(format!(
                "the key table at {} was written between this change's checks and its taking of the table \
                 (generation {generation}, then {}): nothing was moved. Run the change again",
                self.table.display(),
                table.generation_found()
            ));
        }
        // W1. The table held to its record in OpenBao: from here every write
        // of it is recorded there. First, before anything is sealed under a
        // key the table holds — the change's start on the audit trail among
        // them: a record ahead of the table, or gone from where it wrote it,
        // closes every key's fence as a restored table's are, so nothing is
        // sealed on a fence a copy put back may have rewound, and the change
        // stops there. A start under the configuration given with --config,
        // which serves the table until the switch, moves its realms to fresh
        // keys; on the way to OpenBao that is the keystore's, which never
        // reads the record, so a table it serves is settled here or not at
        // all.
        match crate::at_rest::anchor_key_table(self.bao_keys(), &table) {
            Ok(Some(engram_keystore::table::Anchored::New | engram_keystore::table::Anchored::Current)) => {}
            Ok(Some(other)) => {
                return Err(format!(
                    "the key table's record in OpenBao at {place} was found {other:?} as the table was taken, so the \
                     table is treated as restored: every key's fence is closed, and its generation is recorded there \
                     afresh. Nothing was moved. Boot the server under the configuration given with {SERVES_BEFORE}, \
                     which moves its realms to fresh keys, stop it, and run the change again"
                ));
            }
            Ok(None) => return Err("the configuration that names OpenBao names no place for the key table's record".into()),
            Err(e) => return Err(format!("holding the key table to its record in OpenBao at {place}: {e}. Nothing was moved")),
        }

        // The way back's keystore, made now that the table is held: a stop
        // before the switch leaves it, refused by the next run by name; a
        // refusal before the switch retires it.
        let mut said = Vec::new();
        let mut made = Vec::new();
        let to: Arc<dyn Custodian> = match self.toward {
            Toward::Bao => Arc::clone(&transit_dyn),
            Toward::Keystore => match self.new_keystore(&mut said, &mut made) {
                Ok(ks) => Arc::new(ks.custodian(Arc::clone(&rng))),
                Err(e) => return Err(self.unmade(&made, e)),
            },
        };
        let (begun, ended) = self.toward.ops();
        let ring1 = Arc::new(KeyRing::new(Arc::clone(&from), Arc::clone(&table) as Arc<dyn KeyTable>, Arc::clone(&rng), KeyRingConfig::default()));
        ring1.register(Arc::clone(&to));
        for t in &tenants {
            ring1.register(Arc::clone(t));
        }
        let before_the_switch = |said: Vec<String>, e: String| failed(said, self.unmade(&made, e));
        if let Err(e) = ring1.adopt_bindings() {
            return before_the_switch(said, format!("the key ring's custodians: {e}. Nothing was moved"));
        }
        let mut trail = match crate::audit::CommandTrail::open(&self.current, Arc::clone(&ring1)) {
            Ok(t) => t,
            Err(e) => return before_the_switch(said, format!("{e}. Nothing was moved")),
        };
        if let Some(t) = trail.as_mut() {
            if let Err(e) = t.record_before(AuditEvent::key(begun, SYSTEM_REALM, 0)) {
                return before_the_switch(said, format!("the audit trail did not take the change's record, and nothing was moved: {e}"));
            }
        }
        engram_observe::crash_point("admin.custodian_change_between_anchoring_and_the_switch");

        // W2. The table as it is, kept for the proof.
        let copy = self.copy_path();
        if let Err(e) = copy_owner_only(&self.table, &copy) {
            return before_the_switch(said, format!("copying the key table to {} for the proof: {e}. Nothing was moved", copy.display()));
        }

        // W3. Every row moved, each proven to open through the new custodian
        // to the key it was, in one write.
        let changed = match ring1.change_custodian(from_name, Arc::clone(&to)) {
            Ok(c) => c,
            Err(e) => {
                // Which side of the switch the table is on, as the file holds
                // it: one write, so all of it or none.
                let under: Option<BTreeSet<String>> = FileKeyTable::open_read_only(&self.table)
                    .and_then(|t| live_rows(&t))
                    .map(|rows| rows.into_iter().map(|(_, w)| w.custodian).collect())
                    .ok();
                return match under {
                    Some(under) if under.contains(from_name) => before_the_switch(
                        said,
                        format!(
                            "the change stopped: {e}. The key table is under {from_said} as it was: the \
                             configuration given with --config serves it"
                        ),
                    ),
                    Some(_) => failed(
                        said,
                        format!(
                            "the change stopped: {e}. The key table is under {to_said} now: the configuration given \
                             with --target-config serves it. Run the change again to finish it"
                        ),
                    ),
                    None => failed(
                        said,
                        format!(
                            "the change stopped: {e}, and the key table could not be read to tell which custodian it is \
                             under — wholly one, since it is moved in one write. Run the change again, which finds it"
                        ),
                    ),
                };
            }
        };
        drop(trail);
        drop(ring1);
        engram_observe::crash_point("admin.custodian_change_between_the_switch_and_its_record");
        said.push(format!(
            "moved {} key row(s) of {} realm(s) from {from_said} to {to_said}, in one write of the key table at {} \
             (generation {})",
            changed.moved,
            changed.realms,
            self.table.display(),
            table.generation()
        ));
        self.finish(table, &transit, &tenants, to, Some(from), said, &calls, started, ended, Some(changed.moved))
    }

    /// The change found made already, with something of the old custodian's
    /// left: the table taken, held to its record in OpenBao on the way there,
    /// and proven, recorded and retired as after a switch — proven by opening
    /// every row through the custodian it moved to, never against the copy
    /// kept before the switch. A server started under the configuration given
    /// with --target-config between the runs, as the stop's own message says
    /// to, makes keys the copy does not hold — a rotation, a new realm's or
    /// namespace's key, a column key — and the copy would refuse each of them
    /// for good. That every row moved opens to the key it was is proven by
    /// the switch itself, which compares each row through the new custodian
    /// before it writes any; and the old custodian, whose files a stop may
    /// have left part retired, is not opened at all. `to` is that custodian,
    /// and `generation` the table's as [`Change::checked_after_the_switch`]
    /// read it: a table written since is refused, nothing done.
    #[allow(clippy::too_many_arguments)]
    fn after_switch(
        &self,
        transit: Arc<TransitCustodian>,
        tenants: Vec<Arc<dyn Custodian>>,
        to: Arc<dyn Custodian>,
        generation: u64,
        said: Vec<String>,
        calls: &Arc<std::sync::atomic::AtomicU64>,
        started: std::time::Instant,
    ) -> Result<Vec<String>, String> {
        let table = Arc::new(FileKeyTable::open(&self.table).map_err(|e| {
            format!("the key table: {e} (a server serving these keys holds it: stop the server first)")
        })?);
        if table.generation_found() != generation || table.restored() {
            return Err(format!(
                "the key table at {} was written between this change's checks and its taking of the table \
                 (generation {generation}, then {}): nothing was done. Run the change again",
                self.table.display(),
                table.generation_found()
            ));
        }
        if self.toward == Toward::Bao {
            match crate::at_rest::anchor_key_table(&self.target_keys, &table) {
                Ok(Some(engram_keystore::table::Anchored::New | engram_keystore::table::Anchored::Current)) | Ok(None) => {}
                Ok(Some(other)) => {
                    return failed(
                        said,
                        format!(
                            "the key table's record in OpenBao was found {other:?}: boot the server under the \
                             configuration given with --target-config, which settles it, stop it, and run the change \
                             again"
                        ),
                    );
                }
                Err(e) => return failed(said, format!("holding the key table to its record in OpenBao: {e}")),
            }
        }
        let (_, ended) = self.toward.ops();
        self.finish(table, &transit, &tenants, to, None, said, calls, started, ended, None)
    }

    /// R0 for a run after the switch, which takes the table to prove, record
    /// and retire, and moves nothing: the checks a run before the switch
    /// makes, read only, so a refusal leaves every byte as it was. On the way
    /// to OpenBao, the table's record, held to what the table records of it
    /// ([`Change::record_checked`]) — a start under the configuration given
    /// with --target-config, which serves the table now, settles any record
    /// it refuses as ahead or gone. A row under each key that wraps the rows,
    /// opened through the custodian they moved to, so a target naming
    /// another Transit mount or prefix is refused before the table is held
    /// to a record there. And the data directory's witness. Returns that
    /// custodian, through which every row is opened after: the old one is
    /// not asked.
    fn checked_after_the_switch(
        &self,
        ro: &Arc<FileKeyTable>,
        rows: &[(KeyId, WrappedKey)],
        transit: &Arc<TransitCustodian>,
        tenants: &[Arc<dyn Custodian>],
        rng: &Arc<dyn KeyRng>,
    ) -> Result<Arc<dyn Custodian>, String> {
        let (_, to_name) = self.toward.names();
        let (_, to_said) = self.toward.said();
        if self.toward == Toward::Bao {
            self.record_checked(ro, SERVES_AFTER, false)?;
        }
        let to: Arc<dyn Custodian> = match self.toward {
            Toward::Bao => Arc::clone(transit) as Arc<dyn Custodian>,
            Toward::Keystore => Arc::new(self.open_keystore()?.custodian(Arc::clone(rng))),
        };
        // One row under each Transit key and its version — the keystore's
        // rows, under its root generation — at most a call a key.
        let mut tried = BTreeSet::new();
        for (id, wrapped) in rows.iter().filter(|(_, w)| w.custodian == to_name) {
            let key = match self.toward {
                Toward::Bao => transit.key_for(*id),
                Toward::Keystore => String::new(),
            };
            if tried.insert((key, wrapped.root_epoch)) {
                to.unwrap(*id, wrapped).map_err(|e| {
                    format!(
                        "{id} of the key table does not open through {to_said} as the configuration given with \
                         {SERVES_AFTER} names it: {e}. Nothing was changed"
                    )
                })?;
            }
        }
        let ring = KeyRing::new(Arc::clone(&to), Arc::clone(ro) as Arc<dyn KeyTable>, Arc::clone(rng), KeyRingConfig::default());
        for t in tenants {
            ring.register(Arc::clone(t));
        }
        self.held_to_its_witness(&ring, ro, SERVES_AFTER).map_err(|e| format!("{e}. Nothing was changed"))?;
        Ok(to)
    }

    /// The option naming the configuration that names OpenBao: the target's
    /// on the way there, the current one's on the way back.
    fn bao_option(&self) -> &'static str {
        match self.toward {
            Toward::Bao => SERVES_AFTER,
            Toward::Keystore => SERVES_BEFORE,
        }
    }

    /// R0's check of the key table's record in OpenBao, at the place the
    /// configuration naming OpenBao names it, read and nothing written: the
    /// place, and whether the table records holding its generation there.
    ///
    /// Refused by name: a record there that the table records holding
    /// nothing at — another server's table, or an earlier attempt's — and,
    /// with none there, a table that records holding its generation only
    /// elsewhere: a place it never wrote tells nothing of how far it had
    /// got. A record ahead of the table — put back from an older copy — or
    /// gone from a place the table wrote, which cannot be told from one put
    /// back, is refused too, naming the configuration given with `serves`,
    /// which names OpenBao: a start under it holds the table to the record,
    /// treats it as restored and moves its realms to fresh keys. Unless
    /// `settled_at_w1` — on the way to OpenBao, before the switch — where the
    /// configuration that serves the table is the keystore's, which never
    /// reads the record, and the one that names OpenBao serves none of its
    /// rows: no start settles it, so the change does, holding the table to
    /// the record (W1) before anything is sealed, and refusing there, naming
    /// the keystore's configuration.
    fn record_checked(&self, ro: &FileKeyTable, serves: &str, settled_at_w1: bool) -> Result<(String, bool), String> {
        let (place, record) = crate::at_rest::read_key_table_anchor(self.bao_keys())
            .map_err(|e| format!("the key table's record in OpenBao: {e}. Nothing was changed"))?
            .ok_or("the configuration that names OpenBao names no place for the key table's record")?;
        let anchors = ro.anchors();
        let anchored_here = anchors.contains(&place);
        let anchored_elsewhere: Vec<&String> = anchors.iter().filter(|p| **p != place).collect();
        let generation = ro.generation_found();
        let names_bao = self.bao_option();
        match record.generation {
            Some(at) if !anchored_here => Err(format!(
                "{place} holds a key table's generation ({at}), and the key table at {} records holding its own \
                 nowhere there: another server's table is recorded at that place, or an earlier attempt's. Name a \
                 place of this table's own (transit_prefix, anchor_mount) in the configuration given with \
                 {names_bao}, or remove that record if it is no server's. Nothing was changed",
                self.table.display()
            )),
            Some(at) if at > generation && !settled_at_w1 => Err(format!(
                "{place} records the key table at generation {at}, and the table at {} is at generation \
                 {generation}: the table was put back from an older copy. Boot the server under the configuration \
                 given with {serves}, which treats it as restored, stop it, and run the change again. Nothing was \
                 changed",
                self.table.display()
            )),
            None if anchored_here && !settled_at_w1 => Err(format!(
                "the key table at {} records holding its generation at {place}, and nothing is there: removed, and \
                 whether the table was put back cannot be told. Boot the server under the configuration given with \
                 {serves}, which treats the table as restored, stop it, and run the change again. Nothing was \
                 changed",
                self.table.display()
            )),
            None if !anchored_here && !anchored_elsewhere.is_empty() => Err(format!(
                "the key table at {} records holding its generation at {}, not at {place}, which the configuration \
                 given with {names_bao} names: a place the table never wrote tells nothing of how far it had got. \
                 Name the place it holds it at (transit_prefix, anchor_mount). Nothing was changed",
                self.table.display(),
                anchored_elsewhere.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ")
            )),
            _ => Ok((place, anchored_here)),
        }
    }

    /// Whether the files of the custodian the table moved off were being
    /// retired when the change stopped: the copy kept for the proof, made
    /// before the switch and retired first, only once the change was proven
    /// and its end recorded, is no longer whole — its head zeroed, however
    /// little of a large copy's zeroing was done ([`whole`]), or gone. A run
    /// again then retires what is left, and proves and records nothing a
    /// second time. (A copy a hand removed before the end was recorded reads
    /// the same: every row the switch moved was proven before it was
    /// written, and only the record of the change's end is then missing.)
    fn retiring_begun(&self) -> bool {
        !whole(&self.copy_path())
    }

    /// V and X: the table proven under the custodian it was moved to — every
    /// key against the copy kept before the switch, by the run that made the
    /// switch (`from`), or opened through it, by a run after; the witness
    /// through the store's integrity key; the record in OpenBao — the change
    /// recorded, with the rows this run `moved`, or after a switch another
    /// run made, the rows the custodian holds now, and what the old custodian
    /// kept retired.
    #[allow(clippy::too_many_arguments)]
    fn finish(
        &self,
        table: Arc<FileKeyTable>,
        transit: &TransitCustodian,
        tenants: &[Arc<dyn Custodian>],
        to: Arc<dyn Custodian>,
        from: Option<Arc<dyn Custodian>>,
        mut said: Vec<String>,
        calls: &Arc<std::sync::atomic::AtomicU64>,
        started: std::time::Instant,
        ended: &'static str,
        moved: Option<usize>,
    ) -> Result<Vec<String>, String> {
        let (_, to_name) = self.toward.names();
        let (from_said, to_said) = self.toward.said();
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        // The rows the custodian the table moved to holds: what a run after
        // the switch, which moved none itself, records and says.
        let under = match live_rows(table.as_ref()) {
            Ok(rows) => rows.iter().filter(|(_, w)| w.custodian == to_name).count(),
            Err(e) => return failed(said, format!("the key table: {e}")),
        };
        let ring = Arc::new(KeyRing::new(Arc::clone(&to), Arc::clone(&table) as Arc<dyn KeyTable>, rng, KeyRingConfig::default()));
        for t in tenants {
            ring.register(Arc::clone(t));
        }
        if let Err(e) = ring.adopt_bindings() {
            return failed(said, format!("the key ring's custodians: {e}"));
        }
        let with = |first: &Arc<dyn Custodian>| {
            let mut all = vec![Arc::clone(first)];
            all.extend(tenants.iter().cloned());
            all
        };
        // Every live key opens through the custodian it moved to, to the key
        // it was before: proven against the copy kept before the switch by
        // the run that made it, and otherwise — a run after the switch, or
        // the copy gone — by opening every row.
        let copy = self.copy_path();
        let proved = match (&from, whole(&copy)) {
            (Some(from), true) => {
                let before = match FileKeyTable::open_read_only(&copy) {
                    Ok(t) => t,
                    Err(e) => return failed(said, format!("the copy of the key table kept for the proof, {}: {e}", copy.display())),
                };
                match engram_keystore::prove_backup(table.as_ref(), &with(&to), &before, &with(from)) {
                    Ok(p) => format!(
                        "proved: each of the {} live key(s) of {} realm(s) opens through {to_said} to the key it was \
                         under {from_said}",
                        p.live, p.realms
                    ),
                    Err(e) => {
                        return failed(said, format!("the moved key table does not prove against the copy kept before the switch: {e}"));
                    }
                }
            }
            _ => {
                let rows = match live_rows(table.as_ref()) {
                    Ok(r) => r,
                    Err(e) => return failed(said, format!("the key table: {e}")),
                };
                for (id, wrapped) in &rows {
                    let through = if wrapped.custodian == to_name {
                        Some(Arc::clone(&to))
                    } else {
                        tenants.iter().find(|t| t.name() == wrapped.custodian).cloned()
                    };
                    match through.map(|c| c.unwrap(*id, wrapped)) {
                        Some(Ok(_)) => {}
                        Some(Err(e)) => return failed(said, format!("{id} of the key table does not open through {to_said}: {e}")),
                        None => return failed(said, format!("{id} of the key table names no custodian configured")),
                    }
                }
                format!("proved: each of the {} live key(s) opens through {to_said}", rows.len())
            }
        };
        said.push(proved);
        // The witness, verified under the store's integrity key as the new
        // custodian opens it, and left as it is: the next start writes it.
        if let Err(e) = self.held_to_its_witness(&ring, &table, SERVES_AFTER) {
            return failed(said, e);
        }
        if self.toward == Toward::Bao {
            match crate::at_rest::read_key_table_anchor(&self.target_keys) {
                Ok(Some((place, record))) if record.generation == Some(table.generation()) => said.push(format!(
                    "the key table's generation {} is recorded at {place}",
                    table.generation()
                )),
                Ok(Some((place, record))) => {
                    return failed(
                        said,
                        format!(
                            "the key table is at generation {} and OpenBao records {:?} at {place}",
                            table.generation(),
                            record.generation
                        ),
                    );
                }
                Ok(None) => {}
                Err(e) => return failed(said, format!("the key table's record in OpenBao: {e}")),
            }
        }
        // On the record, sealed under the audit key as the new custodian
        // opens it.
        match crate::audit::CommandTrail::open(&self.target, Arc::clone(&ring)) {
            Ok(Some(mut t)) => {
                let op = match moved {
                    Some(moved) => format!("{ended}: {moved} key row(s) moved"),
                    None => format!("{ended} finished: {under} key row(s) under {to_name}"),
                };
                let event = AuditEvent::Key {
                    op,
                    key_realm: SYSTEM_REALM,
                    namespace: None,
                    column_key: None,
                    reference: None,
                    values_deleted: None,
                    epoch: 0,
                };
                if let Err(e) = t.record(event) {
                    return failed(said, format!("the change was made, and the audit trail did not take its record: {e}"));
                }
            }
            Ok(None) => {}
            Err(e) => return failed(said, format!("the change was made, and its audit trail did not open: {e}")),
        }
        drop(ring);
        drop(table);

        // X. What the old custodian kept, retired.
        if let Err(e) = self.retire_left(&mut said) {
            return failed(said, e);
        }
        let keys = self.transit_keys_named(transit);
        match self.toward {
            Toward::Bao => {
                if matches!(self.current_keys.unlock, UnlockSetting::Passphrase(_) | UnlockSetting::Env(_)) {
                    said.push("the keystore's passphrase or variable opens nothing now: remove it from where it is kept".into());
                }
                said.push(format!(
                    "Transit keys at {} the key table's rows are wrapped by (a copy served elsewhere is granted \
                     decrypt with all of them, and encrypt by name with each realm's own, not a namespace's): {keys}",
                    transit.mount()
                ));
                said.push(
                    "NOTE: the change rewraps the keys, it does not change them. A copy of the keystore, its unlock \
                     material and the key table taken before it — a backup, a snapshot of the volume — still opens \
                     every key as it was, the stable and namespace keys, which never rotate, among them: destroy every \
                     such copy. Then rotate each realm's keys (ROTATE KEYS FOR REALM r, the server's own realms \
                     included) and each encrypted column's (ROTATE COLUMN KEY), so what is sealed from now on is under \
                     keys no such copy holds. Serve the server with the configuration given with --target-config"
                        .into(),
                );
            }
            Toward::Keystore => {
                let KeyCustodian::Bao { prefix, anchor_mount, .. } = &self.current_keys.custodian else {
                    return Ok(said);
                };
                said.push(format!(
                    "OpenBao still holds the Transit keys the rows were wrapped by, at {}: {keys}; and the key \
                     table's record at {anchor_mount}/data/{prefix}key-table and {prefix}key-table-columns. A copy of \
                     the key table taken while it was under OpenBao opens with them while they exist: deleting them \
                     is the shred of such copies, and is yours to do — for each key, `bao write \
                     {0}/keys/KEY/config deletion_allowed=true` then `bao delete {0}/keys/KEY`, and `bao kv metadata \
                     delete -mount={anchor_mount} {prefix}key-table` and `{prefix}key-table-columns`. Serve the server \
                     with the configuration given with --target-config, and back the keystore and its key table up",
                    transit.mount()
                ));
            }
        }
        let calls = calls.load(std::sync::atomic::Ordering::Relaxed);
        let ms = started.elapsed().as_millis();
        said.push(match moved {
            Some(moved) => format!("{calls} OpenBao Transit call(s) for {moved} key row(s), in {ms} ms"),
            None => format!(
                "{calls} OpenBao Transit call(s) to finish the change, for the {under} key row(s) {to_said} holds, in \
                 {ms} ms"
            ),
        });
        Ok(said)
    }

    /// X: what the custodian the table moved off kept, retired — each file
    /// overwritten with zeros, synced, then removed; the copy kept for the
    /// proof first, then on the way to OpenBao the keystore, its unlock
    /// files and its stamps — and said. A file only marked read-only is made
    /// writable by its owner and retired as the rest ([`open_to_overwrite`]).
    /// Unlock material the change cannot write where it is kept even so — a
    /// read-only mount, such as a Kubernetes Secret's, or another user's
    /// file — opens nothing once the keystore is gone, so it is left to its
    /// owner and said, as a passphrase or a variable is: it would otherwise
    /// keep the change from ever finishing.
    fn retire_left(&self, said: &mut Vec<String>) -> Result<(), String> {
        let unlock = match self.toward {
            Toward::Bao => retired_files(&self.current_keys.unlock),
            Toward::Keystore => Vec::new(),
        };
        let (mut retired, mut kept) = (Vec::new(), Vec::new());
        let mut stopped = None;
        for f in self.left_to_retire() {
            let keystore = f == self.current_keys.keystore;
            match retire_file(&f) {
                Ok(true) => retired.push(f.display().to_string()),
                Ok(false) => {}
                Err(e) if unlock.contains(&f) && cannot_write(&e) => kept.push(format!("{} ({e})", f.display())),
                Err(e) => {
                    stopped = Some(format!("retiring {}: {e}. Run the change again to finish it", f.display()));
                    break;
                }
            }
            if keystore {
                engram_observe::crash_point("admin.custodian_change_between_retiring_the_keystore_and_its_unlock");
            }
        }
        if !retired.is_empty() {
            said.push(format!("retired, each overwritten with zeros and then removed: {}", retired.join(", ")));
        }
        if !kept.is_empty() {
            said.push(format!(
                "the keystore's unlock material at {} opens nothing now, and the change cannot overwrite or remove it \
                 where it is kept: remove it from where it is kept",
                kept.join(", ")
            ));
        }
        stopped.map_or(Ok(()), Err)
    }

    /// The Transit keys the key table's rows are wrapped by on the OpenBao
    /// side of the change, by name: what a policy that grants a copy of the
    /// table names — each realm's own key for encrypt, by exact path — and
    /// what a revert of the way there deletes.
    fn transit_keys_named(&self, transit: &TransitCustodian) -> String {
        let under = match self.toward {
            Toward::Bao => crate::bao::TRANSIT_CUSTODIAN,
            Toward::Keystore => LOCAL_CUSTODIAN,
        };
        let named: BTreeSet<String> = FileKeyTable::open_read_only(&self.table)
            .and_then(|t| live_rows(&t))
            .unwrap_or_default()
            .into_iter()
            .filter(|(_, w)| w.custodian == under)
            .map(|(id, _)| transit.key_for(id))
            .collect();
        named.into_iter().collect::<Vec<_>>().join(", ")
    }

    /// The Transit custodian the configuration naming OpenBao wraps under —
    /// logged in, so an OpenBao that does not answer refuses the change before
    /// anything is written — its calls counted.
    fn transit(&self, calls: &Arc<std::sync::atomic::AtomicU64>) -> Result<Arc<TransitCustodian>, String> {
        let keys = self.bao_keys();
        let KeyCustodian::Bao { mount, prefix, .. } = &keys.custodian else {
            return Err("the configuration that names OpenBao names no Transit".into());
        };
        let conn = keys.bao.as_ref().ok_or("OpenBao is named in [keys] but no [bao] connection is configured")?;
        let client = crate::bao::client(conn).map_err(|e| format!("{e}. Nothing was changed"))?;
        Ok(Arc::new(
            TransitCustodian::new(client, crate::bao::TRANSIT_CUSTODIAN, mount.clone(), TransitKey::PerRealm { prefix: prefix.clone() })
                .counting(Arc::clone(calls)),
        ))
    }

    /// Refuse a table the data directory's witness shows was put back, or
    /// whose witness is gone, as a boot would find it: read through `ring`,
    /// and written not at all. The refusal names the option `serves` — the
    /// configuration that serves the table now, which a start under settles
    /// it ([`Change::ready`]). It does not say whether anything was changed:
    /// a refusal in the checks says so, and one in the proof after the
    /// switch comes once the table is written.
    fn held_to_its_witness(&self, ring: &KeyRing, table: &FileKeyTable, serves: &str) -> Result<(), String> {
        use engram_keystore::table::Witnessed;
        match crate::at_rest::read_key_table_witness(ring, table, &self.data_dir)? {
            Witnessed::Restored { table: found, witness } => Err(format!(
                "the key table at {} is at generation {found}, and the data directory {} records it written at \
                 generation {witness} ({}): the keys directory was put back from an older copy. Boot the server under \
                 the configuration given with {serves} — it moves the realms to fresh keys — stop it, and run the \
                 change again",
                self.table.display(),
                self.data_dir.display(),
                crate::at_rest::KEY_TABLE_WITNESS
            )),
            Witnessed::Removed { table: found } => Err(format!(
                "the key table at {} (generation {found}) records writing its witness in the data directory {}, and \
                 the witness is gone, as it would be removed to hide a restore: boot the server under the \
                 configuration given with {serves}, stop it, and run the change again",
                self.table.display(),
                self.data_dir.display()
            )),
            Witnessed::New
            | Witnessed::Current
            | Witnessed::Moved { .. }
            | Witnessed::Copied { .. }
            | Witnessed::Behind { .. } => Ok(()),
        }
    }

    /// R0 for the way back to a keystore unlocked by a source of its own:
    /// refuse, by name and before the table is taken, unlock material the
    /// target names where the keystore made for it would be refused it — on
    /// the data's filesystem, as `keystore init` and a boot refuse it, or on
    /// the log's, `--wal-dir` given, as a boot over that log does — unless
    /// the target allows it there (`allow_colocated_unlock`). A file not made
    /// yet is judged by the directory it will be made in. Found only when
    /// the keystore is made, after the table is held to its record in
    /// OpenBao, it would be refused with the table already written. Shares
    /// are delivered elsewhere before a boot, which compares them there, as
    /// `keystore init` leaves them; a variable has no filesystem.
    fn refuse_new_unlock_beside_the_data_or_the_log(&self, source: &UnlockSource) -> Result<(), String> {
        let k = &self.target_keys;
        if k.allow_colocated_unlock {
            return Ok(());
        }
        let files = files_of(source);
        let refusing = format!("refusing to make the keystore at {} for the way back", k.keystore.display());
        if let Some(w) = &self.wal_dir {
            crate::at_rest::refuse_unlock_on_the_logs_filesystem(&refusing, &files, w)
                .map_err(|e| format!("{e}. Nothing was changed"))?;
        }
        for file in &files {
            let Some(at) = crate::at_rest::judged_unlock(file) else {
                continue;
            };
            match engram_keystore::check_not_colocated(&at, &self.data_dir) {
                Ok(()) => {}
                Err(engram_keystore::KeystoreError::UnlockFileBesideData { .. }) => {
                    return Err(format!(
                        "{refusing}: the unlock material {} the configuration given with --target-config names is on \
                         the same filesystem as the data it protects ({}): a stolen disk would carry the ciphertext \
                         and the key to it together. Name unlock material on another filesystem, or accept it with \
                         allow_colocated_unlock under [keys], a weakened default. Nothing was changed",
                        file.display(),
                        self.data_dir.display()
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "{refusing}: the unlock material {} could not be compared with the data's filesystem ({}): \
                         {e}. Nothing was changed",
                        file.display(),
                        self.data_dir.display()
                    ));
                }
            }
        }
        Ok(())
    }

    /// The keystore the way back moves the table to, made as `keystore init`
    /// makes one, unlocked as [`Change::read`] settled it — from the target
    /// configuration's unlock setting, or with `--split` dealt into shares —
    /// and opened with it. Each file it makes is put in `made`, so a refusal
    /// before the switch can retire them; a file that was there before it
    /// ran never is.
    fn new_keystore(&self, said: &mut Vec<String>, made: &mut Vec<PathBuf>) -> Result<Keystore, String> {
        let k = &self.target_keys;
        let how = self.back.clone().ok_or("the way to OpenBao makes no keystore")?;
        let open_with = match &how {
            How::Split { k: kk, dir, .. } => {
                UnlockSource::Split((1..=*kk).map(|i| SecretRef::File(dir.join(format!("share-{i}")))).collect())
            }
            How::Source(s) => s.clone(),
        };
        // What the plan may make, put in `made` only where nothing is there
        // before it runs: a share dealt by another ceremony, or an unlock file
        // the operator keeps, is never this run's to retire, whatever the
        // plan does with it — `Keystore::create_split` refuses a share already
        // there, and that refusal comes back through a retirement of `made`.
        let mut may_make = vec![k.keystore.clone()];
        match &how {
            How::Split { n, dir, .. } => may_make.extend((1..=*n).map(|i| dir.join(format!("share-{i}")))),
            How::Source(UnlockSource::File(p)) => may_make.push(p.clone()),
            How::Source(_) => {}
        }
        made.extend(may_make.into_iter().filter(|f| !f.exists()));
        let colocated = k.allow_colocated_unlock;
        let plan = Plan {
            keystore: k.keystore.clone(),
            how,
            data_dir: Some(self.data_dir.clone()).filter(|_| !colocated),
            wal_dir: self.wal_dir.clone().filter(|_| !colocated),
            configured_shares: match &k.unlock {
                UnlockSetting::Shares(rs) => Some(rs.len()),
                _ => None,
            },
        };
        let guard = plan.data_dir.clone();
        said.extend(plan.run()?);
        let guard = if matches!(open_with, UnlockSource::Split(_)) { None } else { guard };
        Keystore::open(&k.keystore, &open_with, guard.as_deref())
            .map_err(|e| format!("the keystore made at {} does not open with its unlock material: {e}", k.keystore.display()))
    }

    /// `e`, with the keystore and unlock material this run made for the way
    /// back retired first — nothing is sealed under them, since the table
    /// was not moved — and said.
    fn unmade(&self, made: &[PathBuf], e: String) -> String {
        let retired: Vec<String> = made
            .iter()
            .filter(|f| matches!(retire_file(f), Ok(true)))
            .map(|f| f.display().to_string())
            .collect();
        if retired.is_empty() {
            e
        } else {
            format!(
                "{e}. The keystore and unlock material this run made, which nothing is sealed under, were retired: {}",
                retired.join(", ")
            )
        }
    }
}

/// Every live row `table` holds, with its wrapping.
fn live_rows(table: &dyn KeyTable) -> Result<Vec<(KeyId, WrappedKey)>, engram_crypto::KeyError> {
    let mut out = Vec::new();
    for realm in table.realms()? {
        for id in table.keys(realm)? {
            if let Some(KeyRow::Live { wrapped, .. }) = table.get(id)? {
                out.push((id, wrapped));
            }
        }
    }
    Ok(out)
}

/// The first bytes of a key table's file, in every format `engram-keystore`
/// writes one: what a copy of the table kept for the proof begins with until
/// its retirement begins.
const KEY_TABLE_HEAD: &[u8; 8] = b"ENGRAMKT";

/// Whether the copy of the key table at `path` is there and still begins as
/// a key table does: one whose retirement a stop has not begun. Retiring
/// zeroes a file from its first byte on, and makes that first write durable
/// before any other ([`retire_file`]), so a stop anywhere in it — after the
/// first of many writes of zeros to a large table's copy, or by a power cut
/// with the rest still in flight — leaves a copy that no longer begins so,
/// however much of it still holds what it held.
fn whole(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; KEY_TABLE_HEAD.len()];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut head)).is_ok() && &head == KEY_TABLE_HEAD
}

/// Whether `e` says the file cannot be written where it is: a read-only
/// filesystem, or a file or directory this process may not write even as
/// its owner ([`open_to_overwrite`]).
fn cannot_write(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem)
}

/// Copy `from` to `to`, readable by its owner only, synced, and its directory
/// synced: the key table as it was, which the proof is made against.
fn copy_owner_only(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::io::Write;
    let bytes = std::fs::read(from)?;
    match std::fs::remove_file(to) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut f = engram_keystore::create_owner_only(to)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    drop(f);
    engram_log::sync_parent_dir(to)
}

/// Retire the file at `path`: overwrite every byte of it with zeros, sync it,
/// then remove it and sync its directory — so what it held is not left in the
/// blocks its removal frees, which a snapshot of the volume taken after would
/// read. Safe I/O alone. `false` when it was not there. On a volume that
/// writes elsewhere what it overwrites — a copy-on-write filesystem, a flash
/// device's own mapping — the old blocks may outlive this: a trim of the
/// filesystem, and snapshots treated as holding the keys, cover those.
///
/// The zeros are written from the first byte on, and the first write is
/// synced before any other is made: a file whose head is zeros is one whose
/// retirement had begun, wherever a stop came ([`whole`]).
fn retire_file(path: &Path) -> std::io::Result<bool> {
    use std::io::Write;
    let len = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    {
        let mut f = open_to_overwrite(path)?;
        let zeros = vec![0u8; 64 * 1024];
        let mut left = len;
        let mut first = true;
        while left > 0 {
            let n = left.min(zeros.len() as u64) as usize;
            f.write_all(&zeros[..n])?;
            left -= n as u64;
            if std::mem::take(&mut first) && left > 0 {
                f.sync_data()?;
            }
        }
        f.sync_all()?;
    }
    engram_observe::crash_point("admin.custodian_change_between_zeroing_a_file_and_removing_it");
    std::fs::remove_file(path)?;
    engram_log::sync_parent_dir(path)?;
    engram_observe::counted!("server.key material zeroed before it was removed");
    Ok(true)
}

/// The file at `path`, opened to be overwritten. One only marked read-only —
/// mode 0400, or Windows's read-only attribute, as an operator may leave
/// unlock material — is still its owner's to write: it is made writable by
/// its owner first, since retiring it is this process's to do, and left
/// whole it would open a copy of the keystore kept apart from it. One this
/// process may not change — another user's, or on a read-only filesystem,
/// as a Kubernetes Secret's mount is — keeps the refusal, and is left as it
/// was.
fn open_to_overwrite(path: &Path) -> std::io::Result<std::fs::File> {
    let open = || std::fs::OpenOptions::new().write(true).open(path);
    match open() {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let was = std::fs::metadata(path)?.permissions();
            if !was.readonly() {
                return Err(e);
            }
            let mut writable = was.clone();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                writable.set_mode(was.mode() | 0o200);
            }
            #[cfg(not(unix))]
            {
                // Not Unix: the read-only attribute alone, which grants no one
                // anything the file's access list does not.
                #[allow(clippy::permissions_set_readonly_false)]
                writable.set_readonly(false);
            }
            if std::fs::set_permissions(path, writable).is_err() {
                return Err(e);
            }
            open().inspect_err(|_| {
                // Still refused: left as it was found.
                let _ = std::fs::set_permissions(path, was);
            })
        }
        other => other,
    }
}
