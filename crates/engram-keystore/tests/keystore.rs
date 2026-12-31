#![allow(clippy::disallowed_methods)]
//! The built-in keystore (security milestone §6.1, step 2): four unlock
//! sources, the refusals that make them safe to deploy, root rotation, and
//! verified backups.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::{
    DeterministicKeyRng, KeyRing, KeyRingConfig, KeyTable, MemoryKeyTable, OpenOutcome, Secret,
};
use engram_key::Realm;
use engram_keystore::{
    CreateOptions, KdfParams, Keystore, KeystoreError, Recovery, SecretRef, UnlockSource,
};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-keystore-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rng(seed: u64) -> Arc<DeterministicKeyRng> {
    Arc::new(DeterministicKeyRng::from_seed(seed))
}

fn cheap() -> CreateOptions {
    CreateOptions {
        kdf: KdfParams::INSECURE_FOR_TESTS,
        split: (3, 5),
    }
}

/// Write unlock material as an operator would: readable by its owner only.
/// On Windows a new file is created with the owner-only list the keystore
/// gives its own (an existing one keeps the list it has); on Unix its mode is
/// set to 0600.
fn write(path: &Path, text: &str) {
    #[cfg(windows)]
    if !path.exists() {
        use std::io::Write;
        let mut f = engram_keystore::create_owner_only(path).expect("create");
        f.write_all(text.as_bytes()).expect("write");
        return;
    }
    std::fs::write(path, text).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
}

/// A ring over `ks` with one tenant, and an envelope sealed under it.
fn sealed_tenant(ks: &Keystore, table: &Arc<MemoryKeyTable>, seed: u64) -> (KeyRing, Vec<u8>) {
    let r = KeyRing::new(
        Arc::new(ks.custodian(rng(seed))),
        Arc::clone(table) as Arc<dyn KeyTable>,
        rng(seed + 1),
        KeyRingConfig::default(),
    );
    r.provision(Realm(1), 0).expect("provision");
    let env = r
        .sealer(Realm(1))
        .expect("sealer")
        .seal(&Secret::new(b"tenant row".to_vec()));
    (r, env.into_vec())
}

fn opens(ks: &Keystore, table: &Arc<MemoryKeyTable>, env: &[u8]) -> bool {
    let r = KeyRing::new(
        Arc::new(ks.custodian(rng(99))),
        Arc::clone(table) as Arc<dyn KeyTable>,
        rng(98),
        KeyRingConfig::default(),
    );
    matches!(r.open(Realm(1), env, &[]), Ok(OpenOutcome::Opened(_)))
}

#[test]
fn the_file_source_creates_its_unlock_file_once_and_opens_with_it() {
    let (conf, state) = (TmpDir::new("conf"), TmpDir::new("state"));
    let unlock = conf.join("unlock.key");
    let src = UnlockSource::File(unlock.clone());
    let path = state.join("keystore");
    let (ks, rec) = Keystore::create(&path, &src, None, rng(1).as_ref(), cheap()).expect("create");
    assert!(matches!(rec, Recovery::UnlockKey(_)), "a fresh unlock key to record");
    assert!(unlock.exists(), "the unlock file was written");
    let table = Arc::new(MemoryKeyTable::new());
    let (_r, env) = sealed_tenant(&ks, &table, 10);
    drop(ks);

    let reopened = Keystore::open(&path, &src, None).expect("open");
    assert!(opens(&reopened, &table, &env), "a restart reads its own data");
    assert!(
        matches!(
            Keystore::create(&path, &src, None, rng(2).as_ref(), cheap()),
            Err(KeystoreError::AlreadyExists)
        ),
        "an existing keystore is never overwritten"
    );

    write(&unlock, &"ab".repeat(32));
    assert_eq!(
        Keystore::open(&path, &src, None).err(),
        Some(KeystoreError::WrongUnlockKey)
    );
}

/// A stolen disk carrying the ciphertext AND the key to it is exactly the
/// threat encryption at rest exists for.
#[test]
fn an_unlock_file_on_the_data_volume_refuses_the_boot() {
    let dir = TmpDir::new("colocated");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).expect("mkdir");
    let unlock = dir.join("unlock.key");
    let src = UnlockSource::File(unlock.clone());
    assert!(matches!(
        Keystore::create(&dir.join("keystore"), &src, Some(&data), rng(3).as_ref(), cheap()),
        Err(KeystoreError::UnlockFileBesideData { .. })
    ));
    // Created without the check (a development install), then opened WITH it:
    // the refusal is at open too, which is where a boot meets it.
    let (_ks, _) =
        Keystore::create(&dir.join("keystore"), &src, None, rng(3).as_ref(), cheap()).expect("create");
    assert!(matches!(
        Keystore::open(&dir.join("keystore"), &src, Some(&data)),
        Err(KeystoreError::UnlockFileBesideData { .. })
    ));
}

/// A keystore made by a ceremony run before the server's first boot, its
/// data directory not made yet (`keystore init --data-dir DATA`), judges the
/// unlock file by the filesystem the directory will be made on: the nearest
/// directory above it that is there, as the comparison with a log directory
/// not made yet judges it. It was refused with an I/O error, "could not
/// compare filesystems … (os error 2)", whatever the filesystems were.
#[test]
fn a_keystore_made_before_its_data_directory_is_judged_by_where_that_directory_will_be() {
    let dir = TmpDir::new("data-not-made");
    let data = dir.join("data-not-made-yet");
    let unlock = dir.join("unlock.key");
    let src = UnlockSource::File(unlock.clone());
    let made = Keystore::create(&dir.join("keystore"), &src, Some(&data), rng(5).as_ref(), cheap());
    assert!(
        matches!(made, Err(KeystoreError::UnlockFileBesideData { .. })),
        "an unlock file on the filesystem the data directory will be made on was not refused as beside the \
         data: {:?}",
        made.err()
    );
    assert!(!data.exists(), "the check made the data directory");
}

/// Unlock material that is there already — an unlock file the operator
/// wrote, a passphrase file — is judged the same way, when a keystore is made
/// before its data directory and when one is opened before it (a ceremony
/// such as `keystore change-unlock` run before the first boot): by the
/// filesystem the directory will be made on. Only an unlock file the ceremony
/// generated was; the rest were refused with an I/O error, "compare
/// filesystems … (os error 2)", whatever the filesystems were.
#[test]
fn unlock_material_already_there_is_judged_by_where_a_data_directory_not_made_yet_will_be() {
    let dir = TmpDir::new("material-data-not-made");
    let data = dir.join("data-not-made-yet");
    let unlock = dir.join("unlock.key");
    write(&unlock, &"cd".repeat(32));
    let pass = dir.join("passphrase");
    write(&pass, "correct horse battery staple");
    for (what, src) in [
        ("an unlock file already there", UnlockSource::File(unlock.clone())),
        ("a passphrase file", UnlockSource::Passphrase(SecretRef::File(pass.clone()))),
    ] {
        let path = dir.join(if matches!(src, UnlockSource::File(_)) { "keystore-file" } else { "keystore-pass" });
        let made = Keystore::create(&path, &src, Some(&data), rng(6).as_ref(), cheap()).map(|_| ());
        assert!(
            matches!(made, Err(KeystoreError::UnlockFileBesideData { .. })),
            "{what}, on the filesystem the data directory will be made on, was not refused as beside the data when \
             the keystore was made: {made:?}"
        );
        // Made without the check, then opened with it, as a ceremony run
        // before the first boot opens it.
        Keystore::create(&path, &src, None, rng(6).as_ref(), cheap()).expect("create");
        let opened = Keystore::open_with_floor(&path, &src, Some(&data), KdfParams::INSECURE_FOR_TESTS).map(|_| ());
        assert!(
            matches!(opened, Err(KeystoreError::UnlockFileBesideData { .. })),
            "{what}, on the filesystem the data directory will be made on, was not refused as beside the data when \
             the keystore was opened: {opened:?}"
        );
    }
    assert!(!data.exists(), "the check made the data directory");
}

/// The other half: unlock material already there, on another filesystem from
/// the one a data directory not made yet will be made on, is taken — when the
/// keystore is made and when it is opened. Run where this build's scratch
/// directory, or the directory `ENGRAM_TEST_OTHER_FILESYSTEM` names, is on
/// another filesystem from the temporary directory, as a checkout on D: with
/// its temporary directory on C: is. On a machine with one filesystem it is
/// skipped; in CI it runs or fails, so a runner whose disks changed does not
/// pass it unrun, nor let G11's canary on the volume check survive.
#[test]
fn unlock_material_on_another_filesystem_from_a_data_directory_not_made_yet_is_taken() {
    let dir = TmpDir::new("material-elsewhere");
    let Some(other) = another_filesystem(&dir.0) else {
        assert!(
            std::env::var_os("CI").is_none(),
            "no filesystem but the temporary directory's ({}) was found in CI, so unlock material on another \
             filesystem from its data was not tried. Set ENGRAM_TEST_OTHER_FILESYSTEM to a directory on another \
             filesystem",
            dir.0.display()
        );
        // Said on a line the canary runner reads, so G11's canary on the
        // volume check is NOT JUDGED here rather than SURVIVED (ledger
        // L-1939).
        eprintln!(
            "canary: not judged: no directory on another filesystem from {} is here to test with; set \
             ENGRAM_TEST_OTHER_FILESYSTEM to one",
            dir.0.display()
        );
        return;
    };
    let data = other.join(format!("engram-keystore-not-made-{}", std::process::id())).join("data");
    let unlock = dir.join("unlock.key");
    write(&unlock, &"cd".repeat(32));
    let pass = dir.join("passphrase");
    write(&pass, "correct horse battery staple");
    for (what, src) in [
        ("an unlock file already there", UnlockSource::File(unlock.clone())),
        ("a passphrase file", UnlockSource::Passphrase(SecretRef::File(pass.clone()))),
    ] {
        let path = dir.join(if matches!(src, UnlockSource::File(_)) { "keystore-file" } else { "keystore-pass" });
        Keystore::create(&path, &src, Some(&data), rng(7).as_ref(), cheap())
            .unwrap_or_else(|e| panic!("{what}, on another filesystem from the data directory to be made, was refused: {e}"));
        Keystore::open_with_floor(&path, &src, Some(&data), KdfParams::INSECURE_FOR_TESTS)
            .unwrap_or_else(|e| panic!("{what}, on another filesystem from the data directory to be made, did not open: {e}"));
    }
    assert!(!data.exists(), "the check made the data directory");
}

/// A directory on another filesystem from `from`: the one
/// `ENGRAM_TEST_OTHER_FILESYSTEM` names, when it is set, else this build's
/// scratch directory or, on Unix, `/dev/shm` — the first of them on another
/// filesystem, told by its device on Unix and by its drive elsewhere, apart
/// from the keystore's own comparison. `None` where none of them is. A
/// variable that names no directory on another filesystem fails the test: it
/// would turn the control it was set for into a skip.
fn another_filesystem(from: &Path) -> Option<PathBuf> {
    fn device(p: &Path) -> Option<String> {
        #[cfg(unix)]
        let d = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(p).ok().map(|m| m.dev().to_string())
        };
        #[cfg(not(unix))]
        let d = std::fs::canonicalize(p)
            .ok()
            .and_then(|c| c.components().next().map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase()));
        d
    }
    let here = device(from)?;
    let named: Option<PathBuf> = std::env::var_os("ENGRAM_TEST_OTHER_FILESYSTEM").map(Into::into);
    if let Some(n) = &named {
        assert!(
            n.is_dir() && device(n).is_some_and(|d| d != here),
            "ENGRAM_TEST_OTHER_FILESYSTEM {} is not a directory on another filesystem from {}",
            n.display(),
            from.display()
        );
    }
    let mut candidates: Vec<PathBuf> = named.into_iter().collect();
    candidates.push(env!("CARGO_TARGET_TMPDIR").into());
    if cfg!(unix) {
        candidates.push("/dev/shm".into());
    }
    candidates.into_iter().find(|c| c.is_dir() && device(c).is_some_and(|d| d != here))
}

/// A file of keys, or the keys directory, that another account owns is
/// refused by name whatever its mode (the M17 review's follow-up): its owner
/// can read the keystore's wrapped roots and its salt, hold the table's lock,
/// replace what the directory holds, or open it to others again. A server
/// that is not root was refused it already — it may neither close another
/// account's file nor open one that account closed — but a root server closed
/// it and kept it, and one already closed passed. Here, as root, a directory
/// given to another account; otherwise `/root`, which root owns, closed.
#[cfg(unix)]
#[test]
fn a_keys_directory_another_account_owns_is_refused_by_name() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let made = TmpDir::new("whose");
    let mine = std::fs::metadata(&made.0).expect("stat").uid();
    let theirs = if mine == 0 {
        let at = made.join("keys");
        std::fs::create_dir(&at).expect("mkdir");
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        std::os::unix::fs::chown(&at, Some(65_534), Some(65_534)).expect("give it to another account");
        at
    } else {
        let root = PathBuf::from("/root");
        match std::fs::metadata(&root) {
            Ok(m) if m.uid() != mine && m.permissions().mode() & 0o077 == 0 => root,
            _ => {
                eprintln!("no directory another account owns and keeps closed is here to test with: skipped");
                return;
            }
        }
    };
    let refused = engram_keystore::create_or_close_dir_owner_only(&theirs, "the keys directory");
    match refused {
        Ok(()) => panic!("{} — another account's, closed to others — was taken for this server's own", theirs.display()),
        Err(e) => assert!(e.contains("another account"), "the refusal does not say whose it is: {e}"),
    }
}

#[cfg(unix)]
#[test]
fn a_world_readable_keyfile_refuses_the_boot() {
    use std::os::unix::fs::PermissionsExt;
    let (conf, state) = (TmpDir::new("perm-conf"), TmpDir::new("perm-state"));
    let unlock = conf.join("unlock.key");
    let src = UnlockSource::File(unlock.clone());
    let path = state.join("keystore");
    Keystore::create(&path, &src, None, rng(4).as_ref(), cheap()).expect("create");
    std::fs::set_permissions(&unlock, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert!(matches!(
        Keystore::open(&path, &src, None),
        Err(KeystoreError::UnlockFileTooOpen { .. })
    ));
}

/// Let `who` — a SID, `*S-1-5-32-545` — have `rights` on `path`, by
/// `icacls`: as an operator would, and not through the code under test.
#[cfg(windows)]
fn grant(path: &Path, who_rights: &str) {
    let out = std::process::Command::new("icacls")
        .arg(path)
        .arg("/grant")
        .arg(who_rights)
        .output()
        .expect("run icacls");
    assert!(
        out.status.success(),
        "icacls {} /grant {who_rights}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stdout)
    );
}

/// `path`'s security descriptor as PowerShell's `Get-Acl` reads it — SDDL,
/// whose trustees are SIDs or their two-letter aliases in every language the
/// system may speak — and not as the code under test reads it; and the
/// account this process runs as, as SDDL writes it: its SID, or `LA` for a
/// machine's built-in administrator.
#[cfg(windows)]
fn sddl(path: &Path) -> (String, String) {
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-Acl -LiteralPath $env:ENGRAM_ACL_OF).Sddl; \
             $me = [Security.Principal.WindowsIdentity]::GetCurrent().User; \
             (New-Object Security.AccessControl.RawSecurityDescriptor ([Security.AccessControl.ControlFlags]::None, \
             $me, $null, $null, $null)).GetSddlForm('Owner')",
        ])
        .env("ENGRAM_ACL_OF", path)
        // A parent PowerShell 7 hands on its own modules, which this one cannot load.
        .env_remove("PSModulePath")
        .output()
        .expect("run powershell");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut lines = text.lines().map(str::trim);
    let (s, me) = (lines.next().unwrap_or_default(), lines.next().unwrap_or_default());
    assert!(
        out.status.success() && s.starts_with("O:") && me.starts_with("O:"),
        "Get-Acl {}: {text}{}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    (s.to_string(), me[2..].to_string())
}

/// Fail unless `path`'s access control list is PROTECTED — nothing inherited
/// from the directory it is in — and lets no one in but its owner, SYSTEM,
/// Administrators and the account this process runs as, the account the code
/// under test grants. That account need not be the owner: a directory a test
/// made with `std` and the code then closed keeps the owner it was made with,
/// which for an elevated administrator on Windows Server is Administrators.
#[cfg(windows)]
fn assert_owner_only(path: &Path) {
    let (s, me) = sddl(path);
    let owner = s[2..].split(['G', 'D']).next().unwrap_or_default().trim_end_matches(':');
    let dacl = s.split("D:").nth(1).unwrap_or_default();
    let dacl = dacl.split("S:").next().unwrap_or_default();
    let (flags, entries) = dacl.split_at(dacl.find('(').unwrap_or(dacl.len()));
    assert!(flags.contains('P'), "{} takes its directory's access control list: {s}", path.display());
    for entry in entries.trim_start_matches('(').trim_end_matches(')').split(")(") {
        let fields: Vec<&str> = entry.split(';').collect();
        let (kind, trustee) = (fields[0], fields.get(5).copied().unwrap_or_default());
        assert!(
            kind == "D" || (kind == "A" && [owner, me.as_str(), "SY", "BA"].contains(&trustee)),
            "{} lets {trustee} in ({entry}): {s}",
            path.display()
        );
    }
}

/// `path` reached through its drive's administrative share on this machine:
/// `C:\x` as `\\localhost\C$\x` — the same volume, by a UNC path.
#[cfg(windows)]
fn through_the_admin_share(path: &Path) -> PathBuf {
    use std::path::{Component, Prefix};
    let mut parts = path.components();
    let drive = match parts.next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d as char,
            other => panic!("{} is not on a drive letter: {other:?}", path.display()),
        },
        _ => panic!("{} has no drive", path.display()),
    };
    let mut unc = PathBuf::from(format!(r"\\localhost\{drive}$\"));
    unc.extend(parts.filter(|c| matches!(c, Component::Normal(_))));
    assert!(
        unc.exists(),
        "{} is not reachable: this test reaches the data's volume through the drive's \
         administrative share, \\\\localhost\\{drive}$, which needs the Server service and an \
         administrator's account",
        unc.display()
    );
    unc
}

/// The posture review: on Windows the owner-only check did nothing, so an
/// unlock file every local account could read opened the keystore. The
/// file's access control list is read: once BUILTIN\Users may read it, the
/// keystore is refused, naming who can — as it is for a file an operator
/// wrote into a directory whose list lets them in, and for one they may
/// write but not read, as Unix refuses a group or other write bit: whoever
/// writes the file chooses the key the roots are next enrolled under. The
/// keystore's own file, written owner-only, opens it.
#[cfg(windows)]
#[test]
fn an_unlock_file_on_windows_is_refused_when_other_users_can_read_it() {
    let (conf, state) = (TmpDir::new("acl-conf"), TmpDir::new("acl-state"));
    let unlock = conf.join("unlock.key");
    let src = UnlockSource::File(unlock.clone());
    let path = state.join("keystore");
    Keystore::create(&path, &src, None, rng(4).as_ref(), cheap()).expect("create");
    Keystore::open(&path, &src, None).expect("an unlock file only its owner can read opens the keystore");
    let too_open = |src: &UnlockSource, how: &str| match Keystore::open(&path, src, None) {
        Err(e @ KeystoreError::UnlockFileTooOpen { .. }) => {
            assert!(e.to_string().contains("S-1-5-32-545"), "the refusal names who can read it: {e}")
        }
        other => panic!("an unlock file {how} opened the keystore: {:?}", other.map(|_| ())),
    };

    grant(&unlock, "*S-1-5-32-545:(R)");
    too_open(&src, "BUILTIN\\Users may read");

    let shared = TmpDir::new("acl-shared");
    grant(&shared.0, "*S-1-5-32-545:(OI)(R)");
    let copied = shared.join("unlock.key");
    std::fs::write(&copied, std::fs::read(&unlock).expect("read")).expect("write");
    too_open(&UnlockSource::File(copied), "written into a directory BUILTIN\\Users may read");

    let writable = conf.join("unlock-writable.key");
    write(&writable, &std::fs::read_to_string(&unlock).expect("read"));
    Keystore::open(&path, &UnlockSource::File(writable.clone()), None).expect("an owner-only copy opens the keystore");
    grant(&writable, "*S-1-5-32-545:(W)");
    too_open(&UnlockSource::File(writable), "BUILTIN\\Users may write but not read");
}

/// A symbolic link's own access control list says nothing of who may read
/// the file it reaches, which is what is read: a link made in an owner-only
/// directory — the keys directory `keystore init` makes — takes that
/// directory's entries, whatever its target lets in. So the file reached is
/// judged, and an unlock file BUILTIN\Users may read is refused through an
/// owner-only link to it as it is by its own name, while a link to an
/// owner-only one opens the keystore.
#[cfg(windows)]
#[test]
fn an_unlock_file_reached_through_a_symbolic_link_is_judged_by_the_file_it_reaches() {
    let (conf, state, open) = (TmpDir::new("link-conf"), TmpDir::new("link-state"), TmpDir::new("link-open"));
    let unlock = conf.join("unlock.key");
    let path = state.join("keystore");
    Keystore::create(&path, &UnlockSource::File(unlock.clone()), None, rng(7).as_ref(), cheap()).expect("create");
    let readable = open.join("unlock.key");
    std::fs::write(&readable, std::fs::read(&unlock).expect("read")).expect("write");
    grant(&readable, "*S-1-5-32-545:(R)");
    let keys = conf.join("keys");
    engram_keystore::create_dir_owner_only(&keys).expect("an owner-only directory");
    // By `mklink`, as an operator would, and not through the code under test.
    let link = |name: &str, to: &Path| -> Option<PathBuf> {
        let at = keys.join(name);
        let made = std::process::Command::new("cmd").arg("/C").arg("mklink").arg(&at).arg(to).output().expect("run mklink");
        made.status.success().then_some(at).or_else(|| {
            eprintln!(
                "skipped: this account cannot create a symbolic link (mklink: {}{}); it needs Developer Mode or \
                 the privilege to create symbolic links",
                String::from_utf8_lossy(&made.stdout).trim(),
                String::from_utf8_lossy(&made.stderr).trim()
            );
            None
        })
    };
    let Some(to_readable) = link("to-readable.key", &readable) else { return };
    let Some(to_owner_only) = link("to-owner-only.key", &unlock) else { return };
    Keystore::open(&path, &UnlockSource::File(to_owner_only), None)
        .expect("a link to an unlock file only its owner can read opens the keystore");
    match Keystore::open(&path, &UnlockSource::File(to_readable), None) {
        Err(e @ KeystoreError::UnlockFileTooOpen { .. }) => {
            assert!(e.to_string().contains("S-1-5-32-545"), "the refusal names who can read it: {e}")
        }
        other => panic!(
            "an owner-only link to an unlock file BUILTIN\\Users may read opened the keystore: {:?}",
            other.map(|_| ())
        ),
    }
}

/// The Unix twin: the mode asked is that of the file the link reaches,
/// which is what is read, never the link's own.
#[cfg(unix)]
#[test]
fn an_unlock_file_reached_through_a_symbolic_link_is_judged_by_the_file_it_reaches_on_unix() {
    use std::os::unix::fs::PermissionsExt;
    let (conf, state, open) = (TmpDir::new("link-mode-conf"), TmpDir::new("link-mode-state"), TmpDir::new("link-mode-open"));
    let unlock = conf.join("unlock.key");
    let path = state.join("keystore");
    Keystore::create(&path, &UnlockSource::File(unlock.clone()), None, rng(7).as_ref(), cheap()).expect("create");
    let readable = open.join("unlock.key");
    std::fs::write(&readable, std::fs::read(&unlock).expect("read")).expect("write");
    std::fs::set_permissions(&readable, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let (to_readable, to_owner_only) = (conf.join("to-readable.key"), conf.join("to-owner-only.key"));
    std::os::unix::fs::symlink(&readable, &to_readable).expect("symlink");
    std::os::unix::fs::symlink(&unlock, &to_owner_only).expect("symlink");
    Keystore::open(&path, &UnlockSource::File(to_owner_only), None)
        .expect("a link to an unlock file only its owner can read opens the keystore");
    assert!(
        matches!(
            Keystore::open(&path, &UnlockSource::File(to_readable), None),
            Err(KeystoreError::UnlockFileTooOpen { .. })
        ),
        "a link to an unlock file others can read opened the keystore"
    );
}

/// The posture review: the colocation check on Windows compared the first
/// component of a canonical path, so the data's own volume reached through a
/// UNC path — here its administrative share; a mapped drive is the same
/// path — was taken for another disk. Volumes are compared by serial number,
/// asked of the volume, so the unlock file is refused by either path to it.
#[cfg(windows)]
#[test]
fn a_unc_path_to_the_data_volume_is_refused_as_colocated() {
    let dir = TmpDir::new("unc");
    let (data, conf) = (dir.join("data"), dir.join("conf"));
    std::fs::create_dir_all(&data).expect("mkdir");
    std::fs::create_dir_all(&conf).expect("mkdir");
    let beside = |r: Result<Keystore, KeystoreError>, how: &str| {
        assert!(
            matches!(r, Err(KeystoreError::UnlockFileBesideData { .. })),
            "unlock material {how} was not refused as beside the data: {:?}",
            r.map(|_| ())
        )
    };
    let unc = UnlockSource::File(through_the_admin_share(&conf).join("unlock.key"));
    let path = dir.join("keystore");
    beside(
        Keystore::create(&path, &unc, Some(&data), rng(5).as_ref(), cheap()).map(|(ks, _)| ks),
        "created through a UNC path to the data's volume",
    );
    // Created without the check, then opened with it, as a boot would.
    let (_ks, _) = Keystore::create(&path, &unc, None, rng(5).as_ref(), cheap()).expect("create");
    beside(Keystore::open(&path, &unc, Some(&data)), "opened through a UNC path to the data's volume");
    // And the other way about: the data named through the share.
    let local = UnlockSource::File(conf.join("unlock.key"));
    beside(
        Keystore::open(&path, &local, Some(&through_the_admin_share(&data))),
        "on the volume a UNC data directory names",
    );
    // And another volume is not taken for the data's: this crate's own
    // directory, when the checkout is on another drive than the temporary
    // directory — a hosted runner's workspace is on D: and its temp on C:.
    let elsewhere = Path::new(env!("CARGO_MANIFEST_DIR"));
    let drive = |p: &Path| p.components().next().map(|c| c.as_os_str().to_ascii_lowercase());
    if drive(elsewhere) == drive(&conf) {
        eprintln!(
            "the other-volume control is not run: {} and {} are on one drive",
            elsewhere.display(),
            conf.display()
        );
        return;
    }
    assert!(
        !engram_keystore::same_filesystem(&conf, elsewhere).expect("compare volumes"),
        "{} and {} are on different drives, and were taken for one volume",
        conf.display(),
        elsewhere.display()
    );
    Keystore::open(&path, &local, Some(elsewhere))
        .expect("unlock material on another volume than the data's opens the keystore");
}

/// A share is one custodian's part of the unlock key. Written by the
/// ceremony into a directory every local account may read, each share file
/// still lets in only its owner, SYSTEM and Administrators — it takes
/// nothing from the directory — and so does the share directory the
/// ceremony makes.
#[cfg(windows)]
#[test]
fn a_share_file_written_on_windows_is_owner_only() {
    let (conf, state) = (TmpDir::new("share-acl-conf"), TmpDir::new("share-acl-state"));
    grant(&conf.0, "*S-1-5-32-545:(OI)(CI)(R)");
    let dir = conf.join("shares");
    let (_ks, files) = Keystore::create_split(&state.join("keystore"), &dir, rng(66).as_ref(), cheap()).expect("create");
    for f in &files {
        assert_owner_only(f);
    }
    assert_owner_only(&dir);
}

/// The Unix twin: each share file is mode 0600, and the share directory the
/// ceremony makes 0700.
#[cfg(unix)]
#[test]
fn a_share_file_written_on_unix_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let (conf, state) = (TmpDir::new("share-mode-conf"), TmpDir::new("share-mode-state"));
    let dir = conf.join("shares");
    let (_ks, files) = Keystore::create_split(&state.join("keystore"), &dir, rng(66).as_ref(), cheap()).expect("create");
    let mode = |p: &Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
    for f in &files {
        assert_eq!(mode(f), 0o600, "{}", f.display());
    }
    assert_eq!(mode(&dir), 0o700, "the share directory");
}

/// The keystore and its key table, its ledger and its lock are written
/// owner-only on Windows too, whatever the directory they are in lets in.
#[cfg(windows)]
#[test]
fn the_keystore_and_its_key_table_are_created_owner_only_on_windows() {
    let (conf, state) = (TmpDir::new("acl-ks-conf"), TmpDir::new("acl-ks-state"));
    grant(&state.0, "*S-1-5-32-545:(OI)(CI)(R)");
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    let (mut ks, _) = Keystore::create(&path, &src, None, rng(43).as_ref(), cheap()).expect("create");
    assert_owner_only(&path);
    assert_owner_only(&conf.join("unlock.key"));
    ks.rotate_root(rng(44).as_ref()).expect("rotate");
    assert_owner_only(&path);
    let table_path = state.join("keystore.table");
    let table = engram_keystore::FileKeyTable::open(&table_path).expect("table");
    table
        .reserve_streams(engram_crypto::KeyId::new(Realm(1), engram_crypto::KeyEpoch(1)), 1)
        .expect("reserve");
    assert_owner_only(&table_path);
    assert_owner_only(&state.join("keystore.table.ledger"));
    assert_owner_only(&state.join("keystore.table.lock"));
}

/// The standard library opens a path longer than MAX_PATH, 260 characters,
/// by giving each call its verbatim form, `\\?\C:\…`; the calls this crate
/// makes itself must be given it too, or a keys directory deep enough is
/// one std reads and this crate cannot write. Under such a path the keystore,
/// its unlock file, its key table, its ledger, its lock and the directory
/// that holds them are created owner-only, published by rename, and opened;
/// and the check still judges what is there: unlock material that took a
/// list BUILTIN\Users may read from its directory is refused.
#[cfg(windows)]
#[test]
fn a_key_file_under_a_path_longer_than_max_path_is_checked_on_windows() {
    let root = TmpDir::new("long");
    grant(&root.0, "*S-1-5-32-545:(OI)(CI)(R)");
    let mut deep = root.0.clone();
    while deep.as_os_str().len() <= 260 {
        deep.push("a-directory-on-the-way-down");
    }
    std::fs::create_dir_all(&deep).expect("std makes a directory under a long path");
    let (conf, state) = (deep.join("conf"), deep.join("state"));
    engram_keystore::create_dir_owner_only(&conf).expect("an owner-only directory under a long path");
    std::fs::create_dir(&state).expect("mkdir");
    let unlock = conf.join("unlock.key");
    let src = UnlockSource::File(unlock.clone());
    let path = state.join("keystore");
    let (mut ks, _) =
        Keystore::create(&path, &src, None, rng(49).as_ref(), cheap()).expect("a keystore under a long path");
    ks.rotate_root(rng(50).as_ref()).expect("a root rotated under a long path");
    drop(ks);
    Keystore::open(&path, &src, None).expect("a keystore under a long path opens");
    let table_path = state.join("keystore.table");
    engram_keystore::FileKeyTable::open(&table_path)
        .expect("a key table under a long path")
        .reserve_streams(engram_crypto::KeyId::new(Realm(1), engram_crypto::KeyEpoch(1)), 1)
        .expect("reserve");
    // Read by PowerShell in the verbatim form too, which it opens whether
    // or not this machine lets programs use long paths as they are written.
    for p in [&conf, &unlock, &path, &table_path, &state.join("keystore.table.ledger"), &state.join("keystore.table.lock")] {
        assert_owner_only(Path::new(&format!(r"\\?\{}", p.display())));
    }
    let copied = state.join("unlock-copy.key");
    std::fs::write(&copied, std::fs::read(&unlock).expect("read")).expect("write");
    match Keystore::open(&path, &UnlockSource::File(copied), None) {
        Err(e @ KeystoreError::UnlockFileTooOpen { .. }) => {
            assert!(e.to_string().contains("S-1-5-32-545"), "the refusal names who can read it: {e}")
        }
        other => panic!(
            "unlock material BUILTIN\\Users may read, under a long path, opened the keystore: {:?}",
            other.map(|_| ())
        ),
    }
}

/// A hard link is the live keystore under another name, and is lost with
/// it: verifying it as a backup is refused, as the live file itself is — by
/// the file's identity on its volume, not by its path.
#[test]
fn a_hard_link_to_the_live_keystore_is_not_accepted_as_its_backup() {
    let (conf, state) = (TmpDir::new("bk-link-conf"), TmpDir::new("bk-link-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    let (ks, _) = Keystore::create(&path, &src, None, rng(93).as_ref(), cheap()).expect("create");
    let live = Arc::new(MemoryKeyTable::new());
    let (_ring, _env) = sealed_tenant(&ks, &live, 94);
    let link = state.join("keystore-backup");
    std::fs::hard_link(&path, &link).expect("link");
    let err = Keystore::verify_backup(&link, &src, live.as_ref(), &ks, live.as_ref(), &[], rng(95))
        .expect_err("a hard link to the live keystore was accepted as its backup");
    assert!(err.contains("live keystore"), "{err}");
}

/// An empty passphrase stretches to a key anyone can derive: a keystore
/// "protected" by one is protected by nothing. A file or variable that reads
/// as empty — a mistyped path's empty file, a variable set to nothing — is
/// refused by name when the keystore is made, when its unlock material is
/// changed, and when it is opened.
#[test]
fn an_empty_passphrase_is_refused() {
    let (conf, state) = (TmpDir::new("empty-conf"), TmpDir::new("empty-state"));
    let pass = conf.join("passphrase");
    write(&pass, "\n");
    let empty = UnlockSource::Passphrase(SecretRef::File(pass.clone()));
    let path = state.join("keystore");
    let refused = |what: &str, r: Result<(), KeystoreError>| {
        let e = r.expect_err(&format!("{what}: an empty passphrase was accepted"));
        assert!(e.to_string().contains("empty"), "{what}: the refusal does not name it: {e}");
    };
    refused(
        "create",
        Keystore::create(&path, &empty, None, rng(40).as_ref(), cheap()).map(|_| ()),
    );
    assert!(!path.exists(), "a refused keystore left a file");

    let good = conf.join("good");
    write(&good, "correct horse battery staple");
    let src = UnlockSource::Passphrase(SecretRef::File(good));
    let (mut ks, _) = Keystore::create(&path, &src, None, rng(41).as_ref(), cheap()).expect("create");
    refused(
        "change_unlock",
        ks.change_unlock(&empty, None, rng(42).as_ref(), cheap()).map(|_| ()),
    );
    let floor = KdfParams::INSECURE_FOR_TESTS;
    Keystore::open_with_floor(&path, &src, None, floor).expect("the keystore still opens with its passphrase");
    refused(
        "open",
        Keystore::open_with_floor(&path, &empty, None, floor).map(|_| ()),
    );
}

/// A keystore as a build before the refusal wrote one for an empty
/// passphrase — the fixture this build cannot make: format 1, the passphrase
/// source with `kdf`'s costs, and one root, generation 1, sealed under the
/// argon2id stretch of nothing.
fn keystore_with_an_empty_passphrase(path: &Path, kdf: KdfParams) {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let salt = [7u8; 16];
    let mut prefix = b"ENGRAMKS".to_vec();
    prefix.extend_from_slice(&[1, 3]);
    prefix.extend_from_slice(&28u16.to_be_bytes());
    prefix.extend_from_slice(&salt);
    for word in [kdf.m_kib, kdf.t, kdf.p] {
        prefix.extend_from_slice(&word.to_be_bytes());
    }
    prefix.extend_from_slice(&1u16.to_be_bytes());
    let mut unlock = [0u8; 32];
    let params = argon2::Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).expect("argon2id costs");
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(b"", &salt, &mut unlock)
        .expect("the stretch of an empty passphrase");
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &unlock).expect("an unlock key"));
    let mut aad = prefix.clone();
    aad.extend_from_slice(&1u32.to_be_bytes());
    let nonce = [9u8; 12];
    let mut root = vec![5u8; 32];
    let tag = key
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut root)
        .expect("seal the root");
    let mut file = prefix;
    file.extend_from_slice(&1u32.to_be_bytes());
    file.extend_from_slice(&nonce);
    file.extend_from_slice(&root);
    file.extend_from_slice(tag.as_ref());
    std::fs::write(path, file).expect("write the keystore");
}

/// A keystore a build before the refusal made with an empty passphrase does
/// not shut its holder out: every open refuses it by name and says how to
/// move it off one, except the open made for that move — `keystore
/// change-unlock`'s — which opens it to rewrap its roots under real unlock
/// material. From then on the empty passphrase opens nothing, and every key
/// its roots wrapped still unwraps.
#[test]
fn a_keystore_made_with_an_empty_passphrase_opens_only_to_change_its_unlock() {
    let (conf, state) = (TmpDir::new("empty-old-conf"), TmpDir::new("empty-old-state"));
    let pass = conf.join("passphrase");
    write(&pass, "\n");
    let empty = UnlockSource::Passphrase(SecretRef::File(pass));
    let path = state.join("keystore");
    keystore_with_an_empty_passphrase(&path, KdfParams::FLOOR);
    let refused = Keystore::open(&path, &empty, None).err().expect("an open accepted an empty passphrase");
    assert_eq!(refused, KeystoreError::EmptyPassphrase);
    assert!(refused.to_string().contains("change-unlock"), "the refusal says how to move off it: {refused}");

    let mut ks = Keystore::open_to_change_unlock(&path, &empty, None)
        .expect("the holder of a keystore made with an empty passphrase is shut out of it");
    let table = Arc::new(MemoryKeyTable::new());
    let (_ring, env) = sealed_tenant(&ks, &table, 46);
    let good = conf.join("good");
    write(&good, "correct horse battery staple");
    let src = UnlockSource::Passphrase(SecretRef::File(good));
    let options = CreateOptions { kdf: KdfParams::FLOOR, ..cheap() };
    ks.change_unlock(&src, None, rng(47).as_ref(), options).expect("moved to a real passphrase");
    let floor = KdfParams::INSECURE_FOR_TESTS;
    let moved = Keystore::open_with_floor(&path, &src, None, floor).expect("it opens with the new passphrase");
    assert_eq!(moved.root_epochs(), vec![1], "a change of unlock touched the roots");
    assert!(opens(&moved, &table, &env), "a key its roots wrapped no longer unwraps");
    // Asked as the change of unlock asks, which alone takes an empty passphrase.
    assert_eq!(
        Keystore::open_to_change_unlock(&path, &empty, None).err(),
        Some(KeystoreError::WrongUnlockKey),
        "the empty passphrase still opens it"
    );
}

/// The keystore and its key table are written readable by their owner only:
/// the table is useless without its custodian, but the keystore's roots are
/// one stretch of a guessed passphrase away from every realm.
#[cfg(unix)]
#[test]
fn the_keystore_and_its_key_table_are_created_readable_by_their_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let (conf, state) = (TmpDir::new("mode-conf"), TmpDir::new("mode-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    let (mut ks, _) = Keystore::create(&path, &src, None, rng(43).as_ref(), cheap()).expect("create");
    let mode = |p: &Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600, "a new keystore");
    ks.rotate_root(rng(44).as_ref()).expect("rotate");
    assert_eq!(mode(&path), 0o600, "a rewritten keystore");
    let table_path = state.join("keystore.table");
    let table = engram_keystore::FileKeyTable::open(&table_path).expect("table");
    table
        .reserve_streams(engram_crypto::KeyId::new(Realm(1), engram_crypto::KeyEpoch(1)), 1)
        .expect("reserve");
    assert_eq!(mode(&table_path), 0o600, "the key table");
    assert_eq!(mode(&state.join("keystore.table.ledger")), 0o600, "the key table's ledger");
    assert_eq!(mode(&state.join("keystore.table.lock")), 0o600, "the key table's lock");
}

/// A keystore, a key table, its ledger and its lock a build before
/// owner-only files left readable by others — the default mode — are made
/// readable by their owner only when they are next opened, not when they
/// next change: the keystore changes only at a root rotation or a change of
/// unlock, and until then its wrapped roots and salt are a passphrase guessed
/// offline away from every realm; and whoever may open the lock may hold it,
/// and keep the server from its keys. So is the keys directory a server
/// generates beside its data, which a build before made with the default
/// mode; a file already in it keeps its own mode and is judged by it.
#[cfg(unix)]
#[test]
fn files_of_keys_an_earlier_build_left_readable_by_others_are_closed_when_opened() {
    use std::os::unix::fs::PermissionsExt;
    let (conf, state) = (TmpDir::new("reopen-mode-conf"), TmpDir::new("reopen-mode-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    Keystore::create(&path, &src, None, rng(48).as_ref(), cheap()).expect("create");
    let table_path = state.join("keystore.table");
    drop(engram_keystore::FileKeyTable::open(&table_path).expect("table"));
    let (ledger, lock) = (state.join("keystore.table.ledger"), state.join("keystore.table.lock"));
    let mode = |p: &Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
    let set = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).expect("chmod");
    for p in [&path, &table_path, &ledger, &lock] {
        set(p, 0o644);
    }
    Keystore::open(&path, &src, None).expect("open");
    assert_eq!(mode(&path), 0o600, "the keystore an earlier build left readable by others");
    drop(engram_keystore::FileKeyTable::open(&table_path).expect("reopen the table"));
    assert_eq!(mode(&table_path), 0o600, "the key table");
    assert_eq!(mode(&ledger), 0o600, "the key table's ledger");
    assert_eq!(mode(&lock), 0o600, "the key table's lock");

    let keys = state.join("data.keys");
    std::fs::create_dir(&keys).expect("mkdir");
    set(&keys, 0o755);
    let left = keys.join("unlock");
    std::fs::write(&left, std::fs::read(conf.join("unlock.key")).expect("read")).expect("write");
    set(&left, 0o644);
    engram_keystore::create_or_close_dir_owner_only(&keys, "the keys directory").expect("the keys directory");
    assert_eq!(mode(&keys), 0o700, "the keys directory an earlier build made");
    assert_eq!(mode(&left), 0o644, "a file in the keys directory keeps its own mode");
    assert!(
        matches!(
            Keystore::open(&path, &UnlockSource::File(left), None),
            Err(KeystoreError::UnlockFileTooOpen { .. })
        ),
        "unlock material others can read opened the keystore once its directory was closed"
    );
}

/// The Windows twin: a keystore, a key table, its ledger and its lock whose
/// access control list lets BUILTIN\Users read them — as a build before
/// owner-only lists left one written into a directory that let them in —
/// are given the owner-only list when they are next opened. So is the keys
/// directory a server generates beside its data, when it boots over one an
/// earlier build made. A file already in that directory keeps its own list
/// and is judged by it: unlock material there that others can read is still
/// refused by name, not let through by its directory's change.
#[cfg(windows)]
#[test]
fn files_of_keys_an_earlier_build_left_readable_by_others_are_closed_when_opened_on_windows() {
    let (conf, state) = (TmpDir::new("reopen-acl-conf"), TmpDir::new("reopen-acl-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    Keystore::create(&path, &src, None, rng(48).as_ref(), cheap()).expect("create");
    let table_path = state.join("keystore.table");
    engram_keystore::FileKeyTable::open(&table_path)
        .expect("table")
        .reserve_streams(engram_crypto::KeyId::new(Realm(1), engram_crypto::KeyEpoch(1)), 1)
        .expect("reserve");
    let (ledger, lock) = (state.join("keystore.table.ledger"), state.join("keystore.table.lock"));
    for p in [&path, &table_path, &ledger, &lock] {
        grant(p, "*S-1-5-32-545:(R)");
    }
    Keystore::open(&path, &src, None).expect("open");
    assert_owner_only(&path);
    drop(engram_keystore::FileKeyTable::open(&table_path).expect("reopen the table"));
    assert_owner_only(&table_path);
    assert_owner_only(&ledger);
    assert_owner_only(&lock);

    let keys = state.join("data.keys");
    std::fs::create_dir(&keys).expect("mkdir");
    grant(&keys, "*S-1-5-32-545:(OI)(CI)(R)");
    let left = keys.join("unlock");
    std::fs::write(&left, std::fs::read(conf.join("unlock.key")).expect("read")).expect("write");
    engram_keystore::create_or_close_dir_owner_only(&keys, "the keys directory").expect("the keys directory");
    assert_owner_only(&keys);
    match Keystore::open(&path, &UnlockSource::File(left), None) {
        Err(e @ KeystoreError::UnlockFileTooOpen { .. }) => {
            assert!(e.to_string().contains("S-1-5-32-545"), "the refusal names who can read it: {e}")
        }
        other => panic!(
            "unlock material BUILTIN\\Users may read opened the keystore once its directory was closed: {:?}",
            other.map(|_| ())
        ),
    }
}

/// Give `path` to `sid` — `*S-1-5-32-545` — by `icacls /setowner`, as an
/// administrator would, and not through the code under test. Only an account
/// holding the privilege to restore files may give a file to another: false,
/// and nothing changed, for one that does not.
#[cfg(windows)]
fn give(path: &Path, sid: &str) -> bool {
    let out = std::process::Command::new("icacls")
        .arg(path)
        .args(["/setowner", sid])
        .output()
        .expect("run icacls");
    out.status.success()
}

/// A key table's lock and a keys directory another account owns are refused
/// by name: neither closed nor passed for closed, whatever their lists say,
/// since whoever owns a file may change its list. Another local user who
/// replaced the lock, in a keys directory an earlier build left open, with
/// one of their own closed to all but themselves and the server's account
/// would hold it across a restart and keep every server from its keys; one
/// who made the keys directory before the server did would keep that. Unix
/// refuses both to a server that is not root, which can neither chmod a file
/// another account owns nor open one that account closed. Giving a file to
/// another account takes the privilege an elevated administrator holds: the
/// hosted runner's account has it, and there the test must run; elsewhere it
/// is skipped, saying so. BUILTIN\Users stands for the other account.
#[cfg(windows)]
#[test]
fn a_key_tables_lock_and_a_keys_directory_another_account_owns_are_refused_on_windows() {
    let state = TmpDir::new("foreign-owner");
    let table_path = state.join("keystore.table");
    drop(engram_keystore::FileKeyTable::open(&table_path).expect("table"));
    let (lock, keys) = (state.join("keystore.table.lock"), state.join("data.keys"));
    std::fs::create_dir(&keys).expect("mkdir");
    for p in [&lock, &keys] {
        if !give(p, "*S-1-5-32-545") {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "the hosted runner's administrator could not give {} to another account",
                p.display()
            );
            eprintln!(
                "skipped: this account cannot give a file to another (icacls /setowner); it needs the \
                 privilege to restore files, which an elevated administrator holds"
            );
            return;
        }
    }
    match engram_keystore::FileKeyTable::open(&table_path) {
        Err(engram_crypto::KeyError::Unavailable { detail }) => assert!(
            detail.contains(&lock.display().to_string()) && detail.contains("S-1-5-32-545"),
            "the refusal names the lock and its owner: {detail}"
        ),
        other => panic!("a key table's lock another account owns was taken: {:?}", other.map(|_| ())),
    }
    let refused = engram_keystore::create_or_close_dir_owner_only(&keys, "the keys directory")
        .expect_err("a keys directory another account owns was passed");
    assert!(
        refused.contains("the keys directory") && refused.contains("S-1-5-32-545"),
        "the refusal names the directory and its owner: {refused}"
    );
}

#[test]
fn the_passphrase_source_stretches_with_argon2id_and_refuses_weak_parameters() {
    let (conf, state) = (TmpDir::new("pass-conf"), TmpDir::new("pass-state"));
    let pass = conf.join("passphrase");
    write(&pass, "correct horse battery staple");
    let src = UnlockSource::Passphrase(SecretRef::File(pass.clone()));
    let path = state.join("keystore");
    let (ks, rec) = Keystore::create(&path, &src, None, rng(5).as_ref(), cheap()).expect("create");
    assert!(matches!(rec, Recovery::Nothing));
    let table = Arc::new(MemoryKeyTable::new());
    let (_r, env) = sealed_tenant(&ks, &table, 20);
    drop(ks);

    let floor = KdfParams::INSECURE_FOR_TESTS;
    let ks = Keystore::open_with_floor(&path, &src, None, floor).expect("open");
    assert!(opens(&ks, &table, &env));
    // The production floor refuses a file claiming costs below it.
    assert_eq!(
        Keystore::open(&path, &src, None).err(),
        Some(KeystoreError::WeakKdf)
    );
    write(&pass, "Tr0ub4dor&3");
    assert_eq!(
        Keystore::open_with_floor(&path, &src, None, floor).err(),
        Some(KeystoreError::WrongUnlockKey)
    );
}

#[test]
fn a_k_of_n_split_root_key_refuses_with_k_minus_one_shares() {
    let (conf, state) = (TmpDir::new("split-conf"), TmpDir::new("split-state"));
    let path = state.join("keystore");
    let (ks, rec) = Keystore::create(
        &path,
        &UnlockSource::Split(Vec::new()),
        None,
        rng(6).as_ref(),
        cheap(),
    )
    .expect("create");
    let Recovery::Shares(shares) = rec else {
        panic!("a split keystore returns its shares");
    };
    assert_eq!(shares.len(), 5);
    let table = Arc::new(MemoryKeyTable::new());
    let (_r, env) = sealed_tenant(&ks, &table, 30);
    drop(ks);

    let files: Vec<SecretRef> = shares
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let p = conf.join(&format!("share-{i}"));
            write(&p, s.expose_hex());
            SecretRef::File(p)
        })
        .collect();
    // Any three open it.
    for pick in [[0usize, 1, 2], [0, 2, 4], [1, 3, 4]] {
        let src = UnlockSource::Split(pick.iter().map(|i| files[*i].clone()).collect());
        let ks = Keystore::open(&path, &src, None).expect("three shares open it");
        assert!(opens(&ks, &table, &env));
    }
    // Two do not.
    let two = UnlockSource::Split(vec![files[0].clone(), files[3].clone()]);
    assert_eq!(
        Keystore::open(&path, &two, None).err(),
        Some(KeystoreError::NotEnoughShares { got: 2, need: 3 })
    );
    // Three where one is forged reconstruct a WRONG key, which the file's
    // authentication refuses.
    let forged = conf.join("forged");
    write(&forged, &format!("{}{}", &shares[4].expose_hex()[..2], "00".repeat(32)));
    let bad = UnlockSource::Split(vec![files[0].clone(), files[1].clone(), SecretRef::File(forged)]);
    assert_eq!(
        Keystore::open(&path, &bad, None).err(),
        Some(KeystoreError::WrongUnlockKey)
    );
}

/// The split ceremony writes every share to a file of its own, and a share
/// file already there refuses it before anything is dealt: no keystore is
/// created, and the file is left exactly as it was.
#[test]
fn the_split_ceremony_writes_each_share_to_its_own_file_and_never_overwrites_one() {
    let (conf, state) = (TmpDir::new("cer-conf"), TmpDir::new("cer-state"));
    let path = state.join("keystore");
    let dir = conf.join("shares");
    let (ks, files) = Keystore::create_split(&path, &dir, rng(60).as_ref(), cheap()).expect("create");
    let table = Arc::new(MemoryKeyTable::new());
    let (_r, env) = sealed_tenant(&ks, &table, 61);
    drop(ks);
    assert_eq!(files, (1..=5).map(|i| dir.join(format!("share-{i}"))).collect::<Vec<_>>());
    let src = UnlockSource::Split(files[1..4].iter().cloned().map(SecretRef::File).collect());
    assert!(opens(&Keystore::open(&path, &src, None).expect("three open it"), &table, &env));

    let again = state.join("second");
    let taken = TmpDir::new("cer-taken");
    std::fs::write(taken.join("share-2"), b"someone's share").expect("write");
    assert!(matches!(
        Keystore::create_split(&again, &taken.0, rng(62).as_ref(), cheap()),
        Err(KeystoreError::Io { what: "write a share", .. })
    ));
    assert!(!again.exists(), "a refused ceremony creates no keystore");
    assert!(!taken.join("share-1").exists(), "and deals no share");
    assert_eq!(std::fs::read(taken.join("share-2")).expect("read"), b"someone's share");
    assert_eq!(
        Keystore::create_split(&path, &conf.join("other"), rng(63).as_ref(), cheap()).err(),
        Some(KeystoreError::AlreadyExists)
    );
    assert!(!conf.join("other").exists(), "an existing keystore refuses before a share is dealt");
}

/// A keystore is never published over a file that appeared at its path after
/// the ceremony looked. Between that look and the publish the ceremony deals
/// and writes every share, and a second ceremony, or a first boot, can create
/// a keystore there in the meantime: it may already be the only way into data
/// sealed under it. The keystore's path here is where the ceremony writes its
/// own third share — free when it looks, taken when it publishes — the
/// deterministic stand-in for that race. The ceremony is refused as a
/// keystore that already exists, and takes every share it wrote with it.
#[test]
fn a_keystore_is_never_published_over_a_file_that_appeared_at_its_path() {
    let conf = TmpDir::new("race");
    let dir = conf.join("shares");
    let path = dir.join("share-3");
    let opts = CreateOptions {
        split: (2, 3),
        ..cheap()
    };
    assert_eq!(
        Keystore::create_split(&path, &dir, rng(64).as_ref(), opts).err(),
        Some(KeystoreError::AlreadyExists),
        "the publish refuses the name another file took"
    );
    let left: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("the share directory")
        .map(|e| e.expect("entry").path())
        .collect();
    assert!(left.is_empty(), "the refused ceremony left {left:?}");
}

/// A share that cannot be written refuses the ceremony, and the shares
/// already written are removed with it: a keystore is never made with only
/// some of its shares on disk, and the next ceremony into the directory is
/// not refused by the leftovers. A dangling link at the second share's path
/// gets past the look for existing shares — it names nothing — and then
/// refuses the second share's creation.
#[cfg(unix)]
#[test]
fn a_share_that_cannot_be_written_takes_the_shares_written_before_it_with_it() {
    let (conf, state) = (TmpDir::new("half-conf"), TmpDir::new("half-state"));
    let path = state.join("keystore");
    let dir = conf.join("shares");
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::os::unix::fs::symlink(conf.join("nothing-here"), dir.join("share-2")).expect("symlink");
    assert!(matches!(
        Keystore::create_split(&path, &dir, rng(65).as_ref(), cheap()),
        Err(KeystoreError::Io { what: "write a share", .. })
    ));
    assert!(!dir.join("share-1").exists(), "the share written before the failure is removed");
    assert!(!conf.join("nothing-here").exists(), "nothing was written through the link");
    assert!(!path.exists(), "and no keystore is created");
}

/// The dealer's polynomial coefficients are key material, so they come from
/// the injected generator: the same seed deals the same shares, a different
/// seed different ones. A dealer drawing from a thread-local generator of its
/// own would deal different shares from the same seed and fail the first
/// assertion.
#[test]
fn a_split_keystore_deals_its_shares_from_the_injected_generator() {
    let deal = |tag: &str, seed: u64| -> Vec<String> {
        let state = TmpDir::new(tag);
        let (_ks, rec) = Keystore::create(
            &state.join("keystore"),
            &UnlockSource::Split(Vec::new()),
            None,
            rng(seed).as_ref(),
            cheap(),
        )
        .expect("create");
        let Recovery::Shares(shares) = rec else {
            panic!("a split keystore returns its shares");
        };
        shares.iter().map(|s| s.expose_hex().to_string()).collect()
    };
    assert_eq!(deal("deal-a", 40), deal("deal-b", 40), "one seed, one dealing");
    assert_ne!(deal("deal-c", 40), deal("deal-d", 41), "another seed, another dealing");
}

/// The environment source, end to end. Setting a variable needs `unsafe` in
/// this edition, which the workspace denies, so the test re-runs ITSELF as a
/// child process with the variable set — the way a server is started.
#[test]
fn the_environment_source_opens_a_keystore_and_an_unset_variable_is_refused() {
    const VAR: &str = "ENGRAM_TEST_UNLOCK_HEX";
    const DIR: &str = "ENGRAM_TEST_KEYSTORE_DIR";
    if let Ok(dir) = std::env::var(DIR) {
        // The child.
        let src = UnlockSource::Env(VAR.into());
        let path = Path::new(&dir).join("keystore");
        Keystore::create(&path, &src, None, rng(7).as_ref(), cheap()).expect("create");
        Keystore::open(&path, &src, None).expect("open");
        return;
    }
    let state = TmpDir::new("env-state");
    let unset = UnlockSource::Env(format!("ENGRAM_TEST_UNSET_{}", std::process::id()));
    assert!(
        matches!(
            Keystore::create(&state.join("unset"), &unset, None, rng(7).as_ref(), cheap()),
            Err(KeystoreError::Io { .. })
        ),
        "an unset variable is refused, never defaulted"
    );
    let key = engram_keystore::UnlockKey::generate(rng(8).as_ref()).expect("key");
    let status = std::process::Command::new(std::env::current_exe().expect("exe"))
        .args([
            "--exact",
            "the_environment_source_opens_a_keystore_and_an_unset_variable_is_refused",
            "--quiet",
        ])
        .env(VAR, key.expose_hex().as_str())
        .env(DIR, &state.0)
        .status()
        .expect("spawn the child");
    assert!(status.success(), "the child failed to create or open through the variable");
    assert!(state.join("keystore").exists(), "the child ran the real path");
}

#[test]
fn a_root_rotation_keeps_old_rows_readable_until_they_are_rewrapped() {
    let (conf, state) = (TmpDir::new("rot-conf"), TmpDir::new("rot-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    let (mut ks, _) = Keystore::create(&path, &src, None, rng(8).as_ref(), cheap()).expect("create");
    let table = Arc::new(MemoryKeyTable::new());
    let (_r, env) = sealed_tenant(&ks, &table, 40);
    assert_eq!(ks.rotate_root(rng(9).as_ref()).expect("rotate"), 2);
    let ks = Keystore::open(&path, &src, None).expect("reopen");
    assert_eq!(ks.root_epochs(), vec![1, 2]);
    let r = KeyRing::new(
        Arc::new(ks.custodian(rng(10))),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(11),
        KeyRingConfig::default(),
    );
    assert_eq!(r.rewrap().expect("rewrap"), 1);
    let mut ks = ks;
    ks.retire_roots_below(2, rng(12).as_ref()).expect("retire");
    let ks = Keystore::open(&path, &src, None).expect("reopen");
    assert_eq!(ks.root_epochs(), vec![2]);
    assert!(opens(&ks, &table, &env), "the rewrapped row opens under root 2 alone");
}

/// Changing the unlock material moves the keystore to a new source; the old
/// material stops opening it; no tenant key changes.
#[test]
fn changing_the_unlock_source_rewraps_the_roots_and_nothing_else() {
    let (conf, state) = (TmpDir::new("chg-conf"), TmpDir::new("chg-state"));
    let old = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    let (mut ks, _) = Keystore::create(&path, &old, None, rng(13).as_ref(), cheap()).expect("create");
    let table = Arc::new(MemoryKeyTable::new());
    let (_r, env) = sealed_tenant(&ks, &table, 50);
    let rec = ks
        .change_unlock(&UnlockSource::Split(Vec::new()), None, rng(14).as_ref(), cheap())
        .expect("change");
    let Recovery::Shares(shares) = rec else {
        panic!("shares");
    };
    assert!(matches!(
        Keystore::open(&path, &old, None),
        Err(KeystoreError::WrongSource { .. })
    ));
    let refs: Vec<SecretRef> = shares[..3]
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let p = conf.join(&format!("s{i}"));
            write(&p, s.expose_hex());
            SecretRef::File(p)
        })
        .collect();
    let ks = Keystore::open(&path, &UnlockSource::Split(refs), None).expect("open");
    assert!(opens(&ks, &table, &env));
}

/// A change of unlock is how old material is retired (remediation plan M25).
/// New material that IS the key the keystore already unlocks with — its own
/// unlock file, the same file named another way, a copy of it — retires
/// nothing: the keystore would be rewritten under the same key, and every
/// copy of the old material would go on opening it. Each is refused by name,
/// before anything is written, and the keystore still opens as it did.
#[test]
fn a_change_of_unlock_to_the_key_it_already_unlocks_with_is_refused() {
    let (conf, state) = (TmpDir::new("same-conf"), TmpDir::new("same-state"));
    let unlock = conf.join("unlock.key");
    let old = UnlockSource::File(unlock.clone());
    let path = state.join("keystore");
    let (mut ks, _) = Keystore::create(&path, &old, None, rng(100).as_ref(), cheap()).expect("create");
    let table = Arc::new(MemoryKeyTable::new());
    let (_r, env) = sealed_tenant(&ks, &table, 101);
    let before = std::fs::read(&path).expect("the keystore");
    let copy = conf.join("copy-of-unlock.key");
    write(&copy, &std::fs::read_to_string(&unlock).expect("the unlock file"));
    for (what, to) in [
        ("its own unlock file", old.clone()),
        ("its unlock file named another way", UnlockSource::File(conf.join(".").join("unlock.key"))),
        ("a copy of its unlock file", UnlockSource::File(copy.clone())),
    ] {
        let refused = ks
            .change_unlock(&to, None, rng(102).as_ref(), cheap())
            .err()
            .unwrap_or_else(|| panic!("a change of unlock to {what} was done"));
        assert!(
            refused.to_string().contains("already unlocks with") && refused.to_string().contains("nothing would be retired"),
            "{what}: the refusal does not say why: {refused}"
        );
        assert_eq!(std::fs::read(&path).expect("the keystore"), before, "{what}: the keystore was rewritten");
    }
    assert!(copy.exists() && unlock.exists(), "a refused change removed unlock material");
    let ks = Keystore::open(&path, &old, None).expect("a refused change left the keystore opening as it did");
    assert!(opens(&ks, &table, &env));
}

/// A passphrase gets a new salt at every enrolment, and so a new key: the
/// same passphrase, kept in another file, passed the check above, and the
/// old passphrase — held wherever it was held before — still opened the
/// keystore after the "change" (remediation plan L-1268). The new passphrase
/// is stretched under the salt the keystore opens with too, one more argon2id
/// run in the offline ceremony, and refused by name when it is the key.
/// A passphrase that differs is a change, as before.
#[test]
fn a_change_of_unlock_to_the_same_passphrase_held_elsewhere_is_refused() {
    let (conf, state) = (TmpDir::new("samepass-conf"), TmpDir::new("samepass-state"));
    let (pass, elsewhere, other) = (conf.join("passphrase"), conf.join("the-same-passphrase"), conf.join("another"));
    write(&pass, "correct horse battery staple");
    write(&elsewhere, "correct horse battery staple");
    write(&other, "a passphrase of its own");
    let old = UnlockSource::Passphrase(SecretRef::File(pass.clone()));
    let path = state.join("keystore");
    let (mut ks, _) = Keystore::create(&path, &old, None, rng(110).as_ref(), cheap()).expect("create");
    let before = std::fs::read(&path).expect("the keystore");
    let refused = ks
        .change_unlock(&UnlockSource::Passphrase(SecretRef::File(elsewhere)), None, rng(111).as_ref(), cheap())
        .err()
        .expect("a change of unlock to the same passphrase, held in another file, was done");
    assert_eq!(refused, KeystoreError::UnlockUnchanged, "refused, but not by name: {refused}");
    assert_eq!(std::fs::read(&path).expect("the keystore"), before, "a refused change rewrote the keystore");
    let floor = KdfParams::INSECURE_FOR_TESTS;
    Keystore::open_with_floor(&path, &old, None, floor).expect("a refused change left the keystore opening as it did");

    // The control: another passphrase is a change, and the old one opens
    // the keystore no more.
    let to = UnlockSource::Passphrase(SecretRef::File(other));
    ks.change_unlock(&to, None, rng(112).as_ref(), cheap()).expect("a change to another passphrase");
    Keystore::open_with_floor(&path, &to, None, floor).expect("opens with the new passphrase");
    assert_eq!(Keystore::open_with_floor(&path, &old, None, floor).err(), Some(KeystoreError::WrongUnlockKey));
}

/// A backup is proven, not assumed: a copy taken now recovers every live key;
/// a copy taken before a root rotation and rewrap does not, and says which row.
#[test]
fn a_keystore_backup_is_verified_without_starting_a_server() {
    let (conf, state) = (TmpDir::new("bk-conf"), TmpDir::new("bk-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    let (mut ks, _) = Keystore::create(&path, &src, None, rng(15).as_ref(), cheap()).expect("create");
    let table = Arc::new(MemoryKeyTable::new());
    let (r, _env) = sealed_tenant(&ks, &table, 60);
    r.provision(Realm(2), 0).expect("second tenant");
    let stale = state.join("keystore.stale-backup");
    std::fs::copy(&path, &stale).expect("backup");
    // The keystore alone is what goes stale: each verification is given a
    // copy of the table as it is then (the live table itself is refused as
    // its own backup).
    let verify = |backup: &Path, live: &Keystore, seed: u64| {
        Keystore::verify_backup(backup, &src, copy_of(&table).as_ref(), live, table.as_ref(), &[], rng(seed))
    };
    assert_eq!(verify(&stale, &ks, 16).expect("verify").live, 2);

    ks.rotate_root(rng(17).as_ref()).expect("rotate");
    let fresh = Keystore::open(&path, &src, None).expect("open");
    KeyRing::new(
        Arc::new(fresh.custodian(rng(18))),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng(19),
        KeyRingConfig::default(),
    )
    .rewrap()
    .expect("rewrap");
    let err = verify(&stale, &fresh, 20).expect_err("a pre-rotation backup no longer recovers the rewrapped rows");
    assert!(err.contains("root generation 2"), "{err}");
    std::fs::copy(&path, state.join("keystore.fresh-backup")).expect("backup");
    assert_eq!(verify(&state.join("keystore.fresh-backup"), &fresh, 21).expect("verify").live, 2);
}

/// Every row of `t`, in a table of its own: a backup of it, as taken now.
fn copy_of(t: &MemoryKeyTable) -> Arc<MemoryKeyTable> {
    let copy = Arc::new(MemoryKeyTable::new());
    for realm in t.realms().expect("realms") {
        for id in t.keys(realm).expect("keys") {
            if let Some(row) = t.get(id).expect("row") {
                copy.put(id, row).expect("copy a row");
            }
        }
    }
    copy
}

/// A backup is proven against the LIVE table (remediation plan M21): every
/// key the live table holds must be in the backup and unwrap from it to the
/// same key. A copy that unwraps everything it holds proves nothing about a
/// realm made, or a generation rotated, after it was taken — nor does a
/// backup of another keystore's table whose rows happen to share the ids.
#[test]
fn a_backup_missing_a_live_realm_or_epoch_does_not_verify() {
    let (conf, state) = (TmpDir::new("bk-miss-conf"), TmpDir::new("bk-miss-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    let (ks, _) = Keystore::create(&path, &src, None, rng(70).as_ref(), cheap()).expect("create");
    let live = Arc::new(MemoryKeyTable::new());
    let ring = KeyRing::new(
        Arc::new(ks.custodian(rng(71))),
        Arc::clone(&live) as Arc<dyn KeyTable>,
        rng(72),
        KeyRingConfig::default(),
    );
    ring.provision(Realm(1), 0).expect("realm 1");
    ring.provision(Realm(2), 0).expect("realm 2");
    let backup = state.join("keystore.backup");
    std::fs::copy(&path, &backup).expect("back the keystore up");
    let verify = |table: &MemoryKeyTable| {
        Keystore::verify_backup(&backup, &src, table, &ks, live.as_ref(), &[], rng(73))
    };
    let before_rotation = copy_of(&live);
    assert_eq!(verify(&before_rotation).expect("the copy as taken verifies").live, 2);

    // Since: realm 1 rotated to a second generation, and realm 3 made.
    ring.rotate(Realm(1), 10).expect("rotate");
    let before_realm_3 = copy_of(&live);
    ring.provision(Realm(3), 20).expect("realm 3");

    let err = verify(&before_rotation).expect_err("a backup missing a live generation verified");
    assert!(err.contains("realm 1 epoch 2"), "the refusal names the missing generation: {err}");
    let err = verify(&before_realm_3).expect_err("a backup missing a live realm verified");
    assert!(err.contains("realm 3 epoch 1"), "the refusal names the missing realm's key: {err}");
    assert_eq!(verify(&copy_of(&live)).expect("a backup taken now verifies").live, 4);

    // Another keystore's backup, whose table holds the same ids under keys
    // of its own, recovers none of these.
    let other_src = UnlockSource::File(conf.join("other.key"));
    let other_path = state.join("other-keystore");
    let (other, _) = Keystore::create(&other_path, &other_src, None, rng(74).as_ref(), cheap()).expect("create");
    let other_table = Arc::new(MemoryKeyTable::new());
    let other_ring = KeyRing::new(
        Arc::new(other.custodian(rng(75))),
        Arc::clone(&other_table) as Arc<dyn KeyTable>,
        rng(76),
        KeyRingConfig::default(),
    );
    for realm in [1, 2, 3] {
        other_ring.provision(Realm(realm), 0).expect("provision");
    }
    other_ring.rotate(Realm(1), 10).expect("rotate");
    let err = Keystore::verify_backup(&other_path, &other_src, other_table.as_ref(), &ks, live.as_ref(), &[], rng(77))
        .expect_err("another keystore's backup verified against this live table");
    assert!(err.contains("realm 1 epoch 1"), "{err}");
}

/// A realm under a customer-held key: its rows are wrapped by a custodian the
/// keystore does not hold, so a backup is proven by unwrapping them through
/// that custodian — not by skipping them (remediation plan M21).
struct Customer {
    inner: engram_crypto::LocalCustodian,
    unwraps: std::sync::atomic::AtomicU64,
    down: std::sync::atomic::AtomicBool,
}

impl engram_crypto::Custodian for Customer {
    fn name(&self) -> &str {
        "bao:acme"
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn wrap(&self, id: engram_crypto::KeyId, m: &engram_crypto::KeyMaterial) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
        let mut w = self.inner.wrap(id, m)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(&self, id: engram_crypto::KeyId, w: &engram_crypto::WrappedKey) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
        use std::sync::atomic::Ordering;
        if self.down.load(Ordering::Relaxed) {
            return Err(engram_crypto::KeyError::Unavailable {
                detail: "the customer revoked access".into(),
            });
        }
        self.unwraps.fetch_add(1, Ordering::Relaxed);
        self.inner.unwrap(id, w)
    }
}

#[test]
fn verify_backup_proves_customer_held_rows() {
    use std::sync::atomic::Ordering;
    let (conf, state) = (TmpDir::new("bk-cust-conf"), TmpDir::new("bk-cust-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    let (ks, _) = Keystore::create(&path, &src, None, rng(80).as_ref(), cheap()).expect("create");
    let live = Arc::new(MemoryKeyTable::new());
    let ring = KeyRing::new(
        Arc::new(ks.custodian(rng(81))),
        Arc::clone(&live) as Arc<dyn KeyTable>,
        rng(82),
        KeyRingConfig::default(),
    );
    let customer = Arc::new(Customer {
        inner: engram_crypto::LocalCustodian::new(vec![(1, [7u8; 32])], rng(83)),
        unwraps: std::sync::atomic::AtomicU64::new(0),
        down: std::sync::atomic::AtomicBool::new(false),
    });
    let held: Arc<dyn engram_crypto::Custodian> = Arc::clone(&customer) as Arc<dyn engram_crypto::Custodian>;
    ring.register(Arc::clone(&held));
    ring.bind_realm(Realm(7), Arc::clone(&held));
    ring.provision(Realm(1), 0).expect("a realm under the keystore");
    ring.provision(Realm(7), 0).expect("a realm under the customer's key");
    let backup = state.join("keystore.backup");
    std::fs::copy(&path, &backup).expect("back the keystore up");
    let taken = copy_of(&live);
    let verify = |others: &[Arc<dyn engram_crypto::Custodian>]| {
        Keystore::verify_backup(&backup, &src, taken.as_ref(), &ks, live.as_ref(), others, rng(84))
    };

    let proof = verify(std::slice::from_ref(&held)).expect("a backup of a customer-held realm verifies");
    assert_eq!((proof.live, proof.remote), (2, 1), "{proof:?}");
    assert!(
        customer.unwraps.load(Ordering::Relaxed) >= 1,
        "the customer-held row was proven without asking its custodian"
    );

    // The customer's key not answering: the backup is not proven.
    customer.down.store(true, Ordering::Relaxed);
    let err = verify(std::slice::from_ref(&held)).expect_err("an unanswered customer-held row was proven");
    assert!(err.contains("realm 7"), "the refusal names the realm: {err}");
    customer.down.store(false, Ordering::Relaxed);
    // Nor without its custodian at all, which is named.
    let err = verify(&[]).expect_err("a customer-held row was proven with no custodian to ask");
    assert!(err.contains("bao:acme"), "the refusal names the custodian it needs: {err}");
}

/// The live keystore is not its own backup: verifying it proves nothing a
/// lost disk would not also take with it.
#[test]
fn the_live_keystore_is_not_accepted_as_its_own_backup() {
    let (conf, state) = (TmpDir::new("bk-self-conf"), TmpDir::new("bk-self-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    let (ks, _) = Keystore::create(&path, &src, None, rng(90).as_ref(), cheap()).expect("create");
    let live = Arc::new(MemoryKeyTable::new());
    let (_ring, _env) = sealed_tenant(&ks, &live, 91);
    let err = Keystore::verify_backup(&path, &src, live.as_ref(), &ks, live.as_ref(), &[], rng(92))
        .expect_err("the live keystore was accepted as its own backup");
    assert!(err.contains("live keystore"), "{err}");
}

/// Nor is the live KEY TABLE its own backup (remediation plan M21): passed as
/// the backup's table beside a copy of the keystore, every live row would be
/// found in it and unwrap to itself — a proof of nothing a lost disk would
/// not take with it. Refused by name, whether it is the same table or the
/// live table's file opened again; a copy of the table verifies.
#[test]
fn the_live_key_table_is_not_accepted_as_its_own_backup() {
    let (conf, state) = (TmpDir::new("bk-selftable-conf"), TmpDir::new("bk-selftable-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    let (ks, _) = Keystore::create(&path, &src, None, rng(103).as_ref(), cheap()).expect("create");
    let backup = state.join("keystore.backup");
    std::fs::copy(&path, &backup).expect("back the keystore up");

    let live = Arc::new(MemoryKeyTable::new());
    let (_ring, _env) = sealed_tenant(&ks, &live, 104);
    let err = Keystore::verify_backup(&backup, &src, live.as_ref(), &ks, live.as_ref(), &[], rng(105))
        .expect_err("the live key table was accepted as its own backup");
    assert!(err.contains("live key table"), "{err}");
    let proof = Keystore::verify_backup(&backup, &src, copy_of(&live).as_ref(), &ks, live.as_ref(), &[], rng(106))
        .expect("a copy of the live table verifies");
    assert_eq!(proof.live, 1, "{proof:?}");

    // A table in a file, opened a second time: two tables, one file.
    let table_path = state.join("keystore.table");
    let file = Arc::new(engram_keystore::FileKeyTable::open(&table_path).expect("the live table"));
    KeyRing::new(
        Arc::new(ks.custodian(rng(107))),
        Arc::clone(&file) as Arc<dyn KeyTable>,
        rng(108),
        KeyRingConfig::default(),
    )
    .provision(Realm(1), 0)
    .expect("a tenant");
    let again = engram_keystore::FileKeyTable::open_read_only(&table_path).expect("the live table, read only");
    let err = Keystore::verify_backup(&backup, &src, &again, &ks, file.as_ref(), &[], rng(109))
        .expect_err("the live key table's file, opened again, was accepted as its own backup");
    assert!(err.contains("live key table"), "{err}");
}

#[test]
fn a_tampered_keystore_opens_under_no_unlock_material() {
    let (conf, state) = (TmpDir::new("tamper-conf"), TmpDir::new("tamper-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    Keystore::create(&path, &src, None, rng(22).as_ref(), cheap()).expect("create");
    let good = std::fs::read(&path).expect("read");
    Keystore::open(&path, &src, None).expect("the control: as it was written");
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0x01;
        std::fs::write(&path, &bad).expect("write");
        assert!(
            Keystore::open(&path, &src, None).is_err(),
            "a flip at byte {i} opened"
        );
    }
}

/// A crash between the synced temporary and the rename leaves the previous,
/// complete keystore — never a half-written one.
#[test]
fn a_crash_while_rewriting_leaves_the_previous_keystore_intact() {
    let (conf, state) = (TmpDir::new("crash-conf"), TmpDir::new("crash-state"));
    let src = UnlockSource::File(conf.join("unlock.key"));
    let path = state.join("keystore");
    let (mut ks, _) = Keystore::create(&path, &src, None, rng(23).as_ref(), cheap()).expect("create");
    let crashed = engram_observe::with_crash_at("keystore.between_write_and_publish", || {
        ks.rotate_root(rng(24).as_ref())
    });
    assert!(crashed.is_err(), "the crash fired");
    let after = Keystore::open(&path, &src, None).expect("the previous keystore is intact");
    assert_eq!(after.root_epochs(), vec![1]);
}

/// The same passphrase kept in a variable is the same passphrase too
/// (remediation plan L-1268): a change of unlock to it is refused by name,
/// before anything is written, as one to another file holding it is, and the
/// keystore opens as it did. Setting a variable needs `unsafe` in this
/// edition, which the workspace denies, so the test re-runs ITSELF as a
/// child process with the variable set — the way a server is started.
#[test]
fn a_change_of_unlock_to_the_same_passphrase_held_in_a_variable_is_refused() {
    const VAR: &str = "ENGRAM_TEST_SAME_PASSPHRASE";
    const DIR: &str = "ENGRAM_TEST_SAME_PASSPHRASE_DIR";
    const PASSPHRASE: &str = "correct horse battery staple";
    if let Ok(dir) = std::env::var(DIR) {
        // The child.
        let dir = Path::new(&dir);
        let pass = dir.join("passphrase");
        write(&pass, PASSPHRASE);
        let old = UnlockSource::Passphrase(SecretRef::File(pass));
        let path = dir.join("keystore");
        let (mut ks, _) = Keystore::create(&path, &old, None, rng(113).as_ref(), cheap()).expect("create");
        let before = std::fs::read(&path).expect("the keystore");
        let refused = ks
            .change_unlock(&UnlockSource::Passphrase(SecretRef::Env(VAR.into())), None, rng(114).as_ref(), cheap())
            .err()
            .expect("a change of unlock to the same passphrase, held in a variable, was done");
        assert_eq!(refused, KeystoreError::UnlockUnchanged, "refused, but not by name: {refused}");
        assert_eq!(std::fs::read(&path).expect("the keystore"), before, "a refused change rewrote the keystore");
        Keystore::open_with_floor(&path, &old, None, KdfParams::INSECURE_FOR_TESTS)
            .expect("a refused change left the keystore opening as it did");
        std::fs::write(dir.join("refused"), "by name").expect("the child's word");
        return;
    }
    let state = TmpDir::new("samepass-env");
    let status = std::process::Command::new(std::env::current_exe().expect("exe"))
        .args([
            "--exact",
            "a_change_of_unlock_to_the_same_passphrase_held_in_a_variable_is_refused",
            "--quiet",
        ])
        .env(VAR, PASSPHRASE)
        .env(DIR, &state.0)
        .status()
        .expect("spawn the child");
    assert!(status.success(), "the child's change of unlock to the variable was not refused by name");
    assert!(state.join("refused").exists(), "the child ran the real path");
}
