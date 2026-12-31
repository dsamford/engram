//! The built-in key custodian: root keys at rest, wrapped under an UNLOCK key
//! (security milestone §6.1, step 2).
//!
//! The same split OpenBao itself uses between its unseal keys and its root
//! key. Changing the unlock material rewraps this one small file; rotating a
//! root adds a generation and rewraps the tenant-key rows (see
//! [`engram_crypto::KeyRing::rewrap`]); neither touches tenant data.
//!
//! # Four unlock sources, each first-class
//!
//! | source | for | threat model |
//! |---|---|---|
//! | [`UnlockSource::File`] | a container or unit whose platform delivers a secret file | refused if anyone but its owner can read it, or if it is on the data directory's filesystem |
//! | [`UnlockSource::Passphrase`] | a laptop, a single node, an air-gapped install | argon2id, parameters recorded in the file; the passphrase itself is read from a file or a variable |
//! | [`UnlockSource::Split`] | production: no single operator can unseal | k-of-n Shamir shares over GF(256); fewer than k reveal nothing |
//! | [`UnlockSource::Env`] | CI | accepted with a warning: the environment is readable from `/proc`, inherited by children and captured by crash reporters |
//!
//! # File format (v1)
//!
//! `magic "ENGRAMKS" | version u8 = 1 | unlock kind u8 | kdf length u16 | kdf
//! block | root count u16 | (root_epoch u32 | nonce 12 | wrapped root 32 |
//! tag 16) × count`. The KDF block is the passphrase source's salt and argon2id
//! costs, or the split source's threshold and share count, and empty otherwise.
//! Each root is AES-256-GCM under the unlock key with EVERYTHING before the
//! entries, plus its own generation, in the associated data — so a root moved
//! between files, or a header rewritten to claim other parameters, does not
//! open.
//!
//! # The loud part
//!
//! **The wrapped tenant-key rows and the unlock material are jointly
//! sufficient and individually useless. Lose the unlock material and every
//! encrypted realm is unrecoverable** — which is the same property that makes a
//! shred a shred. Keep the unlock material off the data directory's
//! filesystem (the file source refuses otherwise), back it up separately, and
//! verify the backup with [`Keystore::verify_backup`].
//!
//! # Every check, on every platform
//!
//! Each check this crate makes of a file asks the platform, never a path
//! string, and each holds on Unix and on Windows (remediation plan M17, gate
//! G11). A build for any other platform can neither read who may read a file
//! nor create one owner-only, and compares filesystems and files by canonical
//! path. It says so through [`UNLOCK_FILE_ACCESS_CHECKED`] and
//! [`OWNER_ONLY_FILES`]: the server reports unlock material read from a file
//! there as a weakened default, and its production profile refuses the unlock
//! file.
//!
//! | check | Unix | Windows |
//! |---|---|---|
//! | who can read or change unlock material (a file source's key, a passphrase file, a share), asked of the file opened to read it, so a symbolic link is judged by the file it reaches | its mode: refused if its group or others have any bit | its access control list: refused if it gives anyone but its owner, the account the process runs as, SYSTEM and Administrators more than to read its attributes and its list — to read it, write, delete or run it, or change its list or owner; a file with no list is refused |
//! | the files this crate writes — the keystore, the key table, its ledger and lock, unlock material, shares — and the server's bootstrap token ([`create_owner_only`]) | created mode 0600 | created owned by the process's account, with a protected list for it, SYSTEM and Administrators that takes nothing from the directory |
//! | the keystore, the key table, its ledger or its lock, left open to others | made mode 0600 when next opened | given that protected list when next opened, if its list lets anyone else in as unlock material's would be refused for |
//! | a directory made to hold them ([`create_dir_owner_only`]) | mode 0700 | the same list, passed on to what is made inside it |
//! | the keys directory a server generates, left open to others ([`create_or_close_dir_owner_only`]) | made mode 0700 when the server next boots | given that list when the server next boots; the files in it keep their own |
//! | any of those four files, or that keys directory, owned by another account | refused by name when it is open to others and chmod fails, as it does for a process that is neither its owner nor root; one that account closed does not open | refused by name when it is opened, or when the server boots, unless the process's account, SYSTEM or Administrators owns it, whatever its list says: its owner may change the list |
//! | a path longer than MAX_PATH | no limit to meet | given to every call in the verbatim form, `\\?\C:\…`, as the standard library gives it |
//! | unlock material on the data's filesystem ([`same_filesystem`]) | device id | the serial number the volume reports through a handle, so a drive letter, a UNC path, a mapped drive or a junction to one volume compare equal |
//! | a backup that is the live file ([`same_file`]) | device and inode | volume serial and file index, which a hard link shares |

// `unsafe` is forbidden in this crate wherever the compiler can hold it to
// that. On Windows the checks above are Win32 calls, and a foreign call is
// `unsafe`: one module, compiled only there, is waived, and
// `cargo xtask unsafe-fence` refuses the keyword anywhere else in the crate
// (remediation plan M17, decision D5).
#![cfg_attr(not(windows), forbid(unsafe_code))]

pub mod table;
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;

pub use table::{FileKeyTable, recorded_opt_ins, recorded_sealed_directories};

use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::{Custodian, KeyRng, KeyRow, KeyTable, LocalCustodian};
use engram_observe::{Canary, Gate, Registration, Subsystem, counted, crash_point, sometimes};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 8] = b"ENGRAMKS";
const VERSION: u8 = 1;
const ENTRY_LEN: usize = 4 + 12 + 32 + 16;

// ─── Unlock material ────────────────────────────────────────────────────────

/// The key that unlocks the keystore file. Never stored beside it; zeroized on
/// drop.
pub struct UnlockKey(Zeroizing<[u8; 32]>);

impl UnlockKey {
    /// Wrap 32 raw bytes.
    pub fn new(bytes: [u8; 32]) -> UnlockKey {
        UnlockKey(Zeroizing::new(bytes))
    }

    /// Fresh random unlock material.
    pub fn generate(rng: &dyn KeyRng) -> Result<UnlockKey, KeystoreError> {
        let mut b = Zeroizing::new([0u8; 32]);
        rng.fill(&mut b[..]).map_err(|_| KeystoreError::Rng)?;
        Ok(UnlockKey(b))
    }

    /// The material as 64 lower-case hex digits — the form an unlock file or
    /// variable holds. The single deliberate exit, named like
    /// [`engram_crypto::Secret::expose`] so a grep finds every caller;
    /// `cargo xtask hygiene` lists every one, this crate's included.
    pub fn expose_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex(&self.0[..]))
    }

    fn from_hex(s: &str) -> Option<UnlockKey> {
        let bytes = unhex(s.trim())?;
        let arr: [u8; 32] = bytes.as_slice().try_into().ok()?;
        Some(UnlockKey::new(arr))
    }

    fn aead(&self) -> LessSafeKey {
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.0[..]).expect("valid key length"))
    }

    /// Whether `other` is this key, in time that depends on neither.
    fn same_as(&self, other: &UnlockKey) -> bool {
        self.0.iter().zip(other.0.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

impl std::fmt::Debug for UnlockKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<unlock key>")
    }
}

/// One Shamir share of a split keystore's unlock key, as hex: what one
/// custodian holds. Zeroized on drop.
///
/// There is no `Display` and no `Deref` to a string, and `Debug` shows no
/// content, so a share cannot reach a log line by being formatted — the
/// posture review's H9 was every share printed to stderr at first boot. The
/// shares leave the process only through [`Keystore::create_split`], which
/// writes each to a file of its own.
pub struct Share(Zeroizing<String>);

impl Share {
    /// The share's hex. The single deliberate exit, like
    /// [`UnlockKey::expose_hex`]; `cargo xtask hygiene` lists every caller,
    /// this crate's included.
    pub fn expose_hex(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<share>")
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() / 2));
    for pair in s.as_bytes().chunks(2) {
        out.push(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?);
    }
    Some(out)
}

/// Where a piece of unlock material is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRef {
    /// A file, readable by its owner only, not on the data's filesystem.
    File(PathBuf),
    /// An environment variable.
    Env(String),
}

impl SecretRef {
    fn read(&self, data_dir: Option<&Path>) -> Result<Zeroizing<String>, KeystoreError> {
        match self {
            SecretRef::File(path) => {
                let unreadable = |e: std::io::Error| KeystoreError::Io {
                    what: "read unlock material",
                    detail: format!("{}: {e}", path.display()),
                };
                // Opened once, and every question below is asked of the open
                // file: who may read or change it, which volume it is on, and
                // what it holds are all of the file that is read, whatever the
                // name is pointed at meanwhile — and a symbolic link is judged
                // by the file it reaches, never by its own access control
                // list, which on Windows says nothing of its target's.
                let mut file = std::fs::File::open(path).map_err(unreadable)?;
                check_owner_only(path, &file)?;
                // A data directory not made yet is judged by where it will
                // be made, as `check_not_colocated` judges it.
                if let Some(d) = data_dir {
                    refuse_beside_data(path, file_on_filesystem_of(path, &file, &made_or_above(d)))?;
                }
                let mut text = Zeroizing::new(String::new());
                // Room for all of it at once, so no partial copy is left
                // behind unzeroed by a buffer outgrown.
                text.reserve(file.metadata().map_or(0, |m| m.len()).try_into().unwrap_or(0));
                std::io::Read::read_to_string(&mut file, &mut text).map_err(unreadable)?;
                let kept = text.trim_end_matches(['\n', '\r']).len();
                text.truncate(kept);
                Ok(text)
            }
            SecretRef::Env(name) => std::env::var(name)
                .map(|s| Zeroizing::new(s.trim_end_matches(['\n', '\r']).to_string()))
                .map_err(|_| KeystoreError::Io {
                    what: "read unlock material",
                    detail: format!("{name} is not set"),
                }),
        }
    }
}

/// Where the unlock key comes from. See the module docs for each source's
/// threat model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockSource {
    /// The unlock key itself, 64 hex digits, in a file.
    File(PathBuf),
    /// The unlock key itself, 64 hex digits, in an environment variable.
    Env(String),
    /// A passphrase, stretched with argon2id into the unlock key.
    Passphrase(SecretRef),
    /// At least `threshold` of the keystore's Shamir shares, each as hex.
    Split(Vec<SecretRef>),
}

impl UnlockSource {
    fn kind(&self) -> u8 {
        match self {
            UnlockSource::File(_) => 1,
            UnlockSource::Env(_) => 2,
            UnlockSource::Passphrase(_) => 3,
            UnlockSource::Split(_) => 4,
        }
    }

    /// Whether this source is one the production profile accepts: split
    /// unlock, or an external custodian instead of this keystore. The file and
    /// passphrase sources are for development and single-node installs; the
    /// server reports anything else as a weakened default at boot.
    pub fn is_production_grade(&self) -> bool {
        matches!(self, UnlockSource::Split(_))
    }
}

/// argon2id costs for the passphrase source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory, in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl KdfParams {
    /// The floor a keystore is created with: 64 MiB, three passes, one lane —
    /// above OWASP's 19 MiB / two passes minimum for argon2id.
    pub const DEFAULT: KdfParams = KdfParams {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };

    /// The weakest parameters `open` will accept: a file claiming less is
    /// refused rather than trusted, so an attacker who can rewrite the header
    /// cannot downgrade the stretch (the header is authenticated too, but only
    /// after the stretch has been paid).
    pub const FLOOR: KdfParams = KdfParams {
        m_kib: 19 * 1024,
        t: 2,
        p: 1,
    };

    /// Cheap parameters for tests ONLY — below the floor, so a keystore made
    /// with them is refused by `open` unless the caller passes them again.
    #[doc(hidden)]
    pub const INSECURE_FOR_TESTS: KdfParams = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
    };
}

/// How a keystore is created.
#[derive(Debug, Clone, Copy)]
pub struct CreateOptions {
    /// argon2id costs, for the passphrase source.
    pub kdf: KdfParams,
    /// `(threshold, shares)` for the split source.
    pub split: (u8, u8),
}

impl Default for CreateOptions {
    fn default() -> Self {
        CreateOptions {
            kdf: KdfParams::DEFAULT,
            split: (3, 5),
        }
    }
}

/// What must be recorded at creation, by the caller, because nothing else can
/// reconstruct it. None of it is ever printed: a log is not a delivery
/// channel.
pub enum Recovery {
    /// The unlock key the file source was given — already written, owner-only,
    /// to its file.
    UnlockKey(UnlockKey),
    /// The split source's shares: one for each custodian. A server writes them
    /// through [`Keystore::create_split`], never from here.
    Shares(Vec<Share>),
    /// Nothing: the passphrase, or the variable's key, is the operator's
    /// already.
    Nothing,
}

// ─── Errors and checks ──────────────────────────────────────────────────────

/// Why the keystore could not be used. Every variant refuses the boot; none
/// falls back to running unencrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeystoreError {
    /// A file operation failed.
    Io {
        /// What was being attempted.
        what: &'static str,
        /// The error, for the operator.
        detail: String,
    },
    /// The file is not a keystore of a version this build reads.
    NotAKeystore,
    /// The unlock material did not open the keystore: wrong material, wrong
    /// shares, or a tampered file.
    WrongUnlockKey,
    /// The unlock material is malformed.
    BadUnlockMaterial,
    /// The source given does not match how the keystore was created.
    WrongSource {
        /// The kind the file records.
        recorded: u8,
    },
    /// Fewer shares than the threshold were supplied.
    NotEnoughShares {
        /// Supplied.
        got: usize,
        /// Needed.
        need: u8,
    },
    /// A file holding unlock material can be read or changed by users other
    /// than its owner.
    UnlockFileTooOpen {
        /// The file.
        path: String,
        /// Who else can read or change it: on Unix the mode that lets them,
        /// on Windows each principal its access control list lets in, by
        /// name and SID, with what it may do.
        who: String,
    },
    /// A file holding unlock material is on the same filesystem as the data it
    /// protects: a stolen disk would carry both the ciphertext and the key.
    UnlockFileBesideData {
        /// The file.
        path: String,
    },
    /// The file records argon2id costs below [`KdfParams::FLOOR`].
    WeakKdf,
    /// A keystore already exists where one was to be created.
    AlreadyExists,
    /// The passphrase source read as empty. An empty passphrase stretches to
    /// a key anyone can derive, so it protects nothing. A keystore made with
    /// one opens only through [`Keystore::open_to_change_unlock`].
    EmptyPassphrase,
    /// A change of unlock was given the key the keystore already unlocks
    /// with — its own unlock file, or a copy of it — which would retire
    /// nothing.
    UnlockUnchanged,
    /// The generator failed.
    Rng,
}

impl std::fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeystoreError::Io { what, detail } => write!(f, "could not {what}: {detail}"),
            KeystoreError::NotAKeystore => {
                write!(f, "not an engram keystore, or a version this build does not read")
            }
            KeystoreError::WrongUnlockKey => write!(
                f,
                "the unlock material does not open this keystore (wrong key, passphrase or \
                 shares — or a tampered file)"
            ),
            KeystoreError::BadUnlockMaterial => write!(f, "the unlock material is malformed"),
            KeystoreError::WrongSource { recorded } => write!(
                f,
                "this keystore was created for unlock source kind {recorded}, not the one configured"
            ),
            KeystoreError::NotEnoughShares { got, need } => {
                write!(f, "{got} share(s) supplied, {need} needed")
            }
            KeystoreError::UnlockFileTooOpen { path, who } => write!(
                f,
                "{path} is open to others — {who} — and unlock material must be readable and \
                 writable by its owner only"
            ),
            KeystoreError::UnlockFileBesideData { path } => write!(
                f,
                "{path} is on the same filesystem as the data it protects: a stolen disk would \
                 carry the ciphertext and the key to it together"
            ),
            KeystoreError::WeakKdf => write!(
                f,
                "the keystore records argon2id costs below the floor; refusing to trust it"
            ),
            KeystoreError::AlreadyExists => {
                write!(f, "a keystore already exists there; refusing to overwrite it")
            }
            KeystoreError::EmptyPassphrase => write!(
                f,
                "the passphrase is empty: an empty passphrase stretches to a key anyone can \
                 derive, so it protects nothing — check the file or variable it is read from. A \
                 keystore an earlier build made with an empty passphrase opens only to be moved to \
                 real unlock material: `keystore change-unlock`"
            ),
            KeystoreError::UnlockUnchanged => write!(
                f,
                "the new unlock material is the key the keystore already unlocks with: nothing would be \
                 retired, and every copy of the old material would still open it. Name new material — an \
                 unlock file that does not exist yet is created holding a new key"
            ),
            KeystoreError::Rng => write!(f, "the key-material generator was unavailable"),
        }
    }
}

impl std::error::Error for KeystoreError {}

/// Refuse unlock material, `file` opened from `path`, that anyone but its
/// owner can read or change: by its mode on Unix, any group or other bit;
/// on Windows by its access control list (remediation plan M17), which may
/// let in the owner, the account this process runs as, SYSTEM and
/// Administrators, and give anyone else no more than to read its attributes
/// and its list. Whoever can write it chooses the key the roots are next
/// enrolled under. Asked of the open file, so a symbolic link is judged by
/// the file it reaches. Where the platform can say neither, the file passes
/// and [`UNLOCK_FILE_ACCESS_CHECKED`] is false.
fn check_owner_only(path: &Path, file: &std::fs::File) -> Result<(), KeystoreError> {
    let inspect = |e: std::io::Error| KeystoreError::Io {
        what: "inspect unlock material",
        detail: format!("{}: {e}", path.display()),
    };
    let too_open = |who: String| {
        counted!("keystore.refused unlock material readable by others");
        Err(KeystoreError::UnlockFileTooOpen {
            path: path.display().to_string(),
            who,
        })
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().map_err(inspect)?.permissions().mode();
        if mode & 0o077 != 0 {
            return too_open(format!("its group or other users, by its mode {:o}", mode & 0o777));
        }
    }
    #[cfg(windows)]
    {
        let others = windows::others_with_access(file).map_err(inspect)?;
        if !others.is_empty() {
            return too_open(others.join(", "));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file.metadata().map_err(inspect)?, too_open);
    }
    Ok(())
}

/// Refuse unlock material on the data directory's filesystem, as
/// [`same_filesystem`] compares them — by the platform's identity of the
/// filesystem, never by path string, so a symlink, a UNC path or a mapped
/// drive does not defeat it. A data directory not made yet — a ceremony run
/// before the server's first boot — is judged by the nearest directory above
/// it that is there, the filesystem it will be made on, as a log directory
/// not made yet is.
pub fn check_not_colocated(unlock: &Path, data_dir: &Path) -> Result<(), KeystoreError> {
    refuse_beside_data(unlock, same_filesystem(unlock, &made_or_above(data_dir)))
}

/// `dir`, when it is there; else the nearest directory above it that is —
/// the working directory for a relative path with none — which is where it
/// will be made. `dir` itself when nothing above it is there either, so the
/// comparison says what is missing.
fn made_or_above(dir: &Path) -> PathBuf {
    dir.ancestors()
        .map(|a| if a.as_os_str().is_empty() { Path::new(".") } else { a })
        .find(|a| a.exists())
        .unwrap_or(dir)
        .to_path_buf()
}

/// [`same_filesystem`] for unlock material already open: the filesystem the
/// open file is on, and `other`'s — so the volume compared is the file's
/// that is read, whatever `path` names by the time it is asked.
fn file_on_filesystem_of(path: &Path, file: &std::fs::File, other: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        Ok(file.metadata()?.dev() == std::fs::metadata(other)?.dev())
    }
    #[cfg(windows)]
    {
        let _ = path;
        Ok(windows::volume_serial_of(file)? == windows::volume_serial(other)?)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        same_filesystem(path, other)
    }
}

/// The refusal [`check_not_colocated`] makes, of a comparison made.
fn refuse_beside_data(unlock: &Path, same: std::io::Result<bool>) -> Result<(), KeystoreError> {
    let same = same.map_err(|e| KeystoreError::Io {
        what: "compare filesystems",
        detail: e.to_string(),
    })?;
    if same {
        sometimes!("keystore.refused unlock material beside the data", true);
        Err(KeystoreError::UnlockFileBesideData {
            path: unlock.display().to_string(),
        })
    } else {
        Ok(())
    }
}

/// Whether `a` and `b`, each a file or directory that exists, are on one
/// filesystem: by device id on Unix; on Windows by the serial number the
/// volume itself reports through a handle (remediation plan M17), so a drive
/// letter, a UNC path or a mapped drive to the same volume — or a junction
/// into it — all compare equal, where the first component of a canonical
/// path told a UNC path to the data's own volume from the volume. Two
/// volumes that report one serial are taken for one, which refuses what
/// might have been allowed and never the reverse.
///
/// The plain comparison, for a caller asking about something other than
/// unlock material — the audit trail's beacons beside its chain — so that
/// [`check_not_colocated`]'s refusal is counted for unlock material alone.
pub fn same_filesystem(a: &Path, b: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(std::fs::metadata(a)?.dev() == std::fs::metadata(b)?.dev())
    }
    #[cfg(windows)]
    {
        Ok(windows::volume_serial(a)? == windows::volume_serial(b)?)
    }
    #[cfg(not(any(unix, windows)))]
    {
        // The first component of the canonical path: what a platform with
        // neither gives.
        let volume = |p: &Path| -> std::io::Result<String> {
            let c = std::fs::canonicalize(p)?;
            Ok(c.components()
                .next()
                .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default())
        };
        Ok(volume(a)? == volume(b)?)
    }
}

// ─── The keystore ───────────────────────────────────────────────────────────

/// The keystore file, opened: its root generations, and the unlock key that
/// opened it (kept so a root rotation can rewrite the file).
pub struct Keystore {
    path: PathBuf,
    unlock_kind: u8,
    kdf: Vec<u8>,
    roots: Vec<(u32, Zeroizing<[u8; 32]>)>,
    unlock: UnlockKey,
}

/// How a written keystore takes its path.
#[derive(Clone, Copy)]
enum Publish {
    /// A new keystore: only while the path is still free.
    New,
    /// This keystore, rewritten: the file is replaced whole.
    Replace,
}

/// What a keystore is opened for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Opening {
    /// The live keystore, to serve under or to act on.
    Live,
    /// The live keystore, for `keystore change-unlock` alone: an empty
    /// passphrase is let through, so the keystore can be moved off it.
    ToChangeUnlock,
    /// A backup being verified: nothing about the file is changed.
    Backup,
}

impl Keystore {
    /// Create a keystore at `path` for `source`, with one fresh root.
    ///
    /// Refuses to overwrite an existing keystore — it is the only way back into
    /// every realm sealed under it — including one another process creates at
    /// `path` while this one makes its own. For the file source, a missing
    /// unlock file is CREATED (owner-only, and refused beside `data_dir`); an
    /// existing one is used. For the variable and passphrase sources the
    /// material must already exist. For the split source, fresh unlock
    /// material is generated and returned as shares. The [`Recovery`] must be
    /// recorded by the caller.
    pub fn create(
        path: &Path,
        source: &UnlockSource,
        data_dir: Option<&Path>,
        rng: &dyn KeyRng,
        opts: CreateOptions,
    ) -> Result<(Keystore, Recovery), KeystoreError> {
        if path.exists() {
            return Err(KeystoreError::AlreadyExists);
        }
        let (unlock, kdf, recovery) = enrol(source, data_dir, rng, opts)?;
        let ks = Keystore::fresh(path, source.kind(), kdf, unlock, rng)?;
        Ok((ks, recovery))
    }

    /// The split-custody ceremony: create a keystore at `path` whose unlock key
    /// is dealt into `opts.split = (k, n)` shares, any `k` of which open it,
    /// and write each share to a file of its own in `share_dir` — `share-1` to
    /// `share-n`, each readable by its owner only ([`create_owner_only`]), in
    /// a directory the ceremony makes owner-only when it is missing. Returns
    /// the keystore and the share files, in order.
    ///
    /// The shares are never returned: the files are their one way out of the
    /// process, so none can reach a log. Every share is on disk before the
    /// keystore exists, because a keystore whose shares were not all written
    /// is one nothing opens. A refusal leaves neither: an existing keystore or
    /// an existing share file refuses before anything is dealt, a failed
    /// write removes the shares already written, and so does a keystore that
    /// appeared at `path` while they were written, which is refused as
    /// [`KeystoreError::AlreadyExists`] and left as it is.
    pub fn create_split(
        path: &Path,
        share_dir: &Path,
        rng: &dyn KeyRng,
        opts: CreateOptions,
    ) -> Result<(Keystore, Vec<PathBuf>), KeystoreError> {
        if path.exists() {
            return Err(KeystoreError::AlreadyExists);
        }
        let files: Vec<PathBuf> = (1..=opts.split.1)
            .map(|i| share_dir.join(format!("share-{i}")))
            .collect();
        if let Some(f) = files.iter().find(|f| f.exists()) {
            return Err(KeystoreError::Io {
                what: "write a share",
                detail: format!("{} already exists, and a share is never overwritten", f.display()),
            });
        }
        let source = UnlockSource::Split(Vec::new());
        let (unlock, kdf, recovery) = enrol(&source, None, rng, opts)?;
        let Recovery::Shares(shares) = recovery else {
            return Err(KeystoreError::BadUnlockMaterial);
        };
        write_shares(share_dir, &files, &shares)?;
        match Keystore::fresh(path, source.kind(), kdf, unlock, rng) {
            Ok(ks) => Ok((ks, files)),
            Err(e) => {
                forget_shares(&files);
                Err(e)
            }
        }
    }

    /// The split-custody ceremony for a keystore that exists (remediation
    /// plan M25): deal a NEW unlock key into `opts.split = (k, n)` shares,
    /// write each to a file of its own in `share_dir` as
    /// [`Keystore::create_split`] does, then rewrap the roots under it.
    /// Returns the share files, in order. From then on this file opens with
    /// any `k` of them and with nothing it opened with before. A copy of the
    /// keystore taken before the change still opens with the old material
    /// and holds the same roots, so retiring a departed custodian's share or
    /// a leaked unlock file from such copies takes a root rotation too
    /// ([`engram_crypto::KeyRing::rotate_root`]), which `keystore
    /// change-unlock` does.
    ///
    /// The shares are never returned, so none can reach a log, and every one
    /// is on disk before the keystore is rewritten. A refusal changes
    /// nothing: an existing share file refuses before anything is dealt, and
    /// a rewrite that fails removes the shares — unless the keystore was
    /// already published under them, when they are kept, since they are then
    /// the only way in.
    pub fn change_unlock_to_split(
        &mut self,
        share_dir: &Path,
        rng: &dyn KeyRng,
        opts: CreateOptions,
    ) -> Result<Vec<PathBuf>, KeystoreError> {
        let files: Vec<PathBuf> = (1..=opts.split.1)
            .map(|i| share_dir.join(format!("share-{i}")))
            .collect();
        if let Some(f) = files.iter().find(|f| f.exists()) {
            return Err(KeystoreError::Io {
                what: "write a share",
                detail: format!("{} already exists, and a share is never overwritten", f.display()),
            });
        }
        let source = UnlockSource::Split(Vec::new());
        let (unlock, kdf, recovery) = enrol(&source, None, rng, opts)?;
        let Recovery::Shares(shares) = recovery else {
            return Err(KeystoreError::BadUnlockMaterial);
        };
        write_shares(share_dir, &files, &shares)?;
        let before = (
            std::mem::replace(&mut self.unlock, unlock),
            std::mem::replace(&mut self.kdf, kdf),
            std::mem::replace(&mut self.unlock_kind, source.kind()),
        );
        if let Err(e) = self.write(rng, Publish::Replace) {
            let published = std::fs::read(&self.path)
                .ok()
                .is_some_and(|b| parse(&b).and_then(|p| open_entries(&p, &self.unlock)).is_ok());
            if !published {
                (self.unlock, self.kdf, self.unlock_kind) = before;
                forget_shares(&files);
            }
            return Err(e);
        }
        counted!("keystore.unlock changed");
        Ok(files)
    }

    /// This keystore as the custodian a server serves under while its root
    /// is rotated on a schedule (remediation plan M25): the keystore is kept
    /// open — its unlock key with it — so [`Custodian::rotate_root`] can
    /// write a new root generation and wrap under it at once, and
    /// [`Custodian::retire_roots_below`] can forget the old.
    pub fn into_rotating_custodian(self, rng: Arc<dyn KeyRng>) -> RotatingCustodian {
        let current = self.custodian(Arc::clone(&rng));
        RotatingCustodian {
            name: current.name().to_string(),
            current: std::sync::RwLock::new(current),
            keystore: std::sync::Mutex::new(self),
            rng,
        }
    }

    /// A new keystore at `path` with one fresh root, written.
    fn fresh(
        path: &Path,
        unlock_kind: u8,
        kdf: Vec<u8>,
        unlock: UnlockKey,
        rng: &dyn KeyRng,
    ) -> Result<Keystore, KeystoreError> {
        let mut root = Zeroizing::new([0u8; 32]);
        rng.fill(&mut root[..]).map_err(|_| KeystoreError::Rng)?;
        let ks = Keystore {
            path: path.to_path_buf(),
            unlock_kind,
            kdf,
            roots: vec![(1, root)],
            unlock,
        };
        ks.write(rng, Publish::New)?;
        counted!("keystore.created");
        Ok(ks)
    }

    /// Open the keystore at `path` with `source`. `data_dir`, when given, is
    /// where the encrypted data lives, so file-held material beside it is
    /// refused. An empty passphrase is refused
    /// ([`KeystoreError::EmptyPassphrase`]): a keystore made with one opens
    /// only through [`Keystore::open_to_change_unlock`].
    ///
    /// A keystore others can read — a build before this one wrote it with
    /// the default mode on Unix, or the list of its directory on Windows, and
    /// it is rewritten only when it changes — is made readable by its owner
    /// only here, and said; one this process cannot close is refused by name.
    pub fn open(
        path: &Path,
        source: &UnlockSource,
        data_dir: Option<&Path>,
    ) -> Result<Keystore, KeystoreError> {
        Self::opened(path, source, data_dir, KdfParams::FLOOR, Opening::Live)
    }

    /// [`Keystore::open`] for the one act that moves a keystore off weak
    /// unlock material, `keystore change-unlock`: it also opens a keystore
    /// whose passphrase is empty, which every other open refuses. A build
    /// before the refusal made such a keystore without a word, and its holder
    /// must not be shut out of every realm under it: this open, then
    /// [`Keystore::change_unlock`] or [`Keystore::change_unlock_to_split`],
    /// moves it to real unlock material, and nothing else opens it.
    pub fn open_to_change_unlock(
        path: &Path,
        source: &UnlockSource,
        data_dir: Option<&Path>,
    ) -> Result<Keystore, KeystoreError> {
        Self::opened(path, source, data_dir, KdfParams::FLOOR, Opening::ToChangeUnlock)
    }

    /// [`Keystore::open`] with a caller's argon2id floor — tests use cheap
    /// parameters; nothing else should call this.
    #[doc(hidden)]
    pub fn open_with_floor(
        path: &Path,
        source: &UnlockSource,
        data_dir: Option<&Path>,
        floor: KdfParams,
    ) -> Result<Keystore, KeystoreError> {
        Self::opened(path, source, data_dir, floor, Opening::Live)
    }

    fn opened(
        path: &Path,
        source: &UnlockSource,
        data_dir: Option<&Path>,
        floor: KdfParams,
        opening: Opening,
    ) -> Result<Keystore, KeystoreError> {
        let bytes = std::fs::read(path).map_err(|e| KeystoreError::Io {
            what: "read the keystore",
            detail: format!("{}: {e}", path.display()),
        })?;
        Self::opened_from(&bytes, path, source, data_dir, floor, opening)
    }

    /// Open the copy of a keystore `bytes` holds, to verify it as a backup: no
    /// file is read or changed.
    pub fn open_copy(bytes: &[u8], source: &UnlockSource) -> Result<Keystore, KeystoreError> {
        Self::opened_from(bytes, Path::new(""), source, None, KdfParams::FLOOR, Opening::Backup)
    }

    fn opened_from(
        bytes: &[u8],
        path: &Path,
        source: &UnlockSource,
        data_dir: Option<&Path>,
        floor: KdfParams,
        opening: Opening,
    ) -> Result<Keystore, KeystoreError> {
        let parsed = parse(bytes)?;
        // A backup is verified as it is: nothing about it is changed.
        if opening != Opening::Backup {
            close_to_owner(path, "the keystore").map_err(|detail| KeystoreError::Io {
                what: "make the keystore readable by its owner only",
                detail,
            })?;
        }
        if parsed.unlock_kind != source.kind() {
            return Err(KeystoreError::WrongSource {
                recorded: parsed.unlock_kind,
            });
        }
        let unlock = unlock_key(source, data_dir, parsed.kdf, floor, opening == Opening::ToChangeUnlock)?;
        let roots = open_entries(&parsed, &unlock)?;
        counted!("keystore.opened");
        Ok(Keystore {
            path: path.to_path_buf(),
            unlock_kind: parsed.unlock_kind,
            kdf: parsed.kdf.to_vec(),
            roots,
            unlock,
        })
    }

    fn write(&self, rng: &dyn KeyRng, publish: Publish) -> Result<(), KeystoreError> {
        let count = u16::try_from(self.roots.len()).map_err(|_| KeystoreError::NotAKeystore)?;
        let kdf_len = u16::try_from(self.kdf.len()).map_err(|_| KeystoreError::NotAKeystore)?;
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.push(self.unlock_kind);
        out.extend_from_slice(&kdf_len.to_be_bytes());
        out.extend_from_slice(&self.kdf);
        out.extend_from_slice(&count.to_be_bytes());
        let prefix = out.clone();
        let aead = self.unlock.aead();
        for (epoch, root) in &self.roots {
            let mut nonce = [0u8; 12];
            rng.fill(&mut nonce).map_err(|_| KeystoreError::Rng)?;
            let mut buf = Zeroizing::new(root.to_vec());
            let tag = aead
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(entry_aad(&prefix, *epoch)),
                    &mut buf[..],
                )
                .expect("sealing cannot fail for in-memory buffers");
            out.extend_from_slice(&epoch.to_be_bytes());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&buf);
            out.extend_from_slice(tag.as_ref());
        }
        // Atomic and durable: a keystore is never half-written, because a
        // half-written one is every realm lost.
        let tmp = match publish {
            Publish::Replace => self.path.with_extension("kstmp"),
            // Named at random, so two ceremonies making the same keystore
            // never write one temporary between them.
            Publish::New => {
                let mut tag = [0u8; 8];
                rng.fill(&mut tag).map_err(|_| KeystoreError::Rng)?;
                self.path.with_extension(format!("kstmp-{}", hex(&tag)))
            }
        };
        let io = |what| move |e: std::io::Error| KeystoreError::Io {
            what,
            detail: e.to_string(),
        };
        // Readable by its owner only (the library review's #19; on Windows,
        // remediation plan M17): its roots are one unlock away from every
        // realm. Created new, so it is owner-only from its first instant,
        // after removing a temporary a crash left; the rename and the link
        // that publish it keep what it was created with.
        if matches!(publish, Publish::Replace) {
            let _ = std::fs::remove_file(&tmp);
        }
        let written = (|| {
            use std::io::Write;
            let mut f = create_owner_only(&tmp).map_err(io("create the keystore"))?;
            f.write_all(&out).map_err(io("write the keystore"))?;
            f.sync_all().map_err(io("sync the keystore"))
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written?;
        crash_point("keystore.between_write_and_publish");
        let published = match publish {
            Publish::Replace => {
                // On Windows the directory sync below does nothing, so the
                // rename is written through instead: on disk before it
                // returns.
                #[cfg(windows)]
                let renamed = windows::rename_written_through(&tmp, &self.path, true, windows::Held::TheChange);
                #[cfg(not(windows))]
                let renamed = std::fs::rename(&tmp, &self.path);
                renamed.map_err(io("publish the keystore"))
            }
            // A link, unlike a rename, refuses a name that is taken. The
            // caller looked before it dealt and wrote the unlock material,
            // and a keystore made at this path since — by a second ceremony,
            // or a first boot — may already be the only way into data sealed
            // under it: it is never replaced. On Windows a rename refuses a
            // taken name unless told to replace it, and is written through.
            Publish::New => {
                #[cfg(windows)]
                let linked = windows::rename_written_through(&tmp, &self.path, false, windows::Held::TheChange);
                #[cfg(not(windows))]
                let linked = std::fs::hard_link(&tmp, &self.path);
                let _ = std::fs::remove_file(&tmp);
                match linked {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        Err(KeystoreError::AlreadyExists)
                    }
                    Err(e) => Err(io("publish the keystore")(e)),
                }
            }
        };
        published?;
        // The rename (or link) is durable only once the directory is synced:
        // before that a power loss can put the previous keystore back — a new
        // root generation lost after rotate_root returned it, and every key
        // wrapped under it with it (remediation plan M18).
        crash_point("keystore.between_publish_and_directory_sync");
        engram_log::sync_parent_dir(&self.path).map_err(io("sync the keystore's directory"))
    }

    /// The custodian over this keystore's roots: the newest wraps, every one
    /// can unwrap.
    pub fn custodian(&self, rng: Arc<dyn KeyRng>) -> LocalCustodian {
        LocalCustodian::new(
            self.roots.iter().map(|(e, r)| (*e, **r)).collect(),
            rng,
        )
    }

    /// The root generations held, ascending.
    pub fn root_epochs(&self) -> Vec<u32> {
        self.roots.iter().map(|(e, _)| *e).collect()
    }

    /// The file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Add a new root generation and persist. Older roots are kept, so rows
    /// wrapped under them unwrap until [`engram_crypto::KeyRing::rewrap`] has
    /// moved them; then drop them with [`Keystore::retire_roots_below`].
    pub fn rotate_root(&mut self, rng: &dyn KeyRng) -> Result<u32, KeystoreError> {
        let next = self.roots.iter().map(|(e, _)| *e).max().unwrap_or(0) + 1;
        let mut root = Zeroizing::new([0u8; 32]);
        rng.fill(&mut root[..]).map_err(|_| KeystoreError::Rng)?;
        self.roots.push((next, root));
        // A root the file may not hold wraps nothing: it is forgotten here,
        // and the caller wraps under the old one still.
        if let Err(e) = self.write(rng, Publish::Replace) {
            self.roots.pop();
            return Err(e);
        }
        counted!("keystore.root rotated");
        Ok(next)
    }

    /// Drop root generations below `epoch`, once no row is wrapped under them.
    /// Never drops the newest.
    pub fn retire_roots_below(&mut self, epoch: u32, rng: &dyn KeyRng) -> Result<(), KeystoreError> {
        let newest = self.roots.iter().map(|(e, _)| *e).max().unwrap_or(0);
        self.roots.retain(|(e, _)| *e >= epoch.min(newest));
        self.write(rng, Publish::Replace)
    }

    /// Rewrap the roots under new unlock material — a new passphrase, new
    /// shares, a new unlock file — without touching any tenant key. Returns
    /// what the new source needs recorded.
    ///
    /// Material that is the key this keystore already unlocks with — its own
    /// unlock file under any name, a copy of it, a variable holding the same
    /// key, the same passphrase kept in another file or variable — is refused
    /// as [`KeystoreError::UnlockUnchanged`] before anything is written: the
    /// change would retire nothing.
    ///
    /// Only this file is rewrapped. A copy of the keystore taken before the
    /// change still opens with the old material and holds the same roots, so
    /// retiring the old material from such copies takes a root rotation too
    /// ([`engram_crypto::KeyRing::rotate_root`]), which `keystore
    /// change-unlock` does.
    pub fn change_unlock(
        &mut self,
        source: &UnlockSource,
        data_dir: Option<&Path>,
        rng: &dyn KeyRng,
        opts: CreateOptions,
    ) -> Result<Recovery, KeystoreError> {
        // A passphrase gets a new salt at its enrolment, and so a new key,
        // whatever it is: the same passphrase kept in another file or
        // variable would pass the comparison below, and the old one go on
        // opening the keystore (remediation plan L-1268). So a new passphrase
        // is stretched under the salt and costs the keystore opens with now
        // as well — one more argon2id run, in this offline ceremony alone —
        // and refused when that is the key.
        if let (UnlockSource::Passphrase(r), Some((salt, params))) = (source, self.passphrase_kdf(source)) {
            if stretch(&passphrase(r, data_dir, false)?, salt, params)?.same_as(&self.unlock) {
                return Err(KeystoreError::UnlockUnchanged);
            }
        }
        let (unlock, kdf, recovery) = enrol(source, data_dir, rng, opts)?;
        if unlock.same_as(&self.unlock) {
            return Err(KeystoreError::UnlockUnchanged);
        }
        self.unlock = unlock;
        self.kdf = kdf;
        self.unlock_kind = source.kind();
        self.write(rng, Publish::Replace)?;
        counted!("keystore.unlock changed");
        Ok(recovery)
    }

    /// The salt and costs this keystore's passphrase is stretched under,
    /// when it opens with a passphrase and `source` names one too: what a new
    /// passphrase is stretched under to be compared with the key
    /// ([`Keystore::change_unlock`]). `None` for any other pair.
    fn passphrase_kdf(&self, source: &UnlockSource) -> Option<(&[u8], KdfParams)> {
        if self.unlock_kind != source.kind() || self.kdf.len() != 28 {
            return None;
        }
        let word = |i: usize| self.kdf.get(i..i + 4).and_then(|b| b.try_into().ok()).map(u32::from_be_bytes);
        Some((
            &self.kdf[..16],
            KdfParams {
                m_kib: word(16)?,
                t: word(20)?,
                p: word(24)?,
            },
        ))
    }

    /// Prove a BACKED-UP keystore and its key table recover every key the
    /// LIVE table holds, without starting a server (remediation plan M21):
    /// open the backup with `source`, then, for every live key of
    /// `live_table`, find its row in `backup_table` and unwrap it — through
    /// the backup's keystore, or through the custodian among `others` that
    /// wrapped it (OpenBao, a tenant's own key) — to the key the live row
    /// unwraps to under `live`.
    ///
    /// A backup checked only against itself proves nothing about a realm
    /// made or a generation rotated after it was taken, and that is the copy
    /// a restore would bring back. The live keystore is refused as its own
    /// backup: it is lost with the disk it is on. So is the live key table:
    /// `backup_table` must be a table opened from the backup's own copy, and
    /// one that is `live_table` itself, or another opening of the live
    /// table's file ([`KeyTable::file`]), is refused. The first key the
    /// backup does not recover is the error, naming it.
    pub fn verify_backup(
        backup: &Path,
        source: &UnlockSource,
        backup_table: &dyn KeyTable,
        live: &Keystore,
        live_table: &dyn KeyTable,
        others: &[Arc<dyn Custodian>],
        rng: Arc<dyn KeyRng>,
    ) -> Result<BackupProof, String> {
        if same_file(backup, live.path()).unwrap_or(false) {
            return Err(format!(
                "{} is the live keystore, not a backup of it: verify the copy kept apart from it — \
                 a backup that is the live file is lost with it",
                backup.display()
            ));
        }
        // Every live row would be found in the live table and unwrap to
        // itself: a proof of nothing a lost disk would not take with it.
        let same_table = std::ptr::addr_eq(backup_table, live_table)
            || matches!(
                (backup_table.file(), live_table.file()),
                (Some(a), Some(b)) if same_file(a, b).unwrap_or(false)
            );
        if same_table {
            return Err("the backup's key table is the live key table, not a backup of it: verify the table \
                        copied with the backup, kept apart from the live one — a backup that is the live file \
                        is lost with it"
                .to_string());
        }
        let ks = Keystore::opened(backup, source, None, KdfParams::FLOOR, Opening::Backup)
            .map_err(|e| format!("the backed-up keystore does not open with the unlock material given: {e}"))?;
        let with = |first: Arc<dyn Custodian>| {
            let mut all = vec![first];
            all.extend(others.iter().cloned());
            all
        };
        let proof = prove_backup(
            live_table,
            &with(Arc::new(live.custodian(Arc::clone(&rng)))),
            backup_table,
            &with(Arc::new(ks.custodian(rng))),
        )?;
        counted!("keystore.backup verified");
        Ok(proof)
    }
}

/// What proving a backup found (remediation plan M21): the live table's
/// keys, each found in the backup and recovered from it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupProof {
    /// Realms of the live table.
    pub realms: usize,
    /// Live keys of the live table, every one present in the backup and
    /// unwrapped from it to the live key's own material.
    pub live: usize,
    /// Of those, the keys a custodian other than the keystore wraps —
    /// OpenBao, or a tenant's own key — unwrapped through it.
    pub remote: usize,
    /// Keys the live table holds destroyed: tombstones, which a shred leaves.
    pub destroyed: usize,
    /// Which keys those `live` are.
    pub proven: Vec<engram_crypto::KeyId>,
}

/// Prove that `backup_table` recovers every key `live_table` holds
/// (remediation plan M21): each live key — its realm's own and its
/// namespaces' — must have a live row in the backup, which must unwrap,
/// through the custodian of `backup` its row names, to the same key the
/// live row unwraps to through `live`'s. A key whose destruction has begun is
/// not asked for: a restore re-applies it. Each custodian set is searched by
/// [`Custodian::name`]; a row naming one the set lacks is an error naming
/// it, never a row skipped.
pub fn prove_backup(
    live_table: &dyn KeyTable,
    live: &[Arc<dyn Custodian>],
    backup_table: &dyn KeyTable,
    backup: &[Arc<dyn Custodian>],
) -> Result<BackupProof, String> {
    let named = |set: &[Arc<dyn Custodian>], name: &str, id: engram_crypto::KeyId| {
        set.iter().find(|c| c.name() == name).cloned().ok_or_else(|| {
            format!(
                "{id} is wrapped by the custodian {name:?}, which this verification was not given: \
                 configure it ([[keys.tenant]], or [bao]) and verify again"
            )
        })
    };
    let live_err = |e: engram_crypto::KeyError| format!("the live key table: {e}");
    let backup_err = |e: engram_crypto::KeyError| format!("the backed-up key table: {e}");
    let mut proof = BackupProof::default();
    for realm in live_table.realms().map_err(live_err)? {
        proof.realms += 1;
        for id in live_table.keys(realm).map_err(live_err)? {
            let held = match live_table.get(id).map_err(live_err)? {
                Some(KeyRow::Live { wrapped, .. }) => wrapped,
                Some(KeyRow::Destroyed { .. }) => {
                    proof.destroyed += 1;
                    continue;
                }
                None => continue,
            };
            if live_table.doomed(id).map_err(live_err)? {
                continue;
            }
            let copied = match backup_table.get(id).map_err(backup_err)? {
                Some(KeyRow::Live { wrapped, .. }) => wrapped,
                Some(KeyRow::Destroyed { .. }) => {
                    return Err(format!(
                        "the backup holds the key for {id} destroyed, and the live table holds it live: \
                         it is not a backup of this table"
                    ));
                }
                None => {
                    return Err(format!(
                        "the backup has no key for {id}, which the live table holds: it was taken before \
                         that key was made, and a restore of it would leave everything sealed under the \
                         key unreadable. Back up the keystore and its key table again"
                    ));
                }
            };
            let through = named(backup, &copied.custodian, id)?;
            let recovered = through
                .unwrap(id, &copied)
                .map_err(|e| format!("the backup's key for {id} does not unwrap: {e}"))?;
            let key = named(live, &held.custodian, id)?
                .unwrap(id, &held)
                .map_err(|e| format!("the live key for {id} does not unwrap: {e}"))?;
            if !recovered.same_as(&key) {
                return Err(format!(
                    "the backup's key for {id} is not the live key: the backup is of another key table"
                ));
            }
            proof.live += 1;
            proof.proven.push(id);
            if through.is_remote() {
                proof.remote += 1;
            }
        }
    }
    Ok(proof)
}

/// Whether `a` and `b` name one file: by device and inode on Unix, and on
/// Windows by volume serial number and file index (remediation plan M17), so
/// a hard link or a symbolic one is caught either way; by canonical path
/// elsewhere, which resolves symbolic links but not hard ones.
pub fn same_file(a: &Path, b: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (a, b) = (std::fs::metadata(a)?, std::fs::metadata(b)?);
        Ok(a.dev() == b.dev() && a.ino() == b.ino())
    }
    #[cfg(windows)]
    {
        Ok(windows::file_identity(a)? == windows::file_identity(b)?)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let canonical = |p: &Path| -> std::io::Result<String> {
            Ok(std::fs::canonicalize(p)?.to_string_lossy().to_lowercase())
        };
        Ok(canonical(a)? == canonical(b)?)
    }
}

fn entry_aad(prefix: &[u8], epoch: u32) -> Vec<u8> {
    let mut a = Vec::with_capacity(prefix.len() + 4);
    a.extend_from_slice(prefix);
    a.extend_from_slice(&epoch.to_be_bytes());
    a
}

struct Parsed<'b> {
    unlock_kind: u8,
    kdf: &'b [u8],
    prefix: &'b [u8],
    entries: Vec<(u32, [u8; 12], &'b [u8])>,
}

fn parse(bytes: &[u8]) -> Result<Parsed<'_>, KeystoreError> {
    let bad = KeystoreError::NotAKeystore;
    if bytes.len() < 12 || &bytes[..8] != MAGIC || bytes[8] != VERSION {
        return Err(bad);
    }
    let unlock_kind = bytes[9];
    let kdf_len = u16::from_be_bytes([bytes[10], bytes[11]]) as usize;
    let kdf_end = 12 + kdf_len;
    let count_end = kdf_end + 2;
    let Some(count) = bytes.get(kdf_end..count_end) else {
        return Err(bad);
    };
    let count = u16::from_be_bytes([count[0], count[1]]) as usize;
    if count == 0 || bytes.len() != count_end + count * ENTRY_LEN {
        return Err(bad);
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let e = &bytes[count_end + i * ENTRY_LEN..count_end + (i + 1) * ENTRY_LEN];
        let epoch = u32::from_be_bytes(e[..4].try_into().map_err(|_| KeystoreError::NotAKeystore)?);
        let nonce: [u8; 12] = e[4..16].try_into().map_err(|_| KeystoreError::NotAKeystore)?;
        entries.push((epoch, nonce, &e[16..]));
    }
    Ok(Parsed {
        unlock_kind,
        kdf: &bytes[12..kdf_end],
        prefix: &bytes[..count_end],
        entries,
    })
}

/// Open every root entry of a parsed keystore under `unlock`. Any entry that
/// does not authenticate refuses the whole file.
/// A root generation and its key.
type Root = (u32, Zeroizing<[u8; 32]>);

fn open_entries(parsed: &Parsed<'_>, unlock: &UnlockKey) -> Result<Vec<Root>, KeystoreError> {
    let aead = unlock.aead();
    let mut roots = Vec::with_capacity(parsed.entries.len());
    for (epoch, nonce, sealed) in &parsed.entries {
        let mut buf = Zeroizing::new(sealed.to_vec());
        let plain = aead
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(entry_aad(parsed.prefix, *epoch)),
                &mut buf[..],
            )
            .map_err(|_| {
                sometimes!("keystore.unlock material did not open the keystore", true);
                KeystoreError::WrongUnlockKey
            })?;
        let root: [u8; 32] = plain.try_into().map_err(|_| KeystoreError::NotAKeystore)?;
        roots.push((*epoch, Zeroizing::new(root)));
    }
    Ok(roots)
}

/// Decode keystore BYTES under a given unlock key, returning the root epochs —
/// the decoder with no filesystem and no key derivation around it, for the
/// fuzzing lane and for tests. Refuses exactly what `open` refuses.
#[doc(hidden)]
pub fn decode_with_key(bytes: &[u8], unlock: &UnlockKey) -> Result<Vec<u32>, KeystoreError> {
    let parsed = parse(bytes)?;
    Ok(open_entries(&parsed, unlock)?
        .into_iter()
        .map(|(e, _)| e)
        .collect())
}

/// Produce the unlock key and the KDF block for a NEW enrolment of `source`.
fn enrol(
    source: &UnlockSource,
    data_dir: Option<&Path>,
    rng: &dyn KeyRng,
    opts: CreateOptions,
) -> Result<(UnlockKey, Vec<u8>, Recovery), KeystoreError> {
    match source {
        UnlockSource::File(path) => {
            if path.exists() {
                let unlock = unlock_key(source, data_dir, &[], KdfParams::FLOOR, false)?;
                Ok((unlock, Vec::new(), Recovery::Nothing))
            } else {
                if let (Some(parent), Some(d)) = (path.parent(), data_dir) {
                    if parent.exists() {
                        check_not_colocated(parent, d)?;
                    }
                }
                let unlock = UnlockKey::generate(rng)?;
                write_owner_only(path, unlock.expose_hex().as_bytes(), "write the unlock file")?;
                let shown = UnlockKey(unlock.0.clone());
                Ok((unlock, Vec::new(), Recovery::UnlockKey(shown)))
            }
        }
        UnlockSource::Env(_) => {
            let unlock = unlock_key(source, data_dir, &[], KdfParams::FLOOR, false)?;
            Ok((unlock, Vec::new(), Recovery::Nothing))
        }
        UnlockSource::Passphrase(r) => {
            let mut salt = [0u8; 16];
            rng.fill(&mut salt).map_err(|_| KeystoreError::Rng)?;
            let p = opts.kdf;
            let mut kdf = Vec::with_capacity(28);
            kdf.extend_from_slice(&salt);
            kdf.extend_from_slice(&p.m_kib.to_be_bytes());
            kdf.extend_from_slice(&p.t.to_be_bytes());
            kdf.extend_from_slice(&p.p.to_be_bytes());
            let pass = passphrase(r, data_dir, false)?;
            let unlock = stretch(&pass, &salt, p)?;
            Ok((unlock, kdf, Recovery::Nothing))
        }
        UnlockSource::Split(_) => {
            let (k, n) = opts.split;
            if k < 2 || n < k {
                return Err(KeystoreError::BadUnlockMaterial);
            }
            let unlock = UnlockKey::generate(rng)?;
            // The dealer's polynomial coefficients ARE key material — any k-1
            // of them plus k-1 shares give the secret — so they come from the
            // injected generator like every other key byte.
            let mut draw = DealerRng { rng, failed: false };
            let shares: Vec<Share> = blahaj::Sharks(k)
                .dealer_rng(&unlock.0[..], &mut draw)
                .take(n as usize)
                .map(|s| Share(Zeroizing::new(hex(&Zeroizing::new(Vec::<u8>::from(&s))))))
                .collect();
            if draw.failed {
                return Err(KeystoreError::Rng);
            }
            Ok((unlock, vec![k, n], Recovery::Shares(shares)))
        }
    }
}

/// The injected generator, through the trait the share dealer takes. A failed
/// draw fills zeros and is remembered, and the caller discards every share
/// dealt — `rand_core`'s infallible methods cannot refuse, so the refusal
/// happens one step later, before anything is shown or written.
struct DealerRng<'r> {
    rng: &'r dyn KeyRng,
    failed: bool,
}

impl rand_core::RngCore for DealerRng<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if self.rng.fill(dest).is_err() {
            dest.fill(0);
            self.failed = true;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for DealerRng<'_> {}

/// Derive the unlock key for OPENING, given the file's KDF block. An empty
/// passphrase is let through only with `empty_passphrase`
/// ([`Keystore::open_to_change_unlock`]).
fn unlock_key(
    source: &UnlockSource,
    data_dir: Option<&Path>,
    kdf: &[u8],
    floor: KdfParams,
    empty_passphrase: bool,
) -> Result<UnlockKey, KeystoreError> {
    match source {
        UnlockSource::File(path) => {
            let text = SecretRef::File(path.clone()).read(data_dir)?;
            UnlockKey::from_hex(&text).ok_or(KeystoreError::BadUnlockMaterial)
        }
        UnlockSource::Env(name) => {
            counted!("keystore.unlocked from an environment variable");
            let text = SecretRef::Env(name.clone()).read(data_dir)?;
            UnlockKey::from_hex(&text).ok_or(KeystoreError::BadUnlockMaterial)
        }
        UnlockSource::Passphrase(r) => {
            if kdf.len() != 28 {
                return Err(KeystoreError::NotAKeystore);
            }
            let salt = &kdf[..16];
            let word = |i: usize| u32::from_be_bytes(kdf[i..i + 4].try_into().expect("4 bytes"));
            let p = KdfParams {
                m_kib: word(16),
                t: word(20),
                p: word(24),
            };
            if p.m_kib < floor.m_kib || p.t < floor.t || p.p < floor.p {
                return Err(KeystoreError::WeakKdf);
            }
            let pass = passphrase(r, data_dir, empty_passphrase)?;
            stretch(&pass, salt, p)
        }
        UnlockSource::Split(refs) => {
            let [k, _n] = kdf else {
                return Err(KeystoreError::NotAKeystore);
            };
            if refs.len() < *k as usize {
                return Err(KeystoreError::NotEnoughShares {
                    got: refs.len(),
                    need: *k,
                });
            }
            let mut shares = Vec::with_capacity(refs.len());
            for r in refs {
                let text = r.read(data_dir)?;
                let bytes = unhex(&text).ok_or(KeystoreError::BadUnlockMaterial)?;
                shares.push(
                    blahaj::Share::try_from(bytes.as_slice())
                        .map_err(|_| KeystoreError::BadUnlockMaterial)?,
                );
            }
            let secret = Zeroizing::new(
                blahaj::Sharks(*k)
                    .recover(&shares)
                    .map_err(|_| KeystoreError::NotEnoughShares {
                        got: refs.len(),
                        need: *k,
                    })?,
            );
            let arr: [u8; 32] = secret
                .as_slice()
                .try_into()
                .map_err(|_| KeystoreError::BadUnlockMaterial)?;
            Ok(UnlockKey::new(arr))
        }
    }
}

/// A passphrase, read from `r` — refused when it is empty (the library
/// review's #19): a file or variable that reads as nothing is a mistake, and
/// stretched it is a key anyone can compute. With `empty_ok` — the open of
/// `keystore change-unlock`, which moves a keystore a build before the
/// refusal made with one off it — it is let through, and counted.
fn passphrase(r: &SecretRef, data_dir: Option<&Path>, empty_ok: bool) -> Result<Zeroizing<String>, KeystoreError> {
    let pass = r.read(data_dir)?;
    if pass.is_empty() {
        if empty_ok {
            counted!("keystore.opened with an empty passphrase to change it");
            return Ok(pass);
        }
        counted!("keystore.refused an empty passphrase");
        return Err(KeystoreError::EmptyPassphrase);
    }
    Ok(pass)
}

fn stretch(pass: &str, salt: &[u8], p: KdfParams) -> Result<UnlockKey, KeystoreError> {
    let params = argon2::Params::new(p.m_kib, p.t, p.p, Some(32))
        .map_err(|_| KeystoreError::BadUnlockMaterial)?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(pass.as_bytes(), salt, &mut out[..])
        .map_err(|_| KeystoreError::BadUnlockMaterial)?;
    Ok(UnlockKey(out))
}

/// Write unlock material — the file source's key, or one share — readable by
/// its owner only ([`create_owner_only`]), to a file that did not exist.
///
/// A file this call created and could not fill — a full disk — is removed: a
/// partial share opens nothing, and left in place it would refuse every later
/// ceremony into its directory, since a share is never overwritten. A file
/// that already existed is not this call's, and is left alone.
fn write_owner_only(path: &Path, bytes: &[u8], what: &'static str) -> Result<(), KeystoreError> {
    use std::io::Write;
    let io = |e: std::io::Error| KeystoreError::Io {
        what,
        detail: format!("{}: {e}", path.display()),
    };
    let mut f = create_owner_only(path).map_err(io)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    if let Err(e) = written {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(io(e));
    }
    // A new file's name is durable only once its directory is synced: a
    // share or an unlock file a power loss took back, after the ceremony said
    // it was written, is a keystore nothing opens.
    engram_log::sync_parent_dir(path).map_err(io)
}

/// Write each of `shares` to its own file of `files`, in `share_dir`: the one
/// way a share leaves the process. A failed write removes the shares already
/// written — a partial set opens nothing, and left in place it would refuse
/// the next ceremony into the directory.
fn write_shares(share_dir: &Path, files: &[PathBuf], shares: &[Share]) -> Result<(), KeystoreError> {
    create_dir_owner_only(share_dir).map_err(|e| KeystoreError::Io {
        what: "create the share directory",
        detail: format!("{}: {e}", share_dir.display()),
    })?;
    for (i, (f, share)) in files.iter().zip(shares).enumerate() {
        if let Err(e) = write_owner_only(f, share.expose_hex().as_bytes(), "write a share") {
            forget_shares(&files[..i]);
            return Err(e);
        }
    }
    Ok(())
}

fn forget_shares(files: &[PathBuf]) {
    for f in files {
        let _ = std::fs::remove_file(f);
    }
}

/// Whether this build checks who can read a file holding unlock material —
/// the owner-only check [`UnlockSource::File`], a passphrase file and a share
/// file pass through. On Unix it reads the file's mode, and on Windows its
/// access control list (remediation plan M17). A build for any other platform
/// does not: there the server reports the file source as a weakened default,
/// and the production profile refuses it (M22).
pub const UNLOCK_FILE_ACCESS_CHECKED: bool = cfg!(any(unix, windows));

/// Whether the files [`create_owner_only`] and [`create_dir_owner_only`] make
/// are readable by their owner only — by mode on Unix, by access control list
/// on Windows. On any other platform a file takes what its directory gives,
/// and the server says so of each secret file it writes there.
pub const OWNER_ONLY_FILES: bool = cfg!(any(unix, windows));

/// Create `path`, which must not exist yet, to write, readable by its owner
/// only from its first instant: mode 0600 on Unix; on Windows owned by the
/// account this process runs as, with a PROTECTED access control list — it
/// takes nothing from the directory — granting that account, SYSTEM and
/// Administrators and no one else (remediation plan M17). The keystore, the
/// key table and its ledger, unlock material and every share are created
/// through here, and so is the server's bootstrap token. A rename or a hard
/// link of the file keeps what it was created with.
pub fn create_owner_only(path: &Path) -> std::io::Result<std::fs::File> {
    owner_only_file(path, false)
}

/// Make the directory `path` its owner's alone, whichever build made it. One
/// that is missing is created, with its missing parents, as
/// [`create_dir_owner_only`] creates them. One already there that others may
/// open — as a build before owner-only directories made the keys directory
/// beside a data directory — is closed to its owner, as a keystore left open
/// is when it is opened: mode 0700 on Unix, and on Windows the protected list
/// a new one is given. Counted and said; one this process cannot close is
/// refused by name, and so on Windows is one owned by anyone but the
/// process's account, SYSTEM and Administrators, whatever its list says. The
/// files already in it keep their own mode or list, and are closed or
/// refused by it when they are opened: unlock material others can read is
/// still refused.
///
/// For a directory that is its caller's own — the keys directory a server
/// generates beside its data — never one an operator chose, which
/// [`create_dir_owner_only`] leaves as it is.
pub fn create_or_close_dir_owner_only(path: &Path, what: &str) -> Result<(), String> {
    create_dir_owner_only(path).map_err(|e| format!("{}: {e}", path.display()))?;
    close_to_owner(path, what)
}

/// Make `path` — a file of keys this crate creates owner-only, the keystore,
/// the key table, its ledger or its lock, or the keys directory
/// [`create_or_close_dir_owner_only`] keeps — readable by its owner only if a
/// build before that wrote it readable by others (the library review's #19).
/// Such a file keeps its mode until it is rewritten, and the keystore is
/// rewritten only by a root rotation or a change of unlock: until then
/// another local user could read its wrapped roots and its argon2id salt, and
/// guess a passphrase offline. A lock is never rewritten, and whoever may
/// open it may hold it. Counted and said; a file this process cannot close is
/// an error, which its caller refuses by name. Nothing where it does not
/// exist.
///
/// On Unix by its mode: 0600, or 0700 for a directory. On Windows by its
/// access control list (remediation plan M17): one that lets anyone else in,
/// as the unlock-material check reads it, is replaced with the owner-only
/// list [`create_owner_only`] or [`create_dir_owner_only`] gives. One owned
/// by anyone but the process's account, SYSTEM and Administrators is an
/// error, whatever its list says: its owner may change that list, and the
/// owner-only list is the process's account's. A server that is not root is
/// refused the same file on Unix, where it may not chmod a file another
/// account owns, nor open one that account closed. And on Unix, as on
/// Windows, one owned by any account but the one this process runs as is an
/// error whatever its mode, for a server running as root too, which may
/// chmod it and leaves it another's: its owner can still read it, replace
/// what it holds, hold the lock or open it again (the M17 review's
/// follow-up). Elsewhere nothing is changed.
pub(crate) fn close_to_owner(path: &Path, what: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (mode, directory, owner) = match std::fs::metadata(path) {
            Ok(m) => (m.permissions().mode() & 0o777, m.is_dir(), m.uid()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("inspect {what} {}: {e}", path.display())),
        };
        // A directory keeps its owner's search bit, without which nothing in
        // it opens.
        let closed = if directory { 0o700 } else { 0o600 };
        let ours = process_uid().map_err(|e| {
            format!("{what} {}: which account this process runs as could not be learnt, so whose the file is cannot be judged: {e}", path.display())
        })?;
        if owner != ours {
            counted!("keystore.refused a file of keys another account owns");
            return Err(format!(
                "{what} {} is owned by another account (uid {owner}), not the one this server runs as (uid {ours}): \
                 its owner can read it, replace what it holds or open it to others again, whatever its mode. Give it \
                 to the account that uses it (chown), readable by that account alone (chmod {closed:o}), before it is \
                 used",
                path.display()
            ));
        }
        if mode & 0o077 != 0 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(closed)).map_err(|e| {
                format!(
                    "{what} {} is readable by others (mode {mode:o}), and could not be made readable by its \
                     owner only ({e}): give it to the account that uses it, readable by that account alone \
                     (chmod {closed:o}), before it is used",
                    path.display()
                )
            })?;
            counted!("keystore.closed a file of keys others could read");
            engram_observe::log_warn!(
                "[engram-keystore] {what} {} was readable by others (mode {mode:o}), as a build before this one \
                 left it: it is now readable by its owner only",
                path.display()
            );
        }
    }
    #[cfg(windows)]
    {
        let others = match windows::close_to_owner(path) {
            Ok(others) => others,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(format!(
                    "{what} {} could not be inspected, or made readable by this process's account alone ({e}): \
                     give it to the account that uses it, with an access control list for that account alone \
                     (icacls /setowner and /inheritance:r), before it is used",
                    path.display()
                ));
            }
        };
        if !others.is_empty() {
            counted!("keystore.closed a file of keys others could read");
            engram_observe::log_warn!(
                "[engram-keystore] {what} {} was open to others — {} — as a build before this one could leave it: \
                 it is now readable by its owner only",
                path.display(),
                others.join(", ")
            );
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, what);
    }
    Ok(())
}

/// The account this process runs as, by its user id: the owner of a pipe
/// this process has just made, which std gives without `unsafe` where it has
/// no `geteuid`. Learnt once.
#[cfg(unix)]
fn process_uid() -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    static UID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    if let Some(uid) = UID.get() {
        return Ok(*uid);
    }
    let (reader, _writer) = std::io::pipe()?;
    let uid = std::fs::File::from(std::os::fd::OwnedFd::from(reader)).metadata()?.uid();
    Ok(*UID.get_or_init(|| uid))
}

/// Open `path` to read and write, creating it as [`create_owner_only`] does
/// when it is missing; a file already there is opened as it is. The key
/// table's lock.
pub(crate) fn open_owner_only(path: &Path) -> std::io::Result<std::fs::File> {
    owner_only_file(path, true)
}

fn owner_only_file(path: &Path, open_existing: bool) -> std::io::Result<std::fs::File> {
    #[cfg(windows)]
    {
        windows::create(path, open_existing)
    }
    #[cfg(not(windows))]
    {
        let mut opts = std::fs::OpenOptions::new();
        if open_existing {
            opts.read(true).write(true).create(true).truncate(false);
        } else {
            opts.write(true).create_new(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path)
    }
}

/// Who besides its owner may read or change `path`, a file or a directory,
/// each described for an operator — empty when no one else may. On Unix by
/// its mode: any group or other bit. On Windows by its access control list,
/// as the unlock-material check reads it: the owner, the account this
/// process runs as, SYSTEM and Administrators may, and anyone else no more
/// than read its attributes and its list. Asked through a handle, so a
/// symbolic link is judged by what it reaches. Where the platform can say
/// neither, empty ([`OWNER_ONLY_FILES`] is false there).
pub fn others_with_access(path: &Path) -> std::io::Result<Vec<String>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            return Ok(vec![format!("its group or other users, by its mode {:o}", mode & 0o777)]);
        }
        Ok(Vec::new())
    }
    #[cfg(windows)]
    {
        windows::others_with_access_to(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(Vec::new())
    }
}

/// Who besides its owner may write to `path`, a file or a directory, each
/// described for an operator; empty when no one else may. On Unix by its mode:
/// the write bit of its group or of others, which also stands where an access
/// list lets somebody in; whose it is, is the caller's to ask. On Windows
/// whoever [`others_with_access`] names, so that a list that lets others read
/// is refused there too, and an owner who is neither this process's account
/// nor SYSTEM nor Administrators.
pub fn others_who_may_write(path: &Path) -> std::io::Result<Vec<String>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        Ok(if mode & 0o022 == 0 {
            Vec::new()
        } else {
            vec![format!("its group or other users, by its mode {:o}", mode & 0o777)]
        })
    }
    #[cfg(windows)]
    {
        windows::others_who_may_write_to(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        others_with_access(path)
    }
}

/// Which file is open, asked of its handle and not of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenedFile {
    /// The volume it is on.
    pub volume: u64,
    /// Its number there.
    pub index: u64,
    /// How many names (hard links) it has.
    pub names: u64,
}

/// Which file `file` is. An error where the platform can't say.
pub fn opened_file(file: &std::fs::File) -> std::io::Result<OpenedFile> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata()?;
        Ok(OpenedFile { volume: m.dev(), index: m.ino(), names: m.nlink() })
    }
    #[cfg(windows)]
    {
        let (volume, index, names) = windows::identity_of(file)?;
        Ok(OpenedFile { volume: u64::from(volume), index, names: u64::from(names) })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }
}

/// Create the directory `path` and whichever of its parents are missing, each
/// readable by its owner only: mode 0700 on Unix; on Windows the list
/// [`create_owner_only`] gives a file, passed on to what is made inside it. A
/// directory already there is left as it is. The share directory is made
/// through here; the keys directory a server generates beside its data is
/// made through [`create_or_close_dir_owner_only`], which closes one already
/// there as well.
pub fn create_dir_owner_only(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let missing: Vec<&Path> = path
            .ancestors()
            .take_while(|a| !a.as_os_str().is_empty() && !a.exists())
            .collect();
        for dir in missing.into_iter().rev() {
            match windows::create_dir(dir) {
                // Made meanwhile by another process: it is not this call's.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => {}
                made => made?,
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let mut dir = std::fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(path)
    }
}

/// The keystore's custodian while a server serves, with the keystore held
/// open so its root can be rotated on a schedule (remediation plan M25; see
/// [`Keystore::into_rotating_custodian`]). Wraps and unwraps exactly as
/// [`Keystore::custodian`]'s does, under the same name.
pub struct RotatingCustodian {
    name: String,
    current: std::sync::RwLock<LocalCustodian>,
    keystore: std::sync::Mutex<Keystore>,
    rng: Arc<dyn KeyRng>,
}

impl RotatingCustodian {
    /// The root generations the keystore holds, ascending.
    pub fn root_epochs(&self) -> Vec<u32> {
        self.keystore.lock().unwrap_or_else(|e| e.into_inner()).root_epochs()
    }

    /// [`Keystore::change_unlock`], on the keystore held open here. The
    /// roots stay what they were, so what this custodian wraps and unwraps
    /// does too; a root rotation after it ([`Custodian::rotate_root`])
    /// writes the new root under the new material.
    pub fn change_unlock(
        &self,
        source: &UnlockSource,
        data_dir: Option<&Path>,
        opts: CreateOptions,
    ) -> Result<Recovery, KeystoreError> {
        let mut ks = self.keystore.lock().unwrap_or_else(|e| e.into_inner());
        ks.change_unlock(source, data_dir, self.rng.as_ref(), opts)
    }

    /// [`Keystore::change_unlock_to_split`], on the keystore held open here,
    /// as [`RotatingCustodian::change_unlock`] is.
    pub fn change_unlock_to_split(&self, share_dir: &Path, opts: CreateOptions) -> Result<Vec<PathBuf>, KeystoreError> {
        let mut ks = self.keystore.lock().unwrap_or_else(|e| e.into_inner());
        ks.change_unlock_to_split(share_dir, self.rng.as_ref(), opts)
    }

    fn current(&self) -> std::sync::RwLockReadGuard<'_, LocalCustodian> {
        self.current.read().unwrap_or_else(|e| e.into_inner())
    }
}

fn unavailable(e: KeystoreError) -> engram_crypto::KeyError {
    engram_crypto::KeyError::Unavailable { detail: e.to_string() }
}

impl Custodian for RotatingCustodian {
    fn name(&self) -> &str {
        &self.name
    }

    fn root_epoch(&self) -> u32 {
        self.current().root_epoch()
    }

    fn wrap(&self, id: engram_crypto::KeyId, material: &engram_crypto::KeyMaterial) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
        self.current().wrap(id, material)
    }

    fn unwrap(&self, id: engram_crypto::KeyId, wrapped: &engram_crypto::WrappedKey) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
        self.current().unwrap(id, wrapped)
    }

    /// The new root is in the keystore file, durably, before anything is
    /// wrapped under it.
    fn rotate_root(&self) -> Result<Option<u32>, engram_crypto::KeyError> {
        let mut ks = self.keystore.lock().unwrap_or_else(|e| e.into_inner());
        let root = ks.rotate_root(self.rng.as_ref()).map_err(unavailable)?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = ks.custodian(Arc::clone(&self.rng));
        Ok(Some(root))
    }

    fn retire_roots_below(&self, epoch: u32) -> Result<(), engram_crypto::KeyError> {
        let mut ks = self.keystore.lock().unwrap_or_else(|e| e.into_inner());
        ks.retire_roots_below(epoch, self.rng.as_ref()).map_err(unavailable)?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = ks.custodian(Arc::clone(&self.rng));
        Ok(())
    }
}

/// Overwrite and drop a buffer of unlock material a caller no longer needs.
pub fn forget(mut s: String) {
    s.zeroize();
}

// ─── D3 registration ────────────────────────────────────────────────────────

/// The keystore, as a registered subsystem.
pub struct KeystoreSeam;

impl Subsystem for KeystoreSeam {
    const NAME: &'static str = "keystore";

    fn register() -> Registration {
        Registration::new()
            .crash_point("keystore.between_write_and_publish")
            .crash_point("keystore.between_publish_and_directory_sync")
            .crash_point("keytable.between_write_and_publish")
            .crash_point("keytable.between_publish_and_directory_sync")
            .crash_point("keytable.between_table_and_ledger")
            .sometimes("keystore.refused unlock material beside the data")
            .sometimes("keystore.unlock material did not open the keystore")
            .counter("keystore.created")
            .counter("keystore.opened")
            .counter("keystore.root rotated")
            .counter("keystore.unlock changed")
            .counter("keystore.backup verified")
            // Counters, not sometimes-events: the first is a file's mode bit
            // or access control list, the second an environment variable,
            // and a sweep that ran on every platform without `unsafe` could
            // reach neither.
            .counter("keystore.refused unlock material readable by others")
            .counter("keystore.unlocked from an environment variable")
            .counter("keystore.refused an empty passphrase")
            .counter("keystore.opened with an empty passphrase to change it")
            // A file's mode or access control list, and a Windows rename:
            // platform-bound, as above.
            .counter("keystore.closed a file of keys others could read")
            .counter("keystore.refused a file of keys another account owns")
            .counter("keystore.renamed written through")
            .counter("keystore.renamed over a file another process held open")
            // The key table's: a second opener, a restore caught, a tombstone
            // a restore had lost. Counters, because each needs a second
            // process, a restore or a shred over a FILE table, and the sweep
            // runs its key ring over the in-memory one.
            .counter("keytable.refused a second opener")
            .counter("keytable.found restored from an older copy")
            .counter("keytable.found a witness it had written removed")
            .counter("keytable.re-applied a tombstone the table had lost")
            .counter("keytable.re-applied a shred the table had lost")
            .counter("keytable.shreds recorded")
            .counter("keytable.keys moved to another identity")
            .counter("keytable.found an anchor it had written removed")
            .counter("keytable.found its anchor at a place it had never written")
            .counter("keytable.anchor writes whose answer was lost found made")
            // Reservations of several keys written as one change (L-1534):
            // the sweep's key ring is over the in-memory table.
            .counter("keytable.reservations written with another")
            .counter("keytable.bytes written")
            .counter("keytable.changes appended")
            .counter("keytable.appended changes synced")
            // A restore found lets go of what column statements recorded
            // made for a directory, leaving each generation live (L-1795).
            .counter("keytable.column generations made for a directory a restore left live")
            .counter("keytable.column generations made for a data directory not found as the table last wrote it left live")
            .counter("keytable.column generations made for a data directory moved elsewhere recorded for it there")
            .gate(
                Gate::new(
                    "unlock material beside the data it protects is refused",
                    Canary::new("d3-unlock-material-is-placed-by-its-path"),
                ),
            )
            .gate(
                Gate::new(
                    "a keystore is never half-written",
                    Canary::new("d3-a-keystore-is-written-in-place"),
                ),
            )
            .gate(
                Gate::new(
                    "fewer shares than the threshold reveal nothing and open nothing",
                    Canary::new("d3-a-keystore-opens-from-fewer-shares-than-its-threshold"),
                ),
            )
            .gate(
                Gate::new(
                    "a key table is one process's, and a restore of it reissues no stream and revives no shredded realm",
                    Canary::new("d3-a-key-tables-lock-is-not-taken"),
                )
                // One process's while it is held, and given back when its
                // holder lets go of it, whatever copy of the lock's descriptor
                // is still open (ledger L-2275).
                .and_canary(Canary::new("d3-a-key-tables-lock-is-given-back-by-its-files-close-alone"))
                .and_canary(Canary::new("d3-a-key-table-is-never-found-below-its-ledger"))
                // A shred is re-applied from its own record as well (NEW-8),
                // so the tombstones are proven alone by file_key_table.rs's
                // a_restored_table_never_brings_a_destroyed_key_back.
                .and_canary(Canary::new("d3-a-restored-table-keeps-a-destroyed-key"))
                .and_canary(Canary::new("d3-a-read-only-open-skips-the-ledger"))
                // A keys directory put back whole, ledger and table together,
                // is caught by the witness its data directory keeps.
                .and_canary(Canary::new("d3-a-witness-is-never-compared"))
                .and_canary(Canary::new("d3-a-witness-is-compared-after-the-opens-own-write"))
                .and_canary(Canary::new("d3-a-witness-is-written-at-the-boot-alone"))
                .and_canary(Canary::new("d3-a-witness-whose-mac-fails-is-taken"))
                // The owner's copy of the keys, put back without its ledger,
                // and a store restored beside a keys directory copied whole,
                // are caught as restores too (L-2613).
                .and_canary(Canary::new("d3-a-table-without-its-ledger-is-taken-as-the-latest"))
                .and_canary(Canary::new("d3-a-restored-directorys-mark-is-not-read")),
            )
            .gate(
                Gate::new(
                    "a root rotation rewrites the key table in one durable write",
                    Canary::new("d3-a-root-rotation-writes-a-row-at-a-time"),
                ),
            )
            .gate(
                // L-1853: a realm's keys moved to another custodian, as a
                // root rotation's are moved under the new root.
                Gate::new(
                    "a realm's keys moved to another custodian rewrite the key table in one durable write",
                    Canary::new("d3-a-realms-move-writes-a-row-at-a-time"),
                ),
            )
            .gate(
                Gate::new(
                    "a rename of the keystore or the key table is durable before the call that made it returns",
                    Canary::new("d3-a-key-tables-rename-is-not-synced"),
                )
                .and_canary(Canary::new("g11-a-windows-key-table-is-renamed-plainly")),
            )
            .gate(
                // L-1777: a reservation's fences and a key's row are
                // appended to the table and its ledger rather than renamed.
                Gate::new(
                    "a change appended to the key table is synced before the call that made it returns",
                    Canary::new("d3-an-appended-key-table-change-is-not-synced"),
                ),
            )
            .gate(Gate::new(
                "a key table or ledger of an earlier format opens as that format wrote it",
                Canary::new("d3-a-format-4-key-table-is-read-as-format-5"),
            ))
            .gate(
                // L-1956: a power loss that undoes a rename takes every
                // change appended to the renamed file with it.
                Gate::new(
                    "a change is appended to the key table or its ledger only once a directory sync has made the file's rename durable",
                    Canary::new("d3-a-key-tables-file-is-appended-to-before-its-rename-is-durable"),
                )
                .and_canary(Canary::new("d3-a-key-tables-ledger-is-appended-to-before-its-rename-is-durable"))
                .and_canary(Canary::new("d3-a-key-table-opened-is-appended-to-before-its-directory-is-synced"))
                .and_canary(Canary::new("d3-a-key-table-opened-is-appended-to-after-its-directory-sync-failed")),
            )
            .gate(
                // Gate G11 (remediation plan §2, M17, decision D5): every
                // check above holds on Windows as on Unix, proven there by
                // this crate's `an_unlock_file_on_windows_is_refused_when_other_users_can_read_it`,
                // `an_unlock_file_reached_through_a_symbolic_link_is_judged_by_the_file_it_reaches`,
                // `a_unc_path_to_the_data_volume_is_refused_as_colocated`,
                // `a_share_file_written_on_windows_is_owner_only`,
                // `the_keystore_and_its_key_table_are_created_owner_only_on_windows`,
                // `files_of_keys_an_earlier_build_left_readable_by_others_are_closed_when_opened_on_windows` and
                // `a_key_file_under_a_path_longer_than_max_path_is_checked_on_windows`,
                // in CI's Windows job; a platform with neither check reports
                // and refuses by UNLOCK_FILE_ACCESS_CHECKED and OWNER_ONLY_FILES.
                Gate::new(
                    "who may read unlock material, the files that hold keys, and which volume a path is on are checked on Windows as on Unix",
                    Canary::new("g11-the-windows-access-check-names-no-reader"),
                )
                .and_canary(Canary::new("g11-the-windows-access-check-counts-reading-alone"))
                .and_canary(Canary::new("g11-the-windows-access-check-reads-the-links-own-list"))
                .and_canary(Canary::new("g11-windows-volumes-are-told-apart-by-their-path"))
                .and_canary(Canary::new("g11-every-windows-volume-is-the-datas"))
                .and_canary(Canary::new("g11-a-windows-share-is-created-with-its-directorys-readers"))
                .and_canary(Canary::new("g11-a-windows-file-of-keys-is-left-open-at-its-open"))
                .and_canary(Canary::new("g11-a-windows-keys-directory-is-closed-with-what-it-holds"))
                .and_canary(Canary::new("g11-a-windows-path-is-given-as-it-is-written")),
            )
    }
}
