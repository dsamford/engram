//! The data-directory lock — one writer per store, enforced.
//!
//! # What it prevents
//!
//! Two processes opening the same `--data-dir` both open the same WAL, both
//! attach a sink at its end, and both append. Their records interleave, the
//! BLAKE3 hash chain no longer verifies, and recovery refuses the log — after
//! the fact, having already accepted and acknowledged writes from both. There
//! is no repair for that beyond a restore.
//!
//! This is not a hypothetical: a restart script that does not wait for the old
//! process, a container restarting while the previous one drains, a systemd
//! unit with the wrong `Restart=` — every one of them produces two live
//! writers, and nothing in the database noticed.
//!
//! # Two files: the record, and the lock the kernel keeps
//!
//! [`LOCK_FILE`] is the record: who holds the directory, for a human reading
//! a refusal. It exists while the directory is held and is removed when the
//! holder lets go.
//!
//! What HOLDS the directory is a file lock the kernel keeps — `flock` on Unix,
//! `LockFileEx` on Windows, both through std's `File::lock` family — taken on
//! [`HELD_FILE`] and kept for as long as the [`DirLock`] lives. The kernel lets
//! go of it when the holder's process ends, however it ends: killed, crashed,
//! out of memory, its machine rebooted. So whether a record left in the
//! directory is stale has an answer that does not depend on what it says: if
//! the kernel lock is free, nobody holds the directory, and the record is a
//! dead holder's. The lock is then taken over, and the record rewritten.
//!
//! It used to be the record alone, created with `create_new` (atomic: exactly
//! one creator wins), and a record left behind was judged by the pid it named:
//! on Linux a pid is alive iff `/proc/<pid>` exists. But that answers only for
//! the asking process's own PID namespace. A server in another container
//! sharing the volume, or on the host, has a pid the asker cannot see, so its
//! lock was taken over while it ran, and two writers shared one log (the
//! library session's v0.3 review, #23). And elsewhere there was no check at
//! all, so every unclean stop needed a human to delete the file. A pid proves
//! nothing either way — pids are reused — and a lock the kernel keeps proves
//! both.
//!
//! [`HELD_FILE`] holds nothing and is never removed. Removing a file another
//! process may already have open, and be about to lock, is how two processes
//! come to hold "the" lock on two different files; a file that stays put has
//! one lock.
//!
//! Neither file is ever read or written through a symbolic link. Whoever can
//! write the data directory without holding a key can plant `LOCK` as a link
//! to the unlock file, or `LOCK.held` as one to the key table: a takeover
//! that read the record through it printed the key in its notice, one that
//! wrote it truncated the file, and a kernel lock taken through it held the
//! key table's own lock. So each is looked at by its name, never followed: one
//! that is not a regular file is refused by name ([`LockError::NotAFile`]); a
//! dead holder's record is removed, never written over, and the new one
//! created new; and what a record says is repeated only in the form a holder
//! writes (`pid N`), never whatever else a planted file holds.
//!
//! Where the filesystem keeps no file locks (the kernel refuses to take one),
//! the record is all there is, and the old rule holds without the pid: a
//! record left behind refuses the start, with instructions. A filesystem whose
//! locks do not reach every machine that mounts it — NFS mounted `nolock` —
//! cannot prove a holder on another machine alive, and a data directory is not
//! shared that way.
//!
//! The failure direction is deliberate: a lock that cannot be proven stale
//! stops a server that could have started, and the operator reads a message
//! and deletes a file. The other direction silently corrupts a database.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The lock file's name inside the data directory: the holder's record.
pub const LOCK_FILE: &str = "LOCK";

/// The file whose kernel lock holds the data directory, beside
/// [`LOCK_FILE`]. Empty, and never removed (see the module documentation).
pub const HELD_FILE: &str = "LOCK.held";

/// Why a data directory could not be locked.
#[derive(Debug)]
pub enum LockError {
    /// Another process holds it (or left it behind). Carries what the file
    /// said, so the operator can check whether that process is still alive.
    Held {
        /// The lock file's path.
        path: PathBuf,
        /// Whatever the holder recorded — normally its pid.
        holder: String,
    },
    /// [`LOCK_FILE`] or [`HELD_FILE`] is not a regular file — a symbolic
    /// link, a directory, a device. A lock read or written through a link
    /// reads or writes the file the link reaches, which whoever planted it
    /// chose: refused, the path named, and nothing it reaches touched.
    NotAFile(PathBuf),
    /// The directory could not be created or the file could not be written.
    Io(std::io::Error),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::Held { path, holder } => write!(
                f,
                "the data directory is locked by another process ({holder}).\n\
                 Two servers writing one store interleave their log records and \
                 leave a hash chain that no recovery can verify.\n\
                 A process that has ended lets go of the lock by itself, and the next \
                 start takes it over. Only on a filesystem that keeps no file locks is \
                 one left behind refused: there, if that process is NOT running, remove \
                 {} and start again.",
                path.display()
            ),
            LockError::NotAFile(path) => write!(
                f,
                "the data directory's lock file {} is not a regular file (a symbolic link, a directory or a \
                 device): a lock read or written through it would reach a file someone else chose. Remove it \
                 and start again",
                path.display()
            ),
            LockError::Io(e) => write!(f, "could not lock the data directory: {e}"),
        }
    }
}

impl std::error::Error for LockError {}

impl From<std::io::Error> for LockError {
    fn from(e: std::io::Error) -> Self {
        LockError::Io(e)
    }
}

/// An acquired data-directory lock. Released when dropped.
///
/// Hold it for as long as the store is open — binding it to `_` drops it
/// immediately and locks nothing, which is the one mistake this type invites.
#[derive(Debug)]
pub struct DirLock {
    path: PathBuf,
    /// Cleared by [`DirLock::leak`], so a deliberate hand-off does not delete
    /// a lock the caller still wants held.
    release: bool,
    /// [`HELD_FILE`], open, its kernel lock taken: the directory is held for
    /// as long as this is. `None` on a filesystem that keeps no file locks,
    /// where the record alone holds it.
    held: Option<fs::File>,
    /// The record a holder that died left behind, when this lock took it
    /// over.
    replaced: Option<String>,
}

/// Whether [`HELD_FILE`]'s kernel lock was taken.
enum Kernel {
    /// Taken, by this handle.
    Taken(fs::File),
    /// Another holder — alive, whatever pid it recorded — has it.
    HeldElsewhere,
    /// This filesystem keeps no file locks.
    Unavailable,
}

/// The longest record a refusal or a takeover notice repeats.
const RECORD_MAX: usize = 80;

/// Whether `path` is a regular file (`true`) or absent (`false`). Anything
/// else — a symbolic link, a directory, a device — is refused by name. Asked
/// of the name itself, never followed: whoever can write the data directory
/// can plant a link here to a file of keys, and a lock read or written
/// through it reads or writes that file.
fn regular_or_absent(path: &Path) -> Result<bool, LockError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => Ok(true),
        Ok(_) => Err(LockError::NotAFile(path.to_path_buf())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(LockError::Io(e)),
    }
}

/// That `opened`, the file a lock was just taken on, is the regular file
/// `path` names now — not a link swapped in between the look before the
/// open and the open.
fn still_the_file(path: &Path, opened: &fs::File) -> Result<(), LockError> {
    if !regular_or_absent(path)? {
        return Err(LockError::NotAFile(path.to_path_buf()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (named, held) = (fs::symlink_metadata(path)?, opened.metadata()?);
        if (named.dev(), named.ino()) != (held.dev(), held.ino()) {
            return Err(LockError::NotAFile(path.to_path_buf()));
        }
    }
    #[cfg(not(unix))]
    let _ = opened;
    Ok(())
}

/// Take [`HELD_FILE`]'s kernel lock in `dir`, without waiting.
fn take_kernel_lock(dir: &Path) -> Result<Kernel, LockError> {
    let path = dir.join(HELD_FILE);
    // Never truncated and never removed: the file holds nothing, and every
    // holder must lock the same one. Never followed either: a link planted
    // here would put the lock on the file it reaches — the key table, whose
    // own kernel lock keeps one server on it. So a regular file is opened as
    // it is, and a missing one created new, which a link in its place makes
    // fail rather than follow.
    let open = |new: bool| fs::OpenOptions::new().read(true).write(true).create_new(new).open(&path);
    let f = if regular_or_absent(&path)? {
        open(false)?
    } else {
        match open(true) {
            Ok(f) => f,
            // Made meanwhile by another starter: opened as it is, once it
            // is seen to be a regular file.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && regular_or_absent(&path)? => open(false)?,
            Err(e) => return Err(LockError::Io(e)),
        }
    };
    match f.try_lock() {
        Ok(()) => {
            still_the_file(&path, &f)?;
            Ok(Kernel::Taken(f))
        }
        Err(fs::TryLockError::WouldBlock) => Ok(Kernel::HeldElsewhere),
        // Unsupported here (or refused by the filesystem): the record is all
        // there is, and a stale one cannot be proven so.
        Err(fs::TryLockError::Error(_)) => Ok(Kernel::Unavailable),
    }
}

/// Whether `line` is a record in the form a holder writes: `pid N`, perhaps
/// followed by a short note (`pid N (engram library)`), printable and short.
fn holder_form(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("pid ") else {
        return false;
    };
    let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    let (pid, note) = rest.split_at(digits);
    (1..=10).contains(&pid.len())
        && (note.is_empty() || note.starts_with(' '))
        && line.len() <= RECORD_MAX
        && line.chars().all(|c| c == ' ' || c.is_ascii_graphic())
}

/// What the record at `path` names, for a human reading a refusal or a
/// takeover notice: its first line when that is in the form a holder writes
/// ([`holder_form`]), read only from a regular file and only so far. Any
/// other record is described, never repeated — a planted one holds whatever
/// its planter wanted printed in the log.
fn recorded(path: &Path) -> String {
    use std::io::Read;
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => {}
        Ok(_) => return "a lock file that is not a regular file".into(),
        Err(_) => return "no holder recorded".into(),
    }
    let mut text = Vec::with_capacity(RECORD_MAX + 1);
    if fs::File::open(path)
        .and_then(|f| f.take(RECORD_MAX as u64 + 1).read_to_end(&mut text))
        .is_err()
    {
        return "a record that could not be read".into();
    }
    let text = String::from_utf8_lossy(&text);
    match text.lines().next().map(str::trim) {
        None | Some("") => "no holder recorded".into(),
        Some(first) if holder_form(first) => first.to_string(),
        Some(_) => "a record not in the form a holder writes".into(),
    }
}

/// Write `holder` as the record at `path`, created new: ATOMIC where the
/// record is the lock, and never through a link planted in its place, which
/// makes the create fail rather than follow it. A dead holder's record is
/// removed first ([`DirLock::acquire`]).
fn write_record(path: &Path, holder: &str) -> std::io::Result<()> {
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    // Best effort past the open — the record is what a human reads, and the
    // directory is held by the kernel lock (or, where there is none, by the
    // file existing), so a failure to write the pid must not leave a lock
    // nobody holds.
    let _ = writeln!(f, "{holder}");
    let _ = f.sync_all();
    Ok(())
}

impl DirLock {
    /// Take the lock on `dir`, creating the directory if needed.
    ///
    /// `holder` is recorded in the file and echoed back in the refusal — pass
    /// something that identifies this process to a human reading it, normally
    /// the pid.
    ///
    /// A lock a holder that died left behind is taken over (see
    /// [`DirLock::replaced`]): its kernel lock is free, which only a holder's
    /// end makes it. One held by a running process is refused, whatever its
    /// record says and wherever that process runs.
    pub fn acquire(dir: &Path, holder: &str) -> Result<DirLock, LockError> {
        Self::acquire_with(dir, holder, true)
    }

    /// [`DirLock::acquire`], with the kernel's lock used where the filesystem
    /// keeps one (`kernel_locks`), or the record alone, as on one that keeps
    /// none.
    fn acquire_with(dir: &Path, holder: &str, kernel_locks: bool) -> Result<DirLock, LockError> {
        fs::create_dir_all(dir)?;
        let path = dir.join(LOCK_FILE);
        let kernel = if kernel_locks { take_kernel_lock(dir)? } else { Kernel::Unavailable };
        match kernel {
            Kernel::HeldElsewhere => Err(LockError::Held {
                holder: recorded(&path),
                path,
            }),
            Kernel::Taken(held) => {
                // The directory is this process's alone now: every live holder
                // keeps this lock, so a record still here was left by one that
                // ended without letting go. Removed, not written over: a
                // removal takes the name, never what a link would reach, and
                // the new record is created new. One that is not a regular
                // file is refused, and the kernel lock goes with `held`.
                let replaced = if regular_or_absent(&path)? {
                    let was = recorded(&path);
                    fs::remove_file(&path)?;
                    Some(was)
                } else {
                    None
                };
                write_record(&path, holder)?;
                Ok(DirLock {
                    path,
                    release: true,
                    held: Some(held),
                    replaced,
                })
            }
            Kernel::Unavailable => match write_record(&path, holder) {
                Ok(()) => Ok(DirLock {
                    path,
                    release: true,
                    held: None,
                    replaced: None,
                }),
                // A record left behind cannot be proven stale here: refused,
                // with instructions — the conservative direction.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    regular_or_absent(&path)?;
                    Err(LockError::Held {
                        holder: recorded(&path),
                        path,
                    })
                }
                Err(e) => Err(LockError::Io(e)),
            },
        }
    }

    /// The lock file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The record a holder that died left behind, when this lock took it
    /// over: what it said its holder was. A caller says so, since a lock
    /// left behind means a process ended without letting go.
    pub fn replaced(&self) -> Option<&str> {
        self.replaced.as_deref()
    }

    /// Give up ownership WITHOUT releasing, for a caller that means to hold the
    /// lock past this value's lifetime: the record stays, and the kernel lock
    /// is held until this process ends.
    pub fn leak(mut self) -> PathBuf {
        self.release = false;
        if let Some(held) = self.held.take() {
            std::mem::forget(held);
        }
        self.path.clone()
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        if self.release {
            // Best effort. A failure here leaves a record behind, which the
            // next holder takes over once the kernel lock below is free (or,
            // where the filesystem keeps none, refuses with a message that
            // says how to clear it — the safe direction). Removed while the
            // kernel lock is still held, so no other holder's record is ever
            // removed by this one.
            let _ = fs::remove_file(&self.path);
            // Let go of the kernel lock itself before the file closes. A
            // lock on Unix is the open file's, shared by every handle to it,
            // and a child process forked while this one held the directory
            // holds a handle until it execs: the close alone left the lock
            // held that long, and the next acquire in this process was
            // refused as held elsewhere, with no holder recorded (ledger
            // L-2146: an import refused, then the next one beside a test
            // that spawned a process). An unlock lets go of it for every
            // handle at once.
            if let Some(held) = &self.held {
                let _ = held.unlock();
            }
        }
        // `held` closes after this.
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("engram-dirlock-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    /// The holder is THIS process, which is provably alive on every platform.
    ///
    /// It used to be a literal `pid 4242`, which made the test
    /// platform-dependent for the exact reason
    /// `a_lock_held_by_a_live_pid_is_refused_not_stolen` warns about: on Linux
    /// that pid is almost certainly dead, so the stale-takeover path correctly
    /// reclaimed the lock and the second acquire SUCCEEDED. It passed only on
    /// Windows, where takeover is unimplemented — passing for the wrong reason,
    /// which is the failure mode this file is otherwise careful about.
    #[test]
    fn a_second_acquire_is_REFUSED_and_names_the_holder() {
        let d = tmp("second");
        let me = format!("pid {}", std::process::id());
        let first = DirLock::acquire(&d, &me).expect("first acquire");
        match DirLock::acquire(&d, "pid 9999") {
            Err(LockError::Held { holder, path }) => {
                assert_eq!(
                    holder, me,
                    "the refusal must name the RECORDED holder, so an operator can \
                     check whether it is still alive"
                );
                assert_eq!(path, d.join(LOCK_FILE));
            }
            Ok(_) => panic!(
                "a second process acquired the same data directory — two writers on \
                 one WAL interleave their records and leave an unverifiable chain"
            ),
            Err(e) => panic!("expected Held, got {e:?}"),
        }
        drop(first);
        let _ = fs::remove_dir_all(&d);
    }

    /// A handle to the held file that outlives the lock, as a child process
    /// forked while the directory was held keeps one until it execs, does not
    /// keep the directory held: the next acquire takes it (ledger L-2146).
    #[test]
    fn a_handle_to_the_held_file_that_outlives_the_lock_does_not_hold_the_directory() {
        let d = tmp("outlived");
        let first = DirLock::acquire(&d, "pid 1").expect("first");
        let other = first
            .held
            .as_ref()
            .expect("this filesystem keeps file locks")
            .try_clone()
            .expect("a second handle to the held file");
        drop(first);
        let again = DirLock::acquire(&d, "pid 2");
        drop(other);
        match again {
            Ok(l) => drop(l),
            Err(e) => panic!("a handle that outlived the lock kept the directory held: {e}"),
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_lock_is_released_on_drop_so_a_restart_works() {
        let d = tmp("restart");
        {
            let _l = DirLock::acquire(&d, "pid 1").expect("first");
            assert!(
                d.join(LOCK_FILE).is_file(),
                "the lock file must exist while held"
            );
        }
        assert!(
            !d.join(LOCK_FILE).exists(),
            "a clean shutdown must remove the lock, or every restart needs manual \
             intervention and operators learn to delete it reflexively"
        );
        DirLock::acquire(&d, "pid 2").expect("a restart must be able to re-acquire");
        let _ = fs::remove_dir_all(&d);
    }

    /// A lock whose holder is ALIVE must refuse, on every platform.
    ///
    /// The holder used here is this test's own process, holding the lock — the
    /// one holder guaranteed to be running — so this passes for the right
    /// reason everywhere. It used to plant only a record naming this test's
    /// pid, and the pid was the proof; a record is no longer what holds the
    /// directory (the kernel lock is), and a planted one with no holder behind
    /// it is what a holder that died leaves (see
    /// `a_lock_left_by_a_holder_that_died_is_taken_over`).
    #[test]
    fn a_lock_held_by_a_live_pid_is_refused_not_stolen() {
        let d = tmp("live");
        let alive = DirLock::acquire(&d, &format!("pid {}", std::process::id())).expect("the live holder locks");
        assert!(
            matches!(DirLock::acquire(&d, "pid 1"), Err(LockError::Held { .. })),
            "a lock held by a RUNNING process must refuse; taking it would put two \
             writers on one store"
        );
        drop(alive);
        let _ = fs::remove_dir_all(&d);
    }

    /// A lock whose holder is PROVABLY gone is taken over — on every platform
    /// now: nobody holds its kernel lock. It used to be Linux only, by the
    /// recorded pid's absence from `/proc`, which is blind outside this
    /// process's PID namespace (see
    /// `a_lock_whose_live_holder_runs_where_its_pid_cannot_be_seen_is_refused`).
    ///
    /// This is the case an orchestrator produces on every OOM-kill: the
    /// restarted container finds its own previous incarnation's lock on the
    /// volume. Refusing there is not safety, it is an outage that needs a
    /// human to type `rm`.
    #[test]
    fn a_lock_from_a_dead_pid_is_taken_over() {
        let d = tmp("dead");
        fs::create_dir_all(&d).expect("mkdir");
        // Above Linux's default pid_max; no such process exists.
        fs::write(d.join(LOCK_FILE), "pid 4000000\n").expect("plant a stale lock");
        let l = DirLock::acquire(&d, "pid 1").expect(
            "a lock left by a process that provably no longer exists must be taken \
             over, or every unclean stop needs manual intervention",
        );
        assert_eq!(
            fs::read_to_string(l.path()).expect("read").trim(),
            "pid 1",
            "the taken-over lock must record the NEW holder"
        );
        assert_eq!(l.replaced(), Some("pid 4000000"), "the takeover names the record it replaced");
        drop(l);
        let _ = fs::remove_dir_all(&d);
    }

    /// Where liveness cannot be proven — a filesystem that keeps no file
    /// locks, so the record alone holds the directory — a stale-looking lock
    /// still refuses: the conservative direction, with instructions in the
    /// message. (It was the rule on every platform but Linux, when a record was
    /// all there was.)
    #[test]
    fn a_stale_lock_refuses_where_liveness_cannot_be_proven() {
        let d = tmp("stale");
        fs::create_dir_all(&d).expect("mkdir");
        fs::write(d.join(LOCK_FILE), "pid 4000000\n").expect("plant a stale lock");
        match DirLock::acquire_with(&d, "pid 1", false) {
            Err(LockError::Held { .. }) => {}
            other => {
                panic!("expected a refusal where no kernel lock can prove the holder gone, got {other:?}")
            }
        }
        // And with no record, the record is the lock: one creator wins.
        fs::remove_file(d.join(LOCK_FILE)).expect("clear");
        let first = DirLock::acquire_with(&d, "pid 2", false).expect("the record alone locks");
        assert!(matches!(DirLock::acquire_with(&d, "pid 3", false), Err(LockError::Held { .. })));
        drop(first);
        assert!(!d.join(LOCK_FILE).exists(), "the record goes with its holder");
        let _ = fs::remove_dir_all(&d);
    }

    /// A holder whose pid this process cannot see — a server in another
    /// container's PID namespace, or on the host, sharing the volume — is
    /// alive all the same, and its lock is refused. Asking `/proc/<pid>`
    /// answers only for this process's own namespace, where pid 4,000,000 is
    /// no one, so the lock used to be taken over from a running server and
    /// two writers shared one log (the library session's v0.3 review, #23).
    #[test]
    fn a_lock_whose_live_holder_runs_where_its_pid_cannot_be_seen_is_refused() {
        let d = tmp("unseen");
        // The holder: alive, holding its lock, recorded under a pid that no
        // process of this namespace has.
        let holder = DirLock::acquire(&d, "pid 4000000").expect("the live holder locks");
        match DirLock::acquire(&d, "pid 1") {
            Err(LockError::Held { holder: named, .. }) => assert_eq!(named, "pid 4000000"),
            Ok(_) => panic!(
                "a running server's lock was taken over because its pid is not visible here — two \
                 writers now append to one log"
            ),
            Err(e) => panic!("expected Held, got {e:?}"),
        }
        drop(holder);
        let _ = fs::remove_dir_all(&d);
    }

    /// A lock left by a holder that died — killed, crashed, its machine
    /// rebooted — is taken over on every platform, whatever pid it recorded:
    /// the kernel lets go of a dead process's file lock, which is the proof.
    /// Here the dead holder's pid is this test's own, so a pid check would
    /// find it "alive" (pid reuse makes any recorded pid unreliable either
    /// way) and refuse: only the lock the holder held can say it is gone.
    #[test]
    fn a_lock_left_by_a_holder_that_died_is_taken_over() {
        let d = tmp("died");
        let me = format!("pid {}", std::process::id());
        // What a holder that died leaves: its record, and no one holding it.
        let left = {
            let l = DirLock::acquire(&d, &me).expect("the first holder locks");
            fs::read_to_string(l.path()).expect("read its record")
        };
        fs::write(d.join(LOCK_FILE), left).expect("leave the dead holder's record behind");
        let l = DirLock::acquire(&d, "pid 7").expect(
            "a lock whose holder is gone must be taken over, or every unclean stop needs a human to \
             delete it",
        );
        assert_eq!(
            fs::read_to_string(l.path()).expect("read").lines().next(),
            Some("pid 7"),
            "the taken-over lock must record the NEW holder"
        );
        // And it is held: a third starter is refused.
        assert!(matches!(DirLock::acquire(&d, "pid 8"), Err(LockError::Held { .. })));
        drop(l);
        let _ = fs::remove_dir_all(&d);
    }

    /// A symbolic link from `link` to `target`, or `None` where this account
    /// may not make one (Windows without the right or developer mode): the
    /// test then has nothing to plant, and says so.
    fn plant_link(target: &Path, link: &Path) -> Option<()> {
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(target, link);
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(target, link);
        #[cfg(not(any(unix, windows)))]
        let made: std::io::Result<()> = Err(std::io::Error::other("no symbolic links here"));
        match made {
            Ok(()) => Some(()),
            Err(e) => {
                eprintln!("no symbolic link could be made here ({e}); nothing to plant");
                None
            }
        }
    }

    /// A writer who can write the data directory and holds no key plants
    /// `LOCK` as a link to a file of keys. The takeover must neither read the
    /// file it reaches into the notice it prints nor write its record through
    /// the link — which truncated the unlock file to `pid N` and printed the
    /// key it held: refused by name, the file untouched.
    #[test]
    fn a_lock_record_planted_as_a_link_is_neither_read_nor_written_through() {
        let d = tmp("record-link");
        fs::create_dir_all(&d).expect("mkdir");
        let secret = d.with_extension("unlock");
        let key = "6b6579206d6174657269616c2074686174206f70656e73207468652073746f7265";
        fs::write(&secret, format!("{key}\n")).expect("the unlock file");
        if plant_link(&secret, &d.join(LOCK_FILE)).is_none() {
            return;
        }
        let taken = DirLock::acquire(&d, "pid 7");
        let said = match &taken {
            Ok(l) => format!("taken over, replacing {:?}", l.replaced()),
            Err(e) => e.to_string(),
        };
        assert!(!said.contains(key), "the lock's notice or refusal carries what its link reached: {said}");
        assert_eq!(
            fs::read_to_string(&secret).expect("read the unlock file"),
            format!("{key}\n"),
            "the lock record was written through a link planted in its place: {said}"
        );
        assert!(
            matches!(taken, Err(LockError::NotAFile(ref p)) if *p == d.join(LOCK_FILE)),
            "a LOCK that is a link is not refused by name: {said}"
        );
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_file(&secret);
    }

    /// `LOCK.held` planted as a link to another file — the key table, whose
    /// own kernel lock keeps one server on it — must not have its kernel lock
    /// taken on that file: refused by name, and the file left unlocked.
    #[test]
    fn a_held_file_planted_as_a_link_is_refused_and_locks_nothing_it_reaches() {
        let d = tmp("held-link");
        fs::create_dir_all(&d).expect("mkdir");
        let table = d.with_extension("table");
        fs::write(&table, b"a key table").expect("the key table");
        if plant_link(&table, &d.join(HELD_FILE)).is_none() {
            return;
        }
        let taken = DirLock::acquire(&d, "pid 7");
        let reached = fs::OpenOptions::new().read(true).write(true).open(&table).expect("open the table");
        let free = reached.try_lock().is_ok();
        drop(reached);
        assert!(free, "the directory lock took the kernel lock of the file its LOCK.held link reached: {taken:?}");
        assert!(
            matches!(taken, Err(LockError::NotAFile(ref p)) if *p == d.join(HELD_FILE)),
            "a LOCK.held that is a link is not refused by name: {taken:?}"
        );
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_file(&table);
    }

    /// What a record says is shown to an operator only in the form a holder
    /// writes — `pid N`, perhaps with a short note — never whatever else a
    /// planted file's first line holds.
    #[test]
    fn a_lock_record_is_named_only_in_the_form_a_holder_writes() {
        let d = tmp("record-form");
        fs::create_dir_all(&d).expect("mkdir");
        let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        fs::write(d.join(LOCK_FILE), format!("{key}\n")).expect("plant a record");
        let l = DirLock::acquire(&d, "pid 7").expect("a record no one holds is taken over");
        let replaced = l.replaced().map(str::to_string);
        drop(l);
        assert!(
            replaced.as_deref().is_some_and(|r| !r.contains(key)),
            "the takeover names what the record held, whatever it was: {replaced:?}"
        );
        fs::write(d.join(LOCK_FILE), "pid 4000000 (engram library)\n").expect("a holder's record");
        let l = DirLock::acquire(&d, "pid 7").expect("taken over");
        assert_eq!(l.replaced(), Some("pid 4000000 (engram library)"), "a holder's own record is named as it is");
        drop(l);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn acquire_creates_the_directory() {
        let d = tmp("mkdir").join("nested").join("deeper");
        let l = DirLock::acquire(&d, "pid 1").expect("acquire creates the path");
        assert!(l.path().is_file());
        drop(l);
        let _ = fs::remove_dir_all(tmp("mkdir"));
    }
}
