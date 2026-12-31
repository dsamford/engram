//! The files `LOAD CSV` reads: those of the folder `[load_csv] dir` names, and
//! no other. Without it the server opens none, and the clause is refused.
//!
//! # Which file
//!
//! A statement on namespace 3 of realm 7 reads `dir/7/3/NAME`. Both numbers are
//! the graph's the statement runs on; a database's beside its home is by its
//! identity instead, `dir/7/DATABASEID/NAME`. NAME is a plain name
//! ([`engram_graph::export::is_plain_file_name`]), so nothing a statement says
//! is a path. No other kind of URL has any code here.
//!
//! # What makes it safe
//!
//! What was OPENED is judged, by its handle: a regular file with one name,
//! reached through no link and waited for as no pipe is. The three folders are
//! asked at each open, and at the boot, that nobody but their owner may write
//! to them. The folders above `dir` are the operator's and are not judged.
//!
//! ON LINUX no name is looked up twice. Each folder is opened, following no
//! link, below the one opened before it, by the name `/proc/self/fd/N/NAME`,
//! and the file so below the last. Whoever owns a folder may put a link in its
//! place at any moment and gains nothing: what is open stays what it was. So
//! they may belong to anybody, an upload job's own user for one.
//!
//! ELSEWHERE a folder is judged by name and the file opened by name after it,
//! and its owner could put a link there between the two. So the owner has to be
//! one who gains nothing: root or the data directory's owner; on Windows this
//! account, SYSTEM or Administrators.
//!
//! A link count above one is refused, since a hard link can't be told from the
//! file it names: whoever may link to a file they may not read would have the
//! server read it to them.
//!
//! # What is told
//!
//! A client learns that there is no readable file of the name, whatever the
//! reason. The reason and the path go to the server's log: a line for each kind
//! of refusal in ten seconds, which says how many before it had none.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use engram_graph::csv_source::{CsvFile, CsvIdentity, CsvRefusal, CsvSource, HeldLines, plain_name};
use engram_key::{Namespace, Realm};

use crate::config::{OwnPlace, SecurityConfig};
use crate::export::inside;

/// The server's folder of CSV files.
pub struct ServerCsv {
    /// As it resolved at the boot, so that no part of it is a link.
    dir: PathBuf,
    open: Arc<AtomicUsize>,
    at_once: usize,
    owners: Owners,
    told: Arc<HeldLines>,
    /// The list, for the folder of a database.
    databases: Option<Arc<crate::databases::Databases>>,
}

/// Every place of the server's own: what its configuration names, and what its
/// flags do.
pub fn own_places(cfg: &crate::ServerConfig) -> Vec<OwnPlace> {
    let mut out = cfg.security.as_deref().map(SecurityConfig::own_places).unwrap_or_default();
    let mut add = |what: &'static str, at: PathBuf, folder: bool| out.push(OwnPlace { what, at, folder });
    if let Some(d) = &cfg.paged_dir {
        add("the paged store's directory", d.clone(), true);
    }
    if let Some(d) = &cfg.wal_dir {
        add("the write-ahead log's directory", PathBuf::from(d), true);
    }
    if let Some(d) = &cfg.backup_dir {
        add("the backups' directory", d.clone(), true);
    }
    for f in &cfg.files_of_flags {
        add("a file a flag names", f.clone(), false);
    }
    out
}

/// The source for this server's `LOAD CSV`: `None` without a `[load_csv] dir`.
/// `own`: the places it may not touch ([`own_places`]). `workers`: how many
/// statements the server runs at once. A slow disk holds the statement's
/// worker, so one file is read for each two of them.
///
/// # Errors
///
/// The folder is not there, another than its owner may write to it, its owner
/// may not be who it is, or it is, holds or lies in one of the server's own.
pub fn source_for(
    sec: Option<&SecurityConfig>,
    own: &[OwnPlace],
    workers: usize,
) -> Result<Option<Arc<dyn CsvSource>>, String> {
    source_of(sec, own, workers, None)
}

/// [`source_for`], where `databases` says which graph is a database's.
pub(crate) fn source_of(
    sec: Option<&SecurityConfig>,
    own: &[OwnPlace],
    workers: usize,
    databases: Option<Arc<crate::databases::Databases>>,
) -> Result<Option<Arc<dyn CsvSource>>, String> {
    let Some((sec, dir)) = sec.and_then(|s| s.load_csv_dir.as_ref().map(|d| (s, d))) else {
        return Ok(None);
    };
    let says = |why: String| format!("[load_csv] dir {}: {why}", dir.display());
    for place in own {
        // A file lies in it, or doesn't; a directory's files are all the
        // server's, so the folder may not lie in one either.
        if inside(&place.at, dir) || (place.folder && inside(dir, &place.at)) {
            return Err(says(format!(
                "it is, holds or lies in {} {}, and a statement would read the server's own files. Name a \
                 directory elsewhere",
                place.what,
                place.at.display()
            )));
        }
    }
    #[cfg(target_os = "linux")]
    if !Path::new("/proc/self/fd").exists() {
        return Err(says("LOAD CSV opens files through /proc/self/fd, and /proc is not mounted here".to_string()));
    }
    let resolved = std::fs::canonicalize(dir)
        .map_err(|e| says(format!("{e}. The server makes no such directory: make it, writable by its owner alone")))?;
    let owners = Owners::of(sec.data_dir.as_deref());
    open_folder(&resolved, &owners).map_err(|r| says(r.why))?;
    tell_of(&resolved);
    Ok(Some(Arc::new(ServerCsv {
        dir: resolved,
        open: Arc::default(),
        at_once: (workers / 2).max(1),
        owners,
        told: Arc::default(),
        databases,
    })))
}

/// Who may own the three folders, where a folder is judged by its name.
struct Owners {
    /// By number: root, and the data directory's owner.
    #[cfg(all(unix, not(target_os = "linux")))]
    ids: Vec<u32>,
}

impl Owners {
    fn of(data: Option<&Path>) -> Owners {
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            use std::os::unix::fs::MetadataExt;
            let of_data = data.and_then(|d| std::fs::metadata(d).ok()).map(|m| m.uid());
            Owners { ids: std::iter::once(0).chain(of_data).collect() }
        }
        #[cfg(not(all(unix, not(target_os = "linux"))))]
        {
            let _ = data;
            Owners {}
        }
    }
}

/// Why a folder or a file is not read: the operator's to know.
struct Refused {
    /// The same for all of a kind, by which the log is held down.
    kind: &'static str,
    at: PathBuf,
    why: String,
}

impl Refused {
    fn of(kind: &'static str, at: &Path, why: impl ToString) -> Refused {
        Refused { kind, at: at.to_path_buf(), why: why.to_string() }
    }
}

/// Say in the log why, a line for each kind in ten seconds.
fn tell(told: &HeldLines, r: &Refused) {
    static SINCE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let now = u64::try_from(SINCE.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX);
    if let Some(before) = told.has_a_line(r.kind, now) {
        engram_observe::log_line!(
            "[load_csv] {} is not read: {} ({before} more refused so since the last such line)",
            r.at.display(),
            r.why
        );
    }
}

/// Say at the boot whose the folder is, and who may read it.
fn tell_of(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = std::fs::metadata(dir) {
            let read = if m.mode() & 0o055 == 0 { "nobody else may read it" } else { "others may read it too" };
            engram_observe::log_line!("[load_csv] LOAD CSV reads from {}: user {} owns it, {read}", dir.display(), m.uid());
        }
    }
    #[cfg(not(unix))]
    engram_observe::log_line!("[load_csv] LOAD CSV reads from {}", dir.display());
}

/// The folder `dir`, held open where that is how a file below it is reached.
#[cfg(target_os = "linux")]
type Folder = File;
#[cfg(not(target_os = "linux"))]
type Folder = PathBuf;

/// Open the folder at `dir`, following no link in its last part, and refuse one
/// another than its owner may put a file into. Judged by its handle.
#[cfg(target_os = "linux")]
fn open_folder(dir: &Path, _: &Owners) -> Result<Folder, Refused> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let folder = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|e| Refused::of("a folder that does not open", dir, format!("{e} (a link to one is not followed)")))?;
    let mode = folder.metadata().map_err(|e| Refused::of("a folder that does not open", dir, e))?.mode();
    if mode & 0o022 != 0 {
        return Err(others_write(dir, &format!("its group or other users, by its mode {:o}", mode & 0o777)));
    }
    Ok(folder)
}

/// The same by its name, and refuse one of an owner who could gain by putting a
/// link in its place between this look and the file's opening ([`Owners`]).
#[cfg(not(target_os = "linux"))]
fn open_folder(dir: &Path, owners: &Owners) -> Result<Folder, Refused> {
    let m = std::fs::symlink_metadata(dir).map_err(|e| Refused::of("a folder that does not open", dir, e))?;
    if m.file_type().is_symlink() || !m.is_dir() {
        return Err(Refused::of("a folder that does not open", dir, "it is not a directory of its own, or is a link to one"));
    }
    let others = engram_keystore::others_who_may_write(dir)
        .map_err(|e| Refused::of("a folder that does not open", dir, format!("its access could not be read: {e}")))?;
    if !others.is_empty() {
        return Err(others_write(dir, &others.join(", ")));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !owners.ids.contains(&m.uid()) {
            return Err(Refused::of(
                "a folder of another owner",
                dir,
                format!("user {} owns it: on this system its owner has to be root or the data directory's owner", m.uid()),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = owners;
    Ok(dir.to_path_buf())
}

fn others_write(dir: &Path, who: &str) -> Refused {
    Refused::of(
        "a folder others may write to",
        dir,
        format!(
            "others than its owner may write to it ({who}), and choose what the server reads from it: take their \
             right to write away (chmod go-w; on Windows only this account, SYSTEM and Administrators)"
        ),
    )
}

/// What `name` in `folder` is opened as.
fn below(folder: &Folder, name: &str) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        PathBuf::from(format!("/proc/self/fd/{}/{name}", folder.as_raw_fd()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        folder.join(name)
    }
}

/// The file `name` in the folder `graph` of `realm` below `dir`, and which it is.
/// `between` is called with how many folders are open: a test's place to put
/// something else where they were.
fn reach(
    dir: &Path,
    (realm, graph): (Realm, &str),
    name: &str,
    owners: &Owners,
    between: &mut dyn FnMut(usize),
) -> Result<(File, CsvIdentity), Refused> {
    // A refusal names the place as the operator knows it.
    let named = |r: Refused, at: &Path| Refused { at: at.to_path_buf(), ..r };
    let mut at = dir.to_path_buf();
    let mut folder = open_folder(dir, owners)?;
    for (i, part) in [realm.0.to_string(), graph.to_string()].iter().enumerate() {
        between(i + 1);
        at.push(part);
        folder = open_folder(&below(&folder, part), owners).map_err(|r| named(r, &at))?;
    }
    between(3);
    at.push(name);
    let file = open_here(&below(&folder, name)).map_err(|e| Refused::of("a file that does not open", &at, e))?;
    let identity = judged(&file).map_err(|why| Refused::of("a file that is no file of its own", &at, why))?;
    Ok((file, identity))
}

/// Open `path` to read, following no link in its last part, and never waiting:
/// a pipe with nobody at its other end would hold the worker for good.
fn open_here(path: &Path) -> std::io::Result<File> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// FILE_FLAG_OPEN_REPARSE_POINT: what is opened is the link itself.
        const THE_LINK_ITSELF: u32 = 0x0020_0000;
        o.custom_flags(THE_LINK_ITSELF);
    }
    o.open(path)
}

/// Why what was opened is not read, or which file it is.
fn judged(file: &File) -> Result<CsvIdentity, String> {
    let m = file.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() {
        return Err("it is not a regular file".to_string());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("it is a link".to_string());
        }
    }
    let of = engram_keystore::opened_file(file).map_err(|e| e.to_string())?;
    if of.names != 1 {
        return Err(format!("it has {} names (hard links), and another may be a file nobody may be given", of.names));
    }
    let changed = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    Ok(CsvIdentity {
        volume: of.volume,
        index: of.index,
        bytes: m.len(),
        changed: changed.map_or(-1, |d| i128::try_from(d.as_nanos()).unwrap_or(-1)),
    })
}

/// One of the files read at once, given back as it is closed.
struct Turn(Arc<AtomicUsize>);

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ServerCsv {
    fn turn(&self) -> Result<Turn, CsvRefusal> {
        let had = self.open.fetch_add(1, Ordering::AcqRel);
        // Made before it is judged, so that a refusal gives it back.
        let turn = Turn(Arc::clone(&self.open));
        if had >= self.at_once { Err(CsvRefusal::Busy) } else { Ok(turn) }
    }
}

impl CsvSource for ServerCsv {
    fn open(&self, realm: Realm, ns: Namespace, url: &str) -> Result<Box<dyn CsvFile>, CsvRefusal> {
        let name = plain_name(url).ok_or(CsvRefusal::NotAName)?;
        let turn = self.turn()?;
        let graph = self.databases.as_ref().map_or_else(|| ns.0.to_string(), |d| d.folder(realm, ns));
        let (file, identity) = reach(&self.dir, (realm, graph.as_str()), name, &self.owners, &mut |_| {}).map_err(|r| {
            // The client is told one thing and the operator which it was.
            tell(&self.told, &r);
            CsvRefusal::NoFile
        })?;
        Ok(Box::new(OpenCsv { file, identity, left: identity.bytes, told: Arc::clone(&self.told), _turn: turn }))
    }
}

struct OpenCsv {
    file: File,
    identity: CsvIdentity,
    /// What is not read yet of the length it was opened with: one that grows
    /// meanwhile is read no further, so that a statement ends.
    left: u64,
    told: Arc<HeldLines>,
    _turn: Turn,
}

impl CsvFile for OpenCsv {
    fn identity(&self) -> CsvIdentity {
        self.identity
    }

    fn read(&mut self, into: &mut [u8]) -> Result<usize, CsvRefusal> {
        let most = into.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        if most == 0 {
            return Ok(0);
        }
        loop {
            return match self.file.read(&mut into[..most]) {
                Ok(0) => Err(CsvRefusal::CutShort),
                Ok(n) => {
                    self.left -= n as u64;
                    Ok(n)
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    tell(&self.told, &Refused::of("a file that can not be read on", Path::new("a file opened before"), e));
                    Err(CsvRefusal::NoFile)
                }
            };
        }
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::*;

    /// WHOEVER OWNS A FOLDER MAY PUT A LINK IN ITS PLACE between two steps, and
    /// the server goes on in the folder it has open: another graph's file of the
    /// same name is not what it reads.
    #[test]
    fn a_folder_swapped_for_a_link_after_it_was_opened() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = std::env::temp_dir().join(format!("engram-csv-swap-{}", std::process::id()));
        let own = Owners::of(None);
        for step in 1..=3 {
            let _ = std::fs::remove_dir_all(&dir);
            for (realm, text) in [("7", "own"), ("8", "theirs")] {
                std::fs::create_dir_all(dir.join(realm).join("3")).expect("mkdir");
                std::fs::write(dir.join(realm).join("3/a.csv"), text).expect("write");
                for d in [dir.join(realm), dir.join(realm).join("3")] {
                    std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).expect("chmod");
                }
            }
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            let mut swap = |opened: usize| {
                if opened == step {
                    // The last folder opened, and after the first the next.
                    let (from, to) = if step == 3 { ("7/3", "8/3") } else { ("7", "8") };
                    std::fs::rename(dir.join(from), dir.join("aside")).expect("rename");
                    symlink(dir.join(to), dir.join(from)).expect("a link");
                }
            };
            let got = reach(&dir, (Realm(7), "3"), "a.csv", &own, &mut swap);
            let text = got.map(|(mut f, _)| {
                let mut s = String::new();
                f.read_to_string(&mut s).expect("read");
                s
            });
            // Swapped before it was opened, it is a link and refused; after, it
            // is what it was.
            match (step, text) {
                (1, Err(r)) => assert_eq!(r.kind, "a folder that does not open"),
                (2 | 3, Ok(s)) => assert_eq!(s, "own", "swapped at step {step}, it read another graph's file"),
                (_, Ok(s)) => panic!("step {step}: a link was followed, to `{s}`"),
                (_, Err(r)) => panic!("step {step}: {}", r.why),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
