//! Windows' answers to the keystore's three file questions (remediation plan
//! M17, decision D5): who a file's access control list lets read or change
//! it, and closing it to them; a file or directory created readable by its
//! owner only; and which volume, and which file on it, a path names. On Unix
//! the same answers are a file's mode and its device and inode, which the
//! standard library gives safely; on Windows they are Win32 calls, through
//! Microsoft's own bindings.
//!
//! # Why `unsafe` is written here
//!
//! A foreign call is `unsafe`, and this crate's alternative was to refuse the
//! `file` unlock source on Windows (decision D5). So this file is the one
//! place outside the C ABI that `unsafe` may appear, compiled only on
//! Windows, and `cargo xtask unsafe-fence` holds it to that: it declares no
//! foreign interface of its own (every function is `windows-sys`'s), lays out
//! no type, and is waived by exactly one attribute, on `mod windows` in the
//! crate root. What leaves it is safe: paths and open files in, owned
//! handles, strings and numbers out. Every block says why its call is sound, and
//! `clippy::undocumented_unsafe_blocks` refuses one that does not.

#![deny(clippy::undocumented_unsafe_blocks)]

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_MORE_DATA, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, GENERIC_ALL, GENERIC_READ,
    GENERIC_WRITE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources, RmStartSession,
};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION, AclSizeInformation,
    AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid,
    GetAce, GetAclInformation, GetLengthSid, GetTokenInformation, INHERIT_ONLY_ACE,
    InitializeAcl, InitializeSecurityDescriptor, IsWellKnownSid, LookupAccountSidW, OBJECT_INHERIT_ACE,
    OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    SECURITY_MAX_SID_SIZE, SID_NAME_USE, SetKernelObjectSecurity, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
    WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE, FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_WRITE_THROUGH, FILE_READ_ATTRIBUTES,
    FILE_READ_DATA, FILE_READ_EA, FILE_RENAME_INFO, FILE_RENAME_INFO_0, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileRenameInfoEx, GetFileInformationByHandle, GetVolumeInformationByHandleW,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_ALWAYS, READ_CONTROL, SYNCHRONIZE,
    SetFileInformationByHandle, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::WindowsProgramming::{
    FILE_RENAME_FLAG_POSIX_SEMANTICS, FILE_RENAME_FLAG_REPLACE_IF_EXISTS,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    ACCESS_DENIED_CALLBACK_ACE_TYPE, ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE,
    MAXIMUM_ALLOWED, SECURITY_DESCRIPTOR_REVISION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// The rights an access control entry may give a principal besides the
/// owner and leave a file of keys its owner's: to wait on it, and to read
/// its attributes, its extended attributes and its list. Any other right is
/// refused, as Unix refuses any group or other bit of a mode: to read the
/// contents; to write, append to, delete or run the file — whoever can
/// write unlock material chooses the key the roots are next enrolled under;
/// and to change the list or the owner, which is one step from reading.
const HARMLESS: u32 = SYNCHRONIZE | READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_READ_EA;

/// The rights that read a file's contents.
const READS: u32 = FILE_READ_DATA | GENERIC_READ | GENERIC_ALL | MAXIMUM_ALLOWED;

/// The rights that change who may read it.
const REWRITES_THE_LIST: u32 = WRITE_DAC | WRITE_OWNER;

/// What an entry's `mask` lets its principal do beyond [`HARMLESS`], for an
/// operator: the worst of it.
fn what_it_may_do(mask: u32) -> &'static str {
    if mask & READS != 0 {
        "may read it"
    } else if mask & REWRITES_THE_LIST != 0 {
        "may change who can read it"
    } else {
        "may write, delete or run it"
    }
}

/// `path` as the null-terminated UTF-16 the wide calls take, in the form the
/// standard library gives the calls it makes: a short path from a drive or a
/// share as it is, and any other made absolute and verbatim — `\\?\C:\…`,
/// `\\?\UNC\server\share\…` — which MAX_PATH does not limit. Given as it
/// is, a path longer than 260 characters, which std opens, could not be
/// created or renamed here, and a keys directory deep enough would be one
/// this crate reads and cannot write. A path holding a null is refused: the
/// call would read it as shorter than it is.
fn wide(path: &Path) -> io::Result<Vec<u16>> {
    const SEP: u16 = b'\\' as u16;
    const ALT: u16 = b'/' as u16;
    const QUERY: u16 = b'?' as u16;
    const COLON: u16 = b':' as u16;
    const DOT: u16 = b'.' as u16;
    const VERBATIM: &[u16] = &[SEP, SEP, QUERY, SEP];
    const UNC: &[u16] = &[SEP, SEP, QUERY, SEP, b'U' as u16, b'N' as u16, b'C' as u16, SEP];
    // Below this length, its terminator counted, every call takes a path as
    // it is: CreateDirectoryW's limit, the lowest of them.
    const LEGACY_MAX_PATH: usize = 248;
    let given: Vec<u16> = path.as_os_str().encode_wide().collect();
    if given.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a path holding a null character"));
    }
    let as_given = match given.as_slice() {
        [SEP, SEP, QUERY, SEP, ..] | [SEP, QUERY, QUERY, SEP, ..] => true,
        _ if given.len() + 1 >= LEGACY_MAX_PATH => false,
        [drive, COLON, SEP | ALT, ..] => *drive != SEP && *drive != ALT,
        [SEP | ALT, SEP | ALT, ..] => true,
        _ => false,
    };
    let mut w = if as_given {
        given
    } else {
        // Made absolute by GetFullPathNameW, which reads `/` as `\` and
        // resolves `.` and `..`: the system takes a verbatim path exactly as
        // it is written, so it must be in that form before the prefix.
        let full: Vec<u16> = std::path::absolute(path)?.as_os_str().encode_wide().collect();
        let (prefix, rest): (&[u16], &[u16]) = match full.as_slice() {
            [_, COLON, SEP, ..] => (VERBATIM, &full),
            [SEP, SEP, DOT, SEP, rest @ ..] => (VERBATIM, rest),
            [SEP, SEP, QUERY, SEP, ..] | [SEP, QUERY, QUERY, SEP, ..] => (&[], &full),
            [SEP, SEP, rest @ ..] => (UNC, rest),
            _ => (&[], &full),
        };
        [prefix, rest].concat()
    };
    w.push(0);
    Ok(w)
}

/// A `BOOL` result as an `io::Result`, the error read at once.
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Memory the system allocated for a result, freed when this is dropped.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a call that allocates with
            // LocalAlloc and hands the caller the freeing (GetSecurityInfo,
            // ConvertSidToStringSidW), and it is freed once, here.
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
}

/// The account this process runs as: its token's user, in storage the SID
/// points into.
struct Account(Vec<u64>);

impl Account {
    fn current() -> io::Result<Account> {
        let mut token = null_mut();
        // SAFETY: the current process's pseudo-handle needs no closing; on
        // success the call writes a token handle this process then owns.
        check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
        // SAFETY: `token` was opened above, is owned by nothing else, and is
        // closed once, when this drops.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut len = 0u32;
        // SAFETY: a null buffer of length zero asks only for the length; the
        // call fails, as it is meant to, and writes `len`.
        unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut len) };
        // u64s, so the TOKEN_USER at its start, which holds a pointer, is aligned.
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        // SAFETY: `buf` is at least `len` writable bytes, aligned for TOKEN_USER.
        check(unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, buf.as_mut_ptr().cast(), len, &mut len) })?;
        Ok(Account(buf))
    }

    fn sid(&self) -> PSID {
        // SAFETY: the buffer holds the TOKEN_USER GetTokenInformation wrote,
        // and its SID points into the same buffer, which `self` keeps alive.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
}

/// A well-known SID — SYSTEM, Administrators — in storage of its own.
struct WellKnown([u32; SECURITY_MAX_SID_SIZE as usize / 4]);

impl WellKnown {
    fn new(kind: WELL_KNOWN_SID_TYPE) -> io::Result<WellKnown> {
        let mut sid = WellKnown([0; SECURITY_MAX_SID_SIZE as usize / 4]);
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: `sid` is `size` writable bytes, aligned for a SID; these
        // built-in kinds take no domain SID.
        check(unsafe { CreateWellKnownSid(kind, null_mut(), sid.0.as_mut_ptr().cast(), &mut size) })?;
        Ok(sid)
    }

    fn sid(&mut self) -> PSID {
        self.0.as_mut_ptr().cast()
    }
}

/// The owner-only access control list: full control for the account this
/// process runs as, SYSTEM and Administrators, and nothing for anyone else.
/// Each entry holds its own copy of its SID; the account is kept for a
/// descriptor's owner.
struct OwnerOnly {
    account: Account,
    acl: Vec<u32>,
}

impl OwnerOnly {
    /// The list; with `inherit`, its entries are passed on to what is
    /// created inside a directory.
    fn new(inherit: bool) -> io::Result<OwnerOnly> {
        let account = Account::current()?;
        let mut system = WellKnown::new(WinLocalSystemSid)?;
        let mut admins = WellKnown::new(WinBuiltinAdministratorsSid)?;
        let sids = [account.sid(), system.sid(), admins.sid()];
        // The list's header, then each entry: its fixed part less the SID's
        // first word, which the entry's own SID overlays.
        let mut size = size_of::<ACL>();
        for sid in sids {
            // SAFETY: each SID was written by GetTokenInformation or
            // CreateWellKnownSid, and is valid.
            size += size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + unsafe { GetLengthSid(sid) } as usize;
        }
        let mut acl = vec![0u32; size.div_ceil(4)];
        let acl_at = acl.as_mut_ptr().cast::<ACL>();
        let len = u32::try_from(size).map_err(|_| io::Error::other("an access control list too long"))?;
        // SAFETY: `acl` is `len` writable bytes, aligned to a word as an ACL must be.
        check(unsafe { InitializeAcl(acl_at, len, ACL_REVISION) })?;
        let flags = if inherit { OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE } else { 0 };
        for sid in sids {
            // SAFETY: the list was sized for exactly these entries, and the
            // SID is valid; the entry copies it.
            check(unsafe { AddAccessAllowedAceEx(acl_at, ACL_REVISION, flags, FILE_ALL_ACCESS, sid) })?;
        }
        Ok(OwnerOnly { account, acl })
    }

    fn acl(&mut self) -> *mut ACL {
        self.acl.as_mut_ptr().cast()
    }
}

/// Run `f` with the security attributes of a file readable by its owner
/// only: owned by the account this process runs as, and a PROTECTED
/// [`OwnerOnly`] list — nothing inherited from the directory. `inherit`
/// passes the same three entries to what is created inside a directory.
fn owner_only<T>(inherit: bool, f: impl FnOnce(&SECURITY_ATTRIBUTES) -> T) -> io::Result<T> {
    let mut list = OwnerOnly::new(inherit)?;
    let acl_at = list.acl();
    let mut sd = SECURITY_DESCRIPTOR::default();
    let sd_at = (&raw mut sd).cast::<c_void>();
    // SAFETY: `sd` is a SECURITY_DESCRIPTOR this frame owns, initialised
    // first; it records pointers to the account's SID and to the list, which
    // `list`, alive in this frame, keeps until after `f` has used it.
    unsafe {
        check(InitializeSecurityDescriptor(sd_at, SECURITY_DESCRIPTOR_REVISION))?;
        check(SetSecurityDescriptorOwner(sd_at, list.account.sid(), 0))?;
        check(SetSecurityDescriptorDacl(sd_at, 1, acl_at, 0))?;
        check(SetSecurityDescriptorControl(sd_at, SE_DACL_PROTECTED, SE_DACL_PROTECTED))?;
    }
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_at,
        bInheritHandle: 0,
    };
    Ok(f(&attrs))
}

/// Create `path` readable by its owner only, from its first instant, and
/// open it to read and write. With `open_existing` a file already there is
/// opened as it is (its list is not changed); without, it is refused.
pub(crate) fn create(path: &Path, open_existing: bool) -> io::Result<File> {
    let name = wide(path)?;
    let disposition = if open_existing { OPEN_ALWAYS } else { CREATE_NEW };
    let handle = owner_only(false, |attrs| {
        // SAFETY: `name` is null-terminated and `attrs` points at a
        // descriptor alive for the call; the sharing is std's default.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                attrs,
                disposition,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) } else { Ok(h) }
    })??;
    // SAFETY: a handle CreateFileW just opened, owned by nothing else.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

/// Rename `from` to `to`, returning only once the rename is on disk
/// (remediation plan M18): `MoveFileExW` with `MOVEFILE_WRITE_THROUGH`, which
/// the platform documents as not returning until the file is moved on the
/// disk. The standard library cannot open a directory here to sync it, so
/// [`engram_log::sync_parent_dir`] does nothing on Windows, and a plain
/// rename is durable only when the filesystem's journal is next flushed — a
/// key table's fence handed out, then rewound by a power loss along with its
/// ledger, would hand its streams out again. The keystore, the key table and
/// its ledger are published through here instead.
///
/// With `replace`, a file at `to` is replaced, as std's rename replaces it.
/// Without, a name that is taken is refused (`AlreadyExists`) and nothing
/// moves, as a hard link refuses it: a new keystore is never published over
/// a file that appeared at its path.
///
/// A file at `to` that another process holds open is replaced too, where
/// that process lets it be deleted (L-1852). `MoveFileExW` will not replace
/// an open file, "Access is denied", so a backup agent or a virus scanner
/// reading the key table made every whole write of it fail while it did.
/// The rename is then made with POSIX semantics (`FileRenameInfoEx`), as
/// the standard library's own rename makes it: the name is replaced and the
/// holder reads on in the file it opened, as on Unix. It is made through a
/// handle opened write-through and flushed after, so it too is on disk
/// before this returns. A holder that does not let the file be deleted
/// still stops it — on any filesystem; that is its choice — and the
/// refusal says so, and what to do by what the file is to the change,
/// `held` ([`refused_as_held_open`]).
pub(crate) fn rename_written_through(from: &Path, to: &Path, replace: bool, held: Held) -> io::Result<()> {
    let (source, target) = (wide(from)?, wide(to)?);
    let flags = if replace { MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING } else { MOVEFILE_WRITE_THROUGH };
    // SAFETY: both names are null-terminated and alive for the call, which
    // reads them and keeps neither.
    match check(unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), flags) }) {
        Ok(()) => {}
        Err(moved) if replace && held_open(&moved) => {
            replaced_as_posix_does(from, to, &target).map_err(|posix| refused_as_held_open(to, moved, posix, held))?;
            engram_observe::counted!("keystore.renamed over a file another process held open");
        }
        Err(e) => return Err(e),
    }
    engram_observe::counted!("keystore.renamed written through");
    // What every rename owes, as `cargo xtask hygiene` holds every rename
    // to it: on Windows it adds nothing to the write-through above.
    engram_log::sync_parent_dir(to)
}

/// Whether a rename's error is what Windows answers when the file it would
/// replace is open in another handle.
fn held_open(e: &io::Error) -> bool {
    e.raw_os_error()
        .is_some_and(|code| code == ERROR_ACCESS_DENIED as i32 || code == ERROR_SHARING_VIOLATION as i32)
}

/// Rename `from` to `to`, whose name [`wide`] made as `target`, replacing a
/// file there with POSIX semantics: the name is replaced though another
/// handle holds the file open, if every handle on it lets it be deleted, and
/// those handles read on in the file they opened. Through a handle on `from`
/// opened write-through (`FILE_FLAG_WRITE_THROUGH`), and flushed once it is
/// renamed (`FlushFileBuffers`, through `sync_all`), so the rename is on disk
/// before this returns, as `MOVEFILE_WRITE_THROUGH` has it for the rename
/// `MoveFileExW` makes.
fn replaced_as_posix_does(from: &Path, to: &Path, target: &[u16]) -> io::Result<()> {
    let f = std::fs::OpenOptions::new()
        .access_mode(DELETE | GENERIC_WRITE | SYNCHRONIZE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_WRITE_THROUGH)
        .open(from)?;
    // The record names the target after its fixed fields; its length is in
    // bytes, the terminator not counted, and the terminator is kept.
    let at = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = at + size_of_val(target);
    let length = u32::try_from(size_of_val(target) - 2)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path too long to rename a file to"))?;
    let mut record = vec![FILE_RENAME_INFO::default(); size.div_ceil(size_of::<FILE_RENAME_INFO>())];
    record[0].Anonymous = FILE_RENAME_INFO_0 {
        Flags: FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS,
    };
    record[0].FileNameLength = length;
    let base = record.as_mut_ptr();
    // SAFETY: `record` is zeroed, aligned for FILE_RENAME_INFO and at least
    // `size` bytes long from `base`; the name, `target.len()` units with its
    // terminator, goes at `FileName`'s offset, `at`, and ends at `size`,
    // written through a pointer to the whole buffer.
    unsafe { target.as_ptr().copy_to_nonoverlapping(base.cast::<u8>().add(at).cast::<u16>(), target.len()) };
    let size = u32::try_from(size).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path too long to rename a file to"))?;
    // SAFETY: `f`'s handle is open with DELETE for the call, and `record`
    // holds the `size` bytes the call reads; it keeps none of them.
    check(unsafe { SetFileInformationByHandle(f.as_raw_handle(), FileRenameInfoEx, base.cast::<c_void>(), size) })?;
    f.sync_all()?;
    // What every rename owes, as for the rename above.
    engram_log::sync_parent_dir(to)
}

/// What a file a rename replaces is to the change that wrote it: what a
/// refusal of the rename, the file held open, tells the caller to do
/// (L-2043).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Held {
    /// The file is the change — the key table, the keystore: not replaced,
    /// the change is not made, and is made when it is run again once the
    /// holder has let the file go.
    TheChange,
    /// The file follows a change the key table holds already — its ledger,
    /// a witness, replaced after the table's own file: run again, the change
    /// would be made twice. The file is written whole at the table's next
    /// change.
    AfterTheChange,
}

/// The refusal of a rename that could not replace the file at `to`: by name
/// where another process holds it open without letting it be deleted —
/// which is what a handle on it asking to delete it meets — since "Access
/// is denied" says neither that the file is held nor what to do; as both
/// renames answered otherwise. Nothing tries the rename again. What to do
/// is `held`'s: a file that is the change has the change refused, made when
/// it is run again once the holder has let the file go (L-1852); a file that
/// follows the table's change has the change in the table already, and is
/// written whole at the table's next change (L-2043). The processes holding
/// it are named where the Restart Manager can say ([`holders_of`]), so an
/// operator knows what to close (L-2042).
fn refused_as_held_open(to: &Path, moved: io::Error, posix: io::Error, held: Held) -> io::Error {
    let asked = std::fs::OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(to);
    match asked {
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => io::Error::new(
            moved.kind(),
            format!(
                "another process holds {} open and does not let it be replaced — {} — so it was not replaced: {} \
                 ({moved})",
                to.display(),
                match holders_of(to) {
                    named if named.is_empty() => "a backup agent, a virus scanner or a tool reading it, perhaps".to_string(),
                    named => named.join(", "),
                },
                match held {
                    Held::TheChange => "run the change again once that process has closed it",
                    Held::AfterTheChange =>
                        "the key table holds the change already, so do not run it again; this file is written whole \
                         at the table's next change once that process has closed it",
                }
            ),
        ),
        _ => io::Error::new(moved.kind(), format!("{moved}; replacing it as POSIX does was refused too: {posix}")),
    }
}

/// The processes holding `path` open, as the Restart Manager names them, each
/// `name (pid N)` (ledger L-2042). Empty where it cannot say: a refusal says
/// what it knows, and asks this only once it has been refused.
fn holders_of(path: &Path) -> Vec<String> {
    // A plain absolute path, as the Restart Manager registers a file by.
    let Ok(full) = std::path::absolute(path) else {
        return Vec::new();
    };
    let name: Vec<u16> = full.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut session = 0u32;
    let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    // SAFETY: `session` is writable for the call, and `key` holds the
    // CCH_RM_SESSION_KEY characters and the terminator the call writes.
    if unsafe { RmStartSession(&mut session, 0, key.as_mut_ptr()) } != ERROR_SUCCESS {
        return Vec::new();
    }
    let named = holders_in(session, &name);
    // SAFETY: `session` was started above, and is ended here once.
    unsafe { RmEndSession(session) };
    named
}

/// [`holders_of`]'s list, in the Restart Manager session `session`, of the
/// file `name` (null-terminated).
fn holders_in(session: u32, name: &[u16]) -> Vec<String> {
    let files = [name.as_ptr()];
    // SAFETY: one null-terminated path, alive for the call; no applications
    // and no services, so their lists are null.
    let registered =
        unsafe { RmRegisterResources(session, 1, files.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null()) };
    if registered != ERROR_SUCCESS {
        return Vec::new();
    }
    let mut found: Vec<RM_PROCESS_INFO> = Vec::new();
    // Asked again, a few times at most, while the list grows between a call
    // that sized it and the next.
    for _ in 0..4 {
        let (mut needed, mut reasons) = (0u32, 0u32);
        let mut count = u32::try_from(found.len()).unwrap_or(0);
        let list = if found.is_empty() { null_mut() } else { found.as_mut_ptr() };
        // SAFETY: `list` is null with `count` 0, or `found`'s `count`
        // writable entries; the three counts are writable for the call.
        match unsafe { RmGetList(session, &mut needed, &mut count, list, &mut reasons) } {
            ERROR_SUCCESS => {
                found.truncate(usize::try_from(count).unwrap_or(0));
                return found
                    .iter()
                    .map(|p| {
                        let name = &p.strAppName;
                        let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
                        format!("{} (pid {})", String::from_utf16_lossy(&name[..end]), p.Process.dwProcessId)
                    })
                    .collect();
            }
            ERROR_MORE_DATA => found = vec![RM_PROCESS_INFO::default(); usize::try_from(needed).unwrap_or(0)],
            _ => return Vec::new(),
        }
    }
    Vec::new()
}

/// Create the directory `path` — its parent must exist — readable by its
/// owner only, the same three entries passed to what is made inside it.
pub(crate) fn create_dir(path: &Path) -> io::Result<()> {
    let name = wide(path)?;
    owner_only(true, |attrs| {
        // SAFETY: `name` is null-terminated and `attrs` points at a
        // descriptor alive for the call.
        check(unsafe { CreateDirectoryW(name.as_ptr(), attrs) })
    })?
}

/// Whether `sid` is one this check lets read or change unlock material: the
/// file's owner, the account this process runs as, SYSTEM, Administrators,
/// or the OWNER RIGHTS entry, which stands for the owner.
fn allowed(sid: PSID, owner: PSID, account: PSID) -> bool {
    // SAFETY: every pointer is a valid SID: from the file's descriptor, the
    // process's token, or an access control entry of the same descriptor.
    unsafe {
        (!owner.is_null() && EqualSid(sid, owner) != 0)
            || EqualSid(sid, account) != 0
            || IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
            || IsWellKnownSid(sid, WinCreatorOwnerRightsSid) != 0
    }
}

/// `sid` for an operator: its account name where the system knows one, and
/// its string form — `BUILTIN\Users (S-1-5-32-545)`.
fn describe(sid: PSID) -> String {
    let mut text = null_mut();
    // SAFETY: `sid` is valid; on success the call allocates the string,
    // which `Local` frees.
    let string = if unsafe { ConvertSidToStringSidW(sid, &mut text) } != 0 {
        let _free = Local(text.cast());
        let mut len = 0;
        // SAFETY: a null-terminated string the call just wrote: every unit
        // up to and including its terminator is readable.
        while unsafe { *text.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: the `len` units before the terminator, read above.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) })
    } else {
        "a SID that does not convert".to_string()
    };
    let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
    let (mut name_len, mut domain_len, mut kind) = (256u32, 256u32, SID_NAME_USE::default());
    // SAFETY: both buffers are as long as the lengths given; a SID with no
    // name fails the call, and the string form stands alone.
    let named = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    } != 0;
    if !named {
        return string;
    }
    let name = String::from_utf16_lossy(&name[..name_len as usize]);
    let domain = String::from_utf16_lossy(&domain[..domain_len as usize]);
    if domain.is_empty() { format!("{name} ({string})") } else { format!("{domain}\\{name} ({string})") }
}

/// Every principal `file`'s access control list gives more than
/// [`HARMLESS`] to, beyond those [`allowed`] names, each described for an
/// operator with what it may do. Empty when there is none. A file with no
/// list at all is open to anyone, and says so. An entry denying access is
/// not weighed against one granting it: an entry that grants a right is
/// counted, whatever comes before it — which can only refuse a file that is
/// in fact closed, never pass one that is open.
///
/// Asked of the open file, through its handle — which needs `READ_CONTROL`,
/// part of every read — never of a name: the list a name reaches is a
/// symbolic link's own, and says nothing of the file read through it.
pub(crate) fn others_with_access(file: &File) -> io::Result<Vec<String>> {
    let account = Account::current()?;
    Ok(exposure(file, account.sid())?.1)
}

/// Whether `owner`, a file's owner, may own a file of keys that a process
/// running as `account` keeps: `account` itself, SYSTEM or Administrators —
/// whom the owner-only list lets in, and of whom the last two may take any
/// file anyway.
fn may_own(owner: PSID, account: PSID) -> bool {
    // SAFETY: both pointers are valid SIDs: the owner from a file's
    // descriptor, the account from the process's token or a well-known SID.
    unsafe {
        EqualSid(owner, account) != 0
            || IsWellKnownSid(owner, WinLocalSystemSid) != 0
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
    }
}

/// The file's owner, described for an operator, when [`may_own`] does not
/// name it (`None` when it does); and [`others_with_access`] for a process
/// running as `account`. The owner is not counted among the others: unlock
/// material an operator owns and lets the server's account read is theirs
/// to keep, and only a file of keys this crate keeps is held to its owner
/// ([`closable`]).
fn exposure(file: &File, account: PSID) -> io::Result<(Option<String>, Vec<String>)> {
    let (mut owner, mut dacl, mut sd) = (null_mut(), null_mut(), null_mut());
    // SAFETY: `file`'s handle is open for the call; every out-pointer is a
    // local; on success `sd` is a block the call allocated, which `owner`
    // and `dacl` point into and `Local` frees after their last use.
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let _sd = Local(sd);
    let foreign = if owner.is_null() {
        Some("which its descriptor does not name".to_string())
    } else if may_own(owner, account) {
        None
    } else {
        Some(describe(owner))
    };
    if dacl.is_null() {
        let anyone = "everyone, who may do anything with it: the file has no access control list";
        return Ok((foreign, vec![anyone.to_string()]));
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    // SAFETY: `dacl` is the descriptor's list; `info` is the size the class asks for.
    check(unsafe {
        GetAclInformation(dacl, (&raw mut info).cast(), size_of::<ACL_SIZE_INFORMATION>() as u32, AclSizeInformation)
    })?;
    let mut others = Vec::new();
    for i in 0..info.AceCount {
        let mut ace = null_mut();
        // SAFETY: `i` is below the list's count.
        check(unsafe { GetAce(dacl, i, &mut ace) })?;
        // SAFETY: GetAce points at an entry inside the list, which begins
        // with its header.
        let header = unsafe { *ace.cast::<ACE_HEADER>() };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
            // Passed on to what a directory holds, not applied to it.
            continue;
        }
        let (mask, sid) = match u32::from(header.AceType) {
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                let entry = ace.cast::<ACCESS_ALLOWED_ACE>();
                // SAFETY: both kinds are laid out as ACCESS_ALLOWED_ACE —
                // header, mask, then the SID from its first word on.
                unsafe { ((*entry).Mask, (&raw mut (*entry).SidStart).cast::<c_void>()) }
            }
            ACCESS_DENIED_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_ACE_TYPE
            | ACCESS_DENIED_OBJECT_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => continue,
            other => {
                others.push(format!("an access control entry of type {other}, which this check does not read"));
                continue;
            }
        };
        if mask & !HARMLESS != 0 && !allowed(sid, owner, account) {
            others.push(format!("{}, which {}", describe(sid), what_it_may_do(mask)));
        }
    }
    Ok((foreign, others))
}

/// [`others_with_access`] for `path`, a file or a directory.
pub(crate) fn others_with_access_to(path: &Path) -> io::Result<Vec<String>> {
    others_with_access(&listed(path)?)
}

/// Who besides this process's account, SYSTEM and Administrators may write to
/// `path`: [`others_with_access`], and an owner who is none of them, since an
/// owner may give themselves the right.
pub(crate) fn others_who_may_write_to(path: &Path) -> io::Result<Vec<String>> {
    let account = Account::current()?;
    let (owner, mut others) = exposure(&listed(path)?, account.sid())?;
    others.extend(owner.map(|o| format!("its owner, {o}")));
    Ok(others)
}

/// `path` opened only to read its security descriptor, with `READ_CONTROL`
/// alone — a directory as readily as a file.
fn listed(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// Who besides `account` a file of keys `account` keeps lets in: what
/// [`close_to_owner`] closes. One owned by anyone [`may_own`] does not name
/// is refused, `PermissionDenied`, naming its owner, whatever its list says.
/// Its owner may change that list at any time, so a list that lets no one
/// else in proves nothing — another local user's lock, closed to all but
/// them and the server's account, would pass for closed — and the list this
/// crate gives is the process's account's, which would leave an owner who is
/// someone else nothing but the right to change it. Unix refuses the same
/// file to a server that is not root: it may not chmod a file another
/// account owns, nor open one that account closed.
fn closable(file: &File, account: PSID) -> io::Result<Vec<String>> {
    match exposure(file, account)? {
        (Some(owner), _) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "its owner, {owner}, may change who can read it whatever its list says, and is not the \
                 account this process runs as, SYSTEM or Administrators"
            ),
        )),
        (None, others) => Ok(others),
    }
}

/// Give `path` — a file of keys this crate creates owner-only, or the keys
/// directory a server generates — the PROTECTED [`OwnerOnly`] list it would
/// have been created with, if its list lets anyone else in
/// ([`others_with_access`]): a directory's entries passed on to what is made
/// inside it, as [`create_dir`]'s are. Returns who was let in, empty when no
/// one was and nothing changed. One another account owns is refused
/// ([`closable`]), `PermissionDenied`, whether or not its list lets anyone
/// in. A path that does not exist is `NotFound`.
///
/// Set by `SetKernelObjectSecurity`, which changes the one object it is
/// given. `SetSecurityInfo` would rewrite, too, the lists the files already
/// in a directory took from it: unlock material others could read there
/// would then pass the check that refuses it, and its exposure go unsaid.
/// Each file is judged by its own list when it is opened, and closed or
/// refused by it.
pub(crate) fn close_to_owner(path: &Path) -> io::Result<Vec<String>> {
    let account = Account::current()?;
    // Asked with READ_CONTROL alone, so one already closed is passed
    // whether or not this account may change its list.
    let others = closable(&listed(path)?, account.sid())?;
    if others.is_empty() {
        return Ok(others);
    }
    let f = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    // Its owner judged again, through the handle whose list is set: a file
    // put in place of the one judged above is given this account's list
    // only if this account, SYSTEM or Administrators owns it.
    closable(&f, account.sid())?;
    let directory = f.metadata()?.is_dir();
    owner_only(directory, |attrs| {
        // SAFETY: `f`'s handle is open with WRITE_DAC for the call, and the
        // descriptor `attrs` points at is alive for it; the flag applies its
        // access control list alone, not the owner it also names.
        check(unsafe { SetKernelObjectSecurity(f.as_raw_handle(), DACL_SECURITY_INFORMATION, attrs.lpSecurityDescriptor) })
    })??;
    Ok(others)
}

/// `path` opened only to ask what it is — a directory as readily as a file.
fn opened(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// The serial number of the volume `path` is on, asked of the volume itself
/// through a handle — so a drive letter, a UNC path, a mapped drive or a
/// junction to it all answer alike.
pub(crate) fn volume_serial(path: &Path) -> io::Result<u32> {
    volume_serial_of(&opened(path)?)
}

/// The serial number of the volume an open file is on.
pub(crate) fn volume_serial_of(file: &File) -> io::Result<u32> {
    let mut serial = 0u32;
    // SAFETY: `file`'s handle is open for the call; the serial is the one
    // out value asked for, and the name buffers are null with size zero.
    check(unsafe {
        GetVolumeInformationByHandleW(file.as_raw_handle(), null_mut(), 0, &mut serial, null_mut(), null_mut(), null_mut(), 0)
    })?;
    Ok(serial)
}

/// Which file `path` names: its volume's serial number and its index on
/// that volume, which every hard link to it shares.
pub(crate) fn file_identity(path: &Path) -> io::Result<(u32, u64)> {
    let (volume, index, _) = identity_of(&opened(path)?)?;
    Ok((volume, index))
}

/// Which file is open, and how many names it has: its volume's serial number,
/// its index there and its count of hard links.
pub(crate) fn identity_of(f: &File) -> io::Result<(u32, u64, u32)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `f`'s handle is open for the call, and `info` is the struct it fills.
    check(unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) })?;
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((info.dwVolumeSerialNumber, index, info.nNumberOfLinks))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::WinBuiltinUsersSid;

    /// A file of keys is judged for the account that keeps it, and one
    /// another account owns is refused, naming its owner, whatever its list
    /// says: its owner may change that list. So a key table's lock another
    /// local user planted — closed to everyone but that user and the
    /// server's account, so the server opens it — is not taken for closed.
    /// No account makes a file another owns without a privilege, so here
    /// the account running the test owns the file and plays that user, and
    /// BUILTIN\Users plays the server's account it lets in.
    #[test]
    fn a_file_of_keys_another_account_owns_is_refused_whatever_its_list_says() {
        let dir = std::env::temp_dir().join(format!("engram-keystore-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("keystore.table.lock");
        let file = create(&path, false).expect("a file of keys, owner-only");
        let me = Account::current().expect("this process's account");
        assert_eq!(
            closable(&file, me.sid()).expect("judged"),
            Vec::<String>::new(),
            "a file of keys this account owns and alone may open is not this account's to keep"
        );
        let granted = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "*S-1-5-32-545:(F)"])
            .output()
            .expect("run icacls");
        assert!(granted.status.success(), "icacls: {}", String::from_utf8_lossy(&granted.stdout));
        let mut users = WellKnown::new(WinBuiltinUsersSid).expect("BUILTIN\\Users");
        let judged = closable(&file, users.sid());
        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
        match judged {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                assert!(e.to_string().contains(&describe(me.sid())), "the refusal names the file's owner: {e}")
            }
            other => panic!("a file of keys another account owns was taken for its keeper's: {other:?}"),
        }
    }
}
