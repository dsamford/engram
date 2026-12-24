//! The memory the platform holds against this process, the one figure the
//! memory governor (`--memory-max-mb`) compares with its ceiling; and the
//! memory the platform lets the process use, the ceiling's default.
//!
//! # One figure per platform: the one that platform's memory pressure acts on
//!
//! A ceiling is only worth enforcing on the number that ends the process when
//! it runs out, and each platform runs out of a different one:
//!
//! * **Linux**: the resident set, from `/proc/self/statm`, counted in pages of
//!   the size the kernel gave this process (`AT_PAGESZ` in
//!   `/proc/self/auxv`): 4 KiB on x86-64, 16 or 64 KiB under some arm64
//!   kernels, where a page assumed to be 4 KiB would understate the resident
//!   set sixteen-fold. The resident set is what the OOM killer weighs.
//! * **Windows**: the private commit (`PrivateUsage`, through
//!   `K32GetProcessMemoryInfo`). An allocation fails when the system's commit
//!   limit is reached, and commit stays charged while Windows trims the
//!   working set to the page file, so a working set can look small for a
//!   process that is about to be refused memory.
//! * **macOS**: the physical footprint (`ri_phys_footprint`, through
//!   `proc_pid_rusage`), which the kernel's memory-pressure killer (jetsam)
//!   weighs and Activity Monitor shows as a process's memory. The resident
//!   size understates a process whose pages the system has compressed.
//! * **Anywhere else** `/proc/self/statm` is read where there is one, as on
//!   Linux. Where there is none nothing is read: the governor enforces no
//!   ceiling, the boot says so as the weakened default it is, and the
//!   production profile refuses to serve.
//!
//! # The ceiling's default: the memory the platform lets the process use
//!
//! With no `--memory-max-mb` the ceiling is what the platform says this
//! process may use (`ceiling`), and the row budget, the adjacency entry
//! budget and the statement caches' budget are derived from the same figure,
//! or from the ceiling `--memory-max-mb` names where that is lower:
//!
//! * **Linux**: the smallest cgroup limit on the process's own cgroup or on
//!   any cgroup above it, up to the root its mount shows
//!   (`cgroup_memory_limit`): cgroup v2's `memory.max`, else cgroup v1's
//!   `memory.limit_in_bytes` below its "unlimited" sentinel. That is a
//!   container's limit, a systemd unit's `MemoryMax=` or a slice's, where a
//!   limit on the mount's root alone missed every one set below a host's
//!   root. The machine's `MemTotal` from `/proc/meminfo` where that is lower
//!   (`linux_ceiling`), since a limit above the machine's memory is one the
//!   process cannot reach, and where no limit is set. Anywhere else these
//!   files exist they are read the same way.
//! * **Windows**: the memory limit of the job object the process is in, the
//!   cgroup's counterpart, which container runtimes and service managers
//!   set, and which is charged on commit as the governor's figure is: its
//!   limit on the process's commit, its limit on the whole job's, or the
//!   smaller where it sets both. Else the machine's physical memory. Where
//!   jobs nest, as when a container's job holds a service manager's, the job
//!   read is the one the process is in directly, and Windows reports no limit
//!   of a job enclosing it: no documented call names that job, and
//!   `GlobalMemoryStatusEx`'s commit limit is the system's even under a
//!   direct job's limit. So a process in a job says so beside its default
//!   ceiling and beside its row budget (`ceiling_unread`), and an enclosing
//!   job's lower limit is one `--memory-max-mb` must name, which every budget
//!   above then follows; an embedded database, which has no such flag,
//!   names its row budget instead.
//! * **macOS**: the machine's physical memory, `hw.memsize`. macOS bounds no
//!   process below the machine as a cgroup or a job object does.
//!
//! Where the platform says nothing, the caller assumes 8 GiB and says it
//! assumed it.
//!
//! # Why the Windows and macOS readers are files of their own
//!
//! Each asks through foreign calls, and a foreign call is `unsafe`, which
//! this crate forbids wherever the compiler can hold it to that.
//! `process_memory_windows.rs` and `process_memory_macos.rs` are each
//! compiled only on their platform and waived by one attribute in the crate
//! root, and `cargo xtask unsafe-fence` lets them write the keyword and
//! nothing else it refuses. This file is under the crate's forbid like the
//! rest, and so is the choice among a platform's answers. Linux's readers
//! are file reads, which need nothing of the kind.
//!
//! # What a read costs
//!
//! The governor reads once every `MEMORY_SAMPLE_MS` (100 ms), on its own
//! thread. One read is a file read on Linux (7.4 µs measured under WSL2) and
//! one system call on Windows (0.2 µs) and macOS;
//! `one_read_costs_a_sliver_of_the_governors_interval` holds each to under a
//! hundredth of the interval and prints what it measured.
//!
//! The statement growth report reads the same figure (the server registers
//! this reader with it, `engram_bolt::set_resident_probe`), on a statement's
//! path: by default after a statement that ran a millisecond or more, and
//! for a baseline at most once every 100 ms for the whole process; around
//! every statement only when it is asked to be exact.
//!
//! # The peak
//!
//! Each platform also keeps the most its figure has been, which a
//! measurement reports beside where it ended (`peak`): `VmHWM` in
//! `/proc/self/status` on Linux, the peak resident set (and read the same
//! way anywhere else that file exists; where the file has no `VmHWM`, as
//! gVisor's has not, the process keeps no peak and none is reported);
//! `PeakPagefileUsage` on Windows, the
//! peak commit charge, in the counters the private commit is read from; and
//! `ri_lifetime_max_phys_footprint` on macOS, in the newer form of the usage
//! the physical footprint is read from, which macOS reports from 10.14 on.
//! The governor reads none of them.
//!
//! The peak reported is never below one reported before, or a figure read
//! before. Linux works `VmHWM` out as it is read, as the larger of a
//! high-water mark it stores and the resident set, each from counters it
//! sums from each CPU's and reads without waiting for the sum, so a read can
//! come out lower than an earlier one by as many pages as the counters are
//! behind: on 48 CPUs, 6.5 MB lower once a buffer was freed than while it
//! was held (ledger L-1770). So every read of the figure and of the peak is
//! folded into the most this process has been told, and the peak reported
//! is the platform's read or that, whichever is more: one atomic maximum
//! per read, beside a file read or a system call.

use std::sync::atomic::{AtomicUsize, Ordering};

/// The bytes the platform holds against this process, as the module
/// documentation says for each platform; `None` where the platform has no
/// reader, or the read failed. Each read is held in the peak this process
/// reports ([`peak`]).
pub(crate) fn bytes() -> Option<usize> {
    seen_figure(&MOST_SEEN, figure())
}

/// The bytes the platform holds against this process, read as the module
/// documentation says for Windows.
#[cfg(windows)]
fn figure() -> Option<usize> {
    crate::process_memory_windows::private_commit()
}

/// The bytes the platform holds against this process, read as the module
/// documentation says for macOS.
#[cfg(target_os = "macos")]
fn figure() -> Option<usize> {
    crate::process_memory_macos::physical_footprint()
}

/// The bytes the platform holds against this process, read as the module
/// documentation says for Linux and anywhere else `/proc/self/statm` is.
#[cfg(not(any(windows, target_os = "macos")))]
fn figure() -> Option<usize> {
    resident_set()
}

/// The name of the figure [`bytes`] reads here, which a report writes beside
/// it: Windows' private commit.
#[cfg(windows)]
pub(crate) const FIGURE: &str = "private-commit";

/// The name of the figure [`bytes`] reads here, which a report writes beside
/// it: macOS's physical footprint.
#[cfg(target_os = "macos")]
pub(crate) const FIGURE: &str = "phys-footprint";

/// The name of the figure [`bytes`] reads here, which a report writes beside
/// it: the resident set, from `/proc/self/statm`.
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) const FIGURE: &str = "statm";

/// The most [`bytes`] has been in this process's life, as the module
/// documentation says for each platform, and never less than an earlier
/// read of it or of [`bytes`] said ("The peak"); `None` where the platform
/// keeps no peak, or the read failed.
pub(crate) fn peak() -> Option<usize> {
    held_peak(&MOST_SEEN, platform_peak())
}

/// The most this process has been told of its memory: every read of the
/// figure ([`bytes`]) and of the platform's peak ([`peak`]) is folded in, so
/// no peak this process reports is below one it reported, or a figure it
/// read, before (ledger L-1770).
static MOST_SEEN: AtomicUsize = AtomicUsize::new(0);

/// `read`, a read of the figure, as it was read: folded into `most`, the
/// most this process has been told of its memory.
fn seen_figure(most: &AtomicUsize, read: Option<usize>) -> Option<usize> {
    if let Some(bytes) = read {
        most.fetch_max(bytes, Ordering::Relaxed);
    }
    read
}

/// The peak to report for `read`, a read of the platform's peak: `read`
/// folded into `most`, and the most `most` then holds. `None` where `read`
/// is, since a platform that keeps no peak has none to report.
fn held_peak(most: &AtomicUsize, read: Option<usize>) -> Option<usize> {
    let read = read?;
    Some(most.fetch_max(read, Ordering::Relaxed).max(read))
}

/// The most the figure has been in this process's life, read as the module
/// documentation says for Windows.
#[cfg(windows)]
fn platform_peak() -> Option<usize> {
    crate::process_memory_windows::peak_private_commit()
}

/// The most the figure has been in this process's life, read as the module
/// documentation says for macOS.
#[cfg(target_os = "macos")]
fn platform_peak() -> Option<usize> {
    crate::process_memory_macos::peak_physical_footprint()
}

/// The most the figure has been in this process's life, read as the module
/// documentation says for Linux and anywhere else `/proc/self/status` is.
#[cfg(not(any(windows, target_os = "macos")))]
fn platform_peak() -> Option<usize> {
    status_peak_bytes(&std::fs::read_to_string("/proc/self/status").ok()?)
}

/// The name of the figure [`peak`] reads here, which a report writes beside
/// it: Windows' peak commit charge.
#[cfg(windows)]
pub(crate) const PEAK_FIGURE: &str = "peak-private-commit";

/// The name of the figure [`peak`] reads here, which a report writes beside
/// it: macOS's lifetime peak physical footprint.
#[cfg(target_os = "macos")]
pub(crate) const PEAK_FIGURE: &str = "peak-phys-footprint";

/// The name of the figure [`peak`] reads here, which a report writes beside
/// it: the peak resident set, `VmHWM` in `/proc/self/status`.
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) const PEAK_FIGURE: &str = "VmHWM";

/// `VmHWM` in `/proc/self/status`'s text, in bytes: the kernel writes it in
/// KiB, whatever the page size.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn status_peak_bytes(status: &str) -> Option<usize> {
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
    let mut words = line.split_whitespace();
    let kib: usize = words.next()?.parse().ok()?;
    (words.next() == Some("kB")).then_some(())?;
    kib.checked_mul(1024)
}

/// The memory the platform lets this process use, in bytes, and where that
/// was read, as the module documentation says for each platform: the
/// default memory ceiling, and the figure the row, adjacency entry and
/// statement-cache budgets are derived from unless a lower ceiling is named.
/// `None` where the platform says nothing.
#[cfg(windows)]
pub(crate) fn ceiling() -> Option<(u64, String)> {
    let (process, job) = crate::process_memory_windows::job_memory_limits();
    job_ceiling(process, job)
        .or_else(|| Some((crate::process_memory_windows::physical_memory()?, "physical memory:GlobalMemoryStatusEx")))
        .map(|(bytes, source)| (bytes, source.to_string()))
}

/// What the platform cannot say of the memory this process may use, where
/// that can matter, for the account of every figure sized from [`ceiling`]
/// to carry: on Windows, for a process in a job, that a job enclosing it may
/// set a lower limit than [`ceiling`] read. What to set under one is the
/// caller's to say, since the server binary and an embedded database are
/// set differently. `None` where nothing is left unread.
#[cfg(windows)]
pub(crate) fn ceiling_unread() -> Option<&'static str> {
    crate::process_memory_windows::in_a_job()
        .then_some("the process is in a job, and Windows reports no limit of a job enclosing it")
}

/// What the platform cannot say of the memory this process may use, where
/// that can matter, for the account of every figure sized from [`ceiling`]
/// to carry. `None` here: only Windows' account says what it could not
/// read.
#[cfg(not(windows))]
pub(crate) fn ceiling_unread() -> Option<&'static str> {
    None
}

/// The ceiling a job object's memory limits set: its limit on this
/// process's commit, its limit on the whole job's, or the smaller where it
/// sets both, since the process is refused memory at whichever it reaches
/// first. `None` where it sets neither.
#[cfg(any(test, windows))]
fn job_ceiling(process: Option<u64>, job: Option<u64>) -> Option<(u64, &'static str)> {
    [process.map(|b| (b, "job object:ProcessMemoryLimit")), job.map(|b| (b, "job object:JobMemoryLimit"))]
        .into_iter()
        .flatten()
        .min_by_key(|&(bytes, _)| bytes)
}

/// The memory the platform lets this process use, in bytes, and where that
/// was read, as the module documentation says for each platform: the
/// default memory ceiling, and the figure the row, adjacency entry and
/// statement-cache budgets are derived from unless a lower ceiling is named.
/// `None` where the platform says nothing.
#[cfg(target_os = "macos")]
pub(crate) fn ceiling() -> Option<(u64, String)> {
    crate::process_memory_macos::physical_memory().map(|b| (b, "physical memory:hw.memsize".to_string()))
}

/// The memory the platform lets this process use, in bytes, and where that
/// was read, as the module documentation says for each platform: the
/// default memory ceiling, and the figure the row, adjacency entry and
/// statement-cache budgets are derived from unless a lower ceiling is named.
/// `None` where the platform says nothing.
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) fn ceiling() -> Option<(u64, String)> {
    linux_ceiling(&|p: &str| std::fs::read_to_string(p).ok())
}

/// Linux's [`ceiling`], each file read through `read`, by its absolute
/// path: the smallest cgroup limit ([`cgroup_memory_limit`]) or the
/// machine's `MemTotal`, whichever is lower, and the machine's alone where
/// no limit is set (ledger L-1786).
///
/// A limit above the machine's memory — one set generously, or a pod's
/// above its node's — is one the process cannot reach: the resident set the
/// governor compares with the ceiling cannot pass the machine's memory.
/// Taken unchanged, the ceiling and every budget sized from it counted on
/// memory the machine does not have. The source then names the limit the
/// machine's memory is below, so the boot line says why it is not the
/// limit.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn linux_ceiling(read: &dyn Fn(&str) -> Option<String>) -> Option<(u64, String)> {
    const MEMTOTAL: &str = "/proc/meminfo:MemTotal";
    let total = read("/proc/meminfo").and_then(|m| meminfo_total(&m));
    match (cgroup_memory_limit(read), total) {
        (Some((Some(limit), source)), Some(total)) if total < limit => Some((total, format!("{MEMTOTAL}, below {source}"))),
        (Some((Some(limit), source)), _) => Some((limit, source)),
        (_, total) => total.map(|b| (b, MEMTOTAL.to_string())),
    }
}

/// cgroup v1 writes a number near `u64::MAX` for "unlimited", not a word:
/// a limit at or above this is read as none, rather than as a ceiling of
/// some exabytes.
const NO_CGROUP_LIMIT_AT_OR_ABOVE: u64 = 1 << 62;

/// What the cgroup hierarchy says of the memory this process may use, with
/// each file read through `read`, by its absolute path (`None` where it
/// cannot be read). `None` where no cgroup memory limit file is found at
/// all; else the smallest limit set, in bytes (`None` where every file read
/// sets none), and the file that set it.
///
/// # The process's cgroup and every one above it
///
/// A limit binds the cgroup it is set on and every cgroup below it, so the
/// process is held to the smallest set on its own cgroup or on any above
/// it. Which cgroup is the process's is `/proc/self/cgroup`'s to say, and
/// where its hierarchy is mounted `/proc/self/mountinfo`'s, each walked up
/// to the root the mount shows. In a cgroup namespace of its own, as in a
/// container, that root is the container's cgroup and the process is in it,
/// so its limit is the one read; without one, as under a systemd unit's
/// `MemoryMax=` or a cgroup made under the host's hierarchy, the mount's
/// root is the host's, which sets no limit, and the limits are below it
/// (ledger L-1692). Where either file says nothing, cgroup v2 is taken at
/// `/sys/fs/cgroup` and v1's memory controller at `/sys/fs/cgroup/memory`,
/// each at its root, where systemd and container runtimes mount them.
///
/// cgroup v2's `memory.max` is read first, then v1's
/// `memory.limit_in_bytes` below its "unlimited" sentinel: a host that
/// mounts both (systemd's hybrid layout) has its memory controller in v1's
/// hierarchy, and v2's then holds no `memory.max` to read.
pub(crate) fn cgroup_memory_limit(read: &dyn Fn(&str) -> Option<String>) -> Option<(Option<u64>, String)> {
    let cgroups = read("/proc/self/cgroup").unwrap_or_default();
    let mounts = read("/proc/self/mountinfo").unwrap_or_default();
    let v2_cgroup = cgroups.lines().find_map(|l| l.strip_prefix("0::"));
    let v2_mount = mounts.lines().find_map(|l| cgroup_mount(l, "cgroup2", None));
    let v2 = smallest_limit_up_from(
        read,
        v2_mount.unwrap_or(("/", "/sys/fs/cgroup")),
        v2_cgroup.unwrap_or("/"),
        "memory.max",
        "cgroup-v2",
    );
    if v2.is_some() {
        return v2;
    }
    let v1_cgroup = cgroups.lines().find_map(|l| {
        let mut fields = l.splitn(3, ':');
        let (_, controllers, path) = (fields.next()?, fields.next()?, fields.next()?);
        controllers.split(',').any(|c| c == "memory").then_some(path)
    });
    let v1_mount = mounts.lines().find_map(|l| cgroup_mount(l, "cgroup", Some("memory")));
    smallest_limit_up_from(
        read,
        v1_mount.unwrap_or(("/", "/sys/fs/cgroup/memory")),
        v1_cgroup.unwrap_or("/"),
        "memory.limit_in_bytes",
        "cgroup-v1",
    )
}

/// The root a cgroup mount shows and where it is mounted, from one line of
/// `/proc/self/mountinfo`, where the line is a mount of the filesystem
/// `kind` (`cgroup2`, or v1's `cgroup`) and, given a `controller`, its
/// options name it. A line's fields are its ids, the device, the root, the
/// mount point and its options, any optional fields, then ` - ` and the
/// filesystem, its source and its own options; a space in a path is written
/// `\040`, so ` - ` is only the separator.
pub(crate) fn cgroup_mount<'a>(line: &'a str, kind: &str, controller: Option<&str>) -> Option<(&'a str, &'a str)> {
    let (before, after) = line.split_once(" - ")?;
    let mut fields = before.split(' ');
    let root = fields.nth(3)?;
    let point = fields.next()?;
    let mut after = after.split(' ');
    (after.next()? == kind).then_some(())?;
    if let Some(controller) = controller {
        let options = after.nth(1)?.trim_end();
        options.split(',').any(|o| o == controller).then_some(())?;
    }
    Some((root, point))
}

/// The smallest of the limits `file` sets on the cgroup at `path` (as
/// `/proc/self/cgroup` names it) and on each above it, up to the root of the
/// mount at `point` whose root is `root`, and the file that set it; `None`
/// where none of them has the file. A path the mount does not reach (one
/// outside its root, or `..` above a namespace's root) leaves the mount's
/// root, the one cgroup of it that can be read.
fn smallest_limit_up_from(
    read: &dyn Fn(&str) -> Option<String>,
    (root, point): (&str, &str),
    path: &str,
    file: &str,
    hierarchy: &str,
) -> Option<(Option<u64>, String)> {
    let point = point.trim_end_matches('/');
    let path = path.trim();
    let below = if root == "/" { Some(path) } else { path.strip_prefix(root) }
        .filter(|b| (b.is_empty() || b.starts_with('/')) && !b.split('/').any(|step| step == ".."))
        .unwrap_or("")
        .trim_end_matches('/');
    let mut dir = format!("{point}{below}");
    let mut found: Option<(Option<u64>, String)> = None;
    loop {
        if let Some(text) = read(&format!("{dir}/{file}")) {
            let limit = text.trim().parse::<u64>().ok().filter(|&v| v < NO_CGROUP_LIMIT_AT_OR_ABOVE);
            let at = &dir[point.len()..];
            let source = if at.is_empty() { format!("{hierarchy}:{file}") } else { format!("{hierarchy}:{at}/{file}") };
            // The first file read names the process's cgroup (or the
            // nearest above it with the file) while no limit is found.
            found = match (found, limit) {
                (Some((Some(least), was)), Some(l)) if least <= l => Some((Some(least), was)),
                (Some((Some(least), was)), None) => Some((Some(least), was)),
                (Some((None, was)), None) => Some((None, was)),
                (_, limit) => Some((limit, source)),
            };
        }
        match dir.rfind('/') {
            Some(at) if at >= point.len() && dir.len() > point.len() => dir.truncate(at),
            _ => return found,
        }
    }
}

/// `MemTotal` in `/proc/meminfo`'s text, in bytes.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn meminfo_total(meminfo: &str) -> Option<u64> {
    let kib: u64 = meminfo.lines().find_map(|l| l.strip_prefix("MemTotal:"))?.split_whitespace().next()?.parse().ok()?;
    kib.checked_mul(1024)
}

/// What the resident set is made of, as `/proc/self/status` says it (ledger
/// L-2056): anonymous memory — the heap, which statements, structures and
/// the allocator's held pages are — file pages mapped, and shared memory,
/// each in bytes. Named on the memory line beside what is unattributed, so
/// a regrowth that is no figure's can be told from the page cache's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RssParts {
    /// `RssAnon`.
    pub anon: usize,
    /// `RssFile`.
    pub file: usize,
    /// `RssShmem`.
    pub shmem: usize,
}

/// [`RssParts`] read from this process's `/proc/self/status`; `None` where
/// there is none — every platform but Linux and those like it — or it could
/// not be read.
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) fn rss_parts() -> Option<RssParts> {
    status_rss_parts(&std::fs::read_to_string("/proc/self/status").ok()?)
}

/// See the other [`rss_parts`]: none here.
#[cfg(any(windows, target_os = "macos"))]
pub(crate) fn rss_parts() -> Option<RssParts> {
    None
}

/// The [`RssParts`] a `/proc/self/status` text says, each line `Name:` and a
/// count of kB; `None` when one of the three is missing.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
pub(crate) fn status_rss_parts(status: &str) -> Option<RssParts> {
    let field = |name: &str| -> Option<usize> {
        let line = status.lines().find(|l| l.starts_with(name))?;
        let kb: usize = line[name.len()..].split_whitespace().next()?.parse().ok()?;
        kb.checked_mul(1024)
    };
    Some(RssParts {
        anon: field("RssAnon:")?,
        file: field("RssFile:")?,
        shmem: field("RssShmem:")?,
    })
}

/// Linux's figure, and the one read anywhere else `/proc/self/statm` exists:
/// the resident pages (its second field) times the process's page size.
#[cfg(not(any(windows, target_os = "macos")))]
fn resident_set() -> Option<usize> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    statm_resident_bytes(&statm, page_size())
}

/// The resident set `statm`'s text says, in bytes, for pages of `page` bytes.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn statm_resident_bytes(statm: &str, page: usize) -> Option<usize> {
    let resident_pages: usize = statm.split_whitespace().nth(1)?.parse().ok()?;
    resident_pages.checked_mul(page)
}

/// This process's page size in bytes: `AT_PAGESZ` from the auxiliary vector
/// the kernel handed it at exec, read back from `/proc/self/auxv`, once.
/// 4,096 where that cannot be read.
#[cfg(not(any(windows, target_os = "macos")))]
fn page_size() -> usize {
    static PAGE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *PAGE.get_or_init(|| std::fs::read("/proc/self/auxv").ok().and_then(|v| auxv_page_size(&v)).unwrap_or(4096))
}

/// `AT_PAGESZ` in an auxiliary vector: pairs of native words, a key and its
/// value, ended by a key of 0.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn auxv_page_size(auxv: &[u8]) -> Option<usize> {
    /// The key of the page size's entry (`<elf.h>`).
    const AT_PAGESZ: usize = 6;
    const WORD: usize = std::mem::size_of::<usize>();
    let word = |b: &[u8]| b.try_into().ok().map(usize::from_ne_bytes);
    auxv.chunks_exact(2 * WORD)
        .map_while(|pair| Some((word(&pair[..WORD])?, word(&pair[WORD..])?)))
        .take_while(|&(key, _)| key != 0)
        .find_map(|(key, value)| (key == AT_PAGESZ && value > 0).then_some(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The platforms the server is built and tested on.
    const READ_HERE: bool = cfg!(any(target_os = "linux", windows, target_os = "macos"));

    /// How large a buffer the reader is asked to follow.
    const BUFFER: usize = 64 << 20;

    /// Whether the platform keeps a peak: Windows and macOS do, and Linux
    /// does in `/proc/self/status`'s `VmHWM`. A Linux ABI whose status file
    /// has no `VmHWM`, as gVisor's has not, keeps none. The line is looked
    /// for in the file's text, not through [`status_peak_bytes`], so a parse
    /// that misses a line the file holds still fails the tests below.
    fn the_platform_keeps_a_peak() -> bool {
        cfg!(any(windows, target_os = "macos"))
            || std::fs::read_to_string("/proc/self/status").is_ok_and(|s| s.lines().any(|l| l.starts_with("VmHWM:")))
    }

    /// Linux, Windows and macOS each have a reader, and it follows the
    /// process's memory: a 64 MiB buffer with every page written grows the
    /// figure by at least three quarters of the buffer, and the figure falls
    /// back by at least half the buffer once it is freed.
    ///
    /// # Allocator retention, and the tests beside this one
    ///
    /// A block this large is handed straight back to the system when it is
    /// freed: glibc maps any block above its mmap threshold (at most 32 MiB)
    /// and unmaps it on free, Windows' heap commits a block above 512 KiB
    /// with `VirtualAlloc` and releases it on free, and macOS's allocator
    /// gives a large block its own pages. So the figure should fall by nearly
    /// the whole buffer, and half is the margin left for an allocator that
    /// keeps some of it. The other unit tests of this crate run beside this
    /// one in the same process and move the figure too, so a measurement is
    /// taken up to five times, and one in which the buffer's growth and fall
    /// both showed is enough: memory freed or taken by another test can hide
    /// them in one, not in five.
    #[test]
    fn the_reader_follows_a_written_buffer_where_the_platform_has_one() {
        if !READ_HERE {
            return;
        }
        let mut seen = Vec::new();
        for _ in 0..5 {
            let before = bytes().expect("Linux, Windows and macOS each have a reader, and it read nothing");
            let mut buffer = vec![0u8; BUFFER];
            // Every page written, at the smallest page size there is, so the
            // platform has to give the buffer memory of its own.
            for at in (0..BUFFER).step_by(4096) {
                buffer[at] = 1;
            }
            let during = bytes().expect("the reader read nothing the second time");
            std::hint::black_box(&buffer);
            drop(buffer);
            let after = bytes().expect("the reader read nothing the third time");
            seen.push((before, during, after));
            if during >= before + BUFFER * 3 / 4 && after + BUFFER / 2 <= during {
                return;
            }
        }
        panic!(
            "in five tries the figure did not grow by three quarters of a written {} MiB buffer and fall back by \
             half of it once freed (before, with the buffer, after, in bytes): {seen:?}",
            BUFFER >> 20
        );
    }

    /// Whether this process can enforce a ceiling follows the reader, and
    /// on the platforms the server is tested on it can.
    #[test]
    fn a_ceiling_is_enforceable_where_the_reader_reads() {
        assert_eq!(crate::memory_ceiling_enforceable(), bytes().is_some());
        assert_eq!(
            crate::memory_ceiling_enforceable(),
            READ_HERE || std::fs::metadata("/proc/self/statm").is_ok(),
            "a memory ceiling is enforceable on Linux, Windows and macOS, and elsewhere only where \
             /proc/self/statm is"
        );
    }

    /// The figure is read with its name, the one the documentation gives
    /// each platform's, so a report that writes the name beside it says
    /// which figure it is.
    #[test]
    fn the_figure_is_read_with_its_platforms_name() {
        let named = crate::process_memory_bytes().map(|(_, figure)| figure);
        let expected = if cfg!(windows) {
            Some("private-commit")
        } else if cfg!(target_os = "macos") {
            Some("phys-footprint")
        } else if cfg!(target_os = "linux") {
            Some("statm")
        } else {
            bytes().map(|_| "statm")
        };
        assert_eq!(named, expected);
    }

    /// Linux, Windows and macOS each keep the peak of the figure, and read
    /// it: the platform's own read of its peak (`platform_peak`), taken
    /// while a 64 MiB buffer is written and held and again once it is freed,
    /// is each time at least the figure read before the buffer and three
    /// quarters of the buffer, though the figure falls once it is freed. So
    /// a reader that read the figure for its peak, or nothing like the peak,
    /// fails here. The platform's read is checked, not the peak reported
    /// alone, which holds every read of the figure (below) and so would
    /// follow the buffer whatever the platform's read said.
    ///
    /// The quarter of the buffer left over is the margin the reader's own
    /// test leaves ([`the_reader_follows_a_written_buffer_where_the_platform_has_one`]),
    /// and it covers what Linux's counters are behind: `VmHWM` and the
    /// resident set are summed from each CPU's counters, read without
    /// waiting for the sum, and two reads of `VmHWM` differed by 6.5 MB on
    /// 48 CPUs (ledger L-1770). The other unit tests of this crate run beside
    /// this one in the same process and move the figure, so a measurement is
    /// taken up to five times, and one in which both reads followed the
    /// buffer is enough.
    ///
    /// The peak reported is held at every try with no slack: at least the
    /// figure while the buffer is held, and no lower once it is freed. It
    /// holds every read of the figure and of the platform's peak, which a
    /// falling sequence checks on every platform
    /// ([`a_peak_read_lower_than_an_earlier_read_is_reported_as_the_earlier`]).
    ///
    /// Where the platform keeps no peak ([`the_platform_keeps_a_peak`]), the
    /// figure is still read and no peak is reported, by the platform's read,
    /// by the peak, or by the server.
    #[test]
    fn the_peak_is_the_most_the_figure_has_been() {
        if !READ_HERE {
            return;
        }
        if !the_platform_keeps_a_peak() {
            assert!(bytes().is_some(), "the reader read nothing");
            assert_eq!(platform_peak(), None, "a peak was read from a status file with no VmHWM");
            assert_eq!(peak(), None, "a platform that keeps no peak reports none");
            assert_eq!(
                crate::process_memory_peak_bytes(),
                None,
                "the server reported a peak the platform does not keep"
            );
            return;
        }
        let mut seen = Vec::new();
        let mut followed = false;
        for _ in 0..5 {
            let before = bytes().expect("the reader read nothing");
            let mut buffer = vec![0u8; BUFFER];
            for at in (0..BUFFER).step_by(4096) {
                buffer[at] = 1;
            }
            let during = bytes().expect("the reader read nothing the second time");
            let platform_during =
                platform_peak().expect("Linux, Windows and macOS each keep a peak, and it read nothing");
            let peak_during = peak().expect("the peak read nothing");
            std::hint::black_box(&buffer);
            drop(buffer);
            let after = bytes().expect("the reader read nothing the third time");
            let platform_after = platform_peak().expect("the platform's peak read nothing the second time");
            let peak_after = peak().expect("the peak read nothing the second time");
            assert!(
                peak_during >= during && peak_after >= peak_during && peak_after >= after,
                "the peak reported is the most the figure has been: with the buffer the figure was {during} \
                 and the peak reported {peak_during}; once it was freed, {after} and {peak_after} (bytes)"
            );
            seen.push((before, platform_during, after, platform_after));
            let least = before + BUFFER * 3 / 4;
            if platform_during >= least && platform_after >= least {
                followed = true;
                break;
            }
        }
        assert!(
            followed,
            "in five tries the platform's own peak did not read at least the figure before a written {} MiB \
             buffer and three quarters of it, both while the buffer was held and once it was freed (the \
             figure before, the platform's peak with the buffer, the figure once it was freed, the platform's \
             peak then, in bytes): {seen:?}",
            BUFFER >> 20
        );
        let named = crate::process_memory_peak_bytes().map(|(_, figure)| figure);
        let expected = if cfg!(windows) {
            "peak-private-commit"
        } else if cfg!(target_os = "macos") {
            "peak-phys-footprint"
        } else {
            "VmHWM"
        };
        assert_eq!(named, Some(expected));
    }

    /// Linux works `VmHWM` out as it is read, as the larger of a high-water
    /// mark it stores and the resident set, both from counters it sums from
    /// each CPU's and reads without waiting for the sum; so two reads can
    /// differ by many pages each way. On the build machine (48 CPUs), 2026-10-21,
    /// it read 355,581,952 bytes while a buffer was held and 349,011,968 once
    /// it was freed, and 81,526,784 then 81,395,712 in a run alone (ledger
    /// L-1770). The peak the server reports holds every read: a read of the
    /// peak, or of the figure, that says more than any read after it is the
    /// peak reported after it. The platform's own reads are fed in here, so
    /// what a falling sequence reports is checked on every platform.
    #[test]
    fn a_peak_read_lower_than_an_earlier_read_is_reported_as_the_earlier() {
        let most = AtomicUsize::new(0);
        assert_eq!(seen_figure(&most, Some(355_467_264)), Some(355_467_264), "a figure is reported as it was read");
        assert_eq!(held_peak(&most, Some(355_581_952)), Some(355_581_952));
        assert_eq!(seen_figure(&most, Some(298_311_680)), Some(298_311_680), "a figure is reported as it was read");
        assert_eq!(
            held_peak(&most, Some(349_011_968)),
            Some(355_581_952),
            "the peak was reported lower than it had been reported before: the second read of VmHWM was \
             taken for the peak"
        );
        let most = AtomicUsize::new(0);
        assert_eq!(held_peak(&most, Some(81_526_784)), Some(81_526_784));
        assert_eq!(
            held_peak(&most, Some(81_395_712)),
            Some(81_526_784),
            "the peak was reported lower than it had been reported before"
        );
        // A figure read above the platform's peak, as two reads of counters
        // summed from each CPU's can be, is the least the peak may be after it.
        let most = AtomicUsize::new(0);
        seen_figure(&most, Some(81_530_880));
        assert_eq!(
            held_peak(&most, Some(81_395_712)),
            Some(81_530_880),
            "the peak was reported below a figure read before it"
        );
        // A platform that keeps no peak reports none, whatever was read.
        assert_eq!(held_peak(&most, None), None);
        assert_eq!(seen_figure(&most, None), None);
    }

    #[test]
    fn status_says_its_peak_in_kib() {
        let status = "Name:\tengram\nVmPeak:\t  900000 kB\nVmHWM:\t   51200 kB\nVmRSS:\t   40000 kB\n";
        assert_eq!(status_peak_bytes(status), Some(51_200 * 1024));
        assert_eq!(status_peak_bytes("VmRSS:\t40000 kB\n"), None);
        assert_eq!(status_peak_bytes("VmHWM:\tlots kB\n"), None);
        assert_eq!(status_peak_bytes("VmHWM:\t51200 pages\n"), None);
    }

    /// The reader runs once every `MEMORY_SAMPLE_MS` on the governor's own
    /// thread. One read costs under a hundredth of that interval, and this
    /// prints what it measured: `cargo test -p engram-server --lib
    /// one_read_costs -- --nocapture`.
    #[test]
    fn one_read_costs_a_sliver_of_the_governors_interval() {
        if !READ_HERE {
            return;
        }
        const READS: u32 = 2_000;
        let _ = bytes();
        let t = std::time::Instant::now();
        for _ in 0..READS {
            std::hint::black_box(bytes());
        }
        let per_read = t.elapsed() / READS;
        println!(
            "one read of the process's memory: {} ns, against the governor's interval of {} ms",
            per_read.as_nanos(),
            crate::MEMORY_SAMPLE_MS
        );
        assert!(
            per_read < std::time::Duration::from_millis(crate::MEMORY_SAMPLE_MS) / 100,
            "one read took {per_read:?}, more than a hundredth of the governor's {} ms interval",
            crate::MEMORY_SAMPLE_MS
        );
    }

    /// A job object's limit on the process's commit, its limit on the whole
    /// job's, or the smaller where it sets both; neither where it sets none.
    /// (`process_memory_windows.rs` puts a child process in real jobs.)
    #[test]
    fn a_job_objects_ceiling_is_the_smaller_of_the_limits_it_sets() {
        const GIB: u64 = 1 << 30;
        assert_eq!(job_ceiling(None, None), None);
        assert_eq!(job_ceiling(Some(3 * GIB), None), Some((3 * GIB, "job object:ProcessMemoryLimit")));
        assert_eq!(job_ceiling(None, Some(5 * GIB)), Some((5 * GIB, "job object:JobMemoryLimit")));
        assert_eq!(job_ceiling(Some(6 * GIB), Some(4 * GIB)), Some((4 * GIB, "job object:JobMemoryLimit")));
        assert_eq!(job_ceiling(Some(2 * GIB), Some(4 * GIB)), Some((2 * GIB, "job object:ProcessMemoryLimit")));
    }

    /// On Linux, Windows and macOS the platform says how much memory the
    /// process may use, so the ceiling's default is never assumed there.
    /// (`tests/the_default_memory_ceiling_is_the_hosts.rs` holds the figure
    /// to what the host's own tools say.)
    #[test]
    fn the_platform_says_how_much_memory_the_process_may_use() {
        if !READ_HERE {
            return;
        }
        let (bytes, source) = ceiling().expect("Linux, Windows and macOS each say how much memory a process may use");
        assert!(bytes >= 64 << 20, "{bytes} bytes ({source}) is less than any machine that runs the server");
    }

    /// A reader of `files`, each a file's absolute path and its text, that
    /// reads no other file: a cgroup layout the test host need not have.
    fn reading(files: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let files: std::collections::BTreeMap<String, String> =
            files.iter().map(|&(path, text)| (path.to_string(), text.to_string())).collect();
        move |path: &str| files.get(path).cloned()
    }

    /// cgroup v2 mounted where systemd and container runtimes mount it, at
    /// its root: `/proc/self/mountinfo`'s line for it.
    const V2_MOUNT: &str = "30 23 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 \
                            rw,nsdelegate,memory_recursiveprot\n";

    const GIB: u64 = 1 << 30;

    /// A limit set on the process's own cgroup, or on any cgroup above it, up
    /// to the root its mount shows, bounds the process, and the smallest is
    /// the one it meets first (ledger L-1692). Where the process is not in a
    /// cgroup namespace of its own, the mount's root is the host's, which
    /// sets no limit: a systemd unit's `MemoryMax=` is on the unit's cgroup,
    /// a slice's on the slice's, and a cgroup made under the host hierarchy
    /// holds its own. Reading the mount's root alone read none of them, and
    /// the ceiling fell to the machine's `MemTotal`, so the governor refused
    /// too late. In its own namespace, as in a container, the mount's root
    /// is the container's cgroup, and its limit is read as before.
    #[test]
    fn a_limit_on_the_processs_cgroup_or_one_above_it_is_read_up_to_the_root_its_mount_shows() {
        let unit = "/sys/fs/cgroup/system.slice/engram.service/memory.max";
        let slice = "/sys/fs/cgroup/system.slice/memory.max";
        let cgroup = ("/proc/self/cgroup", "0::/system.slice/engram.service\n");
        let mounts = ("/proc/self/mountinfo", V2_MOUNT);
        // A systemd unit's MemoryMax=1G, under a slice that sets none.
        assert_eq!(
            cgroup_memory_limit(&reading(&[cgroup, mounts, (unit, "1073741824\n"), (slice, "max\n")])),
            Some((Some(GIB), "cgroup-v2:/system.slice/engram.service/memory.max".to_string())),
            "the unit's own limit"
        );
        // A slice's lower limit, which the unit's cgroup sits under.
        assert_eq!(
            cgroup_memory_limit(&reading(&[cgroup, mounts, (unit, "1073741824\n"), (slice, "536870912\n")])),
            Some((Some(GIB / 2), "cgroup-v2:/system.slice/memory.max".to_string())),
            "the slice's lower limit"
        );
        // Read under WSL (ledger L-1692's evidence): the mount's root says
        // `max`, and the cgroup the shell was moved into says 1 GiB.
        assert_eq!(
            cgroup_memory_limit(&reading(&[
                ("/proc/self/cgroup", "0::/engramprobe\n"),
                mounts,
                ("/sys/fs/cgroup/memory.max", "max\n"),
                ("/sys/fs/cgroup/engramprobe/memory.max", "1073741824\n"),
            ])),
            Some((Some(GIB), "cgroup-v2:/engramprobe/memory.max".to_string())),
            "a cgroup made under the mount's root"
        );
        // A container in its own namespace: its cgroup is the mount's root.
        assert_eq!(
            cgroup_memory_limit(&reading(&[
                ("/proc/self/cgroup", "0::/\n"),
                mounts,
                ("/sys/fs/cgroup/memory.max", "42949672960\n"),
            ])),
            Some((Some(40 * GIB), "cgroup-v2:memory.max".to_string())),
            "a container's own limit"
        );
        // A cgroup the mount does not reach (`..` above the namespace's
        // root) leaves the mount's root, which is all that can be read.
        assert_eq!(
            cgroup_memory_limit(&reading(&[
                ("/proc/self/cgroup", "0::/../elsewhere\n"),
                mounts,
                ("/sys/fs/cgroup/memory.max", "42949672960\n"),
            ])),
            Some((Some(40 * GIB), "cgroup-v2:memory.max".to_string())),
            "a cgroup above the namespace's root"
        );
        // Every cgroup on the way up says `max`: found, and no limit.
        assert_eq!(
            cgroup_memory_limit(&reading(&[cgroup, mounts, (unit, "max\n"), (slice, "max\n")])),
            Some((None, "cgroup-v2:/system.slice/engram.service/memory.max".to_string())),
            "no limit anywhere"
        );
        // No cgroup memory file at all: nothing is said.
        assert_eq!(cgroup_memory_limit(&reading(&[cgroup, mounts])), None, "no cgroup file");
        assert_eq!(cgroup_memory_limit(&reading(&[])), None, "nothing readable");
    }

    /// cgroup v1 is read the same way, in the memory controller's own
    /// hierarchy, its limits below its "unlimited" sentinel: a container's
    /// mount whose root is the container's cgroup, a process deeper in the
    /// host's hierarchy, and a hybrid host whose cgroup v2 hierarchy holds
    /// no memory controller, so v1's limit is the one read.
    #[test]
    fn cgroup_v1s_limits_are_read_the_same_way_below_its_sentinel() {
        const SENTINEL: &str = "9223372036854771712\n";
        // A container without a cgroup namespace: the process's cgroup is
        // the mount's root, which the mount names.
        assert_eq!(
            cgroup_memory_limit(&reading(&[
                ("/proc/self/cgroup", "12:memory:/docker/abc\n11:cpu,cpuacct:/docker/abc\n"),
                (
                    "/proc/self/mountinfo",
                    "40 31 0:36 /docker/abc /sys/fs/cgroup/memory ro,nosuid master:17 - cgroup cgroup rw,memory\n",
                ),
                ("/sys/fs/cgroup/memory/memory.limit_in_bytes", "2147483648\n"),
            ])),
            Some((Some(2 * GIB), "cgroup-v1:memory.limit_in_bytes".to_string())),
            "a v1 container's limit"
        );
        // The host's hierarchy, a limit on the session's scope alone.
        let host = [
            ("/proc/self/cgroup", "4:memory,hugetlb:/user.slice/session-1.scope\n1:name=systemd:/user.slice\n"),
            (
                "/proc/self/mountinfo",
                "35 30 0:31 / /sys/fs/cgroup/memory rw,nosuid shared:15 - cgroup cgroup rw,memory,hugetlb\n",
            ),
            ("/sys/fs/cgroup/memory/memory.limit_in_bytes", SENTINEL),
            ("/sys/fs/cgroup/memory/user.slice/memory.limit_in_bytes", SENTINEL),
            ("/sys/fs/cgroup/memory/user.slice/session-1.scope/memory.limit_in_bytes", "3221225472\n"),
        ];
        assert_eq!(
            cgroup_memory_limit(&reading(&host)),
            Some((Some(3 * GIB), "cgroup-v1:/user.slice/session-1.scope/memory.limit_in_bytes".to_string())),
            "a v1 scope's limit"
        );
        // A hybrid host: cgroup v2 mounted apart with no memory controller.
        assert_eq!(
            cgroup_memory_limit(&reading(&[
                ("/proc/self/cgroup", "5:memory:/user.slice\n0::/user.slice\n"),
                (
                    "/proc/self/mountinfo",
                    "29 24 0:25 / /sys/fs/cgroup/unified rw shared:5 - cgroup2 cgroup2 rw,nsdelegate\n\
                     36 24 0:32 / /sys/fs/cgroup/memory rw shared:16 - cgroup cgroup rw,memory\n",
                ),
                ("/sys/fs/cgroup/memory/memory.limit_in_bytes", SENTINEL),
                ("/sys/fs/cgroup/memory/user.slice/memory.limit_in_bytes", "4294967296\n"),
            ])),
            Some((Some(4 * GIB), "cgroup-v1:/user.slice/memory.limit_in_bytes".to_string())),
            "a hybrid host's v1 limit"
        );
        // The sentinel everywhere is found, and sets no limit.
        assert_eq!(
            cgroup_memory_limit(&reading(&[
                ("/proc/self/cgroup", "12:memory:/\n"),
                ("/sys/fs/cgroup/memory/memory.limit_in_bytes", SENTINEL),
            ])),
            Some((None, "cgroup-v1:memory.limit_in_bytes".to_string())),
            "the sentinel is no limit"
        );
    }

    /// Linux's default ceiling is the smallest cgroup limit or the machine's
    /// `MemTotal`, whichever is lower (ledger L-1786). A limit set above the
    /// machine's memory — set generously, or a pod's above its node's — is
    /// one the process can never reach: the resident set the governor reads
    /// cannot pass the machine's memory. Taken unchanged it was the ceiling,
    /// and every budget sized from it counted on memory the machine does not
    /// have, so the governor refused only once the machine was out.
    #[test]
    fn linuxs_ceiling_is_the_cgroup_limit_or_memtotal_whichever_is_lower() {
        let mounts = ("/proc/self/mountinfo", V2_MOUNT);
        let cgroup = ("/proc/self/cgroup", "0::/\n");
        let meminfo = ("/proc/meminfo", "MemTotal:       16777216 kB\n");
        // A pod's limit of 40 GiB on a node of 16 GiB.
        let above = ("/sys/fs/cgroup/memory.max", "42949672960\n");
        assert_eq!(
            linux_ceiling(&reading(&[mounts, cgroup, meminfo, above])),
            Some((16 * GIB, "/proc/meminfo:MemTotal, below cgroup-v2:memory.max".to_string())),
            "a cgroup limit above the machine's memory was taken as the ceiling"
        );
        // Below the machine's memory, the limit, as it always was.
        let below = ("/sys/fs/cgroup/memory.max", "4294967296\n");
        assert_eq!(
            linux_ceiling(&reading(&[mounts, cgroup, meminfo, below])),
            Some((4 * GIB, "cgroup-v2:memory.max".to_string())),
            "the limit below the machine's memory"
        );
        // No limit set, or no cgroup file: the machine's memory.
        let none = ("/sys/fs/cgroup/memory.max", "max\n");
        assert_eq!(
            linux_ceiling(&reading(&[mounts, cgroup, meminfo, none])),
            Some((16 * GIB, "/proc/meminfo:MemTotal".to_string())),
            "no limit set"
        );
        assert_eq!(
            linux_ceiling(&reading(&[meminfo])),
            Some((16 * GIB, "/proc/meminfo:MemTotal".to_string())),
            "no cgroup file"
        );
        // A limit, and no MemTotal to weigh it against: the limit.
        assert_eq!(
            linux_ceiling(&reading(&[mounts, cgroup, above])),
            Some((40 * GIB, "cgroup-v2:memory.max".to_string())),
            "a limit with nothing to weigh it against"
        );
        assert_eq!(linux_ceiling(&reading(&[])), None, "nothing readable");
    }

    #[test]
    fn meminfo_says_its_total_in_kib() {
        let meminfo = "MemTotal:       131072000 kB\nMemFree:        1000 kB\n";
        assert_eq!(meminfo_total(meminfo), Some(131_072_000 * 1024));
        assert_eq!(meminfo_total("MemFree: 1000 kB\n"), None);
        assert_eq!(meminfo_total("MemTotal: lots kB\n"), None);
    }

    /// The status file says what the resident set is made of (ledger
    /// L-2056): its anonymous, file and shared pages, in kB, read as bytes;
    /// nothing when one of the three is missing.
    #[test]
    fn the_status_file_names_what_the_resident_set_is_made_of() {
        let status = "Name:\tengram-server\nVmRSS:\t 22528000 kB\nRssAnon:\t 21504000 kB\nRssFile:\t   921600 kB\n\
                      RssShmem:\t   102400 kB\n";
        assert_eq!(
            status_rss_parts(status),
            Some(RssParts {
                anon: 21_504_000 * 1024,
                file: 921_600 * 1024,
                shmem: 102_400 * 1024,
            })
        );
        assert_eq!(status_rss_parts("VmRSS:\t 1 kB\nRssAnon:\t 1 kB\n"), None);
    }

    #[test]
    fn statm_counts_pages_of_the_size_the_process_has() {
        let statm = "40000 2500 300 10 0 900 0\n";
        assert_eq!(statm_resident_bytes(statm, 4096), Some(2500 * 4096));
        assert_eq!(statm_resident_bytes(statm, 65536), Some(2500 * 65536));
        assert_eq!(statm_resident_bytes("40000\n", 4096), None);
        assert_eq!(statm_resident_bytes("40000 x 3\n", 4096), None);
    }

    /// The page size is the auxiliary vector's `AT_PAGESZ` entry, read
    /// however many entries come before it, and only before its end.
    #[test]
    fn the_page_size_is_the_auxiliary_vectors() {
        let vector = |pairs: &[(usize, usize)]| -> Vec<u8> {
            pairs.iter().flat_map(|&(k, v)| k.to_ne_bytes().into_iter().chain(v.to_ne_bytes())).collect()
        };
        // AT_HWCAP, AT_PAGESZ, AT_CLKTCK, AT_NULL: an arm64 kernel's 64 KiB.
        assert_eq!(auxv_page_size(&vector(&[(16, 0xff), (6, 65536), (17, 100), (0, 0)])), Some(65536));
        assert_eq!(auxv_page_size(&vector(&[(6, 4096), (0, 0)])), Some(4096));
        // None given, one given after the end, and a vector cut short.
        assert_eq!(auxv_page_size(&vector(&[(16, 0xff), (0, 0)])), None);
        assert_eq!(auxv_page_size(&vector(&[(0, 0), (6, 65536)])), None);
        assert_eq!(auxv_page_size(&vector(&[(6, 65536)])[..5]), None);
        if cfg!(target_os = "linux") {
            let read = std::fs::read("/proc/self/auxv").ok().and_then(|v| auxv_page_size(&v));
            assert!(read.is_some_and(|p| p.is_power_of_two() && p >= 4096), "this process's page size: {read:?}");
        }
    }
}
