//! What this process's threads spend on a CPU and waiting for one, by pool,
//! what the whole process has spent, and what its cgroup's CPU quota holds it
//! back by: read when the metrics are asked for (`metrics::render`), from
//! files Linux keeps, never on a statement's path.
//!
//! * **A thread's time** is its `/proc/self/task/<id>/schedstat`: the
//!   nanoseconds it has run on a CPU, and the nanoseconds it has waited on a
//!   run queue, runnable with no CPU free to it. Each is summed over the
//!   threads of a pool, the pool told by the thread's name
//!   (`/proc/self/task/<id>/comm`), as [`POOLS`] lists.
//! * **A pool's sum only rises.** A thread that has ended is no longer in
//!   `/proc`, so what it had spent at the read before is kept, by pool, and
//!   added to every later read. What it spent after that read is in no pool.
//!   A thread that began and ended between two reads, as the parallel helpers
//!   of a short statement do, is in no pool at all: its time is in the
//!   process's.
//! * **The process's time** is `utime` and `stime` in `/proc/self/stat`,
//!   which count the threads that have ended too, in clock ticks of 100 a
//!   second (Linux's `USER_HZ`).
//! * **The quota's throttling** is the `cpu.stat` of the nearest cgroup that
//!   sets a CPU quota, the process's own or the first above it: cgroup v2's
//!   `nr_periods`, `nr_throttled` and `throttled_usec`, where its `cpu.max`
//!   is not `max`; or cgroup v1's, its `throttled_time` in nanoseconds, where
//!   its `cpu.cfs_quota_us` is not -1. The cgroup is found at the first read
//!   and kept.
//!
//! Where a file cannot be read, off Linux or on a kernel that keeps no
//! scheduler statistics, a figure is none: its metrics read 0, beside a
//! gauge that says they could not be read.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock, PoisonError};

/// How many pools [`POOLS`] names.
const N: usize = 6;

/// The pools a thread's time is summed in, by the prefix of its name: the
/// engine workers, the standby workers, the lane's workers, the parallel
/// helpers a statement spawns, the maintenance thread, and every other
/// thread (the connections' readers and writers, the flusher,
/// authentication and the rest of the background).
pub(crate) const POOLS: [&str; N] = ["engine", "standby", "lane", "helper", "maintenance", "other"];

/// The maintenance thread's name (`boot`).
const MAINTENANCE_THREAD: &str = "maintenance";

/// The pool, an index of [`POOLS`], that a thread named `name` is counted
/// in. Linux keeps the first 15 bytes of a thread's name, which hold every
/// prefix.
fn pool_of(name: &str) -> usize {
    let name = name.trim_end();
    [crate::ENGINE_THREAD, crate::STANDBY_THREAD, crate::LANE_THREAD, crate::HELPER_THREAD, MAINTENANCE_THREAD]
        .iter()
        .position(|prefix| name.starts_with(prefix))
        .unwrap_or(N - 1)
}

/// Nanoseconds spent on a CPU, and waiting on a run queue for one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Spent {
    /// On a CPU.
    pub(crate) cpu_ns: u64,
    /// Runnable, waiting on a run queue.
    pub(crate) wait_ns: u64,
}

impl Spent {
    const NONE: Spent = Spent { cpu_ns: 0, wait_ns: 0 };

    fn plus(self, other: Spent) -> Spent {
        Spent {
            cpu_ns: self.cpu_ns.saturating_add(other.cpu_ns),
            wait_ns: self.wait_ns.saturating_add(other.wait_ns),
        }
    }

    /// Whether `self` can be a later reading of the thread that read
    /// `before`: neither figure has fallen.
    fn not_below(self, before: Spent) -> bool {
        self.cpu_ns >= before.cpu_ns && self.wait_ns >= before.wait_ns
    }
}

/// A thread's `schedstat`: the nanoseconds on a CPU, the nanoseconds waiting
/// on a run queue, then the times it was given a CPU.
fn parse_schedstat(text: &str) -> Option<Spent> {
    let mut fields = text.split_whitespace();
    let cpu_ns = fields.next()?.parse().ok()?;
    let wait_ns = fields.next()?.parse().ok()?;
    Some(Spent { cpu_ns, wait_ns })
}

/// What the reads before this one saw: each thread live at the last read,
/// with its pool and what it had spent, and by pool what the threads ended
/// since had spent at their last read.
struct Carry {
    live: BTreeMap<u64, (usize, Spent)>,
    gone: [Spent; N],
}

impl Carry {
    const fn new() -> Carry {
        Carry {
            live: BTreeMap::new(),
            gone: [Spent::NONE; N],
        }
    }

    /// Take a read of the threads live now, each `(id, pool, spent)`, and
    /// say what each pool has spent: its live threads' and its ended
    /// threads'. No pool's figure falls from one read to the next.
    fn take(&mut self, threads: &[(u64, usize, Spent)]) -> [Spent; N] {
        let mut live = BTreeMap::new();
        for &(id, pool, spent) in threads {
            if let Some((was_pool, was)) = self.live.remove(&id) {
                // Another thread under a reused id, or the same one named
                // since it was read: what the one read before had spent
                // stays with its pool.
                if was_pool != pool || !spent.not_below(was) {
                    self.gone[was_pool] = self.gone[was_pool].plus(was);
                }
            }
            live.insert(id, (pool, spent));
        }
        // The threads that have ended since the last read.
        for &(pool, was) in self.live.values() {
            self.gone[pool] = self.gone[pool].plus(was);
        }
        self.live = live;
        let mut out = self.gone;
        for &(pool, spent) in self.live.values() {
            out[pool] = out[pool].plus(spent);
        }
        out
    }
}

/// The reads so far, the process's: every scrape reads through it.
static CARRY: Mutex<Carry> = Mutex::new(Carry::new());

/// What each pool's threads have spent, in [`POOLS`]' order: the threads
/// live now, as read now, and those ended, as the reads before found them.
/// `None` where `/proc/self/task` or its threads' `schedstat` cannot be read.
pub(crate) fn thread_pools() -> Option<[Spent; N]> {
    // Listed and taken under one lock, so two scrapes at once cannot take
    // their reads out of order.
    let mut carry = CARRY.lock().unwrap_or_else(PoisonError::into_inner);
    let threads = live_threads()?;
    Some(carry.take(&threads))
}

/// Each thread of the process: its id, its pool and what it has spent.
/// `None` where none can be read, as no thread can be where the files are
/// missing: the thread reading is live.
fn live_threads() -> Option<Vec<(u64, usize, Spent)>> {
    let tasks = std::fs::read_dir("/proc/self/task").ok()?;
    let mut out = Vec::new();
    for task in tasks.flatten() {
        let Some(id) = task.file_name().to_str().and_then(|n| n.parse::<u64>().ok()) else {
            continue;
        };
        let dir = task.path();
        // A thread that ends between the listing and these reads is not
        // read: it is taken as ended, with what it had spent at the last.
        let (Ok(name), Ok(stat)) =
            (std::fs::read_to_string(dir.join("comm")), std::fs::read_to_string(dir.join("schedstat")))
        else {
            continue;
        };
        let Some(spent) = parse_schedstat(&stat) else {
            continue;
        };
        out.push((id, pool_of(&name), spent));
    }
    (!out.is_empty()).then_some(out)
}

/// The CPU time this process has spent, its ended threads' included, in
/// microseconds. `None` where `/proc/self/stat` cannot be read.
pub(crate) fn process_cpu_micros() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    parse_process_ticks(&stat).map(|ticks| ticks.saturating_mul(10_000))
}

/// `utime` and `stime` of a `/proc/<pid>/stat`, summed, in clock ticks.
fn parse_process_ticks(stat: &str) -> Option<u64> {
    // Past the command, which is parenthesised and may hold spaces and
    // parentheses: the state is the first field, utime the 12th and stime
    // the 13th.
    let rest = stat.rsplit_once(") ")?.1;
    let mut fields = rest.split_whitespace();
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

/// What the CPU quota of the nearest cgroup that sets one has held back.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Throttling {
    /// The quota's periods that have passed with a thread of the cgroup
    /// runnable.
    pub(crate) periods: u64,
    /// Of those, the periods the cgroup used its quota up in, and waited.
    pub(crate) throttled_periods: u64,
    /// How long the cgroup has waited for its quota, in microseconds.
    pub(crate) throttled_micros: u64,
}

/// The `cpu.stat` of the cgroup whose quota bounds this process, and
/// whether it is cgroup v1's.
#[derive(Debug, Clone, PartialEq, Eq)]
struct QuotaStat {
    path: String,
    v1: bool,
}

/// What the quota of the nearest cgroup that sets one has held back. `None`
/// where no cgroup above the process sets a CPU quota, or its `cpu.stat`
/// cannot be read.
pub(crate) fn throttling() -> Option<Throttling> {
    static AT: OnceLock<Option<QuotaStat>> = OnceLock::new();
    let at = AT.get_or_init(|| quota_stat(&|p: &str| std::fs::read_to_string(p).ok())).as_ref()?;
    parse_cpu_stat(&std::fs::read_to_string(&at.path).ok()?, at.v1)
}

/// Where the `cpu.stat` of the nearest cgroup with a CPU quota is, each file
/// read through `read` by its absolute path: the cgroups and mounts found as
/// the memory ceiling finds them (`process_memory::cgroup_memory_limit`),
/// cgroup v2 first, then v1's `cpu` controller.
fn quota_stat(read: &dyn Fn(&str) -> Option<String>) -> Option<QuotaStat> {
    let cgroups = read("/proc/self/cgroup").unwrap_or_default();
    let mounts = read("/proc/self/mountinfo").unwrap_or_default();
    let v2_cgroup = cgroups.lines().find_map(|l| l.strip_prefix("0::"));
    let v2_mount = mounts.lines().find_map(|l| crate::process_memory::cgroup_mount(l, "cgroup2", None));
    let v2 = nearest_quota(
        read,
        v2_mount.unwrap_or(("/", "/sys/fs/cgroup")),
        v2_cgroup.unwrap_or("/"),
        "cpu.max",
        |text: &str| text.split_whitespace().next().is_some_and(|quota| quota != "max"),
    );
    if let Some(dir) = v2 {
        return Some(QuotaStat {
            path: format!("{dir}/cpu.stat"),
            v1: false,
        });
    }
    let v1_cgroup = cgroups.lines().find_map(|l| {
        let mut fields = l.splitn(3, ':');
        let (_, controllers, path) = (fields.next()?, fields.next()?, fields.next()?);
        controllers.split(',').any(|c| c == "cpu").then_some(path)
    });
    let v1_mount = mounts.lines().find_map(|l| crate::process_memory::cgroup_mount(l, "cgroup", Some("cpu")));
    nearest_quota(
        read,
        v1_mount.unwrap_or(("/", "/sys/fs/cgroup/cpu")),
        v1_cgroup.unwrap_or("/"),
        "cpu.cfs_quota_us",
        |text: &str| text.trim().parse::<i64>().is_ok_and(|quota| quota > 0),
    )
    .map(|dir| QuotaStat {
        path: format!("{dir}/cpu.stat"),
        v1: true,
    })
}

/// The directory of the nearest cgroup whose `file` `sets_a_quota`: the one
/// at `path` (as `/proc/self/cgroup` names it), or the first above it, up to
/// the root of the mount at `point` whose root is `root`. A path the mount
/// does not reach (one outside its root, or `..` above a namespace's root)
/// leaves the mount's root, the one cgroup of it that can be read.
fn nearest_quota(
    read: &dyn Fn(&str) -> Option<String>,
    (root, point): (&str, &str),
    path: &str,
    file: &str,
    sets_a_quota: fn(&str) -> bool,
) -> Option<String> {
    let point = point.trim_end_matches('/');
    let path = path.trim();
    let below = if root == "/" { Some(path) } else { path.strip_prefix(root) }
        .filter(|b| (b.is_empty() || b.starts_with('/')) && !b.split('/').any(|step| step == ".."))
        .unwrap_or("")
        .trim_end_matches('/');
    let mut dir = format!("{point}{below}");
    loop {
        if read(&format!("{dir}/{file}")).is_some_and(|text| sets_a_quota(&text)) {
            return Some(dir);
        }
        match dir.rfind('/') {
            Some(at) if at >= point.len() && dir.len() > point.len() => dir.truncate(at),
            _ => return None,
        }
    }
}

/// A `cpu.stat`'s periods, throttled periods and throttled time, the time in
/// microseconds: cgroup v2's `throttled_usec`, or v1's `throttled_time` in
/// nanoseconds.
fn parse_cpu_stat(text: &str, v1: bool) -> Option<Throttling> {
    let field = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.trim().parse::<u64>().ok())
    };
    Some(Throttling {
        periods: field("nr_periods")?,
        throttled_periods: field("nr_throttled")?,
        throttled_micros: if v1 { field("throttled_time")? / 1000 } else { field("throttled_usec")? },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader of the files given, by their absolute paths, that reads no
    /// other file: a cgroup layout the test host need not have.
    fn reading(files: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let files: BTreeMap<String, String> =
            files.iter().map(|&(path, text)| (path.to_string(), text.to_string())).collect();
        move |path: &str| files.get(path).cloned()
    }

    fn spent(cpu_ns: u64, wait_ns: u64) -> Spent {
        Spent { cpu_ns, wait_ns }
    }

    /// cgroup v2 mounted where systemd and container runtimes mount it, at
    /// its root: `/proc/self/mountinfo`'s line for it.
    const V2_MOUNT: &str = "30 23 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 \
                            rw,nsdelegate,memory_recursiveprot\n";

    /// cgroup v1's `cpu` controller mounted beside `cpuacct`, at its root.
    const V1_CPU_MOUNT: &str = "35 25 0:31 / /sys/fs/cgroup/cpu,cpuacct rw,nosuid,nodev,noexec,relatime shared:13 - \
                                cgroup cgroup rw,cpu,cpuacct\n";

    #[test]
    fn a_thread_is_counted_in_the_pool_its_name_begins_with() {
        for (name, pool) in [
            ("engine-3\n", "engine"),
            ("standby-12\n", "standby"),
            ("lane-0\n", "lane"),
            ("helper\n", "helper"),
            ("maintenance\n", "maintenance"),
            ("conn-12-reader\n", "other"),
            ("flusher\n", "other"),
            ("engram-metrics\n", "other"),
            ("\n", "other"),
        ] {
            assert_eq!(POOLS[pool_of(name)], pool, "{name:?}");
        }
    }

    #[test]
    fn a_threads_schedstat_is_its_cpu_time_then_its_run_queue_wait() {
        assert_eq!(parse_schedstat("123456789 4567 89\n"), Some(spent(123_456_789, 4567)));
        assert_eq!(parse_schedstat("12\n"), None);
        assert_eq!(parse_schedstat(""), None);
    }

    /// A thread that ends keeps what it had spent at the last read in its
    /// pool, and an id read again under another pool, or with less spent, is
    /// another thread: no pool's figure ever falls.
    #[test]
    fn a_pools_figure_keeps_its_ended_threads_and_never_falls() {
        let (engine, helper) = (0, 3);
        let mut carry = Carry::new();
        let first = carry.take(&[(1, engine, spent(100, 10)), (2, helper, spent(50, 5))]);
        assert_eq!((first[engine], first[helper]), (spent(100, 10), spent(50, 5)));
        // Thread 2 ended; thread 1 ran on.
        let second = carry.take(&[(1, engine, spent(150, 20))]);
        assert_eq!((second[engine], second[helper]), (spent(150, 20), spent(50, 5)));
        // Id 1 read with less spent: a new thread under a reused id.
        let third = carry.take(&[(1, engine, spent(30, 3))]);
        assert_eq!(third[engine], spent(180, 23));
        // Id 1 read under another pool: what it had spent stays the engine's.
        let fourth = carry.take(&[(1, helper, spent(40, 4))]);
        assert_eq!((fourth[engine], fourth[helper]), (spent(180, 23), spent(90, 9)));
        let falls = |later: &[Spent; N], earlier: &[Spent; N]| later.iter().zip(earlier).any(|(l, e)| !l.not_below(*e));
        assert!(!falls(&second, &first) && !falls(&third, &second) && !falls(&fourth, &third));
    }

    #[test]
    fn the_processs_cpu_time_is_its_utime_and_stime() {
        let stat = "4242 (a (b) c) S 1 4242 4242 0 -1 4194560 2000 0 3 0 250 50 0 0 20 0 9 0 100 1000 200\n";
        assert_eq!(parse_process_ticks(stat), Some(300));
        assert_eq!(parse_process_ticks("4242 (a) S 1 2\n"), None);
    }

    #[test]
    fn cpu_stat_is_read_as_each_cgroup_version_writes_it() {
        let v2 = "usage_usec 9000\nuser_usec 6000\nsystem_usec 3000\nnr_periods 40\nnr_throttled 7\n\
                  throttled_usec 350000\nnr_bursts 0\nburst_usec 0\n";
        let want = Throttling {
            periods: 40,
            throttled_periods: 7,
            throttled_micros: 350_000,
        };
        assert_eq!(parse_cpu_stat(v2, false), Some(want));
        let v1 = "nr_periods 40\nnr_throttled 7\nthrottled_time 350000000\n";
        assert_eq!(parse_cpu_stat(v1, true), Some(want));
        // A file without the throttling's fields, as a cgroup with no
        // bandwidth control writes it, says nothing.
        assert_eq!(parse_cpu_stat("usage_usec 9000\n", false), None);
    }

    /// The quota is read on the process's own cgroup, or the first above it
    /// that sets one, up to the root its mount shows; a cgroup whose quota
    /// is `max` sets none.
    #[test]
    fn the_nearest_cgroup_that_sets_a_quota_is_the_one_read() {
        let unit_max = "/sys/fs/cgroup/system.slice/engram.service/cpu.max";
        let slice_max = "/sys/fs/cgroup/system.slice/cpu.max";
        let cgroup = ("/proc/self/cgroup", "0::/system.slice/engram.service\n");
        let mounts = ("/proc/self/mountinfo", V2_MOUNT);
        let on = |unit: &str, slice: &str| {
            quota_stat(&reading(&[cgroup, mounts, (unit_max, unit), (slice_max, slice)]))
        };
        let v2_at = |path: &str| {
            Some(QuotaStat {
                path: path.to_string(),
                v1: false,
            })
        };
        assert_eq!(
            on("200000 100000\n", "max 100000\n"),
            v2_at("/sys/fs/cgroup/system.slice/engram.service/cpu.stat")
        );
        assert_eq!(on("max 100000\n", "150000 100000\n"), v2_at("/sys/fs/cgroup/system.slice/cpu.stat"));
        assert_eq!(on("max 100000\n", "max 100000\n"), None);
    }

    /// In its own cgroup namespace, as in a container, the process's cgroup
    /// is the mount's root, and its quota is read there.
    #[test]
    fn a_container_reads_the_quota_at_its_mounts_root() {
        let quota = quota_stat(&reading(&[
            ("/proc/self/cgroup", "0::/\n"),
            ("/proc/self/mountinfo", V2_MOUNT),
            ("/sys/fs/cgroup/cpu.max", "150000 100000\n"),
        ]));
        assert_eq!(
            quota,
            Some(QuotaStat {
                path: "/sys/fs/cgroup/cpu.stat".to_string(),
                v1: false
            })
        );
    }

    /// Under cgroup v1 the `cpu` controller's quota is read, -1 setting none.
    #[test]
    fn under_cgroup_v1_the_cpu_controllers_quota_is_read() {
        let quota_file = "/sys/fs/cgroup/cpu,cpuacct/runner/job/cpu.cfs_quota_us";
        let above = "/sys/fs/cgroup/cpu,cpuacct/runner/cpu.cfs_quota_us";
        let cgroup = ("/proc/self/cgroup", "5:memory:/runner/job\n4:cpu,cpuacct:/runner/job\n");
        let mounts = ("/proc/self/mountinfo", V1_CPU_MOUNT);
        assert_eq!(
            quota_stat(&reading(&[cgroup, mounts, (quota_file, "50000\n"), (above, "-1\n")])),
            Some(QuotaStat {
                path: "/sys/fs/cgroup/cpu,cpuacct/runner/job/cpu.stat".to_string(),
                v1: true,
            })
        );
        assert_eq!(quota_stat(&reading(&[cgroup, mounts, (quota_file, "-1\n"), (above, "-1\n")])), None);
    }
}
