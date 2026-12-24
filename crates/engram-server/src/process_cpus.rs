//! The CPUs this process may use: the count the server sizes by its cores,
//! its engine workers and the width one statement may use by default among
//! them (`available_cpus`).
//!
//! # What confines a process, on each platform
//!
//! * **Linux**: its affinity mask (`sched_getaffinity`), which `taskset`, a
//!   container's cpuset or a service manager sets, and its cgroup's CPU
//!   quota, rounded down to whole CPUs and at least one. The standard
//!   library's count reads both (`std::thread::available_parallelism`), and
//!   is the answer: the smaller of the two.
//! * **Windows**: its affinity mask (`GetProcessAffinityMask`), which `start
//!   /affinity`, a service manager or a job object's affinity limit sets,
//!   and the CPU rate cap of the job object it is in, the cgroup quota's
//!   counterpart, which container runtimes set for a CPU limit: a share of
//!   the machine's processors, in every processor group, rounded down to
//!   whole CPUs and at least one, as the quota is on Linux, so that one
//!   limit sizes a server alike on both. The standard library's count reads
//!   neither there. It is the
//!   processors of the process's group, whatever confines the process: 32
//!   under `start /affinity 3`, for a process that could run on 2. So both
//!   are read in `process_cpus_windows.rs`, and the smaller is the answer.
//!   Where Windows gives no mask, as for a process whose threads run in more
//!   than one processor group, the standard library's count stands in for
//!   it, under the job's cap. Where jobs nest, the job read is the one the
//!   process is in directly, as for its memory (`process_memory`): Windows
//!   reports no limit of a job enclosing it.
//! * **macOS**: the processors online. macOS confines no process to some of
//!   them: a thread's affinity there is a hint to the scheduler, not a mask.
//!
//! 1 where the platform cannot say.
//!
//! Each read is a few system calls (on Linux the standard library reads the
//! cgroup's files too), taken where the server sizes something, at its boot
//! and where a pool or a lever is set up, never on a statement's path.

/// The CPUs this process may use, as the module documentation says for each
/// platform. At least 1.
#[cfg(windows)]
pub(crate) fn available() -> usize {
    use crate::process_cpus_windows::{affinity_cpus, job_cpu_rate, processors};
    confined(counted(), affinity_cpus(), job_cpu_rate().zip(processors()))
}

/// The CPUs this process may use, as the module documentation says for each
/// platform. At least 1.
#[cfg(not(windows))]
pub(crate) fn available() -> usize {
    counted()
}

/// The standard library's count, 1 where it cannot say.
fn counted() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// What confines a process on Windows: the CPUs its affinity mask names, or
/// `counted` where Windows gives no mask, under a job's CPU rate cap of
/// `rate` ten-thousandths of the machine's `processors`, rounded down to
/// whole CPUs, as the standard library rounds a cgroup's quota on Linux, so
/// a limit of a CPU and a half sizes a server to one CPU on both. At least 1.
#[cfg(any(test, windows))]
fn confined(counted: usize, mask: Option<usize>, cap: Option<(u32, usize)>) -> usize {
    let cpus = mask.unwrap_or(counted);
    let capped = cap.map_or(cpus, |(rate, processors)| {
        let share = u64::from(rate).saturating_mul(processors as u64) / 10_000;
        cpus.min(usize::try_from(share).unwrap_or(usize::MAX))
    });
    capped.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mask's CPUs where Windows gives a mask, the standard library's
    /// count where it gives none, each under a job's cap, rounded down as
    /// Linux rounds a cgroup's quota; never none. (`process_cpus_windows.rs`
    /// puts a child process in real jobs, and
    /// `tests/a_process_confined_to_fewer_cpus_sizes_itself_to_them.rs` runs
    /// one under `start /affinity`.)
    #[test]
    fn a_windows_process_has_the_cpus_of_its_mask_under_its_jobs_cap() {
        assert_eq!(confined(32, None, None), 32);
        assert_eq!(confined(32, Some(2), None), 2);
        // A quarter of 32 processors is 8; just over it is still 8, and just
        // under it 7, as a cgroup's quota of 8.01 or 7.99 CPUs is on Linux.
        assert_eq!(confined(32, None, Some((2_500, 32))), 8);
        assert_eq!(confined(32, None, Some((2_501, 32))), 8);
        assert_eq!(confined(32, None, Some((2_499, 32))), 7);
        // A CPU and a half is one, on both platforms.
        assert_eq!(confined(32, None, Some((469, 32))), 1);
        // The smaller of the two confines it.
        assert_eq!(confined(32, Some(4), Some((2_500, 32))), 4);
        assert_eq!(confined(32, Some(16), Some((2_500, 32))), 8);
        // A cap is a share of every processor group's processors, not only
        // of the process's group: 64 of 128 is half the machine.
        assert_eq!(confined(64, None, Some((5_000, 128))), 64);
        assert_eq!(confined(64, None, Some((2_500, 128))), 32);
        // The least share there is, under one CPU's, still leaves one CPU,
        // as the standard library leaves a cgroup's quota on Linux.
        assert_eq!(confined(32, None, Some((1, 32))), 1);
        assert_eq!(confined(32, None, Some((312, 32))), 1);
        assert_eq!(confined(32, Some(0), None), 1);
    }

    /// The count this process reads of itself on Windows is never more than
    /// the standard library's, the processors of its group, and where no
    /// job caps its rate it is exactly its mask's CPUs, or the standard
    /// library's count where Windows gives no mask. (Off Windows the count
    /// is the standard library's by definition, so there is nothing of this
    /// module's to check; a confined process is checked from outside, in
    /// `tests/a_process_confined_to_fewer_cpus_sizes_itself_to_them.rs`.)
    #[cfg(windows)]
    #[test]
    fn the_count_is_the_masks_where_no_job_caps_it_and_never_more_than_the_standard_librarys() {
        use crate::process_cpus_windows::{affinity_cpus, job_cpu_rate};
        let (available, counted) = (available(), counted());
        assert!(available >= 1, "the count is never none");
        assert!(
            available <= counted,
            "this process counts {available} CPUs, more than the {counted} of its processor group"
        );
        if job_cpu_rate().is_none() {
            let mask = affinity_cpus();
            assert_eq!(
                available,
                mask.unwrap_or(counted),
                "with no job's cap, the count is the mask's ({mask:?}), or the standard library's ({counted}) \
                 where there is no mask"
            );
        }
    }
}
