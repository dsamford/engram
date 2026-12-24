//! Windows' answers to how many CPUs this process may use.
//!
//! Two things confine a process there, and the standard library's count
//! reads neither (see `process_cpus.rs`): its affinity mask, the processors
//! of its group it may run on (`GetProcessAffinityMask`), which `start
//! /affinity`, a service manager or a job object's affinity limit sets; and
//! the CPU rate cap of the job object it is in (`QueryInformationJobObject`),
//! the share of the machine's processor cycles every process in the job may
//! use together, which container runtimes set for a CPU limit. The share is
//! of the machine's active processors in every processor group
//! (`GetActiveProcessorCount`).
//!
//! # Why `unsafe` is written here
//!
//! Asking is a foreign call, and a foreign call is `unsafe`. So this file is
//! compiled only on Windows, waived by exactly one attribute, on `mod
//! process_cpus_windows` in the crate root, and `cargo xtask unsafe-fence`
//! lets it write the keyword and nothing else it refuses: it declares no
//! foreign interface of its own (every call is `windows-sys`'s, Microsoft's
//! own bindings), exports nothing and lays out no type. It takes no input,
//! and numbers leave it. Every block says why its call is sound, and
//! `clippy::undocumented_unsafe_blocks` refuses one that does not. Its tests
//! make job objects that cap a child process's CPUs and put the child in
//! them, through the same bindings, so the limits it reads are ones real
//! jobs set.

#![deny(clippy::undocumented_unsafe_blocks)]

use windows_sys::Win32::System::JobObjects::{
    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_CPU_RATE_CONTROL_MIN_MAX_RATE,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JobObjectCpuRateControlInformation, QueryInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    ALL_PROCESSOR_GROUPS, GetActiveProcessorCount, GetCurrentProcess, GetProcessAffinityMask,
};

/// The CPUs this process's affinity mask lets it run on, or `None` where
/// Windows gives no mask: the call failed, or the process's threads run in
/// more than one processor group, for which Windows reports a mask of 0.
pub(crate) fn affinity_cpus() -> Option<usize> {
    let mut process_mask: usize = 0;
    let mut system_mask: usize = 0;
    // SAFETY: GetCurrentProcess takes no argument and returns this process's
    // pseudo-handle, a constant that is valid for the life of the process and
    // is never closed.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `process` is this process's pseudo-handle, which carries every
    // access right, the query right the call needs among them. Both masks are
    // live usizes the call writes, one each, and it keeps no pointer.
    let answered = unsafe { GetProcessAffinityMask(process, &raw mut process_mask, &raw mut system_mask) };
    if answered == 0 || process_mask == 0 {
        return None;
    }
    usize::try_from(process_mask.count_ones()).ok()
}

/// The CPU rate cap of the job object this process is in, in ten-thousandths
/// of the machine's processor cycles, which every process in the job shares:
/// its rate where it caps the rate hard, or its maximum where it sets a
/// minimum and a maximum. `None` where the process is in no job, the job caps
/// no rate or weighs its rate against other jobs' (a share of what is left,
/// not a cap), or Windows did not answer. Where jobs nest, the job asked
/// about is the one the process is in directly.
pub(crate) fn job_cpu_rate() -> Option<u32> {
    let size = u32::try_from(size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>()).ok()?;
    let mut info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
    // SAFETY: a null job handle asks about the job this process is in, the
    // innermost where jobs nest, as the call documents. `info` is a live
    // JOBOBJECT_CPU_RATE_CONTROL_INFORMATION of `size` bytes, the structure
    // the class JobObjectCpuRateControlInformation names, and the call is
    // told that size; it writes at most that many bytes. The length it wrote
    // is not asked for, a null pointer the call allows. It keeps no pointer.
    let answered = unsafe {
        QueryInformationJobObject(
            std::ptr::null_mut(),
            JobObjectCpuRateControlInformation,
            (&raw mut info).cast(),
            size,
            std::ptr::null_mut(),
        )
    };
    let flags = info.ControlFlags;
    if answered == 0 || flags & JOB_OBJECT_CPU_RATE_CONTROL_ENABLE == 0 {
        return None;
    }
    let rate = if flags & JOB_OBJECT_CPU_RATE_CONTROL_MIN_MAX_RATE != 0 {
        // SAFETY: every member of the union is plain integers, so reading
        // any of them reads initialised bytes: the call's, or the zeroes the
        // structure started as. The flag says this is the member it wrote.
        u32::from(unsafe { info.Anonymous.Anonymous.MaxRate })
    } else if flags & JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP != 0 {
        // SAFETY: as above; the flag says the rate is the member it wrote.
        unsafe { info.Anonymous.CpuRate }
    } else {
        return None;
    };
    (1..=10_000).contains(&rate).then_some(rate)
}

/// The machine's active processors in every processor group: what a job's
/// CPU rate is a share of. `None` if Windows did not answer.
pub(crate) fn processors() -> Option<usize> {
    // SAFETY: the call takes a group number by value, ALL_PROCESSOR_GROUPS
    // asking for every group's processors, and touches no memory of the
    // caller's.
    let active = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };
    usize::try_from(active).ok().filter(|&n| n > 0)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
        JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_CPU_RATE_CONTROL_MIN_MAX_RATE,
        JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED, JOB_OBJECT_LIMIT_AFFINITY, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0_0, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation, SetInformationJobObject,
    };

    /// Set in the child this test starts: which half of it this process is.
    const CHILD: &str = "ENGRAM_TEST_JOB_CPUS_CHILD";

    /// How a job confines the processes in it.
    #[derive(Clone, Copy, Debug)]
    enum Limit {
        /// A hard cap on its CPU rate, in ten-thousandths of the machine.
        HardCap(u32),
        /// A minimum and a maximum CPU rate, the maximum a hard cap too.
        MinMax(u16, u16),
        /// A weight against other jobs': a share of what is left, no cap.
        Weight(u32),
        /// An affinity limit: the processors its processes may run on.
        Affinity(usize),
        /// An affinity limit and a hard cap on its CPU rate, both.
        AffinityAndCap(usize, u32),
    }

    /// A job object's CPU limits confine the process in it as its cgroup's
    /// quota and cpuset do on Linux: a hard cap on its CPU rate, or the
    /// maximum of a minimum and a maximum, is that share of the machine's
    /// processors, rounded down and at least one; a weight caps nothing; an affinity limit is
    /// the processors it names; and where a job sets both, the smaller
    /// confines it. A container runtime or a service manager sets them, and a
    /// process cannot be taken out of its job, so each case is a child
    /// process, this test run again, put in a job of its own before it reads.
    /// The rates are chosen for two CPUs of this machine's, so they need a
    /// machine of three or more.
    #[test]
    fn a_job_objects_cpu_limits_confine_the_process_in_it() {
        if std::env::var_os(CHILD).is_some() {
            // Read only once the parent says this process is in its job.
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).expect("the parent says when this process is in its job");
            println!("CHILD cpus {}", crate::available_cpus());
            println!("CHILD workers {}", crate::default_workers());
            return;
        }
        let machine = super::processors().expect("Windows says how many processors the machine has");
        let mask = super::affinity_cpus().expect("this process runs in one processor group, so it has a mask");
        if machine < 3 || mask < 3 {
            println!("{machine} processor(s), {mask} in this process's mask: two would not confine it; nothing tested");
            return;
        }
        // Two CPUs' share of the machine, in ten-thousandths, rounded up so
        // that rounding it back down, as the count does, is two again: 625 of
        // 32 processors, 6,667 of 3.
        let two = u32::try_from(20_000usize.div_ceil(machine)).expect("a share below 10,000");
        let max_two = u16::try_from(two).expect("a share below 10,000");
        // CPUs 0, 1 and 2.
        let three = 0b111usize;
        let cases = [
            (Limit::HardCap(two), 2),
            // Windows refuses a minimum of 0 as an incorrect parameter.
            (Limit::MinMax(1, max_two), 2),
            (Limit::Weight(5), mask),
            (Limit::Affinity(three), 3),
            (Limit::AffinityAndCap(three, two), 2),
        ];
        for (limit, expected) in cases {
            let said = in_a_job(limit);
            for what in ["cpus", "workers"] {
                assert!(
                    said.lines().any(|l| l.trim_end().ends_with(&format!("CHILD {what} {expected}"))),
                    "a child in a job with the CPU limit {limit:?}, on a machine of {machine} processors, should \
                     have counted {expected} for its {what}; it said:\n{said}"
                );
            }
        }
    }

    /// Run this test again in a child process put in a new job object with
    /// `limit`, and return what the child printed.
    fn in_a_job(limit: Limit) -> String {
        // SAFETY: no security attributes and no name, both null pointers the
        // call allows: an anonymous job only this test holds a handle to.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        assert!(!job.is_null(), "no job object was made: {}", std::io::Error::last_os_error());
        match limit {
            Limit::HardCap(rate) => set_rate(job, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, |info| {
                info.Anonymous.CpuRate = rate;
            }),
            Limit::MinMax(min, max) => set_rate(job, JOB_OBJECT_CPU_RATE_CONTROL_MIN_MAX_RATE, |info| {
                info.Anonymous.Anonymous = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0_0 {
                    MinRate: min,
                    MaxRate: max,
                };
            }),
            Limit::Weight(weight) => set_rate(job, JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED, |info| {
                info.Anonymous.Weight = weight;
            }),
            Limit::Affinity(mask) => set_affinity(job, mask),
            Limit::AffinityAndCap(mask, rate) => {
                set_affinity(job, mask);
                set_rate(job, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, |info| info.Anonymous.CpuRate = rate);
            }
        }
        let mut child = std::process::Command::new(std::env::current_exe().expect("this test's own executable"))
            .args([
                "--exact",
                "process_cpus_windows::tests::a_job_objects_cpu_limits_confine_the_process_in_it",
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env(CHILD, "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("the child starts");
        // SAFETY: `job` is the live handle made above, and the child's handle
        // is the standard library's, live while `child` is, with every access
        // right a process handle has (it made the process), so with the quota
        // and terminate rights the call needs. It keeps no pointer.
        let assigned = unsafe { AssignProcessToJobObject(job, child.as_raw_handle()) };
        let assigned = if assigned == 0 {
            let e = std::io::Error::last_os_error();
            let _ = child.kill();
            Err(e)
        } else {
            Ok(())
        };
        // The child reads once this line arrives, and not before: so it reads
        // inside its job.
        let _ = child.stdin.take().expect("the child's input").write_all(b"in the job\n");
        let out = child.wait_with_output().expect("the child ends");
        // SAFETY: `job` is the handle made above, closed once, here; its
        // process has ended, and nothing else holds it.
        unsafe { CloseHandle(job) };
        if let Err(e) = assigned {
            panic!("the child was not put in its job: {e}");
        }
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "the child failed:\n{said}\n{}", String::from_utf8_lossy(&out.stderr));
        said
    }

    /// Set `job`'s CPU rate control: enabled, with `flags`, its rate, its
    /// minimum and maximum or its weight written by `set`.
    fn set_rate(job: HANDLE, flags: u32, set: impl FnOnce(&mut JOBOBJECT_CPU_RATE_CONTROL_INFORMATION)) {
        let mut info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
            ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | flags,
            ..JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default()
        };
        set(&mut info);
        let size = u32::try_from(size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>()).expect("a small structure");
        // SAFETY: `job` is a live handle the caller made. `info` is a live
        // JOBOBJECT_CPU_RATE_CONTROL_INFORMATION of `size` bytes, the
        // structure the class JobObjectCpuRateControlInformation names, and
        // the call is told that size; it reads that many bytes and keeps no
        // pointer.
        let answered =
            unsafe { SetInformationJobObject(job, JobObjectCpuRateControlInformation, (&raw const info).cast(), size) };
        assert_ne!(
            answered,
            0,
            "the job's CPU rate control ({:#x}) was not set: {}",
            info.ControlFlags,
            std::io::Error::last_os_error()
        );
    }

    /// Set `job`'s affinity limit: the processors of `mask`.
    fn set_affinity(job: HANDLE, mask: usize) {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_AFFINITY;
        limits.BasicLimitInformation.Affinity = mask;
        let size = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).expect("a small structure");
        // SAFETY: `job` is a live handle the caller made. `limits` is a live
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION of `size` bytes, the structure
        // the class JobObjectExtendedLimitInformation names, and the call is
        // told that size; it reads that many bytes and keeps no pointer.
        let answered =
            unsafe { SetInformationJobObject(job, JobObjectExtendedLimitInformation, (&raw const limits).cast(), size) };
        assert_ne!(answered, 0, "the job's affinity was not set: {}", std::io::Error::last_os_error());
    }
}
