//! Windows' answers to the memory governor's two questions.
//!
//! How much memory the system holds against this process: its private
//! commit, `PrivateUsage` in the counters `K32GetProcessMemoryInfo` fills:
//! what the memory manager has committed to the process alone, which the
//! system's commit limit is charged with. An allocation fails when that
//! limit is reached, and commit stays charged while Windows trims the working
//! set to the page file, so the working set can look small for a process that
//! is about to be refused memory (see `process_memory.rs` for each platform's
//! figure). The same counters keep the most it has been, `PeakPagefileUsage`,
//! the peak commit charge, which a measurement reports as its peak.
//!
//! How much memory the process may use, the ceiling's default: the memory
//! limit of the job object the process is in, which `QueryInformationJobObject`
//! reports, else the machine's physical memory, which `GlobalMemoryStatusEx`
//! reports. A job object is Windows' cgroup: container runtimes and service
//! managers put a process in one to bound it, and its memory limits are
//! charged on commit, the figure the governor reads. Where jobs nest, the job
//! reported is the one the process is in directly, and no call reports a job
//! enclosing it, so `IsProcessInJob` says whether one may: the process is in
//! a job at all.
//!
//! # Why `unsafe` is written here
//!
//! Asking is a foreign call, and a foreign call is `unsafe`. So this file is
//! compiled only on Windows, waived by exactly one attribute, on `mod
//! process_memory_windows` in the crate root, and `cargo xtask unsafe-fence`
//! lets it write the keyword and nothing else it refuses: it declares no
//! foreign interface of its own (every call is `windows-sys`'s, Microsoft's
//! own bindings), exports nothing and lays out no type. It takes no input,
//! and numbers leave it. Every block says why its call is sound, and
//! `clippy::undocumented_unsafe_blocks` refuses one that does not. Its tests
//! make job objects, one nested in another too, and put a child process in
//! them, through the same bindings, so the limits it reads are ones real
//! jobs set.

#![deny(clippy::undocumented_unsafe_blocks)]

use windows_sys::Win32::System::JobObjects::{
    IsProcessInJob, JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, QueryInformationJobObject,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// This process's private commit in bytes, or `None` if Windows did not
/// answer.
pub(crate) fn private_commit() -> Option<usize> {
    counters().map(|c| c.PrivateUsage)
}

/// The most this process's commit charge has been in its life, in bytes:
/// `PeakPagefileUsage`, since the commit charge is the private commit, which
/// the same counters report as `PagefileUsage` too. `None` if Windows did
/// not answer.
pub(crate) fn peak_private_commit() -> Option<usize> {
    counters().map(|c| c.PeakPagefileUsage)
}

/// The memory counters Windows keeps for this process, or `None` if it did
/// not answer.
fn counters() -> Option<PROCESS_MEMORY_COUNTERS_EX> {
    let size = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).ok()?;
    let mut counters = PROCESS_MEMORY_COUNTERS_EX {
        cb: size,
        ..PROCESS_MEMORY_COUNTERS_EX::default()
    };
    // SAFETY: GetCurrentProcess takes no argument and returns this process's
    // pseudo-handle, a constant that is valid for the life of the process and
    // is never closed.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `counters` is a live PROCESS_MEMORY_COUNTERS_EX of `size`
    // bytes, and the call is told that size, both as its argument and in
    // `cb`. The extended counters begin with every field of
    // PROCESS_MEMORY_COUNTERS, and passing them through that pointer type
    // with the larger size is how Windows documents asking for them. The
    // call writes at most `size` bytes and keeps no pointer.
    let answered = unsafe {
        K32GetProcessMemoryInfo(process, (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>(), size)
    };
    (answered != 0).then_some(counters)
}

/// The memory limits of the job object this process is in, in bytes: its
/// limit on this process's commit (`ProcessMemoryLimit`) and its limit on
/// the commit of every process in the job together (`JobMemoryLimit`), each
/// `None` where the job does not set it. Both `None` where the process is in
/// no job, or Windows did not answer. Where jobs nest, the job asked about
/// is the one the process is in directly.
pub(crate) fn job_memory_limits() -> (Option<u64>, Option<u64>) {
    let Ok(size) = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()) else {
        return (None, None);
    };
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // SAFETY: a null job handle asks about the job this process is in, the
    // innermost where jobs nest, as the call documents. `info` is a live
    // JOBOBJECT_EXTENDED_LIMIT_INFORMATION of `size` bytes, the structure the
    // class JobObjectExtendedLimitInformation names, and the call is told
    // that size; it writes at most that many bytes. The length it wrote is
    // not asked for, a null pointer the call allows. It keeps no pointer.
    let answered = unsafe {
        QueryInformationJobObject(
            std::ptr::null_mut(),
            JobObjectExtendedLimitInformation,
            (&raw mut info).cast(),
            size,
            std::ptr::null_mut(),
        )
    };
    if answered == 0 {
        return (None, None);
    }
    let flags = info.BasicLimitInformation.LimitFlags;
    let set = |flag, limit: usize| u64::try_from(limit).ok().filter(|&b| flags & flag != 0 && b > 0);
    (
        set(JOB_OBJECT_LIMIT_PROCESS_MEMORY, info.ProcessMemoryLimit),
        set(JOB_OBJECT_LIMIT_JOB_MEMORY, info.JobMemoryLimit),
    )
}

/// Whether this process is in a job object, directly or through jobs nested
/// in one another: where a job enclosing the one [`job_memory_limits`] reads
/// may set a lower limit, which no call reports. `false` if Windows did not
/// answer.
pub(crate) fn in_a_job() -> bool {
    let mut result: windows_sys::core::BOOL = 0;
    // SAFETY: GetCurrentProcess takes no argument and returns this process's
    // pseudo-handle, a constant that is valid for the life of the process and
    // is never closed.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `process` is this process's pseudo-handle, which carries every
    // access right, the query right the call needs among them. A null job
    // handle asks whether the process is in any job, as the call documents.
    // `result` is a live BOOL the call writes, and it keeps no pointer.
    let answered = unsafe { IsProcessInJob(process, std::ptr::null_mut(), &raw mut result) };
    answered != 0 && result != 0
}

/// The machine's physical memory in bytes (`ullTotalPhys`): what Windows has
/// to give, as Task Manager shows it. `None` if Windows did not answer.
pub(crate) fn physical_memory() -> Option<u64> {
    let size = u32::try_from(size_of::<MEMORYSTATUSEX>()).ok()?;
    let mut status = MEMORYSTATUSEX {
        dwLength: size,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: `status` is a live MEMORYSTATUSEX whose `dwLength` is its size,
    // as the call requires before it writes the structure. It writes that
    // structure and keeps no pointer.
    let answered = unsafe { GlobalMemoryStatusEx(&raw mut status) };
    (answered != 0 && status.ullTotalPhys > 0).then_some(status.ullTotalPhys)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    /// Set in the child this test starts: which half of it this process is.
    const CHILD: &str = "ENGRAM_TEST_JOB_MEMORY_CHILD";

    const GIB: usize = 1 << 30;

    /// A job's limits: its limit flags, its limit on a process's commit and
    /// its limit on the whole job's commit, in bytes.
    type Limits = (JOB_OBJECT_LIMIT, usize, usize);

    /// A job object's memory limit is the default ceiling, as a cgroup's is
    /// on Linux: the limit on this process's commit, the limit on the whole
    /// job's, and the smaller of the two where both are set. A container
    /// runtime or a service manager sets one, and a process cannot be taken
    /// out of its job, so each case is a child process, this test run again,
    /// put in a job of its own before it reads. Where jobs nest, as under
    /// `cargo test`'s own job, the child reads the one it is in directly.
    #[test]
    fn a_job_objects_memory_limit_is_the_default_ceiling() {
        if std::env::var_os(CHILD).is_some() {
            // Read only once the parent says this process is in its job.
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).expect("the parent says when this process is in its job");
            match crate::process_memory::ceiling() {
                Some((bytes, source)) => println!("CHILD ceiling {bytes} {source}"),
                None => println!("CHILD ceiling none"),
            }
            return;
        }
        let cases: [(JOB_OBJECT_LIMIT, usize, usize, String); 3] = [
            (JOB_OBJECT_LIMIT_PROCESS_MEMORY, 3 * GIB, 0, format!("{} job object:ProcessMemoryLimit", 3 * GIB)),
            (JOB_OBJECT_LIMIT_JOB_MEMORY, 0, 5 * GIB, format!("{} job object:JobMemoryLimit", 5 * GIB)),
            (
                JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY,
                6 * GIB,
                4 * GIB,
                format!("{} job object:JobMemoryLimit", 4 * GIB),
            ),
        ];
        for (flags, process, job, expected) in cases {
            let said = in_a_new_job(flags, process, job);
            assert!(
                said.lines().any(|l| l.trim_end().ends_with(&format!("CHILD ceiling {expected}"))),
                "a child in a job with flags {flags:#x}, a process limit of {process} and a job limit of {job} \
                 should have read the ceiling {expected}; it said:\n{said}"
            );
        }
    }

    /// Where jobs nest, as when a container's job holds a service manager's
    /// or `cargo`'s, Windows reports the limits of the job a process is in
    /// directly and of no job enclosing it, so an enclosing job's lower limit
    /// cannot be the default ceiling. `QueryInformationJobObject` asked with a
    /// null handle reads the innermost job, as it documents. No documented
    /// call names the job that encloses it, and `GlobalMemoryStatusEx`
    /// reports the machine's whatever the jobs set: its commit limit
    /// (`ullTotalPageFile`), documented as the system's or the process's
    /// whichever is smaller, was the system's 166 GiB under a direct job's
    /// 3 GiB limit, on Windows 11 build 26200, while the process could commit
    /// 2.9 GiB. So the server says what it cannot read, beside the default
    /// ceiling and beside the row budget sized from the same figure, for a
    /// process in a job: a job enclosing it may set a lower limit. The
    /// boot's two lines name what to set under one: `--memory-max-mb`,
    /// which the row budget follows, or `--row-budget`. An embedded
    /// database runs no governor and has no such flag, so the row budget's
    /// account it reports names `budget_memory_mb`, which every budget sized
    /// from memory follows, or the row budget, and no flag of the binary's.
    /// Each case is a child process put in a job with a 3 GiB job limit and
    /// then in a job nested in it: one that sets no limit, so the machine's
    /// memory is read, and one that sets a higher limit on the process,
    /// which is read.
    #[test]
    fn under_nested_jobs_the_ceiling_says_an_enclosing_jobs_limit_is_unread() {
        if std::env::var_os(CHILD).is_some() {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).expect("the parent says when this process is in its jobs");
            match crate::process_memory::ceiling() {
                Some((bytes, source)) => println!("CHILD ceiling {bytes} {source}"),
                None => println!("CHILD ceiling none"),
            }
            println!("CHILD account {}", crate::resolve_memory_max(None).1);
            println!("CHILD row budget {}", crate::resolve_row_budget(None, None).1);
            println!("CHILD embedded row budget {}", crate::auto_row_budget(None).1);
            return;
        }
        let physical = super::physical_memory().expect("Windows says how much physical memory the machine has");
        let outer = (JOB_OBJECT_LIMIT_JOB_MEMORY, 0, 3 * GIB);
        let cases: [([Limits; 2], String); 2] = [
            ([outer, (0, 0, 0)], format!("{physical} physical memory:GlobalMemoryStatusEx")),
            (
                [outer, (JOB_OBJECT_LIMIT_PROCESS_MEMORY, 6 * GIB, 0)],
                format!("{} job object:ProcessMemoryLimit", 6 * GIB),
            ),
        ];
        for (jobs, expected) in cases {
            let said = in_jobs(&jobs, "under_nested_jobs_the_ceiling_says_an_enclosing_jobs_limit_is_unread");
            assert!(
                said.lines().any(|l| l.trim_end().ends_with(&format!("CHILD ceiling {expected}"))),
                "a child in a job nested in one with a 3 GiB job limit, the inner with limits {:?}, should have \
                 read the ceiling {expected}, the inner job's or the machine's; it said:\n{said}",
                jobs[1]
            );
            let line = |what: &str| {
                said.lines()
                    .find_map(|l| l.trim_end().split_once(&format!("CHILD {what} ")).map(|(_, a)| a.to_string()))
                    .unwrap_or_else(|| panic!("the child gave no account of its {what}; it said:\n{said}"))
            };
            let account = line("account");
            assert!(
                account.contains("a job enclosing it") && account.contains("--memory-max-mb"),
                "a process in a job is told that a job enclosing it may set a lower limit, which Windows does not \
                 report and --memory-max-mb must name; the account of its default ceiling said: {account}"
            );
            let rows = line("row budget");
            assert!(
                rows.contains("a job enclosing it") && rows.contains("--memory-max-mb") && rows.contains("--row-budget"),
                "the server's row budget is sized from the figure Windows reports, so its account says too that a \
                 job enclosing the process may set a lower limit, under which --memory-max-mb, which the budget \
                 follows, or --row-budget is set; it said: {rows}"
            );
            let embedded = line("embedded row budget");
            assert!(
                embedded.contains("a job enclosing it")
                    && embedded.contains("set budget_memory_mb")
                    && embedded.contains("set the row budget")
                    && !embedded.contains("--memory-max-mb"),
                "an embedded database's row budget, its one bound on a statement's memory, says that a job \
                 enclosing the process may set a lower limit, under which budget_memory_mb, which every budget \
                 sized from memory follows, or its row budget is set, and names no flag of the binary's; it said: \
                 {embedded}"
            );
        }
    }

    /// Run this test again in a child process put in a new job object with
    /// these limits, and return what the child printed.
    fn in_a_new_job(flags: JOB_OBJECT_LIMIT, process: usize, job_limit: usize) -> String {
        in_jobs(&[(flags, process, job_limit)], "a_job_objects_memory_limit_is_the_default_ceiling")
    }

    /// Run the test `name` of this module again in a child process put in a
    /// new job object for each of `jobs`, each with its limit flags, its
    /// process limit and its job limit, in order: each job after the first
    /// is nested in the one before it, as Windows nests a job a process
    /// already in a job is put in. Return what the child printed.
    fn in_jobs(jobs: &[Limits], name: &str) -> String {
        let handles: Vec<_> = jobs
            .iter()
            .map(|&(flags, process, job_limit)| {
                // SAFETY: no security attributes and no name, both null
                // pointers the call allows: an anonymous job only this test
                // holds a handle to.
                let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
                assert!(!job.is_null(), "no job object was made: {}", std::io::Error::last_os_error());
                let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                limits.BasicLimitInformation.LimitFlags = flags;
                limits.ProcessMemoryLimit = process;
                limits.JobMemoryLimit = job_limit;
                let size =
                    u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).expect("a small structure");
                // SAFETY: `job` is the live handle made above. `limits` is a
                // live JOBOBJECT_EXTENDED_LIMIT_INFORMATION of `size` bytes,
                // the structure the class JobObjectExtendedLimitInformation
                // names, and the call is told that size; it reads that many
                // bytes and keeps no pointer.
                let set = unsafe {
                    SetInformationJobObject(job, JobObjectExtendedLimitInformation, (&raw const limits).cast(), size)
                };
                assert_ne!(set, 0, "the job's limits were not set: {}", std::io::Error::last_os_error());
                job
            })
            .collect();
        let mut child = std::process::Command::new(std::env::current_exe().expect("this test's own executable"))
            .args(["--exact", &format!("process_memory_windows::tests::{name}"), "--nocapture", "--test-threads", "1"])
            .env(CHILD, "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("the child starts");
        let mut assigned = Ok(());
        for &job in &handles {
            // SAFETY: `job` is a live handle made above, and the child's
            // handle is the standard library's, live while `child` is, with
            // every access right a process handle has (it made the process),
            // so with the quota and terminate rights the call needs. It keeps
            // no pointer.
            if unsafe { AssignProcessToJobObject(job, child.as_raw_handle()) } == 0 {
                assigned = Err(std::io::Error::last_os_error());
                let _ = child.kill();
                break;
            }
        }
        // The child reads once this line arrives, and not before: so it reads
        // inside its jobs.
        let _ = child.stdin.take().expect("the child's input").write_all(b"in the job\n");
        let out = child.wait_with_output().expect("the child ends");
        for job in handles {
            // SAFETY: `job` is a handle made above, closed once, here; its
            // process has ended, and nothing else holds it.
            unsafe { CloseHandle(job) };
        }
        if let Err(e) = assigned {
            panic!("the child was not put in its jobs: {e}");
        }
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "the child failed:\n{said}\n{}", String::from_utf8_lossy(&out.stderr));
        said
    }
}
