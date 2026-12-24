//! macOS's answers to the memory governor's two questions.
//!
//! How much memory the system holds against this process: its physical
//! footprint, `ri_phys_footprint` in what `proc_pid_rusage` reports: the
//! figure the kernel's memory-pressure killer (jetsam) weighs, and Activity
//! Monitor shows as a process's memory. It counts the process's compressed
//! pages, which its resident size does not, so the resident size understates
//! a process under memory pressure (see `process_memory.rs` for each
//! platform's figure). The newer form of the same usage, `rusage_info_v4`,
//! which macOS reports from 10.14 on, keeps the most it has been,
//! `ri_lifetime_max_phys_footprint`, which a measurement reports as its peak.
//!
//! How much memory the process may use, the ceiling's default: the machine's
//! physical memory, `hw.memsize`, which `sysctlbyname` reports. macOS bounds
//! no process below the machine as a cgroup or a job object does.
//!
//! # Why `unsafe` is written here
//!
//! Asking is a foreign call, and a foreign call is `unsafe`. So this file is
//! compiled only on macOS, waived by exactly one attribute, on `mod
//! process_memory_macos` in the crate root, and `cargo xtask unsafe-fence`
//! lets it write the keyword and nothing else it refuses: it declares no
//! foreign interface of its own (both calls are `libc`'s, the Rust project's
//! own bindings), exports nothing and lays out no type. It takes no input,
//! and numbers leave it. Each block says why its call is sound, and
//! `clippy::undocumented_unsafe_blocks` refuses one that does not. It names
//! nothing of this crate's, so it can be type-checked for both Apple targets
//! on a host that cannot build the crate for them.

#![deny(clippy::undocumented_unsafe_blocks)]

/// This process's physical footprint in bytes, or `None` if macOS did not
/// answer.
pub(crate) fn physical_footprint() -> Option<usize> {
    let pid = libc::c_int::try_from(std::process::id()).ok()?;
    let mut usage = libc::rusage_info_v0 {
        ri_uuid: [0; 16],
        ri_user_time: 0,
        ri_system_time: 0,
        ri_pkg_idle_wkups: 0,
        ri_interrupt_wkups: 0,
        ri_pageins: 0,
        ri_wired_size: 0,
        ri_resident_size: 0,
        ri_phys_footprint: 0,
        ri_proc_start_abstime: 0,
        ri_proc_exit_abstime: 0,
    };
    // SAFETY: `usage` is a live rusage_info_v0, the structure the flavour
    // RUSAGE_INFO_V0 names, so the call writes exactly that structure into
    // it. The pointer's type is the C declaration's (`rusage_info_t *`, where
    // `rusage_info_t` is `void *`); the call reads it as a pointer to the
    // flavour's structure, as every caller of it passes one, and keeps no
    // pointer. `pid` is this process's own.
    let failed = unsafe {
        libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V0, (&raw mut usage).cast::<libc::rusage_info_t>())
    };
    if failed != 0 {
        return None;
    }
    usize::try_from(usage.ri_phys_footprint).ok()
}

/// The most this process's physical footprint has been in its life, in
/// bytes, or `None` if macOS did not answer, as before 10.14, which reports
/// no `rusage_info_v4`.
pub(crate) fn peak_physical_footprint() -> Option<usize> {
    let pid = libc::c_int::try_from(std::process::id()).ok()?;
    // SAFETY: rusage_info_v4 is integers and an array of bytes, for each of
    // which all zeroes is a value, so a zeroed one is a valid one.
    let mut usage: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: `usage` is a live rusage_info_v4, the structure the flavour
    // RUSAGE_INFO_V4 names, so the call writes exactly that structure into
    // it. The pointer's type is the C declaration's, as above, and the call
    // keeps no pointer. `pid` is this process's own.
    let failed = unsafe {
        libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, (&raw mut usage).cast::<libc::rusage_info_t>())
    };
    if failed != 0 {
        return None;
    }
    usize::try_from(usage.ri_lifetime_max_phys_footprint).ok()
}

/// The machine's physical memory in bytes (`hw.memsize`), or `None` if
/// macOS did not answer.
pub(crate) fn physical_memory() -> Option<u64> {
    let mut bytes: u64 = 0;
    let mut len: libc::size_t = size_of::<u64>();
    // SAFETY: the name is a C string literal, so it ends in the NUL the call
    // reads up to. `hw.memsize` is a 64-bit integer, and `bytes` is a live
    // u64 whose size `len` says, so the call writes at most that many bytes
    // into it and sets `len` to the number it wrote. No new value is given
    // (a null pointer of length 0), so nothing is written to the system. It
    // keeps no pointer.
    let failed = unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&raw mut bytes).cast::<libc::c_void>(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (failed == 0 && len == size_of::<u64>() && bytes > 0).then_some(bytes)
}
