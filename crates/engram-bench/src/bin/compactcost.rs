#![allow(clippy::disallowed_methods)]
//! `compactcost` — what ONE paged compaction costs, measured with nothing
//! else running.
//!
//! # Why
//!
//! Under the soak of 2026-09-29 (SF3 paged, 32 clients writing) a compaction
//! took 401–447 s, back to back, and each rewrote the whole 13.7 GB store to
//! fold in 0.24–0.92 GB of new segments. That time mixes three things: the
//! merge itself, the derived bases the server emits from it, and contention
//! with the load. This runs the plain merge (`Store::compact_paged_to_dir`, no
//! observer) on a COPY of such a directory, alone, and reports:
//!
//! - wall time and process CPU time (user + system): CPU close to wall means
//!   the merge is compute-bound, and more disk will not help;
//! - peak memory: the streamed writer holds one chunk and the sparse index,
//!   where the old one held the whole merged segment;
//! - bytes in and bytes out.
//!
//! # Usage
//!
//! ```text
//! compactcost DIR [--cache-mb N]
//! ```
//!
//! `DIR` is compacted IN PLACE: pass a copy. The default cache is 8,192 MiB,
//! the server's paged cache on the bench rig. The peak is of the figure the
//! server's memory governor holds to its ceiling, read through the server's
//! own reader, and named as it names it: the peak resident set on Linux
//! (`VmHWM`), the peak commit charge on Windows (`peak-private-commit`) and
//! the lifetime peak physical footprint on macOS (`peak-phys-footprint`).
//! Where the platform keeps no peak (a `/proc/self/status` with no `VmHWM`,
//! as gVisor's), the peak prints as unknown. The CPU figure is Linux's only
//! (`/proc/self/stat`); elsewhere it prints as unknown.

// The production allocator, as `engram-server` builds it on musl.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::path::{Path, PathBuf};
use std::time::Instant;

use engram_store::Store;

fn segment_bytes(dir: &Path) -> (usize, u64) {
    let mut n = 0usize;
    let mut bytes = 0u64;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("seg-") && name.ends_with(".seg") {
                n += 1;
                bytes += e.metadata().map_or(0, |m| m.len());
            }
        }
    }
    (n, bytes)
}

/// Process CPU seconds (user + system) from `/proc/self/stat`, at the usual
/// 100 ticks a second.
fn cpu_secs() -> Option<f64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // Fields after the command name, which is parenthesised and may hold
    // spaces: utime and stime are the 12th and 13th of those.
    let rest = &stat[stat.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    let utime: f64 = f.get(11)?.parse().ok()?;
    let stime: f64 = f.get(12)?.parse().ok()?;
    Some((utime + stime) / 100.0)
}

/// This process's peak memory in MiB, and the name of the figure: the most
/// the figure the server's memory governor reads has been, through the
/// server's own reader (`engram_server::process_memory_peak_bytes`). `None`
/// where the server keeps no peak, and then the peak prints as unknown.
fn peak_mib() -> Option<(u64, &'static str)> {
    let (bytes, figure) = engram_server::process_memory_peak_bytes()?;
    Some((u64::try_from(bytes).ok()? >> 20, figure))
}

/// A peak as the report prints it: MiB and the figure's name, or unknown.
fn show_peak(peak: Option<(u64, &'static str)>) -> String {
    peak.map_or_else(|| "unknown".to_string(), |(mib, figure)| format!("{mib} MiB ({figure})"))
}

fn show(v: Option<f64>) -> String {
    v.map_or_else(|| "unknown".to_string(), |x| format!("{x:.1}"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(dir) = args.first().filter(|a| !a.starts_with("--")).map(PathBuf::from) else {
        eprintln!("usage: compactcost DIR [--cache-mb N]   (DIR is compacted in place: pass a copy)");
        std::process::exit(2);
    };
    let cache_mb: usize = args
        .windows(2)
        .find(|w| w[0] == "--cache-mb")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(8192);

    let (segs_in, bytes_in) = segment_bytes(&dir);
    let t_open = Instant::now();
    engram_graph::Graph::give_the_store_its_keys();
    let (store, cache) = match Store::open_paged_dir(&dir, cache_mb << 20) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[compactcost] open {}: {e}", dir.display());
            std::process::exit(1);
        }
    };
    let open_ms = t_open.elapsed().as_millis();
    let peak_open = peak_mib();
    eprintln!(
        "[compactcost] opened {} in {open_ms} ms: {segs_in} segment(s), {bytes_in} byte(s), \
         cache {cache_mb} MiB, peak memory {}",
        dir.display(),
        show_peak(peak_open)
    );

    let cpu0 = cpu_secs();
    let t = Instant::now();
    let result = store.compact_paged_to_dir(&dir, &cache);
    let wall = t.elapsed().as_secs_f64();
    let cpu = cpu_secs().zip(cpu0).map(|(b, a)| b - a);
    let (segs_out, bytes_out) = segment_bytes(&dir);
    match result {
        Ok((retired, dropped)) => {
            let mb_s = bytes_out as f64 / (1u64 << 20) as f64 / wall.max(1e-9);
            println!(
                "[compactcost] compacted in {wall:.1} s (cpu {} s, {mb_s:.1} MiB/s out): \
                 {segs_in} -> {segs_out} segment(s), {bytes_in} -> {bytes_out} byte(s), \
                 {retired} version(s) retired, {dropped} key(s) dropped, peak memory {} \
                 (after open {})",
                show(cpu),
                show_peak(peak_mib()),
                show_peak(peak_open),
            );
        }
        Err(e) => {
            eprintln!("[compactcost] compaction FAILED after {wall:.1} s: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    /// Whether the platform keeps a peak: Windows and macOS do, and Linux
    /// does in `/proc/self/status`'s `VmHWM`. A Linux ABI whose status file
    /// has no `VmHWM`, as gVisor's has not, keeps none, and the server
    /// reports none there.
    fn the_platform_keeps_a_peak() -> bool {
        cfg!(any(windows, target_os = "macos"))
            || std::fs::read_to_string("/proc/self/status").is_ok_and(|s| s.lines().any(|l| l.starts_with("VmHWM:")))
    }

    /// The peak is read wherever the server reads the process's memory and
    /// the platform keeps a peak, on Windows and macOS as on Linux, and it is
    /// at least the figure the server governs by now: a peak is the most that
    /// figure has been. It is named as the server names it, so a report says
    /// which peak it is.
    #[test]
    fn the_peak_is_read_wherever_the_server_reads_the_processs_memory() {
        let now = engram_server::process_memory_bytes();
        let peak = super::peak_mib();
        let keeps = the_platform_keeps_a_peak();
        assert_eq!(
            peak.is_some(),
            now.is_some() && keeps,
            "the server reads this process's memory ({now:?}) and the platform keeps a peak ({keeps}), so its \
             peak is read too (it read {peak:?})"
        );
        if let (Some((peak, named)), Some((bytes, figure))) = (peak, now) {
            assert!(
                peak >= (bytes >> 20) as u64,
                "the peak, {peak} MiB, is below the {figure} figure the server reads now, {} MiB",
                bytes >> 20
            );
            assert_eq!(Some(named), engram_server::process_memory_peak_bytes().map(|(_, n)| n));
        }
    }
}
