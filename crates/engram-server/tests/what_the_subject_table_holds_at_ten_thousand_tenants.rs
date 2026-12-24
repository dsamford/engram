#![allow(clippy::disallowed_methods)]
//! What the audit subject table and its roll hold at 10,000 tenants (L-962;
//! the review of P-owner-audit-scale). `[audit] subjects_per_tenant` holds
//! each tenant to 10,000 identities by default, and nothing holds the
//! process: at 10,000 tenants that is 100 million identities. So this
//! measures what an identity costs — the table's entry and the roll's
//! digest, in the process's resident set — and what the table costs to
//! write, which the trail does whole on every pass that mints or erases a
//! subject: its encoded size and the time to encode it. At 10,000 tenants
//! with 10, 100 and 1,000 identities each; what the default allows, 10,000
//! each, is those figures times ten again, and is reported as such.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.
//! The process's memory is read as the tenancy sweep reads it, through the
//! server's own reader: the figure its memory governor holds to its ceiling
//! (`engram_server::process_memory_bytes`). The resident set on Linux, in the
//! process's own page size, the private commit on Windows and the physical
//! footprint on macOS; where the server reads none, nothing is measured. It
//! is a test of the server's for that reason: the subject table is
//! `engram-audit`'s, and that crate, below the server, cannot call its
//! reader, so a copy of its own there read the working set on Windows,
//! nothing on macOS, and pages it assumed to be 4 KiB on Linux.

// THE ALLOCATOR THE SERVER RUNS ON. What an identity costs in the process's
// memory is the allocator's as well as the table's, so on musl, where the
// server binary installs mimalloc (engram-server's Cargo.toml), it is
// measured under mimalloc too.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::sync::Arc;
use std::time::Instant;

use engram_audit::{SubjectRoll, Subjects};
use engram_crypto::DeterministicKeyRng;
use engram_key::Realm;

const TENANTS: u32 = 10_000;

/// This process's memory in KiB, and the name of the figure, through the
/// server's own reader, as the tenancy sweep reads it
/// (`engram_bench::tenancy::rss_kib`). `None` where the server reads none.
fn rss_kib() -> Option<(u64, &'static str)> {
    let (bytes, figure) = engram_server::process_memory_bytes()?;
    Some((u64::try_from(bytes).ok()? / 1024, figure))
}

/// The figure this measurement reads is the one the server's memory
/// governor holds to its ceiling, read through the server's own reader and
/// named as it names it, as the tenancy sweep's is: the resident set on
/// Linux (`statm`), the private commit on Windows (`private-commit`), the
/// physical footprint on macOS (`phys-footprint`). A reader of its own here
/// read another figure on Windows (the working set, through `tasklist`, about
/// a second a read), nothing on macOS, and on Linux pages it assumed to be
/// 4 KiB, a sixteenth of the figure under 64 KiB pages.
///
/// So the value is held as well as the name: this file's read, taken between
/// two of the server's, lies between them to within a slack of 4 MiB, while
/// 64 MiB of written memory is held so that a sixteenth of the process is
/// not inside the slack. A read whose two brackets are further apart than
/// the slack, because another test allocated meanwhile, is taken again.
#[test]
fn the_measurement_reads_the_figure_the_server_governs_by() {
    /// How far the process's memory may move across three reads taken back
    /// to back, and this file's read stray past the server's two.
    const SLACK_KIB: u64 = 4 * 1024;
    // Written, not only reserved, so every platform's figure counts it.
    let ballast = std::hint::black_box(vec![0x5au8; 64 << 20]);
    let server = engram_server::process_memory_bytes().map(|(_, figure)| figure);
    let read = rss_kib();
    assert_eq!(
        read.map(|(_, figure)| figure),
        server,
        "the measurement reads another figure of the process's memory than the server's governor does"
    );
    let Some((kib, figure)) = read else {
        return;
    };
    assert!(kib > 0, "a figure of nothing from {figure}");
    let server_kib = || {
        let (bytes, _) = engram_server::process_memory_bytes().expect("the server's reader read nothing");
        u64::try_from(bytes).expect("a process's memory fits in u64") / 1024
    };
    let mut last = None;
    for _ in 0..200 {
        let before = server_kib();
        let (kib, _) = rss_kib().expect("this file's reader read nothing");
        let after = server_kib();
        let (low, high) = (before.min(after), before.max(after));
        if high - low > SLACK_KIB {
            continue;
        }
        if kib + SLACK_KIB >= low && kib <= high + SLACK_KIB {
            return;
        }
        last = Some((before, kib, after));
    }
    drop(ballast);
    match last {
        Some((before, kib, after)) => panic!(
            "the measurement read {kib} KiB of {figure} between the server's {before} KiB and {after} KiB: it \
             reads another figure under the server's name"
        ),
        None => panic!("in 200 tries the server's two reads were never within {SLACK_KIB} KiB of each other"),
    }
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_subject_table_holds_at_ten_thousand_tenants() {
    let Some((_, figure)) = rss_kib() else {
        println!("this platform gives no resident set: nothing measured");
        return;
    };
    println!("What the audit subject table and its roll hold, {TENANTS} tenants ({figure}):");
    println!(
        "  {:>8} {:>12}  {:>12} {:>10}  {:>12} {:>10}  {:>9}",
        "each", "identities", "resident MiB", "B each", "encoded MiB", "B each", "encode ms"
    );
    let mut per_identity = Vec::new();
    for each in [10u32, 100, 1_000] {
        let rng = DeterministicKeyRng::from_seed(u64::from(each));
        let (before, _) = rss_kib().expect("the resident set");
        let roll = SubjectRoll::new(each as usize);
        let mut table = Subjects::new().with_roll(Arc::clone(&roll));
        for r in 1..=TENANTS {
            for i in 0..each {
                table
                    .pseudonym(Realm(r), "https://idp.example", &format!("user-{i:08}@tenant-{r}.example"), &rng)
                    .expect("a pseudonym");
            }
        }
        let (after, _) = rss_kib().expect("the resident set");
        let identities = u64::from(TENANTS) * u64::from(each);
        assert_eq!(roll.held(Realm(1)), each as usize, "the roll did not count realm 1's identities");
        let started = Instant::now();
        let encoded = table.encode();
        let encode_ms = started.elapsed().as_secs_f64() * 1e3;
        let resident = (after.saturating_sub(before) * 1024) as f64;
        per_identity.push(resident / identities as f64);
        println!(
            "  {each:>8} {identities:>12}  {:>12.1} {:>10.0}  {:>12.1} {:>10.0}  {encode_ms:>9.0}",
            resident / (1 << 20) as f64,
            resident / identities as f64,
            encoded.len() as f64 / (1 << 20) as f64,
            encoded.len() as f64 / identities as f64,
        );
        drop(encoded);
        drop(table);
        drop(roll);
    }
    let worst = per_identity.iter().copied().fold(0.0, f64::max);
    println!(
        "  the default, 10,000 each, is 100,000,000 identities: about {:.0} GiB resident at the most measured a \
         piece ({worst:.0} B)",
        worst * 1e8 / (1u64 << 30) as f64
    );
}
