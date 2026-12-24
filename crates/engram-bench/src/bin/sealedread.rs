#![allow(clippy::disallowed_methods)]
//! `sealedread` — what a sealed read costs at width, against the same reads
//! with no key ring in them: a store's point gets (`--shape store`, the
//! default) or envelopes opened (`--shape ring`). The gate of the key ring's
//! lock-free hit path (security plan P4, remediation plan V5); see
//! [`engram_bench::sealedread`] for how it measures and how each arm proves
//! it fired.
//!
//! ```text
//! sealedread [--shape store|ring] [--widths 1,6,12] [--rounds 7] [--millis 1000] [--rows 100000]
//!            [--value-bytes 96] [--arm sealed|plain]
//! ```
//!
//! `--arm` runs that arm alone, one posture, building and reading nothing
//! of the other (the benchmark machine's battery runs the sealed arm so, at 1 to 40
//! readers: `measurements/pod/v12-newest.sh`). Run it in release. It exits
//! non-zero, quoting nothing, when an arm did not fire as it claims.

// The production allocator, as `engram-server` builds it on musl.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use engram_bench::sealedread::{Arm, Config, Shape, run};

fn main() {
    let mut cfg = Config::default();
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| usage(&format!("{flag} takes a value")));
        match flag.as_str() {
            "--shape" => {
                cfg.shape = match value().as_str() {
                    "store" => Shape::StoreGet,
                    "ring" => Shape::RingOpen,
                    _ => usage("--shape takes store or ring"),
                };
            }
            "--widths" => {
                cfg.widths = value()
                    .split(',')
                    .map(|w| w.trim().parse().unwrap_or_else(|_| usage("--widths takes numbers, comma-separated")))
                    .collect();
            }
            "--rounds" => cfg.rounds = value().parse().unwrap_or_else(|_| usage("--rounds takes a number")),
            "--millis" => cfg.millis = value().parse().unwrap_or_else(|_| usage("--millis takes a number")),
            "--rows" => cfg.rows = value().parse().unwrap_or_else(|_| usage("--rows takes a number")),
            "--value-bytes" => {
                cfg.value_bytes = value().parse().unwrap_or_else(|_| usage("--value-bytes takes a number"));
            }
            "--arm" => {
                cfg.only = Some(match value().as_str() {
                    "sealed" => Arm::Sealed,
                    "plain" => Arm::Plain,
                    _ => usage("--arm takes sealed or plain"),
                });
            }
            other => usage(&format!("unknown argument {other}")),
        }
    }
    if cfg.widths.is_empty() || cfg.widths.contains(&0) || cfg.rounds == 0 {
        usage("at least one width, none of them zero, and at least one round");
    }
    let scratch = std::env::temp_dir().join(format!("engram-sealedread-{}", std::process::id()));
    let result = run(&cfg, &scratch);
    let _ = std::fs::remove_dir_all(&scratch);
    match result {
        Ok(report) => print!("{}", report.render()),
        Err(e) => {
            eprintln!("sealedread: refused: {e}");
            std::process::exit(1);
        }
    }
}

fn usage(why: &str) -> ! {
    eprintln!(
        "sealedread: {why}\n\
         usage: sealedread [--shape store|ring] [--widths 1,6,12] [--rounds 7] [--millis 1000] [--rows 100000]\n\
         \x20                 [--value-bytes 96] [--arm sealed|plain]"
    );
    std::process::exit(2);
}
