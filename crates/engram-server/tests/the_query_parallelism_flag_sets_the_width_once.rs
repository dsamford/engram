//! `--query-parallelism N` sets the width one statement may use, through the
//! same single reader the environment variable goes through.
//!
//! One reader matters because the server both INSTALLS this width and REPORTS
//! it to clients in HELLO, and a benchmark's fairness stamp is checked against
//! the report. A flag with its own reader could install one width and report
//! another. This file is its own test binary, so the process-wide setting
//! cannot leak into other tests.

#[test]
fn the_flag_sets_the_installed_width_and_cannot_be_changed_afterwards() {
    // No flag yet: the environment's answer, and without the variable every
    // CPU the process may use (the default since 2026-09-29).
    let from_env = std::env::var("ENGRAM_QUERY_PARALLELISM")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or_else(engram_server::available_cpus)
        .max(1);
    assert_eq!(engram_server::installed_query_parallelism(), from_env);
    assert!(engram_server::available_cpus() >= 1);

    engram_server::set_query_parallelism(6);
    assert_eq!(engram_server::installed_query_parallelism(), 6);

    // Set once: a later call cannot change the width under a running server.
    engram_server::set_query_parallelism(2);
    assert_eq!(engram_server::installed_query_parallelism(), 6);
}
