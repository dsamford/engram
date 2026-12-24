//! The configuration file. It is operator-written, but it is also the input
//! that decides TLS and which coordinates are served, so a malformed one must
//! be refused with a reason — never a panic, and never a partial parse that
//! boots with a default the file did not ask for.
#![no_main]

use engram_server::config::SecurityConfig;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(cfg) = SecurityConfig::parse(text) {
        // Whatever parses has a digest and a boot report.
        let _ = cfg.digest();
        let _ = cfg.weakened("0.0.0.0:7687".parse().expect("addr"));
    }
});
