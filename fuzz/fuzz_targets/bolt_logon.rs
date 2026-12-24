//! An AUTHENTICATING session, from the first message after the handshake:
//! HELLO, LOGON and LOGOFF with a `SessionSecurity` installed (one local
//! account, its grants, the login throttle), and every message a client may
//! pipeline around them. `bolt_messages` fuzzes a session with no security,
//! so nothing else reaches this path.
//!
//! The session may refuse anything; what it must keep is checked after each
//! piece it is fed (`crates/engram-bolt/tests/support/logon.rs`, which this
//! includes): it authenticates only with the account's exact credential, a
//! LOGOFF it answers SUCCESS to ends that, HELLO tells an unauthenticated
//! peer only `server`, `connection_id` and `protocol_version`, no statement
//! runs, returns a row or commits before LOGON, nothing before LOGON is
//! answered SUCCESS but a Bolt 6.0 HELLO and a FAILURE there ends the
//! connection, and nothing panics. Built with a build identity
//! (`fuzz/.cargo/config.toml`), so that HELLO has one it must not tell.
//!
//! The input's first byte chooses the piece length, whether LOGON is
//! verified off the session's thread as the server does it, and Bolt 5.0,
//! whose HELLO carries the credential. Seeds: `corpus/bolt_logon/*.seed`,
//! written by `write_the_bolt_logon_fuzz_seeds` in
//! `crates/engram-bolt/tests/hostile.rs`, where every crash becomes a case.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-bolt/tests/support/logon.rs"]
mod logon;

fuzz_target!(|data: &[u8]| {
    let data = data.to_vec();
    // On a stack the size the server gives its workers: a RUN reaches the
    // Cypher parser, whose nesting bound is reachable only there.
    std::thread::Builder::new()
        .stack_size(engram_cypher::MIN_PARSER_STACK_BYTES)
        .spawn(move || {
            if let Err(why) = logon::run(&data) {
                panic!("{why}");
            }
        })
        .expect("spawn")
        .join()
        .expect("the session panicked or broke an invariant");
});
