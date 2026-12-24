//! A C program reads what serving a database at an address weakens, from
//! the server's handle (`engram_server_weakened`), as a Rust program reads
//! it from `engram::server::Server::weakened`.
//!
//! # What this guards
//!
//! A listener a program adds after the open can weaken what the open's
//! report names: a database that authenticates nobody, served where other
//! machines reach it, serves every statement to them. The library says each
//! such line in the log and names it on its `Server`; without this call a C
//! program could learn it only from the log.
//!
//! The listener serves TLS, as production's does: the database is opened
//! with the test authority's `[tls]` (`crates/engram-test-tls`), given
//! through the C ABI as `security.toml`. This file is a test binary of its
//! own, since the handle table it counts is the process's.

#![allow(unsafe_code)]

mod common;

use std::ptr;

use common::*;
use engram_cypher::Value;

fn serve_on(db: u64, address: &str, flags: u32) -> Result<u64, Failure> {
    let mut server = 0u64;
    // SAFETY: the address is a live `&str`, and `server` is a local.
    checked(|e| unsafe { engram_database_serve(db, address.as_ptr(), address.len(), flags, &mut server, e) })
        .map(|()| server)
}

/// What serving `server` weakens, as `engram_server_weakened` reads it: its
/// column names and its rows' text.
fn weakened(server: u64) -> (Vec<String>, Vec<String>) {
    let mut result = 0u64;
    // SAFETY: `result` is a local.
    checked(|e| unsafe { engram_server_weakened(server, &mut result, e) }).expect("the server's weakened lines");
    let names = columns(result);
    let lines = rows(result)
        .into_iter()
        .map(|row| match row.as_slice() {
            [Value::Str(line)] => line.clone(),
            other => panic!("a weakened row is not one text: {other:?}"),
        })
        .collect();
    (names, lines)
}

/// The open's report's `weakened` rows, as `engram_database_report` reads
/// them: what the database weakens as one served nowhere.
fn opened_weakened(db: u64) -> Vec<String> {
    let mut result = 0u64;
    let name = "open_report";
    // SAFETY: the name is a live `&str`, and `result` is a local.
    checked(|e| unsafe { engram_database_report(db, name.as_ptr(), name.len(), &mut result, e) })
        .expect("the open's report");
    rows(result)
        .into_iter()
        .filter_map(|row| match row.as_slice() {
            [Value::Str(kind), Value::Str(line)] if kind == "weakened" => Some(line.clone()),
            _ => None,
        })
        .collect()
}

/// A C program reads what serving a database at an address weakens, as the
/// library's `Server::weakened` names it, from the server's handle: the
/// lines that name the listener's address, beyond the open's report, which
/// names what the database weakens as one served nowhere. A database that
/// authenticates nobody says so for whoever reaches the address: on
/// loopback, and on every interface, where other machines reach it, once
/// its configuration allows that (`allow_off_loopback` under `[auth]`, and
/// `allow_unaudited` under `[audit]` for a database with no trail). Every
/// interface is driven on Unix: on Windows a bind there asks a developer's
/// firewall for an inbound rule. Each line was said in the log before the
/// listener accepted a connection.
#[test]
fn a_server_handle_names_what_serving_there_weakens() {
    let off_loopback = format!(
        "[auth]\nmode = \"off\"\nallow_off_loopback = true\n\n[audit]\nallow_unaudited = true\n\n{}",
        engram_test_tls::pki().tls_section()
    );
    let mut arms = vec![("127.0.0.1:0", tls_config().to_string())];
    if cfg!(unix) {
        arms.push(("0.0.0.0:0", off_loopback));
    }
    for (address, config) in arms {
        let db = open(&[("workers", "2"), ("security", "toml"), ("security.toml", config.as_str())])
            .expect("a database in memory with the test authority's [tls] opens");
        let opened = opened_weakened(db);
        let server = serve_on(db, address, ENGRAM_SERVE_ALLOW_UNAUTHENTICATED | ENGRAM_SERVE_ALLOW_OFF_LOOPBACK)
            .unwrap_or_else(|e| panic!("served on {address}: {e:?}"));
        // SAFETY: the out-pointers are `text_of`'s locals.
        let at = text_of(|at, len| unsafe { engram_server_address(server, at, len, ptr::null_mut()) })
            .expect("an address");
        let (names, lines) = weakened(server);
        assert_eq!(names, ["text"], "the weakened lines' column");
        assert!(
            lines.iter().any(|l| l.starts_with("auth.mode = off") && l.contains(&at)),
            "serving a database that authenticates nobody on {at} is not among its weakened lines: {lines:?}"
        );
        assert!(
            lines.iter().all(|l| !opened.contains(l)),
            "the listener on {at} repeats the open's report: {lines:?}"
        );
        // SAFETY: it takes no pointer.
        assert_eq!(unsafe { engram_server_free(server) }, 0);
        close(db).expect("the database closes");
    }
    assert_eq!(live_handles(), 0);
}
