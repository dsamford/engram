//! A C program, compiled against the real header with warnings as errors
//! and linked against the built library, calls every exported function and
//! gets the answers it should.
//!
//! # What this guards
//!
//! Every other test of this crate is Rust calling Rust: it calls the
//! exports through the `rlib`, with the Rust compiler checking each
//! signature against its definition. That proves nothing about the two
//! things a C program actually uses — the header, and the shared library.
//!
//! * The header is generated text. It can be valid as text and wrong as C:
//!   a parameter named for a C keyword, a type it never defined, a
//!   prototype a compiler warns on.
//! * The library is a separate artefact. A symbol can be in the source and
//!   absent from the DLL.
//! * A signature can disagree between the two in a way no Rust test sees:
//!   C does not check a declaration against a definition in another
//!   language. A prototype one argument short compiles, links and reads
//!   garbage.
//!
//! `tests/c/conformance.c` is compiled with the platform's own compiler,
//! linked, and run; it checks what every call returns. And so that "every
//! function" stays true, this test reads the header and fails if any
//! function it declares is not called in that file.
//!
//! The database the program serves is opened from a configuration file this
//! test writes and hands it: the test authority's `[tls]`
//! (`crates/engram-test-tls`) with authentication off, so its listener
//! serves TLS, as production's does.

mod common;

use std::collections::BTreeSet;

use common::native;

#[test]
fn a_c_program_can_drive_every_exported_function() {
    let source = native::crate_dir().join("tests").join("c").join("conformance.c");
    let program = std::fs::read_to_string(&source).expect("tests/c/conformance.c");
    let header = std::fs::read_to_string(native::crate_dir().join("include").join("engram.h")).expect("engram.h");

    // "Every function": read from the header, not from memory.
    let declared: BTreeSet<&str> = header
        .lines()
        .filter_map(|line| line.strip_prefix("ENGRAM_API "))
        .filter_map(|rest| rest.split('(').next()?.rsplit(' ').next())
        .collect();
    assert!(declared.len() >= 100, "only {} prototypes were read from the header", declared.len());
    let uncalled: Vec<&&str> = declared
        .iter()
        .filter(|name| !program.contains(&format!("{name}(")))
        .collect();
    assert!(
        uncalled.is_empty(),
        "tests/c/conformance.c does not call {} of the {} functions the header declares: {uncalled:?}",
        uncalled.len(),
        declared.len()
    );

    if native::skipped("ENGRAM_CAPI_SKIP_C", "the C conformance program") {
        return;
    }
    let executable = native::compile(&source, "conformance");
    let scratch = executable.parent().expect("the build directory").join("scratch");
    std::fs::create_dir_all(&scratch).expect("a directory for the program to write in");
    let config = common::tls_config_file(executable.parent().expect("the build directory"));
    let ran = native::run(
        &executable,
        &[scratch.to_str().expect("a UTF-8 path"), config.to_str().expect("a UTF-8 path")],
    );
    let said = native::said(&ran);
    assert!(ran.status.success(), "the C program failed:\n{said}");
    let stdout = String::from_utf8_lossy(&ran.stdout);
    assert!(stdout.contains(" 0 failures"), "the C program did not report its checks:\n{said}");
    // It did something: a program that returned 0 from an empty `main`
    // would pass everything above.
    let checks: usize = stdout
        .lines()
        .find_map(|l| l.strip_prefix("conformance: "))
        .and_then(|l| l.split(' ').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    assert!(checks >= 300, "the C program made only {checks} checks:\n{said}");
    println!("{} functions called from C; {}", declared.len(), stdout.trim());
    let _ = std::fs::remove_dir_all(executable.parent().expect("the build directory"));
}
