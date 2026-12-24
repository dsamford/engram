//! Python loads the built library with `ctypes` and drives it — options, a
//! database, statements with parameters, rows in chunks, errors, a
//! transaction — with no C compiler anywhere, and a PackStream reader and
//! writer written in pure Python from the header's description.
//!
//! # What this guards
//!
//! The C conformance program proves the header is C. This proves the thing
//! the C ABI is actually for: a language that is NOT C, with no compiler in
//! the loop, calling the shared library by name. Three claims are only
//! tested here:
//!
//! * **The library is usable without the header.** A dynamic binding never
//!   compiles against `engram.h`; it restates each signature. Everything it
//!   needs must be sayable in fixed-width integers and pointers — no
//!   struct to lay out, no macro to expand, no `enum` whose size the
//!   compiler chose.
//! * **The encoding is specified well enough to implement.** The Python
//!   reader and writer in `tests/py/smoke.py` were written from the layout
//!   in the header's opening comment. A node decodes as structure `4E` with
//!   four fields because the header says so.
//! * **Nothing is thread-local.** An error made on one Python thread is
//!   read on another.
//!
//! Python is not this crate's dependency, so its absence is not this
//! crate's failure to build — but a test that passed by not running would
//! be worse than no test. On a machine with no Python it FAILS, unless
//! `ENGRAM_CAPI_SKIP_PYTHON=1` says the machine has none, and then it says
//! that it tested nothing.

mod common;

use std::process::Command;

use common::native;

/// A Python 3 interpreter on this machine, by the names it goes by.
fn python() -> Option<String> {
    ["python", "python3"].into_iter().map(str::to_string).find(|name| {
        Command::new(name)
            .arg("--version")
            .output()
            .is_ok_and(|v| v.status.success() && String::from_utf8_lossy(&v.stdout).starts_with("Python 3"))
    })
}

#[test]
fn python_ctypes_drives_the_library_with_no_c_compiler() {
    if native::skipped("ENGRAM_CAPI_SKIP_PYTHON", "the Python ctypes smoke test") {
        return;
    }
    let Some(python) = python() else {
        panic!(
            "no Python 3 was found as `python` or `python3`. This test drives the built library from Python; \
             install one, or set ENGRAM_CAPI_SKIP_PYTHON=1 to say this machine has none"
        );
    };
    let script = native::crate_dir().join("tests").join("py").join("smoke.py");
    let header = native::crate_dir().join("include").join("engram.h");
    let mut command = native::with_library_path(Command::new(&python));
    command.arg(&script).arg(native::library_file()).arg(&header);
    let ran = command.output().expect("Python runs");
    let said = native::said(&ran);
    assert!(ran.status.success(), "the Python smoke test failed:\n{said}");
    let stdout = String::from_utf8_lossy(&ran.stdout);
    let checks: usize = stdout
        .lines()
        .find_map(|l| l.strip_prefix("smoke: OK ("))
        .and_then(|l| l.split(' ').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    // It did something: a script that printed OK and checked nothing would
    // pass the line above.
    assert!(checks >= 40, "the Python smoke test made only {checks} checks:\n{said}");
    println!("{python}: {}", stdout.trim());
}
