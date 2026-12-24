//! Finding the built shared library, and compiling and running a C program
//! against it.
//!
//! # Where the library is
//!
//! The tests of this crate link its `rlib`. The shared library — what a C
//! program or a Python one loads — is built by the same `rustc` invocation,
//! because the crate's library target is both, and lands beside the test's
//! own executable. So the library a test here loads is, by construction,
//! the one built from the source the test was built from: there is no
//! second build to go stale. Only when it is not there — a layout this did
//! not foresee — is `cargo build -p engram-capi` run to make it.
//!
//! # Where the compiler is
//!
//! `cc` finds it: the crate every Rust project's C build uses, here asked
//! only for the compiler and its environment, which this then runs itself.
//! Nothing C is compiled into the crate.
//!
//! # Never skipped silently
//!
//! A machine with no C compiler, or no Python, cannot run these tests — and
//! a test that passes because it did nothing is the defect this tree guards
//! against everywhere. So the absence FAILS, unless the environment says in
//! so many words that it is expected (`ENGRAM_CAPI_SKIP_C=1`,
//! `ENGRAM_CAPI_SKIP_PYTHON=1`), and then the skip is printed.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The crate's own directory.
pub fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The shared library's file name on this platform, and the file a linker
/// is given for it.
fn library_names() -> (&'static str, &'static str) {
    if cfg!(windows) {
        ("engram_c.dll", "engram_c.dll.lib")
    } else if cfg!(target_os = "macos") {
        ("libengram_c.dylib", "libengram_c.dylib")
    } else {
        ("libengram_c.so", "libengram_c.so")
    }
}

/// The directory holding the built shared library.
pub fn library_dir() -> PathBuf {
    let (library, link) = library_names();
    let beside = std::env::current_exe()
        .expect("this test's own path")
        .parent()
        .expect("its directory")
        .to_path_buf();
    if beside.join(library).is_file() && beside.join(link).is_file() {
        return beside;
    }
    // Not beside the test: build it, and look where a build puts it.
    eprintln!("the shared library is not beside this test; building it with `cargo build -p engram-capi`");
    let built = Command::new(env!("CARGO"))
        .args(["build", "-p", "engram-capi"])
        .current_dir(crate_dir())
        .status()
        .expect("cargo runs");
    assert!(built.success(), "`cargo build -p engram-capi` failed");
    let profile = beside.parent().expect("the profile's directory").to_path_buf();
    assert!(
        profile.join(library).is_file(),
        "{library} is neither in {} nor in {}",
        beside.display(),
        profile.display()
    );
    profile
}

/// The built shared library itself.
pub fn library_file() -> PathBuf {
    library_dir().join(library_names().0)
}

/// A command with the shared library's directory where the loader looks.
pub fn with_library_path(mut command: Command) -> Command {
    let dir = library_dir();
    let variable = if cfg!(windows) {
        "PATH"
    } else if cfg!(target_os = "macos") {
        "DYLD_LIBRARY_PATH"
    } else {
        "LD_LIBRARY_PATH"
    };
    let mut paths = vec![dir];
    if let Some(existing) = std::env::var_os(variable) {
        paths.extend(std::env::split_paths(&existing));
    }
    command.env(variable, std::env::join_paths(paths).expect("a search path"));
    command
}

/// Whether the environment says, in so many words, that `what` is expected
/// to be missing here. Printed when it does: a skip is never silent.
pub fn skipped(variable: &str, what: &str) -> bool {
    if std::env::var(variable).is_ok_and(|v| v == "1") {
        println!("SKIPPED: {what} — {variable}=1 says this machine has none. NOTHING WAS TESTED.");
        eprintln!("SKIPPED: {what} — {variable}=1 says this machine has none. NOTHING WAS TESTED.");
        return true;
    }
    false
}

/// This build's target, as the triple `cc` wants.
fn target_triple() -> String {
    let arch = std::env::consts::ARCH;
    if cfg!(all(windows, target_env = "msvc")) {
        format!("{arch}-pc-windows-msvc")
    } else if cfg!(windows) {
        format!("{arch}-pc-windows-gnu")
    } else if cfg!(target_os = "macos") {
        format!("{arch}-apple-darwin")
    } else if cfg!(target_env = "musl") {
        format!("{arch}-unknown-linux-musl")
    } else {
        format!("{arch}-unknown-linux-gnu")
    }
}

/// Compile the C program `source` against `include/engram.h`, with warnings
/// as errors, link it against the built library, and return its executable.
///
/// Panics — with the compiler's own output — if there is no compiler or the
/// program does not compile.
pub fn compile(source: &Path, name: &str) -> PathBuf {
    let triple = target_triple();
    let tool = cc::Build::new()
        .target(&triple)
        .host(&triple)
        .opt_level(0)
        .debug(false)
        .cargo_metadata(false)
        .cargo_warnings(false)
        .try_get_compiler()
        .unwrap_or_else(|e| {
            panic!(
                "no C compiler was found for {triple}: {e}. This test compiles a C program against engram.h; \
                 install a compiler, or set ENGRAM_CAPI_SKIP_C=1 to say this machine has none"
            )
        });
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("capi-c-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).expect("a build directory");
    let include = crate_dir().join("include");
    let libraries = library_dir();
    let executable = out.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_string() });

    let mut command = tool.to_command();
    if tool.is_like_msvc() {
        command
            .arg("/nologo")
            .arg("/W4")
            .arg("/WX")
            .arg("/D_CRT_SECURE_NO_WARNINGS")
            .arg(format!("/I{}", include.display()))
            .arg(source)
            .arg(format!("/Fe:{}", executable.display()))
            .arg(format!("/Fo:{}\\", out.display()))
            .arg("/link")
            .arg(libraries.join(library_names().1));
    } else {
        command
            .arg("-std=c99")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg("-pedantic")
            .arg(format!("-I{}", include.display()))
            .arg(source)
            .arg("-o")
            .arg(&executable)
            .arg(format!("-L{}", libraries.display()))
            .arg("-lengram_c");
    }
    command.current_dir(&out);
    let compiled = command.output().unwrap_or_else(|e| panic!("the C compiler could not be run: {e}"));
    assert!(
        compiled.status.success() && executable.is_file(),
        "{} did not compile against engram.h:\n{}\n{}",
        source.display(),
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr)
    );
    executable
}

/// Run a compiled program with the shared library where the loader finds
/// it.
pub fn run(executable: &Path, arguments: &[&str]) -> Output {
    let mut command = with_library_path(Command::new(executable));
    command.args(arguments);
    command.output().unwrap_or_else(|e| panic!("{} could not be run: {e}", executable.display()))
}

/// A program's output, for a failure's message.
pub fn said(output: &Output) -> String {
    format!(
        "exit {:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
