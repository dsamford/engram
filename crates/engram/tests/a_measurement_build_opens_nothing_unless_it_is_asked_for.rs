#![allow(clippy::disallowed_methods)]
//! A library database built with a measurement switch on cargo's command
//! line that changes what it runs by being on — every cancellation
//! checkpoint compiled out, say, so that no statement can be stopped — is
//! refused by name at its open, before its directory is touched, unless the
//! open is told it serves a measurement (`measurement_build = true`, set by
//! name). Told so, it opens, and its open report names the build as a
//! weakened default (ledger L-1218).
//!
//! # What this guards
//!
//! The open asks before it locks or creates its directory. The boot it
//! starts asks again, but only after the open has locked the directory and
//! opened its log in it: an open that stopped asking would still be refused,
//! with a directory and a log left behind. This test's own build holds no
//! such switch, and no dependency table may turn one on, so the test says
//! its build holds one (`engram_graph::pretend_measurement_switch_for_test`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Database, ErrorCode, Options};

/// A switch no build is compiled with, which this test says its build holds.
const PRETENDED: engram_graph::MeasurementSwitch = ("pretended-switch", "a switch this test says the build holds");

/// Has this thread's build report [`PRETENDED`] for as long as it is held.
struct Pretending;

impl Pretending {
    fn new() -> Pretending {
        engram_graph::pretend_measurement_switch_for_test(Some(PRETENDED));
        Pretending
    }
}

impl Drop for Pretending {
    fn drop(&mut self) {
        engram_graph::pretend_measurement_switch_for_test(None);
    }
}

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        TmpDir(dir)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn an_open_refuses_a_measurement_build_by_name_before_it_touches_its_directory() {
    let _pretending = Pretending::new();
    let tmp = TmpDir::new("measurement-build");
    let data = tmp.0.join("data");

    let refused = Database::open(Options::durable(&data))
        .expect_err("a measurement build opened with no measurement asked for");
    assert_eq!(refused.code(), ErrorCode::OpenFailed, "{}", refused.message());
    assert!(
        refused.message().contains("pretended-switch")
            && refused.message().contains("a switch this test says the build holds"),
        "the refusal does not name the switch and what it does: {}",
        refused.message()
    );
    assert!(
        refused.message().contains("measurement_build = true"),
        "the refusal does not say how a library database asks for the build: {}",
        refused.message()
    );
    let left: Vec<String> = std::fs::read_dir(&data)
        .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    assert!(
        !data.exists(),
        "the refused open created its directory {} and left {left:?} in it",
        data.display()
    );

    // Told it serves a measurement, it opens, and says what it is.
    let db = Database::open(
        Options::durable(&data)
            .set("measurement_build", "true")
            .expect("measurement_build is a setting by name"),
    )
    .expect("a measurement build that was asked for opens");
    let said: Vec<String> = db
        .open_report()
        .weakened
        .iter()
        .filter(|w| w.starts_with("measurement build"))
        .cloned()
        .collect();
    db.close().expect("the database closes");
    assert!(
        said.len() == 1 && said[0].contains("pretended-switch"),
        "the open report does not name the measurement build it opened: {said:?}"
    );
}
