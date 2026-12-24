//! A database's settings are set by name at the open; a name that does not
//! exist, or a value the setting cannot hold, refuses the open's options —
//! it is never a default silently kept.
//!
//! # What this guards
//!
//! Every setting of the engine — some eighty of them — is reachable from
//! the library by its name, through one table. Two failures of a table
//! like that are silent, and this tree has paid for both: a setting that is
//! misspelt and so left at its default while its caller believes it set,
//! and a setting that is accepted and never reaches the engine that runs
//! the statement. The first is refused here by name; the second is caught
//! by setting one whose effect a statement can observe.

use engram::{Database, Error, ErrorCode, Options};

#[test]
fn a_setting_that_does_not_exist_is_refused_and_the_closest_one_is_named() {
    let e = Options::in_memory()
        .set("grup_commit", "false")
        .expect_err("a misspelt setting");
    assert_eq!(e.code(), ErrorCode::UnknownOption);
    assert!(
        e.message().contains("group_commit"),
        "the refusal names what was probably meant: {}",
        e.message()
    );
}

#[test]
fn a_value_a_setting_cannot_hold_is_refused_and_says_what_it_takes() {
    let e = Options::in_memory()
        .set("workers", "several")
        .expect_err("not a number");
    assert_eq!(e.code(), ErrorCode::BadOptionValue);
    assert!(e.message().contains("whole number"), "{}", e.message());
}

#[test]
fn a_field_that_is_not_a_setting_says_what_sets_it() {
    let e = Options::in_memory()
        .set("security", "off")
        .expect_err("not set by name");
    assert_eq!(e.code(), ErrorCode::UnknownOption);
    assert!(e.message().contains("not set by name"), "{}", e.message());
}

#[test]
fn every_setting_is_listed_with_what_it_takes_and_what_it_does() {
    let all: Vec<_> = Options::settings().collect();
    assert!(
        all.len() >= 60,
        "the table is the engine's whole: {}",
        all.len()
    );
    for (name, takes, does) in &all {
        assert!(
            !name.is_empty() && !takes.is_empty() && !does.is_empty(),
            "{name}"
        );
    }
    assert!(all.iter().any(|(n, _, _)| *n == "row_budget"));
}

#[test]
fn a_setting_asked_for_is_the_setting_the_database_runs_with() -> Result<(), Error> {
    let db = Database::open(
        Options::in_memory()
            .set("workers", "3")?
            .set("group-commit", "off")?
            .set("statement_cache", "0")?,
    )?;
    let admin = db.admin();
    let value = |name: &str| {
        admin
            .settings()
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    assert_eq!(value("workers"), "3");
    assert_eq!(value("group_commit"), "false");
    assert_eq!(value("statement_cache"), "0");
    assert_eq!(
        admin.settings_asked(),
        [
            ("workers".to_string(), "3".to_string()),
            ("group_commit".to_string(), "off".to_string()),
            ("statement_cache".to_string(), "0".to_string()),
        ]
    );
    // Not only recorded: the engine is running three workers.
    assert_eq!(
        admin
            .threads()
            .iter()
            .filter(|t| t.starts_with("engine-"))
            .count(),
        3
    );
    db.close()?;
    Ok(())
}

#[test]
fn the_row_budget_asked_for_is_the_one_a_statement_is_held_to() -> Result<(), Error> {
    // A setting whose effect a statement can observe: with a budget of a
    // thousand rows, a statement that builds a hundred thousand is refused
    // — so the value reached the engine that ran it, not only a struct.
    let db = Database::open(Options::in_memory().row_budget(Some(1_000)))?;
    let mut s = db.session()?;
    let small = s
        .run("UNWIND range(1, 10) AS x RETURN count(x)", ())?
        .single();
    assert_eq!(small.and_then(|v| v.as_int()), Some(10));
    let e = s
        .run(
            "UNWIND range(1, 400) AS a UNWIND range(1, 400) AS b RETURN a, b",
            (),
        )
        .expect_err("past the budget");
    assert!(
        e.message().to_lowercase().contains("budget"),
        "refused for the budget, by name: {e}"
    );
    db.close()?;

    // And with no budget, the same statement is answered.
    let db = Database::open(Options::in_memory().row_budget(None))?;
    let n = db
        .session()?
        .run(
            "UNWIND range(1, 400) AS a UNWIND range(1, 400) AS b RETURN count(*)",
            (),
        )?
        .single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(160_000));
    db.close()?;
    Ok(())
}

/// A database whose options name no row budget runs with the one the server
/// binary derives, from the memory the host gives the process: the
/// container's limit or the machine's total on Linux, a job object's limit
/// or the physical memory on Windows, the physical memory on macOS — never
/// an assumed 8 GiB there. The server's own tests hold that figure to what
/// the host's tools say (`the_default_memory_ceiling_is_the_hosts.rs`).
#[test]
fn a_database_given_no_row_budget_derives_it_from_the_hosts_memory() -> Result<(), Error> {
    let (derived, why) = engram_server::auto_row_budget(None);
    let db = Database::open(Options::in_memory())?;
    let budget = db
        .admin()
        .settings()
        .iter()
        .find(|(n, _)| *n == "row_budget")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    assert_eq!(budget, derived.to_string(), "the database runs with the derived budget ({why})");
    let notice = db
        .open_report()
        .notices
        .iter()
        .find(|n| n.starts_with("row budget"))
        .cloned()
        .unwrap_or_default();
    assert!(notice.contains(&derived.to_string()), "the open says the budget it derived: {notice:?}");
    if cfg!(any(target_os = "linux", windows, target_os = "macos")) {
        assert!(
            !notice.contains("assumed"),
            "the host says how much memory the process may use, so nothing is assumed: {notice}"
        );
    }
    db.close()?;
    Ok(())
}

/// A database runs no memory governor, so its row budget is its one bound
/// on a statement's memory. On Windows, for a process in a job, a job
/// enclosing that one may set a lower limit than the budget was sized from,
/// which Windows does not report (ledger L-1550): the open report's row
/// budget says so, and that `budget_memory_mb`, which every budget sized
/// from memory follows (ledger L-1696), or the row budget is what to set
/// under one, naming no flag of the server binary's, which a database has
/// none of. `cargo test` runs this in a job of its own on Windows; the
/// server's account of its default memory ceiling says whether the process
/// is in one.
#[test]
fn a_database_in_a_job_is_told_to_set_its_row_budget_under_a_lower_enclosing_limit() -> Result<(), Error> {
    let in_a_job = engram_server::resolve_memory_max(None).1.contains("a job enclosing it");
    let db = Database::open(Options::in_memory())?;
    let notice = db
        .open_report()
        .notices
        .iter()
        .find(|n| n.starts_with("row budget"))
        .cloned()
        .unwrap_or_default();
    db.close()?;
    assert_eq!(
        notice.contains("a job enclosing it"),
        in_a_job,
        "the row budget says a job enclosing the process may set a lower limit exactly when the process is in a \
         job (in a job: {in_a_job}): {notice}"
    );
    if in_a_job {
        assert!(
            notice.contains("set budget_memory_mb")
                && notice.contains("set the row budget")
                && !notice.contains("--memory-max-mb"),
            "under a lower enclosing limit a database sets budget_memory_mb or its row budget, and has no \
             --memory-max-mb: {notice}"
        );
    }
    Ok(())
}

/// A database runs no memory governor, so where it may use less memory than
/// the platform reports, as under a Windows job enclosing the process's own
/// or beside other databases in one process, the setting `budget_memory_mb`
/// names that memory, and every budget sized from memory follows it (ledger
/// L-1696): the row budget the open derives, and the adjacency entry and
/// statement-cache budgets its boot sizes (the server's own tests hold
/// those). A row budget named still wins, and `0`, which names no memory,
/// is refused by name at the open.
#[test]
fn a_database_given_the_memory_its_budgets_are_sized_from_derives_its_row_budget_from_it() -> Result<(), Error> {
    const NAMED_MB: usize = 3072;
    let named = NAMED_MB as u64 * 1024 * 1024;
    let (may_use, said) = engram_server::resolve_memory_max(None);
    let may_use = may_use.expect("a default ceiling exists");
    if may_use <= named {
        eprintln!("this process may use {} MiB ({said}), no more than the {NAMED_MB} MiB named", may_use >> 20);
        return Ok(());
    }
    let db = Database::open(Options::in_memory().set("budget_memory_mb", &NAMED_MB.to_string())?)?;
    let setting = |db: &Database, name: &str| {
        db.admin().settings().iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone()).unwrap_or_default()
    };
    let notice = db.open_report().notices.iter().find(|n| n.starts_with("row budget")).cloned().unwrap_or_default();
    assert_eq!(
        setting(&db, "row_budget"),
        engram_server::derive_row_budget(named).to_string(),
        "with budget_memory_mb = {NAMED_MB}, below the {} MiB the process may use ({said}), the row budget is \
         derived from the memory named: {notice}",
        may_use >> 20
    );
    assert!(
        notice.contains("budget_memory_mb") && notice.contains(&format!("{} MiB", may_use >> 20)),
        "the open says the row budget was sized from the memory named, below the platform's figure: {notice}"
    );
    assert_eq!(setting(&db, "budget_memory_mb"), NAMED_MB.to_string());
    db.close()?;

    let db = Database::open(Options::in_memory().set("budget_memory_mb", "3072")?.row_budget(Some(5_000_000)))?;
    assert_eq!(setting(&db, "row_budget"), "5000000", "a row budget named wins");
    db.close()?;

    let Err(e) = Database::open(Options::in_memory().set("budget_memory_mb", "0")?) else {
        panic!("budget_memory_mb = 0 names no memory, and is refused");
    };
    assert!(e.message().contains("budget_memory_mb = 0"), "refused by name: {e}");
    Ok(())
}

/// Set in the child this test runs: which half of it this process is.
const CHILD: &str = "ENGRAM_TEST_FROM_ENV_CHILD";

#[test]
fn the_environment_is_read_only_when_it_is_asked_for() -> Result<(), Error> {
    // `Options::from_env` is the one place the library reads the
    // environment, and it says what it read. A variable has to be SET to
    // show either half of that, and a test that set one would race every
    // other test in this process — so the variables are set on a child:
    // this same test, run again, alone.
    if std::env::var_os(CHILD).is_some() {
        let workers = |settings: &[(&'static str, String)]| {
            settings
                .iter()
                .find(|(n, _)| *n == "workers")
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        // Not asked: the variable is there and changes nothing — not the
        // options, and not the database opened from them, whose workers are
        // one for each CPU the process may use.
        let db = Database::open(Options::in_memory())?;
        let unasked = workers(db.admin().settings());
        // The server's count, which on Windows reads an affinity mask and a
        // job's CPU cap the standard library's does not.
        let per_cpu = engram_server::available_cpus().to_string();
        println!("CHILD unasked={}", if unasked == per_cpu { "per-cpu" } else { unasked.as_str() });
        db.close()?;
        // Asked: applied, and reported — the refused one with its reason.
        let (options, report) = Options::in_memory().from_env();
        println!("CHILD asked={}", workers(&options.effective()));
        for (var, result) in &report {
            println!("CHILD report {var}={}", if result.is_ok() { "applied" } else { "refused" });
        }
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| Error::new(ErrorCode::Io, e.to_string()))?;
    let out = std::process::Command::new(exe)
        .args(["--exact", "the_environment_is_read_only_when_it_is_asked_for", "--nocapture", "--test-threads", "1"])
        .env(CHILD, "1")
        .env("ENGRAM_WORKERS", "3")
        .env("ENGRAM_ROW_BUDGET", "a great many")
        .output()
        .map_err(|e| Error::new(ErrorCode::Io, e.to_string()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "the child failed:\n{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    let said = |line: &str| stdout.lines().any(|l| l.trim().ends_with(line));
    assert!(
        said("CHILD unasked=per-cpu"),
        "ENGRAM_WORKERS=3 reached a database that never asked, or its workers are not one per CPU:\n{stdout}"
    );
    assert!(said("CHILD asked=3"), "from_env did not apply ENGRAM_WORKERS=3:\n{stdout}");
    assert!(said("CHILD report ENGRAM_WORKERS=applied"), "{stdout}");
    assert!(
        said("CHILD report ENGRAM_ROW_BUDGET=refused"),
        "a value the setting cannot hold is reported refused, not dropped:\n{stdout}"
    );
    Ok(())
}
