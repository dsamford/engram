#![allow(clippy::disallowed_methods)]
//! The operator's tools — backup, verify, restore, dataset export and
//! import, the password hash, the audit trail's command — run as functions
//! on a data directory, and what they produce is what a database then opens.
//!
//! # What this guards
//!
//! These were subcommands of the server binary: a program that wanted a
//! backup shelled out and parsed a line of output. `engram::tools` is the
//! same code behind function calls, and a wrapper is exactly where an
//! argument gets passed in the wrong place — a restore that ignores its
//! point in time, an export of the wrong label — without anything failing.
//! So each tool is followed to its consequence: the restored directory is
//! opened and counted, the imported one is read back, the hash is logged on
//! with.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram::tools::{self, DatasetFormat};
use engram::{Credentials, Database, Error, ErrorCode, LogLevel, LogSink, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-tools-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the test directory");
        TmpDir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn count(dir: &Path, label: &str) -> Result<i64, Error> {
    let db = Database::open(Options::durable(dir))?;
    let n = db
        .session()?
        .run(&format!("MATCH (n:{label}) RETURN count(n)"), ())?
        .single()
        .and_then(|v| v.as_int())
        .unwrap_or(-1);
    db.close()?;
    Ok(n)
}

#[test]
fn a_backup_is_verified_and_restores_what_was_acknowledged_when_it_was_taken() -> Result<(), Error> {
    let tmp = TmpDir::new("backup");
    let data = tmp.path("data");

    let db = Database::open(Options::durable(&data))?;
    let mut s = db.session()?;
    s.run("UNWIND range(1, 30) AS i CREATE (:Entry {n: i})", ())?;

    // A backup of a database that is OPEN: the log is read, never written.
    let early = tmp.path("early.backup");
    let taken = tools::backup(&data, &early)?;
    assert!(taken.entries > 0, "the backup holds the log's records");
    let verified = tools::verify_backup(&early)?;
    assert_eq!(verified, taken, "what verifies is what was taken");

    s.run("UNWIND range(31, 40) AS i CREATE (:Entry {n: i})", ())?;
    drop(s);
    db.close()?;

    let late = tmp.path("late.backup");
    let later = tools::backup(&data, &late)?;
    assert!(later.entries > taken.entries, "the later backup holds more");
    assert_ne!(later.head, taken.head);

    // Each restores to the moment it was taken.
    let restored_late = tmp.path("restored-late");
    std::fs::create_dir_all(&restored_late).expect("an empty directory");
    let report = tools::restore(&late, &restored_late, None)?;
    assert_eq!(report.entries, later.entries);
    assert_eq!(count(&restored_late, "Entry")?, 40);

    let restored_early = tmp.path("restored-early");
    std::fs::create_dir_all(&restored_early).expect("an empty directory");
    tools::restore(&early, &restored_early, None)?;
    assert_eq!(count(&restored_early, "Entry")?, 30);

    // To a point in time: the late backup, cut at the early one's last
    // commit, is the early database.
    let cut = taken.last_ts.expect("the early backup has a last commit");
    let restored_cut = tmp.path("restored-cut");
    std::fs::create_dir_all(&restored_cut).expect("an empty directory");
    let report = tools::restore(&late, &restored_cut, Some(cut))?;
    assert_eq!(report.last_ts, Some(cut));
    assert_eq!(count(&restored_cut, "Entry")?, 30, "everything at or before the point, nothing after");

    // A directory that already holds data is not restored over.
    let e = tools::restore(&late, &restored_early, None).expect_err("not an empty directory");
    assert_eq!(e.code(), ErrorCode::Io);
    assert_eq!(count(&restored_early, "Entry")?, 30, "and it is left as it was");
    Ok(())
}

#[test]
fn a_backup_that_was_changed_does_not_verify_and_is_not_restored() -> Result<(), Error> {
    let tmp = TmpDir::new("tamper");
    let data = tmp.path("data");
    let db = Database::open(Options::durable(&data))?;
    db.session()?.run("UNWIND range(1, 20) AS i CREATE (:Entry {n: i})", ())?;
    db.close()?;

    let file = tmp.path("data.backup");
    tools::backup(&data, &file)?;
    tools::verify_backup(&file)?;

    // One byte, in the middle of the RECORDS: the file is a log, and a log
    // is written into space zero-filled ahead of it, so the middle of the
    // file may be past the last record, where there is nothing to change.
    let mut bytes = std::fs::read(&file).expect("the backup reads");
    let end = bytes.iter().rposition(|b| *b != 0).expect("the backup holds records");
    let at = end / 2;
    bytes[at] ^= 0x40;
    std::fs::write(&file, &bytes).expect("the backup is rewritten");

    assert!(tools::verify_backup(&file).is_err(), "a changed backup verified");
    let into = tmp.path("restored");
    std::fs::create_dir_all(&into).expect("an empty directory");
    assert!(tools::restore(&file, &into, None).is_err(), "a changed backup was restored");
    Ok(())
}

#[test]
fn nodes_exported_to_a_dataset_are_imported_into_another_directory() -> Result<(), Error> {
    for (format, name) in [(DatasetFormat::Parquet, "cities.parquet"), (DatasetFormat::Arrow, "cities.arrow")] {
        let tmp = TmpDir::new("dataset");
        let data = tmp.path("data");
        let db = Database::open(Options::durable(&data))?;
        {
            let mut s = db.session()?;
            s.run(
                "UNWIND range(1, 25) AS i CREATE (:City {name: 'city-' + toString(i), population: i * 1000})",
                (),
            )?;
            s.run("CREATE (:Other {name: 'not a city'})", ())?;
        }
        db.close()?;

        let file = tmp.path(name);
        let exported = tools::export(&data, &file, "City", None, None, format)?;
        assert_eq!(exported.rows, 25, "the label's nodes, and only those");
        assert!(exported.columns.contains(&"name".to_string()), "{:?}", exported.columns);
        assert!(exported.columns.contains(&"population".to_string()), "{:?}", exported.columns);

        // Into a directory that holds nothing: said to be plaintext, or
        // refused — a database opened over it later with encryption at rest
        // would find values it did not seal.
        let fresh = tmp.path("fresh");
        std::fs::create_dir_all(&fresh).expect("a directory");
        assert!(
            tools::import(&fresh, &file, "City", false).is_err(),
            "an import into a fresh directory went ahead without --plaintext"
        );
        let imported = tools::import(&fresh, &file, "City", true)?;
        assert_eq!(imported.rows, 25);

        let again = Database::open(Options::durable(&fresh))?;
        let set = again
            .session()?
            .run("MATCH (c:City) RETURN count(c), sum(c.population), min(c.name)", ())?
            .into_result_set();
        let row = set.iter().next().expect("one row");
        assert_eq!(row.get(0).and_then(|v| v.as_int()), Some(25));
        assert_eq!(row.get(1).and_then(|v| v.as_int()), Some((1..=25).map(|i| i * 1000).sum::<i64>()));
        assert_eq!(row.get(2).and_then(|v| v.as_str()), Some("city-1"));

        // A directory a database has open is not imported into: the import
        // takes the directory's lock, and the database holds it.
        let e = tools::import(&fresh, &file, "City", true).expect_err("the directory is in use");
        assert_eq!(e.code(), ErrorCode::Io);
        assert_eq!(
            again
                .session()?
                .run("MATCH (c:City) RETURN count(c)", ())?
                .single()
                .and_then(|v| v.as_int()),
            Some(25),
            "and nothing was added"
        );
        again.close()?;
    }
    Ok(())
}

/// Keys kept away from the data directory, in the configuration's `[keys]`,
/// keep the key table that records it encrypted at rest. A sealed directory
/// that holds nothing yet, its marker deleted, shows nothing in its files and
/// is told by that table alone: `export_with` and `import_with`, given the
/// configuration a database would open it with, refuse it by name, naming
/// the table, and the import writes nothing.
#[test]
fn a_sealed_directory_whose_keys_are_kept_elsewhere_is_judged_by_their_key_table() -> Result<(), Error> {
    use engram_server::at_rest::MARKER;
    let tmp = TmpDir::new("elsewhere");
    let plain = tmp.path("plain");
    let db = Database::open(Options::durable(&plain))?;
    db.session()?.run("UNWIND range(1, 5) AS i CREATE (:Doc {i: i})", ())?;
    db.close()?;
    let file = tmp.path("docs.parquet");
    tools::export(&plain, &file, "Doc", None, None, DatasetFormat::Parquet)?;

    // What a first boot under those keys makes of an empty directory: its
    // keys generated in their place, the directory marked and recorded in
    // their key table. Then its marker is deleted.
    let data = tmp.path("data");
    std::fs::create_dir_all(&data).expect("a directory");
    let keys = tmp.path("keys-elsewhere");
    std::fs::create_dir_all(&keys).expect("the keys' directory");
    let text = format!(
        "[auth]\nmode = \"off\"\n[keys]\nkeystore = '{}'\nunlock_file = '{}'\nallow_colocated_unlock = true\n",
        keys.join("keystore").display(),
        keys.join("unlock").display()
    );
    let sec = engram_server::config::SecurityConfig::parse(&text).expect("the configuration parses");
    let decided = engram_server::at_rest::prepare(&sec, &data).expect("a first boot");
    // The key table is one process's at a time: the boot is over.
    drop(decided.at_rest.expect("encrypted at rest"));
    std::fs::remove_file(data.join(MARKER)).expect("the marker deleted");

    let security = Security::Toml(text);
    let refused_by_the_table = |e: Error| {
        let said = e.message();
        assert!(
            said.contains(MARKER) && said.contains("keystore.table") && said.contains("records it encrypted at rest"),
            "refused, but not by the key table the configuration names: {e}"
        );
    };
    let out = tmp.path("out.parquet");
    refused_by_the_table(
        tools::export_with(&data, &out, "Doc", None, None, DatasetFormat::Parquet, &security)
            .expect_err("a sealed directory exported"),
    );
    assert!(!out.exists(), "a refused export writes no file");
    refused_by_the_table(
        tools::import_with(&data, &file, "Doc", true, &security).expect_err("an import into a sealed directory ran"),
    );
    assert!(!data.join("engram.wal").exists(), "a refused import writes nothing");
    Ok(())
}

#[test]
fn a_password_hashed_here_logs_on_to_a_database_configured_with_it() -> Result<(), Error> {
    let phc = tools::hash_password("correct horse")?;
    assert!(phc.starts_with("$argon2id$"), "an argon2id verifier: {phc}");
    assert_ne!(phc, tools::hash_password("correct horse")?, "salted: two hashes of one password differ");
    assert_eq!(
        tools::hash_password("").expect_err("an empty password").code(),
        ErrorCode::InvalidArgument
    );

    let tmp = TmpDir::new("password");
    let verifier = tmp.path("ada.phc");
    std::fs::write(&verifier, format!("{phc}\n")).expect("the verifier is written");
    let config = format!(
        "[auth]\n\
         [[auth.local]]\nsubject = \"ada\"\nverifier = \"file:{}\"\nrealms = [1]\nroles = [\"writer\"]\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:1\"\n",
        verifier.display().to_string().replace('\\', "/")
    );
    let db = Database::open(Options::durable(tmp.path("db")).security(Security::Toml(config)))?;
    let mut s = db.authenticate(
        Credentials::Basic {
            principal: "ada",
            password: "correct horse",
        },
        None,
    )?;
    s.run("CREATE (:LoggedOn)", ())?;
    let e = db
        .authenticate(
            Credentials::Basic {
                principal: "ada",
                password: "incorrect horse",
            },
            None,
        )
        .expect_err("the wrong password");
    assert_eq!(e.code(), ErrorCode::Unauthorized);
    drop(s);
    db.close()?;
    Ok(())
}

/// A key holder keeps a cleartext export (the owner's rule, 2026-09-30;
/// remediation plan L-1340): `export_with` and `import_with`, given the
/// configuration a database opens a directory encrypted at rest with, open
/// it with its keys. The export writes its values in the clear, to a new
/// file only its owner may read, where the plain export refuses the
/// directory; the import seals them into a new directory — encrypted at
/// rest first, as a database's first open of it would encrypt it — and back
/// into the sealed one, and a database opened with the configuration reads
/// every one. Neither log holds a value in the clear.
#[test]
fn a_key_holder_exports_and_imports_a_sealed_directory_with_its_keys() -> Result<(), Error> {
    use engram_server::at_rest::MARKER;
    let tmp = TmpDir::new("keyed");
    let keys = tmp.path("keys-elsewhere");
    std::fs::create_dir_all(&keys).expect("the keys' directory");
    let text = format!(
        "[auth]\nmode = \"off\"\n[keys]\nkeystore = '{}'\nunlock_file = '{}'\nallow_colocated_unlock = true\n",
        keys.join("keystore").display(),
        keys.join("unlock").display()
    );
    let security = Security::Toml(text.clone());
    let opened = |dir: &Path| Database::open(Options::durable(dir).security(Security::Toml(text.clone())));
    let notes = |dir: &Path| -> Result<Vec<String>, Error> {
        let db = opened(dir)?;
        let mut session = db.session()?;
        let notes = session
            .run("MATCH (d:Doc) RETURN d.note ORDER BY d.i, d.note", ())?
            .map(|r| r.map(|r| r.str(0).map(str::to_string).unwrap_or_default()))
            .collect::<Result<Vec<String>, Error>>()?;
        drop(session);
        db.close()?;
        Ok(notes)
    };
    let in_the_clear = |file: &Path| {
        let b = std::fs::read(file).unwrap_or_default();
        b.windows(7).any(|w| w == b"secret-")
    };

    let data = tmp.path("data");
    let db = opened(&data)?;
    db.session()?.run("UNWIND range(1, 5) AS i CREATE (:Doc {i: i, note: 'secret-' + toString(i)})", ())?;
    db.close()?;
    assert!(data.join(MARKER).is_file(), "the fixture: the directory is encrypted at rest");
    assert!(!in_the_clear(&data.join("engram.wal")), "the fixture: its log holds a note in the clear");

    let out = tmp.path("docs.parquet");
    tools::export(&data, &out, "Doc", None, None, DatasetFormat::Parquet).expect_err("exported without its keys");
    assert!(!out.exists(), "a refused export writes no file");
    let report = tools::export_with(&data, &out, "Doc", None, None, DatasetFormat::Parquet, &security)?;
    assert_eq!(report.rows, 5, "{report:?}");
    assert!(in_the_clear(&out), "the key holder's export does not hold the notes in the clear");

    let copy = tmp.path("copy");
    assert_eq!(tools::import_with(&copy, &out, "Doc", false, &security)?.rows, 5);
    assert!(copy.join(MARKER).is_file(), "the new directory was not encrypted at rest");
    assert!(!in_the_clear(&copy.join("engram.wal")), "the keyed import wrote a note in the clear");
    tools::import_with(&data, &out, "Doc", false, &security)?;

    let want: Vec<String> = (1..=5).map(|i| format!("secret-{i}")).collect();
    assert_eq!(notes(&copy)?, want, "the copy does not read what was exported");
    let twice: Vec<String> = want.iter().flat_map(|n| [n.clone(), n.clone()]).collect();
    assert_eq!(notes(&data)?, twice, "the sealed directory does not read what was loaded back");
    Ok(())
}

/// A security configuration that will not parse is the caller's mistake,
/// and the open and the keyed tools say so with one code, InvalidArgument
/// (ledger L-1470): the tools judge the configuration as the open judges it,
/// and the open answered OpenFailed for what the tools answered
/// InvalidArgument. Text and a file alike, and nothing is made of the
/// directory by any of them.
#[test]
fn a_security_configuration_that_will_not_parse_gets_one_code_from_the_open_and_the_tools() -> Result<(), Error> {
    let tmp = TmpDir::new("unparseable");
    let file = tmp.path("engram.toml");
    std::fs::write(&file, "[auth\nmode = ").expect("the configuration is written");
    let input = tmp.path("in.parquet");
    std::fs::write(&input, b"not read").expect("the input is written");
    for security in [Security::Toml("[auth\nmode = ".into()), Security::File(file.clone())] {
        let data = tmp.path("data");
        let opened = Database::open(Options::durable(&data).security(security.clone()))
            .map(|_| ())
            .expect_err("a database opened under a configuration that does not parse");
        let exported = tools::export_with(&data, &tmp.path("out.parquet"), "Doc", None, None, DatasetFormat::Parquet, &security)
            .expect_err("an export under a configuration that does not parse");
        let imported = tools::import_with(&data, &input, "Doc", true, &security)
            .expect_err("an import under a configuration that does not parse");
        for (what, e) in [("Database::open", &opened), ("export_with", &exported), ("import_with", &imported)] {
            assert_eq!(
                e.code(),
                ErrorCode::InvalidArgument,
                "{what} under {security:?} answered {:?}: {e}",
                e.code()
            );
            assert!(e.message().contains("the security configuration"), "{what} does not say what it refused: {e}");
        }
        assert!(!data.exists(), "a refused call made the data directory");
    }
    Ok(())
}

/// The lines a program's log sink is handed.
struct Kept(Mutex<Vec<String>>);

impl LogSink for Kept {
    fn log(&self, _: LogLevel, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// The audit trail's command, run as a function, refuses an argument it
/// does not take as `engram-server audit` refuses it (ledger L-1779): status
/// 2, by name, before the chain is read, where a `--beacon` misspelt
/// verified as if no beacon file were named. An argument the refusal does
/// not repeat, in case it is a secret pasted in the wrong place, is named by
/// its place among the arguments the program passed, the command first. It
/// was named by where it would stand on the binary's command line, after
/// `engram-server audit`, so a program told "argument 6" of the five it
/// passed had nothing to find the argument by. The same calls spelt right do
/// their work, so each refusal is the argument's.
#[test]
fn the_audit_command_refuses_an_argument_it_does_not_take_naming_its_place_among_the_callers_arguments() -> Result<(), Error> {
    let tmp = TmpDir::new("audit");
    let data = tmp.path("db");
    let lines = Arc::new(Kept(Mutex::new(Vec::new())));
    // The program's sink, given to the database it opens, is the process's:
    // the command's diagnostics go there.
    Database::open(Options::durable(&data).security(Security::Defaults).log_sink(lines.clone()))?.close()?;
    let beside = |suffix: &str| {
        let mut p = data.clone().into_os_string();
        p.push(suffix);
        PathBuf::from(p).display().to_string()
    };
    let (chain, beacons, data) = (beside(".audit"), beside(".audit.beacons"), data.display().to_string());
    let arguments = |args: &[&str]| -> Vec<String> { args.iter().map(|a| a.to_string()).collect() };
    let verify = |extra: &[&str]| arguments(&[&["verify", chain.as_str(), "--data-dir", data.as_str()][..], extra].concat());
    // The command's exit code, and what it said to the sink of the refusal.
    let run = |args: &[String]| -> (i32, String) {
        let before = lines.0.lock().unwrap_or_else(|e| e.into_inner()).len();
        let code = tools::audit(args);
        let said = lines.0.lock().unwrap_or_else(|e| e.into_inner())[before..]
            .iter()
            .filter(|l| l.contains("`audit verify`"))
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        (code, said)
    };

    // The controls: the chain stands under the audit key, and against the
    // beacons named, compared without the key, it stands as only that.
    assert_eq!(tools::audit(&verify(&[])), 0, "the control's verify did not find the chain standing");
    assert_eq!(tools::audit(&verify(&["--beacons", &beacons])), 3, "the control's verify against the beacons named");

    // A misspelt flag is named, with the flag it is closest to.
    let (code, said) = run(&verify(&["--beacon", &beacons]));
    assert_eq!(code, 2, "`--beacon`, misspelt, was passed over:\n{said}");
    for named in ["`--beacon`", "`--beacons`"] {
        assert!(said.contains(named), "the refusal does not name {named}:\n{said}");
    }

    // An argument not shaped as a flag, where a flag belongs, is named by its
    // place among the caller's arguments, and never repeated.
    let pasted = verify(&["pasted-s3cret"]);
    let at = pasted.iter().position(|a| a == "pasted-s3cret").expect("the argument is passed") + 1;
    let (code, said) = run(&pasted);
    assert_eq!(code, 2, "an argument where a flag belongs was passed over:\n{said}");
    assert!(
        said.contains(&format!("argument {at},")),
        "the refusal does not name argument {at} of the {} the caller passed, where it put the argument:\n{said}",
        pasted.len()
    );
    assert!(!said.contains("s3cret"), "the refusal repeats what it must name by its place alone:\n{said}");

    // DIR after the flags is refused, never read with a flag taken for it,
    // and named by its place the same way.
    let late = arguments(&["verify", "--data-dir", &data, &chain]);
    let (code, said) = run(&late);
    assert_eq!(code, 2, "DIR after the flags was taken:\n{said}");
    assert!(
        said.contains(&format!("argument {},", late.len())) && said.contains("DIR"),
        "the refusal does not name argument {} of the caller's, DIR given after the flags:\n{said}",
        late.len()
    );
    Ok(())
}
