#![allow(clippy::disallowed_methods)]
//! `ROTATE COLUMN KEY … RESEAL` (remediation plan NEW-7) on the library's
//! in-process path, and across a close and a reopen: the in-process session
//! runs the same administration a Bolt client does, so the key's values are
//! rewritten under its new generation and the old one destroyed — and a
//! reopened database still opens every value, with the key keeping its one
//! generation rather than taking the destroyed one for a drop to finish.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Credentials, Database, Error, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-reseal-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the test directory");
        TmpDir(dir)
    }

    fn verifier(&self, name: &str, password: &str) -> String {
        let phc =
            engram_authz::hash_password(password, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
                .expect("the password hashes");
        let p = self.0.join(format!("{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write the verifier");
        format!("file:{}", p.display()).replace('\\', "/")
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        for suffix in [".keys", ".audit"] {
            let mut p = self.0.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_dir_all(PathBuf::from(p));
        }
    }
}

/// Tad administers realm 1; Wendy is one of its members.
fn open(secrets: &TmpDir, data: &TmpDir) -> Database {
    let text = format!(
        "[auth]\ndual_control = false\nadmin_step_up = false\n\
         [[auth.local]]\nsubject = \"tad\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"tenant_admin:1\"]\n\
         [[auth.local]]\nsubject = \"wendy\"\nverifier = \"{}\"\nrealms = [1]\nroles = []\n",
        secrets.verifier("tad", "correct horse"),
        secrets.verifier("wendy", "battery staple"),
    );
    Database::open(
        Options::durable(data.0.join("db"))
            .workers(2)
            .security(Security::Toml(text)),
    )
    .expect("an authenticating database opens")
}

fn tad() -> Credentials<'static> {
    Credentials::Basic {
        principal: "tad",
        password: "correct horse",
    }
}

fn wendy() -> Credentials<'static> {
    Credentials::Basic {
        principal: "wendy",
        password: "battery staple",
    }
}

/// Every salary Wendy reads.
fn salaries(db: &Database) -> Result<BTreeSet<String>, Error> {
    let mut s = db.authenticate(wendy(), Some((1, 1)))?;
    let rows = s.run("MATCH (p:P) RETURN p.salary", ())?.into_result_set();
    Ok(rows
        .iter()
        .filter_map(|r| r.get(0).and_then(|v| v.as_str().map(str::to_string)))
        .collect())
}

/// `salary`'s key generations and state, as `SHOW ENCRYPTED PROPERTIES`
/// lists them.
fn shown(db: &Database) -> Result<(Option<i64>, Option<String>), Error> {
    let mut s = db.authenticate(tad(), None)?;
    let rows = s.run("SHOW ENCRYPTED PROPERTIES ON GRAPH 1/1", ())?.into_result_set();
    let row = rows.iter().next().expect("salary is listed");
    Ok((
        row.get(4).and_then(|v| v.as_int()),
        row.get(7).and_then(|v| v.as_str().map(str::to_string)),
    ))
}

#[test]
fn a_column_key_reseals_in_process_and_after_a_restart() -> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    let mut admin = db.authenticate(tad(), None)?;
    for q in [
        "CREATE ROLE payroll FOR REALM 1",
        "GRANT READ ON REALM 1 TO payroll",
        "GRANT WRITE ON REALM 1 TO payroll",
        "GRANT DECRYPT ON GRAPH 1/1 PROPERTIES salary TO payroll",
        "GRANT ROLE payroll TO USER 'wendy'",
        "CREATE COLUMN KEY hr ON GRAPH 1/1",
        "ALTER PROPERTY salary ON GRAPH 1/1 ENCRYPT WITH KEY hr",
    ] {
        admin.run(q, ())?;
    }
    let mut s = db.authenticate(wendy(), Some((1, 1)))?;
    let want: BTreeSet<String> = (0..40).map(|i| format!("salary-{i}")).collect();
    for v in &want {
        s.run(&format!("CREATE (:P {{salary: '{v}'}})"), ())?;
    }
    drop(s);

    let rows = admin
        .run("ROTATE COLUMN KEY hr ON GRAPH 1/1 RESEAL", ())?
        .into_result_set();
    assert_eq!(rows.get(0, 0).and_then(|v| v.as_str().map(str::to_string)).as_deref(), Some("hr"));
    assert_eq!(rows.get(0, 2).and_then(|v| v.as_int()), Some(40), "every value resealed");
    assert_eq!(rows.get(0, 3).and_then(|v| v.as_int()), Some(1), "the old generation destroyed");
    assert_eq!(salaries(&db)?, want, "every value opens in process, under the new generation alone");
    assert_eq!(shown(&db)?, (Some(1), Some("ACTIVE".into())));
    drop(admin);
    db.close()?;

    // Reopened: the key is live, with one generation, and opens every value.
    let db = open(&secrets, &data);
    assert_eq!(salaries(&db)?, want, "every value opens after a restart");
    assert_eq!(shown(&db)?, (Some(1), Some("ACTIVE".into())), "the key was not taken for one a drop destroyed");
    db.close()?;
    Ok(())
}
