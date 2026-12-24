#![allow(clippy::disallowed_methods)]
//! `DROP NAMESPACE` (remediation plan NEW-3) on the library's in-process
//! path, and across a close and a reopen: the in-process session runs the
//! same administration a Bolt client does, so one namespace of a realm is
//! shredded and its sibling kept — and a reopened database learns the drop
//! from its key table, not from anything a writer to the data directory
//! could put back.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Credentials, Database, Error, ErrorCode, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-dropns-{tag}-{}-{}",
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

/// Wendy reads and writes every namespace of realm 1; Kate holds the keys.
/// Realm 1 serves namespaces 1 and 2.
fn open(secrets: &TmpDir, data: &TmpDir) -> Database {
    let text = format!(
        "[auth]\ndual_control = false\nadmin_step_up = false\n\
         [[auth.local]]\nsubject = \"wendy\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"writer\"]\n\
         [[auth.local]]\nsubject = \"kate\"\nverifier = \"{}\"\nrealms = []\nroles = [\"key_admin\"]\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:1\"\n\
         [[namespace]]\nrealm = 1\nnamespace = 2\n",
        secrets.verifier("wendy", "battery staple"),
        secrets.verifier("kate", "correct horse"),
    );
    Database::open(
        Options::durable(data.0.join("db"))
            .workers(2)
            .security(Security::Toml(text)),
    )
    .expect("an authenticating database opens")
}

fn wendy() -> Credentials<'static> {
    Credentials::Basic {
        principal: "wendy",
        password: "battery staple",
    }
}

fn kate() -> Credentials<'static> {
    Credentials::Basic {
        principal: "kate",
        password: "correct horse",
    }
}

fn word(db: &Database, ns: u32) -> Result<Option<String>, Error> {
    let mut s = db.authenticate(wendy(), Some((1, ns)))?;
    let v = s.run("MATCH (d:Doc) RETURN d.word", ())?.single();
    Ok(v.and_then(|v| v.as_str().map(str::to_string)))
}

#[test]
fn a_dropped_namespace_is_gone_in_process_and_after_a_restart() -> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    for (ns, w) in [(1, "one"), (2, "two")] {
        let mut s = db.authenticate(wendy(), Some((1, ns)))?;
        s.run(&format!("CREATE (:Doc {{word: '{w}'}})"), ())?;
    }
    assert_eq!(word(&db, 2)?.as_deref(), Some("two"));
    let mut keys = db.authenticate(kate(), None)?;
    // An encrypted column in the namespace dropped: its key goes with it.
    keys.run("CREATE COLUMN KEY k ON GRAPH 1/2", ())?;
    keys.run("ALTER PROPERTY secret ON GRAPH 1/2 ENCRYPT WITH KEY k", ())?;
    db.authenticate(wendy(), Some((1, 2)))?
        .run("CREATE (:Card {secret: 'a sealed column value'})", ())?;
    let mut held = db.authenticate(wendy(), Some((1, 2)))?;

    let rows = keys.run("DROP NAMESPACE 2 FOR REALM 1", ())?.into_result_set();
    let row = rows.iter().next().expect("one row");
    assert_eq!(row.get(0).and_then(|v| v.as_int()), Some(1), "the realm");
    assert_eq!(row.get(1).and_then(|v| v.as_int()), Some(2), "the namespace");
    assert_eq!(
        row.get(2).and_then(|v| v.as_int()),
        Some(2),
        "the namespace's key and its graph's column key"
    );

    // In-process as over Bolt: the open session is refused, and so is a new
    // one; the sibling namespace of the same realm answers as before.
    let e = held
        .run("MATCH (d:Doc) RETURN d.word", ())
        .expect_err("a statement on the dropped namespace");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{e}");
    let e = word(&db, 2).expect_err("a new session on the dropped namespace");
    assert!(
        matches!(e.code(), ErrorCode::Unauthorized | ErrorCode::GraphNotServed),
        "{e}"
    );
    assert_eq!(word(&db, 1)?.as_deref(), Some("one"));
    drop(held);
    drop(keys);
    db.close()?;

    // Reopened: the drop is the key table's, and outlives the process.
    let db = open(&secrets, &data);
    let e = word(&db, 2).expect_err("the dropped namespace after a restart");
    assert!(
        matches!(e.code(), ErrorCode::Unauthorized | ErrorCode::GraphNotServed),
        "{e}"
    );
    assert_eq!(word(&db, 1)?.as_deref(), Some("one"), "the sibling after a restart");
    let mut s = db.authenticate(wendy(), Some((1, 1)))?;
    s.run("CREATE (:Doc {word: 'still writing'})", ())?;
    let mut keys = db.authenticate(kate(), None)?;
    let e = keys
        .run("DROP NAMESPACE 2 FOR REALM 1", ())
        .expect_err("a namespace is dropped once");
    assert!(e.message().contains("dropped already"), "{e}");
    drop(s);
    drop(keys);
    db.close()?;
    Ok(())
}
