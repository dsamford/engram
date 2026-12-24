//! An in-process logon of a new identity past its tenant's subject limit is
//! refused by name, as a Bolt client's is (L-962): every identity a record
//! names is an entry the audit subject table keeps for good, so each
//! tenant's realm holds at most `[audit] subjects_per_tenant` of them. Past
//! it, a logon that would name a new identity there is refused before
//! anything names it on the trail; an identity the realm holds still logs on;
//! and another tenant's new identities are taken as before.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Credentials, Database, ErrorCode, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-subject-limit-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        // A run with a reused pid would otherwise meet what an earlier one
        // left beside it: its keys, its trail and its beacons.
        remove_with_siblings(&dir);
        std::fs::create_dir_all(&dir).expect("create the test directory");
        TmpDir(dir)
    }

    /// A verifier file for `password`, as the configuration references one.
    fn verifier(&self, name: &str, password: &str) -> String {
        let phc = engram_authz::hash_password(password, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("the password hashes");
        let p = self.0.join(format!("{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write the verifier");
        format!("file:{}", p.display()).replace('\\', "/")
    }
}

/// `dir`, and what a database opened in it keeps beside it.
fn remove_with_siblings(dir: &std::path::Path) {
    let _ = std::fs::remove_dir_all(dir);
    for suffix in [".keys", ".audit", ".audit.beacons"] {
        let mut p = dir.to_path_buf().into_os_string();
        p.push(suffix);
        let p = PathBuf::from(p);
        let _ = std::fs::remove_dir_all(&p);
        let _ = std::fs::remove_file(&p);
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        remove_with_siblings(&self.0);
    }
}

/// Alice and Wendy read realm 1, Bob realm 2; each tenant's realm holds one
/// identity in the audit subject table.
fn open(secrets: &TmpDir, data: &TmpDir) -> Database {
    let mut text = String::from(
        "[auth]\n\
         [audit]\nsubjects_per_tenant = 1\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:2\"\n",
    );
    for (who, realm) in [("alice", 1), ("wendy", 1), ("bob", 2)] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [{realm}]\nroles = [\"reader\"]\n",
            secrets.verifier(who, "pw")
        ));
    }
    Database::open(Options::durable(data.0.join("db")).workers(2).security(Security::Toml(text)))
        .expect("an authenticating database opens")
}

fn logon(db: &Database, who: &str) -> Result<engram::Session, engram::Error> {
    db.authenticate(
        Credentials::Basic {
            principal: who,
            password: "pw",
        },
        None,
    )
}

#[test]
fn an_in_process_logon_of_a_new_identity_past_its_tenants_subject_limit_is_refused() {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    drop(logon(&db, "alice").expect("realm 1's first identity logs on"));
    let refused = logon(&db, "wendy").map(drop).expect_err("a second identity of realm 1 logged on");
    assert_eq!(refused.code(), ErrorCode::Unauthorized, "{refused}");
    assert!(
        refused.to_string().contains("realm 1's audit subject table holds 1 identities"),
        "the refusal does not say what was refused: {refused}"
    );
    drop(logon(&db, "alice").expect("an identity realm 1 holds was refused"));
    drop(logon(&db, "bob").expect("realm 1's limit held back realm 2's first identity"));
    db.close().expect("close");
}

/// An in-process logon naming a graph its identity cannot open is no way
/// past the limit (L-962; the review of P-owner-audit-scale): the identity is
/// counted against its own tenant before its graph is looked at, and is
/// refused for its tenant's limit, as a Bolt client's is.
#[test]
fn an_in_process_logon_naming_a_graph_it_cannot_open_is_refused_for_its_tenants_limit() {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    drop(logon(&db, "alice").expect("realm 1's first identity logs on"));
    let refused = db
        .authenticate(
            Credentials::Basic {
                principal: "wendy",
                password: "pw",
            },
            Some((2, 1)),
        )
        .map(drop)
        .expect_err("realm 1's second identity opened realm 2's graph");
    assert_eq!(refused.code(), ErrorCode::Unauthorized, "{refused}");
    assert!(
        refused.to_string().contains("realm 1's audit subject table holds 1 identities"),
        "a logon naming a graph its identity cannot open was not refused for its tenant's limit: {refused}"
    );
    drop(logon(&db, "bob").expect("realm 1's limit held back realm 2's first identity"));
    db.close().expect("close");
}
