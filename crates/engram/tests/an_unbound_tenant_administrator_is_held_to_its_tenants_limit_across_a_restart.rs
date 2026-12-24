//! A tenant's administrators who log on bound to no graph are held to the
//! tenant's subject limit across a restart, as before it (L-1615; the
//! owner's items 47 and 48). Such a session's records are the server's, and
//! its identity is pseudonymised in the server's own realm, which no limit
//! holds; it is counted against its tenant from its login. The count was
//! rebuilt from the subject table when the trail opened, and the table said
//! nothing of which tenant an entry of the server's realm was counted
//! against: after a restart the tenant held none of them, so a tenant whose
//! identity provider mints a fresh administrator for every session grew the
//! server's realm by as many as its limit again after each restart. The
//! table keeps, beside each such entry, the tenants it is counted against.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Credentials, Database, ErrorCode, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-unbound-admins-{tag}-{}-{}",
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

/// Realm 1's three administrators, none of them granted its data, and
/// Bob, realm 2's administrator; each tenant's realm holds two identities
/// in the audit subject table.
fn open(secrets: &TmpDir, data: &TmpDir) -> Database {
    let mut text = String::from(
        "[auth]\nadmin_step_up = false\ndual_control = false\n\
         [audit]\nsubjects_per_tenant = 2\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n",
    );
    for (who, realm) in [("ann", 1), ("abe", 1), ("amy", 1), ("bob", 2)] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [{realm}]\nroles = [\"tenant_admin:{realm}\"]\n",
            secrets.verifier(who, "pw")
        ));
    }
    Database::open(Options::durable(data.0.join("db")).workers(2).security(Security::Toml(text)))
        .expect("an authenticating database opens")
}

/// A logon as `who` naming no graph: an administrator's, bound to none.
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
fn an_unbound_tenant_administrator_is_held_to_its_tenants_limit_across_a_restart() {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    // Realm 1's two identities, each an administrator bound to no graph.
    for who in ["ann", "abe"] {
        drop(logon(&db, who).unwrap_or_else(|e| panic!("{who}, one of realm 1's two, could not log on: {e}")));
    }
    let refused = logon(&db, "amy").map(drop).expect_err("a third identity of realm 1 logged on");
    assert!(
        refused.code() == ErrorCode::Unauthorized && refused.to_string().contains("realm 1's audit subject table holds 2"),
        "the fixture: a third identity of realm 1 was not refused for realm 1's limit: {refused}"
    );
    db.close().expect("close");

    // Restarted: realm 1 holds its two administrators still.
    let db = open(&secrets, &data);
    let refused = logon(&db, "amy").map(drop).expect_err("after a restart, a third identity of realm 1 logged on");
    assert_eq!(refused.code(), ErrorCode::Unauthorized, "{refused}");
    assert!(
        refused.to_string().contains("realm 1's audit subject table holds 2 identities"),
        "after a restart, a third identity of realm 1 was not refused for realm 1's limit: {refused}"
    );
    // Its two still log on, and realm 2 is not held back.
    for who in ["ann", "abe", "bob"] {
        drop(logon(&db, who).unwrap_or_else(|e| panic!("{who} could not log on after the restart: {e}")));
    }
    db.close().expect("close");
}
