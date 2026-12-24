//! A program's in-process sessions all come from the program: no address
//! stands between them and the database. The login throttle's count of the
//! accounts a source has failed against — what makes credential stuffing
//! from one address cost it anything — is not kept for them, so one
//! caller's failed logons against account after account do not hold back
//! another caller's first logon. Each account's own failures still back it
//! off.
//!
//! # What this guards
//!
//! Every in-process connection once shared one source the throttle counted.
//! A few mistyped account names in one part of a program — four accounts
//! past the free allowance — then refused every other part's logon as
//! `AuthenticationRateLimit`, for any account that had not logged on
//! in-process since the database opened, for as long as the first part
//! kept failing.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Credentials, Database, ErrorCode, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-throttle-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the test directory");
        TmpDir(dir)
    }

    /// A verifier file for `password`, as the configuration references one.
    fn verifier(&self, name: &str, password: &str) -> String {
        // The test's own cost parameters: the string carries them.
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

/// Alice and Wendy read realm 1.
fn open(secrets: &TmpDir, data: &TmpDir) -> Database {
    let text = format!(
        "[auth]\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.local]]\nsubject = \"wendy\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n",
        secrets.verifier("alice", "correct horse"),
        secrets.verifier("wendy", "battery staple"),
    );
    Database::open(
        Options::durable(data.0.join("db"))
            .workers(2)
            .security(Security::Toml(text)),
    )
    .expect("an authenticating database opens")
}

#[test]
fn one_callers_failed_logons_against_many_accounts_do_not_hold_back_another_callers_logon() {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    // One caller, failing against account after account: past what backs a
    // socket's address off for every account not known good there.
    for i in 1..=8 {
        let name = format!("nobody-{i}");
        let creds = Credentials::Basic {
            principal: &name,
            password: "wrong",
        };
        assert!(db.authenticate(creds, None).is_err(), "{name} logged on");
    }
    // Another caller, as an account that has never logged on in-process.
    let wendy = Credentials::Basic {
        principal: "wendy",
        password: "battery staple",
    };
    let s = db.authenticate(wendy, None).unwrap_or_else(|e| {
        panic!("one caller's failed logons held back another caller's first logon: {e}")
    });
    drop(s);
    db.close().expect("close");
}

#[test]
fn an_accounts_own_failed_logons_still_back_it_off_in_process() {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    for i in 1..=4 {
        let wrong = Credentials::Basic {
            principal: "alice",
            password: "wrong",
        };
        let e = db.authenticate(wrong, None).expect_err("a wrong password");
        assert_eq!(e.code(), ErrorCode::Unauthorized, "attempt {i}");
    }
    let right = Credentials::Basic {
        principal: "alice",
        password: "correct horse",
    };
    let e = db
        .authenticate(right, None)
        .expect_err("four failures back the account off");
    assert_eq!(
        e.code(),
        ErrorCode::AuthenticationRateLimit,
        "four failed logons as alice did not back alice off in-process"
    );
    db.close().expect("close");
}
