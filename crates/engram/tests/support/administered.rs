//! A database with accounts, opened in process: `tad` administers realm 1,
//! `sam` the server, and `ann` reads and writes once [`Place::grant`] ran.
//!
//! Test code only; each test file that needs one includes this file by path.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram::{Credentials, Database, Options, Row, Security, Session, Value};

/// A directory of a test's own, gone with it.
pub struct Place(PathBuf);

impl Place {
    pub fn new(tag: &str) -> Place {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("engram-lib-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the test's directory");
        for name in ["tad", "sam", "ann"] {
            let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
                .expect("the password hashes");
            std::fs::write(dir.join(format!("{name}.phc")), format!("{phc}\n")).expect("the verifier");
        }
        Place(dir)
    }

    pub fn p(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// `name` in this directory as a configuration or a statement writes it.
    pub fn text(&self, name: &str) -> String {
        self.p(name).display().to_string().replace('\\', "/")
    }

    /// The accounts, and `more` of the configuration.
    pub fn security(&self, more: &str) -> Security {
        let mut text = String::from("[auth]\ndual_control = false\nadmin_step_up = false\n");
        for (name, realms, role) in [("tad", "[1]", "\"tenant_admin:1\""), ("sam", "[]", "\"server_admin\""), ("ann", "[1]", "")] {
            text.push_str(&format!(
                "[[auth.local]]\nsubject = \"{name}\"\nverifier = \"file:{}\"\nrealms = {realms}\nroles = [{role}]\n",
                self.text(&format!("{name}.phc")),
            ));
        }
        Security::Toml(text + more)
    }

    /// Give `ann` her rights.
    pub fn grant(db: &Database) {
        let mut tad = logon(db, "tad");
        for q in [
            "CREATE ROLE clerk FOR REALM 1",
            "GRANT READ ON REALM 1 TO clerk",
            "GRANT WRITE ON REALM 1 TO clerk",
            "GRANT ROLE clerk TO USER 'ann'",
        ] {
            answer(&mut tad, q);
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn paged(dir: &Path, security: Security) -> Database {
    Database::open(Options::paged(dir, 16 << 20).workers(2).security(security)).expect("the database opens")
}

/// A session of `name`: `ann`'s is of the graph 1/1. `tad` and `sam` administer
/// and may read nothing, so that they log on to no graph: naming one they may
/// not open is refused.
pub fn logon(db: &Database, name: &'static str) -> Session {
    let who = Credentials::Basic { principal: name, password: "pw" };
    db.authenticate(who, (name == "ann").then_some((1, 1))).unwrap_or_else(|e| panic!("{name}: {e}"))
}

pub fn answer(s: &mut Session, text: &str) -> Vec<Vec<Value>> {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

/// `BACKUP STORE TO 'dest'`, waited for to its end: how `SHOW BACKUP` says it
/// ended.
pub fn back_up(db: &Database, dest: &str) -> String {
    let mut sam = logon(db, "sam");
    answer(&mut sam, &format!("BACKUP STORE TO '{dest}'"));
    let began = Instant::now();
    loop {
        let shown = answer(&mut sam, "SHOW BACKUP");
        let state = shown[0][1].as_str().expect("a state").to_string();
        if state != "running" {
            assert_eq!(shown[0][0].as_str(), Some(dest), "another backup is shown");
            return state;
        }
        assert!(began.elapsed() < Duration::from_secs(60), "the backup did not end");
        std::thread::sleep(Duration::from_millis(20));
    }
}
