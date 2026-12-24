#![allow(clippy::disallowed_methods)]
//! The graphs a database holds open are bounded, and on a database that
//! keeps tenants apart the bound is each tenant's own: one tenant opening
//! its graphs never closes a graph of another's.
//!
//! # What this guards
//!
//! A graph nothing is using is closed once more are open than
//! `resident_graphs` allows, and opened again when a session next names it.
//! Closing it drops everything it had built in memory — its adjacency
//! tables, its indexes, the property values it had read — and the tenant's
//! next statement pays to build them again. With one count for every tenant,
//! the least recently used graph went first whoever's it was: a tenant that
//! opened enough of its own graphs closed its neighbours', and a neighbour
//! could time the rebuild to learn that it had. The same channel the engine
//! closes inside a graph (what a graph keeps is kept against its own
//! commits) was open one level up.
//!
//! In-process, because the library's sessions resolve their graphs through
//! the same holder a Bolt session's do, and a program that embeds the
//! database for several tenants is held to the same isolation.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram::{Credentials, Database, Error, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-resident-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the test directory");
        TmpDir(dir)
    }

    /// A verifier file for `password`, as the configuration references one.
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
        let beside = self.0.clone().into_os_string();
        for suffix in [".keys", ".audit"] {
            let mut p = beside.clone();
            p.push(suffix);
            let _ = std::fs::remove_dir_all(PathBuf::from(p));
        }
    }
}

/// The graphs bob's realm declares.
const BOBS: u32 = 5;
/// Idle graphs held: one for each of the three tenants' realms served.
const RESIDENT: &str = "3";

/// Ann's realm 3 has one graph and bob's realm 2 has five; the default
/// graph is realm 1's.
fn open(secrets: &TmpDir, data: &TmpDir) -> Database {
    let mut text = String::from("[auth]\n[[namespace]]\nrealm = 3\nnamespace = 1\n");
    for ns in 1..=BOBS {
        text.push_str(&format!("[[namespace]]\nrealm = 2\nnamespace = {ns}\n"));
    }
    for (who, realm) in [("ann", 3), ("bob", 2)] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [{realm}]\nroles = [\"{who}s\"]\n\
             [[auth.role]]\nname = \"{who}s\"\n\
             [[auth.grant]]\nrole = \"{who}s\"\naction = \"read\"\nresource = \"realm:{realm}\"\n\
             [[auth.grant]]\nrole = \"{who}s\"\naction = \"write\"\nresource = \"realm:{realm}\"\n",
            secrets.verifier(who, "pw"),
        ));
    }
    Database::open(
        Options::durable(data.0.join("db"))
            .workers(2)
            .security(Security::Toml(text))
            .set("resident_graphs", RESIDENT)
            .expect("a setting by name"),
    )
    .expect("an authenticating database opens")
}

fn as_(who: &'static str) -> Credentials<'static> {
    Credentials::Basic {
        principal: who,
        password: "pw",
    }
}

fn dropped(db: &Database) -> f64 {
    db.admin()
        .counters()
        .get("engram_server_graphs_dropped_total")
        .copied()
        .unwrap_or(0.0)
}

#[test]
fn one_tenant_opening_its_graphs_never_closes_another_tenants() -> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);

    // Ann uses her graph and goes: it is idle, and the oldest there is.
    let mut ann = db.authenticate(as_("ann"), None)?;
    assert_eq!(ann.graph_coordinate()?, (3, 1));
    ann.run("CREATE (:Hers {v: 1})", ())?;
    drop(ann);
    assert!(db.admin().graphs().contains(&(3, 1)), "ann's graph was not opened");

    // Bob walks his five, a session in each and one at a time, until graphs
    // have been closed for it: how soon a session's graph is let go once
    // the session has gone is the database's business.
    let walk = || -> Result<(), Error> {
        for ns in 1..=BOBS {
            let mut bob = db.authenticate(as_("bob"), Some((2, ns)))?;
            bob.run("RETURN 1", ())?;
            drop(bob);
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    };
    let before = dropped(&db);
    let deadline = Instant::now() + Duration::from_secs(20);
    while dropped(&db) < before + 4.0 {
        assert!(
            Instant::now() < deadline,
            "bob walked his graphs for twenty seconds and nothing was closed, so this proves nothing: {:?}",
            db.admin().graphs()
        );
        walk()?;
    }
    // And bob is bounded by his own share. As each of his graphs is opened
    // there are the one he is opening and one of his idle: two — and more
    // only while the end of a session of his has yet to be served, which a
    // further walk waits out.
    let bobs = |db: &Database| db.admin().graphs().iter().filter(|(realm, _)| *realm == 2).count();
    while bobs(&db) > 2 && Instant::now() < deadline {
        walk()?;
    }

    let open = db.admin().graphs();
    assert!(
        open.contains(&(3, 1)),
        "ann's idle graph was closed to make room for bob's: bob opening his own graphs threw away \
         everything hers had built, which she pays to rebuild and can time. Open: {open:?}"
    );
    assert!(
        bobs(&db) <= 2,
        "bob holds {} graphs open past his share of the {RESIDENT} held idle: {open:?}",
        bobs(&db)
    );

    // Her graph answers as it did.
    let mut ann = db.authenticate(as_("ann"), None)?;
    let n = ann.run("MATCH (h:Hers) RETURN count(h)", ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(1));
    drop(ann);
    db.close()?;
    Ok(())
}
