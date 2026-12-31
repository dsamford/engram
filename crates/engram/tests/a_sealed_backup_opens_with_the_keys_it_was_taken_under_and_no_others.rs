#![allow(clippy::disallowed_methods)] // Files of the test's own.
//! The backup of a database that is encrypted at rest, its keys kept where a
//! configuration names them: taken while it runs, authenticated and restored
//! with those keys, refused with others before anything is written, and the keys
//! are only read.

use std::path::Path;

use engram::{Database, Options, Security, tools, tools::Unproved};

#[path = "support/administered.rs"]
mod administered;

use administered::{Place, answer, logon};

/// Keys and a trail of `name`'s own.
fn keyed(at: &Place, name: &str) -> Security {
    std::fs::create_dir_all(at.p(&format!("{name}-keys"))).expect("the keys' directory");
    at.security(&format!(
        "[keys]\nkeystore = \"{0}/keystore\"\nunlock_file = \"{0}/unlock\"\nallow_colocated_unlock = true\n\n\
         [audit]\ndir = \"{1}\"\nbeacons = \"{1}.beacons\"\n",
        at.text(&format!("{name}-keys")),
        at.text(&format!("{name}-trail")),
    ))
}

fn open(dir: &Path, security: Security) -> Database {
    Database::open(Options::durable(dir).workers(2).security(security)).unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
}

/// What the keys' directory holds, name by name.
fn held(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .expect("the keys")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.is_file() && p.extension().is_none_or(|x| x != "lock"))
        .map(|p| (p.file_name().expect("a name").to_string_lossy().into_owned(), std::fs::read(&p).unwrap_or_default()))
        .collect();
    all.sort();
    all
}

/// A log's and a paged one's: what anybody could have written is not taken for
/// the data of a database that keeps it encrypted, unless its program says so.
#[test]
fn a_backup_in_the_clear_is_refused_for_an_encrypted_database_unless_it_is_accepted() {
    let at = Place::new("clear-backup");
    let clear = Database::open(Options::durable(at.p("clear")).workers(2)).expect("a database in the clear");
    answer(&mut clear.session().expect("a session"), "CREATE (:Crate {n: 1})");
    clear.close().expect("it closes");
    let log = at.p("log.backup");
    assert!(!tools::backup(&at.p("clear"), &log).expect("it is backed up").sealed);
    let options = Options::paged(at.p("paged"), 16 << 20).workers(2).set("backup_reserve_mb", "0").expect("a setting");
    let clear = Database::open(options).expect("a paged database in the clear");
    answer(&mut clear.session().expect("a session"), "CREATE (:Crate {n: 1})");
    let paged = at.p("paged.backup");
    assert!(!clear.backup(&paged).expect("it is backed up").sealed);
    clear.close().expect("it closes");
    // Keys, as an encrypted database has them.
    open(&at.p("other"), keyed(&at, "ours")).close().expect("the other closes");

    let restore = |to: &str, security: &Security, unproved: Unproved| {
        let one = tools::restore_with(&log, &at.p(&format!("{to}-log")), None, security, unproved);
        let two = tools::restore_paged(&paged, &at.p(&format!("{to}-paged")), None, None, security, unproved);
        (one.map(|r| r.authenticated), two.map(|r| r.authenticated))
    };
    let (one, two) = restore("refused", &keyed(&at, "ours"), Unproved::Refused);
    for refused in [one, two] {
        let e = refused.expect_err("what nothing proves was taken for the database's own");
        assert!(e.message().contains("nothing proves"), "{e}");
    }
    assert!(!at.p("refused-log").exists() && !at.p("refused-paged").exists(), "a refused restore made a directory");
    for (to, security, unproved) in [
        ("accepted", keyed(&at, "ours"), Unproved::Accepted),
        // A database in the clear has backups in the clear.
        ("off", Security::Off, Unproved::Refused),
    ] {
        let (one, two) = restore(to, &security, unproved);
        assert_eq!((one.expect(to), two.expect(to)), (false, false), "{to}: it says that something vouched for it");
    }
}

#[test]
fn a_backup_moved_without_its_manifest_does_not_lose_it_to_the_next() {
    let at = Place::new("lone-manifest");
    let (data, out, away) = (at.p("data"), at.p("monday.backup"), at.p("away.backup"));
    Database::open(Options::durable(&data).workers(2)).expect("the database opens").close().expect("it closes");
    tools::backup(&data, &out).expect("it is backed up");
    std::fs::rename(&out, &away).expect("moved");
    let manifest = at.p("monday.backup.manifest.json");
    let said = std::fs::read(&manifest).expect("its manifest stayed");
    let e = tools::backup(&data, &out).expect_err("the next backup was written over another's manifest");
    assert!(e.message().contains("monday.backup.manifest.json"), "{e}");
    assert!(!out.exists(), "a refused backup wrote its file");
    assert_eq!(std::fs::read(&manifest).expect("it is there"), said);
    std::fs::rename(&manifest, at.p("away.backup.manifest.json")).expect("moved after it");
    tools::verify_backup(&away).expect("the two together are whole");
    tools::backup(&data, &out).expect("nothing is in its way");
}

#[test]
fn a_sealed_backup_is_taken_proved_and_restored_with_its_own_keys() {
    let at = Place::new("sealed-backup");
    let (data, out) = (at.p("data"), at.p("monday.backup"));
    let ours = || keyed(&at, "ours");
    let db = open(&data, ours());
    Place::grant(&db);
    answer(&mut logon(&db, "ann"), "UNWIND range(1, 40) AS i CREATE (:Crate {n: i})");

    let told_of_no_key = |what: &str, e: engram::Error, named: &str| {
        assert!(e.message().contains(named), "{what}: it does not name `{named}`: {e}");
        for place in ["-keys", "keystore", "unlock"] {
            assert!(!e.message().contains(place), "{what}: the refusal says where a key is kept: {e}");
        }
    };
    let e = tools::backup(&data, &out).expect_err("a sealed database was backed up without its keys");
    told_of_no_key("a backup without keys", e, "data");
    assert!(!out.exists(), "a refused backup wrote its file");

    // While it runs.
    let taken = tools::backup_with(&data, &out, &ours()).expect("it is backed up");
    assert!(taken.sealed && taken.authenticated && taken.entries > 0, "{taken:?}");
    db.close().expect("the database closes");

    // Another database's keys, which are keys all the same.
    open(&at.p("other"), keyed(&at, "theirs")).close().expect("the other closes");
    let before = (held(&at.p("ours-keys")), held(&at.p("theirs-keys")));

    let looked = tools::verify_backup(&out).expect("it is whole");
    assert!(looked.sealed && !looked.authenticated, "nobody was asked, and it says that it was: {looked:?}");
    assert_eq!(tools::verify_backup_with(&out, &ours()).expect("it is whole"), taken);
    let e = tools::verify_backup_with(&out, &keyed(&at, "theirs")).expect_err("another's keys proved it");
    told_of_no_key("another's keys", e, "monday.backup");

    let restored = at.p("restored");
    for (what, security) in [("no keys", Security::Off), ("another's keys", keyed(&at, "theirs"))] {
        let e = tools::restore_with(&out, &restored, None, &security, Unproved::Accepted).expect_err(what);
        told_of_no_key(what, e, "monday.backup");
        assert!(!restored.exists(), "{what}: a refused restore made its directory");
    }
    let report = tools::restore_with(&out, &restored, None, &ours(), Unproved::Refused).expect("it is restored");
    assert!(report.authenticated, "{report:?}");
    assert_eq!(report.entries, taken.entries);
    assert_eq!((held(&at.p("ours-keys")), held(&at.p("theirs-keys"))), before, "a tool wrote to the keys");

    let db = open(&restored, ours());
    let n = answer(&mut logon(&db, "ann"), "MATCH (c:Crate) RETURN count(c)");
    assert_eq!(n[0][0].as_int(), Some(40));
    db.close().expect("the restored one closes");
}

/// A key manager that is another's than the keystore: the keys it wraps are the
/// configuration's only where that names it.
struct Elsewhere(engram_crypto::LocalCustodian);

impl engram_crypto::Custodian for Elsewhere {
    fn name(&self) -> &str {
        "elsewhere"
    }
    fn root_epoch(&self) -> u32 {
        self.0.root_epoch()
    }
    fn wrap(
        &self,
        id: engram_crypto::KeyId,
        material: &engram_crypto::KeyMaterial,
    ) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
        self.0.wrap(id, material).map(|w| engram_crypto::WrappedKey { custodian: "elsewhere".into(), ..w })
    }
    fn unwrap(
        &self,
        id: engram_crypto::KeyId,
        wrapped: &engram_crypto::WrappedKey,
    ) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
        self.0.unwrap(id, wrapped)
    }
}

/// A tenant's key whose manager can't be asked: the backup is taken, looked at and
/// restored, and each answer counts the key that nobody could ask for.
#[test]
fn a_backup_says_as_it_is_taken_how_many_keys_could_not_be_asked_for() {
    use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
    use engram_server::{at_rest::prepare, config::SecurityConfig};
    use engram_store::{Store, StoredValue};
    use std::sync::Arc;

    let at = Place::new("unasked");
    for (name, unasked) in [("none", 0), ("one", 1)] {
        let (data, out, security) = (at.p(name), at.p(&format!("{name}.backup")), keyed(&at, name));
        std::fs::create_dir_all(&data).expect("the data's directory");
        let Security::Toml(text) = &security else { panic!("the configuration is a text") };
        let at_rest = prepare(&SecurityConfig::parse(text).expect("it parses"), &data).expect("its keys").at_rest.expect("on");
        if unasked > 0 {
            let rng = Arc::new(engram_crypto::SystemKeyRng::new());
            let away: Arc<dyn engram_crypto::Custodian> =
                Arc::new(Elsewhere(engram_crypto::LocalCustodian::new(vec![(1, [7; 32])], rng)));
            at_rest.ring().register(Arc::clone(&away));
            at_rest.ring().bind_realm(Realm(7), away);
        }
        let store = Store::open_wal_with(&data.join("engram.wal"), Some(Arc::clone(&at_rest))).expect("a log");
        for realm in [1, 7] {
            let graph =
                KeyPrefix { realm: Realm(realm), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) };
            for i in 0..5u8 {
                store.put(&graph, &[i], StoredValue::Plain(vec![i; 9])).expect("put");
            }
        }
        drop((store, at_rest));

        let taken = tools::backup_with(&data, &out, &security).expect("it is backed up");
        assert!(taken.authenticated, "{name}: the store's own key is the keystore's");
        assert_eq!(taken.keys_unasked, unasked, "{name}: a backup says something else of its keys than its check found");
        assert_eq!(tools::verify_backup_with(&out, &security).expect("it is whole"), taken, "{name}");
        let report = tools::restore_with(&out, &at.p(&format!("{name}-restored")), None, &security, Unproved::Refused)
            .unwrap_or_else(|e| panic!("{name}: it is not restored: {e}"));
        assert_eq!((report.keys_unasked, report.entries), (unasked, taken.entries), "{name}: the restore's answer");
    }
}
