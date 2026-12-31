#![allow(clippy::disallowed_methods)]
//! The export statements on the library's in-process path (the security
//! plan's NEW-11): what a Bolt client is given and refused, an in-process
//! session is — the same engine check, the same grants. A key holder's
//! export carries the encrypted column decrypted; a session without DECRYPT
//! is given the rows without it; a file on the server needs EXPORT, goes
//! only to the configured export directory, and is sealed unless asked; a
//! cleartext file naming a column the session cannot decrypt is refused by
//! the engine; and every export is a data access on the audit trail, naming
//! where it went and what left decrypted.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Credentials, Database, Error, ErrorCode, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-export-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the test directory");
        TmpDir(dir)
    }

    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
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

fn who(principal: &'static str) -> Credentials<'static> {
    Credentials::Basic { principal, password: "pw" }
}

const SALARY: &str = "salarymark_lib4";

#[test]
fn an_in_process_export_is_held_to_its_principals_keys_and_grants() -> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let exports = secrets.0.join("exports");
    let text = format!(
        "[auth]\ndual_control = false\nadmin_step_up = false\n\
         [export]\ndir = \"{}\"\n\
         [[auth.local]]\nsubject = \"tad\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"tenant_admin:1\"]\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{}\"\nrealms = [1]\nroles = []\n\
         [[auth.local]]\nsubject = \"dan\"\nverifier = \"{}\"\nrealms = [1]\nroles = []\n\
         [[auth.local]]\nsubject = \"erin\"\nverifier = \"{}\"\nrealms = [1]\nroles = []\n",
        exports.display().to_string().replace('\\', "/"),
        secrets.verifier("tad"),
        secrets.verifier("alice"),
        secrets.verifier("dan"),
        secrets.verifier("erin"),
    );
    let db = Database::open(Options::durable(data.0.join("db")).workers(2).security(Security::Toml(text)))
        .expect("an authenticating database opens");
    let mut tad = db.authenticate(who("tad"), None)?;
    for q in [
        "CREATE ROLE payroll FOR REALM 1",
        "GRANT READ ON REALM 1 TO payroll",
        "GRANT WRITE ON REALM 1 TO payroll",
        "GRANT EXPORT ON GRAPH 1/1 TO payroll",
        "GRANT DECRYPT ON GRAPH 1/1 PROPERTIES salary TO payroll",
        "GRANT ROLE payroll TO USER 'alice'",
        "CREATE ROLE staff FOR REALM 1",
        "GRANT READ ON REALM 1 TO staff",
        "GRANT ROLE staff TO USER 'dan'",
        "CREATE ROLE exporter FOR REALM 1",
        "GRANT READ ON REALM 1 TO exporter",
        "GRANT EXPORT ON GRAPH 1/1 TO exporter",
        "GRANT ROLE exporter TO USER 'erin'",
        "CREATE COLUMN KEY hr ON GRAPH 1/1",
        "ALTER PROPERTY salary ON GRAPH 1/1 ENCRYPT WITH KEY hr",
    ] {
        tad.run(q, ())?;
    }
    let mut alice = db.authenticate(who("alice"), Some((1, 1)))?;
    alice.run(&format!("CREATE (:P {{name: 'ann', salary: '{SALARY}'}})"), ())?;

    // The key holder's stream holds the salary, decrypted.
    let rows = alice
        .run("CALL engram.export.nodes('P') YIELD properties RETURN properties.salary", ())?
        .into_result_set();
    assert_eq!(rows.get(0, 0).and_then(|v| v.as_str().map(str::to_string)), Some(SALARY.to_string()));
    // Dan's leaves it out.
    let mut dan = db.authenticate(who("dan"), Some((1, 1)))?;
    let rows = dan
        .run("CALL engram.export.nodes('P') YIELD properties RETURN keys(properties)", ())?
        .into_result_set();
    let keys = rows.get(0, 0).expect("a row");
    assert_eq!(keys.as_list().map(|l| l.len()), Some(1), "only the name: {keys:?}");
    // A file needs EXPORT, which Dan holds no grant of.
    let e = dan
        .run("CALL engram.export.file('P', 'dan.sealed') YIELD rows RETURN rows", ())
        .expect_err("a file export without EXPORT");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{e}");
    assert!(e.message().contains("EXPORT"), "{e}");
    // Alice's: sealed by default, in the clear when asked.
    alice.run("CALL engram.export.file('P', 'payroll.sealed') YIELD rows RETURN rows", ())?;
    alice.run("CALL engram.export.file('P', 'payroll.jsonl', {cleartext: true}) YIELD rows RETURN rows", ())?;
    let sealed = std::fs::read(exports.join("1/1/payroll.sealed")).expect("the sealed export");
    assert!(!sealed.windows(SALARY.len()).any(|w| w == SALARY.as_bytes()), "a sealed export holds the salary in the clear");
    let clear = std::fs::read_to_string(exports.join("1/1/payroll.jsonl")).expect("the cleartext export");
    assert!(clear.contains(SALARY), "{clear}");
    // Erin may write a file and holds no DECRYPT: a cleartext one that names
    // the salary is refused by the engine, by name, and nothing is written.
    let mut erin = db.authenticate(who("erin"), Some((1, 1)))?;
    let e = erin
        .run(
            "CALL engram.export.file('P', 'x.jsonl', {cleartext: true, properties: ['name', 'salary']}) YIELD rows RETURN rows",
            (),
        )
        .expect_err("a cleartext export of a column the session cannot decrypt");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{e}");
    assert!(e.message().contains("DECRYPT") && e.message().contains("`salary`"), "{e}");
    assert!(!exports.join("1/1/x.jsonl").exists(), "a refused export left a file");
    drop((tad, alice, dan, erin));
    db.close()?;

    // Each export is on the audit trail as a data access, naming where it
    // went and the encrypted columns that left decrypted; the two refused
    // ones are not exports. The trail and the keys are beside the data.
    let dir = data.0.join("db");
    let ring = engram_server::audit::open_ring(&engram_server::at_rest::default_keys(&dir), Some(&dir))
        .expect("the keys open");
    let cipher = engram_audit::KeyRingCipher::existing(ring).expect("the audit key is in them");
    let chain = engram_server::config::default_audit_dir(&dir).join("audit.wal");
    let (_, entries, _) = engram_log::Wal::open_anchored(&chain).expect("the chain reads");
    let mut on_the_record: Vec<(String, Vec<String>)> = Vec::new();
    for entry in &entries {
        let event = engram_audit::open_entry(&cipher, entry).expect("a record opens").event;
        let class = event.class();
        if let engram_audit::AuditEvent::Export(x) = event {
            assert_eq!(class, engram_audit::EventClass::DataAccess, "{x:?}");
            assert_eq!((x.graph.0.as_str(), x.label.0.as_str(), x.rows), ("1/1", "P", 1), "{x:?}");
            let to = if x.to == "client" {
                "client"
            } else if x.to.starts_with("sealed file") && x.to.contains("payroll.sealed") {
                "sealed file"
            } else if x.to.starts_with("cleartext file") && x.to.contains("payroll.jsonl") {
                "cleartext file"
            } else {
                panic!("an export on the record to somewhere none went: {x:?}")
            };
            on_the_record.push((to.to_string(), x.decrypted.into_iter().map(|s| s.0).collect()));
        }
    }
    on_the_record.sort();
    let salary = || vec!["1/1/salary".to_string()];
    assert_eq!(
        on_the_record,
        vec![
            ("cleartext file".to_string(), salary()),
            ("client".to_string(), vec![]),
            ("client".to_string(), salary()),
            ("sealed file".to_string(), salary()),
        ],
        "one record for each export: Alice's stream and Dan's, and Alice's two files"
    );
    Ok(())
}

/// A relationship type's export, and a scoped session's, on the in-process
/// path: as over Bolt. The key holder's relationships carry the encrypted
/// property decrypted and a session without DECRYPT's leave it out; a file
/// of them needs EXPORT; and a session held to a scope exports what it
/// reads — a relationship to a node it hides left out, a label it hides
/// refused by name.
#[test]
fn an_in_process_relationship_export_and_a_scoped_export_are_held_as_over_bolt() -> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("rs"), TmpDir::new("rd"));
    let exports = secrets.0.join("exports");
    let text = format!(
        "[auth]\ndual_control = false\nadmin_step_up = false\n\
         [export]\ndir = \"{}\"\n\
         [[auth.local]]\nsubject = \"tad\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"tenant_admin:1\"]\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{}\"\nrealms = [1]\nroles = []\n\
         [[auth.local]]\nsubject = \"dan\"\nverifier = \"{}\"\nrealms = [1]\nroles = []\n\
         [[auth.local]]\nsubject = \"sid\"\nverifier = \"{}\"\nrealms = [1]\nroles = []\n",
        exports.display().to_string().replace('\\', "/"),
        secrets.verifier("tad"),
        secrets.verifier("alice"),
        secrets.verifier("dan"),
        secrets.verifier("sid"),
    );
    let db = Database::open(Options::durable(data.0.join("db")).workers(2).security(Security::Toml(text)))
        .expect("an authenticating database opens");
    let mut tad = db.authenticate(who("tad"), None)?;
    for q in [
        "CREATE ROLE payroll FOR REALM 1",
        "GRANT READ ON REALM 1 TO payroll",
        "GRANT WRITE ON REALM 1 TO payroll",
        "GRANT EXPORT ON GRAPH 1/1 TO payroll",
        "GRANT DECRYPT ON GRAPH 1/1 PROPERTIES salary TO payroll",
        "GRANT ROLE payroll TO USER 'alice'",
        "CREATE ROLE staff FOR REALM 1",
        "GRANT READ ON REALM 1 TO staff",
        "GRANT ROLE staff TO USER 'dan'",
        "CREATE ROLE scoped FOR REALM 1",
        "GRANT READ ON REALM 1 TO scoped",
        "DENY READ ON GRAPH 1/1 NODES Secret TO scoped",
        "GRANT ROLE scoped TO USER 'sid'",
        "CREATE COLUMN KEY hr ON GRAPH 1/1",
        "ALTER PROPERTY salary ON GRAPH 1/1 ENCRYPT WITH KEY hr",
    ] {
        tad.run(q, ())?;
    }
    let mut alice = db.authenticate(who("alice"), Some((1, 1)))?;
    alice.run(
        &format!(
            "CREATE (a:P {{name: 'ann'}})-[:PAID {{salary: '{SALARY}'}}]->(:P {{name: 'bob'}}), \
             (a)-[:PAID {{salary: '{SALARY}'}}]->(:Secret {{name: 'vault'}})"
        ),
        (),
    )?;
    let rows = alice
        .run("CALL engram.export.relationships('PAID') YIELD properties RETURN properties.salary", ())?
        .into_result_set();
    assert_eq!(rows.len(), 2);
    for r in 0..2 {
        assert_eq!(rows.get(r, 0).and_then(|v| v.as_str().map(str::to_string)), Some(SALARY.to_string()));
    }
    let mut dan = db.authenticate(who("dan"), Some((1, 1)))?;
    let rows = dan
        .run("CALL engram.export.relationships('PAID') YIELD properties RETURN size(keys(properties))", ())?
        .into_result_set();
    assert_eq!((rows.len(), rows.get(0, 0).and_then(|v| v.as_int())), (2, Some(0)), "the salary left out");
    let e = dan
        .run("CALL engram.export.file('PAID', 'dan.sealed', {relationships: true}) YIELD rows RETURN rows", ())
        .expect_err("a file export without EXPORT");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{e}");
    assert!(e.message().contains("EXPORT"), "{e}");
    alice.run("CALL engram.export.file('PAID', 'paid.jsonl', {relationships: true, cleartext: true}) YIELD rows RETURN rows", ())?;
    let clear = std::fs::read_to_string(exports.join("1/1/paid.jsonl")).expect("the cleartext export");
    assert!(clear.contains(SALARY) && clear.contains("\"type\":\"PAID\""), "{clear}");
    // Held to its scope: the relationship to the hidden node is left out, and
    // the hidden label is refused by name.
    let mut sid = db.authenticate(who("sid"), Some((1, 1)))?;
    let rows = sid
        .run("CALL engram.export.relationships('PAID') YIELD id RETURN count(id)", ())?
        .into_result_set();
    assert_eq!(rows.get(0, 0).and_then(|v| v.as_int()), Some(1));
    let e = sid
        .run("CALL engram.export.nodes('Secret') YIELD id RETURN id", ())
        .expect_err("an export of a label the scope hides");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{e}");
    assert!(e.message().contains("`Secret`"), "{e}");
    drop((tad, alice, dan, sid));
    db.close()?;
    Ok(())
}
