#![allow(clippy::disallowed_methods)]
//! On a database that authenticates, a session opened in-process is who it
//! logged on as and nobody else: it is refused without credentials, it may
//! do only what its principal's grants allow, and what it does is on the
//! audit trail.
//!
//! # What this guards
//!
//! The library and the server are one engine, and the reason the library's
//! session speaks the server's own protocol is so that this is true WITHOUT
//! a second implementation of authorization. That is a claim about the
//! design; this is the test of it. A reader that could write here, or a
//! session that could be opened with no credentials, would mean the
//! in-process path had found a way round the checks a Bolt client meets —
//! which is exactly the defect an embedding API is most likely to grow.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Credentials, Database, Error, ErrorCode, Options, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-auth-{tag}-{}-{}",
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
        let mut beside = self.0.clone().into_os_string();
        for suffix in [".keys", ".audit"] {
            let mut p = beside.clone();
            p.push(suffix);
            let _ = std::fs::remove_dir_all(PathBuf::from(p));
        }
        beside.clear();
    }
}

/// Alice reads realm 1; Wendy reads and writes it.
fn open(secrets: &TmpDir, data: &TmpDir) -> Database {
    open_with(secrets, data, |o| o)
}

/// [`open`], with `adjust` applied to its options.
fn open_with(secrets: &TmpDir, data: &TmpDir, adjust: impl FnOnce(Options) -> Options) -> Database {
    let text = format!(
        "[auth]\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.local]]\nsubject = \"wendy\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"writer\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:1\"\n",
        secrets.verifier("alice", "correct horse"),
        secrets.verifier("wendy", "battery staple"),
    );
    Database::open(adjust(
        Options::durable(data.0.join("db"))
            .workers(2)
            .security(Security::Toml(text)),
    ))
    .expect("an authenticating database opens")
}

fn alice() -> Credentials<'static> {
    Credentials::Basic {
        principal: "alice",
        password: "correct horse",
    }
}

fn wendy() -> Credentials<'static> {
    Credentials::Basic {
        principal: "wendy",
        password: "battery staple",
    }
}

#[test]
fn a_session_with_no_credentials_is_refused() {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    assert!(db.authenticates());
    let e = db.session().expect_err("nobody is not a principal here");
    assert_eq!(e.code(), ErrorCode::Unauthorized);
    db.close().expect("close");
}

#[test]
fn a_wrong_password_is_refused_and_says_nothing_of_why() {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    for creds in [
        Credentials::Basic {
            principal: "alice",
            password: "wrong",
        },
        Credentials::Basic {
            principal: "nobody",
            password: "correct horse",
        },
    ] {
        let e = db.authenticate(creds, None).expect_err("a failed logon");
        assert_eq!(e.code(), ErrorCode::Unauthorized);
        assert_eq!(
            e.message(),
            "authentication failed",
            "one message for an unknown account and a wrong password"
        );
    }
    db.close().expect("close");
}

#[test]
fn a_reader_reads_and_is_refused_a_write_and_a_writer_writes() -> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);

    let mut writer = db.authenticate(wendy(), None)?;
    assert_eq!(writer.principal()?.as_deref(), Some("wendy"));
    writer.run("CREATE (:Doc {title: 'one'})", ())?;

    let mut reader = db.authenticate(alice(), None)?;
    assert_eq!(reader.principal()?.as_deref(), Some("alice"));
    let n = reader.run("MATCH (d:Doc) RETURN count(d)", ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(1), "a reader reads");

    let e = reader
        .run("CREATE (:Doc {title: 'two'})", ())
        .expect_err("a reader does not write");
    assert_eq!(e.code(), ErrorCode::Forbidden);
    // Not through the typed operations either: they are statements.
    let e = reader
        .graph()
        .create_node(&["Doc"], [("title", "three")])
        .expect_err("nor this way");
    assert_eq!(e.code(), ErrorCode::Forbidden);
    let e = reader
        .run("MATCH (d:Doc) SET d.title = 'changed'", ())
        .expect_err("nor by changing what is there");
    assert_eq!(e.code(), ErrorCode::Forbidden);
    // Nor inside a transaction.
    let mut tx = reader.begin()?;
    let e = tx
        .run("CREATE (:Doc)", ())
        .expect_err("nor in a transaction");
    assert_eq!(e.code(), ErrorCode::Forbidden);
    drop(tx);

    let n = writer
        .run("MATCH (d:Doc) RETURN count(d), collect(d.title)", ())?
        .into_result_set();
    let row = n.iter().next().expect("one row");
    assert_eq!(
        row.get(0).and_then(|v| v.as_int()),
        Some(1),
        "nothing a reader tried was written"
    );
    assert_eq!(
        row.get(1)
            .and_then(|v| v.as_list())
            .and_then(|l| l.get(0))
            .and_then(|v| v.as_str()),
        Some("one")
    );
    // The reader's session is still good for what it may do.
    assert_eq!(
        reader
            .run("MATCH (d:Doc) RETURN count(d)", ())?
            .single()
            .and_then(|v| v.as_int()),
        Some(1)
    );
    db.close()?;
    Ok(())
}

#[test]
fn a_principal_is_refused_a_graph_it_may_not_open() {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    // Realm 2 is neither served nor alice's.
    let e = db
        .authenticate(alice(), Some((2, 1)))
        .expect_err("not her graph");
    assert!(
        matches!(
            e.code(),
            ErrorCode::Unauthorized | ErrorCode::GraphNotServed
        ),
        "{e}"
    );
    db.close().expect("close");
}

#[test]
fn administration_is_a_statement_and_is_refused_to_a_principal_without_the_right()
-> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    let mut writer = db.authenticate(wendy(), None)?;
    let e = writer
        .run("CREATE ROLE auditor", ())
        .expect_err("a writer does not administer");
    assert_eq!(e.code(), ErrorCode::Forbidden);
    let e = writer
        .run("SHOW ROLES", ())
        .expect_err("nor read the catalogue");
    assert_eq!(e.code(), ErrorCode::Forbidden);
    db.close()?;
    Ok(())
}

#[test]
fn the_open_reports_what_its_defaults_weaken() {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    let report = db.open_report();
    // No [keys] was configured: the keystore is generated beside the data,
    // which the open says rather than leaving for an operator to discover.
    assert!(
        report.weakened.iter().any(|w| w.contains("keys")),
        "the generated keystore is reported as a weakened default: {report:?}"
    );
    assert!(
        report
            .notices
            .iter()
            .any(|n| n.contains("encryption at rest")),
        "and that values are sealed at rest: {report:?}"
    );
    db.close().expect("close");
}

/// `auth_threads` is a setting by name: set to `0`, LOGON credentials are
/// verified on the engine workers, the stall the authentication pool exists
/// to remove. The open says so, as it says every weakened default.
#[test]
fn verifying_logons_on_the_engine_workers_is_reported_as_a_weakened_default() {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open_with(&secrets, &data, |o| o.set("auth_threads", "0").expect("a setting by name"));
    let report = db.open_report();
    assert!(
        report.weakened.iter().any(|w| w.contains("auth_threads")),
        "verifying LOGONs on the workers was not reported: {report:?}"
    );
    // And it still authenticates, on the workers.
    drop(db.authenticate(alice(), None).expect("alice logs on"));
    db.close().expect("close");

    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    assert!(
        !db.open_report().weakened.iter().any(|w| w.contains("auth_threads")),
        "the default pool was reported as weakened: {:?}",
        db.open_report()
    );
    db.close().expect("close");
}

#[test]
fn what_a_session_did_is_on_an_audit_trail_that_verifies_after_the_close() -> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    {
        let mut writer = db.authenticate(wendy(), None)?;
        writer.run("CREATE (:Audited)", ())?;
        let mut reader = db.authenticate(alice(), None)?;
        let _ = reader.run("CREATE (:Denied)", ());
        let _ = db.authenticate(
            Credentials::Basic {
                principal: "alice",
                password: "wrong",
            },
            None,
        );
    }
    let closed = db.close()?;
    assert_eq!(
        closed.audit_beaconed,
        Some(true),
        "the close made the trail's last records durable and beaconed them"
    );

    // The trail is kept beside the data directory, and the operator's own
    // tool verifies it — with no database running.
    let mut trail = data.0.join("db").into_os_string();
    trail.push(".audit");
    let trail = PathBuf::from(trail);
    assert!(
        trail.is_dir(),
        "the audit trail is beside the data: {}",
        trail.display()
    );
    let code = engram::tools::audit(&[
        "verify".to_string(),
        trail.display().to_string(),
        "--data-dir".to_string(),
        data.0.join("db").display().to_string(),
    ]);
    assert_eq!(code, 0, "the chain a closed database left verifies");
    Ok(())
}

/// In-process as over Bolt, a session bound to no graph is held to the
/// limits of the realm it acts in (remediation plan M37): a tenant's
/// administrator, to its own tenant's — never to the realm of the default
/// graph its session holds, which is another tenant's. Charged there, realm
/// 2's administrator spent realm 1's allowance, and a program serving realm
/// 1 in-process found its statements refused for another tenant's work.
#[test]
fn an_in_process_session_bound_to_no_graph_is_held_to_its_own_realms_limits() -> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         [limits]\nstatements_per_second = 0\nstatement_burst = 0\n\
         realm_statements_per_second = 1\nrealm_statement_burst = 3\n\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.local]]\nsubject = \"tara\"\nverifier = \"{}\"\nrealms = [2]\nroles = [\"tenant_admin:2\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n",
        secrets.verifier("alice", "correct horse"),
        secrets.verifier("tara", "tenant two"),
    );
    let db = Database::open(
        Options::durable(data.0.join("db"))
            .workers(2)
            .security(Security::Toml(text)),
    )?;
    // Admitted unless the answer is the rate limit's, whatever else it is: a
    // session bound to no graph may be refused the statement itself.
    let limited = |s: &mut engram::Session| {
        matches!(s.run("RETURN 1", ()), Err(e) if e.code() == ErrorCode::RateLimited)
    };
    let mut tara = db.authenticate(
        Credentials::Basic {
            principal: "tara",
            password: "tenant two",
        },
        None,
    )?;
    for i in 0..3 {
        assert!(
            !limited(&mut tara),
            "realm 2's administrator was refused its statement {i}, inside its realm's burst"
        );
    }
    assert!(
        limited(&mut tara),
        "realm 2's administrator ran past its realm's burst"
    );
    let mut reader = db.authenticate(alice(), None)?;
    for i in 0..3 {
        assert!(
            !limited(&mut reader),
            "realm 1's statement {i} was refused in-process: realm 2's administrator spent realm 1's allowance"
        );
    }
    db.close()?;
    Ok(())
}

/// A program that relays its users' logons opens each under the client's
/// label (`authenticate_from`), and the label is a throttle source of its
/// own: a client that keeps failing against accounts is held back from an
/// account it has not logged on as, while the same logon under another
/// client's label, or the program's own, goes through. A label is required,
/// and bounded.
#[test]
fn a_relayed_clients_failed_logons_hold_back_that_client_and_no_other() -> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    let e = db.authenticate_from("", alice(), None).expect_err("no client is named");
    assert_eq!(e.code(), ErrorCode::InvalidArgument);
    let long = "x".repeat(engram::MAX_CLIENT_LABEL_BYTES + 1);
    let e = db.authenticate_from(&long, alice(), None).expect_err("a label past its bound");
    assert_eq!(e.code(), ErrorCode::InvalidArgument);

    // One relayed client guesses at accounts until eight guesses have been
    // checked and failed. Each one past the third holds the client back for
    // twice as long as the one before, so the eighth holds it for seconds;
    // a guess made while it is held back is refused unchecked, and waits.
    let mut failed = 0;
    for n in 0..1000 {
        if failed == 8 {
            break;
        }
        let name = format!("guess-{n}");
        let guess = Credentials::Basic {
            principal: &name,
            password: "wrong",
        };
        match db.authenticate_from("gateway-a", guess, None).map(|_| ()) {
            Err(e) if e.code() == ErrorCode::Unauthorized => failed += 1,
            Err(e) if e.code() == ErrorCode::AuthenticationRateLimit => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            other => panic!("a guess was answered {other:?}"),
        }
    }
    assert_eq!(failed, 8, "the guesses were never checked");
    // That client is held back from an account it has not logged on as.
    let e = db
        .authenticate_from("gateway-a", alice(), None)
        .map(|_| ())
        .expect_err("the guessing client is held back");
    assert_eq!(e.code(), ErrorCode::AuthenticationRateLimit, "{e:?}");
    // No one else is: another client, and the program itself.
    let mut relayed = db.authenticate_from("gateway-b", alice(), None)?;
    assert_eq!(relayed.principal()?.as_deref(), Some("alice"));
    let n = relayed.run("RETURN 1", ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(1));
    drop(relayed);
    let own = db.authenticate(alice(), None)?;
    drop(own);
    db.close()?;
    Ok(())
}

/// A database that checks no credential refuses a relayed logon as it
/// refuses the program's own: a session handed back would look like a logon
/// that had succeeded.
#[test]
fn a_relayed_logon_is_not_offered_where_nothing_authenticates() {
    let db = Database::open(Options::in_memory()).expect("an open database");
    let e = db
        .authenticate_from("gateway-a", alice(), None)
        .map(|_| ())
        .expect_err("nothing checks the credential");
    assert_eq!(e.code(), ErrorCode::NotOffered);
    db.close().expect("close");
}

/// A session bound to no graph — a tenant's administrator's, which its logon
/// binds to none — is handed no bookmark in-process either, from a statement
/// or a commit: the graph it holds is the default one, another tenant's, and
/// a point of it would move with that tenant's commits. A session bound to
/// that graph is handed one, as always.
#[test]
fn an_in_process_session_bound_to_no_graph_is_handed_no_bookmark() -> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\n\
         [[auth.local]]\nsubject = \"wendy\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"writer\"]\n\
         [[auth.local]]\nsubject = \"tara\"\nverifier = \"{}\"\nrealms = [2]\nroles = [\"tenant_admin:2\"]\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:1\"\n",
        secrets.verifier("wendy", "battery staple"),
        secrets.verifier("tara", "tenant two"),
    );
    let db = Database::open(
        Options::durable(data.0.join("db"))
            .workers(2)
            .security(Security::Toml(text)),
    )?;
    let mut tara = db.authenticate(
        Credentials::Basic {
            principal: "tara",
            password: "tenant two",
        },
        None,
    )?;
    let mut wendy = db.authenticate(wendy(), None)?;
    for round in 0..2 {
        // The default graph's tenant commits between the administrator's
        // transactions.
        drop(wendy.run("CREATE (:DefaultTenantsCommit)", ())?);
        let tx = tara.begin()?;
        assert_eq!(tx.commit()?, None, "round {round}: a session bound to no graph was handed a bookmark");
    }
    assert_eq!(tara.last_bookmark(), None);
    assert!(wendy.last_bookmark().is_some(), "the session bound to the graph was handed none");
    db.close()?;
    Ok(())
}

/// The trail's record of the configuration says where it came from (the
/// library session's v0.3 review, #21). A configuration given as text is
/// inline configuration text: it was recorded as the built-in secure
/// defaults, which it is not, so a reader of the trail could not tell a
/// database opened with no configuration from one opened with this.
#[test]
fn an_inline_configuration_is_recorded_as_inline_text() -> Result<(), Error> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let exported = secrets.0.join("audit.jsonl");
    let text = format!(
        "[[audit.export]]\nkind = \"jsonl\"\npath = \"{}\"\n",
        exported.display().to_string().replace('\\', "/")
    );
    let db = Database::open(Options::durable(data.0.join("db")).security(Security::Toml(text)))?;
    db.close()?;
    let lines = std::fs::read_to_string(&exported).expect("the trail exports its records");
    let config = lines
        .lines()
        .find(|l| l.contains("\"event\":\"config\""))
        .unwrap_or_else(|| panic!("no record of the configuration was exported:\n{lines}"));
    assert!(
        config.contains("\"source\":\"inline configuration text\""),
        "a configuration given as text is not recorded as inline text: {config}"
    );
    assert!(
        !config.contains("built-in secure defaults"),
        "a configuration given as text is recorded as the built-in defaults: {config}"
    );
    Ok(())
}

/// In-process as over Bolt, a transaction's `COMMIT` decides its writes again
/// when the session's grants changed since they were made (remediation plan
/// M1, L-1163): a DENY WRITE on the label it wrote, made by its tenant's
/// administrator between the write and the `COMMIT`, publishes nothing and
/// is refused naming the label, as a transient conflict a retry authorizes
/// afresh; a DENY WRITE on a label it never wrote leaves the `COMMIT` alone.
#[test]
fn an_in_process_commit_after_its_grants_narrowed_publishes_nothing_it_may_no_longer_write() -> Result<(), String> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let text = format!(
        "[auth]\ndual_control = false\nadmin_step_up = false\n\
         [[auth.local]]\nsubject = \"tad\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"tenant_admin:1\"]\n\
         [[auth.local]]\nsubject = \"wendy\"\nverifier = \"{}\"\nrealms = [1]\nroles = []\n",
        secrets.verifier("tad", "correct horse"),
        secrets.verifier("wendy", "battery staple"),
    );
    let db = Database::open(Options::durable(data.0.join("db")).workers(2).security(Security::Toml(text)))
        .map_err(|e| format!("open: {e}"))?;
    let failed = |step: &'static str| move |e: Error| format!("{step}: {e}");
    let mut tad = db
        .authenticate(Credentials::Basic { principal: "tad", password: "correct horse" }, None)
        .map_err(failed("tad's logon"))?;
    for q in [
        "CREATE ROLE staff FOR REALM 1",
        "GRANT READ ON REALM 1 TO staff",
        "GRANT WRITE ON REALM 1 TO staff",
        "GRANT ROLE staff TO USER 'wendy'",
    ] {
        tad.run(q, ()).map_err(|e| format!("{q}: {e}"))?;
    }
    let mut wendy = db.authenticate(wendy(), Some((1, 1))).map_err(failed("wendy's logon"))?;
    let count = |s: &mut engram::Session, label: &str| -> Result<Option<i64>, String> {
        let q = format!("MATCH (n:{label}) RETURN count(n)");
        Ok(s.run(&q, ()).map_err(|e| format!("{q}: {e}"))?.single().and_then(|v| v.as_int()))
    };

    // A deny on a label the transaction never wrote: it commits.
    {
        let mut tx = wendy.begin().map_err(failed("BEGIN"))?;
        tx.run("CREATE (:Kept)", ()).map_err(failed("CREATE (:Kept)"))?;
        tad.run("DENY WRITE ON GRAPH 1/1 NODES NeverWritten TO staff", ()).map_err(failed("the unrelated deny"))?;
        tx.commit().map_err(failed("a COMMIT after a deny on a label it never wrote"))?;
    }
    assert_eq!(count(&mut wendy, "Kept")?, Some(1), "the transaction a deny it never touched left alone published");

    // A deny on the label it wrote: refused by name, and nothing published.
    let mut tx = wendy.begin().map_err(failed("BEGIN"))?;
    tx.run("CREATE (:Narrowed)", ()).map_err(failed("CREATE (:Narrowed)"))?;
    tad.run("DENY WRITE ON GRAPH 1/1 NODES Narrowed TO staff", ()).map_err(failed("the deny"))?;
    let e = tx.commit().expect_err("a COMMIT whose write the grants no longer admit was published");
    assert_eq!(e.code(), ErrorCode::Conflict, "{e}");
    assert!(e.message().contains("`Narrowed`"), "the refusal names the label: {e}");
    assert_eq!(count(&mut wendy, "Narrowed")?, Some(0), "nothing of the refused transaction was published");
    db.close().map_err(|e| format!("close: {e}"))?;
    Ok(())
}
