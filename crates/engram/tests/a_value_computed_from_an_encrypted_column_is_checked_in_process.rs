#![allow(clippy::disallowed_methods)]
//! The column check is a taint analysis (remediation plan M24) on the
//! library's in-process path as over the wire: the in-process session runs
//! the statement through the same engine check a Bolt client's does. An order
//! hidden behind an alias is refused to a session holding DECRYPT, and so is
//! one hidden behind what a computed value decides (a presence test, the rows
//! an UNWIND makes), a property read off a variable the checker cannot type is
//! refused to one without it rather than read as missing, and a SEARCH looks
//! up at most 64 values in one statement. An algorithm weighted by an
//! encrypted property is refused to a session holding DECRYPT, as an order
//! over its weights, and so is an order over a property an equality holds
//! equal to an encrypted value. A value computed from an encrypted property
//! is written only back into that property.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Credentials, Database, ErrorCode, Options, Param, Params, Security};

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-taint-{tag}-{}-{}",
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

/// Tad administers realm 1; Wendy is its payroll, Sam its support.
fn open(secrets: &TmpDir, data: &TmpDir) -> Database {
    let text = format!(
        "[auth]\ndual_control = false\nadmin_step_up = false\n\
         [[auth.local]]\nsubject = \"tad\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"tenant_admin:1\"]\n\
         [[auth.local]]\nsubject = \"wendy\"\nverifier = \"{}\"\nrealms = [1]\nroles = []\n\
         [[auth.local]]\nsubject = \"sam\"\nverifier = \"{}\"\nrealms = [1]\nroles = []\n",
        secrets.verifier("tad", "correct horse"),
        secrets.verifier("wendy", "battery staple"),
        secrets.verifier("sam", "paper clip"),
    );
    Database::open(
        Options::durable(data.0.join("db"))
            .workers(2)
            .security(Security::Toml(text)),
    )
    .expect("an authenticating database opens")
}

fn who(principal: &'static str, password: &'static str) -> Credentials<'static> {
    Credentials::Basic { principal, password }
}

/// Why `step` failed, naming it: a step refused under a loaded host — the
/// audit trail not making a statement's record durable within its wait, say
/// — then says which statement it was, and the server's log names the record.
fn failed(step: &str) -> impl FnOnce(engram::Error) -> String + '_ {
    move |e| format!("{step}: {e}")
}

fn emails(n: i64) -> Param {
    Param::List((0..n).map(|i| Param::Str(format!("u{i}@example.com"))).collect())
}

#[test]
fn a_value_computed_from_an_encrypted_column_is_checked_in_process() -> Result<(), String> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    let mut admin = db.authenticate(who("tad", "correct horse"), None).map_err(failed("tad's logon"))?;
    for q in [
        "CREATE ROLE payroll FOR REALM 1",
        "GRANT READ ON REALM 1 TO payroll",
        "GRANT WRITE ON REALM 1 TO payroll",
        "GRANT DECRYPT ON GRAPH 1/1 PROPERTIES salary TO payroll",
        "GRANT DECRYPT ON GRAPH 1/1 PROPERTIES email TO payroll",
        "GRANT DECRYPT ON GRAPH 1/1 PROPERTIES cost TO payroll",
        "GRANT ROLE payroll TO USER 'wendy'",
        "CREATE ROLE support FOR REALM 1",
        "GRANT READ ON REALM 1 TO support",
        "GRANT SEARCH ON GRAPH 1/1 PROPERTIES email TO support",
        "GRANT ROLE support TO USER 'sam'",
        "CREATE COLUMN KEY hr ON GRAPH 1/1",
        "ALTER PROPERTY salary ON GRAPH 1/1 ENCRYPT WITH KEY hr",
        "ALTER PROPERTY email ON GRAPH 1/1 ENCRYPT WITH KEY hr MODE SEARCHABLE",
        "ALTER PROPERTY cost ON GRAPH 1/1 ENCRYPT WITH KEY hr",
    ] {
        admin.run(q, ()).map_err(failed(q))?;
    }
    let mut wendy = db.authenticate(who("wendy", "battery staple"), Some((1, 1))).map_err(failed("wendy's logon"))?;
    let q = "UNWIND range(0, 69) AS i CREATE (:P {i: i, salary: 100 + i, email: 'u' + toString(i) + '@example.com'})";
    wendy.run(q, ()).map_err(failed(q))?;

    // An order hidden behind an alias is an order over the column, refused
    // to a session that may decrypt it; the projection itself is answered.
    let e = wendy
        .run("MATCH (p:P) RETURN p.salary AS s ORDER BY s", ())
        .expect_err("an order over an aliased salary is refused");
    assert_eq!(e.code(), ErrorCode::Semantic, "{e}");
    assert!(e.message().contains("`salary`") && e.message().contains("order-revealing"), "{e}");
    let q = "MATCH (p:P) RETURN p.i AS i, p.salary AS s ORDER BY i";
    let rows = wendy.run(q, ()).map_err(failed(q))?.into_result_set();
    assert_eq!(rows.get(0, 1).and_then(|v| v.as_int()), Some(100), "the control: the projection");

    // What a value computed from it decides is computed from it: a presence
    // test of one is a filter on the RANDOMIZED salary, and the rows an
    // UNWIND of one makes are counted by it.
    let e = wendy
        .run("MATCH (p:P) WHERE range(0, p.salary)[150] IS NULL RETURN count(p)", ())
        .expect_err("a range hidden behind IS NULL is refused");
    assert_eq!(e.code(), ErrorCode::Semantic, "{e}");
    assert!(e.message().contains("`salary`") && e.message().contains("RANDOMIZED"), "{e}");
    let e = wendy
        .run("MATCH (p:P) UNWIND range(1, p.salary) AS x WITH p.i AS i, count(*) AS c RETURN i ORDER BY c", ())
        .expect_err("an order over a count of rows an UNWIND of the salary made is refused");
    assert_eq!(e.code(), ErrorCode::Semantic, "{e}");
    assert!(e.message().contains("`salary`") && e.message().contains("order-revealing"), "{e}");
    let q = "MATCH (p:P) WHERE p.salary IS NOT NULL RETURN count(p.salary)";
    let rows = wendy.run(q, ()).map_err(failed(q))?.into_result_set();
    assert_eq!(rows.get(0, 0).and_then(|v| v.as_int()), Some(70), "the control: presence of the property itself");

    // An algorithm weighted by an encrypted property orders its weights: it
    // is refused to the session that may decrypt them, as an order over the
    // property, and one weighted by a plain property is answered.
    let q = "MATCH (a:P), (b:P) WHERE b.i = a.i + 1 AND a.i < 3 CREATE (a)-[:R {cost: 1.5 * a.i, w: 1.0}]->(b)";
    wendy.run(q, ()).map_err(failed(q))?;
    let sssp = |weight: &str| {
        format!(
            "MATCH (s:P {{i: 0}}) CALL engram.algo.sssp.stream({{nodeLabels: ['P'], relationshipWeightProperty: '{weight}', \
             sourceNode: id(s)}}) YIELD distance RETURN distance"
        )
    };
    let e = wendy.run(&sssp("cost"), ()).expect_err("an algorithm weighted by the encrypted cost is refused");
    assert_eq!(e.code(), ErrorCode::Semantic, "{e}");
    assert!(e.message().contains("`cost`") && e.message().contains("order-revealing"), "{e}");
    let q = format!("{} ORDER BY distance", sssp("w"));
    let rows = wendy.run(&q, ()).map_err(failed(&q))?.into_result_set();
    assert_eq!(rows.get(3, 0).and_then(|v| v.as_float()), Some(3.0), "the control: a plain weight's distances, ordered");

    // A property an equality holds equal to an encrypted value is that value
    // after it: an order over it is an order over the email.
    let q = "UNWIND range(0, 2) AS i CREATE (:Q {n: i, copy: 'u' + toString(i) + '@example.com'})";
    wendy.run(q, ()).map_err(failed(q))?;
    let e = wendy
        .run("MATCH (p:P), (q:Q) WHERE q.copy = p.email RETURN q.n ORDER BY q.copy", ())
        .expect_err("an order over a property held equal to the email is refused");
    assert_eq!(e.code(), ErrorCode::Semantic, "{e}");
    assert!(e.message().contains("`email`") && e.message().contains("order-revealing"), "{e}");
    // So does an anonymous pattern element's property map, and a comparison
    // under NOT.
    for q in [
        "MATCH (q:Q) MATCH (:P {email: q.copy}) RETURN q.n ORDER BY q.copy",
        "MATCH (p:P), (q:Q) WHERE NOT q.copy <> p.email RETURN q.n ORDER BY q.copy",
    ] {
        let e = wendy.run(q, ()).expect_err("an order over a property held equal to the email is refused");
        assert_eq!(e.code(), ErrorCode::Semantic, "{q}: {e}");
        assert!(e.message().contains("`email`") && e.message().contains("order-revealing"), "{q}: {e}");
    }
    let q = "MATCH (p:P), (q:Q) WHERE q.copy = p.email RETURN q.n ORDER BY q.n";
    let rows = wendy.run(q, ()).map_err(failed(q))?.into_result_set();
    assert_eq!(rows.get(2, 0).and_then(|v| v.as_int()), Some(2), "the control: the rows it kept, ordered by another property");

    // A property read off a variable the checker cannot type, refused to a
    // session without DECRYPT on it rather than read as missing.
    let mut sam = db.authenticate(who("sam", "paper clip"), Some((1, 1))).map_err(failed("sam's logon"))?;
    let e = sam
        .run("MATCH (p:P) WITH collect(p) AS ps UNWIND ps AS x RETURN x.salary", ())
        .expect_err("a salary read off an UNWIND variable is refused");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{e}");
    assert!(e.message().contains("`salary`") && e.message().contains("DECRYPT"), "{e}");

    // A SEARCH looks up at most 64 values in one statement.
    let q = "MATCH (p:P) WHERE p.email IN $l RETURN count(p)";
    let rows = sam.run(q, Params::new().with("l", emails(64))).map_err(failed(q))?.into_result_set();
    assert_eq!(rows.get(0, 0).and_then(|v| v.as_int()), Some(64), "64 values are looked up");
    let e = sam
        .run(q, Params::new().with("l", emails(65)))
        .expect_err("65 values are refused");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{e}");
    assert!(e.message().contains("`email`") && e.message().contains("64"), "{e}");
    drop((admin, wendy, sam));
    db.close().map_err(failed("the close"))?;
    Ok(())
}

/// A value computed from an encrypted property is written only back into that
/// property, on the in-process path as over the wire (the owner's answer to
/// the security review's F199). Wendy holds `DECRYPT` on all three columns,
/// which share one column key, and is refused by name a copy of the salary or
/// the email into a plain property, or of the salary into `cost`, another
/// encrypted property, by `SET`, a `CREATE` map or a `MERGE` map, and a map
/// computed from one that the check cannot follow, written whole. A write
/// back into the salary itself, and a copy of an email into another node's
/// email, are kept, and stay encrypted for Sam.
#[test]
fn a_value_computed_from_an_encrypted_column_is_not_written_into_a_plaintext_one_in_process() -> Result<(), String> {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let db = open(&secrets, &data);
    let mut admin = db.authenticate(who("tad", "correct horse"), None).map_err(failed("tad's logon"))?;
    for q in [
        "CREATE ROLE payroll FOR REALM 1",
        "GRANT READ ON REALM 1 TO payroll",
        "GRANT WRITE ON REALM 1 TO payroll",
        "GRANT DECRYPT ON GRAPH 1/1 PROPERTIES salary TO payroll",
        "GRANT DECRYPT ON GRAPH 1/1 PROPERTIES email TO payroll",
        "GRANT DECRYPT ON GRAPH 1/1 PROPERTIES cost TO payroll",
        "GRANT ROLE payroll TO USER 'wendy'",
        "CREATE ROLE support FOR REALM 1",
        "GRANT READ ON REALM 1 TO support",
        "GRANT ROLE support TO USER 'sam'",
        "CREATE COLUMN KEY hr ON GRAPH 1/1",
        "ALTER PROPERTY salary ON GRAPH 1/1 ENCRYPT WITH KEY hr",
        "ALTER PROPERTY email ON GRAPH 1/1 ENCRYPT WITH KEY hr MODE SEARCHABLE",
        "ALTER PROPERTY cost ON GRAPH 1/1 ENCRYPT WITH KEY hr",
    ] {
        admin.run(q, ()).map_err(failed(q))?;
    }
    let mut wendy = db.authenticate(who("wendy", "battery staple"), Some((1, 1))).map_err(failed("wendy's logon"))?;
    let q = "UNWIND range(0, 2) AS i CREATE (:P {i: i, salary: 100 + i, email: 'u' + toString(i) + '@example.com'})";
    wendy.run(q, ()).map_err(failed(q))?;

    for (target, q) in [
        ("copy", "MATCH (p:P) SET p.copy = p.salary"),
        ("copy", "MATCH (p:P) SET p.copy = p.salary * 2"),
        ("domain", "MATCH (p:P) SET p += {domain: split(p.email, '@')[1]}"),
        ("cost", "MATCH (p:P) SET p.cost = p.salary"),
        ("copy", "MATCH (p:P) CREATE (:Q {copy: p.salary})"),
        ("copy", "MATCH (p:P) MERGE (:Q {copy: p.email})"),
    ] {
        let e = wendy.run(q, ()).expect_err("a copy of an encrypted value into another property is refused");
        assert_eq!(e.code(), ErrorCode::Forbidden, "{q}: {e}");
        let m = e.message();
        assert!(
            m.contains(&format!("`{target}`"))
                && (m.contains("`salary`") || m.contains("`email`"))
                && m.contains("written only back into"),
            "{q}: {e}"
        );
    }
    // A map the check cannot follow, written whole: `properties()` of a value
    // that may be the node or a map, here the map that holds the salary.
    let q = "MATCH (p:P) CREATE (q:Q) SET q = properties(coalesce({copy: p.salary}, p))";
    let e = wendy.run(q, ()).expect_err("a map computed from the salary, written whole, is refused");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{q}: {e}");
    let m = e.message();
    assert!(
        m.contains("`q`")
            && ["`salary`", "`email`", "`cost`"].iter().any(|p| m.contains(p))
            && m.contains("written only back into"),
        "{q}: {e}"
    );
    let q = "MATCH (n) WHERE n.copy IS NOT NULL OR n.domain IS NOT NULL OR n.cost IS NOT NULL RETURN count(n)";
    let rows = wendy.run(q, ()).map_err(failed(q))?.into_result_set();
    assert_eq!(rows.get(0, 0).and_then(|v| v.as_int()), Some(0), "no refused write stored a copy");

    // The control: a write back into the property itself, and a copy into the
    // same property of another node, which stays encrypted.
    for q in [
        "MATCH (p:P {i: 0}) SET p.salary = p.salary + 10",
        "MATCH (p:P {i: 1}) CREATE (:Q {name: 'q', email: p.email})",
    ] {
        wendy.run(q, ()).map_err(failed(q))?;
    }
    let q = "MATCH (p:P {i: 0}), (q:Q) RETURN p.salary, q.email";
    let rows = wendy.run(q, ()).map_err(failed(q))?.into_result_set();
    assert_eq!(rows.get(0, 0).and_then(|v| v.as_int()), Some(110), "the key holder reads the salary written back");
    assert_eq!(rows.get(0, 1).and_then(|v| v.as_str()), Some("u1@example.com"), "and the email copied");
    // THE CONTROL: the same writes, of what is computed from no encrypted property.
    for q in [
        "MATCH (p:P) SET p.copy = p.i",
        "MATCH (p:P) SET p.copy = p.i * 2",
        "MATCH (p:P) SET p += {domain: split('a@' + toString(p.i), '@')[1]}",
        "MATCH (p:P) SET p.cost = p.i",
        "MATCH (p:P) CREATE (:Plain {copy: p.i})",
        "MATCH (p:P) MERGE (:Plain {copy: p.i})",
    ] {
        wendy.run(q, ()).map_err(failed(q))?;
    }
    let mut sam = db.authenticate(who("sam", "paper clip"), Some((1, 1))).map_err(failed("sam's logon"))?;
    let e = sam.run("MATCH (q:Q) RETURN q.email", ()).expect_err("the copy is encrypted for a session without DECRYPT");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{e}");
    assert!(e.message().contains("`email`") && e.message().contains("DECRYPT"), "{e}");
    drop((admin, wendy, sam));
    db.close().map_err(failed("the close"))?;
    Ok(())
}
