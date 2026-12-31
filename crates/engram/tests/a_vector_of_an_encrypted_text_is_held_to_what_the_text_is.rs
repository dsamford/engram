//! A VECTOR TELLS ROUGHLY WHAT ITS TEXT SAID, SO THE VECTOR OF AN ENCRYPTED
//! PROPERTY IS HELD TO WHAT THE PROPERTY IS, whether `ai.text.embed` made it or
//! `ai.text.embedBatch` yields it. Who may decrypt the property may have it
//! embedded and be handed the vector; it is written only back into the property
//! it came from, and nothing is ordered or searched by it. Who may not decrypt
//! it cannot have it embedded, and the provider is not asked.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram::{Credentials, Database, ErrorCode, Options, Security, Session};

#[path = "support/scratch.rs"]
mod scratch;

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        let dir = std::env::temp_dir().join(format!("engram-lib-embedded-secret-{tag}-{}", std::process::id()));
        scratch::clear(&dir);
        std::fs::create_dir_all(&dir).expect("create the test directory");
        TmpDir(dir)
    }

    fn verifier(&self, name: &str, password: &str) -> String {
        let phc = engram_authz::hash_password(password, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("the password hashes");
        let p = self.0.join(format!("{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write the verifier");
        format!("file:{}", p.display()).replace('\\', "/")
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        scratch::clear(&self.0);
        scratch::clear(&self.0.join("db"));
    }
}

fn who(principal: &'static str) -> Credentials<'static> {
    Credentials::Basic { principal, password: "correct horse" }
}

fn count(s: &mut Session, q: &str) -> i64 {
    s.run(q, ())
        .unwrap_or_else(|e| panic!("{q}: {e}"))
        .single()
        .and_then(|v| v.as_int())
        .unwrap_or_else(|| panic!("{q}: no number"))
}

#[test]
fn the_vector_of_an_encrypted_text_goes_nowhere_the_text_may_not() {
    let (secrets, data) = (TmpDir::new("s"), TmpDir::new("d"));
    let mut text = String::from("[auth]\ndual_control = false\nadmin_step_up = false\n");
    for (name, roles) in [("tad", "\"tenant_admin:1\""), ("wendy", ""), ("sam", "")] {
        let verifier = secrets.verifier(name, "correct horse");
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{name}\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = [{roles}]\n"
        ));
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let asked = Arc::clone(&calls);
    let options = Options::durable(data.0.join("db"))
        .workers(2)
        .security(Security::Toml(text))
        .embedder_fn("mine", "s@1", move |texts| {
            asked.fetch_add(1, Ordering::SeqCst);
            Ok(texts.iter().map(|t| vec![t.len() as f32, 1.0]).collect())
        })
        .expect("a name");
    let db = Database::open(options).expect("an authenticating database opens");
    let mut admin = db.authenticate(who("tad"), None).expect("tad logs on");
    for q in [
        "CREATE ROLE doctor FOR REALM 1",
        "GRANT READ ON REALM 1 TO doctor",
        "GRANT WRITE ON REALM 1 TO doctor",
        "GRANT SCHEMA ON REALM 1 TO doctor",
        "GRANT DECRYPT ON GRAPH 1/1 PROPERTIES finding TO doctor",
        "GRANT ROLE doctor TO USER 'wendy'",
        "CREATE ROLE clerk FOR REALM 1",
        "GRANT READ ON REALM 1 TO clerk",
        "GRANT ROLE clerk TO USER 'sam'",
        "CREATE COLUMN KEY notes ON GRAPH 1/1",
        "ALTER PROPERTY finding ON GRAPH 1/1 ENCRYPT WITH KEY notes",
    ] {
        admin.run(q, ()).unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    let mut wendy = db.authenticate(who("wendy"), Some((1, 1))).expect("wendy logs on");
    wendy.run("CREATE (:Case {finding: 'a private text', title: 'open'}), (:Plain {v: [1.0, 1.0]})", ()).expect("two nodes");
    wendy.run("CREATE VECTOR INDEX near FOR (p:Plain) ON p.v", ()).expect("an index");

    // THE CONTROL: of a plain property all of it is allowed.
    for q in [
        "MATCH (c:Case) SET c.t = ai.text.embed(c.title, 'mine')",
        "MATCH (c:Case) CALL ai.text.embedBatch([c.title], 'mine') YIELD vector SET c.t = vector",
        "MATCH (c:Case) MATCH (p:Plain) SEARCH p IN (VECTOR INDEX near FOR ai.text.embed(c.title, 'mine') LIMIT 1) RETURN p",
        "MATCH (c:Case) CALL ai.text.embedBatch([c.title], 'mine') YIELD vector \
         MATCH (p:Plain) SEARCH p IN (VECTOR INDEX near FOR vector LIMIT 1) RETURN p",
        "MATCH (c:Case) CALL db.index.vector.queryNodes('near', 1, ai.text.embed(c.title, 'mine')) YIELD node RETURN node",
        "MATCH (c:Case) RETURN c.title ORDER BY ai.text.embed(c.title, 'mine')",
        "MATCH (c:Case) CALL db.create.setNodeVectorProperty(c, 't', ai.text.embed(c.title, 'mine'))",
        "MATCH (c:Case) CALL db.index.vector.queryNodes('near', 1, ai.text.embed(c.title, 'mine')) YIELD node RETURN node",
        "MATCH (c:Case) RETURN c.title ORDER BY ai.text.embed(c.title, 'mine')",
    ] {
        wendy.run(q, ()).unwrap_or_else(|e| panic!("THE CONTROL: {q}: {e}"));
    }

    // Written into another property, by the function, by what the procedure
    // yields, and carried on by a WITH.
    let before = calls.load(Ordering::SeqCst);
    for q in [
        "MATCH (c:Case) SET c.v = ai.text.embed(c.finding, 'mine')",
        "MATCH (c:Case) WITH c, ai.text.embed(c.finding, 'mine') AS v SET c.v = v",
        "MATCH (c:Case) CREATE (:Plain {v: ai.text.embed('about ' + c.finding, 'mine')})",
        "MATCH (c:Case) CALL ai.text.embedBatch([c.finding], 'mine') YIELD vector SET c.v = vector",
        "MATCH (c:Case) CALL ai.text.embedBatch([c.finding], 'mine') YIELD resource SET c.v = resource",
        "MATCH (c:Case) CALL db.create.setNodeVectorProperty(c, 'v', ai.text.embed(c.finding, 'mine'))",
    ] {
        let e = wendy.run(q, ()).map(drop).expect_err(&format!("stored where the text may not be: {q}"));
        assert_eq!(e.code(), ErrorCode::Forbidden, "{q}: {e}");
        assert!(e.message().contains("`finding`") && e.message().contains("written only back into"), "{q}: {e}");
    }
    // Searched or ordered by.
    for q in [
        "MATCH (c:Case) MATCH (p:Plain) SEARCH p IN (VECTOR INDEX near FOR ai.text.embed(c.finding, 'mine') LIMIT 1) RETURN p",
        "MATCH (c:Case) CALL ai.text.embedBatch([c.finding], 'mine') YIELD vector \
         MATCH (p:Plain) SEARCH p IN (VECTOR INDEX near FOR vector LIMIT 1) RETURN p",
        "MATCH (c:Case) CALL db.index.vector.queryNodes('near', 1, ai.text.embed(c.finding, 'mine')) YIELD node RETURN node",
        "MATCH (c:Case) RETURN c.title ORDER BY ai.text.embed(c.finding, 'mine')",
    ] {
        let e = wendy.run(q, ()).map(drop).expect_err(&format!("ranked by what the text is: {q}"));
        assert!(matches!(e.code(), ErrorCode::Semantic | ErrorCode::Forbidden), "{q}: {e}");
        assert!(e.message().contains("`finding`"), "{q}: {e}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), before, "a refused statement sent the text first");
    assert_eq!(count(&mut wendy, "MATCH (n) WHERE n:Case AND n.v IS NOT NULL RETURN count(n)"), 0, "a refused write stood");

    // Handed to who may decrypt it, and written back into its own property.
    for q in [
        "MATCH (c:Case) RETURN size(toFloatList(ai.text.embed(c.finding, 'mine')))",
        "MATCH (c:Case) CALL ai.text.embedBatch([c.finding], 'mine') YIELD vector RETURN size(toFloatList(vector))",
    ] {
        assert_eq!(count(&mut wendy, q), 2, "{q}");
    }

    // Who may not decrypt it cannot have it embedded.
    let mut sam = db.authenticate(who("sam"), Some((1, 1))).expect("sam logs on");
    let before = calls.load(Ordering::SeqCst);
    for q in [
        "MATCH (c:Case) RETURN ai.text.embed(c.finding, 'mine')",
        "MATCH (c:Case) CALL ai.text.embedBatch([c.finding], 'mine') YIELD vector RETURN vector",
    ] {
        let e = sam.run(q, ()).map(drop).expect_err("it may not decrypt the text");
        assert_eq!(e.code(), ErrorCode::Forbidden, "{q}: {e}");
        assert!(e.message().contains("`finding`") && e.message().contains("DECRYPT"), "{q}: {e}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), before, "the text was sent for who may not read it");

    let own = "MATCH (c:Case) SET c.finding = ai.text.embed(c.finding, 'mine')";
    wendy.run(own, ()).unwrap_or_else(|e| panic!("{own}: {e}"));
    let e = sam.run("MATCH (c:Case) RETURN c.finding", ()).map(drop).expect_err("the vector is as closed as the text was");
    assert_eq!(e.code(), ErrorCode::Forbidden, "{e}");
    drop((admin, wendy, sam));
    db.close().expect("closed");
}
