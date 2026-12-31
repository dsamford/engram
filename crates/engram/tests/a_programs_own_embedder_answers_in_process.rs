#![allow(clippy::disallowed_methods)] // The embedder starts a thread of its own, as a program's may.
//! `ai.text.embed` AND `ai.text.embedBatch` ASK THE PROGRAM'S OWN FUNCTION, IN
//! PROCESS, ON EVERY GRAPH, AND WHAT GOES WRONG IN IT IS ITS STATEMENT'S ALONE.
//!
//! * Texts embedded into a property, a vector index over it, and a search with
//!   an embedded question, by a statement, in a transaction and by the typed
//!   call; and the same once the directory was closed and opened again.
//! * On a graph opened after the database, and for a driver over Bolt.
//! * A failure, a panic and a wrong answer fail the statement by name, and the
//!   session runs the next one.
//! * The function runs with no lock held: while it is asked, another session
//!   reads and writes the same graph.
//! * From inside the function the database refuses to be called.
//! * The example a reader is shown runs.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use engram::embed::HashEmbedder;
use engram::server::ServeOptions;
use engram::{Database, EmbedError, Embedder, ErrorCode, Options, Row, Security, Session, Value};
use engram_test_tls::{connect, pki};

#[path = "../examples/own_embedder.rs"]
mod own_embedder;

#[path = "support/scratch.rs"]
mod scratch;

fn hash() -> Arc<dyn Embedder> {
    Arc::new(HashEmbedder::new(64))
}

fn answer(s: &mut Session, text: &str) -> Vec<Vec<Value>> {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

fn text(s: &mut Session, statement: &str) -> String {
    let rows = answer(s, statement);
    rows.first()
        .and_then(|r| r[0].as_str())
        .unwrap_or_else(|| panic!("`{statement}` answered no text: {rows:?}"))
        .to_string()
}

const INDEX: &str = "CREATE VECTOR INDEX notes FOR (n:Note) ON n.meaning";
const NOTES: &str = "UNWIND ['the ferry leaves the harbour at noon', 'bread rises in a warm kitchen', \
                             'the piano wants tuning before winter'] AS t \
                     CREATE (n:Note {text: t}) SET n.meaning = ai.text.embed(t, 'mine')";
const NEAREST: &str = "MATCH (n:Note) SEARCH n IN (VECTOR INDEX notes FOR ai.text.embed('bread in the kitchen', 'mine') LIMIT 1) \
                       RETURN n.text";
const FOUND: &str = "bread rises in a warm kitchen";

struct TmpDir(PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        scratch::clear(&self.0);
    }
}

#[test]
fn texts_are_embedded_indexed_and_found_and_are_after_a_reopen() {
    let dir = TmpDir(std::env::temp_dir().join(format!("engram-lib-own-embedder-{}", std::process::id())));
    scratch::clear(&dir.0);
    let options = Options::durable(&dir.0).workers(2).embedder("mine", hash()).expect("a name");
    let db = Database::open(options.clone()).expect("a database opens");
    assert!(
        db.open_report().notices.iter().any(|n| n.contains("`mine` turns text into vectors")),
        "the open does not say it: {:?}",
        db.open_report().notices
    );
    let mut s = db.session().expect("a session");
    answer(&mut s, INDEX);
    answer(&mut s, NOTES);
    assert_eq!(text(&mut s, NEAREST), FOUND, "a search with an embedded question");

    // In a transaction, and the batch in one call.
    let mut tx = s.begin().expect("a transaction");
    let made = tx
        .run(
            "MATCH (m:Note) WITH collect(m.text) AS texts \
             CALL ai.text.embedBatch(texts, 'mine') YIELD resource, vector \
             MATCH (n:Note {text: resource}) SET n.meaning = vector RETURN count(n)",
            (),
        )
        .expect("the batch in a transaction")
        .single();
    assert_eq!(made.and_then(|n| n.as_int()), Some(3));
    tx.commit().expect("committed");

    // By the typed call, its question embedded by a statement.
    let question = answer(&mut s, "RETURN ai.text.embed('bread in the kitchen', 'mine')").remove(0).remove(0);
    let question: Vec<f32> = match question.view() {
        engram::ValueRef::Vector(v) => v.as_f32().expect("32-bit floats").to_vec(),
        other => panic!("no vector: {other:?}"),
    };
    let nearest = s.graph().vector_search("notes", question, 1).expect("the typed search");
    assert_eq!(nearest.into_rows().count(), 1);
    drop(s);
    db.close().expect("closed");

    let db = Database::open(options).expect("the directory opens again");
    let mut s = db.session().expect("a session");
    assert_eq!(text(&mut s, NEAREST), FOUND, "the same search after a reopen");
    drop(s);
    db.close().expect("closed");
}

#[test]
fn a_graph_opened_later_and_a_driver_over_bolt_ask_the_same_function() {
    let options = Options::in_memory()
        .workers(2)
        .security(Security::Toml(pki().unauthenticated_config()))
        .embedder_fn("lengths", "lengths@1", |texts| {
            Ok(texts.iter().map(|t| vec![t.len() as f32, 1.0]).collect())
        })
        .expect("a name");
    let db = Database::open(options).expect("a database opens");
    let ask = "RETURN toString(ai.text.embed('four', 'lengths', {space: 'lengths@1'}) = vector([4.0, 1.0], 2, FLOAT32))";
    assert_eq!(text(&mut db.session().expect("a session"), ask), "true");

    let server = db
        .serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated())
        .expect("served");
    let mut driver = connect(server.local_addr()).expect("a driver connects");
    let rows = driver.query(ask).expect("the driver's statement asks it too");
    assert!(format!("{rows:?}").contains("true"), "{rows:?}");
    drop(driver);
    db.close().expect("closed");

    // A graph no session named before.
    let db = Database::open(Options::in_memory().workers(2).embedder("mine", hash()).expect("a name")).expect("opens");
    let mut later = db.session_on(1, 7).expect("a graph made now");
    answer(&mut later, INDEX);
    answer(&mut later, NOTES);
    assert_eq!(text(&mut later, NEAREST), FOUND);
    db.close().expect("closed");
}

#[test]
fn what_goes_wrong_in_the_function_is_the_statements_error_and_nothing_else() {
    let options = Options::in_memory()
        .workers(2)
        .embedder_fn("odd", "odd@1", |texts| match texts[0].as_str() {
            "down" => Err(EmbedError::Unavailable("the model is loading".into())),
            "no" => Err(EmbedError::Refused("it takes no such text".into())),
            "long" => Err(EmbedError::Refused("x".repeat(100_000))),
            "panic" => panic!("the text was a secret"),
            "many" => Ok(vec![vec![1.0]; texts.len() + 1]),
            "nan" => Ok(vec![vec![f32::NAN]; texts.len()]),
            "wide" => Ok(vec![vec![1.0; 5000]; texts.len()]),
            _ => Ok(vec![vec![1.0]; texts.len()]),
        })
        .expect("a name");
    let db = Database::open(options).expect("a database opens");
    let mut s = db.session().expect("a session");
    for (asked, code, says) in [
        ("down", ErrorCode::ProviderUnavailable, "the model is loading"),
        ("no", ErrorCode::Argument, "it takes no such text"),
        ("panic", ErrorCode::Argument, "`odd` panicked"),
        ("many", ErrorCode::Argument, "answered 2 vectors for 1 texts"),
        ("nan", ErrorCode::Argument, "empty or not finite"),
        ("wide", ErrorCode::Argument, "5000 coordinates, more than the 4096"),
    ] {
        let e = s
            .run(&format!("CREATE (n:Left) SET n.v = ai.text.embed('{asked}', 'odd')"), ())
            .expect_err("it fails");
        assert_eq!(e.code(), code, "{asked}: {e}");
        assert!(e.message().contains(says), "{asked}: {e}");
        assert!(!e.message().contains("a secret"), "what a panic says was passed on: {e}");
        // The same session goes on, and nothing of the statement stands.
        assert_eq!(answer(&mut s, "MATCH (n:Left) RETURN count(n)")[0][0].as_int(), Some(0), "{asked}");
    }
    s.run("CREATE (n:Right) SET n.v = ai.text.embed('fine', 'odd')", ()).expect("THE CONTROL: a text it takes");
    let e = s.run("RETURN ai.text.embed('long', 'odd')", ()).expect_err("it refuses");
    assert!(e.message().len() < 2_000, "a reason of any length was passed on: {} bytes", e.message().len());
    let e = s.run("RETURN ai.text.embed('a', 'odd', {space: 'even@1'})", ()).expect_err("another space");
    assert!(e.message().contains("serves `odd@1`, not `even@1`"), "{e}");

    // None of that name: how a program gives one is said.
    let e = s.run("RETURN ai.text.embed('a', 'nobody')", ()).expect_err("there is none");
    assert!(e.message().contains("`Options::embedder`"), "only a server's way is named: {e}");
    db.close().expect("a panic in the function did not break the database");

    for name in ["n".repeat(128), "own".to_string()] {
        assert!(Options::in_memory().embedder(&name, hash()).is_ok(), "THE CONTROL: `{name}` is a name");
    }
    for name in [String::new(), "a\nb".to_string(), "n".repeat(129), "builtin".to_string()] {
        let e = Options::in_memory().embedder(&name, hash()).expect_err("no name");
        assert_eq!(e.code(), ErrorCode::BadOptionValue);
    }
}

#[test]
fn while_the_function_runs_another_session_reads_and_writes_the_graph() {
    // The function lets another thread of the program do it, and waits.
    let held: Arc<OnceLock<Database>> = Arc::default();
    let told: Arc<Mutex<Vec<String>>> = Arc::default();
    let own = {
        let (held, told) = (Arc::clone(&held), Arc::clone(&told));
        move |texts: &[String]| {
            let db = held.get().expect("the database is open").clone();
            let (done, waits) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut other = db.session().expect("another session");
                answer(&mut other, "MATCH (n:Note) WHERE n.n = 1 SET n.seen = coalesce(n.seen, 0) + 1");
                answer(&mut other, "CREATE (:Note {n: 2})");
                let seen = answer(&mut other, "MATCH (n:Note {n: 1}) RETURN n.seen")[0][0].as_int();
                let _ = done.send(seen);
            });
            let said = waits.recv_timeout(Duration::from_secs(30));
            told.lock().expect("the list").push(format!("{said:?}"));
            Ok(vec![vec![1.0]; texts.len()])
        }
    };
    let options = Options::in_memory().workers(3).embedder_fn("asks", "s@1", own).expect("a name");
    let db = Database::open(options).expect("a database opens");
    assert!(held.set(db.clone()).is_ok());
    let mut s = db.session().expect("a session");
    answer(&mut s, "CREATE (:Note {n: 1}), (:Paper {n: 1})");
    // A read, a write, and a write in a transaction that wrote before.
    answer(&mut s, "MATCH (n:Note {n: 1}) RETURN n.n, ai.text.embed('a', 'asks')");
    answer(&mut s, "MATCH (p:Paper) SET p.v = ai.text.embed('a', 'asks')");
    let mut tx = s.begin().expect("a transaction");
    tx.run("CREATE (:Paper {n: 2})", ()).expect("a write");
    tx.run("MATCH (p:Paper {n: 2}) SET p.v = ai.text.embed('a', 'asks')", ()).expect("a write that asks");
    tx.commit().expect("committed");
    assert_eq!(
        *told.lock().expect("the list"),
        ["Ok(Some(1))", "Ok(Some(2))", "Ok(Some(3))"],
        "another session waited for the function"
    );
    drop(s);
    db.close().expect("closed");
}

#[test]
fn the_function_may_not_call_the_database_that_calls_it() {
    struct Kept {
        db: Database,
        session: Mutex<Session>,
    }
    let kept: Arc<OnceLock<Kept>> = Arc::default();
    let told: Arc<Mutex<Vec<ErrorCode>>> = Arc::default();
    let own = {
        let (kept, told) = (Arc::clone(&kept), Arc::clone(&told));
        move |texts: &[String]| {
            let kept = kept.get().expect("the database is open");
            let mut told = told.lock().expect("the list");
            // Said by the statement's own error, where one is taken: the
            // function answers what came of it.
            match kept.db.session() {
                Ok(_) => return Err(EmbedError::Refused("not refused from inside the function: a new session: ".into())),
                Err(e) => told.push(e.code()),
            }
            let mut session = kept.session.lock().expect("an idle session");
            told.push(session.run("RETURN 1", ()).map(drop).expect_err("an idle session").code());
            told.push(kept.db.close().expect_err("a close").code());
            // Another database is another matter.
            let other = Database::open(Options::in_memory().workers(1)).expect("another database");
            let mut there = other.session().expect("a session there");
            assert_eq!(answer(&mut there, "RETURN 1")[0][0].as_int(), Some(1));
            Ok(vec![vec![1.0]; texts.len()])
        }
    };
    let options = Options::in_memory().workers(2).embedder_fn("back", "s@1", own).expect("a name");
    let db = Database::open(options).expect("a database opens");
    let session = Mutex::new(db.session().expect("a session"));
    assert!(kept.set(Kept { db: db.clone(), session }).is_ok());
    let mut s = db.session().expect("a session");
    answer(&mut s, "RETURN ai.text.embed('a', 'back')");
    assert_eq!(
        *told.lock().expect("the list"),
        [ErrorCode::Busy; 3],
        "a call from inside the function was not refused by name"
    );
    // Refused, not broken: the session it tried goes on.
    let mut idle = kept.get().expect("kept").session.lock().expect("the session");
    assert_eq!(answer(&mut idle, "RETURN 1")[0][0].as_int(), Some(1));
    drop(idle);
    drop(s);
    db.close().expect("closed");
}

#[test]
fn the_example_runs() {
    own_embedder::main().expect("the example ran");
}
