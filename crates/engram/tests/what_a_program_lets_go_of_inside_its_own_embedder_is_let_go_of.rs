//! What a program lets go of INSIDE its own embedding function is let go of as
//! anywhere else: the last handle of the database that calls it, whose directory
//! another open gets once the function has returned, and an open transaction,
//! which waits for nobody and leaves nothing it wrote.
#![allow(clippy::disallowed_methods)] // A wall clock: what is let go of ends on another thread.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram::{Database, Options, Session, Transaction};

#[path = "support/scratch.rs"]
mod scratch;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        scratch::clear(&self.0);
    }
}

fn count(s: &mut Session, text: &str) -> Option<i64> {
    s.run(text, ()).unwrap_or_else(|e| panic!("`{text}`: {e}")).single().and_then(|v| v.as_int())
}

#[test]
fn the_last_handle_let_go_of_inside_the_function_frees_the_directory() {
    let dir = Scratch(std::env::temp_dir().join(format!("engram-lib-let-go-inside-{}", std::process::id())));
    scratch::clear(&dir.0);
    let last: Arc<Mutex<Option<Database>>> = Arc::default();
    let own = {
        let last = Arc::clone(&last);
        move |texts: &[String]| {
            let db = last.lock().expect("the handle").take();
            drop(db);
            Ok(vec![vec![1.0]; texts.len()])
        }
    };
    let options = Options::durable(&dir.0).workers(2).embedder_fn("last", "s@1", own).expect("a name");
    let db = Database::open(options).expect("a database opens");
    let mut s = db.session().expect("a session");
    s.run("CREATE (:Kept)", ()).map(drop).expect("a node");
    *last.lock().expect("the handle") = Some(db);
    // Answered, or ended by the close: either is right.
    let _ = s.run("RETURN ai.text.embed('a', 'last')", ()).map(drop);
    drop(s);
    assert!(last.lock().expect("the handle").is_none(), "the fixture: the function let go of nothing");

    let began = Instant::now();
    let again = loop {
        match Database::open(Options::durable(&dir.0).workers(2)) {
            Ok(db) => break db,
            Err(e) => assert!(
                began.elapsed() < Duration::from_secs(40),
                "a handle let go of inside the function keeps the directory for the process's life: {e}"
            ),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut s = again.session().expect("a session");
    assert_eq!(count(&mut s, "MATCH (n:Kept) RETURN count(n)"), Some(1), "what was acknowledged is not there");
    drop(s);
    again.close().expect("closed");
}

#[test]
fn a_transaction_let_go_of_inside_the_function_waits_for_nobody_and_leaves_nothing() {
    let open: Arc<Mutex<Option<Transaction<'static>>>> = Arc::default();
    let own = {
        let open = Arc::clone(&open);
        move |texts: &[String]| {
            let tx = open.lock().expect("the transaction").take();
            drop(tx);
            Ok(vec![vec![1.0]; texts.len()])
        }
    };
    // One worker: a rollback sent from inside would wait for the statement that waits.
    let options = Options::in_memory()
        .workers(1)
        .set("standby_workers", "0")
        .expect("a setting")
        .set("statement_timeout", "20000")
        .expect("a setting")
        .embedder_fn("lets", "s@1", own)
        .expect("a name");
    let db = Database::open(options).expect("a database opens");
    let mut s = db.session().expect("a session");
    // Its session is never let go of: a function holds nothing that borrows.
    let other: &'static mut Session = Box::leak(Box::new(db.session().expect("another session")));
    let mut tx = other.begin().expect("a transaction");
    tx.run("CREATE (:Left)", ()).map(drop).expect("a write");
    *open.lock().expect("the transaction") = Some(tx);
    s.run("RETURN ai.text.embed('a', 'lets')", ()).map(drop).expect("the function answers");
    assert!(open.lock().expect("the transaction").is_none(), "the fixture: the function let go of nothing");
    assert_eq!(count(&mut s, "MATCH (n:Left) RETURN count(n)"), Some(0), "what it wrote stands");
    drop(s);
    db.close().expect("closed");
}
