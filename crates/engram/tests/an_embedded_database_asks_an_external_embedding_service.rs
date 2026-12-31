#![allow(clippy::disallowed_methods)] // A wall clock: a slow service is waited for by one.
//! A DATABASE IN A PROGRAM ASKS AN EMBEDDING SERVICE OUTSIDE THE PROCESS AS A
//! SERVER DOES: by the same specification, over TLS verified against the
//! authority it names, under the same limits, and with the same words where it
//! fails.
//!
//! * Texts embedded into a property, an index over it, a search with an
//!   embedded question; in a transaction, by the typed call, on a graph opened
//!   later; the same after a close and an open; the key from a file or handed
//!   over.
//! * A wrong key, another authority, a slow service, one that is down until its
//!   circuit opens, another space, too many vectors, one for two texts, a
//!   redirect: each fails its statement by name.
//! * No text, no key and nothing the service said is in the log or an error.
//! * Nothing but the program names one.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use engram::embed::{Provider, ProviderKey};
use engram::{Database, ErrorCode, LogLevel, LogSink, Options, Row, Session, Value, ValueRef};
use engram_test_tls::Authority;

#[path = "support/embed_service.rs"]
mod embed_service;

#[path = "support/scratch.rs"]
mod scratch;

use embed_service::{ITS_WORDS, KEY, Service};

/// The process's log, every line of every test here.
#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _level: LogLevel, line: &str) {
        self.0.lock().expect("the lines").push(line.to_string());
    }
}

fn lines() -> &'static Arc<Lines> {
    static LINES: OnceLock<Arc<Lines>> = OnceLock::new();
    LINES.get_or_init(Arc::default)
}

fn in_memory() -> Options {
    Options::in_memory().workers(2).log_sink(Arc::clone(lines()) as Arc<dyn LogSink>)
}

fn asks(service: &Service, name: &str, path: &str, more: &str) -> Provider {
    Provider::with_key(&service.spec(name, path, more), ProviderKey::bearer(KEY)).expect("a service that can be asked")
}

fn answer(s: &mut Session, text: &str) -> Vec<Vec<Value>> {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("engram-lib-embed-service-{tag}-{}", std::process::id()));
        scratch::clear(&dir);
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        scratch::clear(&self.0);
    }
}

const INDEX: &str = "CREATE VECTOR INDEX notes FOR (n:Note) ON n.meaning";
const NEAREST: &str = "MATCH (n:Note) SEARCH n IN (VECTOR INDEX notes FOR ai.text.embed('bread in the kitchen', 'docs') LIMIT 1) \
                       RETURN n.text";
const FOUND: &str = "bread rises in a warm kitchen";

fn nearest(s: &mut Session) -> Option<String> {
    answer(s, NEAREST).first().and_then(|r| r[0].as_str().map(str::to_string))
}

#[test]
fn texts_are_embedded_by_the_service_indexed_and_found_and_are_after_a_reopen() {
    let service = Service::start();
    let dir = Scratch::new("reopen");
    let key = Scratch::new("key");
    std::fs::write(&key.0, format!("{KEY}\n")).expect("the key's file");
    // As a server is told: the key in a file, two texts a request.
    let spec = service.spec("docs", "v1", &format!(",batch=2,bearer={}", key.0.display()));
    let options = Options::durable(&dir.0).workers(2).embed_provider(&spec).expect("a service that can be asked");
    let db = Database::open(options.clone()).expect("a database opens");
    assert!(
        db.open_report().notices.iter().any(|n| n.contains("`docs`") && n.contains(&service.host())),
        "the open does not say where the texts go: {:?}",
        db.open_report().notices
    );
    let mut s = db.session().expect("a session");
    answer(&mut s, INDEX);
    answer(
        &mut s,
        "UNWIND ['the ferry leaves at noon', 'bread rises in a warm kitchen', 'the piano wants tuning'] AS t \
         CREATE (:Note {text: t})",
    );
    let mut tx = s.begin().expect("a transaction");
    tx.run(
        "MATCH (m:Note) WITH collect(m.text) AS texts \
         CALL ai.text.embedBatch(texts, 'docs', {space: 'words@1'}) YIELD resource, vector \
         MATCH (n:Note {text: resource}) SET n.meaning = vector",
        (),
    )
    .expect("the batch in a transaction");
    tx.commit().expect("committed");
    let requests: Vec<usize> = service.asked("v1").iter().map(Vec::len).collect();
    assert_eq!(requests, [2, 1], "three texts, two a request");
    assert_eq!(nearest(&mut s).as_deref(), Some(FOUND), "a search with an embedded question");

    let question = answer(&mut s, "RETURN ai.text.embed('bread in the kitchen', 'docs')").remove(0).remove(0);
    let question = match question.view() {
        ValueRef::Vector(v) => v.as_f32().expect("32-bit floats").to_vec(),
        other => panic!("no vector: {other:?}"),
    };
    let found = s.graph().vector_search("notes", question, 1).expect("the typed search");
    assert_eq!(found.into_rows().count(), 1);

    // A graph no session named before.
    let mut later = db.session_on(1, 9).expect("a graph made now");
    assert_eq!(answer(&mut later, "RETURN ai.text.embed('a', 'docs')").len(), 1);
    drop((s, later));
    db.close().expect("closed");

    let db = Database::open(options).expect("the directory opens again");
    assert_eq!(nearest(&mut db.session().expect("a session")).as_deref(), Some(FOUND), "after a reopen");
    db.close().expect("closed");
}

#[test]
fn what_a_service_gets_wrong_fails_the_statement_by_name_and_is_repeated_nowhere() {
    let service = Service::start();
    let other = Authority::new("another authority");
    let elsewhere = service.spec("another_authority", "v1", "").replace(
        &engram_test_tls::pki().ca_file().display().to_string(),
        &other.ca_file().display().to_string(),
    );
    let mut options = in_memory()
        .provider(
            Provider::with_key(&service.spec("wrong_key", "v1", ""), ProviderKey::bearer("another-key")).expect("a key"),
        )
        .provider(Provider::with_key(&elsewhere, ProviderKey::bearer(KEY)).expect("another authority"));
    for path in ["many", "twice", "halves", "words", "away", "down"] {
        options = options.provider(asks(&service, path, path, ""));
    }
    options = options.provider(asks(&service, "slow", "slow", ",timeout-ms=300"));
    options = options.provider(asks(&service, "right", "v1", ""));
    let db = Database::open(options).expect("a database opens");
    let mut s = db.session().expect("a session");
    s.run("CALL ai.text.embedBatch(['private-one', 'private-two'], 'right') YIELD vector RETURN vector", ())
        .map(drop)
        .expect("THE CONTROL: the same of a service that answers rightly");
    let mut told = Vec::new();
    for (name, code, says) in [
        ("wrong_key", ErrorCode::Semantic, "refused the request: 401"),
        ("another_authority", ErrorCode::ProviderUnavailable, "did not answer"),
        ("many", ErrorCode::Semantic, "answered 3 vectors for 2 texts"),
        ("twice", ErrorCode::Semantic, "answered with something else than vectors"),
        ("halves", ErrorCode::Semantic, "answered with something else than vectors"),
        ("words", ErrorCode::Semantic, "answered with something else than vectors"),
        ("away", ErrorCode::Semantic, "answered with a redirect, and none is followed: 302"),
        ("slow", ErrorCode::ProviderUnavailable, "did not answer"),
    ] {
        let began = Instant::now();
        let e = s
            .run(&format!("CALL ai.text.embedBatch(['private-one', 'private-two'], '{name}') YIELD vector RETURN vector"), ())
            .expect_err("it fails");
        assert!(began.elapsed() < Duration::from_secs(4), "{name}: waited past its time");
        assert_eq!(e.code(), code, "{name}: {e}");
        assert!(e.message().contains(says) && e.message().contains(&format!("`{name}`")), "{name}: {e}");
        told.push(e.message().to_string());
    }
    let e = s.run("RETURN ai.text.embed('a', 'many', {space: 'other@1'})", ()).expect_err("another space");
    assert!(e.message().contains("serves `words@1`, not `other@1`"), "{e}");

    // Down five times running, it is not asked a sixth.
    for n in 0..6 {
        let e = s.run("RETURN ai.text.embed('private-one', 'down')", ()).expect_err("it is down");
        assert_eq!(e.code(), ErrorCode::ProviderUnavailable, "{e}");
        assert_eq!(e.message().contains("circuit is open"), n == 5, "call {n}: {e}");
        told.push(e.message().to_string());
    }
    assert_eq!(service.asked("down").len(), 5, "a service whose circuit is open was asked");
    drop(s);
    db.close().expect("closed");

    let log = lines().0.lock().expect("the lines").clone();
    let of = |name: &str| log.iter().filter(|l| l.contains("embed failed") && l.contains(&format!("provider={name}:"))).cloned().collect::<Vec<_>>();
    assert!(of("away").iter().any(|l| l.contains("302, a redirect to elsewhere.example, not followed")), "{:?}", of("away"));
    assert!(of("down").iter().all(|l| l.contains(&service.host()) && l.contains("503, ") && l.contains("byte(s)")), "{:?}", of("down"));
    for l in log.iter().chain(&told) {
        for private in ["private-", KEY, "another-key", ITS_WORDS, "with=words"] {
            assert!(!l.contains(private), "`{private}` was passed on: {l}");
        }
    }
    assert!(told.iter().all(|e| !e.contains("127.0.0.1")), "the service's address reached a client: {told:?}");
}

#[test]
fn a_service_that_cannot_be_used_is_refused_as_it_is_named_and_nothing_else_names_one() {
    let service = Service::start();
    Options::in_memory().embed_provider("name=p,url=http://127.0.0.1:1/v1,space=s@1,model=m").expect("THE CONTROL");
    for (spec, says) in [
        ("name=p,url=http://10.0.0.5/v1,space=s@1,model=m", "not a loopback"),
        ("name=p,url=https://embed.example/v1,space=s@1,model=m", "no credential"),
        ("name=p,url=http://127.0.0.1:1/v1,space=s@1", "needs `model=`"),
        ("name=p,url=http://127.0.0.1:1/v1,space=s@1,model=m,colour=red", "part 5 of an embedding provider's specification"),
        ("name=p,url=http://127.0.0.1:1/v1,space=s@1,model=m,bearer=/no/such/file", "the file `bearer` names cannot be read"),
    ] {
        let e = Options::in_memory().embed_provider(spec).expect_err("it cannot be used");
        assert_eq!(e.code(), ErrorCode::BadOptionValue, "{spec}: {e}");
        assert!(e.message().contains(says), "{spec}: {e}");
        assert!(!e.message().contains("--embed-provider"), "a program is told of a server's flag: {e}");
    }
    let both = service.spec("p", "v1", ",bearer=/a/file");
    let e = Provider::with_key(&both, ProviderKey::bearer(KEY)).expect_err("two credentials");
    assert!(e.message().contains("at most one of") && !e.message().contains(KEY), "{e}");
    assert!(!format!("{:?}", in_memory().provider(asks(&service, "p", "v1", ""))).contains(KEY));

    // No setting is one, so no environment variable can be.
    assert!(!Options::settings().any(|(name, ..)| name.contains("embed")), "a setting names an embedding service");
    for name in ["embed_provider", "embedders", "own_embedders"] {
        assert!(Options::in_memory().set(name, &service.spec("p", "v1", "")).is_err(), "`{name}` is a setting");
    }
    // Of one name the last given is kept, whichever kind it is.
    let options = in_memory()
        .embedder_fn("one", "s@1", |texts| Ok(vec![vec![1.0]; texts.len()]))
        .expect("a name")
        .provider(asks(&service, "one", "v1", ""))
        .provider(asks(&service, "two", "v1", ""))
        .embedder_fn("two", "s@1", |texts| Ok(vec![vec![1.0]; texts.len()]))
        .expect("a name");
    let db = Database::open(options).expect("a database opens");
    let mut s = db.session().expect("a session");
    let spaces = "RETURN ai.text.embed('a', 'one', {space: 'words@1'}) IS NOT NULL, \
                         ai.text.embed('a', 'two', {space: 's@1'}) IS NOT NULL";
    assert_eq!(answer(&mut s, spaces).len(), 1);
    assert_eq!(service.asked("v1").len(), 1);
    drop(s);
    db.close().expect("closed");
}

/// A statement that writes and loses a race runs again. What it was answered
/// for a text it is answered again, and the text is sent once.
#[test]
fn a_statement_that_lost_a_race_sends_its_text_once() {
    let held: Arc<OnceLock<Database>> = Arc::default();
    let calls: Arc<Mutex<usize>> = Arc::default();
    let own = {
        let (held, calls) = (Arc::clone(&held), Arc::clone(&calls));
        move |texts: &[String]| {
            let nth = {
                let mut calls = calls.lock().expect("the count");
                *calls += 1;
                *calls
            };
            if nth == 1 {
                // Another session commits to the node this statement writes.
                let db = held.get().expect("the database is open").clone();
                let other = std::thread::spawn(move || {
                    let mut other = db.session().expect("another session");
                    answer(&mut other, "MATCH (n:Count) SET n.hits = 10");
                });
                other.join().expect("it committed");
            }
            Ok(vec![vec![1.0]; texts.len()])
        }
    };
    let db = Database::open(in_memory().workers(3).embedder_fn("own", "s@1", own).expect("a name")).expect("opens");
    assert!(held.set(db.clone()).is_ok());
    let mut s = db.session().expect("a session");
    answer(&mut s, "CREATE (:Count {hits: 1})");
    answer(&mut s, "MATCH (n:Count) SET n.meaning = ai.text.embed('a', 'own'), n.hits = n.hits + 1");
    let hits = answer(&mut s, "MATCH (n:Count) RETURN n.hits")[0][0].as_int();
    assert_eq!(hits, Some(11), "THE CONTROL: the statement lost no race, or wrote over who won it");
    assert_eq!(*calls.lock().expect("the count"), 1, "a statement run again sent its text again");
    drop(s);
    db.close().expect("closed");
}
