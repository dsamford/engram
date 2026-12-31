//! A C PROGRAM NAMES AN EMBEDDING SERVICE OUTSIDE THE PROCESS BY THE SAME
//! SPECIFICATION AS A SERVER, by an option or with the credential handed over,
//! and `ai.text.embed` asks it: embedded, stored, indexed, searched, and again
//! after a close and an open. One that cannot be used is refused as it is
//! named, without its credential in the error.

#![allow(unsafe_code, clippy::disallowed_methods)]

mod common;

use common::*;
use engram_cypher::Value;

#[path = "../../engram/tests/support/embed_service.rs"]
mod embed_service;

use embed_service::{KEY, Service};

/// Name the service `spec` describes, its credential handed over.
fn add(options: u64, spec: &str, kind: i32, key: &str) -> Result<(), Failure> {
    // SAFETY: the specification and the key are live for the call.
    checked(|e| unsafe {
        engram_options_add_embed_provider(options, spec.as_ptr(), spec.len(), kind, key.as_ptr(), key.len(), e)
    })
}

fn open_and_free(options: u64) -> u64 {
    let mut db = 0u64;
    // SAFETY: `options` is live, and `db` is a local.
    checked(|e| unsafe { engram_database_open(options, &mut db, e) }).expect("a database");
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_options_free(options) }, 0);
    db
}

const NEAREST: &str = "MATCH (n:Note) SEARCH n IN (VECTOR INDEX notes FOR ai.text.embed('bread in the kitchen', 'docs') LIMIT 1) \
                       RETURN n.text";

#[test]
fn a_service_is_asked_from_c_and_what_it_answered_is_found_after_a_reopen() {
    let service = Service::start();
    let dir = std::env::temp_dir().join(format!("engram-capi-embed-service-{}", std::process::id()));
    let key = dir.with_extension("key");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::write(&key, KEY).expect("the key's file");
    let pairs = [("storage", "durable"), ("path", dir.to_str().expect("a UTF-8 path")), ("workers", "2")];
    let found = [[Value::Str("bread rises in a warm kitchen".into())]];

    // The key handed over.
    let handed = options(&pairs).expect("options");
    add(handed, &service.spec("docs", "v1", ""), ENGRAM_EMBED_KEY_BEARER, KEY).expect("a service");
    let db = open_and_free(handed);
    let s = session(db).expect("a session");
    exec(s, "CREATE VECTOR INDEX notes FOR (n:Note) ON n.meaning").expect("an index");
    exec(
        s,
        "UNWIND ['the ferry leaves at noon', 'bread rises in a warm kitchen'] AS t \
         CREATE (n:Note {text: t}) SET n.meaning = ai.text.embed(t, 'docs')",
    )
    .expect("two notes");
    assert_eq!(query(s, NEAREST), found);
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");

    // And in a file its specification names, by the option.
    let spec = service.spec("docs", "v1", &format!(",bearer={}", key.display()));
    let mut named = pairs.to_vec();
    named.push(("embed_provider", spec.as_str()));
    let db = open(&named).expect("a database");
    let s = session(db).expect("a session");
    assert_eq!(query(s, NEAREST), found, "after a reopen");
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&key);
}

/// With the kind that says there is none, nothing is read where the key would be.
#[test]
fn a_key_that_is_none_is_not_looked_at() {
    let o = options(&[]).expect("options");
    let spec = "name=p,url=http://127.0.0.1:1/v1,space=s@1,model=m";
    // SAFETY: the specification is live for the call, and a key of this kind is
    // not read, so a null pointer with a length is none.
    checked(|e| unsafe {
        engram_options_add_embed_provider(o, spec.as_ptr(), spec.len(), ENGRAM_EMBED_KEY_NONE, std::ptr::null(), 7, e)
    })
    .expect("a key of the kind NONE was read");
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_options_free(o) }, 0);
}

#[test]
fn a_service_that_cannot_be_used_is_refused_as_it_is_named() {
    let service = Service::start();
    let refused = options(&[("embed_provider", "name=p,url=http://10.0.0.5/v1,space=s@1,model=m")])
        .expect_err("plain http to another machine");
    assert_eq!(refused.status, code(ErrorCode::BadOptionValue), "{refused:?}");
    assert!(refused.message.contains("loopback"), "refused, and not for where it is: {refused:?}");
    let near = options(&[("embed_provider", "name=p,url=http://127.0.0.1:1/v1,space=s@1,model=m")]);
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_options_free(near.expect("THE CONTROL: the same on this machine")) }, 0);

    let o = options(&[]).expect("options");
    let both = service.spec("p", "v1", ",bearer=/a/file");
    let e = add(o, &both, ENGRAM_EMBED_KEY_BEARER, KEY).expect_err("two credentials");
    assert_eq!(e.status, code(ErrorCode::BadOptionValue), "{e:?}");
    assert!(e.message.contains("at most one of"), "refused, and not for having two: {}", e.message);
    assert!(!e.message.contains(KEY), "the credential is in the error: {}", e.message);
    let e = add(o, &service.spec("p", "v1", ""), 9, KEY).expect_err("no such kind");
    assert_eq!(e.status, code(ErrorCode::InvalidArgument), "{e:?}");

    // One refused leaves the options as they were, and one with a wrong key
    // fails its statement alone.
    add(o, &service.spec("p", "v1", ""), ENGRAM_EMBED_KEY_BEARER, "another-key").expect("a service");
    let db = open_and_free(o);
    let s = session(db).expect("a session");
    let e = exec(s, "RETURN ai.text.embed('a', 'p')").expect_err("the wrong key");
    assert!(e.message.contains("refused the request: 401") && !e.message.contains("another-key"), "{e:?}");
    assert_eq!(count(s, "RETURN 1"), 1, "the session goes on");
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");
}
