//! A C PROGRAM'S EMBEDDING FUNCTION IS ASKED BY `ai.text.embed`, IS BELIEVED IN
//! NOTHING, AND MAY NOT CALL THE DATABASE THAT CALLS IT.
//!
//! * Texts embedded in one statement into a property, a vector index over it,
//!   and a search with an embedded question; the same after a close and an
//!   open.
//! * A vector left unwritten, a failure with a reason and one without, and a
//!   number that means nothing fail the statement, and the session goes on.
//! * It is called from several threads at once.
//! * From inside it the session that asked, another one, a new one and a close
//!   are refused as busy, and none of them is broken by it.

#![allow(unsafe_code, clippy::disallowed_methods)]

mod common;

use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};

use common::*;
use engram_cypher::Value;

/// What a call is given by its `user`: the handles it may try, and what it
/// noted.
#[derive(Default)]
struct User {
    db: AtomicU64,
    asking: AtomicU64,
    idle: AtomicU64,
    calls: AtomicUsize,
    told: Mutex<Vec<i32>>,
    meets: Option<Barrier>,
}

/// The first two bytes' values and a one, or what a text asks for by name.
unsafe extern "C" fn embed(
    user: *mut c_void,
    texts: *const *const u8,
    text_lens: *const usize,
    count: usize,
    vectors: *mut f32,
    vectors_len: usize,
    message: *mut u8,
    message_len: usize,
) -> i32 {
    // SAFETY: `user` is the test's own `User`, which outlives its database;
    // the rest is what the header promises of the call.
    let (user, texts, lens, vectors, message) = unsafe {
        (
            &*user.cast::<User>(),
            std::slice::from_raw_parts(texts, count),
            std::slice::from_raw_parts(text_lens, count),
            std::slice::from_raw_parts_mut(vectors, vectors_len),
            std::slice::from_raw_parts_mut(message, message_len),
        )
    };
    user.calls.fetch_add(1, Ordering::SeqCst);
    for (i, (at, len)) in texts.iter().zip(lens).enumerate() {
        // SAFETY: each text is readable for its length until this returns.
        let text = unsafe { std::slice::from_raw_parts(*at, *len) };
        match text {
            b"later" => {
                message[..12].copy_from_slice(b"it is asleep");
                return ENGRAM_EMBED_UNAVAILABLE;
            }
            b"never" => return ENGRAM_EMBED_REFUSED,
            b"odd" => return -7,
            b"short" => return ENGRAM_OK,
            b"meet" => {
                user.meets.as_ref().expect("a barrier").wait();
            }
            b"back" => call_back(user),
            _ => {}
        }
        vectors[2 * i] = text.iter().map(|b| f32::from(*b)).sum::<f32>() / 100.0;
        vectors[2 * i + 1] = 1.0;
    }
    ENGRAM_OK
}

/// Try the database from inside its own function.
fn call_back(user: &User) {
    let mut told = user.told.lock().expect("the list");
    let said = |tried: Result<(), Failure>| tried.err().map_or(0, |e| e.status);
    told.push(said(exec(user.asking.load(Ordering::SeqCst), "RETURN 1")));
    told.push(said(exec(user.idle.load(Ordering::SeqCst), "RETURN 1")));
    told.push(said(session(user.db.load(Ordering::SeqCst)).map(drop)));
    told.push(said(close(user.db.load(Ordering::SeqCst))));
    let idle = user.idle.load(Ordering::SeqCst);
    // SAFETY: a call of numbers and the pointer `checked` hands.
    told.push(said(checked(|e| unsafe { engram_session_set_timeout(idle, 1, e) })));
    told.push(close_session(idle));
}

/// Open a database with [`embed`] as `mine`, `user` its pointer.
fn open_with(pairs: &[(&str, &str)], user: &User) -> u64 {
    let options = options(pairs).expect("options");
    let (name, space) = ("mine", "sums@1");
    let mut db = 0u64;
    // SAFETY: the name and the space are live, `embed` keeps the header's
    // promises, and `user` outlives the database: each test closes it first.
    checked(|e| unsafe {
        engram_options_set_embedder(
            options,
            name.as_ptr(),
            name.len(),
            space.as_ptr(),
            space.len(),
            2,
            Some(embed),
            std::ptr::from_ref(user).cast_mut().cast::<c_void>(),
            e,
        )
    })
    .expect("an embedder");
    // SAFETY: `options` is live, and `db` is a local.
    checked(|e| unsafe { engram_database_open(options, &mut db, e) }).expect("a database");
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_options_free(options) }, 0);
    user.db.store(db, Ordering::SeqCst);
    db
}

const NEAREST: &str = "MATCH (n:Note) SEARCH n IN (VECTOR INDEX notes FOR ai.text.embed('zzzz', 'mine') LIMIT 1) RETURN n.text";

#[test]
fn texts_are_embedded_indexed_and_found_and_are_after_a_reopen() {
    let dir = std::env::temp_dir().join(format!("engram-capi-embedder-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.to_str().expect("a UTF-8 path");
    let pairs = [("storage", "durable"), ("path", path), ("workers", "2")];
    let user = User::default();
    let db = open_with(&pairs, &user);
    let s = session(db).expect("a session");
    exec(s, "CREATE VECTOR INDEX notes FOR (n:Note) ON n.meaning").expect("an index");
    exec(s, "UNWIND ['a', 'zzz'] AS t CREATE (n:Note {text: t}) SET n.meaning = ai.text.embed(t, 'mine')")
        .expect("two notes");
    assert_eq!(query(s, NEAREST), [[Value::Str("zzz".into())]]);
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");

    let db = open_with(&pairs, &user);
    let s = session(db).expect("a session");
    assert_eq!(query(s, NEAREST), [[Value::Str("zzz".into())]], "the same search after a reopen");
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn what_the_function_gets_wrong_is_the_statements_failure() {
    let user = User::default();
    let db = open_with(&[("workers", "2")], &user);
    let s = session(db).expect("a session");
    exec(s, "RETURN ai.text.embed('fine', 'mine')").expect("THE CONTROL: a text it takes");
    for (text, status, says) in [
        ("later", ErrorCode::ProviderUnavailable, "it is asleep"),
        ("never", ErrorCode::Argument, "it answered 2 and gave no reason"),
        ("odd", ErrorCode::Argument, "it answered -7 and gave no reason"),
        ("short", ErrorCode::Argument, "vector 0 is empty or not finite"),
    ] {
        let e = exec(s, &format!("RETURN ai.text.embed('{text}', 'mine')")).expect_err("it fails");
        assert_eq!(e.status, code(status), "{text}: {e:?}");
        assert!(e.message.contains(says), "{text}: {}", e.message);
        assert_eq!(e.retryable, text == "later", "{text}: {e:?}");
        assert_eq!(count(s, "RETURN 1"), 1, "the session does not go on after {text}");
    }
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");
}

#[test]
fn the_name_of_the_librarys_own_embedder_is_refused_for_a_function() {
    let options = options(&[]).expect("options");
    let given = |name: &str| {
        // SAFETY: the name is live, its space is the name again, and `embed` is never called.
        checked(|e| unsafe {
            engram_options_set_embedder(
                options,
                name.as_ptr(),
                name.len(),
                name.as_ptr(),
                name.len(),
                2,
                Some(embed),
                std::ptr::null_mut(),
                e,
            )
        })
    };
    let refused = given("builtin").expect_err("a function took the name of the library's own");
    assert_eq!(refused.status, code(ErrorCode::BadOptionValue), "{refused:?}");
    assert!(refused.message.contains("the embedder the library has of its own"), "refused, and not for its name: {refused:?}");
    given("another").expect("THE CONTROL: the same under another name");
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_options_free(options) }, 0);
}

#[test]
fn several_threads_are_in_the_function_at_once() {
    let user = User {
        meets: Some(Barrier::new(2)),
        ..User::default()
    };
    let db = open_with(&[("workers", "2")], &user);
    // Each call waits for the other: one at a time would wait for ever, and
    // is ended by the harness's own time limit.
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                let s = session(db).expect("a session");
                exec(s, "RETURN ai.text.embed('meet', 'mine')").expect("both met");
                assert_eq!(close_session(s), 0);
            });
        }
    });
    assert_eq!(user.calls.load(Ordering::SeqCst), 2);
    close(db).expect("closed");
}

#[test]
fn a_call_back_into_the_database_is_refused_as_busy_and_breaks_nothing() {
    let user = User::default();
    let db = open_with(&[("workers", "1")], &user);
    let (asking, idle) = (session(db).expect("a session"), session(db).expect("a session"));
    exec(idle, "CREATE (:Note)").expect("a note");
    user.asking.store(asking, Ordering::SeqCst);
    user.idle.store(idle, Ordering::SeqCst);
    exec(asking, "RETURN ai.text.embed('back', 'mine')").expect("the function answers");
    let busy = code(ErrorCode::Busy);
    assert_eq!(
        *user.told.lock().expect("the list"),
        [busy; 6],
        "the asking session, an idle one, a new one, a close, and an idle one's time and close, from inside the function"
    );
    // The handles it tried are what they were.
    assert_eq!(count(asking, "MATCH (n:Note) RETURN count(n)"), 1);
    assert_eq!(count(idle, "MATCH (n:Note) RETURN count(n)"), 1);
    assert_eq!(close_session(asking), 0);
    assert_eq!(close_session(idle), 0);
    close(db).expect("closed");
}
