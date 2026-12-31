//! What a call of the library takes of its caller's stack is no more than the
//! header asks for. Statements run on the database's own threads; what reads a
//! parameter, writes a row, lets a result go, or opens and closes a database runs
//! on the caller's, which may be as small as its runtime made it. A stack that
//! runs out ends the process and can't be caught, so each part is tried in a
//! process of its own, on a thread of the size that is asked about.
//!
//! `what_each_call_takes_is_measured` prints the smallest that bears each part:
//!
//! ```text
//! cargo test -p engram-capi --test a_callers_thread_needs_the_stack_the_header_says -- --nocapture
//! ```

mod common;

use std::process::Command;

use common::*;
use engram::{Database, Options, Param, Params};

/// What the second process is asked: a size in KiB, a colon, and the part.
const ASKED: &str = "CALLERS_STACK_ASKED";
const CHILD: &str = "a_child_runs_its_part_and_says_so";
const BORE: &str = "the thread bore it";

const SIZES: [usize; 7] = [64, 96, 128, 192, 256, 384, 512];

/// The parts; the first is what a thread needs that calls nothing deep.
const PARTS: [&str; 9] = [
    "a session and a statement",
    "the deepest parameter",
    "the deepest parameter, in Rust",
    "a deep row in the full encoding",
    "a deep row in the compatible encoding",
    "freeing a deep result",
    "dropping a deep result, in Rust",
    "opening and closing in memory",
    "opening and closing an encrypted directory",
];

/// Takes a mebibyte, and so says whether running out is seen at all.
const CONTROL: &str = "a mebibyte";

/// The most lists or maps a parameter may stand in one another.
const DEEPEST: usize = engram::MAX_PARAM_DEPTH;

#[derive(Clone, Copy)]
enum Of {
    Lists,
    Maps,
}

/// `{deep: ..}`, `depth` of one kind in one another around a number.
fn encoded(of: Of, depth: usize) -> Vec<u8> {
    let w = Writer::new();
    w.map(1).string("deep");
    for _ in 0..depth {
        match of {
            Of::Lists => w.list(1),
            Of::Maps => w.map(1).string("a"),
        };
    }
    w.int(1);
    w.finish()
}

/// The same for the Rust library.
fn param(of: Of) -> Params {
    let mut p = Param::Int(1);
    for _ in 0..DEEPEST {
        p = match of {
            Of::Lists => Param::List(vec![p]),
            Of::Maps => Param::Map([("a".to_string(), p)].into()),
        };
    }
    Params::new().with("deep", p)
}

/// Returns `$deep` with `more` of its kind around it.
fn around(of: Of, more: usize) -> String {
    let (open, close) = match of {
        Of::Lists => ("[", "]"),
        Of::Maps => ("{a: ", "}"),
    };
    let mut text = String::from("WITH $deep AS d");
    let mut left = more;
    while left > 0 {
        // A few at a time: how deep a statement is written is another bound.
        let n = left.min(8);
        text.push_str(&format!(" WITH {}d{} AS d", open.repeat(n), close.repeat(n)));
        left -= n;
    }
    text + " RETURN d"
}

/// A result whose one value stands in `depth` lists or maps.
fn deep_result(session: u64, of: Of, depth: usize) -> u64 {
    run_with(session, &around(of, depth - DEEPEST), &encoded(of, DEEPEST), 0).expect("a deep value")
}

/// As deep as an encoding writes, and as the engine builds.
const ENCODED: usize = ENGRAM_MAX_DEPTH as usize;
const BUILT: usize = 126;

#[inline(never)]
fn down(n: usize) -> u64 {
    let room = std::hint::black_box([n as u8; 4096]);
    if n == 0 { 0 } else { down(n - 1) + u64::from(std::hint::black_box(&room)[n % 4096]) }
}

/// `part`, made ready on this thread: what is returned runs on the small one.
fn ready(part: &str) -> Box<dyn FnOnce() + Send> {
    let fetched = |encoding: u32| -> Box<dyn FnOnce() + Send> {
        let s = session(open_memory()).expect("a session");
        let results = [Of::Lists, Of::Maps].map(|of| deep_result(s, of, ENCODED));
        Box::new(move || {
            for r in results {
                set_encoding(r, encoding).expect("an encoding");
                assert_eq!(fetch(r, 0, 64 * 1024).expect("a row").1, 1);
            }
        })
    };
    match part {
        "a session and a statement" => {
            let db = open_memory();
            Box::new(move || {
                let s = session(db).expect("a session");
                assert_eq!(count(s, "RETURN 1"), 1);
                run(s, "RETURN 1 +").expect_err("no statement");
                assert_eq!(close_session(s), 0);
            })
        }
        "the deepest parameter" => {
            let s = session(open_memory()).expect("a session");
            let own = [Of::Lists, Of::Maps].map(|of| (encoded(of, DEEPEST), encoded(of, DEEPEST + 1)));
            Box::new(move || {
                for (deepest, deeper) in own {
                    let r = run_with(s, "RETURN $deep IS NULL", &deepest, 0).expect("as deep as one may be");
                    free_result(r);
                    run_with(s, "RETURN $deep IS NULL", &deeper, 0).expect_err("deeper than one may be");
                }
            })
        }
        "the deepest parameter, in Rust" => {
            let db = Database::open(Options::in_memory().workers(2)).expect("a database");
            let mut s = db.session().expect("a session");
            let own = [param(Of::Lists), param(Of::Maps)];
            Box::new(move || {
                for deepest in own {
                    s.run("RETURN $deep IS NULL", deepest).map(drop).expect("as deep as one may be");
                }
                // Its last handle would close it: that is another part.
                std::mem::forget(db);
            })
        }
        "a deep row in the full encoding" => fetched(ENGRAM_ENC_FULL),
        "a deep row in the compatible encoding" => fetched(ENGRAM_ENC_COMPAT),
        "freeing a deep result" => {
            let s = session(open_memory()).expect("a session");
            let results = [Of::Lists, Of::Maps].map(|of| deep_result(s, of, BUILT));
            Box::new(move || results.into_iter().for_each(free_result))
        }
        "dropping a deep result, in Rust" => {
            let db = Database::open(Options::in_memory().workers(2)).expect("a database");
            let mut s = db.session().expect("a session");
            let results = [Of::Lists, Of::Maps].map(|of| {
                s.run(&around(of, BUILT - DEEPEST), param(of)).expect("a deep value").into_result_set()
            });
            Box::new(move || drop(results))
        }
        "opening and closing in memory" => Box::new(|| close(open_memory()).expect("closed")),
        "opening and closing an encrypted directory" => {
            let dir = scratch_dir("callers-stack").join("db");
            let path = dir.to_str().expect("a UTF-8 path").to_string();
            let opened = move || {
                open(&[
                    ("workers", "2"),
                    ("storage", "durable"),
                    ("path", &path),
                    ("security", "toml"),
                    ("security.toml", "[auth]\nmode = \"off\"\n"),
                ])
                .expect("the directory opens")
            };
            let db = opened();
            let s = session(db).expect("a session");
            exec(s, "UNWIND range(1, 500) AS i CREATE (:Crate {n: i, name: 'crate ' + i})").expect("crates");
            assert_eq!(close_session(s), 0);
            close(db).expect("closed");
            // Its log is read again as it opens.
            Box::new(move || close(opened()).expect("closed"))
        }
        CONTROL => Box::new(|| assert!(down(256) > 0)),
        other => panic!("`{other}` is no part"),
    }
}

/// Nothing by itself: what [`bears`] starts again in a process of its own.
#[test]
fn a_child_runs_its_part_and_says_so() {
    let Ok(asked) = std::env::var(ASKED) else {
        return;
    };
    let (kib, part) = asked.split_once(':').expect("a size and a part");
    let kib: usize = kib.parse().expect("a size");
    let run = ready(part);
    let small = std::thread::Builder::new().stack_size(kib * 1024).spawn(run).expect("a thread");
    small.join().expect("the part ran");
    println!("{BORE}");
}

/// Whether a thread of `kib` KiB bears `part`. One that failed for anything but
/// its stack fails the test.
fn bears(kib: usize, part: &str) -> bool {
    let ran = Command::new(std::env::current_exe().expect("this test's binary"))
        .args(["--exact", CHILD, "--nocapture"])
        .env(ASKED, format!("{kib}:{part}"))
        .output()
        .expect("it runs again");
    let said = String::from_utf8_lossy(&ran.stdout).into_owned() + &String::from_utf8_lossy(&ran.stderr);
    if ran.status.success() {
        assert!(said.contains(BORE), "{part} at {kib} KiB said nothing: {said}");
        return true;
    }
    // A signal, or what Windows calls a stack overflow.
    let ran_out = ran.status.code().is_none_or(|code| code == 0xC000_00FD_u32 as i32);
    assert!(ran_out, "{part} at {kib} KiB failed, and not for its stack ({}): {said}", ran.status);
    false
}

#[test]
fn what_each_call_takes_is_measured() {
    assert!(!bears(64, CONTROL), "THE CONTROL: a stack that runs out is not seen");
    assert!(bears(8192, CONTROL), "THE CONTROL: one that is large enough is called too small");
    let build = if cfg!(debug_assertions) { "unoptimised" } else { "optimised" };
    println!("the smallest stack that bears it, {build}, {} {}:", std::env::consts::OS, std::env::consts::ARCH);
    for part in PARTS {
        match SIZES.into_iter().find(|kib| bears(*kib, part)) {
            Some(kib) => println!("{kib:>6} KiB  {part}"),
            None => println!("  over {} KiB  {part}", SIZES[SIZES.len() - 1]),
        }
    }
}

#[test]
fn a_thread_of_the_size_the_header_asks_for_bears_every_call() {
    let header = include_str!("../include/engram.h");
    let (_, after) = header.split_once("the library at least ").expect("the header says what a thread needs");
    let kib = after.split(' ').next().unwrap_or_default();
    let kib: usize = kib.parse().unwrap_or_else(|_| panic!("the header names no size yet: `{kib}`"));
    for part in PARTS {
        assert!(bears(kib, part), "the header asks for {kib} KiB, and that does not bear {part}");
    }
}
