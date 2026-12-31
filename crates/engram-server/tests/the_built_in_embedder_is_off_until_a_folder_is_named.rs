//! THE SERVER'S BUILT-IN EMBEDDER: a flag that names no usable folder refuses the
//! start, and the operator's command says which files there are and what a folder
//! holds. That it answers, in a program and over Bolt, is held where the library
//! is tested.
#![allow(clippy::disallowed_methods)] // A test waits as its reader would.
#[path = "../../engram-embed/tests/support/tiny.rs"]
mod tiny;

use std::path::PathBuf;
use std::process::{Command, Output};

use engram_server::built_in::{BuiltIn, held, let_go};
use tiny::PLAIN;

struct Folder(PathBuf);

impl Folder {
    fn new(what: &str) -> Folder {
        let dir = std::env::temp_dir().join(format!("engram-server-builtin-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        PLAIN.write(&dir);
        Folder(dir)
    }

    fn at(&self) -> &str {
        self.0.to_str().expect("a path of plain characters")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn server(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_engram-server")).args(args).output().expect("it runs")
}

fn said(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn a_folder_that_cannot_be_used_refuses_the_start() {
    let folder = Folder::new("start");
    for (args, says) in [
        (vec!["--embed-builtin", folder.at()], "none of the models this build knows"),
        (vec!["--embed-builtin", folder.at(), "--embed-builtin-own", folder.at()], "not both"),
        (vec!["--embed-builtin-own", folder.at(), "--embed-builtin-length", "5"], "may be cut to"),
        (vec!["--embed-builtin-length", "8"], "without a model"),
        (vec!["--embed-builtin-own", "no-such-folder"], "no-such-folder"),
    ] {
        let mut all = vec!["127.0.0.1:0"];
        all.extend(args.iter().copied());
        let o = server(&all);
        assert_eq!(o.status.code(), Some(2), "{args:?} did not refuse the start: {}", said(&o));
        assert!(said(&o).contains(says), "{args:?} is refused for another reason: {}", said(&o));
    }
}

#[test]
fn the_operators_command_says_what_there_is_and_what_a_folder_holds() {
    let o = server(&["embed-model", "show"]);
    let text = said(&o);
    assert_eq!(o.status.code(), Some(0), "{text}");
    for k in &engram_embed::KNOWN {
        for part in [k.name, k.licence, k.space, k.files[0].sha256, k.files[1].sha256, k.files[2].sha256] {
            assert!(text.contains(part), "`{part}` of {} is not said: {text}", k.name);
        }
    }
    let folder = Folder::new("check");
    let o = server(&["embed-model", "check-own", folder.at()]);
    assert!(o.status.code() == Some(0) && said(&o).contains("can be used"), "{}", said(&o));
    let o = server(&["embed-model", "check", folder.at()]);
    assert_eq!(o.status.code(), Some(2), "a model nobody knows was taken for a known one: {}", said(&o));
}

/// What stands in memory is named, given back when the reclaim asks, and read
/// again, by the sums the files had: a file changed meanwhile is not used.
#[test]
fn its_model_is_counted_given_back_and_held_to_the_files_it_was_named_by() {
    use engram_graph::embed::{EmbedError, Embedder};
    use std::sync::atomic::Ordering::Release;
    let folder = Folder::new("held");
    let b = BuiltIn::open(&folder.0, true, None).unwrap_or_else(|e| panic!("the made-up model is refused: {e}"));
    let (models, bytes) = held();
    assert!(models == 1 && bytes > 10_000, "{models} models of {bytes} bytes stand");
    let texts = ["the ladder".to_string()];
    let once = b.embed(&texts, None).expect("it answers");
    assert_eq!(let_go(), bytes as u64, "the reclaim is told another figure than the memory line");
    assert_eq!(held(), (0, 0), "the model stands after it was given back");
    let refused = b.embed(&texts, None).expect_err("its memory was just taken");
    assert!(matches!(&refused, EmbedError::Unavailable(why) if why.contains("a moment ago")), "{refused}");
    std::thread::sleep(engram_server::built_in::AFTER_A_RECLAIM);
    assert_eq!(b.embed(&texts, None).expect("it is read again"), once, "another vector after it was read again");

    // It is not read where there is no room for it, and what was held back for it
    // goes with the refusal; nor on where its statement is told to stop.
    let_go();
    std::thread::sleep(engram_server::built_in::AFTER_A_RECLAIM);
    let memory = |most: u64, held: u64| {
        engram_graph::interp::MEMORY_RSS_MB.store(held, Release);
        engram_graph::interp::MEMORY_MAX_MB.store(most, Release);
    };
    // Below the reclaim's own line, and past the one it brings memory back to:
    // read here, it would be the first to go again.
    memory(1000, 780);
    let refused = b.embed(&texts, None).expect_err("there is no room");
    memory(1000, 1);
    assert!(matches!(&refused, EmbedError::Unavailable(why) if why.contains("no room in memory")), "read without room: {refused}");
    let refused = b.embed(&texts, None).expect_err("room was looked for just now");
    assert!(matches!(&refused, EmbedError::Unavailable(why) if why.contains("a moment ago")), "room is looked for at every call: {refused}");
    std::thread::sleep(engram_server::built_in::AFTER_A_RECLAIM);
    assert_eq!(held(), (0, 0), "a model that was not read is counted");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let told = engram_cypher::cancel::install(Some(stop));
    let refused = b.embed(&texts, None).expect_err("its statement is told to stop");
    drop(told);
    assert!(refused.to_string().contains("was ended"), "read on after a stop: {refused}");
    assert_eq!(held(), (0, 0), "a model whose reading was stopped is counted");
    assert_eq!(b.embed(&texts, None).expect("there is room"), once);
    memory(0, 0);

    let_go();
    std::thread::sleep(engram_server::built_in::AFTER_A_RECLAIM);
    let weights = folder.0.join("model.safetensors");
    let whole = std::fs::read(&weights).expect("read");
    let mut changed = whole.clone();
    *changed.last_mut().expect("a byte") ^= 1;
    std::fs::write(&weights, changed).expect("written");
    let refused = b.embed(&texts, None).expect_err("another file than it was named by");
    assert!(matches!(&refused, EmbedError::Unavailable(why) if why.contains("cannot read its model again")), "a changed file was used: {refused}");
    assert!(!refused.to_string().contains(folder.at()), "the refusal tells the server's path");
    // The right file is there again, and is not looked at yet: a file that cannot
    // be used is not read and summed at every call.
    std::fs::write(&weights, whole).expect("written");
    let refused = b.embed(&texts, None).expect_err("a file that could not be used was read again at once");
    assert!(matches!(&refused, EmbedError::Unavailable(why) if why.contains("could not read its model again a moment ago")), "{refused}");
    std::thread::sleep(engram_server::built_in::AFTER_A_RECLAIM);
    assert_eq!(b.embed(&texts, None).expect("it is read once its time has come"), once);
}
