//! WHERE A DATABASE KEEPS ACCOUNT OF WHO DID WHAT, EACH CALL OF THE PROGRAM'S
//! OWN EMBEDDER IS A LINE OF ITS LOG: who asked, of which embedder, how many
//! texts, and never a text. A database opened with no security configuration
//! writes none.
//!
//! The log's sink is the process's, so this is one test in a binary of its own.

use std::sync::{Arc, Mutex};

use engram::{Database, EmbedError, LogLevel, LogSink, Options, Security};

#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _level: LogLevel, line: &str) {
        self.0.lock().expect("the lines").push(line.to_string());
    }
}

impl Lines {
    /// The lines of embedding calls since this was last asked.
    fn of_calls(&self) -> Vec<String> {
        let all = std::mem::take(&mut *self.0.lock().expect("the lines"));
        all.into_iter().filter(|l| l.contains("[engram-server] embed")).collect()
    }
}

#[test]
fn a_call_is_a_line_that_names_who_and_whom_and_never_the_text() {
    let lines = Arc::new(Lines::default());
    let with = |security: Security| {
        let options = Options::in_memory()
            .workers(2)
            .security(security)
            .log_sink(Arc::clone(&lines) as Arc<dyn LogSink>)
            .embedder_fn("mine", "s@1", |texts| {
                if texts[0].starts_with("no") {
                    return Err(EmbedError::Refused("it says\nno".into()));
                }
                Ok(vec![vec![1.0]; texts.len()])
            })
            .expect("a name");
        let db = Database::open(options).expect("a database opens");
        let mut s = db.session().expect("a session");
        s.run("CALL ai.text.embedBatch(['a secret', 'another'], 'mine') YIELD vector RETURN count(vector)", ())
            .expect("answered");
        s.run("RETURN ai.text.embed('no secret', 'mine')", ()).expect_err("refused");
        drop(s);
        db.close().expect("closed");
        lines.of_calls()
    };

    let said = with(Security::Toml("[auth]\nmode = \"off\"\n".into()));
    assert_eq!(said.len(), 2, "no line says who asked: {said:?}");
    assert!(said[0].contains("provider=mine space=s@1 texts=2 digest="), "{said:?}");
    assert!(said[0].contains("principal=- realm=1 ns=1"), "{said:?}");
    assert!(said[1].contains("embed not answered") && said[1].contains("it says\\nno"), "{said:?}");
    assert!(!said.iter().any(|l| l.contains("secret") || l.contains("another")), "a text reached the log: {said:?}");

    assert_eq!(with(Security::Off), Vec::<String>::new());
}
