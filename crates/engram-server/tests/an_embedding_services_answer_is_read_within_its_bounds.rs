#![allow(clippy::disallowed_methods)] // Listeners of the test's own.
//! AN EMBEDDING SERVICE IS TAKEN AT ITS NUMBERS AND NOT AT ITS WORD: its redirect is followed to no
//! other host, which is named in the log only where it is one; an answer that goes on past what was
//! asked for is refused; and a specification that can't be used is told by its place, never by
//! what may be a piece of a credential.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use engram_graph::embed::Embedder;
use engram_observe::log::{Level, LogSink, set_sink};
use engram_server::embed::{ProviderKey, provider_from, provider_from_spec};
use engram_test_tls::pki;

/// Answers every request with `said`, over TLS, and counts who comes, spoken to or not.
struct Listener {
    port: u16,
    came: Arc<AtomicUsize>,
}

impl Listener {
    fn saying(said: String) -> Listener {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let came = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&came);
        std::thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                count.fetch_add(1, SeqCst);
                if let Ok(stream) = pki().accept(socket) {
                    let _ = answer(BufReader::new(stream), &said);
                }
            }
        });
        Listener { port, came }
    }

    /// What it answers `texts` with, by a provider of the name `name`.
    fn asked(&self, name: &str) -> Result<Vec<Vec<f32>>, String> {
        let spec = format!(
            "name={name},url=https://127.0.0.1:{}/v1,space=s@1,model=m,ca={}",
            self.port,
            pki().ca_file().display()
        );
        let (_, provider) = provider_from(&spec, Some(ProviderKey::bearer("a-key"))).expect("a service");
        let texts = ["private-one".to_string(), "private-two".to_string()];
        provider.embed(&texts, None).map(|e| e.vectors).map_err(|e| e.to_string())
    }
}

fn answer(mut stream: BufReader<engram_test_tls::ServerStream>, said: &str) -> std::io::Result<()> {
    let mut length = 0;
    loop {
        let mut line = String::new();
        stream.read_line(&mut line)?;
        let line = line.trim_end().to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if let Some(n) = line.strip_prefix("content-length:") {
            length = n.trim().parse().unwrap_or(0);
        }
    }
    stream.read_exact(&mut vec![0; length])?;
    stream.get_mut().write_all(said.as_bytes())?;
    stream.get_mut().flush()
}

fn http(status: &str, header: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\n{header}content-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
}

const VECTORS: &str = "{\"data\": [{\"index\": 0, \"embedding\": [1]}, {\"index\": 1, \"embedding\": [2]}]}";

#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _level: Level, line: &str) {
        self.0.lock().expect("the lines").push(line.to_string());
    }
}

/// The one test that reads the process's log.
#[test]
fn a_redirect_is_followed_to_nobody_and_named_only_where_it_is_a_host() {
    let lines = Arc::new(Lines::default());
    set_sink(Some(Arc::clone(&lines) as Arc<dyn LogSink>));
    let other = Listener::saying(http("200 OK", "", VECTORS));
    assert_eq!(other.asked("control"), Ok(vec![vec![1.0], vec![2.0]]), "THE CONTROL: the other host answers");
    let came = other.came.load(SeqCst);
    let there = format!("127.0.0.1:{}", other.port);
    for (name, to, says) in [
        ("whole", format!("https://{there}/v1/embeddings?said=private-one"), format!("302, a redirect to {there}, not followed")),
        ("bare", "private-one, and private-two".to_string(), "302, a redirect, not followed".to_string()),
        ("path", "/v2?said=private-one".to_string(), "302, a redirect, not followed".to_string()),
        ("odd", "https://private-one said/".to_string(), "302, a redirect, not followed".to_string()),
    ] {
        let service = Listener::saying(http("302 Found", &format!("location: {to}\r\n"), VECTORS));
        let said = service.asked(name).expect_err("a redirect was followed");
        assert!(said.contains("answered with a redirect, and none is followed: 302"), "{name}: {said}");
        let log = lines.0.lock().expect("the lines").clone();
        assert!(log.iter().any(|l| l.contains(&format!("provider={name}:")) && l.contains(&says)), "{name}: {log:?}");
        assert!(!log.iter().chain([&said]).any(|l| l.contains("private-")), "where it points to was repeated: {log:?}");
    }
    assert_eq!(other.came.load(SeqCst), came, "a text's answer was looked for at another host");
    set_sink(None);
}

#[test]
fn an_answer_that_goes_on_past_the_question_is_refused() {
    let numbers = |n: usize| vec!["1"; n].join(",");
    let row = |n: usize| format!("{{\"embedding\": [{}]}}", numbers(n));
    let served = |rows: &[String]| Listener::saying(http("200 OK", "", &format!("{{\"data\": [{}]}}", rows.join(","))));
    assert_eq!(served(&[row(4096), row(4096)]).asked("most").map(|v| v.len()), Ok(2), "THE CONTROL: the longest there may be");
    let said = served(&[row(4097), row(1)]).asked("long").expect_err("a vector longer than one may be");
    assert!(said.contains("answered with something else than vectors"), "{said}");
    let said = served(&vec![row(1); 3]).asked("many").expect_err("a vector too many");
    assert!(said.contains("answered 3 vectors for 2 texts"), "{said}");
}

#[test]
fn a_specification_is_told_by_its_place_and_its_numbers_are_whole() {
    const SPEC: &str = "name=p,url=http://127.0.0.1:9/v1,space=s@1,model=m";
    assert!(provider_from_spec(&format!("{SPEC},timeout-ms=1,batch=1,inflight=1,rate=0.5")).is_ok(), "THE CONTROL");
    // A key that holds a comma and an equals sign.
    let said = provider_from_spec(&format!("{SPEC},bearer=hun,ter2==")).err().expect("no key of a specification");
    assert!(said.contains("part 6 of an embedding provider's specification"), "{said}");
    assert!(!said.contains("ter2"), "a piece of a credential stood in the refusal: {said}");
    for key in ["timeout-ms", "batch", "inflight"] {
        for n in ["0", "0.5", "-1", "1e3", "", "many"] {
            let said = provider_from_spec(&format!("{SPEC},{key}={n}")).err();
            let said = said.unwrap_or_else(|| panic!("`{key}={n}` was taken for a whole number"));
            assert!(said.contains(&format!("`{key}`")) && said.contains("at least 1"), "{said}");
        }
    }
    assert!(provider_from_spec(&format!("{SPEC},batch=2048")).is_ok(), "the most there may be");
    let said = provider_from_spec(&format!("{SPEC},batch=2049")).err().expect("a batch past the most was taken");
    assert!(said.contains("`batch` is at most 2048 texts a request"), "{said}");
}

/// What an embedder answered: a vector for each text, or why not.
type Answered = Result<Vec<Vec<f32>>, String>;

/// Asks a service that listens at `at`, over plain `http`, by the name `localhost`: what it answered
/// and the host it was told. `None` where this machine has no such address.
fn asked_as_localhost(at: &str) -> Option<(Answered, String)> {
    let listener = match TcpListener::bind(at) {
        Ok(listener) => listener,
        Err(e) => {
            // Set where every test is to run.
            let must = std::env::var("ENGRAM_TEST_REQUIRE_IPV6").as_deref() == Ok("1");
            assert!(!must, "NOT RUN: this machine has no {at} to listen on: {e}");
            eprintln!("PASSED OVER: this machine has no {at} to listen on: {e}");
            return None;
        }
    };
    let port = listener.local_addr().expect("its address").port();
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for mut socket in listener.incoming().flatten() {
            let mut from = BufReader::new(socket.try_clone().expect("the socket"));
            let (mut length, mut host, mut line) = (0u64, String::new(), String::new());
            while from.read_line(&mut line).is_ok_and(|n| n > 2) {
                match line.split_once(':') {
                    Some((name, value)) if name.eq_ignore_ascii_case("content-length") => {
                        length = value.trim().parse().unwrap_or(0);
                    }
                    Some((name, value)) if name.eq_ignore_ascii_case("host") => host = value.trim().to_string(),
                    _ => {}
                }
                line.clear();
            }
            let _ = from.take(length).read_to_end(&mut Vec::new());
            let _ = tell.send(host);
            let _ = socket.write_all(http("200 OK", "", VECTORS).as_bytes());
        }
    });
    let spec = format!("name=here,url=http://localhost:{port}/v1,space=s@1,model=m,timeout-ms=20000");
    let (_, provider) = provider_from_spec(&spec).expect("a service");
    let answered = provider.embed(&["a".to_string(), "b".to_string()], None);
    let host = told.try_recv().unwrap_or_default().replace(&port.to_string(), "PORT");
    Some((answered.map(|e| e.vectors).map_err(|e| e.to_string()), host))
}

#[test]
fn a_service_at_localhost_is_told_its_own_host() {
    let (answered, host) = asked_as_localhost("127.0.0.1:0").expect("every machine has it");
    assert_eq!(answered, Ok(vec![vec![1.0], vec![2.0]]));
    assert_eq!(host, "localhost:PORT", "a service was told another host than its own");
}

/// At whichever of this machine's two addresses it listens.
#[test]
fn a_service_at_localhost_is_reached_at_the_other_address_and_told_its_own_host() {
    let Some((answered, host)) = asked_as_localhost("[::1]:0") else {
        return;
    };
    let answered = answered.unwrap_or_else(|e| panic!("a service at the other address isn't reached: {e}"));
    assert_eq!(answered, [[1.0], [2.0]]);
    assert_eq!(host, "localhost:PORT", "a service was told another host than its own");
}
