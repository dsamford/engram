//! An embedding service of a test's own on this machine, over TLS: it speaks
//! the OpenAI embeddings shape as the services do that a database is pointed
//! at, and fails in the ways they fail, by the path it is asked at.
//!
//! Test code only; each test file that asks one includes this file by path.

#![allow(dead_code, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram::embed::{Embedder, HashEmbedder};
use engram_test_tls::pki;

/// The key it takes.
pub const KEY: &str = "the-key-this-service-takes";
/// What stands in every answer of a request it fails.
pub const ITS_WORDS: &str = "words-of-the-services-own";
/// Its vectors' coordinates.
pub const DIMENSION: usize = 32;

/// The service, for as long as the test's process runs.
pub struct Service {
    port: u16,
    asked: Arc<Mutex<BTreeMap<String, Vec<Vec<String>>>>>,
}

impl Service {
    pub fn start() -> Service {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let asked: Arc<Mutex<BTreeMap<String, Vec<Vec<String>>>>> = Arc::default();
        let seen = Arc::clone(&asked);
        std::thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                let seen = Arc::clone(&seen);
                std::thread::spawn(move || {
                    // One that trusts another authority goes without a word.
                    if let Ok(stream) = pki().accept(socket) {
                        let _ = answer(stream, &seen);
                    }
                });
            }
        });
        Service { port, asked }
    }

    /// The host as a database names it.
    pub fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// The specification of the provider `name` at `path`, `more` after it.
    pub fn spec(&self, name: &str, path: &str, more: &str) -> String {
        format!(
            "name={name},url=https://127.0.0.1:{}/{path},space=words@1,model=m,ca={}{more}",
            self.port,
            pki().ca_file().display()
        )
    }

    /// The texts of each request at `path`.
    pub fn asked(&self, path: &str) -> Vec<Vec<String>> {
        self.asked.lock().expect("the requests").get(path).cloned().unwrap_or_default()
    }
}

/// The texts of a request's body, `{"input": ["a", "b"], "model": "m"}`,
/// however it is spaced and broken into lines: this service is sent none that
/// holds a quote or a bracket. A body that is no such request ends the test's
/// thread, so that it is not answered as one that asks for nothing.
fn texts_of(body: &str) -> Vec<String> {
    let (_, list) = body.split_once("\"input\":").unwrap_or_else(|| panic!("a request without texts: {body}"));
    let list = list.trim_start().strip_prefix('[').unwrap_or_else(|| panic!("a request without a list: {body}"));
    let list = list.split(']').next().unwrap_or("");
    list.split('"').skip(1).step_by(2).map(str::to_string).collect()
}

fn answer(
    stream: engram_test_tls::ServerStream,
    seen: &Mutex<BTreeMap<String, Vec<Vec<String>>>>,
) -> std::io::Result<()> {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line)?;
    let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
    let path = path.trim_start_matches('/').trim_end_matches("/embeddings").to_string();
    let (mut len, mut key) = (0usize, String::new());
    loop {
        let mut header = String::new();
        stream.read_line(&mut header)?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':').unwrap_or((header, ""));
        match name.to_ascii_lowercase().as_str() {
            "content-length" => len = value.trim().parse().unwrap_or(0),
            "authorization" => key = value.trim().to_string(),
            _ => {}
        }
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    let texts = texts_of(&String::from_utf8_lossy(&body));
    seen.lock().expect("the requests").entry(path.clone()).or_default().push(texts.clone());

    let vectors = HashEmbedder::new(DIMENSION).embed(&texts, None).expect("vectors").vectors;
    let numbered = |numbers: &mut dyn Iterator<Item = usize>| {
        let data: Vec<String> = numbers
            .zip(vectors.iter().cycle())
            .map(|(i, v)| format!("{{\"index\": {i}, \"embedding\": {v:?}}}"))
            .collect();
        format!("{{\"data\": [{}]}}", data.join(", "))
    };
    let failed = format!("{{\"error\": \"{ITS_WORDS}: {}\"}}", texts.join(" "));
    let (status, more, said) = match path.as_str() {
        _ if key != format!("Bearer {KEY}") => (401, String::new(), failed),
        "v1" => (200, String::new(), numbered(&mut (0..texts.len()))),
        "many" => (200, String::new(), numbered(&mut (0..=texts.len()))),
        "twice" => (200, String::new(), numbered(&mut std::iter::repeat_n(0, texts.len()))),
        // The other way round, and by numbers that are none.
        "halves" => {
            let said = numbered(&mut (0..texts.len()).rev()).replace("\"index\": ", "\"index\": 0.5, \"was\": ");
            (200, String::new(), said)
        }
        "words" => (200, String::new(), failed),
        "away" => (302, "location: https://elsewhere.example/a/path?with=words\r\n".to_string(), failed),
        "slow" => {
            std::thread::sleep(Duration::from_secs(5));
            (200, String::new(), numbered(&mut (0..texts.len())))
        }
        _ => (503, String::new(), failed),
    };
    let stream = stream.get_mut();
    write!(
        stream,
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n{more}content-length: {}\r\nconnection: close\r\n\r\n{said}",
        said.len()
    )?;
    stream.flush()
}
