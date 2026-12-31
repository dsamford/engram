#![allow(non_snake_case)]
//! The server's embedding providers (the remediation plan's D6): what
//! `--embed-provider` builds, held against a loopback stand-in for the pod.
//!
//! * the capability token is the proxy's: `rpc1.` + base64url of
//!   `{"cap","iat","exp"}` + `.` + base64url(HMAC-SHA256 over that string),
//!   with the key derived from a service secret under the proxy's label,
//!   as its issuer derives it — a token the pod's proxy verifies;
//! * a spec that cannot be used is refused at boot, by name: a credential
//!   never crosses a network in clear, and an `https` provider needs an
//!   authority to verify it;
//! * a provider batches, mints a fresh token per request, and answers
//!   through `ai.text.embed` / `ai.text.embedBatch` on a graph, and a
//!   server given the provider answers a batch a session sends over Bolt;
//! * after five consecutive failures the circuit opens and a call fails at
//!   once, without a request; a client error is not a failure of the pod.

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::embed::{EmbedError, Embedder};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::embed::{b64url, capability_token, derive_capability_key, provider_from_spec};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_test_tls::{Client, pki};

/// The label the stand-in proxy derives its capability keys under.
const LABEL: &[u8] = b"an-embed-proxy-capability-v1";
use engram_store::Store;

#[test]
fn base64url_is_rfc4648_without_padding() {
    for (raw, want) in [
        (&b""[..], ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (b"fooba", "Zm9vYmE"),
        (b"foobar", "Zm9vYmFy"),
        (&[0xfb, 0xff], "-_8"),
    ] {
        assert_eq!(b64url(raw), want, "{raw:?}");
    }
}

fn b64url_decode(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        other => panic!("not base64url: {other}"),
    };
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        acc = (acc << 6) | u32::from(val(c));
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// Verify a token the way the pod's proxy does, returning its payload.
fn verify(token: &str, key: &[u8; 32]) -> serde_json::Value {
    let t = token.strip_prefix("rpc1.").expect("rpc1.");
    let (payload, sig) = t.rsplit_once('.').expect("payload.sig");
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    ring::hmac::verify(&k, payload.as_bytes(), &b64url_decode(sig)).expect("the signature verifies");
    serde_json::from_slice(&b64url_decode(payload)).expect("JSON")
}

#[test]
fn the_capability_token_is_the_proxys() {
    let key = derive_capability_key(b"the-service-secret", LABEL);
    // The derivation is HMAC-SHA256(secret, the proxy's label), and another
    // label is another key.
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"the-service-secret");
    assert_eq!(key.as_slice(), ring::hmac::sign(&k, LABEL).as_ref());
    assert_ne!(key, derive_capability_key(b"the-service-secret", b"another-proxy-capability-v1"));
    let token = capability_token(&key, 1_700_000_000_000, 70_000);
    let payload = verify(&token, &key);
    // Field order is part of the format: the HMAC is over the encoded string.
    let t = token.strip_prefix("rpc1.").expect("prefix");
    let raw = String::from_utf8(b64url_decode(t.split('.').next().expect("payload"))).expect("utf8");
    assert_eq!(raw, r#"{"cap":"vllm-infer","iat":1700000000000,"exp":1700000070000}"#);
    assert_eq!(payload["exp"], 1_700_000_070_000u64);
    // Another key does not verify it.
    let other = derive_capability_key(b"another-secret", LABEL);
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &other);
    let (p, s) = t.rsplit_once('.').expect("split");
    assert!(ring::hmac::verify(&k, p.as_bytes(), &b64url_decode(s)).is_err());
}

struct TmpFile(PathBuf);

impl TmpFile {
    fn new(tag: &str, body: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!("engram-embed-{tag}-{}", std::process::id()));
        std::fs::write(&p, body).expect("write");
        TmpFile(p)
    }
    fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for TmpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn a_spec_that_cannot_be_used_is_refused_by_name() {
    let key = TmpFile::new("badkey", "not hex");
    let key_path = key.path();
    let bearer = TmpFile::new("bearer", "k");
    let open = format!("name=p,url=http://10.0.0.5:8000/v1,space=s@1,model=m,bearer={}", bearer.path());
    let e = provider_from_spec(&open).err().expect("plain http off loopback");
    assert!(e.contains("neither https nor a loopback"), "{e}");
    let near = open.replace("10.0.0.5:8000", "127.0.0.1:1");
    assert!(provider_from_spec(&near).is_ok(), "THE CONTROL: the same on this machine");
    for (spec, says) in [
        ("name=p,url=https://pod:8443/v1,space=s@1,model=m", "no credential"),
        ("name=p,url=http://127.0.0.1:1/v1,space=s@1,model=m,colour=red", "part 5 of an embedding provider's specification"),
        ("name=p,url=http://127.0.0.1:1/v1,space=s@1,model=m,key=/a,bearer=/b", "at most one of"),
        ("url=http://127.0.0.1:1/v1,space=s@1,model=m", "needs `name=`"),
        ("name=p,url=http://127.0.0.1:1/v1,space=s@1,model=m,rate=0", "not a positive number"),
    ] {
        let e = provider_from_spec(spec).err().unwrap_or_else(|| panic!("{spec} should be refused"));
        assert!(e.contains(says), "{spec}: {e}");
    }
    let e = provider_from_spec(&format!("name=p,url=http://127.0.0.1:1/v1,space=s@1,model=m,key={key_path}"))
        .err()
        .expect("a bad key");
    assert!(e.contains("64 hex digits"), "{e}");
    let good = TmpFile::new("goodkey", &"ab".repeat(32));
    let with_it = format!("name=p,url=http://127.0.0.1:1/v1,space=s@1,model=m,key={}", good.path());
    assert!(provider_from_spec(&with_it).is_ok(), "THE CONTROL: a key of 64 hex digits");
    let e = provider_from_spec(&format!(
        "name=p,url=https://pod:8443/v1,space=s@1,model=m,bearer={}",
        bearer.path()
    ))
    .err()
    .expect("https without an authority");
    assert!(e.contains("no authority is configured"), "{e}");
    // A loopback provider needs no credential.
    assert!(provider_from_spec("name=p,url=http://127.0.0.1:1/v1,space=s@1,model=m").is_ok());
}

/// A loopback stand-in for the pod: answers each connection with the next
/// scripted status (200 when the script is empty), recording what it saw.
#[derive(Default)]
struct Pod {
    script: Mutex<VecDeque<u16>>,
    seen: Mutex<Vec<(String, String, serde_json::Value)>>,
}

/// Serves up to `connections`, and stops waiting for the next after ten
/// seconds: a test whose assertion failed inside its scope makes no more
/// calls, and a `serve` still waiting would keep the scope, and the failure,
/// waiting with it — a hang where a failure is owed.
// A real loopback socket, not the simulation: its deadline is wall time.
#[allow(clippy::disallowed_methods)]
fn serve(listener: &TcpListener, pod: &Pod, connections: usize) {
    listener.set_nonblocking(true).expect("nonblocking");
    for _ in 0..connections {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("accept: {e}"),
            }
        };
        stream.set_nonblocking(false).expect("blocking");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut line = String::new();
        reader.read_line(&mut line).expect("request line");
        let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
        let (mut len, mut auth) = (0usize, String::new());
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).expect("header");
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            let (k, v) = h.split_once(':').unwrap_or((h, ""));
            match k.to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().expect("length"),
                "authorization" => auth = v.trim().to_string(),
                _ => {}
            }
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        let status = pod.script.lock().expect("script").pop_front().unwrap_or(200);
        let answer = if status == 200 {
            let inputs = json["input"].as_array().expect("input").clone();
            let data: Vec<serde_json::Value> = inputs
                .iter()
                .enumerate()
                .map(|(i, t)| {
                    let n = t.as_str().expect("text").len() as f64;
                    serde_json::json!({"index": i, "embedding": [n, 1.0, -1.0]})
                })
                .collect();
            serde_json::json!({"data": data}).to_string()
        } else {
            "{\"error\":\"scripted\"}".to_string()
        };
        pod.seen.lock().expect("seen").push((path, auth, json));
        let mut w = stream;
        write!(
            w,
            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
            answer.len()
        )
        .expect("write");
    }
}

fn texts(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn a_provider_batches_with_a_fresh_token_each_and_answers_through_the_graph() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let secret = TmpFile::new("secret", "the-service-secret\n");
    let (name, p) = provider_from_spec(&format!(
        "name=pod,url=http://127.0.0.1:{port}/v1,space=s@1,model=m-1,secret={},label=an-embed-proxy-capability-v1,batch=2",
        secret.path()
    ))
    .expect("spec");
    let pod = Pod::default();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_embedder(&name, Some(Arc::new(p)));
    std::thread::scope(|s| {
        s.spawn(|| serve(&listener, &pod, 3));
        let stmt = parse_any(
            "CALL ai.text.embedBatch(['a', 'bb', 'ccc'], 'pod', {space: 's@1'}) YIELD index, vector \
             RETURN index, toFloatList(vector)",
        )
        .expect("parses");
        let r = run_stmt(&g, &stmt, BTreeMap::new()).expect("runs");
        assert_eq!(r.rows.len(), 3);
        assert_eq!(
            r.rows[2][1],
            Value::List(vec![Value::Float(3.0), Value::Float(1.0), Value::Float(-1.0)].into())
        );
        let stmt = parse_any("RETURN ai.text.embed('dddd', 'pod')").expect("parses");
        run_stmt(&g, &stmt, BTreeMap::new()).expect("runs");
    });
    let seen = pod.seen.lock().expect("seen");
    // Two requests for three texts at batch 2, then one for the single text.
    let batches: Vec<usize> = seen.iter().map(|(_, _, j)| j["input"].as_array().expect("input").len()).collect();
    assert_eq!(batches, vec![2, 1, 1]);
    let key = derive_capability_key(b"the-service-secret", LABEL);
    for (path, auth, json) in seen.iter() {
        assert_eq!(path, "/v1/embeddings");
        assert_eq!(json["model"], "m-1");
        let token = auth.strip_prefix("Bearer ").expect("a bearer token");
        let payload = verify(token, &key);
        assert_eq!(payload["cap"], "vllm-infer");
    }
}

/// A session over Bolt, connected as a client is, through the shared TLS
/// harness, to a server given the provider (`--embed-provider` builds the
/// same): its `CALL ai.text.embedBatch` is batched to the pod, each request
/// with a fresh capability token, and every text's vector comes back in its
/// own row, by its index.
// A real server and a real socket: the server's thread, and the wait for it
// to listen, are wall-clock.
#[allow(clippy::disallowed_methods)]
#[test]
fn a_served_provider_answers_a_batch_sent_over_bolt() {
    let pod_listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = pod_listener.local_addr().expect("addr").port();
    let secret = TmpFile::new("served-secret", "the-service-secret
");
    let (name, p) = provider_from_spec(&format!(
        "name=pod,url=http://127.0.0.1:{port}/v1,space=s@1,model=m-1,secret={},label=an-embed-proxy-capability-v1,batch=2",
        secret.path()
    ))
    .expect("spec");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let security = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        workers: 1,
        embedders: vec![(name, Arc::new(p))],
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = engram_server::run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let pod = Pod::default();
    std::thread::scope(|s| {
        s.spawn(|| serve(&pod_listener, &pod, 2));
        let mut c = connect(&addr);
        let rows = c
            .query(
                "CALL ai.text.embedBatch(['a', 'bb', 'ccc'], 'pod', {space: 's@1'}) YIELD index, vector \
                 RETURN index, toFloatList(vector)",
            )
            .expect("the batch is answered over Bolt");
        // Each record's fields: its index, then its text's vector.
        let row = |i: i64, n: f64| {
            Value::List(
                vec![
                    Value::Int(i),
                    Value::List(vec![Value::Float(n), Value::Float(1.0), Value::Float(-1.0)].into()),
                ]
                .into(),
            )
        };
        assert_eq!(rows, vec![row(0, 1.0), row(1, 2.0), row(2, 3.0)]);
    });
    let seen = pod.seen.lock().expect("seen");
    // Three texts at batch 2: two requests, each with a token of its own.
    let batches: Vec<usize> = seen.iter().map(|(_, _, j)| j["input"].as_array().expect("input").len()).collect();
    assert_eq!(batches, vec![2, 1]);
    let key = derive_capability_key(b"the-service-secret", LABEL);
    for (path, auth, json) in seen.iter() {
        assert_eq!(path, "/v1/embeddings");
        assert_eq!(json["model"], "m-1");
        let payload = verify(auth.strip_prefix("Bearer ").expect("a bearer token"), &key);
        assert_eq!(payload["cap"], "vllm-infer");
    }
}

/// A session with the server at `addr`, over the shared TLS harness, once the
/// server listens.
#[allow(clippy::disallowed_methods)]
fn connect(addr: &str) -> Client {
    for _ in 0..250 {
        if let Ok(c) = engram_test_tls::connect(addr) {
            return c;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("the server never became reachable");
}

#[test]
fn the_circuit_opens_after_five_failures_and_a_client_error_does_not_count() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (_, p) =
        provider_from_spec(&format!("name=pod,url=http://127.0.0.1:{port}/v1,space=s@1,model=m")).expect("spec");
    let pod = Pod::default();
    // A client error first (not the pod's failure), then five 503s.
    pod.script.lock().expect("script").extend([400, 503, 503, 503, 503, 503]);
    std::thread::scope(|s| {
        s.spawn(|| serve(&listener, &pod, 6));
        match p.embed(&texts(&["x"]), None) {
            Err(EmbedError::Refused(why)) => assert!(why.contains("400"), "{why}"),
            other => panic!("{other:?}"),
        }
        for i in 0..5 {
            match p.embed(&texts(&["x"]), None) {
                Err(EmbedError::Unavailable(why)) => assert!(why.contains("503"), "call {i}: {why}"),
                other => panic!("call {i}: {other:?}"),
            }
        }
    });
    // The circuit is open: the next call fails at once, with no request.
    assert!(p.circuit_open());
    match p.embed(&texts(&["x"]), None) {
        Err(EmbedError::Unavailable(why)) => assert!(why.contains("circuit is open"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(pod.seen.lock().expect("seen").len(), 6);
    // Another space is refused before anything is sent.
    match p.embed(&texts(&["x"]), Some("t@1")) {
        Err(EmbedError::Refused(why)) => assert!(why.contains("serves `s@1`"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn past_its_rate_a_call_fails_at_once() {
    let (_, p) = provider_from_spec("name=pod,url=http://127.0.0.1:9/v1,space=s@1,model=m,rate=2").expect("spec");
    // THE CONTROL: within it the call is made, and fails for nobody being there.
    match p.embed(&texts(&["a"]), None) {
        Err(EmbedError::Unavailable(why)) => assert!(why.contains("did not answer"), "{why}"),
        other => panic!("{other:?}"),
    }
    match p.embed(&texts(&["a", "b", "c"]), None) {
        Err(EmbedError::Unavailable(why)) => assert!(why.contains("rate of 2"), "{why}"),
        other => panic!("{other:?}"),
    }
}

/// D6, owed at the rebase: what a failure tells the CLIENT is the provider's
/// name, the status when there was one, and a reference to the server's log
/// line — never the endpoint's address (this deployment's) or the body the
/// provider answered with (the provider's).
#[test]
fn a_failure_tells_the_client_the_provider_and_status_but_not_the_address_or_the_answer() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (_, p) =
        provider_from_spec(&format!("name=pod,url=http://127.0.0.1:{port}/v1,space=s@1,model=m")).expect("spec");
    let pod = Pod::default();
    pod.script.lock().expect("script").extend([503, 400]);
    std::thread::scope(|s| {
        s.spawn(|| serve(&listener, &pod, 2));
        for (unavailable, status) in [(true, "503"), (false, "400")] {
            let why = match p.embed(&texts(&["x"]), None) {
                Err(EmbedError::Unavailable(why)) if unavailable => why,
                Err(EmbedError::Refused(why)) if !unavailable => why,
                other => panic!("{status}: {other:?}"),
            };
            assert!(why.contains("`pod`") && why.contains(status), "{why}");
            assert!(why.contains("(reference embed-"), "a reference to the log line: {why}");
            for private in ["127.0.0.1", "/v1", "embeddings", "scripted", "POST"] {
                assert!(!why.contains(private), "`{private}` reached the client: {why}");
            }
        }
    });
    // Nothing listens: no status to name, and still no address.
    let (_, p) = provider_from_spec("name=pod,url=http://127.0.0.1:9/v1,space=s@1,model=m").expect("spec");
    match p.embed(&texts(&["x"]), None) {
        Err(EmbedError::Unavailable(why)) => {
            assert!(why.starts_with("`pod` did not answer (reference embed-"), "{why}");
            assert!(!why.contains("127.0.0.1"), "{why}");
        }
        other => panic!("{other:?}"),
    }
}
