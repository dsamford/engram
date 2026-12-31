//! A long list is one call of its provider, however many requests it takes:
//! the rate lets it through whole or refuses it before anything is sent, and
//! its place among those in flight is its own to the end.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

use engram_cypher::parse_any;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

use super::*;

/// Answers every text with one number, and notes how many each request holds.
struct Service {
    port: u16,
    sent: Arc<Mutex<Vec<usize>>>,
}

impl Service {
    fn start() -> Service {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let sent: Arc<Mutex<Vec<usize>>> = Arc::default();
        let seen = Arc::clone(&sent);
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                let mut from = BufReader::new(socket.try_clone().expect("the socket"));
                let (mut length, mut line) = (0u64, String::new());
                while from.read_line(&mut line).is_ok_and(|n| n > 2) {
                    let header = line.to_ascii_lowercase();
                    if let Some(n) = header.strip_prefix("content-length:") {
                        length = n.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let mut body = Vec::new();
                let _ = from.take(length).read_to_end(&mut body);
                let asked: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                let texts = asked["input"].as_array().map_or(0, Vec::len);
                seen.lock().expect("what was sent").push(texts);
                let said = format!("{{\"data\": [{}]}}", vec!["{\"embedding\": [1]}"; texts].join(","));
                let _ = write!(
                    socket,
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{said}",
                    said.len()
                );
            }
        });
        Service { port, sent }
    }

    fn provider(&self, more: &str) -> RemoteEmbedder {
        let spec = format!("name=p,url=http://127.0.0.1:{}/v1,space=s@1,model=m,{more}", self.port);
        provider_from_spec(&spec).expect("a specification").1
    }

    /// How many texts each request held since this was last asked.
    fn taken(&self) -> Vec<usize> {
        std::mem::take(&mut *self.sent.lock().expect("what was sent"))
    }
}

/// A provider asked at the time the test says it is.
struct At {
    provider: RemoteEmbedder,
    now: Mutex<Instant>,
}

impl Embedder for At {
    fn embed(&self, _: &[String], _: Option<&str>) -> Result<Embedded, EmbedError> {
        Err(EmbedError::Refused("a statement asks in parts".into()))
    }

    fn embed_in_parts(
        &self,
        texts: &[String],
        space: Option<&str>,
        first: usize,
        take: &mut dyn FnMut(usize, Embedded) -> bool,
    ) -> Result<(), EmbedError> {
        let now = *self.now.lock().expect("the time");
        self.provider.call(texts, space, first, take, now)
    }

    fn space(&self) -> Option<String> {
        self.provider.space()
    }
}

/// A graph whose statements ask `service` at `rate` a second.
struct Asks {
    graph: Graph,
    at: Arc<At>,
    start: Instant,
}

impl Asks {
    fn of(service: &Service, rate: usize) -> Asks {
        // Not after the bucket was made: it is full, and no fuller.
        let start = Instant::now();
        let at = Arc::new(At {
            provider: service.provider(&format!("rate={rate}")),
            now: Mutex::new(start),
        });
        let graph = Graph::new(Store::new(), Realm(1), Namespace(1));
        graph.set_embedder("p", Some(at.clone()));
        Asks { graph, at, start }
    }

    /// A list of `n` texts, `after` the start.
    fn list(&self, n: usize, after: Duration) -> Result<(), String> {
        *self.at.now.lock().expect("the time") = self.start + after;
        let src = format!("CALL ai.text.embedBatch([i IN range(1, {n}) | toString(i)], 'p') YIELD index RETURN count(index)");
        let stmt = parse_any(&src).expect("it parses");
        run_stmt(&self.graph, &stmt, BTreeMap::new()).map(|_| ()).map_err(|e| e.to_string())
    }
}

#[test]
fn a_list_takes_the_rate_once() {
    // Of the second, the rate is under what a provider is asked for at first.
    for (n, rate) in [(1000, 500), (300, 100)] {
        let service = Service::start();
        let asks = Asks::of(&service, rate);
        let due = Duration::from_secs_f64((n - rate) as f64 / rate as f64);
        for early in [Duration::ZERO, due / 2] {
            let said = asks.list(n, early).expect_err("a list past the rate was let through");
            assert!(said.contains(&format!("past its rate of {rate} texts a second")), "{said}");
            assert_eq!(service.taken(), [0; 0], "texts of a list past the rate were sent");
        }
        let through = asks.list(n, due + Duration::from_millis(10));
        assert_eq!(through, Ok(()), "a list the rate lets through was refused, after {:?} were sent", service.taken());
        let sent = service.taken();
        assert_eq!(sent.iter().sum::<usize>(), n, "each text once: {sent:?}");
        assert_eq!(sent.len(), n.div_ceil(64), "no request more than its batches: {sent:?}");
        let again = asks.list(rate, due + Duration::from_millis(20)).expect_err("a list took less than its texts");
        assert!(again.contains("past its rate"), "{again}");
    }
}

/// Which is why a list longer than the rate wants its provider left alone.
#[test]
fn a_shorter_call_leaves_no_more_than_the_rate_behind() {
    let service = Service::start();
    let asks = Asks::of(&service, 100);
    let second = Duration::from_secs(1);
    asks.list(1, second * 10).expect("one text");
    asks.list(300, second * 10).expect_err("the time before the shorter call was counted");
    assert_eq!(service.taken(), [1]);
    asks.list(300, second * 13).expect("left alone as long as it takes");
}

#[test]
fn a_list_keeps_its_place_to_its_end() {
    let service = Service::start();
    let provider = service.provider("inflight=1,batch=2,rate=1000");
    let texts = |n: usize| vec!["a".to_string(); n];
    let mut parts = Vec::new();
    let asked = provider.embed_in_parts(&texts(5), None, 1, &mut |asked, part| {
        assert_eq!(part.vectors.len(), asked);
        parts.push(asked);
        let other = provider.embed(&texts(1), None).expect_err("a list gave its place away before its end");
        assert!(other.to_string().contains("1 requests in flight already"), "{other}");
        true
    });
    assert_eq!(asked, Ok(()));
    assert_eq!(parts, [1, 2, 2], "the first part is as short as was asked");
    assert_eq!(service.taken(), [1, 2, 2]);
    assert!(provider.embed(&texts(1), None).is_ok(), "the place is given back at the end");
    // Told to stop, it asks for no more.
    assert_eq!(provider.embed_in_parts(&texts(5), None, 1, &mut |_, _| false), Ok(()));
    assert_eq!(service.taken(), [1, 1]);
}
