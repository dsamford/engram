//! `SHOW DATABASES … YIELD … WHERE … RETURN …`: what follows the listing
//! reshapes it, runs as a statement does, and is stopped as one is.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::Store;

struct InProcess {
    c: Connection,
    replies: Vec<u8>,
    /// The words of the last refusal.
    told: Option<Value>,
}

impl InProcess {
    fn send(&mut self, tag: u8, fields: Vec<Pack>) {
        let mut payload = Vec::new();
        engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
        let mut out = (payload.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        self.write_all(&out).expect("send");
    }

    /// The next message: its tag, and its first field.
    fn next(&mut self) -> (u8, Option<Value>) {
        let mut payload = Vec::new();
        loop {
            let mut h = [0u8; 2];
            self.read_exact(&mut h).expect("chunk header");
            let size = u16::from_be_bytes(h) as usize;
            if size == 0 {
                if payload.is_empty() {
                    continue;
                }
                let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                    panic!("an undecodable message");
                };
                return (tag, fields.into_iter().next().and_then(|f| f.into_value().ok()));
            }
            let mut chunk = vec![0u8; size];
            self.read_exact(&mut chunk).expect("chunk");
            payload.extend_from_slice(&chunk);
        }
    }

    /// What `q` answers with `params`, under `extra`: its records, or the
    /// code it is refused with.
    fn ask(&mut self, q: &str, params: &[(&str, Value)], extra: &[(&str, Value)]) -> Result<Vec<Vec<Value>>, String> {
        let map = |of: &[(&str, Value)]| Pack::Value(Value::Map(of.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()));
        self.send(0x10, vec![Pack::Value(Value::Str(q.into())), map(params), map(extra)]);
        self.send(0x3F, vec![map(&[("n", Value::Int(-1))])]);
        let mut rows = Vec::new();
        let mut answers = 0;
        loop {
            match self.next() {
                (0x71, Some(Value::List(row))) => rows.push(row.to_vec()),
                (0x7F, Some(Value::Map(m))) => {
                    // The other half of the pair is ignored, and a RESET
                    // makes the session ready again.
                    if answers == 0 {
                        assert_eq!(self.next().0, 0x7E, "{q}");
                    }
                    self.send(0x0F, Vec::new());
                    assert_eq!(self.next().0, 0x70, "{q}");
                    self.told = m.get("message").cloned();
                    return match m.get("code") {
                        Some(Value::Str(code)) => Err(code.clone()),
                        other => panic!("{q}: no code: {other:?}"),
                    };
                }
                (tag, said) => {
                    assert_eq!(tag, 0x70, "{q}: {said:?}");
                    answers += 1;
                    if answers == 2 {
                        return Ok(rows);
                    }
                }
            }
        }
    }
}

impl InProcess {
    /// Ask the way to what `extra` names: answered, or the code it is refused with.
    fn route(&mut self, extra: &[(&str, Value)]) -> Result<(), String> {
        let map = |of: &[(&str, Value)]| Pack::Value(Value::Map(of.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()));
        self.send(0x66, vec![map(&[]), Pack::Value(Value::List(Arc::default())), map(extra)]);
        match self.next() {
            (0x70, _) => Ok(()),
            (0x7F, Some(Value::Map(m))) => {
                self.send(0x0F, Vec::new());
                assert_eq!(self.next().0, 0x70, "RESET");
                self.told = m.get("message").cloned();
                match m.get("code") {
                    Some(Value::Str(code)) => Err(code.clone()),
                    other => panic!("no code: {other:?}"),
                }
            }
            other => panic!("a ROUTE is answered with {other:?}"),
        }
    }
}

impl Read for InProcess {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.replies.is_empty() {
            self.replies = self.c.recv_timeout(Duration::from_secs(30)).map_err(std::io::Error::other)?;
        }
        let n = out.len().min(self.replies.len());
        out[..n].copy_from_slice(&self.replies[..n]);
        self.replies.drain(..n);
        Ok(n)
    }
}

impl Write for InProcess {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.c.send(bytes.to_vec()).map_err(std::io::Error::other)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn session(host: &Host) -> InProcess {
    engram_bolt::server::serve_databases_for_test(true);
    let mut s = InProcess {
        c: host.connect().expect("an in-process connection"),
        replies: Vec::new(),
        told: None,
    };
    s.write_all(&[
        0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ])
    .expect("handshake");
    let mut version = [0u8; 4];
    s.read_exact(&mut version).expect("version");
    for tag in [0x01, 0x6A] {
        s.send(tag, vec![Pack::Value(Value::Map(Default::default()))]);
        assert_eq!(s.next().0, 0x70);
    }
    s
}

#[test]
fn what_follows_a_listing_reshapes_it() {
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), ServerConfig::default(), HostOptions::default())
        .expect("the host boots");
    let mut s = session(&host);
    let text = |v: &str| Value::Str(v.into());
    for q in ["CREATE DATABASE harbor", "CREATE DATABASE quarry", "STOP DATABASE quarry"] {
        s.ask(q, &[], &[]).unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    let online = "SHOW DATABASES YIELD name, type, currentStatus WHERE currentStatus = $is AND type = 'standard' RETURN name";
    assert_eq!(
        s.ask(online, &[("is", text("online"))], &[]),
        Ok(vec![vec![text("harbor")], vec![text("neo4j")]]),
        "what follows a listing did not reshape it"
    );
    assert_eq!(s.ask(online, &[("is", text("offline"))], &[]), Ok(vec![vec![text("quarry")]]));
    assert_eq!(
        s.ask("SHOW DATABASES YIELD name AS n ORDER BY n DESC SKIP 1 LIMIT 1", &[], &[]),
        Ok(vec![vec![text("quarry")]])
    );
    assert_eq!(s.ask("SHOW DATABASES YIELD * RETURN count(databaseID) AS c", &[], &[]), Ok(vec![vec![Value::Int(2)]]));
    let bare = s.ask("SHOW DATABASES WHERE name = 'harbor'", &[], &[]).expect("a bare WHERE");
    assert_eq!((bare.len(), bare[0].len()), (1, 13), "a bare WHERE shows other columns than the listing");
    // A column there is not is refused, and so is one only a YIELD reaches.
    for q in ["SHOW DATABASES YIELD number", "SHOW DATABASES WHERE databaseID = 'x'"] {
        let said = s.ask(q, &[], &[]).expect_err("a column there is not, or one the listing does not show");
        assert!(said.starts_with("Neo.ClientError.Statement.") && !said.ends_with("NotSupported"), "{q}: {said}");
    }
    let reached = s.ask("SHOW DATABASES YIELD databaseID WHERE databaseID = 'x'", &[], &[]);
    assert_eq!(reached, Ok(Vec::new()), "the control: a YIELD reaches it");
    let _ = host.shutdown(Duration::from_secs(10));
}

/// What `STOP` and `START` say holds of who uses the database, not of the
/// listing alone.
#[test]
fn a_stopped_database_is_opened_by_nobody_until_it_is_started() {
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), ServerConfig::default(), HostOptions::default())
        .expect("the host boots");
    let mut s = session(&host);
    let harbor = [("db", Value::Str("harbor".into()))];
    let crates = "MATCH (c:Crate) RETURN count(c) AS n";
    s.ask("CREATE DATABASE harbor", &[], &[]).expect("made");
    s.ask("CREATE (:Crate)", &[], &harbor).expect("a node of it");
    s.ask("STOP DATABASE harbor", &[], &[]).expect("stopped");
    assert_eq!(
        s.ask(crates, &[], &harbor),
        Err("Neo.ClientError.Database.DatabaseNotFound".to_string()),
        "a stopped database is opened"
    );
    let stopped = "the database `harbor` is stopped: its administrator starts it with START DATABASE";
    assert_eq!(s.told.take(), Some(Value::Str(stopped.into())), "it is not said that it is stopped");
    // ROUTE opens nothing, so there it is refused as it is looked up, and nowhere after.
    assert_eq!(
        s.route(&harbor),
        Err("Neo.ClientError.Database.DatabaseNotFound".to_string()),
        "a stopped database is opened to whoever asks the way to it"
    );
    assert_eq!(s.told.take(), Some(Value::Str(stopped.into())), "it is not said that it is stopped, by ROUTE");
    s.ask("START DATABASE harbor", &[], &[]).expect("started");
    assert_eq!(s.route(&harbor), Ok(()), "the control: the way to one that is online is told");
    assert_eq!(s.ask(crates, &[], &harbor), Ok(vec![vec![Value::Int(1)]]), "a database started again is not as it was stopped");
    let _ = host.shutdown(Duration::from_secs(10));
}

/// The room a namespace has is what the configuration file says it is.
#[test]
fn a_server_gives_a_namespace_the_room_its_file_says() {
    let text = format!("{}\n[limits]\ndatabases_per_namespace = 1\n", engram_test_tls::pki().unauthenticated_config());
    let config = ServerConfig {
        security: Some(Arc::new(SecurityConfig::parse(&text).expect("the configuration parses"))),
        ..ServerConfig::default()
    };
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), config, HostOptions::default()).expect("the host boots");
    let mut s = session(&host);
    assert_eq!(s.ask("CREATE DATABASE harbor", &[], &[]).map(|rows| rows.len()), Ok(1));
    assert_eq!(
        s.ask("CREATE DATABASE quarry", &[], &[]),
        Err("Neo.ClientError.Database.DatabaseLimitReached".to_string()),
        "a server gives a namespace more room than its file says"
    );
    let _ = host.shutdown(Duration::from_secs(10));
}

/// Thirty million additions after one listed row, far more than the deadline
/// it is given leaves time for, holding little while it runs.
#[test]
fn what_follows_a_listing_is_stopped_at_its_deadline() {
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), ServerConfig::default(), HostOptions::default())
        .expect("the host boots");
    let mut s = session(&host);
    let long = "SHOW DATABASES YIELD name LIMIT 1 UNWIND range(1, 3000) AS a \
                WITH a, reduce(t = 0, x IN range(1, 10000) | t + x) AS t RETURN count(t) AS c";
    let told = s.ask(long, &[], &[("tx_timeout", Value::Int(50))]);
    assert_eq!(
        told,
        Err("Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration".to_string()),
        "what follows a listing ran past its deadline"
    );
    assert!(s.ask("SHOW DATABASES YIELD name", &[], &[]).is_ok(), "the session is of no use after it");
    let _ = host.shutdown(Duration::from_secs(10));
}
