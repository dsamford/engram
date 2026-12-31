//! A write whose message names a database that is not served is refused, and
//! never lands in the home of its session: a statement on its own and a whole
//! transaction, each sent with all that a driver sends behind it. So for a
//! name nobody gave and for a database stopped, and in a build that serves no
//! databases for those its store holds too.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const IGNORED: u8 = 0x7E;
const NOT_FOUND: &str = "Neo.ClientError.Database.DatabaseNotFound";
/// The words of the refusals: of one that is not there, and of one that is stopped.
const ABSENT: &str = "names a database that is not open to this session";
const STOPPED: &str = "the database `quarry` is stopped: its administrator starts it with START DATABASE";

type Meta = BTreeMap<String, Value>;

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// `{db: name}`, or no extras at all.
fn db(name: Option<&str>) -> Pack {
    map(&name.map(|n| ("db", s(n))).into_iter().collect::<Vec<_>>())
}

struct Client<S>(S);

impl<S: Read + Write> Client<S> {
    /// A session on `sock`, of Bolt 5.8, logged on as `who`, whose home is
    /// the namespace `home`.
    fn open(sock: S, who: Option<&str>, home: Option<i64>) -> Client<S> {
        let mut c = Client(sock);
        let mut hello = vec![0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x08, 0x05];
        hello.extend([0u8; 12]);
        c.0.write_all(&hello).expect("handshake");
        let mut version = [0u8; 4];
        c.0.read_exact(&mut version).expect("version");
        assert_eq!(version, [0, 0, 8, 5], "Bolt 5.8");
        let home: Vec<(&str, Value)> = home.map(|ns| vec![("realm", Value::Int(7)), ("namespace", Value::Int(ns))]).unwrap_or_default();
        assert_eq!(c.ask(0x01, vec![map(&home)]).0, SUCCESS, "HELLO");
        c.log_on(who);
        c
    }

    fn log_on(&mut self, who: Option<&str>) {
        let credential: Vec<(&str, Value)> = who
            .map(|who| vec![("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])
            .unwrap_or_default();
        let (tag, said) = self.ask(0x6A, vec![map(&credential)]);
        assert_eq!(tag, SUCCESS, "LOGON of {who:?}: {said:?}");
    }

    fn send(&mut self, tag: u8, fields: Vec<Pack>) {
        let mut payload = Vec::new();
        engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
        let mut out = (payload.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        self.0.write_all(&out).expect("send");
    }

    /// The next message, as it came.
    fn raw(&mut self) -> Vec<u8> {
        let mut payload = Vec::new();
        loop {
            let mut h = [0u8; 2];
            self.0.read_exact(&mut h).expect("chunk header");
            let size = u16::from_be_bytes(h) as usize;
            if size == 0 {
                if payload.is_empty() {
                    continue;
                }
                return payload;
            }
            let mut chunk = vec![0u8; size];
            self.0.read_exact(&mut chunk).expect("chunk");
            payload.extend_from_slice(&chunk);
        }
    }

    /// The next message: its tag, and its fields.
    fn next(&mut self) -> (u8, Vec<Pack>) {
        let Ok(Pack::Struct { tag, fields }) = Decoder::new(&self.raw()).decode() else {
            panic!("an undecodable message");
        };
        (tag, fields)
    }

    fn meta(&mut self) -> (u8, Meta) {
        let (tag, fields) = self.next();
        match fields.into_iter().next().and_then(|f| f.into_value().ok()) {
            Some(Value::Map(m)) => (tag, m),
            _ => (tag, Meta::new()),
        }
    }

    /// One message, and what it is answered with.
    fn ask(&mut self, tag: u8, fields: Vec<Pack>) -> (u8, Meta) {
        self.send(tag, fields);
        self.meta()
    }

    fn begin(&mut self, name: Option<&str>) -> (u8, Meta) {
        self.ask(0x11, vec![db(name)])
    }

    fn run(&mut self, name: Option<&str>, q: &str) -> (u8, Meta) {
        self.ask(0x10, vec![Pack::Value(s(q)), map(&[]), db(name)])
    }

    /// The records of stream `qid`, each its first field, and what ended it.
    fn pull(&mut self, qid: i64) -> (Vec<Value>, Meta) {
        self.send(0x3F, vec![map(&[("n", Value::Int(-1)), ("qid", Value::Int(qid))])]);
        let mut rows = Vec::new();
        loop {
            let (tag, fields) = self.next();
            let first = fields.into_iter().next().and_then(|f| f.into_value().ok());
            match (tag, first) {
                (0x71, Some(Value::List(row))) => rows.push(row[0].clone()),
                (SUCCESS, Some(Value::Map(m))) => return (rows, m),
                other => panic!("a PULL is answered with {other:?}"),
            }
        }
    }

    /// `q` on `name`, run and read whole: its first column.
    fn all(&mut self, name: Option<&str>, q: &str) -> Vec<Value> {
        let (tag, said) = self.run(name, q);
        assert_eq!(tag, SUCCESS, "{q} on {name:?}: {said:?}");
        let Some(Value::Int(qid)) = said.get("qid") else {
            panic!("a RUN names its stream: {said:?}");
        };
        self.pull(*qid).0
    }

    /// How many crates there are on `name`.
    fn crates(&mut self, name: Option<&str>) -> i64 {
        match self.all(name, "MATCH (c:Crate) RETURN count(c) AS n")[..] {
            [Value::Int(n)] => n,
            ref other => panic!("a count is one number, not {other:?}"),
        }
    }
}

/// The client half of an in-process session, as a stream.
struct InProcess {
    c: Connection,
    replies: Vec<u8>,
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

fn code(answer: &(u8, Meta)) -> Option<&str> {
    match answer.1.get("code") {
        Some(Value::Str(code)) => Some(code),
        _ => None,
    }
}

/// Whether what is told ends in `words`.
fn says(answer: &(u8, Meta), words: &str) -> bool {
    matches!(answer.1.get("message"), Some(Value::Str(told)) if told.ends_with(words))
}

/// A node written on each of `names`, by a RUN and by BEGIN, RUN and COMMIT:
/// each refused in the words beside it, and the home left with the one node it had.
fn lands_nowhere(open: &dyn Fn() -> Client<InProcess>, names: &[(&str, &str)]) {
    const WRITE: &str = "CREATE (:Crate)";
    let pull = || vec![map(&[("n", Value::Int(-1))])];
    for (name, words) in names {
        let mut c = open();
        let ran = c.run(Some(name), WRITE);
        let behind = [c.ask(0x3F, pull()).0];
        assert_eq!(c.ask(0x0F, Vec::new()).0, SUCCESS, "RESET");
        assert_eq!(c.crates(None), 1, "a write meant for `{name}` landed in the home, by a RUN");
        assert_eq!((code(&ran), behind), (Some(NOT_FOUND), [IGNORED]), "{name}: {ran:?}");
        assert!(says(&ran, words), "{name}: {ran:?}");

        let mut c = open();
        let begun = c.begin(Some(name));
        // The driver has sent these before it hears of the BEGIN.
        let behind = [c.run(None, WRITE).0, c.ask(0x3F, pull()).0, c.ask(0x12, Vec::new()).0];
        assert_eq!(c.ask(0x0F, Vec::new()).0, SUCCESS, "RESET");
        assert_eq!(c.crates(None), 1, "a write meant for `{name}` landed in the home, by a transaction");
        assert_eq!((code(&begun), behind), (Some(NOT_FOUND), [IGNORED; 3]), "{name}: {begun:?}");
        assert!(says(&begun, words), "{name}: {begun:?}");
    }
}

#[test]
fn a_write_never_falls_back_to_the_home() {
    engram_bolt::server::serve_databases_for_test(true);
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), ServerConfig::default(), HostOptions::default())
        .expect("the host boots");
    let open = || {
        let c = host.connect().expect("an in-process connection");
        Client::open(InProcess { c, replies: Vec::new() }, None, None)
    };
    for q in ["CREATE DATABASE harbor", "CREATE DATABASE quarry", "STOP DATABASE quarry", "CREATE (:Crate)"] {
        open().all(None, q);
    }
    lands_nowhere(&open, &[("orchard", ABSENT), ("quarry", STOPPED)]);
    // The control: on one that is served it lands, and there alone.
    open().all(Some("harbor"), "CREATE (:Crate)");
    assert_eq!((open().crates(Some("harbor")), open().crates(None)), (1, 1));

    engram_bolt::server::serve_databases_for_test(false);
    lands_nowhere(&open, &[("harbor", ABSENT), ("quarry", ABSENT), ("orchard", ABSENT)]);
    let _ = host.shutdown(Duration::from_secs(10));
}
