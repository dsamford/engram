#![allow(clippy::disallowed_methods)]
//! `DROP DATABASE` while sessions stand on the database: each is told once that its
//! transaction was terminated, and after that what any session is told of a database there is
//! not. The session's own home, and a database beside it, go on.

use std::collections::BTreeMap;
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_store::Store;

const TERMINATED: &str = "Neo.ClientError.Transaction.Terminated";
const NOT_FOUND: &str = "Neo.ClientError.Database.DatabaseNotFound";
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;

type Said = Vec<(u8, BTreeMap<String, Value>)>;

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// `{db: name}`, or no extras at all.
fn db(name: Option<&str>) -> Pack {
    map(&name.map(|n| ("db", Value::Str(n.into()))).into_iter().collect::<Vec<_>>())
}

struct Client {
    c: Connection,
    came: Vec<u8>,
}

impl Client {
    fn open(host: &Host) -> Client {
        let mut c = Client { c: host.connect().expect("an in-process connection"), came: Vec::new() };
        let mut hello = vec![0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05];
        hello.extend([0u8; 12]);
        c.c.send(hello).expect("handshake");
        c.take(4);
        assert_eq!(c.ask(0x01, vec![map(&[])])[0].0, SUCCESS, "HELLO");
        assert_eq!(c.ask(0x6A, vec![map(&[])])[0].0, SUCCESS, "LOGON");
        c
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        while self.came.len() < n {
            self.came.extend(self.c.recv_timeout(Duration::from_secs(30)).expect("an answer"));
        }
        self.came.drain(..n).collect()
    }

    /// One message, and all that answers it.
    fn ask(&mut self, tag: u8, fields: Vec<Pack>) -> Said {
        let mut payload = Vec::new();
        engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
        let mut out = (payload.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        self.c.send(out).expect("send");
        let mut said = Said::new();
        loop {
            let mut payload = Vec::new();
            loop {
                let h = self.take(2);
                let size = u16::from_be_bytes([h[0], h[1]]) as usize;
                if size == 0 && !payload.is_empty() {
                    break;
                }
                payload.extend(self.take(size));
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            let meta = match fields.into_iter().next().and_then(|f| f.into_value().ok()) {
                Some(Value::Map(m)) => m.into_iter().collect(),
                // A record's values, by their places.
                Some(Value::List(row)) => row.iter().enumerate().map(|(i, v)| (i.to_string(), v.clone())).collect(),
                _ => BTreeMap::new(),
            };
            said.push((tag, meta));
            if tag != RECORD {
                return said;
            }
        }
    }

    fn begin(&mut self, name: &str) {
        assert_eq!(self.ask(0x11, vec![db(Some(name))])[0].0, SUCCESS, "BEGIN on {name}");
    }

    fn run(&mut self, name: Option<&str>, q: &str) -> Said {
        self.ask(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), db(name)])
    }

    fn pull(&mut self, n: i64) -> Said {
        self.ask(0x3F, vec![map(&[("n", Value::Int(n))])])
    }

    /// How many rows `q` answers.
    fn all(&mut self, name: Option<&str>, q: &str) -> usize {
        let run = self.run(name, q);
        assert_eq!(run[0].0, SUCCESS, "{q}: {run:?}");
        let said = self.pull(-1);
        assert_eq!(said.last().expect("an end").0, SUCCESS, "{q}: {said:?}");
        said.len() - 1
    }

    /// The code of the refusal `said` ends with and how many rows came before it, after
    /// which the session goes on.
    fn refused(&mut self, said: &Said) -> (String, usize) {
        let (tag, meta) = said.last().expect("an answer");
        assert_eq!(*tag, 0x7F, "it was answered: {meta:?}");
        assert_eq!(self.ask(0x0F, Vec::new())[0].0, SUCCESS, "RESET");
        match meta.get("code") {
            Some(Value::Str(code)) => (code.to_string(), said.len() - 1),
            other => panic!("a failure's code is {other:?}"),
        }
    }
}

/// A backup holds the sealed rows it was cut from, so a drop beside one says so, in a column it
/// has only then.
#[test]
fn a_drop_says_in_its_answer_what_still_holds_the_graph() {
    engram_bolt::server::serve_databases_for_test(true);
    let store = Store::new();
    let served = store.clone();
    let host = Host::start(move || (served, Realm(1), Namespace(1)), ServerConfig::default(), HostOptions::default())
        .expect("the host boots");
    let mut admin = Client::open(&host);
    for name in ["harbor", "quarry"] {
        admin.all(None, &format!("CREATE DATABASE {name}"));
    }
    let mut dropped = |name: &str| {
        let run = admin.run(None, &format!("DROP DATABASE {name}"));
        assert_eq!(run[0].0, SUCCESS, "DROP DATABASE {name}: {run:?}");
        let named = format!("{:?}", run[0].1.get("fields"));
        let said = admin.pull(-1);
        let told: Vec<String> = said.iter().filter(|(tag, _)| *tag == RECORD).map(|(_, row)| format!("{row:?}")).collect();
        (named.contains("still_ending"), told)
    };
    let backup = store.backup_cut();
    let (named, told) = dropped("harbor");
    assert!(
        named && told.len() == 1 && told[0].contains("1 backup still holds it"),
        "a drop does not say that a backup holds the graph: {named} {told:?}"
    );
    drop(backup);
    assert_eq!(dropped("quarry"), (false, Vec::new()), "a drop with nothing left to wait for names something");
}

#[test]
fn each_session_on_a_dropped_database_is_told_so_once() {
    engram_bolt::server::serve_databases_for_test(true);
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), ServerConfig::default(), HostOptions::default())
        .expect("the host boots");
    let mut admin = Client::open(&host);
    for name in ["harbor", "quarry"] {
        admin.all(None, &format!("CREATE DATABASE {name}"));
        admin.all(Some(name), "UNWIND range(1, 100) AS i CREATE (:Crate {n: i})");
    }
    let standing = |name: &str| {
        let (mut reading, mut open) = (Client::open(&host), Client::open(&host));
        assert_eq!(reading.run(Some(name), "MATCH (c:Crate) RETURN c.n AS n")[0].0, SUCCESS);
        assert_eq!(reading.pull(10).len(), 11, "the premise: a result half read");
        open.begin(name);
        open.all(None, "CREATE (:Crate)");
        (reading, open)
    };
    let (mut reading, mut open) = standing("harbor");
    let (mut reading_beside, mut open_beside) = standing("quarry");

    assert_eq!(admin.all(None, "DROP DATABASE harbor"), 0, "a drop with nothing left to wait for names nothing");

    let said = reading.pull(-1);
    assert_eq!(reading.refused(&said), (TERMINATED.into(), 0), "rows of a dropped database were sent");
    let said = open.ask(0x12, Vec::new());
    assert_eq!(open.refused(&said), (TERMINATED.into(), 0), "a transaction on a dropped database was committed");
    for session in [&mut reading, &mut open] {
        let said = session.run(Some("harbor"), "RETURN 1 AS n");
        assert_eq!(session.refused(&said).0, NOT_FOUND, "the second answer is not that of a database there is not");
        assert_eq!(session.all(None, "MATCH (c:Crate) RETURN c"), 0, "the session's own home no longer answers");
    }

    assert_eq!(reading_beside.pull(-1).len(), 91, "a result of another database was let go of");
    assert_eq!(open_beside.ask(0x12, Vec::new())[0].0, SUCCESS, "a transaction on another database was rolled back");
    assert_eq!(admin.all(Some("quarry"), "MATCH (c:Crate) RETURN c"), 101);
}
