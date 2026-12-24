#![allow(clippy::disallowed_methods)]
//! A program serves its database over Bolt, a driver and the program's own
//! sessions see one graph, and the listener stops when it is told to —
//! without the database or the process stopping with it.
//!
//! # What this guards
//!
//! * **One database, two ways in.** A write made by a driver over the wire
//!   is read by an in-process session and the other way round: it is one
//!   store and one set of graphs, not a server beside a library.
//! * **A statement answers the same thing either way** — the same rows,
//!   and for one that fails the same status — because it is run by the same
//!   state machine. A corpus of statements is run both ways and compared.
//! * **An open port has to be asked for.** A database that authenticates
//!   nobody is not served unless the program says it means to.
//! * **Stopping a listener stops that listener**: its port is free, its
//!   clients are disconnected, and everything else goes on.
//! * **What serving weakens is said.** The open reports what the database
//!   weakens as one served nowhere; a listener says what serving at its
//!   address adds before it accepts anything.
//!
//! A listener here serves TLS, as production's does: its database is opened
//! with the test authority's `[tls]` (`crates/engram-test-tls`), and a
//! driver reaches it through the harness, which verifies the certificate it
//! presents. The one exception is the test whose subject is what serving
//! plaintext says.

use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram::server::ServeOptions;
use engram::{Database, Error, ErrorCode, LogLevel, LogSink, Options, Security};
use engram_cypher::Value as Wire;
use engram_test_tls::{connect, nothing_listens_at, pki};

/// A database that authenticates nobody, served over TLS: the test
/// authority's `[tls]`, authentication off.
fn db() -> Database {
    Database::open(
        Options::in_memory()
            .workers(2)
            .security(Security::Toml(pki().unauthenticated_config())),
    )
    .expect("an in-memory database opens")
}

fn first_int(rows: &[Wire]) -> Option<i64> {
    match rows.first()? {
        Wire::Int(n) => Some(*n),
        Wire::List(row) => match row.first()? {
            Wire::Int(n) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

#[test]
fn an_unauthenticated_database_is_not_served_unless_the_program_says_so() -> Result<(), Error> {
    // What decides is whether the database authenticates, not whether it
    // has a configuration: one opened without security and one whose
    // configuration turns authentication off are refused alike, before
    // either takes a port.
    let without_security = Database::open(Options::in_memory().workers(2))?;
    let db = db();
    for (which, db) in [("without security", &without_security), ("authentication off", &db)] {
        let e = db
            .serve("127.0.0.1:0", &ServeOptions::new())
            .expect_err("nobody asked for an open port");
        assert_eq!(e.code(), ErrorCode::NotOffered, "{which}");
        assert!(
            e.message().contains("allow_unauthenticated"),
            "{which}: {}",
            e.message()
        );

        // Off loopback it has to be said twice.
        let any = TcpListener::bind("0.0.0.0:0").expect("bind");
        let e = db
            .serve_on(any, &ServeOptions::new().allow_unauthenticated())
            .expect_err("reachable from other machines");
        assert_eq!(e.code(), ErrorCode::NotOffered, "{which}");
        assert!(
            e.message().contains("allow_off_loopback"),
            "{which}: {}",
            e.message()
        );
    }
    without_security.close()?;

    // Asked for, it is served: over TLS, as its URL says.
    let server = db.serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated())?;
    assert!(server.accepting());
    assert!(server.url().starts_with("bolt+s://127.0.0.1:"), "{}", server.url());
    db.close()?;
    assert!(
        !server.accepting(),
        "closing the database stops its listeners"
    );
    Ok(())
}

#[test]
fn a_driver_and_an_in_process_session_see_one_graph() -> Result<(), Error> {
    let db = db();
    let server = db.serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated())?;
    let mut driver = connect(server.local_addr()).expect("a driver connects");
    let mut session = db.session()?;

    driver
        .run("CREATE (:Shared {by: 'driver'})")
        .expect("the driver writes");
    session.run("CREATE (:Shared {by: 'session'})", ())?;

    let seen_in_process = session
        .run("MATCH (s:Shared) RETURN count(s)", ())?
        .single();
    assert_eq!(seen_in_process.and_then(|v| v.as_int()), Some(2));
    let seen_by_driver = driver
        .query("MATCH (s:Shared) RETURN count(s)")
        .expect("the driver reads");
    assert_eq!(first_int(&seen_by_driver), Some(2));

    assert_eq!(
        server.connections().len(),
        1,
        "the driver's connection is listed"
    );
    db.close()?;
    Ok(())
}

#[test]
fn a_statement_answers_the_same_in_process_as_over_the_wire() -> Result<(), Error> {
    let db = db();
    let server = db.serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated())?;
    let mut session = db.session()?;
    session.run(
        "UNWIND range(1, 30) AS i CREATE (:N {i: i, even: i % 2 = 0, name: 'n' + toString(i)})",
        (),
    )?;
    session.run(
        "MATCH (a:N), (b:N) WHERE b.i = a.i + 1 CREATE (a)-[:NEXT {w: a.i}]->(b)",
        (),
    )?;

    // Scalars only, so the wire's rendering and the engine's value are the
    // same thing to compare.
    let corpus = [
        "RETURN 1 + 1",
        "MATCH (n:N) RETURN count(n)",
        "MATCH (n:N) WHERE n.even RETURN sum(n.i)",
        "MATCH (n:N) RETURN n.name ORDER BY n.i DESC LIMIT 1",
        "MATCH (:N)-[r:NEXT]->(:N) RETURN count(r), min(r.w), max(r.w)",
        "MATCH (a:N {i: 1})-[:NEXT*3]->(b) RETURN b.i",
        "MATCH (n:N) WITH n ORDER BY n.i SKIP 5 LIMIT 3 RETURN collect(n.i)",
        "UNWIND [3, 1, 2] AS x RETURN x ORDER BY x",
        "RETURN toUpper('abc'), size([1, 2, 3]), coalesce(null, 7)",
        "MATCH (n:N) WHERE n.name STARTS WITH 'n2' RETURN count(n)",
        "MATCH (n:Missing) RETURN count(n)",
        // And statements that are refused: the same refusal either way.
        "MATCH (n RETURN n",
        "RETURN 1 / 0",
        "RETURN $nope",
        "CALL no.such.procedure()",
        "MATCH (n:N) RETURN n.i + 'x' + [1]",
    ];
    for text in corpus {
        let in_process = session.run(text, ()).map(|rows| rows.into_result_set());
        let mut driver = connect(server.local_addr()).expect("a driver connects");
        let over_wire = driver.query(text);
        match (in_process, over_wire) {
            (Ok(set), Ok(wire_rows)) => {
                // The driver hands back each record's fields; compare the
                // values one by one as text, which both sides render alike.
                let mine: Vec<String> = set
                    .iter()
                    .map(|r| {
                        let cells: Vec<String> = r.values().map(|v| v.to_string()).collect();
                        cells.join("|")
                    })
                    .collect();
                assert_eq!(
                    mine.len(),
                    wire_rows.len(),
                    "row count differs for `{text}`"
                );
                for (row, wire) in mine.iter().zip(&wire_rows) {
                    let wire_cells: Vec<String> = match wire {
                        Wire::List(cells) => cells
                            .iter()
                            .map(|c| engram::Value::from_engine(c.clone()).to_string())
                            .collect(),
                        other => vec![engram::Value::from_engine(other.clone()).to_string()],
                    };
                    assert_eq!(row, &wire_cells.join("|"), "a row differs for `{text}`");
                }
            }
            (Err(e), Err(wire)) => {
                let status = e.status().expect("the engine decided this failure");
                assert!(
                    wire.to_string().contains(status),
                    "`{text}` failed in-process as {status} and over the wire as: {wire}"
                );
            }
            (mine, theirs) => panic!(
                "`{text}` answered differently: in-process {:?}, over the wire {:?}",
                mine.map(|s| s.len()),
                theirs.map(|r| r.len())
            ),
        }
    }
    db.close()?;
    Ok(())
}

#[test]
fn stopping_a_listener_frees_its_port_and_leaves_the_database_answering() -> Result<(), Error> {
    let db = db();
    let server = db.serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated())?;
    let addr = server.local_addr();
    let mut driver = connect(addr).expect("a driver connects");
    driver.run("CREATE (:Before)").expect("the driver writes");

    assert!(server.shutdown(Duration::from_secs(5)));
    assert!(!server.accepting());
    assert!(
        nothing_listens_at(addr, Duration::from_millis(500)),
        "nothing listens there any more"
    );
    assert!(TcpListener::bind(addr).is_ok(), "the port is free");
    assert!(
        driver.query("RETURN 1").is_err(),
        "its client was disconnected"
    );

    // The database never noticed.
    let mut s = db.session()?;
    let n = s.run("MATCH (b:Before) RETURN count(b)", ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(1));

    // And it can be served again — on a new listener.
    let again = db.serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated())?;
    let mut driver = connect(again.local_addr()).expect("a driver connects again");
    assert_eq!(
        first_int(
            &driver
                .query("MATCH (b:Before) RETURN count(b)")
                .expect("reads")
        ),
        Some(1)
    );
    db.close()?;
    Ok(())
}

#[test]
fn one_connection_is_closed_by_its_id_and_the_others_are_left() -> Result<(), Error> {
    let db = db();
    let server = db.serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated())?;
    let mut first = connect(server.local_addr()).expect("a driver connects");
    first.run("RETURN 1").expect("the first answers");
    let before: Vec<u64> = server.connections().iter().map(|(id, _)| *id).collect();
    assert_eq!(before.len(), 1);
    let mut second = connect(server.local_addr()).expect("a second driver connects");
    second.run("RETURN 1").expect("the second answers");
    let ids: Vec<u64> = server.connections().iter().map(|(id, _)| *id).collect();
    assert_eq!(ids.len(), 2);
    let second_id = *ids.iter().find(|id| !before.contains(id)).expect("the new connection");

    assert!(server.close_connection(second_id));
    assert!(second.query("RETURN 1").is_err(), "the closed connection answered");
    assert_eq!(first_int(&first.query("RETURN 7").expect("the other goes on")), Some(7));
    assert!(server.accepting(), "and the listener goes on accepting");

    // An id this listener does not have is not closed: not a stale one, and
    // not another listener's.
    assert!(!server.close_connection(u64::MAX));
    let other = db.serve("127.0.0.1:0", &ServeOptions::new().allow_unauthenticated())?;
    assert!(!other.close_connection(before[0]), "another listener closed this one's connection");
    assert_eq!(first_int(&first.query("RETURN 8").expect("still open")), Some(8));
    db.close()?;
    Ok(())
}

/// Two listeners may share a port on two addresses. Each owns the
/// connections it accepted: its listing shows only those, it closes no other
/// listener's by id, and its stop disconnects only its own clients.
#[test]
fn two_listeners_on_one_port_each_own_only_their_connections() -> Result<(), Error> {
    let db = db();
    let open = ServeOptions::new().allow_unauthenticated();
    let a = db.serve("127.0.0.1:0", &open)?;
    let port = a.local_addr().port();
    // A second loopback address on the same port: 127.0.0.2 where the
    // system routes all of 127/8 to loopback, else the IPv6 loopback.
    let b = db
        .serve(format!("127.0.0.2:{port}"), &open)
        .or_else(|_| db.serve(format!("[::1]:{port}"), &open))
        .expect("neither 127.0.0.2 nor ::1 could be bound beside 127.0.0.1 on one port");
    assert_eq!(b.local_addr().port(), port);

    let mut on_a = connect(a.local_addr()).expect("a driver connects to the first");
    on_a.run("RETURN 1").expect("the first answers");
    let mut on_b = connect(b.local_addr()).expect("a driver connects to the second");
    on_b.run("RETURN 1").expect("the second answers");
    let (mine, theirs) = (a.connections(), b.connections());
    assert_eq!(mine.len(), 1, "the first listener lists another's connection: {mine:?}");
    assert_eq!(theirs.len(), 1, "the second listener lists another's connection: {theirs:?}");
    assert!(!a.close_connection(theirs[0].0), "a listener closed a connection the other accepted");

    assert!(b.shutdown(Duration::from_secs(5)));
    assert!(on_b.query("RETURN 1").is_err(), "the stopped listener's client was left connected");
    assert_eq!(
        first_int(&on_a.query("RETURN 2").expect("the other listener's client was disconnected")),
        Some(2)
    );
    assert!(a.accepting());
    db.close()?;
    Ok(())
}

/// The lines the database logs, kept for the test to read. The sink is the
/// process's, so the lines of every test in this file running beside this
/// one reach it too: what is read from it is picked out by address.
struct Kept(Mutex<Vec<String>>);

/// The one sink this file's tests install. The process has one, so a test
/// that installed a sink of its own would lose its lines to the next test
/// that did, running beside it.
fn kept() -> Arc<Kept> {
    static KEPT: std::sync::OnceLock<Arc<Kept>> = std::sync::OnceLock::new();
    Arc::clone(KEPT.get_or_init(|| Arc::new(Kept(Mutex::default()))))
}

impl LogSink for Kept {
    fn log(&self, _: LogLevel, line: &str) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(line.to_string());
    }
}

/// A database is opened as one that is served nowhere, so its open report
/// names what it weakens as seen from loopback. Served later, what serving
/// THERE weakens is said before the listener accepts anything (remediation
/// plan M33) — logged as every weakened default is, and recorded where the
/// database keeps an audit trail: with authentication off, the address that
/// reaches it, and on Unix, plaintext served to other machines.
#[test]
fn serving_a_database_says_what_serving_there_weakens() -> Result<(), Error> {
    // Plaintext on purpose, and so without the test authority's [tls]: what
    // is tested is that serving plaintext off loopback is said
    // (xtask/plaintext-tests.txt).
    let kept = kept();
    let db = Database::open(
        Options::in_memory()
            .workers(2)
            .security(Security::Toml(
                "[auth]\nmode = \"off\"\nallow_off_loopback = true\n\n\
                 [transport]\nallow_plaintext = true\n\n[audit]\nallow_unaudited = true\n"
                    .into(),
            ))
            .log_sink(Arc::clone(&kept) as Arc<dyn LogSink>),
    )?;
    assert!(
        db.open_report()
            .weakened
            .iter()
            .any(|w| w.starts_with("auth.mode = off") && w.contains("127.0.0.1:0")),
        "the open did not report the loopback it assumed: {:?}",
        db.open_report()
    );
    // It authenticates nobody, so the program says it is to be served.
    let open = ServeOptions::new().allow_unauthenticated();
    let mut servers = vec![db.serve("127.0.0.1:0", &open)?];
    if cfg!(unix) {
        servers.push(db.serve("0.0.0.0:0", &open.allow_off_loopback())?);
    }
    for server in &servers {
        let at = server.local_addr().to_string();
        let said: Vec<String> = kept
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|l| l.split_once("WEAKENED DEFAULT: ").map(|(_, w)| w.to_string()))
            .filter(|w| w.contains(&at))
            .collect();
        assert!(
            said.iter().any(|w| w.starts_with("auth.mode = off")),
            "serving on {at} with authentication off was not said: {said:#?}"
        );
        if server.local_addr().ip().is_unspecified() {
            assert!(
                said.iter()
                    .any(|w| w.starts_with(&format!("transport.allow_plaintext: serving plaintext on {at}"))),
                "serving plaintext on {at} was not said: {said:#?}"
            );
        }
        assert_eq!(
            server.weakened(),
            said.as_slice(),
            "the listener names other lines than it logged"
        );
    }
    db.close()?;
    Ok(())
}

/// With [`Security::Off`] there is no configuration whose defaults could be
/// weakened, so the open report names only what the open itself found or
/// set — no row budget and a raised graph-algorithm ceiling have tests of
/// their own — and here a metrics listener off loopback, which serves
/// plaintext HTTP to anyone who reaches it and asks nobody who they are. On
/// loopback it is not one. Off
/// loopback is driven on Unix only: on Windows a bind to every interface
/// asks a developer's firewall for an inbound rule.
#[test]
fn a_database_without_security_reports_only_a_metrics_listener_off_loopback() -> Result<(), Error> {
    let db = Database::open(Options::in_memory().set("metrics_addr", "127.0.0.1:0")?)?;
    assert!(
        db.open_report().weakened.is_empty(),
        "a database without security, its metrics on loopback, reported a weakened default: {:?}",
        db.open_report()
    );
    db.close()?;
    if cfg!(unix) {
        let db = Database::open(Options::in_memory().set("metrics_addr", "0.0.0.0:0")?)?;
        let weakened = &db.open_report().weakened;
        assert!(
            weakened.len() == 1 && weakened[0].starts_with("metrics_addr 0.0.0.0:0"),
            "a metrics listener off loopback is not the one weakened default reported: {weakened:#?}"
        );
        db.close()?;
    }
    Ok(())
}

/// A database opened with [`Security::Off`] authenticates nobody and serves
/// plaintext, so a listener it is served on off loopback serves every
/// statement, in the clear, to anyone who reaches it. The program said it
/// may (`ServeOptions::allow_off_loopback`), as a configuration may allow
/// plaintext, and it is said all the same: logged as a weakened
/// default and named by the listener, as a metrics listener off loopback
/// is named by the open. On loopback it is not one. Off loopback is driven
/// on Unix only: on Windows a bind to every interface asks a developer's
/// firewall for an inbound rule.
#[test]
fn a_database_without_security_served_off_loopback_says_so() -> Result<(), Error> {
    // Plaintext on purpose: a database without security has no [tls], and
    // what is tested is that serving it off loopback is said
    // (xtask/plaintext-tests.txt).
    let kept = kept();
    let db = Database::open(
        Options::in_memory()
            .workers(2)
            .log_sink(Arc::clone(&kept) as Arc<dyn LogSink>),
    )?;
    let open = ServeOptions::new().allow_unauthenticated();
    let local = db.serve("127.0.0.1:0", &open)?;
    assert!(
        local.weakened().is_empty(),
        "a database without security served on loopback named a weakened default: {:?}",
        local.weakened()
    );
    if cfg!(unix) {
        let any = db.serve("0.0.0.0:0", &open.allow_off_loopback())?;
        let at = any.local_addr().to_string();
        let said: Vec<String> = kept
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|l| l.split_once("WEAKENED DEFAULT: ").map(|(_, w)| w.to_string()))
            .filter(|w| w.contains(&at))
            .collect();
        assert!(
            said.len() == 1 && said[0].contains("no security configuration") && said[0].contains("plaintext"),
            "serving a database without security on {at} was not said as one weakened default: {said:#?}"
        );
        assert_eq!(any.weakened(), said.as_slice(), "the listener names other lines than it logged");
    }
    db.close()?;
    Ok(())
}

/// A database without security whose options set no row budget runs one
/// statement unbounded, and its open report says so, as the server's boot
/// says an unlimited row budget is a weakened default: the report is the
/// boot's one list, and without a security configuration the list carries
/// what the open set that weakens a default — no row budget among it.
#[test]
fn a_database_without_security_or_a_row_budget_reports_the_missing_bound() -> Result<(), Error> {
    let db = Database::open(Options::in_memory().row_budget(None))?;
    let weakened = db.open_report().weakened.clone();
    db.close()?;
    assert!(
        weakened.iter().any(|w| w.starts_with("row budget: none")),
        "a database with no row budget does not report it: {weakened:#?}"
    );
    let db = Database::open(Options::in_memory())?;
    let weakened = db.open_report().weakened.clone();
    db.close()?;
    assert!(
        !weakened.iter().any(|w| w.starts_with("row budget")),
        "a database with the derived row budget reports a missing one: {weakened:#?}"
    );
    Ok(())
}
