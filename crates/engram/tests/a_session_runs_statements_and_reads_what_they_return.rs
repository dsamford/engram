//! A session opened in-process runs statements, takes parameters, and hands
//! back every kind of value a statement returns — as the engine produced
//! it, not as a wire's idea of it.
//!
//! # What this guards
//!
//! An in-process session speaks the engine's own protocol to the engine's
//! own state machine, and takes a statement's rows out typed instead of
//! having them encoded. Two things can go wrong with that and both are
//! silent: a request built slightly wrong is refused with a protocol error
//! nobody would think to blame on the library, and a result taken typed can
//! differ from what a driver is sent — a path that arrives as a list, a
//! zoned time that loses its offset. So the values are read back here kind
//! by kind.

use engram::{Database, Error, ErrorCode, MAX_PARAM_DEPTH, Options, Param, Params, ValueKind, ValueRef};

fn db() -> Database {
    Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens")
}

#[test]
fn a_statement_is_run_and_its_rows_are_read() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    s.run(
        "CREATE (:Person {name: $name, born: $born})",
        [("name", Param::from("Ada")), ("born", Param::from(1815))],
    )?;
    s.run("CREATE (:Person {name: 'Grace', born: 1906})", ())?;

    let rows = s.run(
        "MATCH (p:Person) RETURN p.name AS name, p.born AS born ORDER BY born",
        (),
    )?;
    assert_eq!(rows.columns(), ["name".to_string(), "born".to_string()]);
    assert_eq!(rows.len(), 2);
    let got: Vec<(String, i64)> = rows
        .map(|r| {
            let r = r.expect("a row");
            (
                r.by_name("name")
                    .and_then(|v| v.as_str())
                    .expect("a name")
                    .to_string(),
                r.int(1).expect("a year"),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![("Ada".to_string(), 1815), ("Grace".to_string(), 1906)]
    );

    let n = s.run("MATCH (p:Person) RETURN count(p)", ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(2));
    db.close()?;
    Ok(())
}

#[test]
fn every_kind_of_value_a_statement_returns_arrives_as_itself() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    s.run(
        "CREATE (a:Tamarind:Person {name: 'Ada'})-[:WROTE {year: 1843}]->(n:Note {title: 'G'})",
        (),
    )?;
    let set = s
        .run(
            "MATCH p = (a:Tamarind)-[w:WROTE]->(n:Note) \
             RETURN null AS nothing, true AS yes, 7 AS seven, 1.5 AS half, 'text' AS text, \
                    [1, 'two', null] AS list, {k: 1, nested: {deep: true}} AS map, \
                    a AS node, w AS rel, p AS path, \
                    date('2024-02-29') AS day, duration('P1M2DT3S') AS span, \
                    datetime('2024-02-29T12:30:00+02:00') AS instant",
            (),
        )?
        .into_result_set();
    let row = set.iter().next().expect("one row");
    let kind = |name: &str| row.by_name(name).expect(name).kind();
    assert_eq!(kind("nothing"), ValueKind::Null);
    assert_eq!(kind("yes"), ValueKind::Bool);
    assert_eq!(kind("seven"), ValueKind::Int);
    assert_eq!(kind("half"), ValueKind::Float);
    assert_eq!(kind("text"), ValueKind::Str);
    assert_eq!(kind("list"), ValueKind::List);
    assert_eq!(kind("map"), ValueKind::Map);
    assert_eq!(kind("node"), ValueKind::Node);
    assert_eq!(kind("rel"), ValueKind::Relationship);
    // A PATH, not the list a Bolt record would carry it as.
    assert_eq!(kind("path"), ValueKind::Path);
    assert_eq!(kind("day"), ValueKind::Date);
    assert_eq!(kind("span"), ValueKind::Duration);
    assert_eq!(kind("instant"), ValueKind::DateTime);

    let node = row
        .by_name("node")
        .and_then(|v| v.as_node())
        .expect("a node");
    assert!(node.has_label("Tamarind") && node.has_label("Person"));
    assert_eq!(node.get("name").and_then(|v| v.as_str()), Some("Ada"));
    let rel = row
        .by_name("rel")
        .and_then(|v| v.as_relationship())
        .expect("a relationship");
    assert_eq!(rel.rel_type(), "WROTE");
    assert_eq!(rel.start(), node.id());
    assert_eq!(rel.get("year").and_then(|v| v.as_int()), Some(1843));
    let path = row
        .by_name("path")
        .and_then(|v| v.as_path())
        .expect("a path");
    assert_eq!(path.len(), 1, "one hop");
    assert_eq!(path.nodes().count(), 2);
    assert_eq!(path.relationships().next().map(|r| r.id()), Some(rel.id()));

    let map = row.by_name("map").and_then(|v| v.as_map()).expect("a map");
    assert_eq!(
        map.get("nested")
            .and_then(|v| v.as_map())
            .and_then(|m| m.get("deep"))
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    // The offset a zoned time was given at survives: it is the engine's
    // value, not a wire encoding of it.
    match row.by_name("instant") {
        Some(ValueRef::DateTime { offset_seconds, .. }) => assert_eq!(offset_seconds, 7200),
        other => panic!("expected a datetime, got {other:?}"),
    }
    match row.by_name("span") {
        Some(ValueRef::Duration {
            months,
            days,
            seconds,
            ..
        }) => {
            assert_eq!((months, days, seconds), (1, 2, 3));
        }
        other => panic!("expected a duration, got {other:?}"),
    }
    db.close()?;
    Ok(())
}

#[test]
fn parameters_of_every_kind_reach_the_statement() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let params = Params::new()
        .with("flag", true)
        .with("n", 42)
        .with("x", 2.5)
        .with("text", "héllo \0 wörld")
        .with("none", Option::<i64>::None)
        .with("list", vec![1, 2, 3])
        .with("day", Param::Date { days: 19_782 })
        .with(
            "map",
            Param::Map([("k".to_string(), Param::from("v"))].into_iter().collect()),
        );
    let set = s
        .run(
            "RETURN $flag AS flag, $n + 1 AS n, $x * 2 AS x, $text AS text, $none IS NULL AS none, \
             size($list) AS len, $map.k AS k, $day AS day",
            params,
        )?
        .into_result_set();
    let row = set.iter().next().expect("one row");
    assert_eq!(row.get(0).and_then(|v| v.as_bool()), Some(true));
    assert_eq!(row.get(1).and_then(|v| v.as_int()), Some(43));
    assert_eq!(row.get(2).and_then(|v| v.as_float()), Some(5.0));
    // A string with a NUL in it is a string: nothing here is C.
    assert_eq!(row.get(3).and_then(|v| v.as_str()), Some("héllo \0 wörld"));
    assert_eq!(row.get(4).and_then(|v| v.as_bool()), Some(true));
    assert_eq!(row.get(5).and_then(|v| v.as_int()), Some(3));
    assert_eq!(row.get(6).and_then(|v| v.as_str()), Some("v"));
    assert_eq!(row.get(7).map(|v| v.kind()), Some(ValueKind::Date));
    db.close()?;
    Ok(())
}

#[test]
fn a_statement_that_fails_says_why_with_a_code_and_the_session_goes_on() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;

    let e = s
        .run("MATCH (n RETURN n", ())
        .expect_err("it does not parse");
    assert_eq!(e.code(), ErrorCode::Syntax);
    assert_eq!(e.status(), Some("Neo.ClientError.Statement.SyntaxError"));

    let e = s
        .run("RETURN $missing", ())
        .expect_err("an unknown parameter");
    assert_eq!(e.code(), ErrorCode::Argument);
    assert_eq!(e.status(), Some("Neo.ClientError.Statement.ParameterMissing"));
    // Refused by what the statement names, wherever it stands: no run
    // evaluates this one (ledger L-2288).
    let e = s
        .run("RETURN CASE WHEN false THEN $missing ELSE 1 END", ())
        .expect_err("a parameter no run evaluates");
    assert_eq!(e.code(), ErrorCode::Argument);
    assert_eq!(e.status(), Some("Neo.ClientError.Statement.ParameterMissing"));

    let e = s.run("RETURN 1 / 0", ()).expect_err("a division by zero");
    assert_eq!(e.code(), ErrorCode::Argument);

    // The session is not left failed: the next statement is answered.
    let n = s.run("RETURN 1 + 1", ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(2));
    db.close()?;
    Ok(())
}

#[test]
fn a_write_in_a_statement_held_to_reading_is_refused_and_writes_nothing() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let e = s
        .run_with("CREATE (:Nope)", (), &engram::RunOptions::read_only())
        .expect_err("a write in read mode");
    assert_eq!(e.code(), ErrorCode::AccessMode);
    let n = s.run("MATCH (n:Nope) RETURN count(n)", ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(0));
    db.close()?;
    Ok(())
}

#[test]
fn two_sessions_are_two_conversations_over_one_graph() -> Result<(), Error> {
    let db = db();
    let mut a = db.session()?;
    let mut b = db.session()?;
    assert_ne!(a.id(), b.id());
    a.run("CREATE (:Shared {v: 1})", ())?;
    let seen = b.run("MATCH (s:Shared) RETURN s.v", ())?.single();
    assert_eq!(seen.and_then(|v| v.as_int()), Some(1), "one graph");
    assert_eq!(db.admin().sessions(), 2);
    drop(a);
    drop(b);
    db.close()?;
    Ok(())
}

#[test]
fn a_session_on_another_graph_sees_none_of_the_first() -> Result<(), Error> {
    let db = db();
    let mut one = db.session()?;
    one.run("CREATE (:Private {v: 1})", ())?;
    // With security off, a graph a session names exists: created empty.
    let mut two = db.session_on(1, 2)?;
    let n = two.run("MATCH (p:Private) RETURN count(p)", ())?.single();
    assert_eq!(
        n.and_then(|v| v.as_int()),
        Some(0),
        "another namespace, another graph"
    );
    two.run("CREATE (:Private {v: 2})", ())?;
    let n = one.run("MATCH (p:Private) RETURN count(p)", ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(1));
    db.close()?;
    Ok(())
}

/// `inside`, wrapped in `lists` lists.
fn nested(lists: usize, inside: Param) -> Param {
    let mut p = inside;
    for _ in 0..lists {
        p = Param::List(vec![p]);
    }
    p
}

#[test]
fn a_parameter_at_the_depth_bound_is_run_and_one_past_it_is_refused_with_the_session_intact() -> Result<(), Error> {
    // The bound the library checks has to be the bound the engine takes. A
    // library that passed a level the engine refuses would send a malformed
    // request, and the engine ends the session of a caller that sends one:
    // the caller would see its session closed, and any transaction with it,
    // for a parameter the library had said was fine.
    let db = db();
    let mut s = db.session()?;
    for (what, at_the_bound) in [
        ("a scalar in lists", nested(MAX_PARAM_DEPTH, Param::Int(7))),
        ("a date in lists", nested(MAX_PARAM_DEPTH - 1, Param::Date { days: 3 })),
        ("a vector in lists", nested(MAX_PARAM_DEPTH - 1, Param::Vector(vec![1.0, 2.0]))),
    ] {
        let set = s
            .run("RETURN $p AS p", Params::new().with("p", at_the_bound))
            .unwrap_or_else(|e| panic!("{what}, exactly at the bound, was refused: {e}"))
            .into_result_set();
        let mut v = set.single().expect("one value");
        let mut lists = 0;
        while let Some(l) = v.as_list() {
            v = l.get(0).expect("one item a level");
            lists += 1;
        }
        assert!(lists >= MAX_PARAM_DEPTH - 1, "{what}: {lists} level(s) came back");
    }
    for (what, past) in [
        ("a scalar in lists", nested(MAX_PARAM_DEPTH + 1, Param::Int(7))),
        ("a date in lists", nested(MAX_PARAM_DEPTH, Param::Date { days: 3 })),
    ] {
        let e = s
            .run("RETURN $p AS p", Params::new().with("p", past))
            .expect_err("past the bound");
        assert_eq!(e.code(), ErrorCode::InvalidArgument, "{what}: {e}");
        // Refused by the library, so nothing was sent and the session lives.
        let one = s.run("RETURN 1", ())?.single();
        assert_eq!(one.and_then(|v| v.as_int()), Some(1), "{what}: the session ended");
    }
    db.close()?;
    Ok(())
}

#[test]
fn a_statement_too_large_for_one_message_is_refused_and_its_transaction_goes_on() -> Result<(), Error> {
    // The engine takes messages up to `max_message_bytes`, and answers a
    // larger one by dropping the connection — for a socket, the only thing
    // to do with a peer that is flooding it. In-process that would end the
    // session and roll back its transaction over one big parameter, and say
    // only that the session was closed. So the library measures first.
    let db = Database::open(
        Options::in_memory()
            .workers(2)
            .set("max_message_bytes", "100000")?,
    )?;
    let mut s = db.session()?;
    let mut tx = s.begin()?;
    tx.run("CREATE (:Kept {n: 1})", ())?;
    let e = tx
        .run("RETURN size($big)", [("big", Param::from("x".repeat(200_000)))])
        .expect_err("a 200,000-byte parameter against a 100,000-byte bound");
    assert_eq!(e.code(), ErrorCode::InvalidArgument, "{e}");
    assert!(e.message().contains("max_message_bytes"), "{}", e.message());
    // The transaction is still open and still holds what it did.
    tx.run("CREATE (:Kept {n: 2})", ())?;
    tx.commit()?;
    let n = s.run("MATCH (k:Kept) RETURN count(k)", ())?.single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(2));
    // Under the bound, a large parameter is simply run.
    let n = s
        .run("RETURN size($big)", [("big", Param::from("x".repeat(60_000)))])?
        .single();
    assert_eq!(n.and_then(|v| v.as_int()), Some(60_000));
    db.close()?;
    Ok(())
}
