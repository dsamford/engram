//! A temporal a host program passes as a parameter is held to the bounds
//! the wire holds one to (ledger L-2271).
//!
//! An in-process session has no socket, but its parameters take the same
//! road as a driver's: `Session::run` encodes them into the engine's own
//! request and the engine decodes it with the decoder a connection's bytes
//! go through. So a date past the years a date has, an offset past 18:00
//! or a zone id that names no zone is refused here as it is on the wire,
//! with the same code, and a zoned instant reads at its zone's wall clock.

use engram::{Database, Error, ErrorCode, Options, Param};

fn db() -> Database {
    Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens")
}

#[test]
fn a_parameter_out_of_a_temporals_bounds_is_refused_and_the_session_goes_on() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let zoned = |zone: &str| Param::DateTime {
        epoch_seconds: 0,
        nanos: 0,
        offset_seconds: 0,
        zone: Some(zone.to_string()),
    };
    for (what, p, field) in [
        ("a date past its years", Param::Date { days: i64::MAX }, "days"),
        ("a time of two days", Param::LocalTime { nanos: 172_800_000_000_000 }, "nanoseconds"),
        ("a time at an offset of 100 hours", Param::Time { nanos: 0, offset_seconds: 360_000 }, "tz_offset_seconds"),
        (
            "a billion nanoseconds of a second",
            Param::DateTime { epoch_seconds: 0, nanos: 1_000_000_000, offset_seconds: 0, zone: None },
            "nanoseconds",
        ),
        ("an instant past its years", Param::LocalDateTime { epoch_seconds: i64::MAX, nanos: 0 }, "seconds"),
        ("a zone that is none", zoned("Nowhere/City"), "tz_id"),
        ("a duration of too many days", Param::Duration { months: 0, days: 106_751_991_167_301, seconds: 0, nanos: 0 }, "days"),
    ] {
        let e = s.run("RETURN $p", [("p", p)]).expect_err(what);
        assert_eq!(e.code(), ErrorCode::Argument, "{what}: {e}");
        assert_eq!(e.status(), Some("Neo.ClientError.Statement.ArgumentError"), "{what}");
        assert!(e.to_string().contains(&format!("`{field}`")), "{what}: {e}");
        // The session is not left failed: the next statement is answered.
        let n = s.run("RETURN 1 + 1", ())?.single();
        assert_eq!(n.and_then(|v| v.as_int()), Some(2), "after {what}");
    }
    db.close()?;
    Ok(())
}

#[test]
fn a_zoned_parameter_reads_at_its_zones_wall_clock_and_a_duration_is_carried() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    // 2026-01-01T09:00:00Z in Paris, the id written in lower case, and the
    // offset the host gave ignored: the zone is the truth.
    let paris = Param::DateTime {
        epoch_seconds: 1_767_258_000,
        nanos: 0,
        offset_seconds: 0,
        zone: Some("europe/paris".to_string()),
    };
    let set = s.run("RETURN toString($p) AS t, $p.hour AS h, $p.timezone AS z", [("p", paris)])?.into_result_set();
    let row = set.iter().next().expect("one row");
    assert_eq!(row.get(0).and_then(|v| v.as_str()), Some("2026-01-01T10:00:00+01:00[Europe/Paris]"));
    assert_eq!(row.get(1).and_then(|v| v.as_int()), Some(10));
    assert_eq!(row.get(2).and_then(|v| v.as_str()), Some("Europe/Paris"));
    // A duration's nanoseconds below zero are carried into its seconds.
    let short = Param::Duration { months: 0, days: 0, seconds: 3, nanos: -1 };
    let t = s.run("RETURN toString($p)", [("p", short)])?.single();
    assert_eq!(t.as_ref().and_then(|v| v.as_str()), Some("PT2.999999999S"));
    db.close()?;
    Ok(())
}
