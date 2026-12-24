//! The statement-wide type check's report mode (ledger L-2366) counts every execution Neo4j's compiler would refuse,
//! checks a statement text with parameters of the same types once on a connection, keeps each connection's verdicts
//! its own, and refuses nothing: it returns nothing a session could act on.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use engram_bolt::type_check::{TypeCheck, VERDICTS_CHECKED, VERDICTS_PER_CONNECTION, Verdicts, WOULD_REFUSE};
use engram_cypher::{Value, parse_any};

/// The counters are the process's: the tests take turns.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn report(check: &TypeCheck, verdicts: &mut Verdicts, text: &str, params: &BTreeMap<String, Value>) {
    report_as(check, verdicts, None, true, text, params);
}

fn report_as(
    check: &TypeCheck,
    verdicts: &mut Verdicts,
    whose: Option<(&str, &str)>,
    keep: bool,
    text: &str,
    params: &BTreeMap<String, Value>,
) {
    let stmt = parse_any(text).unwrap_or_else(|e| panic!("parse `{text}`: {e}"));
    check.report(verdicts, whose, keep, text, &stmt, params, || 0xd16e57, Some(0));
}

fn counts() -> (u64, u64) {
    (WOULD_REFUSE.load(Ordering::Relaxed), VERDICTS_CHECKED.load(Ordering::Relaxed))
}

const NEO4J_REFUSES: &str = "WITH 1.7 AS x RETURN [1, 2, 3][x ..] AS r";

#[test]
fn each_execution_neo4j_would_refuse_is_counted_and_each_verdict_checked_once() {
    let _serial = serial();
    let check = TypeCheck::new();
    let mut verdicts = Verdicts::new();
    let none = BTreeMap::new();
    let (refused, checked) = counts();

    // Neo4j refuses a Float the statement fixes as a slice bound; engram answers it. Run three times: counted three
    // times, checked once.
    for _ in 0..3 {
        report(&check, &mut verdicts, NEO4J_REFUSES, &none);
    }
    assert_eq!(counts().0 - refused, 3, "every execution is counted");
    assert_eq!(counts().1 - checked, 1, "the verdict is kept");

    // One Neo4j compiles is not counted.
    report(&check, &mut verdicts, "WITH 1 AS x RETURN [1, 2, 3][x ..] AS r", &none);
    assert_eq!(counts().0 - refused, 3);

    // A parameter's type is part of the verdict: an Integer bound to $p fits a slice bound, a String does not, and a
    // Float is never refused for its type.
    let text = "RETURN [1, 2, 3][$p ..] AS r";
    let bound = |v: Value| BTreeMap::from([("p".to_string(), v)]);
    report(&check, &mut verdicts, text, &bound(Value::Int(1)));
    assert_eq!(counts().0 - refused, 3, "an Integer fits");
    report(&check, &mut verdicts, text, &bound(Value::Float(1.5)));
    assert_eq!(counts().0 - refused, 3, "a Float is never refused for its type");
    report(&check, &mut verdicts, text, &bound(Value::Str("a".into())));
    assert_eq!(counts().0 - refused, 4, "a String does not fit");
    assert_eq!(counts().1 - checked, 5, "one verdict for each text and its types");
    // Another value of a type seen is a lookup.
    report(&check, &mut verdicts, text, &bound(Value::Str("b".into())));
    assert_eq!(counts(), (refused + 5, checked + 5), "a String again: counted, not checked again");
}

/// A CONNECTION IS NEVER ANSWERED FROM ANOTHER'S VERDICTS: what one checked, another checks again, so the cost of a
/// RUN tells a client nothing of what another ran. A LOGON as another principal lets a connection's verdicts go, and a
/// connection keeps none where it is told not to (a namespace whose keys are destroyed).
#[test]
fn verdicts_are_the_connections_own_and_its_principals() {
    let _serial = serial();
    let check = TypeCheck::new();
    let none = BTreeMap::new();
    let (mut ours, mut theirs) = (Verdicts::new(), Verdicts::new());
    let (_, checked) = counts();
    report(&check, &mut ours, NEO4J_REFUSES, &none);
    report(&check, &mut theirs, NEO4J_REFUSES, &none);
    assert_eq!(counts().1 - checked, 2, "each connection checked it");

    let (_, checked) = counts();
    report_as(&check, &mut ours, Some(("local", "ann")), true, NEO4J_REFUSES, &none);
    assert_eq!(counts().1 - checked, 1, "a principal's first statement on the connection is checked afresh");
    report_as(&check, &mut ours, Some(("local", "ann")), true, NEO4J_REFUSES, &none);
    assert_eq!(counts().1 - checked, 1, "and is kept for that principal");
    report_as(&check, &mut ours, Some(("local", "bob")), true, NEO4J_REFUSES, &none);
    assert_eq!(counts().1 - checked, 2, "another principal on the same connection is not answered from ann's");
    assert_eq!(ours.len(), 1, "ann's verdicts were let go of");

    let mut shredded = Verdicts::new();
    for _ in 0..2 {
        report_as(&check, &mut shredded, None, false, NEO4J_REFUSES, &none);
    }
    assert!(shredded.is_empty(), "nothing is kept where the connection is told to keep nothing");
    assert_eq!(counts().1 - checked, 4, "so each run is checked");
}

/// A connection keeps at most VERDICTS_PER_CONNECTION, whatever it sends.
#[test]
fn a_connections_verdicts_are_bounded() {
    let _serial = serial();
    let check = TypeCheck::new();
    let mut verdicts = Verdicts::new();
    let none = BTreeMap::new();
    for i in 0..VERDICTS_PER_CONNECTION + 10 {
        report(&check, &mut verdicts, &format!("RETURN {i} AS r"), &none);
        assert!(verdicts.len() <= VERDICTS_PER_CONNECTION);
    }
    // A long parameter name costs the key no more room: the key is a digest.
    let long = BTreeMap::from([("p".repeat(1 << 20), Value::Int(1))]);
    report(&check, &mut verdicts, "RETURN 1 AS r", &long);
    assert!(verdicts.len() <= VERDICTS_PER_CONNECTION);
}
