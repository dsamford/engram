//! A row a CALL binds, weighed by the room its list really has: room for its names and no more,
//! told to the meter at what it holds, and with the values and the order of names of any row.
//!
//! Each test calls [`call`] itself, the one place an algorithm's rows are bound in.

use std::sync::Arc;

use engram_cypher::parse_expression;
use engram_key::{Namespace, Realm};

use super::*;
use crate::procbind::resolve_bindings;
use crate::stmt_memory::{alone, test_meter, with_meter};

/// What one name and its value take in a row's list.
const PLACE: usize = std::mem::size_of::<(String, Value)>();

/// `n` stones, the first leaning on the second and the third, the second on the third.
fn stones(n: usize) -> (Graph, Vec<u64>) {
    let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    let ids: Vec<u64> =
        (0..n).map(|_| g.create_node(&["Stone".to_string()], &BTreeMap::new()).expect("a node")).collect();
    for (from, to) in [(0, 1), (0, 2), (1, 2)] {
        g.create_rel(ids[from], "LEANS", ids[to], &BTreeMap::new()).expect("a relationship");
    }
    (g, ids)
}

/// Each stone's degree, `yields` naming the fields to bind and what each is called; every field
/// under its own name for none.
fn degrees(g: &Graph, yields: &[(&str, &str)], where_: Option<&str>, inputs: &[Row]) -> Vec<Row> {
    let sig = engram_proc::lookup("engram.algo.degree.stream").expect("in the catalogue");
    let yields: Vec<(String, Option<String>)> =
        yields.iter().map(|(field, alias)| ((*field).to_string(), Some((*alias).to_string()))).collect();
    let bindings = resolve_bindings(sig, &yields).expect("its fields");
    let config = parse_expression("{nodeLabels: ['Stone'], relationshipTypes: ['LEANS']}").expect("parses");
    let where_ = where_.map(|w| parse_expression(w).expect("parses"));
    call(g, sig, &[config], &bindings, where_.as_ref(), inputs, &BTreeMap::new()).expect("answered")
}

/// An input row of two names, one before and one after those bound beside them.
fn input(step: i64) -> Row {
    [("step".to_string(), Value::Int(step)), ("also".to_string(), Value::Str("same".into()))].into_iter().collect()
}

/// The bytes of a row's list, its empty places among them: what the row holds, less what its
/// names and its values do.
fn room(row: &Row) -> usize {
    row.heap_bytes() - row.iter().map(|(name, value)| name.capacity() + value.heap_bytes()).sum::<usize>()
}

#[test]
fn a_bound_row_has_room_for_its_names_and_no_more() {
    // The control: one that grows by a name has places nobody uses, and they are seen here.
    let mut grown = Row::new();
    grown.insert("at".to_string(), Value::Int(1));
    assert!(room(&grown) > PLACE, "the premise: a row that grows takes room for more: {}", room(&grown));

    let (g, _) = stones(5);
    let one: &[(&str, &str)] = &[("nodeId", "at")];
    let two: &[(&str, &str)] = &[("nodeId", "at"), ("degree", "by")];
    let every_field: &[(&str, &str)] = &[];
    for (yields, bound) in [(one, 1), (two, 2), (every_field, 4)] {
        for from in [Row::new(), input(1)] {
            let rows = degrees(&g, yields, None, std::slice::from_ref(&from));
            assert_eq!(rows.len(), 5, "the premise: a row for each stone");
            for row in &rows {
                assert_eq!(row.len(), from.len() + bound, "the premise: its names beside those it came with");
                assert_eq!(
                    room(row),
                    row.len() * PLACE,
                    "a bound row has room for more than its names: {} of them, {bound} bound",
                    row.len()
                );
            }
        }
    }
}

/// The list the rows stand in is not theirs, and not weighed: it has a place to spare for each
/// at the most.
#[test]
fn a_bound_row_is_told_at_what_it_holds() {
    /// The meter moves as the rows double, and so it has been told of the last of these.
    const ROWS: usize = 4_096;
    let _alone = alone();
    let (g, _) = stones(ROWS);
    // The rows the procedure made stand until the last of them is bound.
    let made = ROWS * (std::mem::size_of::<Made>() + 4 * std::mem::size_of::<(&'static str, Value)>());
    let yields = [("nodeId", "at"), ("degree", "by"), ("asOf", "of")];
    for names in 1..=yields.len() {
        let meter = test_meter(44);
        let none = with_meter(Some(Arc::clone(&meter)), || degrees(&g, &yields[..names], Some("at < 0"), &[Row::new()]));
        assert!(none.is_empty(), "the premise: its WHERE lets go of every row");
        assert!(meter.peak() >= made as u64, "the premise: what the procedure made is told, {}", meter.peak());

        let meter = test_meter(45);
        let rows = with_meter(Some(Arc::clone(&meter)), || degrees(&g, &yields[..names], None, &[Row::new()]));
        assert_eq!(rows.len(), ROWS, "the premise: every row is bound");
        let held = rows.iter().map(|row| std::mem::size_of::<Row>() + row.heap_bytes()).sum::<usize>() as u64;
        let told = meter.peak() - made as u64;
        assert!(
            told.abs_diff(held) <= 16 * ROWS as u64,
            "the meter is not told what bound rows of {names} names hold: {told} bytes told, {held} held"
        );
    }
}

#[test]
fn a_calls_rows_have_their_values_and_their_names_in_order() {
    let (g, ids) = stones(3);
    let named = |step: i64, stone: usize, by: f64| -> Vec<(String, Value)> {
        vec![
            ("also".to_string(), Value::Str("same".into())),
            ("at".to_string(), Value::Int(ids[stone] as i64)),
            ("by".to_string(), Value::Float(by)),
            ("step".to_string(), Value::Int(step)),
        ]
    };
    let yields = [("degree", "by"), ("nodeId", "at")];
    let inputs = [input(1), input(2)];
    let asked = |where_: Option<&str>| -> Vec<Vec<(String, Value)>> {
        let (rows, trace) = engram_observe::with_trace(|| degrees(&g, &yields, where_, &inputs));
        let shared = trace.counters().get("interp.algorithm run shared by rows with the same configuration").copied();
        assert_eq!(shared, Some(1), "the premise: the second row is handed the first one's run");
        rows.into_iter().map(|row| row.into_iter().collect()).collect()
    };
    let all = [(0, 2.0), (1, 1.0), (2, 0.0)];
    let want: Vec<_> = [1, 2].into_iter().flat_map(|step| all.map(|(stone, by)| named(step, stone, by))).collect();
    assert_eq!(asked(None), want, "a call's rows are not their input's names and its own, in order");
    let want: Vec<_> = [1, 2].into_iter().flat_map(|step| [named(step, 0, 2.0), named(step, 1, 1.0)]).collect();
    assert_eq!(asked(Some("by > 0.5 AND step > 0")), want, "a call's WHERE keeps other rows than it says");
}
