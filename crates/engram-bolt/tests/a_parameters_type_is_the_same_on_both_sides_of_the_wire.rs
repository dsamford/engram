//! A parameter's type to the statement-wide type check is the same before the wire and after it (ledger L-2366).
//!
//! The check types a parameter by its value, as Neo4j's compiler does (`engram_cypher::typecheck::param_type`). On the
//! replicated path the follower's codec rebuilds the very values Neo4j accepted and sends them again: so each value a
//! driver sends is encoded as PackStream and decoded the way the server reads a client's parameters
//! (`Decoder::client_input`, `decode_client_value`), and its type is held equal on both sides. A value whose type
//! moved would be checked as another type than the one Neo4j checked.

use std::collections::BTreeMap;

use engram_bolt::packstream::{Decoder, decode_client_value, encode_value};
use engram_cypher::Value;
use engram_cypher::typecheck::{Ty, param_type};

fn through_the_wire(v: &Value) -> Value {
    let mut bytes = Vec::new();
    encode_value(v, &mut bytes).unwrap_or_else(|e| panic!("encode {v:?}: {e}"));
    Decoder::client_input(&bytes)
        .decode()
        .and_then(decode_client_value)
        .unwrap_or_else(|e| panic!("decode {v:?}: {e}"))
}

/// Every kind of value the check gives a type of its own, and those it takes as ANY, as a driver sends each.
fn values() -> Vec<Value> {
    let s = |x: &str| Value::Str(x.to_string());
    vec![
        Value::Int(1),
        Value::Int(i64::MIN),
        s("a"),
        s(""),
        Value::Bool(true),
        Value::Map(BTreeMap::from([("a".to_string(), Value::Int(1))])),
        Value::Map(BTreeMap::new()),
        Value::Date(20_454),
        Value::DateTime { epoch_seconds: 1_767_225_600, nanos: 7, offset_seconds: 3_600, zone: None },
        Value::DateTime { epoch_seconds: 1_767_225_600, nanos: 0, offset_seconds: 3_600, zone: Some("Europe/Paris".into()) },
        Value::LocalDateTime { epoch_seconds: 1_767_225_600, nanos: 0 },
        Value::Time { nanos: 43_200_000_000_000, offset_seconds: -18_000 },
        Value::LocalTime(43_200_000_000_000),
        Value::Duration { months: 1, days: 2, seconds: 3, nanos: 4 },
        Value::List(vec![s("a"), s("b")].into()),
        Value::List(vec![s("a"), Value::Null].into()),
        Value::List(vec![Value::Int(1), Value::Int(2)].into()),
        Value::List(vec![Value::Int(1), s("a")].into()),
        Value::List(Vec::new().into()),
        Value::Float(1.5),
        Value::Null,
    ]
}

#[test]
fn each_values_type_is_the_same_after_the_wire() {
    for v in values() {
        let back = through_the_wire(&v);
        assert_eq!(param_type(&v), param_type(&back), "{v:?} became {back:?}");
    }
}

/// The types themselves, as measured on Neo4j 5.26.27: a Float and null are ANY (its compiler never refuses them for
/// their type), every other kind measured is a type of its own, and a list with a null in it is no list of Strings.
#[test]
fn a_float_and_null_are_any_and_the_rest_are_typed() {
    assert_eq!(param_type(&Value::Float(1.5)), Ty::ANY);
    assert_eq!(param_type(&Value::Null), Ty::ANY);
    for v in values().into_iter().filter(|v| !matches!(v, Value::Float(_) | Value::Null)) {
        assert_ne!(param_type(&v), Ty::ANY, "{v:?} is a measured kind");
    }
    let strings = param_type(&Value::List(vec![Value::Str("a".into())].into()));
    let with_null = param_type(&Value::List(vec![Value::Str("a".into()), Value::Null].into()));
    let ints = param_type(&Value::List(vec![Value::Int(1)].into()));
    assert_ne!(strings, with_null, "a list holding a null is no list of Strings");
    assert_eq!(with_null, ints, "a list not all Strings is any list");
}
