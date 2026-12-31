//! A POINT over Bolt: `Point2D` (0x58: srid, x, y) and `Point3D` (0x59: srid, x, y, z), sent by
//! a server and taken from a client. A client's is held to what `point()` holds one to: a number
//! that makes no point is refused by the coordinate's name, and a field that is no number is a
//! malformed structure.

use engram_bolt::packstream::{Decoder, Pack, PackError, decode_client_value, encode_value};
use engram_cypher::{PointValue, Srid, Value};

const TWO: u8 = 0x58;
const THREE: u8 = 0x59;

fn point(srid: Srid, c: &[f64]) -> Value {
    Value::Point(PointValue::new(srid, c).expect("a point"))
}

fn sent(tag: u8, fields: Vec<Value>) -> Result<Value, PackError> {
    decode_client_value(Pack::Struct {
        tag,
        fields: fields.into_iter().map(Pack::Value).collect(),
    })
}

const F: fn(f64) -> Value = Value::Float;
const I: fn(i64) -> Value = Value::Int;

#[test]
fn every_system_goes_out_and_comes_back() {
    for (p, tag, fields) in [
        (point(Srid::Wgs84, &[12.78, 56.7]), TWO, 3),
        (point(Srid::Wgs84In3d, &[-180.0, -90.0, 1e6]), THREE, 4),
        (point(Srid::Cartesian, &[1e308, -0.5]), TWO, 3),
        (point(Srid::CartesianIn3d, &[0.0, 0.0, 0.0]), THREE, 4),
    ] {
        let mut out = Vec::new();
        encode_value(&p, &mut out).expect("encoded");
        assert_eq!(out[..2], [0xB0 | fields, tag], "{p:?}");
        let back = Decoder::client_input(&out).decode().expect("decoded");
        assert_eq!(decode_client_value(back).expect("a value"), p);
        // In a list of a map, as a parameter carries one.
        let held = Value::Map([("at".to_string(), Value::List(std::sync::Arc::new(vec![p.clone(), Value::Null])))].into());
        let mut out = Vec::new();
        encode_value(&held, &mut out).expect("encoded");
        let back = Decoder::client_input(&out).decode().expect("decoded");
        assert_eq!(decode_client_value(back).expect("a value"), held);
    }
}

#[test]
fn what_makes_no_point_is_refused_by_its_name() {
    for (tag, fields, name) in [
        (TWO, vec![I(4326), F(200.5), F(91.25)], "latitude"),
        (TWO, vec![I(4326), F(f64::NAN), F(1.0)], "longitude"),
        (TWO, vec![I(7203), F(f64::INFINITY), F(1.0)], "x"),
        (THREE, vec![I(9157), F(1.0), F(1.0), F(f64::NAN)], "z"),
        (THREE, vec![I(4979), F(1.0), F(1.0), F(f64::NAN)], "height"),
        (TWO, vec![I(4327), F(1.0), F(1.0)], "srid"),
        (TWO, vec![I(-1), F(1.0), F(1.0)], "srid"),
        (TWO, vec![I(9157), F(1.0), F(1.0)], "z"),
        (THREE, vec![I(7203), F(1.0), F(1.0), F(1.0)], "z"),
    ] {
        let refused = sent(tag, fields.clone()).expect_err("a client's point was taken");
        assert!(matches!(&refused, PackError::OutOfBounds { field, .. } if *field == name), "{fields:?}: {refused:?}");
        let said = refused.to_string();
        assert!(said.contains(name) && !said.contains("91.25") && !said.contains("4327"), "{said}");
    }
    for (tag, fields) in [
        (TWO, vec![I(4326), F(1.0)]),
        (THREE, vec![I(9157), F(1.0), F(1.0)]),
        (TWO, vec![F(4326.0), F(1.0), F(1.0)]),
        (TWO, vec![I(4326), Value::Str("1".into()), F(1.0)]),
        (TWO, vec![I(4326), Value::Null, F(1.0)]),
    ] {
        assert!(matches!(sent(tag, fields.clone()), Err(PackError::BadStructure { .. })), "{fields:?}");
    }
    // A longitude past the meridian and an integer are numbers.
    assert_eq!(sent(TWO, vec![I(4326), I(181), I(-90)]).expect("a point"), point(Srid::Wgs84, &[-179.0, -90.0]));
}
