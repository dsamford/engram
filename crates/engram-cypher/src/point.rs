//! A POINT: a place in one of four coordinate systems, in two dimensions or
//! three.
//!
//! ONE CONSTRUCTOR ([`PointValue::new`]), whatever a point comes from, and what it
//! refuses is no point: a coordinate that is no finite number, a count of them
//! that isn't the system's, a latitude past a pole. A longitude past the 180th
//! meridian is brought back across it, and `-0.0` is `0.0`. So two equal points
//! are the same bits, which the keys, the orders and the constraints' markers
//! stand on.
//!
//! A refusal names the coordinate and never its value.

/// The coordinate systems, in the order of their numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Srid {
    /// WGS-84: a longitude and a latitude, in degrees.
    Wgs84 = 4326,
    /// WGS-84 and a height, in metres.
    Wgs84In3d = 4979,
    /// A plane.
    Cartesian = 7203,
    /// Space.
    CartesianIn3d = 9157,
}

impl Srid {
    const ALL: [Srid; 4] = [Srid::Wgs84, Srid::Wgs84In3d, Srid::Cartesian, Srid::CartesianIn3d];

    /// The system of number `id`.
    #[must_use]
    pub fn from_id(id: i64) -> Option<Srid> {
        Srid::ALL.into_iter().find(|s| i64::from(s.id()) == id)
    }

    /// Its number.
    #[must_use]
    pub fn id(self) -> u32 {
        self as u32
    }

    /// Its name, as `crs` gives it.
    #[must_use]
    pub fn crs(self) -> &'static str {
        match self {
            Srid::Wgs84 => "wgs-84",
            Srid::Wgs84In3d => "wgs-84-3d",
            Srid::Cartesian => "cartesian",
            Srid::CartesianIn3d => "cartesian-3d",
        }
    }

    /// How many coordinates a point of it has.
    #[must_use]
    pub fn dimensions(self) -> usize {
        match self {
            Srid::Wgs84 | Srid::Cartesian => 2,
            Srid::Wgs84In3d | Srid::CartesianIn3d => 3,
        }
    }

    /// Whether its points are places on the Earth.
    #[must_use]
    pub fn is_geographic(self) -> bool {
        matches!(self, Srid::Wgs84 | Srid::Wgs84In3d)
    }

    /// What its coordinates are called.
    fn names(self) -> [&'static str; 3] {
        if self.is_geographic() { ["longitude", "latitude", "height"] } else { ["x", "y", "z"] }
    }
}

/// The radius of the sphere distances on the Earth are taken along, in metres.
const EARTH_RADIUS_METRES: f64 = 6_378_140.0;

/// How long the line is that goes so far each way: the root of the sum of the
/// squares, taken in the order of the coordinates. That is Neo4j's sum
/// (`CRSCalculator.pythagoras`), so the last digit is its too, and so is what is
/// past the range of a square: infinite from about 1.34e154 on, 0 below about
/// 1.6e-162.
///
/// NOT `f64::hypot`, which is within a unit of the last digit of this and has
/// neither end: it is a call of the C library, and one linked against glibc 2.35
/// or a newer does not start on an older.
fn length(ways: [f64; 3]) -> f64 {
    ways.iter().map(|way| way * way).sum::<f64>().sqrt()
}

/// Why coordinates are no point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoPoint {
    /// Which coordinate, by its name in its system.
    pub field: &'static str,
    /// What it is not.
    pub why: String,
}

impl std::fmt::Display for NoPoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a point's `{}` {}", self.field, self.why)
    }
}

/// A point. See the module.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PointValue {
    srid: Srid,
    x: f64,
    y: f64,
    z: Option<f64>,
}

// It is held inside a `Value` and must not be what makes one larger: a value is
// counted by its size in every row a statement holds, and stands on the stack of
// every function that takes one. A node's fields are more than its.
const _: () = assert!(
    std::mem::size_of::<PointValue>()
        <= std::mem::size_of::<(u64, Vec<String>, std::collections::BTreeMap<String, crate::Value>)>()
);

impl PointValue {
    /// The radius of the sphere distances on the Earth are taken along, in
    /// metres: with heights, one of the mean height above it.
    pub const EARTH_RADIUS_METRES: f64 = EARTH_RADIUS_METRES;

    /// By less than this a distance on a plane or in space may be out because a
    /// square is less than the least number, besides the rounding of its last digits.
    pub const LOST_IN_A_SQUARE: f64 = 1e-150;

    /// The point of `srid` at `coordinates`: x and y, and z in a system of
    /// three. A longitude is an x, a latitude a y and a height a z.
    pub fn new(srid: Srid, coordinates: &[f64]) -> Result<PointValue, NoPoint> {
        let names = srid.names();
        let wanted = srid.dimensions();
        if coordinates.len() != wanted {
            // The first that is lacking, or the first too many.
            let field = names[coordinates.len().min(wanted).min(2)];
            return Err(NoPoint {
                field,
                why: format!("does not fit: `{}` has {wanted} coordinates", srid.crs()),
            });
        }
        if let Some(i) = coordinates.iter().position(|c| !c.is_finite()) {
            return Err(NoPoint {
                field: names[i],
                why: "is not a finite number".into(),
            });
        }
        // `-0.0 + 0.0` is `0.0`, and every other number itself.
        let mut at = [0.0; 3];
        for (to, from) in at.iter_mut().zip(coordinates) {
            *to = from + 0.0;
        }
        let [mut x, y, z] = at;
        if srid.is_geographic() {
            if !(-90.0..=90.0).contains(&y) {
                return Err(NoPoint {
                    field: "latitude",
                    why: "is not from -90 to 90".into(),
                });
            }
            if !(-180.0..=180.0).contains(&x) {
                x = (x + 180.0).rem_euclid(360.0) - 180.0 + 0.0;
            }
        }
        Ok(PointValue {
            srid,
            x,
            y,
            z: (wanted == 3).then_some(z),
        })
    }

    /// Its coordinate system.
    #[must_use]
    pub fn srid(&self) -> Srid {
        self.srid
    }

    /// Its x, or longitude.
    #[must_use]
    pub fn x(&self) -> f64 {
        self.x
    }

    /// Its y, or latitude.
    #[must_use]
    pub fn y(&self) -> f64 {
        self.y
    }

    /// Its z, or height, in a system of three dimensions.
    #[must_use]
    pub fn z(&self) -> Option<f64> {
        self.z
    }

    /// What tells it from every other point, appended to `out`: its system's
    /// number and its coordinates' bits. The number says how many follow.
    pub fn key_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.srid.id().to_be_bytes());
        for c in [Some(self.x), Some(self.y), self.z].into_iter().flatten() {
            out.extend_from_slice(&c.to_bits().to_be_bytes());
        }
    }

    /// The point `point()` makes of `m`; `None` where any value of `m` is null,
    /// whatever its key and whatever else is wrong with `m`.
    ///
    /// `longitude` and `latitude` are WGS-84's and `x` and `y` a plane's, unless
    /// `crs` or `srid` says WGS-84; `z`, or `height` on the Earth, is the third.
    /// The keys are taken in any case. What `m` holds besides is no concern of a
    /// point's: a row's map has more in it.
    pub fn from_map(m: &std::collections::BTreeMap<String, crate::Value>) -> Result<Option<PointValue>, NoPoint> {
        use crate::Value;
        let no = |field: &'static str, why: &str| NoPoint { field, why: why.into() };
        if m.values().any(|v| matches!(v, Value::Null)) {
            return Ok(None);
        }
        let mut given: std::collections::BTreeMap<&'static str, &Value> = std::collections::BTreeMap::new();
        for (k, v) in m {
            let known = ["x", "y", "z", "longitude", "latitude", "height", "crs", "srid"];
            let Some(key) = known.into_iter().find(|n| n.eq_ignore_ascii_case(k)) else {
                continue;
            };
            if given.insert(key, v).is_some() {
                return Err(no(key, "is there twice, in two cases"));
            }
        }
        let has = |k: &str| given.contains_key(k);
        // The two that say where, by one pair of names.
        let by_degrees = has("longitude") || has("latitude");
        let pair = match (by_degrees, has("x") || has("y")) {
            (true, false) => ["longitude", "latitude"],
            (false, true) => ["x", "y"],
            (true, true) => return Err(no(if has("x") { "x" } else { "y" }, "stands beside a longitude or a latitude")),
            (false, false) => return Err(no("x", "is lacking, and so is a longitude")),
        };
        if let Some(lacks) = pair.into_iter().find(|k| !has(k)) {
            return Err(no(lacks, "is lacking"));
        }
        let third = match (has("height"), has("z")) {
            (true, true) => return Err(no("height", "stands beside a z")),
            (true, false) => Some("height"),
            (false, true) => Some("z"),
            (false, false) => None,
        };
        // The system, where it is named.
        let mut named: Option<Srid> = None;
        for key in ["crs", "srid"] {
            let system = match given.get(key) {
                None => continue,
                Some(Value::Str(s)) if key == "crs" => Srid::ALL.into_iter().find(|i| i.crs().eq_ignore_ascii_case(s)),
                Some(Value::Int(i)) if key == "srid" => Srid::from_id(*i),
                Some(_) => return Err(no(key, if key == "crs" { "is not a string" } else { "is not an integer" })),
            };
            let system = system.ok_or_else(|| no(key, "names no coordinate system there is"))?;
            if named.is_some_and(|other| other != system) {
                return Err(no(key, "names another system than the `crs` does"));
            }
            named = Some(system);
        }
        let geographic = named.map_or(by_degrees, Srid::is_geographic);
        if !geographic && by_degrees {
            return Err(no("longitude", "has no place in a system that is not WGS-84"));
        }
        if !geographic && third == Some("height") {
            return Err(no("height", "has no place in a system that is not WGS-84"));
        }
        let srid = match (named, geographic, third.is_some()) {
            (Some(s), ..) => s,
            (None, true, false) => Srid::Wgs84,
            (None, true, true) => Srid::Wgs84In3d,
            (None, false, false) => Srid::Cartesian,
            (None, false, true) => Srid::CartesianIn3d,
        };
        match (third, srid.dimensions()) {
            (Some(k), 2) => return Err(no(k, "is one more than the system has")),
            (None, 3) => return Err(no(srid.names()[2], "is lacking")),
            _ => {}
        }
        let mut at = [0.0; 3];
        for (to, key) in at.iter_mut().zip(pair.into_iter().chain(third)) {
            *to = match given.get(key) {
                Some(Value::Int(i)) => *i as f64,
                Some(Value::Float(f)) if f.is_finite() => *f,
                Some(Value::Float(_)) => return Err(no(key, "is not a finite number")),
                Some(_) => return Err(no(key, "is not a number")),
                None => return Err(no(key, "is lacking")),
            };
        }
        PointValue::new(srid, &at[..srid.dimensions()]).map(Some)
    }

    /// What `p.key` is: null for what a point of its system has not.
    #[must_use]
    pub fn component(&self, key: &str) -> crate::Value {
        use crate::Value;
        let earth = self.srid.is_geographic();
        let number = match key {
            "crs" => return Value::Str(self.srid.crs().into()),
            "srid" => return Value::Int(i64::from(self.srid.id())),
            "x" => Some(self.x),
            "y" => Some(self.y),
            "z" => self.z,
            "longitude" if earth => Some(self.x),
            "latitude" if earth => Some(self.y),
            "height" if earth => self.z,
            _ => None,
        };
        number.map_or(Value::Null, Value::Float)
    }

    /// How far it is to `other`, `None` where they are of two systems: on a
    /// plane or in space the length of the straight line; on the Earth the metres
    /// along a sphere's great circle, and with heights that at the mean of the
    /// two, and the climb.
    ///
    /// NEVER NaN: no difference of two finite numbers is, nor a sum of squares.
    /// Infinite where a square on the way is past the range of a number, and 0
    /// between two points so near that theirs are less than any, as Neo4j's is.
    #[must_use]
    pub fn distance(&self, other: &PointValue) -> Option<f64> {
        if self.srid != other.srid {
            return None;
        }
        let up = match (self.z, other.z) {
            (Some(a), Some(b)) => a - b,
            _ => 0.0,
        };
        if !self.srid.is_geographic() {
            return Some(length([self.x - other.x, self.y - other.y, up]));
        }
        let (south, north) = (self.y.to_radians(), other.y.to_radians());
        let half = |a: f64, b: f64| ((a - b).to_radians() / 2.0).sin();
        let (of_y, of_x) = (half(self.y, other.y), half(self.x, other.x));
        // Rounding can take it past 1 between two ends of the Earth, where an
        // arc sine has no value.
        let haversine = (of_y * of_y + south.cos() * north.cos() * of_x * of_x).min(1.0);
        let mean = self.z.unwrap_or(0.0) / 2.0 + other.z.unwrap_or(0.0) / 2.0;
        let along = 2.0 * haversine.sqrt().asin() * (EARTH_RADIUS_METRES + mean);
        // Without heights it is the arc as it is.
        Some(if self.srid.dimensions() == 3 { length([along, up, 0.0]) } else { along })
    }

    /// Whether it is in the box from `low` to `high`, whose borders are the
    /// box's; `None` where the three are not of one system. On the Earth a box
    /// whose western border is east of its eastern one crosses the 180th
    /// meridian.
    #[must_use]
    pub fn within(&self, low: &PointValue, high: &PointValue) -> Option<bool> {
        if self.srid != low.srid || self.srid != high.srid {
            return None;
        }
        let between = |c: f64, from: f64, to: f64| (from..=to).contains(&c);
        let earth = self.srid.is_geographic();
        let across = earth && low.x > high.x;
        let on = |x: f64| if across { x >= low.x || x <= high.x } else { between(x, low.x, high.x) };
        // The 180th meridian has two numbers.
        let x = on(self.x) || (earth && self.x.abs() == 180.0 && on(-self.x));
        let z = match (self.z, low.z, high.z) {
            (Some(c), Some(from), Some(to)) => between(c, from, to),
            _ => true,
        };
        Some(x && between(self.y, low.y, high.y) && z)
    }

    /// Its order against another: by the system's number, then x, y and z.
    /// Equal only where the two are.
    #[must_use]
    pub fn order(&self, other: &PointValue) -> std::cmp::Ordering {
        let z = |p: &PointValue| p.z.unwrap_or(0.0);
        self.srid
            .cmp(&other.srid)
            .then_with(|| self.x.total_cmp(&other.x))
            .then_with(|| self.y.total_cmp(&other.y))
            .then_with(|| z(self).total_cmp(&z(other)))
    }

    /// `point({srid:4326, x:12.78, y:56.7})`.
    #[must_use]
    pub fn render(&self) -> String {
        let z = self.z.map_or_else(String::new, |z| format!(", z:{}", crate::float_text(z)));
        format!("point({{srid:{}, x:{}, y:{}{z}}})", self.srid.id(), crate::float_text(self.x), crate::float_text(self.y))
    }

    /// Its system's name and its coordinates by theirs, as JSON has it: the third
    /// null where the system has two, as Neo4j's APOC writes it. So `point()` of
    /// it is the point again in three dimensions, and in two is null, as every
    /// map with a null in it is; there as here.
    #[must_use]
    pub fn to_map(&self) -> crate::Value {
        let coordinates = [Some(self.x), Some(self.y), self.z];
        let named = self.srid.names().into_iter().zip(coordinates).map(|(n, c)| (n.to_string(), c.map_or(crate::Value::Null, crate::Value::Float)));
        crate::Value::Map(std::iter::once(("crs".to_string(), crate::Value::Str(self.srid.crs().into()))).chain(named).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Truth, Value};

    fn at(srid: Srid, c: &[f64]) -> PointValue {
        PointValue::new(srid, c).unwrap_or_else(|e| panic!("{srid:?} {c:?}: {e}"))
    }

    #[test]
    fn a_point_is_held_to_its_system() {
        use Srid::{Cartesian, CartesianIn3d, Wgs84, Wgs84In3d};
        for (srid, c, field) in [
            (Cartesian, vec![1.0], "y"),
            (Cartesian, vec![1.0, 2.0, 3.0], "z"),
            (CartesianIn3d, vec![1.0, 2.0], "z"),
            (Wgs84In3d, vec![1.0, 2.0], "height"),
            (Cartesian, vec![f64::NAN, 2.0], "x"),
            (Cartesian, vec![1.0, f64::INFINITY], "y"),
            (CartesianIn3d, vec![1.0, 2.0, f64::NEG_INFINITY], "z"),
            (Wgs84, vec![f64::NAN, 2.0], "longitude"),
            (Wgs84, vec![1.0, 90.000_1], "latitude"),
            (Wgs84In3d, vec![1.0, -91.0, 0.0], "latitude"),
        ] {
            let refused = PointValue::new(srid, &c).expect_err("taken for a point");
            assert_eq!(refused.field, field, "{srid:?} {c:?}");
            assert!(!refused.to_string().contains("91") && !refused.to_string().contains("90.0001"), "a refusal tells the value: {refused}");
        }
        assert_eq!(at(Wgs84, &[1.0, 90.0]).y(), 90.0);
        assert_eq!(at(Cartesian, &[1e308, -1e308]).x(), 1e308);
        for (id, srid) in [(4326, Some(Wgs84)), (4979, Some(Wgs84In3d)), (7203, Some(Cartesian)), (9157, Some(CartesianIn3d)), (0, None), (-4326, None), (1 << 40, None)] {
            assert_eq!(Srid::from_id(id), srid, "{id}");
        }
    }

    #[test]
    fn a_longitude_is_brought_back_across_the_180th_meridian() {
        for (given, held) in [(180.0, 180.0), (-180.0, -180.0), (181.0, -179.0), (-181.0, 179.0), (540.0, -180.0), (725.5, 5.5)] {
            assert_eq!(at(Srid::Wgs84, &[given, 0.0]).x(), held, "a longitude of {given}");
        }
        for far in [1e308, -1e308, 1e18, -180.000_000_000_000_03] {
            let x = at(Srid::Wgs84, &[far, 0.0]).x();
            assert!((-180.0..=180.0).contains(&x), "{far}: {x}");
        }
        assert_eq!(at(Srid::Cartesian, &[181.0, 100.0]).x(), 181.0, "a plane has no meridian");
    }

    /// Two points are equal where their system and coordinates are, and then every key of
    /// them is one: a zero below zero is the zero.
    #[test]
    fn equal_points_are_the_same_bits() {
        let key = |p: PointValue| {
            let mut out = Vec::new();
            p.key_into(&mut out);
            out
        };
        for (srid, minus, zero) in [
            (Srid::Cartesian, vec![-0.0, -0.0], vec![0.0, 0.0]),
            (Srid::CartesianIn3d, vec![1.0, 2.0, -0.0], vec![1.0, 2.0, 0.0]),
            (Srid::Wgs84, vec![-360.0, -0.0], vec![0.0, 0.0]),
        ] {
            let (a, b) = (at(srid, &minus), at(srid, &zero));
            assert_eq!(key(a), key(b), "two equal points have two keys: {a:?} {b:?}");
            assert_eq!((a, a.order(&b)), (b, std::cmp::Ordering::Equal));
        }
        let others = [
            at(Srid::Wgs84, &[1.0, 2.0]),
            at(Srid::Wgs84In3d, &[1.0, 2.0, 0.0]),
            at(Srid::Cartesian, &[1.0, 2.0]),
            at(Srid::Cartesian, &[1.0, 3.0]),
            at(Srid::Cartesian, &[2.0, 0.0]),
            at(Srid::CartesianIn3d, &[1.0, 2.0, 0.0]),
            at(Srid::CartesianIn3d, &[1.0, 2.0, 0.5]),
        ];
        for (i, a) in others.iter().enumerate() {
            for (j, b) in others.iter().enumerate() {
                assert_eq!(a.order(b), i.cmp(&j), "{a:?} against {b:?}");
                assert_eq!(key(*a) == key(*b), i == j, "one key for two points, or two for one: {a:?} against {b:?}");
                let (x, y) = (Value::Point(*a), Value::Point(*b));
                assert_eq!(x.eq3(&y), if i == j { Truth::True } else { Truth::False });
                assert_eq!(x.lt3(&y), Truth::Unknown, "two points were compared by <");
            }
        }
        let list = Value::List(std::sync::Arc::new(vec![Value::Float(1.0), Value::Float(2.0)]));
        assert_eq!(Value::Point(others[2]).eq3(&list), Truth::False, "a point is no list");
    }

    fn made(entries: &[(&str, Value)]) -> Result<Option<PointValue>, NoPoint> {
        PointValue::from_map(&entries.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
    }

    /// EVERY RULE OF `point()`: the system by the names of the coordinates or by its own, whole
    /// numbers as well as others, and what else the map holds is passed over.
    #[test]
    fn a_map_makes_the_point_of_its_system() {
        let (i, f, s) = (Value::Int, Value::Float, |t: &str| Value::Str(t.into()));
        for (entries, srid, at_) in [
            (vec![("x", i(1)), ("y", f(2.5))], Srid::Cartesian, vec![1.0, 2.5]),
            (vec![("x", i(1)), ("y", i(2)), ("z", i(3))], Srid::CartesianIn3d, vec![1.0, 2.0, 3.0]),
            (vec![("longitude", f(12.5)), ("latitude", i(55))], Srid::Wgs84, vec![12.5, 55.0]),
            (vec![("longitude", i(1)), ("latitude", i(2)), ("height", i(3))], Srid::Wgs84In3d, vec![1.0, 2.0, 3.0]),
            (vec![("longitude", i(1)), ("latitude", i(2)), ("z", i(3))], Srid::Wgs84In3d, vec![1.0, 2.0, 3.0]),
            (vec![("x", i(1)), ("y", i(2)), ("crs", s("wgs-84"))], Srid::Wgs84, vec![1.0, 2.0]),
            (vec![("x", i(1)), ("y", i(2)), ("crs", s("WGS-84"))], Srid::Wgs84, vec![1.0, 2.0]),
            (vec![("x", i(1)), ("y", i(2)), ("height", i(3)), ("srid", i(4979))], Srid::Wgs84In3d, vec![1.0, 2.0, 3.0]),
            (vec![("x", i(1)), ("y", i(2)), ("srid", i(7203)), ("crs", s("cartesian"))], Srid::Cartesian, vec![1.0, 2.0]),
            (vec![("x", i(181)), ("y", i(2)), ("srid", i(4326))], Srid::Wgs84, vec![-179.0, 2.0]),
            (vec![("x", i(1)), ("y", i(2)), ("name", s("here"))], Srid::Cartesian, vec![1.0, 2.0]),
            (vec![("X", i(1)), ("y", i(2)), ("Z", i(3))], Srid::CartesianIn3d, vec![1.0, 2.0, 3.0]),
            (vec![("Longitude", i(1)), ("LATITUDE", i(2)), ("CRS", s("wgs-84"))], Srid::Wgs84, vec![1.0, 2.0]),
        ] {
            assert_eq!(made(&entries), Ok(Some(at(srid, &at_))), "{entries:?}");
        }
        for null in [
            vec![("x", Value::Null), ("y", i(2))],
            vec![("longitude", i(1)), ("latitude", Value::Null)],
            vec![("x", i(1)), ("y", i(2)), ("z", Value::Null)],
            vec![("x", i(1)), ("y", i(2)), ("crs", Value::Null)],
            // Whatever else is wrong, and under a key that is no point's.
            vec![("x", i(1)), ("y", i(2)), ("note", Value::Null)],
            vec![("x", Value::Null)],
            vec![("note", Value::Null)],
            vec![("x", Value::Null), ("X", i(1)), ("y", i(2))],
            vec![("x", s("no number")), ("y", Value::Null), ("crs", s("nowhere"))],
        ] {
            assert_eq!(made(&null), Ok(None), "a map with a null in it is no null: {null:?}");
        }
    }

    #[test]
    fn a_map_that_makes_none_is_refused_by_the_key() {
        let (i, f, s) = (Value::Int, Value::Float, |t: &str| Value::Str(t.into()));
        for (entries, field) in [
            (vec![], "x"),
            (vec![("name", s("here"))], "x"),
            (vec![("x", i(77)), ("X", i(77)), ("y", i(77))], "x"),
            (vec![("longitude", i(77)), ("latitude", i(7)), ("SRID", i(4326)), ("srid", i(4326))], "srid"),
            (vec![("x", i(77))], "y"),
            (vec![("latitude", i(77))], "longitude"),
            (vec![("x", i(77)), ("latitude", i(77))], "x"),
            (vec![("x", i(77)), ("y", i(77)), ("longitude", i(77)), ("latitude", i(77))], "x"),
            (vec![("x", s("77")), ("y", i(77))], "x"),
            (vec![("x", i(77)), ("y", Value::List(std::sync::Arc::new(vec![i(77)])))], "y"),
            (vec![("x", f(f64::NAN)), ("y", i(77))], "x"),
            (vec![("x", i(77)), ("y", i(77)), ("z", f(f64::INFINITY))], "z"),
            (vec![("longitude", i(77)), ("latitude", f(90.77))], "latitude"),
            (vec![("x", i(77)), ("y", i(77)), ("height", i(77))], "height"),
            (vec![("x", i(77)), ("y", i(77)), ("height", i(77)), ("crs", s("cartesian-3d"))], "height"),
            (vec![("longitude", i(77)), ("latitude", i(77)), ("height", i(77)), ("z", i(77))], "height"),
            (vec![("longitude", i(77)), ("latitude", i(77)), ("crs", s("cartesian"))], "longitude"),
            (vec![("x", i(77)), ("y", i(77)), ("crs", s("wgs-77"))], "crs"),
            (vec![("x", i(77)), ("y", i(77)), ("crs", i(77))], "crs"),
            (vec![("x", i(77)), ("y", i(77)), ("srid", i(77))], "srid"),
            (vec![("x", i(77)), ("y", i(77)), ("srid", s("77"))], "srid"),
            (vec![("x", i(77)), ("y", i(77)), ("crs", s("cartesian")), ("srid", i(4326))], "srid"),
            (vec![("x", i(77)), ("y", i(77)), ("z", i(77)), ("srid", i(7203))], "z"),
            (vec![("x", i(77)), ("y", i(77)), ("srid", i(9157))], "z"),
            (vec![("x", i(77)), ("y", i(77)), ("crs", s("wgs-84-3d"))], "height"),
        ] {
            let refused = made(&entries).expect_err("a point was made");
            assert_eq!(refused.field, field, "{entries:?}: {refused}");
            assert!(!refused.to_string().contains("77"), "a refusal tells the value: {refused}");
        }
    }

    #[test]
    fn a_points_components_are_those_of_its_system() {
        let (f, null) = (Value::Float, Value::Null);
        let earth = at(Srid::Wgs84In3d, &[1.0, 2.0, 3.0]);
        let plane = at(Srid::Cartesian, &[1.0, 2.0]);
        for (key, of_earth, of_plane) in [
            ("x", f(1.0), f(1.0)),
            ("y", f(2.0), f(2.0)),
            ("z", f(3.0), null.clone()),
            ("longitude", f(1.0), null.clone()),
            ("latitude", f(2.0), null.clone()),
            ("height", f(3.0), null.clone()),
            ("crs", Value::Str("wgs-84-3d".into()), Value::Str("cartesian".into())),
            ("srid", Value::Int(4979), Value::Int(7203)),
            ("X", null.clone(), null.clone()),
            ("name", null.clone(), null.clone()),
        ] {
            assert_eq!((earth.component(key), plane.component(key)), (of_earth, of_plane), "{key}");
        }
        assert_eq!(at(Srid::Wgs84, &[1.0, 2.0]).component("height"), null);
    }

    #[test]
    fn a_distance_is_the_straight_line_or_the_great_circle() {
        use Srid::{Cartesian, CartesianIn3d, Wgs84, Wgs84In3d};
        let near = |a: f64, b: f64, by: f64| (a - b).abs() <= by;
        let half_way_round = std::f64::consts::PI * 6_378_140.0;
        for (srid, a, b, is, by) in [
            (Cartesian, vec![0.0, 0.0], vec![3.0, 4.0], 5.0, 0.0),
            (Cartesian, vec![2.3, 4.5], vec![1.1, 5.4], 1.5, 1e-12),
            (CartesianIn3d, vec![0.0, 0.0, 0.0], vec![2.0, 3.0, 6.0], 7.0, 1e-12),
            (Cartesian, vec![1e150, 0.0], vec![-1e150, 0.0], 2e150, 0.0),
            // A hundred metres up, whose arc is that much longer.
            (Wgs84In3d, vec![12.78, 56.7, 100.0], vec![12.79, 56.71, 100.0], 1_269.914_870_677_9, 1e-6),
            (Wgs84In3d, vec![12.78, 56.7, 100.0], vec![12.78, 56.7, 350.0], 250.0, 1e-9),
            // From pole to pole, and to the other side of the Earth.
            (Wgs84, vec![0.0, 90.0], vec![77.0, -90.0], half_way_round, 1e-3),
            (Wgs84, vec![10.0, 0.0], vec![-170.0, 0.0], half_way_round, 1e-3),
            (Wgs84, vec![33.3, 41.7], vec![-146.7, -41.7], half_way_round, 1.0),
            (Wgs84, vec![5.0, 90.0], vec![-100.0, 90.0], 0.0, 1e-6),
            // One degree across the 180th meridian, and the meridian itself by its two numbers.
            (Wgs84, vec![179.5, 0.0], vec![-179.5, 0.0], half_way_round / 180.0, 1e-6),
            (Wgs84, vec![180.0, 12.0], vec![-180.0, 12.0], 0.0, 1e-6),
        ] {
            let (p, q) = (at(srid, &a), at(srid, &b));
            let (there, back) = (p.distance(&q).expect("one system"), q.distance(&p).expect("one system"));
            assert!(near(there, is, by), "{p:?} to {q:?}: {there}, not {is}");
            assert_eq!(there, back, "{p:?} to {q:?} is farther one way");
            assert_eq!((p.distance(&p), q.distance(&q)), (Some(0.0), Some(0.0)));
        }
        for a in [Wgs84, Wgs84In3d, Cartesian, CartesianIn3d] {
            for b in [Wgs84, Wgs84In3d, Cartesian, CartesianIn3d] {
                let (p, q) = (at(a, &[1.0, 2.0, 3.0][..a.dimensions()]), at(b, &[1.0, 2.0, 3.0][..b.dimensions()]));
                assert_eq!(p.distance(&q).is_some(), a == b, "points of two systems have a distance: {a:?} {b:?}");
                assert_eq!(p.within(&q, &q).is_some(), a == b, "a point of one system is in a box of another: {a:?} {b:?}");
            }
        }
        // Past the range of a number it is infinite, and already where a square is.
        let (far, back) = (at(Cartesian, &[1.7e308, 0.0]), at(Cartesian, &[-1.7e308, 0.0]));
        assert_eq!(far.distance(&back), Some(f64::INFINITY));
        let (a, b) = (at(CartesianIn3d, &[1e308, 0.0, 0.0]), at(CartesianIn3d, &[0.0, 1e308, 1e308]));
        assert_eq!(a.distance(&b), Some(f64::INFINITY));
        // As far as numbers go, and never no number.
        let ends = [f64::MAX, -f64::MAX, 0.0];
        for x in ends {
            for z in ends {
                for srid in [CartesianIn3d, Wgs84In3d] {
                    for (y, w) in [(90.0, -90.0), (0.0, 0.0)] {
                        let d = at(srid, &[x, y, z]).distance(&at(srid, &[-x, w, -z])).expect("one system");
                        assert!(!d.is_nan() && d >= 0.0, "{srid:?} {x} {z}: {d}");
                    }
                }
            }
        }
    }

    /// TO THE LAST DIGIT IT IS THE ROOT OF THE SUM OF THE SQUARES, as Neo4j's source takes it, and so it
    /// is at both ends of what a square can hold. The numbers are reckoned from that, not measured there.
    #[test]
    fn a_distance_is_neo4js_to_the_last_digit() {
        use Srid::{Cartesian, CartesianIn3d, Wgs84, Wgs84In3d};
        for (to, is) in [
            // A unit of the last digit more or less than the exact length, rounded, and than `f64::hypot`.
            (vec![0.1, 0.1], 0.141_421_356_237_309_53),
            (vec![0.1, 0.4], 0.412_310_562_561_766_1),
            (vec![0.1, 1.5], 1.503_329_637_837_290_7),
            (vec![0.1, 4.0], 4.001_249_804_748_512),
            (vec![3.0, 4.0], 5.0),
            (vec![2.0, 3.0, 6.0], 7.0),
            // Where a square is past the range of a number, and just before.
            (vec![1e154, 0.0], 1e154),
            (vec![1.4e154, 0.0], f64::INFINITY),
            (vec![-1e200, 0.0], f64::INFINITY),
            (vec![0.0, 0.0, 1e200], f64::INFINITY),
            // And where it is less than the least.
            (vec![1e-150, 0.0], 1e-150),
            (vec![1e-170, 0.0], 0.0),
            (vec![0.0, -1e-170, 1e-170], 0.0),
        ] {
            let srid = if to.len() == 2 { Cartesian } else { CartesianIn3d };
            let (from, to) = (at(srid, &[0.0; 3][..to.len()]), at(srid, &to));
            assert_eq!((from.distance(&to), to.distance(&from)), (Some(is), Some(is)), "how far {} is", to.render());
        }
        // On the Earth without heights it is the arc and no root of its square; level, it is the arc as well.
        let arc = |srid: Srid, up: &[f64]| {
            let [a, b] = [[12.78, 56.7], [12.79, 56.71]].map(|c| at(srid, &[&c[..], up].concat()));
            a.distance(&b)
        };
        assert_eq!(arc(Wgs84, &[]), arc(Wgs84In3d, &[0.0]), "a height of nought makes it another distance");
    }

    #[test]
    fn a_box_has_its_borders_and_crosses_the_180th_meridian() {
        use Srid::{Cartesian, CartesianIn3d, Wgs84};
        for (srid, p, low, high, is) in [
            (Cartesian, vec![1.0, 1.0], vec![0.0, 0.0], vec![2.0, 2.0], true),
            (Cartesian, vec![0.0, 2.0], vec![0.0, 0.0], vec![2.0, 2.0], true),
            (Cartesian, vec![2.0, 0.0], vec![0.0, 0.0], vec![2.0, 2.0], true),
            (Cartesian, vec![2.1, 1.0], vec![0.0, 0.0], vec![2.0, 2.0], false),
            (Cartesian, vec![1.0, -0.1], vec![0.0, 0.0], vec![2.0, 2.0], false),
            (Cartesian, vec![3.0, 1.0], vec![2.0, 0.0], vec![0.0, 2.0], false),
            (CartesianIn3d, vec![1.0, 1.0, 2.0], vec![0.0, 0.0, 0.0], vec![2.0, 2.0, 2.0], true),
            (CartesianIn3d, vec![1.0, 1.0, 2.1], vec![0.0, 0.0, 0.0], vec![2.0, 2.0, 2.0], false),
            (Wgs84, vec![12.564_59, 55.672_874], vec![12.53, 55.66], vec![12.614, 55.70], true),
            (Wgs84, vec![175.0, 0.0], vec![170.0, -10.0], vec![-170.0, 10.0], true),
            (Wgs84, vec![-175.0, 0.0], vec![170.0, -10.0], vec![-170.0, 10.0], true),
            (Wgs84, vec![-170.0, 10.0], vec![170.0, -10.0], vec![-170.0, 10.0], true),
            (Wgs84, vec![0.0, 0.0], vec![170.0, -10.0], vec![-170.0, 10.0], false),
            (Wgs84, vec![0.0, 0.0], vec![-10.0, 10.0], vec![10.0, -10.0], false),
            (Wgs84, vec![-180.0, 0.0], vec![170.0, -10.0], vec![180.0, 10.0], true),
            (Wgs84, vec![180.0, 0.0], vec![-180.0, -10.0], vec![-170.0, 10.0], true),
        ] {
            let inside = at(srid, &p).within(&at(srid, &low), &at(srid, &high));
            assert_eq!(inside, Some(is), "{p:?} in the box from {low:?} to {high:?}");
        }
    }

    #[test]
    fn a_point_has_a_text_and_a_map() {
        let p = Value::Point(at(Srid::Wgs84, &[12.78, 56.7]));
        let Value::Point(q) = &p else { unreachable!("a point") };
        assert_eq!(q.render(), "point({srid:4326, x:12.78, y:56.7})");
        assert_eq!(at(Srid::CartesianIn3d, &[1.0, 2.0, -3.5]).render(), "point({srid:9157, x:1.0, y:2.0, z:-3.5})");
        assert_eq!(crate::json::to_json(&p), r#"{"crs":"wgs-84","height":null,"latitude":56.7,"longitude":12.78}"#);
        assert_eq!(crate::json::to_json(&Value::Point(at(Srid::Cartesian, &[1.0, 2.0]))), r#"{"crs":"cartesian","x":1.0,"y":2.0,"z":null}"#);
        let space = Value::Point(at(Srid::CartesianIn3d, &[1.0, 2.0, 3.0]));
        assert_eq!(crate::json::to_json(&space), r#"{"crs":"cartesian-3d","x":1.0,"y":2.0,"z":3.0}"#);
        assert_eq!((p.type_name(), p.heap_bytes()), ("point", 0));
        // `point()` makes it of that map again in three dimensions, and in two makes a null.
        for (p, again) in [(&p, false), (&space, true)] {
            let Value::Point(q) = p else { unreachable!("a point") };
            let Value::Map(m) = q.to_map() else { unreachable!("a map") };
            assert_eq!(PointValue::from_map(&m), Ok(again.then_some(*q)));
        }
    }
}
