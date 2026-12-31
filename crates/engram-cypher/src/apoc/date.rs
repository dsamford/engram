//! `apoc.date.format(time, unit, format, timezone)` and `apoc.date.parse(text, unit, format, timezone)`: a count since
//! the epoch as a text and back, by a pattern of `java.text.SimpleDateFormat`, in English.
//!
//! Letters: `G y M L d D E u a H k K h m s S z Z X`. Refused by name: `Y w W F`, whose weeks are a matter of the
//! server's own country in Java. A year before 1582 is counted by today's calendar all the way back, where Java
//! changes to the Julian one. A time zone nobody knows is refused, where Java takes it for UTC in silence.

use super::refused;
use crate::eval::{EvalError, zone_offset_at_instant};
use crate::temporal::{ZoneProvider, civil_from_days, days_from_civil};
use crate::value::Value;

const DEFAULT: &str = "yyyy-MM-dd HH:mm:ss";
const DAY_MS: i64 = 86_400_000;
const MONTHS: [&str; 12] =
    ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const DAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
/// The furthest year either way whose days are counted: past what milliseconds since the epoch can say, 292 million
/// years.
const YEAR_MAX: u64 = 300_000_000;
/// The most characters of a pattern, and of one letter in a row.
const PATTERN_MAX: usize = 1000;
const ROW_MAX: usize = 64;

/// What a call knows beside its arguments: the statement's clock and an embedder's zones.
#[derive(Clone, Copy)]
pub(crate) struct Around<'a> {
    pub(crate) now_ms: Option<i64>,
    pub(crate) zones: Option<&'a dyn ZoneProvider>,
}

enum Piece {
    Text(char),
    Field(char, usize),
}

fn is_a_number(p: &Piece) -> bool {
    matches!(p, Piece::Field('y' | 'd' | 'D' | 'u' | 'H' | 'k' | 'K' | 'h' | 'm' | 's' | 'S', _) | Piece::Field('M' | 'L', 1 | 2))
}

fn pieces(name: &str, pattern: &str) -> Result<Vec<Piece>, EvalError> {
    if pattern.chars().count() > PATTERN_MAX {
        return Err(refused(name, format!("takes a format of at most {PATTERN_MAX} characters")));
    }
    let mut out: Vec<Piece> = Vec::new();
    let mut chars = pattern.chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        if c == '\'' {
            if chars.peek() == Some(&'\'') {
                chars.next();
                out.push(Piece::Text('\''));
            } else {
                quoted = !quoted;
            }
        } else if quoted || !c.is_ascii_alphabetic() {
            out.push(Piece::Text(c));
        } else {
            let mut n = 1;
            while chars.peek() == Some(&c) {
                chars.next();
                n += 1;
            }
            match c {
                'G' | 'y' | 'M' | 'L' | 'd' | 'D' | 'E' | 'u' | 'a' | 'H' | 'k' | 'K' | 'h' | 'm' | 's' | 'S' | 'z' | 'Z' if n <= ROW_MAX => {}
                'X' if n <= 3 => {}
                'Y' | 'w' | 'W' | 'F' => return Err(refused(name, format!("takes no `{c}` in its format: how weeks are counted is the country's"))),
                _ => return Err(refused(name, format!("has no letter `{c}` of that length in a format: text goes between two '"))),
            }
            out.push(Piece::Field(c, n));
        }
    }
    if quoted {
        return Err(refused(name, "takes a format whose quotes are closed"));
    }
    Ok(out)
}

fn unit(name: &str, v: Option<&Value>) -> Result<i64, EvalError> {
    let word = match v {
        None | Some(Value::Null) => return Ok(1),
        Some(Value::Str(s)) => s.to_lowercase(),
        Some(other) => return Err(refused(name, format!("takes a string for its unit, got {}", other.type_name()))),
    };
    Ok(match word.as_str() {
        "ms" | "milli" | "millis" | "milliseconds" => 1,
        "s" | "second" | "seconds" => 1_000,
        "m" | "minute" | "minutes" => 60_000,
        "h" | "hour" | "hours" => 3_600_000,
        "d" | "day" | "days" => DAY_MS,
        _ => return Err(refused(name, "takes one of the units ms, s, m, h and d")),
    })
}

fn string<'a>(name: &str, v: Option<&'a Value>) -> Result<&'a str, EvalError> {
    match v {
        None | Some(Value::Null) => Ok(""),
        Some(Value::Str(s)) => Ok(s),
        Some(other) => Err(refused(name, format!("takes strings after its time, got {}", other.type_name()))),
    }
}

enum Zone<'a> {
    Fixed(i32),
    Named(&'a str),
}

/// `+hh`, `+hhmm`, `+hh:mm` and their like at the start of `s`, in seconds, and how long it is.
fn offset(s: &str) -> Option<(i32, usize)> {
    let sign = match s.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let number = |from: usize, most: usize| {
        let n = s.bytes().skip(from).take(most).take_while(u8::is_ascii_digit).count();
        (n > 0).then(|| (s[from..from + n].parse::<i32>().unwrap_or(0), from + n))
    };
    let (hours, mut end) = number(1, 2)?;
    let minutes_from = if s.as_bytes().get(end) == Some(&b':') { end + 1 } else { end };
    let mut minutes = 0;
    if let Some((m, to)) = number(minutes_from, 2).filter(|(_, to)| to - minutes_from == 2) {
        (minutes, end) = (m, to);
    }
    (hours < 24 && minutes < 60).then_some((sign * (hours * 3600 + minutes * 60), end))
}

fn zone<'a>(name: &str, text: &'a str, around: Around<'_>) -> Result<Zone<'a>, EvalError> {
    if matches!(text, "" | "UTC" | "GMT" | "Z") {
        return Ok(Zone::Fixed(0));
    }
    if let Some(rest) = text.strip_prefix("GMT") {
        if let Some((seconds, _)) = offset(rest).filter(|(_, end)| *end == rest.len()) {
            return Ok(Zone::Fixed(seconds));
        }
    }
    let z = Zone::Named(text);
    match offset_at(&z, 0, around) {
        Some(_) => Ok(z),
        None => Err(refused(name, "does not know that time zone: it takes a name such as Europe/Paris, or GMT+02:00")),
    }
}

/// The offset of `z` at an instant.
fn offset_at(z: &Zone<'_>, seconds: i64, around: Around<'_>) -> Option<i32> {
    match z {
        Zone::Fixed(o) => Some(*o),
        Zone::Named(id) => crate::eval::zone_at_instant(id, seconds, around.zones),
    }
}

/// The instant of a wall clock in `z`, in seconds: of one the zone has twice the later, and of one it skips the clock
/// as it goes on, as `java.util.Calendar` has both.
fn instant_of(z: &Zone<'_>, wall: i64, around: Around<'_>) -> Option<i64> {
    match z {
        Zone::Fixed(o) => wall.checked_sub(i64::from(*o)),
        Zone::Named(id) => {
            let after = zone_offset_at_instant(id, wall.saturating_add(86_400));
            crate::eval::wall_in_zone(id, wall, after, around.zones).map(|(instant, _)| instant)
        }
    }
}

fn written(offset: i32, colon: bool, minutes: bool) -> String {
    let (sign, n) = if offset < 0 { ('-', -offset) } else { ('+', offset) };
    match (minutes, colon) {
        (false, _) => format!("{sign}{:02}", n / 3600),
        (true, false) => format!("{sign}{:02}{:02}", n / 3600, n / 60 % 60),
        (true, true) => format!("{sign}{:02}:{:02}", n / 3600, n / 60 % 60),
    }
}

pub(super) fn format(name: &str, args: &[Value], around: Around<'_>) -> Result<Value, EvalError> {
    let time = match &args[0] {
        Value::Null => return Ok(Value::Null),
        Value::Int(n) => *n,
        other => return Err(refused(name, format!("takes an integer, got {}", other.type_name()))),
    };
    let ms = time.saturating_mul(unit(name, args.get(1))?);
    let pattern = string(name, args.get(2))?;
    let pieces = pieces(name, if pattern.is_empty() { DEFAULT } else { pattern })?;
    let z = zone(name, string(name, args.get(3))?, around)?;
    let offset = offset_at(&z, ms.div_euclid(1000), around).ok_or_else(|| refused(name, "is given a time its zone does not reach"))?;
    let local = i128::from(ms) + i128::from(offset) * 1000;
    let (days, of_day) = (local.div_euclid(i128::from(DAY_MS)) as i64, local.rem_euclid(i128::from(DAY_MS)) as i64);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second, milli) = (of_day / 3_600_000, of_day / 60_000 % 60, of_day / 1000 % 60, of_day % 1000);
    let weekday = (days + 3).rem_euclid(7) as usize;
    let of_era = if year > 0 { year } else { 1 - year };
    let mut out = String::new();
    for p in &pieces {
        let (c, n) = match p {
            Piece::Text(c) => {
                out.push(*c);
                continue;
            }
            Piece::Field(c, n) => (*c, *n),
        };
        let number = |v: i64| format!("{v:0n$}");
        let named = |word: &str| if n >= 4 { word.to_string() } else { word[..3].to_string() };
        let twelve = hour % 12;
        out += &match c {
            'G' => (if year > 0 { "AD" } else { "BC" }).to_string(),
            'y' if n == 2 => format!("{:02}", of_era % 100),
            'y' => number(of_era),
            'M' | 'L' if n >= 3 => named(MONTHS[month as usize - 1]),
            'M' | 'L' => number(i64::from(month)),
            'd' => number(i64::from(day)),
            'D' => number(days - days_from_civil(year, 1, 1) + 1),
            'E' => named(DAYS[weekday]),
            'u' => number(weekday as i64 + 1),
            'a' => (if hour < 12 { "AM" } else { "PM" }).to_string(),
            'H' => number(hour),
            'k' => number(if hour == 0 { 24 } else { hour }),
            'K' => number(twelve),
            'h' => number(if twelve == 0 { 12 } else { twelve }),
            'm' => number(minute),
            's' => number(second),
            'S' => number(milli),
            'Z' => written(offset, false, true),
            'X' if offset == 0 => "Z".to_string(),
            'X' => written(offset, n == 3, n > 1),
            // Java has a name for each zone; two of them are nobody's own.
            'z' if n < 4 && offset == 0 && matches!(z, Zone::Fixed(_)) => "UTC".to_string(),
            'z' if n < 4 && matches!(z, Zone::Fixed(_)) => format!("GMT{}", written(offset, true, true)),
            _ => return Err(refused(name, "has no names of time zones to write by `z`: write the offset by `Z` or `XXX`")),
        };
    }
    Ok(Value::Str(out))
}

/// What a text said, field by field.
#[derive(Default)]
struct Said {
    year: Option<i64>,
    /// The year is the one a hundred years of two digits begin and end in: which end, the whole date says.
    at_an_end: bool,
    before_christ: bool,
    month: Option<i64>,
    day: Option<i64>,
    day_of_year: Option<i64>,
    hour: i64,
    twelve: Option<i64>,
    afternoon: bool,
    minute: i64,
    second: i64,
    milli: i64,
    offset: Option<i32>,
}

pub(super) fn parse(name: &str, args: &[Value], around: Around<'_>) -> Result<Value, EvalError> {
    let text = match &args[0] {
        Value::Null => return Ok(Value::Null),
        Value::Str(s) if s.trim().is_empty() => return Ok(Value::Null),
        Value::Str(s) => s.as_str(),
        other => return Err(refused(name, format!("takes a string, got {}", other.type_name()))),
    };
    let per = unit(name, args.get(1))?;
    let pattern = string(name, args.get(2))?;
    let pieces = pieces(name, if pattern.is_empty() { DEFAULT } else { pattern })?;
    let z = zone(name, string(name, args.get(3))?, around)?;
    let said = read(name, text, &pieces, around)?;
    let wrong = || refused(name, "is given a date out of its bounds");
    // A field past its end goes on into the next, as Java's does: a 13th month is the next January.
    let month = said.month.unwrap_or(1) - 1;
    // The year is held to its bound once the months are in it: a count of days is made of it next.
    let first = |y: i64, m: i64| {
        let y = y.checked_add(m.div_euclid(12)).filter(|y| y.unsigned_abs() <= YEAR_MAX)?;
        Some(days_from_civil(y, m.rem_euclid(12) as u32 + 1, 1))
    };
    let in_year = |year: i64| {
        let year = if said.before_christ { 1 - year } else { year };
        let day = match (said.day, said.month, said.day_of_year) {
            (None, None, Some(n)) => first(year, 0).and_then(|d| d.checked_add(n - 1)),
            (d, ..) => first(year, month).and_then(|first| first.checked_add(d.unwrap_or(1) - 1)),
        };
        let hour = said.twelve.map_or(said.hour, |h| h + if said.afternoon { 12 } else { 0 });
        let wall = i128::from(day?) * 86_400 + i128::from(hour) * 3600 + i128::from(said.minute) * 60 + i128::from(said.second);
        let wall = i64::try_from(wall + i128::from(said.milli.div_euclid(1000))).ok()?;
        let seconds = match said.offset {
            Some(o) => wall.checked_sub(i64::from(o)),
            None => instant_of(&z, wall, around),
        };
        seconds
            .and_then(|s| s.checked_mul(1000)?.checked_add(said.milli.rem_euclid(1000)))
            .filter(|ms| ms.unsigned_abs() < 9_000_000_000_000_000_000)
    };
    let year = said.year.unwrap_or(1970);
    let mut ms = in_year(year).ok_or_else(wrong)?;
    if said.at_an_end && ms < the_hundred_years_begin(clock(name, around)?) {
        ms = in_year(year + 100).ok_or_else(wrong)?;
    }
    // Toward zero, as Java's TimeUnit converts.
    Ok(Value::Int(ms / per))
}

/// Read `text` by `pieces`. What stands after it is passed over, as Java passes over it.
fn read(name: &str, text: &str, pieces: &[Piece], around: Around<'_>) -> Result<Said, EvalError> {
    // The text itself stays out of the refusal: it's a value.
    let unlike = || refused(name, "is given a text that is not in its format");
    let mut said = Said::default();
    let mut rest = text;
    for (i, p) in pieces.iter().enumerate() {
        let (c, n) = match p {
            Piece::Text(c) => {
                rest = rest.strip_prefix(*c).ok_or_else(unlike)?;
                continue;
            }
            Piece::Field(c, n) => (*c, *n),
        };
        rest = rest.trim_start_matches([' ', '\t']);
        if is_a_number(p) {
            // Beside another number it takes its own length, and else all the digits there are.
            let most = if pieces.get(i + 1).is_some_and(is_a_number) { n } else { 18 };
            let signed = usize::from(rest.starts_with('-'));
            let digits = rest.bytes().skip(signed).take(most).take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return Err(unlike());
            }
            let v: i64 = rest[..signed + digits].parse().map_err(|_| unlike())?;
            rest = &rest[signed + digits..];
            match c {
                'y' if n <= 2 && digits == 2 && signed == 0 => {
                    let begins = civil_from_days(clock(name, around)?.div_euclid(DAY_MS)).0 - 80;
                    let year = begins - begins.rem_euclid(100) + v;
                    said.year = Some(if year < begins { year + 100 } else { year });
                    said.at_an_end = year == begins;
                }
                'y' => (said.year, said.at_an_end) = (Some(v), false),
                'M' | 'L' => said.month = Some(v),
                'd' => said.day = Some(v),
                'D' => said.day_of_year = Some(v),
                'H' => said.hour = v,
                'k' => said.hour = if v == 24 { 0 } else { v },
                'K' => said.twelve = Some(v),
                'h' => said.twelve = Some(if v == 12 { 0 } else { v }),
                'm' => said.minute = v,
                's' => said.second = v,
                'S' => said.milli = v,
                _ => {}
            }
            continue;
        }
        let mut word = |words: &[&str]| -> Option<usize> {
            // The whole name before the short one, which begins it.
            for short in [false, true] {
                for (i, w) in words.iter().enumerate() {
                    let w: &str = if short { &w[..w.len().min(3)] } else { w };
                    if rest.get(..w.len()).is_some_and(|t| t.eq_ignore_ascii_case(w)) {
                        rest = &rest[w.len()..];
                        return Some(i);
                    }
                }
            }
            None
        };
        match c {
            'M' | 'L' => said.month = Some(word(&MONTHS).ok_or_else(unlike)? as i64 + 1),
            'E' => {
                word(&DAYS).ok_or_else(unlike)?;
            }
            'a' => said.afternoon = word(&["AM", "PM"]).ok_or_else(unlike)? == 1,
            'G' => said.before_christ = word(&["AD", "BC"]).ok_or_else(unlike)? == 1,
            _ => {
                let named = c != 'X' && word(&["UTC", "GMT"]).is_some();
                let zulu = c == 'X' && rest.starts_with('Z');
                said.offset = Some(match offset(rest) {
                    Some((seconds, end)) => {
                        rest = &rest[end..];
                        seconds
                    }
                    None if zulu => {
                        rest = &rest[1..];
                        0
                    }
                    None if named => 0,
                    None => return Err(unlike()),
                });
            }
        }
    }
    Ok(said)
}

/// The statement's clock, which a year of two digits is read by.
fn clock(name: &str, around: Around<'_>) -> Result<i64, EvalError> {
    around.now_ms.ok_or_else(|| refused(name, "needs a clock to read a year of two digits"))
}

/// The moment the hundred years of two digits begin: eighty years before `now`, to the millisecond, in UTC. From a 29
/// February it is the 28th where that year has no 29th, as Java's calendar counts.
fn the_hundred_years_begin(now: i64) -> i64 {
    let (y, m, d) = civil_from_days(now.div_euclid(DAY_MS));
    let y = y - 80;
    let no_such_day = (m, d) == (2, 29) && days_from_civil(y, 2, 29) == days_from_civil(y, 3, 1);
    days_from_civil(y, m, if no_such_day { 28 } else { d }) * DAY_MS + now.rem_euclid(DAY_MS)
}
