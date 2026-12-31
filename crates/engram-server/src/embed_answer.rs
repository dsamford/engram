//! What an embedding service answers, read straight into the numbers it holds.
//!
//! No more is held of an answer than was asked for: a vector for each text and
//! one more, so that a service that answers too many is told of by the count,
//! and of each no more coordinates than a vector may have
//! ([`MAX_DIMENSION`]). An answer that goes on past either is refused there,
//! without reading on. What it says beside the numbers is passed over, however
//! long, and nothing of it stands in what is told of a failure. The names it
//! has for what it says, and what stands where a number should, are held as
//! they are read: no more than [`MOST_OF_A_WORD`] of each ([`Words`]).

use std::cell::Cell;
use std::io::{BufReader, Read};

use engram_graph::embed::MAX_DIMENSION;
use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// The most bytes of a name, or of a string or a number that is not passed
/// over: longer than any that is due.
const MOST_OF_A_WORD: usize = 4096;

/// The most lists and objects one inside another, passed over or not: each is
/// remembered until it ends.
const DEEPEST: usize = 128;

/// Why an answer gave no vectors.
#[derive(Debug)]
pub(crate) enum Unread {
    /// It ended before its end, took too long, or was longer than there was
    /// room for.
    BrokeOff(String),
    /// It is no list of vectors: where it stopped being one.
    Another(String),
}

/// How much is read of an answer to a request that failed, to say how long it is.
const MOST_OF_A_FAILURE: u64 = 1 << 20;

/// How long the answer to a request that failed is, and nothing of what it says.
pub(crate) fn length_of(answer: impl Read) -> String {
    match std::io::copy(&mut answer.take(MOST_OF_A_FAILURE + 1), &mut std::io::sink()) {
        Ok(n) if n > MOST_OF_A_FAILURE => format!("more than {MOST_OF_A_FAILURE} byte(s)"),
        Ok(n) => format!("{n} byte(s)"),
        Err(_) => "an answer that broke off".to_string(),
    }
}

/// The vectors in `answer`, to a request of so many `texts`, each with its
/// number: `{"data": [{"index": 0, "embedding": [0.1, 0.2]}]}`. Numbered by
/// nothing, they are in the texts' order.
pub(crate) fn read(answer: impl Read, texts: usize) -> Result<Vec<(usize, Vec<f32>)>, Unread> {
    let (passed_over, too_long) = (Cell::new(false), Cell::new(false));
    let words = Words {
        answer: BufReader::new(answer),
        quoted: false,
        escaped: false,
        long: 0,
        deep: 0,
        passed_over: &passed_over,
        too_long: &too_long,
    };
    let mut json = serde_json::Deserializer::from_reader(words);
    let data = Data {
        texts,
        passed_over: &passed_over,
    };
    let rows = match data.deserialize(&mut json) {
        Ok(rows) => json.end().map(|()| rows),
        Err(e) => Err(e),
    };
    // What the reader says of what it met may repeat it: the place alone.
    rows.map_err(|e| match e.is_io() {
        true if too_long.get() => Unread::Another(format!(
            "no list of numbered vectors: a name or a value in it is longer than {MOST_OF_A_WORD} byte(s), \
             or it is more than {DEEPEST} deep"
        )),
        true => Unread::BrokeOff(e.to_string()),
        false => Unread::Another(format!("no list of numbered vectors, from line {}, column {}", e.line(), e.column())),
    })
}

/// An answer, read no further than [`MOST_OF_A_WORD`] into a string or a
/// number, unless it is passed over: whoever reads one holds it whole.
///
/// It lies between the buffer and the reader of JSON, which takes a byte at a
/// time and no more than it needs, so that what `passed_over` says is said of
/// the byte that is read.
struct Words<'a, R> {
    answer: BufReader<R>,
    /// Inside a string, and there behind a backslash.
    quoted: bool,
    escaped: bool,
    /// How much of the string or the number was read.
    long: usize,
    /// How many lists and objects stand open.
    deep: usize,
    passed_over: &'a Cell<bool>,
    too_long: &'a Cell<bool>,
}

impl<R> Words<'_, R> {
    fn is_too_long(&self) -> std::io::Error {
        self.too_long.set(true);
        std::io::Error::new(std::io::ErrorKind::InvalidData, "a name or a value is too long")
    }
}

impl<R: Read> Read for Words<'_, R> {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        let read = self.answer.read(into)?;
        for byte in &into[..read] {
            let ends = match byte {
                _ if self.escaped => {
                    self.escaped = false;
                    false
                }
                b'\\' if self.quoted => {
                    self.escaped = true;
                    false
                }
                b'"' => {
                    self.quoted = !self.quoted;
                    true
                }
                b',' | b':' | b'[' | b']' | b'{' | b'}' | b' ' | b'\t' | b'\r' | b'\n' => !self.quoted,
                _ => false,
            };
            self.long = if ends { 0 } else { self.long + 1 };
            match byte {
                b'[' | b'{' if !self.quoted => self.deep += 1,
                b']' | b'}' if !self.quoted => self.deep = self.deep.saturating_sub(1),
                _ => {}
            }
            if self.long > MOST_OF_A_WORD && !self.passed_over.get() {
                return Err(self.is_too_long());
            }
            if self.deep > DEEPEST {
                return Err(self.is_too_long());
            }
        }
        Ok(read)
    }
}

/// Pass over what stands next in `map`, however long.
fn pass_over<'de, A: MapAccess<'de>>(map: &mut A, passed_over: &Cell<bool>) -> Result<(), A::Error> {
    passed_over.set(true);
    let passed = map.next_value::<IgnoredAny>();
    passed_over.set(false);
    passed.map(|_| ())
}

/// The object whose `data` holds the vectors of so many texts.
struct Data<'a> {
    texts: usize,
    passed_over: &'a Cell<bool>,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum Key {
    Data,
    #[serde(other)]
    Other,
}

impl<'de> DeserializeSeed<'de> for Data<'_> {
    type Value = Vec<(usize, Vec<f32>)>;

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Self::Value, D::Error> {
        from.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Data<'_> {
    type Value = Vec<(usize, Vec<f32>)>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an object with `data`")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut data = None;
        while let Some(key) = map.next_key::<Key>()? {
            match key {
                Key::Data if data.is_some() => return Err(A::Error::custom("`data` twice")),
                Key::Data => data = Some(map.next_value_seed(Rows(&self))?),
                Key::Other => pass_over(&mut map, self.passed_over)?,
            }
        }
        data.ok_or_else(|| A::Error::custom("no `data`"))
    }
}

/// The list of vectors.
struct Rows<'a>(&'a Data<'a>);

impl<'de> DeserializeSeed<'de> for Rows<'_> {
    type Value = Vec<(usize, Vec<f32>)>;

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Self::Value, D::Error> {
        from.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Rows<'_> {
    type Value = Vec<(usize, Vec<f32>)>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of vectors")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut rows = Vec::new();
        while let Some((number, vector)) = seq.next_element_seed(Row(self.0.passed_over))? {
            if rows.len() > self.0.texts {
                return Err(A::Error::custom("more vectors than texts"));
            }
            let at = rows.len();
            rows.push((number.map_or(at, |n| usize::try_from(n).unwrap_or(usize::MAX)), vector));
        }
        Ok(rows)
    }
}

/// One vector, with its number where it has one.
struct Row<'a>(&'a Cell<bool>);

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum Part {
    Index,
    Embedding,
    #[serde(other)]
    Other,
}

impl<'de> DeserializeSeed<'de> for Row<'_> {
    type Value = (Option<u64>, Vec<f32>);

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Self::Value, D::Error> {
        from.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Row<'_> {
    type Value = (Option<u64>, Vec<f32>);

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an object with `embedding`")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let (mut index, mut embedding) = (None, None);
        while let Some(part) = map.next_key::<Part>()? {
            match part {
                Part::Index if index.is_some() => return Err(A::Error::custom("`index` twice")),
                Part::Index => index = Some(map.next_value::<Number>()?.0),
                Part::Embedding if embedding.is_some() => return Err(A::Error::custom("`embedding` twice")),
                Part::Embedding => embedding = Some(map.next_value::<Numbers>()?.0),
                Part::Other => pass_over(&mut map, self.0)?,
            }
        }
        let embedding = embedding.ok_or_else(|| A::Error::custom("no `embedding`"))?;
        Ok((index.flatten(), embedding))
    }
}

/// A row's number: a whole one, or none.
struct Number(Option<u64>);

impl<'de> Deserialize<'de> for Number {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Number, D::Error> {
        from.deserialize_any(WholeOrNone).map(Number)
    }
}

struct WholeOrNone;

impl<'de> Visitor<'de> for WholeOrNone {
    type Value = Option<u64>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a whole number")
    }

    fn visit_u64<E: Error>(self, n: u64) -> Result<Option<u64>, E> {
        Ok(Some(n))
    }

    fn visit_unit<E: Error>(self) -> Result<Option<u64>, E> {
        Ok(None)
    }
}

/// The coordinates of one vector.
struct Numbers(Vec<f32>);

impl<'de> Deserialize<'de> for Numbers {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Numbers, D::Error> {
        struct Coordinates;
        impl<'de> Visitor<'de> for Coordinates {
            type Value = Numbers;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of numbers")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Numbers, A::Error> {
                let mut numbers = Vec::new();
                while let Some(x) = seq.next_element::<f64>()? {
                    if numbers.len() == MAX_DIMENSION {
                        return Err(A::Error::custom("more coordinates than a vector may have"));
                    }
                    numbers.push(x as f32);
                }
                Ok(Numbers(numbers))
            }
        }
        from.deserialize_seq(Coordinates)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `before`, and then `again` a million times over; counts what was read.
    struct Endless<'a> {
        before: &'a [u8],
        again: &'a [u8],
        read: &'a mut usize,
    }

    impl Read for Endless<'_> {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            let at = *self.read;
            if at > 1_000_000 * self.again.len() {
                return Err(std::io::Error::other("nobody stopped reading"));
            }
            for (i, b) in into.iter_mut().enumerate() {
                let at = at + i;
                *b = *self.before.get(at).unwrap_or_else(|| &self.again[(at - self.before.len()) % self.again.len()]);
            }
            *self.read += into.len();
            Ok(into.len())
        }
    }

    #[test]
    fn an_answer_without_an_end_is_refused_where_it_passes_what_was_asked_for() {
        for (before, again) in [
            (&b"{\"data\": [{\"embedding\": ["[..], &b"1.5, "[..]),
            (&b"{\"data\": ["[..], &b"{\"index\": 0, \"embedding\": [1]}, "[..]),
        ] {
            let mut count = 0;
            let refused = read(Endless { before, again, read: &mut count }, 3).expect_err("it has no end");
            assert!(matches!(refused, Unread::Another(_)), "an answer was read on past what was asked for: {refused:?}");
            assert!(count < 100_000, "an answer was read on past what was asked for: {count} bytes");
        }
    }

    #[test]
    fn a_string_without_an_end_is_refused_where_none_that_long_is_due() {
        for before in [
            &b"{\""[..],
            b"\"",
            b"{\"data\": \"",
            b"{\"data\": [\"",
            b"{\"data\": [{\"",
            b"{\"data\": [{\"index\": \"",
            b"{\"data\": [{\"embedding\": \"",
            b"{\"data\": [{\"embedding\": [\"",
        ] {
            let mut count = 0;
            let refused = read(Endless { before, again: b"\\\" said, ", read: &mut count }, 3).expect_err("it has no end");
            assert!(count < 100_000, "a string was read on past what may be due: {count} bytes");
            let why = match refused {
                Unread::Another(why) => why,
                Unread::BrokeOff(why) => panic!("told as an answer that broke off: {why}"),
            };
            assert!(!why.contains("said"), "what a service said was repeated: {why}");
        }
    }

    #[test]
    fn digits_and_lists_without_an_end_are_refused_too() {
        for (before, again) in [(&b"{\"data\": [{\"embedding\": [0."[..], b"01"), (b"{\"usage\": ", b"[[")] {
            let mut count = 0;
            let refused = read(Endless { before, again, read: &mut count }, 3).expect_err("it has no end");
            assert!(count < 100_000, "digits or lists without an end were read on: {count} bytes");
            assert!(matches!(refused, Unread::Another(_)), "told as an answer that broke off: {refused:?}");
        }
    }

    #[test]
    fn what_is_passed_over_may_be_as_long_as_it_likes() {
        let long = "a \\\" ".repeat(MOST_OF_A_WORD);
        let said = format!(
            "{{\"model\": \"{long}\", \"data\": [{{\"text\": [\"{long}\"], \"embedding\": [1]}}], \"usage\": {{\"{long}\": 1}}}}"
        );
        assert_eq!(read(said.as_bytes(), 1).expect("a vector"), [(0, vec![1.0])]);
        // And what comes after is held to its bound again.
        let after = format!("{{\"model\": \"{long}\", \"{long}\": 1}}");
        assert!(matches!(read(after.as_bytes(), 1), Err(Unread::Another(why)) if why.contains("longer than 4096")));
        // The longest name there may be.
        let name = "n".repeat(MOST_OF_A_WORD);
        assert!(read(format!("{{\"{name}\": 1, \"data\": []}}").as_bytes(), 1).is_ok());
    }

    #[test]
    fn the_vectors_are_read_with_their_numbers_and_what_is_beside_them_is_passed_over() {
        let said = r#"{"object": "list", "data": [{"object": "x", "index": 1, "embedding": [1, -2.5e-1]},
                       {"embedding": [3], "index": null}], "usage": {"data": [[]]}}"#;
        assert_eq!(read(said.as_bytes(), 2).expect("vectors"), [(1, vec![1.0, -0.25]), (1, vec![3.0])]);
        let full = format!("{{\"data\": [{{\"embedding\": {:?}}}]}}", vec![0.5; MAX_DIMENSION]);
        assert_eq!(read(full.as_bytes(), 1).expect("the longest there may be")[0].1.len(), MAX_DIMENSION);
    }

    /// As services send it: with all they say beside the vectors, before them
    /// and after, on one line or on many.
    #[test]
    fn a_whole_answer_is_read_in_every_order_and_spacing() {
        let (one, two) = ([0.0, 0.70710677, -0.5], [1.0, 0.0, 1e-7]);
        let rows = [
            format!("[{{\"index\": 0, \"embedding\": {one:?}}}, {{\"index\": 1, \"embedding\": {two:?}}}]"),
            format!(
                "[{{\"object\":\"embedding\",\"embedding\":{one:?},\"index\":0}},{{\"object\":\"embedding\",\"embedding\":{two:?},\"index\":1}}]"
            ),
            format!("[\n    {{\n      \"embedding\": {one:#?},\n      \"index\": 0\n    }},\n    {{\n      \"index\": 1,\n      \"embedding\": {two:#?}\n    }}\n  ]\n")
                .replace(",\n]", "\n]"),
        ];
        for rows in rows {
            for said in [
                format!("{{\"data\": {rows}}}"),
                format!("{{\"object\":\"list\",\"data\":{rows},\"model\":\"m\",\"usage\":{{\"prompt_tokens\":8,\"total_tokens\":8}}}}"),
                format!("{{\n  \"id\": \"a\",\n  \"created\": 1,\n  \"usage\": {{\"details\": null}},\n  \"model\": \"m\",\n  \"data\": {rows}}}\n"),
            ] {
                let read = read(said.as_bytes(), 2).unwrap_or_else(|e| panic!("{e:?}: {said}"));
                assert_eq!(read, [(0, one.map(|x| x as f32).to_vec()), (1, two.map(|x| x as f32).to_vec())], "{said}");
            }
        }
    }

    #[test]
    fn what_is_no_list_of_vectors_is_refused_and_not_repeated() {
        for said in [
            "",
            "hunter2",
            r#"{"error": "hunter2"}"#,
            r#"{"data": "hunter2"}"#,
            r#"{"data": [{"index": "hunter2", "embedding": [1]}]}"#,
            r#"{"data": [{"index": 0.5, "embedding": [1]}]}"#,
            r#"{"data": [{"index": -1, "embedding": [1]}]}"#,
            r#"{"data": [{"embedding": ["hunter2"]}]}"#,
            r#"{"data": [{"embedding": [null]}]}"#,
            r#"{"data": [{"hunter2": 1}]}"#,
            r#"{"data": [{"index": 0, "index": 0, "embedding": [1]}]}"#,
            r#"{"data": [{"embedding": [1], "embedding": [1]}]}"#,
            r#"{"data": []} hunter2"#,
            r#"{"data": [], "data": []}"#,
        ] {
            match read(said.as_bytes(), 1) {
                Err(Unread::Another(why)) => assert!(!why.contains("hunter2"), "what a service said was repeated: {why}"),
                other => panic!("{said}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_failures_answer_is_told_by_its_length() {
        assert_eq!(length_of(&b"hunter2"[..]), "7 byte(s)");
        assert_eq!(length_of(std::io::repeat(b'x')), "more than 1048576 byte(s)");
    }
}
