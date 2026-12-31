//! What `LOAD CSV` makes of a file's bytes: its records, by Neo4j's rules.
//!
//! THE CASES MARKED "theirs" are Neo4j's own, from its
//! `BufferedCharSeekerTest` (release/5.26.0), under the settings LOAD CSV
//! reads with; the others are what its source says, read and not measured.
//! The rules were also held against a small port of that reader on 400,000
//! random texts, with no difference: the port and the reader here are one
//! person's reading, so that shows no more than that it was followed.

use engram_cypher::Value;
use engram_cypher::csv::{
    CsvFault, CsvFaultKind, CsvHeaders, CsvReader, CsvStep, HEADER_BYTES_MAX, RECORD_BYTES_MAX, RECORD_FIELDS_MAX, may_part_fields,
};

type Fields = Vec<Option<String>>;

/// Every record of `text`, which comes in pieces of `cut` bytes.
fn records(text: &[u8], delimiter: char, cut: usize) -> Result<Vec<Fields>, CsvFault> {
    let mut reader = CsvReader::new(delimiter).expect("a delimiter");
    let mut out = Vec::new();
    let mut pieces = text.chunks(cut.max(1)).peekable();
    loop {
        let mut piece = pieces.next().unwrap_or_default();
        let last = pieces.peek().is_none();
        loop {
            match reader.read(&mut piece, last)? {
                CsvStep::Record => out.push(reader.record().fields().map(|f| f.map(str::to_string)).collect()),
                CsvStep::More => {
                    assert!(piece.is_empty() && !last, "it asks for more with some left, or at the end");
                    break;
                }
                CsvStep::End => return Ok(out),
            }
        }
    }
}

/// A record written short: `~` is a field that is null.
fn fields(written: &[&str]) -> Fields {
    written.iter().map(|f| (*f != "~").then(|| f.to_string())).collect()
}

const CASES: &[(&str, char, &str, &[&[&str]])] = &[
    ("theirs: lines", '\t', "1\t2\t3\n4\t5\t6\n", &[&["1", "2", "3"], &["4", "5", "6"]]),
    (
        "theirs: every line's end",
        ',',
        "here,comes,Windows\r\nand,it,has\rother,line,endings",
        &[&["here", "comes", "Windows"], &["and", "it", "has"], &["other", "line", "endings"]],
    ),
    ("theirs: an empty value", ',', "1,,3,4", &[&["1", "~", "3", "4"]]),
    (
        "theirs: an empty last value",
        ',',
        "one,two,three,\nuno,dos,tres,",
        &[&["one", "two", "three", "~"], &["uno", "dos", "tres", "~"]],
    ),
    ("theirs: a quoted empty value", ',', "\"\",,\"\"", &[&["", "~", ""]]),
    ("theirs: and a line's end after", ',', "\"\",\r\n", &[&["", "~"]]),
    ("theirs: empty lines", ',', "one,two,three\n\n\nfour,five,six", &[&["one", "two", "three"], &["four", "five", "six"]]),
    (
        "theirs: characters of four bytes",
        '\t',
        "v\u{10000}lue one\t\"v\u{10401}lue two\"\tv\u{11003}lue three",
        &[&["v\u{10000}lue one", "v\u{10401}lue two", "v\u{11003}lue three"]],
    ),
    ("theirs: a delimiter in quotes", '\t', "value one\t\"value\ttwo\"\tvalue three", &[&["value one", "value\ttwo", "value three"]]),
    ("theirs: a line's end in quotes", '\t', "value one\t\"value\ntwo\"\tvalue three", &[&["value one", "value\ntwo", "value three"]]),
    (
        "theirs: two quotes",
        '\t',
        "\"value \"\"one\"\"\"\t\"\"\"value\"\" two\"\t\"va\"\"lue\"\" three\"",
        &[&["value \"one\"", "\"value\" two", "va\"lue\" three"]],
    ),
    (
        "theirs: a backslash and a quote",
        '\t',
        "\"value \\\"one\\\"\"\t\"\\\"value\\\" two\"\t\"va\\\"lue\\\" three\"",
        &[&["value \"one\"", "\"value\" two", "va\"lue\" three"]],
    ),
    (
        "theirs: quotes in the middle",
        ',',
        "one,two\",th\"ree\nfour,five,s\"ix",
        &[&["one", "two\"", "th\"ree"], &["four", "five", "s\"ix"]],
    ),
    ("theirs: nothing", ',', "", &[]),
    ("theirs: a quote alone, and a backslash before text", ',', "4,\"\"\"\",\"f\\oo\"", &[&["4", "\"", "f\\oo"]]),
    ("lines alone", ',', "\n\r\n\r\r", &[]),
    ("two backslashes in quotes are one", ',', "\"a\\\\\",\"b\\\\\\\"c\"", &[&["a\\", "b\\\"c"]]),
    ("a backslash with no quotes about it is text", ',', "a\\\\b,\\\"c", &[&["a\\\\b", "\\\"c"]]),
    ("nothing is trimmed, and a space before a quote makes it text", ',', " a , \"b\" ", &[&[" a ", " \"b\" "]]),
    ("a line of a space is a record", ',', "a\n \nb", &[&["a"], &[" "], &["b"]]),
    ("a line of a quoted empty field is one", ',', "a\n\"\"\nb", &[&["a"], &[""], &["b"]]),
    ("a delimiter alone is two fields", ',', ",\n,", &[&["~", "~"], &["~", "~"]]),
    ("records of other lengths", ',', "a,b\nc\nd,e,f\n", &[&["a", "b"], &["c"], &["d", "e", "f"]]),
    ("a delimiter of two bytes", '\u{A6}', "a\u{A6}\"b\"\u{A6}\nc\u{E6}\u{A6}d", &[&["a", "b", "~"], &["c\u{E6}", "d"]]),
    ("one of four", '\u{1F9FE}', "a\u{1F9FE}\"b\u{1F9FE}\"\u{1F9FE}c", &[&["a", "b\u{1F9FE}", "c"]]),
    ("a formula and a number are text", ',', "=1+1,007,true", &[&["=1+1", "007", "true"]]),
    ("a NUL is text", ',', "a\0b,c", &[&["a\0b", "c"]]),
];

#[test]
fn the_fields_are_neo4js() {
    for (what, delimiter, text, want) in CASES {
        let want: Vec<Fields> = want.iter().map(|r| fields(r)).collect();
        assert_eq!(records(text.as_bytes(), *delimiter, usize::MAX), Ok(want), "{what}: {text:?}");
    }
}

#[test]
fn the_pieces_a_file_comes_in_change_nothing() {
    for (what, delimiter, text, _) in CASES {
        let text = format!("\u{FEFF}{text}");
        let whole = records(text.as_bytes(), *delimiter, usize::MAX);
        for cut in 1..text.len() {
            assert_eq!(records(text.as_bytes(), *delimiter, cut), whole, "{what}, cut at {cut}");
        }
    }
    for text in [&b"a,\"b"[..], b"\"a\"b", b"a,\xE2\x82", b"\xEF\xBBa", b"\"a\"\xC2"] {
        let whole = records(text, ',', usize::MAX);
        assert!(whole.is_err(), "{text:?}");
        for cut in 1..text.len() {
            assert_eq!(records(text, ',', cut), whole, "{text:?}, cut at {cut}");
        }
    }
}

#[test]
fn a_byte_order_mark_is_no_text() {
    for cut in [1, 2, 3, 4, 100] {
        assert_eq!(records("\u{FEFF}\"a\",b".as_bytes(), ',', cut), Ok(vec![fields(&["a", "b"])]), "a mark, cut at {cut}");
        assert_eq!(records("\u{FEFF}".as_bytes(), ',', cut), Ok(vec![]), "a mark alone, cut at {cut}");
        // One further on is a character as any other.
        assert_eq!(records("a,\u{FEFF}b".as_bytes(), ',', cut), Ok(vec![fields(&["a", "\u{FEFF}b"])]), "cut at {cut}");
    }
}

/// A fault names its line and its kind. What the file says is not in it.
#[test]
fn a_fault_is_told_with_its_line() {
    use CsvFaultKind::{NotUtf8, TextAfterQuote, UnclosedQuote};
    let cases: [(&[u8], u64, CsvFaultKind); 8] = [
        (b"a\nb,\"secret\nmore\nand more", 2, UnclosedQuote),
        (b"a\r\nb\r\n\"secret\\\"", 3, UnclosedQuote),
        (b"a\r\r\"secret\"s,b", 3, TextAfterQuote),
        (b"\"two\nlines\" ,b", 2, TextAfterQuote),
        (b"a\nsecret\xFF,b", 2, NotUtf8),
        // Two halves of one character are not UTF-8 in two fields.
        (b"\xE2,\x82\xAC", 1, NotUtf8),
        // As another file's encoding looks here.
        (b"\xFF\xFEs\0e\0", 1, NotUtf8),
        (b"\x1F\x8B\x08\0", 1, NotUtf8),
    ];
    for (text, line, kind) in cases {
        let fault = records(text, ',', usize::MAX).expect_err("a fault");
        assert_eq!(fault, CsvFault { line, kind }, "{text:?}");
        let says = fault.to_string();
        assert!(says.starts_with(&format!("line {line}: ")) && !says.contains("secret"), "{says}");
    }
}

/// An open quote costs a record's worth of memory, however long the file is.
#[test]
fn a_quote_never_closed_costs_one_records_worth() {
    let piece = vec![b'x'; 64 * 1024];
    let mut reader = CsvReader::new(',').expect("a delimiter");
    assert_eq!(reader.read(&mut &b"a\n\""[..], false), Ok(CsvStep::Record));
    assert_eq!(reader.read(&mut &b"\""[..], false), Ok(CsvStep::More));
    let mut fed = 0;
    let fault = loop {
        match reader.read(&mut &piece[..], false) {
            Ok(step) => assert_eq!(step, CsvStep::More),
            Err(fault) => break fault,
        }
        fed += piece.len();
        assert!(fed <= 2 * RECORD_BYTES_MAX, "{fed} bytes of one record are held");
    };
    assert_eq!(fault, CsvFault { line: 2, kind: CsvFaultKind::RecordTooLong });
    assert!(reader.held() <= 2 * RECORD_BYTES_MAX + 4096, "{} bytes are held", reader.held());
}

#[test]
fn a_record_and_its_headers_have_bounds() {
    let commas = |n: usize| vec![b','; n];
    let whole = records(&commas(RECORD_FIELDS_MAX - 1), ',', usize::MAX).expect("as many as it may have");
    assert_eq!(whole[0].len(), RECORD_FIELDS_MAX);
    let fault = records(&commas(RECORD_FIELDS_MAX), ',', usize::MAX).expect_err("one more");
    assert_eq!(fault.kind, CsvFaultKind::TooManyFields);
    let headers = |n: usize| {
        let mut reader = CsvReader::new(',').expect("a delimiter");
        let text = vec![b'h'; n];
        assert_eq!(reader.read(&mut &text[..], true), Ok(CsvStep::Record));
        CsvHeaders::of(reader.record()).map(|h| h.len())
    };
    assert_eq!(headers(HEADER_BYTES_MAX), Ok(1));
    assert_eq!(headers(HEADER_BYTES_MAX + 1), Err(CsvFault { line: 1, kind: CsvFaultKind::HeadersTooLong }));
}

/// A row's value: a list without headers, a map with them.
#[test]
fn a_record_is_a_list_or_a_map_by_its_headers() {
    let text = |s: &str| Value::Str(s.to_string());
    let mut reader = CsvReader::new(',').expect("a delimiter");
    let mut file = &b"id,name,,name\n1,Ada,x,Lovelace\n2,\n3,\"\",y,z,over\n"[..];
    assert_eq!(reader.read(&mut file, true), Ok(CsvStep::Record));
    let headers = CsvHeaders::of(reader.record()).expect("headers");
    assert_eq!(headers.len(), 3, "two alike are one key");
    let mut rows = Vec::new();
    while reader.read(&mut file, true) == Ok(CsvStep::Record) {
        rows.push((reader.record().as_list(), headers.as_map(reader.record())));
    }
    let map = |id: &str, gap: Value, name: Value| {
        Value::Map([("id".to_string(), text(id)), (String::new(), gap), ("name".to_string(), name)].into())
    };
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].0, Value::List(vec![text("1"), text("Ada"), text("x"), text("Lovelace")].into()));
    // The last of two alike, the empty one by "", what is missing null, and
    // what is over left out.
    assert_eq!(rows[0].1, map("1", text("x"), text("Lovelace")));
    assert_eq!(rows[1].0, Value::List(vec![text("2"), Value::Null].into()));
    assert_eq!(rows[1].1, map("2", Value::Null, Value::Null));
    assert_eq!(rows[2].1, map("3", text("y"), text("z")));
}

#[test]
fn what_has_a_meaning_of_its_own_parts_no_fields() {
    for c in ['"', '\\', '\n', '\r', '\u{FEFF}'] {
        assert!(!may_part_fields(c) && CsvReader::new(c).is_none(), "{c:?}");
    }
    for c in [',', ';', '\t', '|', ' ', '\u{1}', '\u{A6}'] {
        assert!(CsvReader::new(c).is_some(), "{c:?}");
    }
}
