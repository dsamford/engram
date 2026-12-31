//! The records of a CSV file, which a client names and somebody else wrote. It
//! may refuse; it must never panic, never hold more than one record's worth,
//! and answer the same in whatever pieces the file comes: the first byte picks
//! the delimiter, the second how long the pieces are.
#![no_main]

use engram_cypher::csv::{CsvFault, CsvHeaders, CsvReader, CsvStep, RECORD_FIELDS_MAX};
use engram_cypher::Value;
use libfuzzer_sys::fuzz_target;

const DELIMITERS: [char; 4] = [',', ';', '\u{A6}', '\u{1F9FE}'];

fn read(text: &[u8], delimiter: char, cut: usize) -> (Vec<Value>, Option<CsvFault>) {
    let mut reader = CsvReader::new(delimiter).expect("a delimiter");
    let (mut out, mut headers) = (Vec::new(), None);
    let mut pieces = text.chunks(cut.max(1)).peekable();
    loop {
        let mut piece = pieces.next().unwrap_or_default();
        let last = pieces.peek().is_none();
        loop {
            match reader.read(&mut piece, last) {
                Ok(CsvStep::Record) => {
                    let record = reader.record();
                    assert!(record.len() <= RECORD_FIELDS_MAX && !record.is_empty());
                    out.push(record.as_list());
                    match &headers {
                        None => headers = CsvHeaders::of(record).ok(),
                        Some(h) => out.push(h.as_map(record)),
                    }
                }
                Ok(CsvStep::More) => break,
                Ok(CsvStep::End) => return (out, None),
                Err(fault) => return (out, Some(fault)),
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let [which, cut, text @ ..] = data else {
        return;
    };
    let delimiter = DELIMITERS[usize::from(*which) % DELIMITERS.len()];
    assert_eq!(read(text, delimiter, text.len()), read(text, delimiter, usize::from(*cut)));
});
