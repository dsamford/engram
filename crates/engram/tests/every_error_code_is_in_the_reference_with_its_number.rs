//! The reference page of error codes lists every code the library can
//! return, under its number and its name, and no code the library does not
//! have.
//!
//! # What this guards
//!
//! A code's number is the stable part of an error: it is what the C ABI
//! returns as a status, and what a program branches on. The page a reader
//! looks a number up in is written by hand, and a page nothing checks drifts
//! the first time a code is added — eight codes were once missing from it,
//! the eight a C caller meets first. So the page is read here, against
//! `ErrorCode::ALL`, in both directions.

use std::collections::BTreeMap;
use std::path::Path;

use engram::ErrorCode;

/// Every `| number | \`name\` | …` row of the page's tables.
fn documented(page: &str) -> BTreeMap<u16, String> {
    let mut out = BTreeMap::new();
    for line in page.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // A table row starts and ends with a bar: an empty first cell.
        if cells.len() < 4 || !cells[0].is_empty() {
            continue;
        }
        let Ok(number) = cells[1].parse::<u16>() else {
            continue;
        };
        let name = cells[2].trim_matches('`').to_string();
        assert!(
            out.insert(number, name).is_none(),
            "the reference lists {number} twice"
        );
    }
    out
}

#[test]
fn the_reference_lists_every_code_and_only_the_codes_there_are() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/book/src/reference/library-errors.md");
    let page = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let listed = documented(&page);
    assert!(
        listed.len() >= 40,
        "only {} code row(s) were read from the reference: its tables have changed shape and this test \
         is reading none of them",
        listed.len()
    );

    for code in ErrorCode::ALL {
        // The page names a code as Rust does: its variant.
        let variant = format!("{code:?}");
        match listed.get(&code.number()) {
            Some(name) => assert_eq!(
                name,
                &variant,
                "{} is `{variant}` in the library and `{name}` in the reference",
                code.number()
            ),
            None => panic!(
                "{} (`{variant}`) is a code the library returns and the reference does not list",
                code.number()
            ),
        }
    }
    for (number, name) in &listed {
        assert!(
            ErrorCode::ALL.iter().any(|c| c.number() == *number),
            "the reference lists {number} (`{name}`), which is not a code the library has"
        );
    }
}
