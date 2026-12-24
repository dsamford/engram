//! Every field of `ServerConfig` can be set by NAME, or is on the list of
//! fields that cannot — with the reason.
//!
//! # What this guards
//!
//! `engram_server::levers` is the one table that says how a setting's text
//! is parsed and where it lands. An embedding sets its options through it;
//! the C ABI has nothing else; and the effective configuration a database
//! reports is read back out of it.
//!
//! A table kept beside a struct goes stale the first time somebody adds a
//! field and not a row. This tree has paid for that shape before: a setting
//! that existed, that nothing could reach, and that an A/B arm believed it
//! had turned on. So the struct's OWN SOURCE is read here, and a field that
//! is in neither list fails the build's tests by name — as does a row whose
//! field has gone.

use std::collections::BTreeSet;

use engram_server::ServerConfig;
use engram_server::levers::{self, LEVERS, NOT_LEVERS};

/// The names of `ServerConfig`'s public fields, from its source.
fn declared_fields() -> BTreeSet<String> {
    // A checkout may give the source CRLF line ends (a Windows one does): the
    // struct's closing brace is found the same either way.
    let src = include_str!("../src/lib.rs").replace("\r\n", "\n");
    let start = src
        .find("pub struct ServerConfig {")
        .expect("the struct is declared in lib.rs");
    let body = &src[start..];
    let end = body.find("\n}\n").expect("the struct's closing brace");
    body[..end]
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            let rest = l.strip_prefix("pub ")?;
            let (name, _) = rest.split_once(':')?;
            name.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                .then(|| name.to_string())
        })
        .collect()
}

#[test]
fn every_field_is_a_lever_or_is_named_as_not_one() {
    let declared = declared_fields();
    assert!(
        declared.len() >= 60,
        "the scan found {} fields: it is reading something other than the struct",
        declared.len()
    );
    let listed: BTreeSet<String> = LEVERS
        .iter()
        .map(|l| l.name.to_string())
        .chain(NOT_LEVERS.iter().map(|(n, _)| n.to_string()))
        .collect();
    let unreachable: Vec<&String> = declared.difference(&listed).collect();
    assert!(
        unreachable.is_empty(),
        "these `ServerConfig` fields are neither a lever nor listed in NOT_LEVERS, so nothing \
         but Rust code built against this crate can set them: {unreachable:?}"
    );
    let gone: Vec<&String> = listed.difference(&declared).collect();
    assert!(
        gone.is_empty(),
        "these names are listed in `levers` and are no longer fields of `ServerConfig`: {gone:?}"
    );
}

#[test]
fn every_lever_reads_back_what_it_was_set_to() {
    // Each lever's own default, read out and set back in: the text one
    // prints is text the other takes, for every kind.
    let defaults = ServerConfig::default();
    for lever in LEVERS {
        let text = levers::get(&defaults, lever.name).expect("a lever reads");
        let mut cfg = ServerConfig::default();
        levers::set(&mut cfg, lever.name, &text)
            .unwrap_or_else(|e| panic!("`{}` refused its own default `{text}`: {e}", lever.name));
        assert_eq!(
            levers::get(&cfg, lever.name).as_deref(),
            Some(text.as_str()),
            "`{}` did not read back as it was set",
            lever.name
        );
    }
}

#[test]
fn every_lever_says_what_it_is() {
    for lever in LEVERS {
        assert!(
            !lever.doc.trim().is_empty(),
            "`{}` has no description: its field has no documentation to take one from",
            lever.name
        );
    }
    for (name, why) in NOT_LEVERS {
        assert!(
            !why.trim().is_empty(),
            "`{name}` is refused a lever without a reason"
        );
    }
}
