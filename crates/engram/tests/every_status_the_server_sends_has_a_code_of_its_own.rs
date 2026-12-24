//! Every Neo4j status the server can send has a code in the library's
//! table ([`engram::STATUSES`]), so a program branching on
//! [`engram::ErrorCode`] is never handed a guess.
//!
//! A status missing from the table is still classified, by its class
//! (`ErrorCode::of_status`): an unknown transient one becomes `Conflict`,
//! which is retryable and says the wrong thing — a memory ceiling or a full
//! logon queue told as a conflict between transactions. So the table is
//! held to the source: every status literal in the crates that answer a
//! statement or a logon is found here, and each must be in it.

// The test reads the workspace's source.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The crates whose source a status a session is sent can come from.
const SENDERS: &[&str] = &[
    "engram-bolt",
    "engram-server",
    "engram-graph",
    "engram-cypher",
    "engram-authz",
    "engram-oidc",
    "engram-bao",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Every `"Neo.<class>.<category>.<title>"` string literal in `text`.
fn statuses(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (i, _) in text.match_indices("\"Neo.") {
        let rest = &text[i + 1..];
        let Some(end) = rest.find('"') else {
            continue;
        };
        let s = &rest[..end];
        let parts: Vec<&str> = s.split('.').collect();
        let well_formed = parts.len() == 4
            && matches!(parts[1], "ClientError" | "TransientError" | "DatabaseError")
            && parts[2..]
                .iter()
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric()));
        if well_formed {
            found.insert(s.to_string());
        }
    }
    found
}

fn unmapped(found: &BTreeSet<String>) -> Vec<String> {
    found
        .iter()
        .filter(|s| !engram::STATUSES.iter().any(|(m, _)| m == s))
        .cloned()
        .collect()
}

#[test]
fn every_status_the_server_sends_has_a_code_of_its_own() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for c in SENDERS {
        rust_files(&crates.join(c).join("src"), &mut files);
    }
    let mut found = BTreeSet::new();
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        found.extend(statuses(&text));
    }
    // The scan reaches what it must: the statuses of a statement's failure,
    // a close's cancel and a refused logon are each in the source.
    for known in [
        "Neo.ClientError.Statement.SyntaxError",
        "Neo.TransientError.Transaction.Terminated",
        "Neo.ClientError.Security.Unauthorized",
    ] {
        assert!(found.contains(known), "the scan did not find {known} in {} file(s)", files.len());
    }
    assert!(found.len() >= 30, "only {} status(es) found in {} file(s)", found.len(), files.len());
    let missing = unmapped(&found);
    assert!(
        missing.is_empty(),
        "statuses the server sends that engram::STATUSES does not name, so a program is told its class's guess: \
         {missing:?}"
    );
}

/// The check reports a status the table does not name, and only a
/// well-formed one, so the test above can fail.
#[test]
fn canary_a_status_the_table_does_not_name_is_reported() {
    let text = r#"fail(out, "Neo.TransientError.Cluster.SomethingNew", "x"); let _ = "Neo.Not.A.Status.At.All";"#;
    let found = statuses(text);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(unmapped(&found), vec!["Neo.TransientError.Cluster.SomethingNew".to_string()]);
}
