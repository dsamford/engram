//! A node read from another namespace crosses the C ABI as a PEER: the node,
//! and the realm and namespace it was read from.
//!
//! # What this guards
//!
//! Ids are per namespace. Node 1 of a shared corpus and node 1 of the
//! tenant's own graph are different nodes, and a statement that reads both
//! returns both. The engine keeps them apart by wrapping the foreign one — a
//! peer carries its source, and never equals a local node.
//!
//! Bolt has no structure for that. It sends the node, with an element id
//! that names the namespace and nothing that names the realm: the realm is
//! lost on the wire. `ENGRAM_ENC_FULL` must not lose it — a program that
//! merges results from two sources has only the peer's own word for where a
//! node came from.
//!
//! A peer exists only where one principal has been granted another
//! namespace, so this test opens a database with security on — through the
//! C ABI, from a configuration given as text — logs two principals on, and
//! reads across. What comes back is compared with what the library returns
//! in Rust for the same statements on a database configured the same way.
//! It is also the one test that opens a secured database through C at all:
//! `security.toml`, `engram_session_authenticate`, and the refusal of a
//! session that logs on as nobody.

#![allow(unsafe_code)]

mod common;

use std::collections::BTreeSet;

use common::*;
use engram::{Credentials, Database, Options, Security};
use engram_cypher::Value;

fn quoted(p: &std::path::Path) -> String {
    format!("'{}'", p.display())
}

/// A security configuration in which `alice`, of realm 7, may read the
/// system namespace 5 of realm 0, which `curator` fills.
fn federated(root: &std::path::Path, verifier: &str) -> String {
    for sub in ["conf", "audit", "beacons"] {
        std::fs::create_dir_all(root.join(sub)).expect("a directory");
    }
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         [[namespace]]\nrealm = 0\nnamespace = 5\nrole = \"system\"\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"write\"\nresource = \"realm:7\"\n\
         [[auth.role]]\nname = \"corpus\"\n\
         [[auth.grant]]\nrole = \"corpus\"\naction = \"read\"\nresource = \"namespace:0/5\"\n\
         [[auth.role]]\nname = \"curator\"\n\
         [[auth.grant]]\nrole = \"curator\"\naction = \"read\"\nresource = \"realm:0\"\n\
         [[auth.grant]]\nrole = \"curator\"\naction = \"write\"\nresource = \"realm:0\"\n",
        quoted(&root.join("conf/keystore")),
        quoted(&root.join("conf/unlock")),
        quoted(&root.join("audit")),
        quoted(&root.join("beacons/beacons")),
    );
    for (who, realms, roles) in [
        ("curator", "[0]", "[\"curator\"]"),
        ("alice", "[7]", "[\"reader\", \"corpus\"]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = {realms}\nroles = {roles}\n"
        ));
    }
    text
}

const FILL: &str = "CREATE (:Doc {title: 'shared', n: 1})-[:MIGRATES_TO {page: 9}]->(:Doc {title: 'also shared', n: 2})";
const ACROSS: &[&str] = &[
    "USE NAMESPACE 5 MATCH (d:Doc) RETURN d ORDER BY d.n",
    "CALL { USE NAMESPACE 5 MATCH (a)-[r]->(b) RETURN a, r, b } RETURN a, r, b",
    "CALL { USE NAMESPACE 5 MATCH (a)-[r]->(b) RETURN a, r, b } RETURN [a, r] AS listed, {to: b} AS mapped",
];

fn authenticate(db: u64, who: &str, graph: Option<(u32, u32)>) -> Result<u64, Failure> {
    let (has, realm, namespace) = graph.map_or((0, 0, 0), |(r, n)| (1, r, n));
    let mut session = 0u64;
    // SAFETY: every string is a live `&str`, and `session` is a local.
    checked(|e| unsafe {
        engram_session_authenticate(
            db,
            "basic".as_ptr(),
            5,
            who.as_ptr(),
            who.len(),
            "pw".as_ptr(),
            2,
            has,
            realm,
            namespace,
            &mut session,
            e,
        )
    })
    .map(|()| session)
}

#[test]
fn a_peer_keeps_the_realm_and_namespace_it_was_read_from() {
    // The accounts' password verifier, made through the C ABI.
    let root = scratch_dir("peer");
    let mut verifier = [0u8; 256];
    let mut len = 0usize;
    // SAFETY: the password is a live `&str`, the buffer is a local of the
    // capacity given, and `len` is a local.
    checked(|e| unsafe { engram_hash_password("pw".as_ptr(), 2, verifier.as_mut_ptr(), verifier.len(), &mut len, e) })
        .expect("a verifier");
    assert_eq!(verifier[len], 0, "the verifier has a NUL after it");
    std::fs::write(root.join("pw.phc"), &verifier[..len]).expect("the verifier's file");
    let verifier = format!("'file:{}'", root.join("pw.phc").display());

    // Through the library, in Rust.
    let rust = Database::open(
        Options::in_memory()
            .workers(2)
            .security(Security::Toml(federated(&root.join("rust"), &verifier)))
            .default_graph(7, 1),
    )
    .expect("a database with security on");
    let credentials = |who| Credentials::Basic {
        principal: who,
        password: "pw",
    };
    rust.authenticate(credentials("curator"), Some((0, 5)))
        .expect("the curator logs on")
        .run(FILL, ())
        .expect("the corpus is filled");
    let mut alice = rust.authenticate(credentials("alice"), None).expect("alice logs on");

    // Through the C ABI.
    let toml = federated(&root.join("c"), &verifier);
    let db = open(&[
        ("workers", "2"),
        ("security", "toml"),
        ("security.toml", &toml),
        ("default_graph.realm", "7"),
        ("default_graph.namespace", "1"),
    ])
    .expect("a database with security on, through C");
    assert_eq!(
        session(db).expect_err("nobody is not a principal here").code,
        code(ErrorCode::Unauthorized)
    );
    let curator = authenticate(db, "curator", Some((0, 5))).expect("the curator logs on");
    exec(curator, FILL).expect("the corpus is filled");
    assert_eq!(close_session(curator), 0);
    let s = authenticate(db, "alice", None).expect("alice logs on");

    let mut peers = 0usize;
    for statement in ACROSS {
        let expected = alice.run(statement, ()).expect("across, in Rust").into_result_set();
        let expected_rows: Vec<Vec<Value>> = expected.engine_rows().to_vec();
        let through_c = query(s, statement);
        assert!(
            same(&through_c, &expected_rows),
            "`{statement}`:\n  through C: {through_c:?}\n  in Rust:   {expected_rows:?}"
        );
        let mut seen = BTreeSet::new();
        for row in &through_c {
            for v in row {
                kinds_in(v, &mut seen);
                if let Value::Peer { realm, ns, .. } = v {
                    assert_eq!((*realm, *ns), (0, 5), "a peer says where it was read from");
                    peers += 1;
                }
            }
        }
        assert!(seen.contains("peer"), "`{statement}` returned no peer: {through_c:?}");
    }
    assert!(peers >= 5, "only {peers} peers were compared");

    // By cursor: a peer is entered, and its entity follows.
    let result = run(s, ACROSS[0]).expect("a result");
    assert!(next_row(result).expect("a row"));
    assert_eq!(kind(result), ENGRAM_KIND_PEER);
    let (mut realm, mut namespace, mut id) = (9u32, 9u32, 0u64);
    // SAFETY: the out-pointers are locals.
    unsafe {
        checked(|e| engram_read_peer(result, &mut realm, &mut namespace, e)).expect("a peer");
        assert_eq!((realm, namespace), (0, 5));
        assert_eq!(kind(result), ENGRAM_KIND_NODE);
        checked(|e| engram_read_node(result, &mut id, e)).expect("its node");
        checked(|e| engram_read_skip(result, e)).expect("its labels");
        checked(|e| engram_read_skip(result, e)).expect("its properties");
    }
    assert_eq!(kind(result), ENGRAM_KIND_END, "the peer and its node were both left");
    free_result(result);

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    drop(alice);
    rust.close().expect("the Rust database closes");
    assert_eq!(live_handles(), 0);
    let _ = std::fs::remove_dir_all(&root);
}
