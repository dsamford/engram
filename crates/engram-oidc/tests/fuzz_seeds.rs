//! The seeds the `oidc_claims` fuzz target starts from: a verified token's
//! claims in Zitadel's shape — a person whose organisation granted her roles,
//! with metadata attributes and a second factor; a machine user whose role
//! another organisation granted; roles granted across several organisations
//! with metadata the mapper leaves out; a token that names no organisation;
//! a token another project's client asked for, naming this project in its
//! audience beside its own —
//! committed as `fuzz/corpus/oidc_claims/*.seed` (ledger L-839), and each
//! mapped here as the target maps it.
//!
//! The fuzzer mutates from claims the mapper takes, so it spends its time in
//! the rule that a role is taken only where the token's own organisation
//! granted it, in a project the issuer serves, and in the caps on
//! attributes. The claims are written by
//! `serde_json`, so the committed files are pinned byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use engram_oidc::claims::map;
use engram_oidc::{ClaimNames, StepUp};
use serde_json::json;

/// The project the seeds' issuer is configured with as its audience, as the
/// target configures it.
const PROJECT: &str = "312345678901234567";
/// Where a token carries that project's roles.
const ROLES: &str = "urn:zitadel:iam:org:project:312345678901234567:roles";
/// Where a token carries the roles of the project of the client that asked
/// for it: never read by default.
const GENERIC_ROLES: &str = "urn:zitadel:iam:org:project:roles";
const ORG: &str = "urn:zitadel:iam:user:resourceowner:id";
const METADATA: &str = "urn:zitadel:iam:user:metadata";

/// A seed: its file name without `.seed`, its bytes, and the roles mapping
/// takes from it.
struct Seed {
    name: &'static str,
    bytes: Vec<u8>,
    roles: Vec<&'static str>,
}

/// Every seed.
fn seeds() -> Vec<Seed> {
    let seed = |name, claims: serde_json::Value, roles: Vec<&'static str>| Seed {
        name,
        bytes: serde_json::to_vec(&claims).expect("claims"),
        roles,
    };
    vec![
        seed(
            "a-person-with-roles-attributes-and-a-second-factor",
            json!({
                "iss": "https://auth.example.com",
                "sub": "298765432109876543",
                "aud": ["312345678901234567"],
                "iat": 1_760_000_000,
                "exp": 1_760_003_600,
                "amr": ["pwd", "mfa", "otp"],
                ORG: "111111111111111111",
                ROLES: {
                    "reader": {"111111111111111111": "org-one.example"},
                    "writer": {"111111111111111111": "org-one.example"},
                },
                METADATA: {"dept": "ZmluYW5jZQ", "region": "ZXU"},
            }),
            vec!["reader", "writer"],
        ),
        seed(
            "a-machine-user-whose-role-another-organisation-granted",
            json!({
                "iss": "https://auth.example.com",
                "sub": "ingest-bot",
                "aud": "312345678901234567",
                "iat": 1_760_000_000,
                "exp": 1_760_000_300,
                ORG: "111111111111111111",
                ROLES: {"admin": {"222222222222222222": "org-two.example"}},
            }),
            vec![],
        ),
        seed(
            "roles-across-organisations-and-metadata-left-out",
            json!({
                "iss": "https://auth.example.com",
                "sub": "333",
                "aud": ["312345678901234567", "another-audience"],
                ORG: "222222222222222222",
                ROLES: {
                    "reader": {"111111111111111111": "org-one.example", "222222222222222222": "org-two.example"},
                    "auditor": {"222222222222222222": "org-two.example"},
                    "owner": {"333333333333333333": "org-three.example"},
                },
                METADATA: {"team": "Ymx1ZQ", "notes": "not base64 !", "": "ZW1wdHk"},
                "acr": "urn:example:loa:2",
            }),
            vec!["auditor", "reader"],
        ),
        seed(
            "another-projects-client-naming-this-project-in-aud",
            json!({
                "iss": "https://auth.example.com",
                "sub": "555",
                "aud": [PROJECT, "412345678901234567"],
                ORG: "111111111111111111",
                GENERIC_ROLES: {"tenant_admin": {"111111111111111111": "org-one.example"}},
                "urn:zitadel:iam:org:project:412345678901234567:roles": {
                    "tenant_admin": {"111111111111111111": "org-one.example"},
                },
                ROLES: {"reader": {"111111111111111111": "org-one.example"}},
            }),
            vec!["reader"],
        ),
        seed(
            "a-token-that-names-no-organisation",
            json!({
                "iss": "https://auth.example.com",
                "sub": "444",
                "aud": "312345678901234567",
                ROLES: {"reader": {"111111111111111111": "org-one.example"}},
            }),
            vec![],
        ),
    ]
}

/// Where the target's seeds are committed.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/oidc_claims")
}

/// The `.seed` files committed, by name.
fn committed() -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(corpus()) else {
        return out;
    };
    for path in entries.flatten().map(|e| e.path()) {
        if path.extension().is_some_and(|e| e == "seed") {
            let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
            out.insert(name, std::fs::read(&path).expect("read a seed"));
        }
    }
    out
}

/// The seeds the fuzzer starts from are the ones written here, name for name
/// and byte for byte, and the target maps them as this suite does.
#[test]
fn the_committed_claims_seeds_are_the_ones_written_here() {
    let written: BTreeMap<String, Vec<u8>> = seeds().into_iter().map(|s| (s.name.to_string(), s.bytes)).collect();
    let committed = committed();
    let names: BTreeSet<&String> = written.keys().chain(committed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| written.get(*n) != committed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/oidc_claims and the seeds written here disagree on {differ:?}; rewrite them with \
         `cargo test -p engram-oidc --test fuzz_seeds -- --ignored write_the_claims_fuzz_seeds`"
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/oidc_claims.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("map(&claims, &names, &StepUp::zitadel(), &audiences)")
            && text.contains("ClaimNames::default()")
            && text.contains(&format!("const AUDIENCES: [&str; 1] = [\"{PROJECT}\"];")),
        "{} no longer maps its input as this suite does",
        source.display()
    );
}

/// Every seed is mapped, and takes exactly the roles its own organisation
/// granted in the project it serves: none where another organisation granted
/// them, or another project, or where the token names no organisation. A
/// seed the mapper refuses would leave the fuzzer starting from the refusal.
#[test]
fn every_claims_seed_maps_to_the_roles_its_organisation_granted() {
    for seed in seeds() {
        let claims: serde_json::Value = serde_json::from_slice(&seed.bytes).expect("JSON");
        let m = map(&claims, &ClaimNames::default(), &StepUp::zitadel(), &[PROJECT.to_string()])
            .unwrap_or_else(|| panic!("{} was not mapped", seed.name));
        let roles: Vec<&str> = m.roles.iter().map(String::as_str).collect();
        assert_eq!(roles, seed.roles, "{}", seed.name);
    }
}

/// Writes `fuzz/corpus/oidc_claims/*.seed` from the seeds above, and removes
/// any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-oidc --test fuzz_seeds -- --ignored write_the_claims_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_claims_fuzz_seeds() {
    let seeds = seeds();
    std::fs::create_dir_all(corpus()).expect("the corpus directory");
    for stale in committed().into_keys().filter(|n| !seeds.iter().any(|s| s.name == n)) {
        std::fs::remove_file(corpus().join(format!("{stale}.seed"))).expect("remove a seed no longer written");
    }
    for seed in &seeds {
        std::fs::write(corpus().join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
