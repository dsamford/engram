//! `[limits] databases_per_namespace`: what it is unless it is set, what it
//! may be, and that a namespace takes no more than it says.

use std::sync::Arc;

use engram_authz::AUTHZ_NS;
use engram_key::{Namespace, Realm};
use engram_server::config::{ConfigError, SecurityConfig};
use engram_server::databases::{Databases, MOST, MOST_A_SETTING_ALLOWS, NewDatabase, NotMade};
use engram_store::{NamespaceRegistry, NamespaceRole, Store};

const TLS: &str = r#"
[tls]
certificate = "file:/etc/engram/tls/server.pem"
private_key = "file:/etc/engram/tls/server.key"
"#;

fn read(limits: &str) -> Result<SecurityConfig, ConfigError> {
    SecurityConfig::parse(&format!("{TLS}\n{limits}"))
}

#[test]
fn it_is_read_and_bounded() {
    let default = read("").expect("parses");
    assert_eq!(default.limits.databases_per_namespace, MOST);
    assert!(!default.render().contains("databases_per_namespace"), "a configuration without it has another digest");
    for n in [0, 3, MOST_A_SETTING_ALLOWS] {
        let set = read(&format!("[limits]\ndatabases_per_namespace = {n}\n")).unwrap_or_else(|e| panic!("{n}: {e:?}"));
        assert_eq!(set.limits.databases_per_namespace, n);
        assert!(set.render().contains(&format!("limits.databases_per_namespace={n}\n")));
        assert_ne!(set.digest(), default.digest());
    }
    let more = MOST_A_SETTING_ALLOWS + 1;
    match read(&format!("[limits]\ndatabases_per_namespace = {more}\n")) {
        Err(ConfigError::Invalid { detail }) => assert!(detail.contains("databases_per_namespace"), "{detail}"),
        other => panic!("{more} were allowed: {other:?}"),
    }
}

#[test]
fn a_namespace_takes_no_more_than_it_says() {
    let store = Store::new();
    let mut registry = NamespaceRegistry::new();
    registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = registry.mint_system_write().expect("the one capability");
    for ns in [1, 2] {
        registry.declare(Namespace(ns), NamespaceRole::TenantOverlay(Realm(7))).expect("declare");
    }
    let registry = Arc::new(registry);
    let mut drawn = 0u32;
    let mut draw = |b: &mut [u8]| -> Result<(), engram_crypto::RngUnavailable> {
        drawn += 1;
        for (i, x) in b.iter_mut().rev().enumerate() {
            *x = drawn.to_be_bytes().iter().rev().nth(i).copied().unwrap_or(0);
        }
        Ok(())
    };
    let mut make = |of: &Databases, home: u32, name: &str| {
        let new = NewDatabase {
            realm: Realm(7),
            home: Namespace(home),
            name,
            now_ms: 1,
        };
        of.make(&store, &registry, &cap, new, &mut draw).map(|_| ())
    };
    let databases = Databases::default();
    databases.set_most(2);
    for name in ["harbor", "quarry"] {
        assert!(make(&databases, 1, name).is_ok(), "{name}");
    }
    let third = make(&databases, 1, "meadow");
    assert!(matches!(third, Err(NotMade::Full(2))), "a namespace took more databases than the setting says: {third:?}");
    // For each namespace: what one has takes nothing from another.
    assert!(make(&databases, 2, "meadow").is_ok());

    // Lowered: none is taken from it, and none is made.
    let lowered = Databases::default();
    lowered.set_most(0);
    lowered.read(&store, None).expect("read");
    assert_eq!(lowered.of(Realm(7), Namespace(1)).len(), 2);
    assert!(matches!(make(&lowered, 1, "meadow"), Err(NotMade::Full(0))));
}
