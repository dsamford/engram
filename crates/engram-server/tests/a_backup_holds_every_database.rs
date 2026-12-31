//! A backup of a directory encrypted at rest holds every database of its
//! namespaces: restored, each is found by its name, under the identity it
//! had, with what it held and nothing of its neighbour's.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use engram_authz::AUTHZ_NS;
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::at_rest::prepare;
use engram_server::backup::{backup_with, restore_with};
use engram_server::config::SecurityConfig;
use engram_server::databases::{Databases, NewDatabase};
use engram_store::{NamespaceRegistry, NamespaceRole, Store};

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn root() -> Root {
    let r = std::env::temp_dir().join(format!("engram-databases-backup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&r);
    std::fs::create_dir_all(r.join("keys")).expect("dir");
    Root(r)
}

/// The store of `dir`, opened under `sec`'s keys as a boot does.
fn opened(sec: &SecurityConfig, dir: &Path) -> Store {
    let at_rest = prepare(sec, dir).expect("the directory boots").at_rest.expect("encrypted at rest");
    Store::open_wal_with(&dir.join("engram.wal"), Some(at_rest)).expect("open")
}

fn run(store: &Store, number: Namespace, src: &str) -> Vec<Vec<Value>> {
    let graph = Graph::new(store.clone(), Realm(1), number);
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(&graph, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

#[test]
fn a_restored_backup_has_each_database_as_it_was() {
    let r = root();
    let lit = |p: PathBuf| format!("'{}'", p.display());
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n",
        lit(r.0.join("keys/live.keystore")),
        lit(r.0.join("keys/live.unlock")),
    ))
    .expect("parses");
    let keys = sec.keys.clone().expect("[keys]");
    let (data, backup, target) = (r.0.join("data"), r.0.join("backup.wal"), r.0.join("target"));

    let mut was = Vec::new();
    {
        let store = opened(&sec, &data);
        let mut registry = NamespaceRegistry::new();
        registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
        let cap = registry.mint_system_write().expect("the one capability");
        let list = Databases::default();
        for (n, name) in [(3, "harbor"), (5, "quarry")] {
            let new = NewDatabase {
                realm: Realm(1),
                home: Namespace(1),
                name,
                now_ms: 1_000,
            };
            let made = list.make(&store, &registry, &cap, new, &mut |b| {
                b.fill(n);
                Ok(())
            });
            let made = made.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            run(&store, made.number, &format!("CREATE (:Crate {{of: '{name}'}})"));
            was.push((name, made.number, made.identity()));
        }
        run(&store, Namespace(1), "CREATE (:Crate {of: 'home'})");
    }
    backup_with(&data, &backup, Some(&keys)).expect("a backup");
    restore_with(&backup, &target, None, Some(&keys)).expect("a restore");

    let store = opened(&sec, &target);
    let list = Databases::default();
    list.read(&store, None).expect("the list of a restored directory");
    for (name, number, identity) in was {
        let found = list.find(Realm(1), Namespace(1), name);
        let found = found.unwrap_or_else(|| panic!("a restored directory has no database {name}"));
        assert_eq!((found.number, found.identity()), (number, identity), "{name}");
        assert_eq!(
            run(&store, number, "MATCH (c:Crate) RETURN c.of"),
            vec![vec![Value::Str(name.into())]],
            "a restored database does not hold what it held"
        );
    }
    assert_eq!(run(&store, Namespace(1), "MATCH (c:Crate) RETURN c.of"), vec![vec![Value::Str("home".into())]]);
}
