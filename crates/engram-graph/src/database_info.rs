//! What a graph is as a database: the name a client calls it by, and what
//! `db.info()` answers of it.

use std::sync::Arc;

use crate::Graph;

/// A database's name, its identity and when it was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseInfo {
    /// Its name.
    pub name: String,
    /// Its identity, in capital hexadecimal digits.
    pub id: String,
    /// When it was made, as ISO 8601 text.
    pub created: String,
}

/// The name of a graph nobody named: a namespace's own.
pub const HOME_DATABASE: &str = "neo4j";

/// [`crate::complete_namespace_drop`] for a dropped database, with no purge
/// asked: what the server keeps of its graph in memory goes, its files are
/// removed, and its rows are queued for whatever compaction comes. When a
/// purge takes them sooner is for the server to say, for all its databases
/// together.
pub fn complete_database_drop(
    store: &engram_store::Store,
    dir: Option<&std::path::Path>,
    realm: engram_key::Realm,
    number: engram_key::Namespace,
) -> crate::ShredCompletion {
    crate::identity_cache::forget_coordinate(realm, Some(number));
    let indexes_forgotten = store.forget_namespace(realm, number);
    store.queue_namespace_rows(realm, number);
    let files_removed = dir.map_or(0, |d| crate::remove_namespace_sidecars(d, realm, number));
    crate::ShredCompletion {
        indexes_forgotten,
        files_removed,
    }
}

impl Graph {
    /// Say which database this graph is: set where a database that is no
    /// namespace's own is opened, before it serves anything. Said once.
    pub fn set_database_info(&self, info: Arc<DatabaseInfo>) {
        let _ = self.database_info.set(info);
    }

    /// Which database this graph is; `None` for a namespace's own, whose
    /// making nobody noted.
    pub fn database_info(&self) -> Option<&Arc<DatabaseInfo>> {
        self.database_info.get()
    }
}
