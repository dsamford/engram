//! What is changed of a database that stays: whether it is served, and
//! whether it takes writes. And how many of them a namespace has.

use std::sync::Arc;

use engram_cypher::admin::databases::DatabaseChange;
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::{NamespaceRegistry, Store, SystemWriteCap};

use super::{Database, Databases, Listed, MOST, NotMade, State, write};

/// The most the setting may say: every start reads each row, and every
/// change writes the list anew in memory.
pub const MOST_A_SETTING_ALLOWS: usize = 10_000;

impl Database {
    /// Its identity as a client is told it, in capital hexadecimal digits.
    pub fn identity(&self) -> String {
        self.id.iter().map(|b| format!("{b:02X}")).collect()
    }

    /// When it was made, as a client is told it.
    pub fn made_at(&self) -> Value {
        Value::DateTime {
            epoch_seconds: i64::try_from(self.created_ms / 1000).unwrap_or(i64::MAX),
            nanos: (self.created_ms % 1000) as u32 * 1_000_000,
            offset_seconds: 0,
            zone: None,
        }
    }

    /// What `db.info()` answers on it.
    pub(super) fn info(&self) -> engram_graph::database_info::DatabaseInfo {
        engram_graph::database_info::DatabaseInfo {
            name: self.name.clone(),
            id: self.identity(),
            created: engram_cypher::temporal_text(&self.made_at()),
        }
    }
}

impl Databases {
    /// Give each namespace room for `most` databases beside its home:
    /// `[limits] databases_per_namespace`. Said once, before anything is
    /// served. `0`: none is made, and those there are stay.
    pub fn set_most(&self, most: usize) {
        let _ = self.most.set(most);
    }

    /// How many databases a namespace has room for beside its home.
    pub fn most(&self) -> usize {
        self.most.get().copied().unwrap_or(MOST)
    }

    /// The folder of the graph `(realm, ns)` below its realm's, where a
    /// statement of it reads a file or writes one: a database's by its
    /// identity, which its tenant finds in a listing, and any other by its
    /// number.
    pub(crate) fn folder(&self, realm: Realm, ns: Namespace) -> String {
        self.at(realm, ns).map_or_else(|| ns.0.to_string(), |d| d.identity())
    }

    /// The numbers of the databases that stand in `(realm, home)`, or in any
    /// namespace of the realm where no home is given: online, stopped or
    /// closed, and none whose drop has begun.
    pub fn standing_of(&self, realm: Realm, home: Option<Namespace>) -> Vec<Namespace> {
        let listed = self.listed.load();
        let named = listed.names.values().map(|d| (d.realm, d.home, d.number));
        named
            .chain(listed.closed.iter().copied())
            .filter(|(r, h, _)| *r == realm && home.is_none_or(|home| home == *h))
            .map(|(_, _, number)| number)
            .collect()
    }

    /// Have the database a session of `(realm, home)` calls `name` be as
    /// `to` says. `record` is asked with the database as it will be, before
    /// anything of it is written: `false`, it is not on the record, and stays
    /// as it was. One that is so already is asked about too, and not written.
    ///
    /// Durable before any session finds it changed. Its graph is kept where
    /// it is: a statement under way holds it, and a second one over the same
    /// rows would not see what that statement still writes.
    ///
    /// Whether the caller may is decided before this is called, and so before
    /// the name is looked up.
    pub fn change(
        &self,
        store: &Store,
        registry: &NamespaceRegistry,
        cap: &SystemWriteCap,
        (realm, home, name): (Realm, Namespace, &str),
        to: DatabaseChange,
        record: &mut dyn FnMut(&Database) -> bool,
    ) -> Result<(), NotMade> {
        let _one = self.changing.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = Listed::clone(&self.listed.load());
        let named = (realm, home, name.to_ascii_lowercase());
        let Some(was) = next.names.get(&named).cloned() else {
            return Err(NotMade::NotThere);
        };
        let mut is = Database::clone(&was);
        match to {
            DatabaseChange::Start => is.state = State::Online,
            DatabaseChange::Stop => is.state = State::Stopped,
            DatabaseChange::ReadOnly => is.read_only = true,
            DatabaseChange::ReadWrite => is.read_only = false,
        }
        if !record(&is) {
            return Err(NotMade::Unrecorded);
        }
        if is == *was {
            return Ok(());
        }
        write(store, registry, cap, vec![is.row()])?;
        next.found_as(named, Arc::new(is));
        self.publish(next);
        Ok(())
    }
}
