//! Looking after a database that is open: what it holds, what it is
//! running with, and the maintenance a program may ask for.
//!
//! # Two kinds of administration, kept apart
//!
//! **The database's own upkeep** is here: seal the tail, sync the log,
//! compact, read the counters and the memory report, list the effective
//! settings. These act on the store, belong to whoever opened the database,
//! and need no principal — the program that holds the [`Database`] is the
//! one that opened it.
//!
//! **The catalogue** — roles, grants, namespaces, keys, encrypted columns,
//! session revocation — is not here, because it is not the program's to do
//! by fiat. It is administered by STATEMENTS (`CREATE ROLE`, `GRANT … TO`,
//! `ROTATE KEYS FOR REALM …`), run on a session whose principal holds the
//! right, exactly as over Bolt: authorized, under dual control where the
//! configuration asks for it, and on the audit trail. A database opened
//! with [`Security::Off`](crate::Security::Off) has no catalogue, and those
//! statements are refused there.

use std::collections::BTreeMap;

use crate::database::Database;
use crate::error::{Error, ErrorCode};
use crate::options::Storage;

/// What the database's graphs hold in memory, summed over every graph.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemoryReport {
    /// Adjacency tables built.
    pub adjacency_tables: usize,
    /// Bytes they hold.
    pub adjacency_bytes: usize,
    /// Label memberships built.
    pub memberships: usize,
    /// Bytes they hold.
    pub membership_bytes: usize,
    /// Range indexes built.
    pub range_indexes: usize,
    /// Bytes they hold.
    pub range_index_bytes: usize,
    /// Property columns cached.
    pub prop_columns: usize,
    /// Bytes they hold.
    pub prop_column_bytes: usize,
    /// Range and composite index builds in flight: each holds a reservation
    /// from before it reads a record until what it built is published. A
    /// build's memory is in no figure above until then, so a report taken
    /// while statements build indexes names it here (ledger L-1998). The
    /// PROCESS's, as the memory ceiling the reservations are judged against
    /// is: two databases in one process report the same builds.
    pub builds_in_flight: u64,
    /// Bytes those builds have reserved.
    pub build_bytes_reserved: u64,
}

/// What the store holds, as a checkpoint leaves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoreReport {
    /// Sealed segments.
    pub segments: usize,
    /// Versions still in the unsealed tail.
    pub tail_versions: usize,
    /// The highest log sequence number that is durable.
    pub durable_seq: u64,
}

/// Upkeep and reports for an open database. See the module documentation.
pub struct Admin<'d> {
    db: &'d Database,
}

impl Database {
    /// Upkeep and reports for this database.
    pub fn admin(&self) -> Admin<'_> {
        Admin { db: self }
    }
}

impl Admin<'_> {
    fn open(&self) -> Result<(), Error> {
        match self.db.health() {
            crate::Health::Ready => Ok(()),
            crate::Health::Poisoned => Err(Error::new(
                ErrorCode::Poisoned,
                "the database is poisoned by a durability failure",
            )),
            _ => Err(Error::new(ErrorCode::Closed, "the database is closed")),
        }
    }

    fn store_report(&self) -> StoreReport {
        let store = self.db.inner.host.store();
        StoreReport {
            segments: store.segment_count(),
            tail_versions: store.tail_versions(),
            durable_seq: store.durable_seq(),
        }
    }

    /// What the store holds right now.
    pub fn store(&self) -> StoreReport {
        self.store_report()
    }

    /// Make everything appended so far durable: one sync of the
    /// write-ahead log. Statements do not need this — an answer is told
    /// only once what it read is durable — it is for a program that has
    /// written through a path of its own and wants a fence.
    ///
    /// A sync the disk refuses is a durability failure, whoever asked for
    /// it: the database is poisoned (or, under [`crate::OnFatal::Abort`],
    /// the process ends), exactly as when the engine's own sync fails. The
    /// kernel may have dropped the pages it could not write, and a later
    /// sync that succeeded would vouch for records that are gone.
    pub fn sync(&self) -> Result<StoreReport, Error> {
        self.open()?;
        let host = &self.db.inner.host;
        if let Err(e) = host.store().sync_pending() {
            let why = format!("a WAL sync failed (durability): {e}");
            host.control().fatal(&why);
            return Err(Error::new(
                ErrorCode::Poisoned,
                format!("the database is poisoned by a durability failure: {why}"),
            ));
        }
        Ok(self.store_report())
    }

    /// Seal the unsealed tail into an immutable segment, so it is read
    /// without the latch writers hold. The maintenance thread does this on
    /// its own as the tail fills; this asks for it now.
    pub fn seal(&self) -> Result<StoreReport, Error> {
        self.open()?;
        let _ = self.db.inner.host.store().seal();
        Ok(self.store_report())
    }

    /// Compact the sealed segments into one, dropping the versions and
    /// tombstones nothing can read any more.
    ///
    /// Offered for a resident database. A paged one compacts on its own
    /// maintenance thread, to disk; asking here would build the merged
    /// segment in memory, which is exactly what a bigger-than-memory store
    /// cannot afford, so it is refused by name.
    pub fn compact(&self) -> Result<StoreReport, Error> {
        self.open()?;
        if matches!(self.db.storage(), Storage::Paged { .. }) {
            return Err(Error::new(
                ErrorCode::NotOffered,
                "a paged database compacts on its own maintenance thread, to disk; `CALL \
                 engram.checkpoint()` on a session drains it",
            ));
        }
        let _ = self.db.inner.host.store().compact();
        Ok(self.store_report())
    }

    /// Poison the database, for `reason`: from this call on nothing is
    /// answered, by any session or any listener, and the write-ahead log
    /// refuses every write. The database is then closed and opened again,
    /// which recovers everything that was durable.
    ///
    /// What a failed write to the log does on its own. This is for a
    /// program that learns the storage is gone BEFORE a write finds out, and
    /// wants every session refused from that moment rather than from the
    /// first write that fails. One-way: there is no un-poisoning.
    pub fn poison(&self, reason: &str) {
        let host = &self.db.inner.host;
        let _ = host.store().declare_durability_lost(reason);
        host.control().poison(reason);
    }

    /// Why the database is poisoned, when it is.
    pub fn poisoned(&self) -> Option<String> {
        self.db.inner.host.poisoned()
    }

    /// What every graph's derived structures hold in memory.
    pub fn memory(&self) -> MemoryReport {
        let mut r = MemoryReport::default();
        for g in self.db.inner.host.graphs() {
            let m = g.memory_report();
            r.adjacency_tables += m.adjacency_tables;
            r.adjacency_bytes += m.adjacency_bytes;
            r.memberships += m.memberships;
            r.membership_bytes += m.membership_bytes;
            r.range_indexes += m.range_indexes;
            r.range_index_bytes += m.range_index_bytes;
            r.prop_columns += m.prop_columns;
            r.prop_column_bytes += m.prop_column_bytes;
        }
        let building = engram_graph::builds_in_flight();
        r.builds_in_flight = building.builds;
        r.build_bytes_reserved = building.bytes;
        r
    }

    /// The graphs built so far, as `(realm, namespace)`.
    pub fn graphs(&self) -> Vec<(u32, u32)> {
        self.db
            .inner
            .host
            .graphs()
            .iter()
            .map(|g| (g.realm().0, g.namespace().0))
            .collect()
    }

    /// Every counter the database keeps, in the Prometheus text format: what
    /// its `/metrics` listener would answer.
    ///
    /// The counters are the PROCESS's: two databases in one process count
    /// into the same ones.
    pub fn metrics(&self) -> String {
        engram_server::metrics::render(Some(self.db.inner.host.store()))
    }

    /// The counters as a map from name to value — the unlabelled series of
    /// [`Admin::metrics`].
    pub fn counters(&self) -> BTreeMap<String, f64> {
        self.metrics()
            .lines()
            .filter(|l| !l.starts_with('#') && !l.contains('{'))
            .filter_map(|l| {
                let (name, value) = l.rsplit_once(' ')?;
                Some((name.trim().to_string(), value.trim().parse::<f64>().ok()?))
            })
            .collect()
    }

    /// Every setting's value, as the database is running with it.
    pub fn settings(&self) -> &[(&'static str, String)] {
        &self.db.inner.effective
    }

    /// The settings that were asked for by name when the database was
    /// opened, in the order they were given.
    pub fn settings_asked(&self) -> &[(String, String)] {
        &self.db.inner.asked
    }

    /// The names of the threads the database is running.
    pub fn threads(&self) -> Vec<String> {
        self.db.inner.host.control().thread_names()
    }

    /// In-process sessions open now.
    pub fn sessions(&self) -> usize {
        self.db.inner.host.in_process_connections()
    }

    /// Whether the database was opened with security on.
    pub fn security(&self) -> bool {
        self.db.inner.security_on
    }
}

#[cfg(test)]
mod builds_in_flight_tests {
    use std::sync::{Arc, Mutex};

    use engram_cypher::Value;

    use super::MemoryReport;
    use crate::{Database, Options};

    /// THE MEMORY REPORT NAMES THE BUILDS IN FLIGHT (ledger L-1998). The
    /// server's memory line and its gauges name what index builds have
    /// reserved; the library's report had no such field, so an embedder
    /// watching memory saw a build's bytes in no figure until it published.
    ///
    /// The build here is one this thread makes on the database's own graph,
    /// held at the point where it has reserved and read nothing, and the
    /// report is taken there. The figures are the process's, and other
    /// tests of this binary may build beside this one: at least this build
    /// and its bytes are named.
    #[test]
    fn a_memory_report_taken_while_a_build_holds_its_reservation_names_it() {
        let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
        let mut s = db.session().expect("a session");
        s.run("UNWIND range(1, 2000) AS i CREATE (:Item {code: i})", ()).expect("the rows");
        drop(s);
        let g = db
            .inner
            .host
            .graphs()
            .into_iter()
            .find(|g| g.label_token_peek("Item").is_some())
            .expect("the session's graph is held open");

        let seen: Arc<Mutex<Option<MemoryReport>>> = Arc::new(Mutex::new(None));
        let (at_the_build, reporter) = (Arc::clone(&seen), db.clone());
        engram_graph::set_build_reserved_hook_for_test(Some(Box::new(move || {
            *at_the_build.lock().expect("lock") = Some(reporter.admin().memory());
        })));
        let sought = g
            .under_maintenance_view(|| g.index_probe_eq_scoped("code", &Value::Int(7), None, Some("Item")))
            .expect("the graph's view");
        engram_graph::set_build_reserved_hook_for_test(None);
        assert_eq!(sought.expect("a seek").map(|ids| ids.len()), Some(1), "the premise: the index was built and answers");

        let report = (*seen.lock().expect("lock")).expect("the premise: the seek built an index on this thread");
        assert!(
            report.builds_in_flight >= 1,
            "a report taken while a build held its reservation names no build in flight: {report:?}"
        );
        // Its 2,000 rows at an entry each, at the least.
        assert!(
            report.build_bytes_reserved >= 2_000 * 32,
            "the report names less than the build reserved for its 2,000 rows: {report:?}"
        );
        // Published, the index is in the report's own figures.
        let after = db.admin().memory();
        assert!(after.range_indexes >= 1 && after.range_index_bytes > 0, "{after:?}");
        drop(g);
        db.close().expect("close");
    }
}
