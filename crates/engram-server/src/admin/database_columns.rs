//! The column statements on a namespace's second database: `ON GRAPH r/n
//! DATABASE name` in `CREATE`, `ROTATE` and `DROP COLUMN KEY`, in `ALTER
//! PROPERTY`, and in `SHOW ENCRYPTED PROPERTIES`.
//!
//! Each runs as the same statement on the graph the database is under, by the
//! same road, once the database is found. So what it needs, what waits for a
//! second principal, what goes on the record and what a start goes on with
//! are what they are on a home; and the keys go with the database, since a
//! drop destroys every column key its graph has.
//!
//! **The right first, then the name, then the graph.** Whoever has no right to
//! the realm's columns is refused as on the home, with nothing looked up.
//! Whoever has it and administers no realm (a key administrator, a security
//! administrator) is told no name, so none is looked up for them: they give
//! the database's identity, which the listings they may read hold, and which
//! nobody guesses.
//!
//! **A number reaches none.** A statement that gives a database's hidden
//! number is answered as one that gives a number nothing is under.

use engram_authz::AdminRight;
use engram_bolt::{AdminContext, AdminRefusal};
use engram_cypher::AdminCmd;
use engram_key::{Namespace, Realm};

use super::{Administration, invalid};
use crate::databases::HOME;

/// The graph a column statement names, where `cmd` is one.
fn graph_of(cmd: &AdminCmd) -> Option<(Realm, Namespace)> {
    match cmd {
        AdminCmd::CreateColumnKey { realm, ns, .. }
        | AdminCmd::RotateColumnKey { realm, ns, .. }
        | AdminCmd::DropColumnKey { realm, ns, .. }
        | AdminCmd::EncryptProperty { realm, ns, .. }
        | AdminCmd::DecryptProperty { realm, ns, .. }
        | AdminCmd::AuditReads { realm, ns, .. } => Some((Realm(*realm), Namespace(*ns))),
        AdminCmd::ShowEncrypted { graph } => graph.map(|(realm, ns)| (Realm(realm), Namespace(ns))),
        _ => None,
    }
}

/// `cmd` on the graph under `number` of the realm it names.
fn on(cmd: &AdminCmd, number: Namespace) -> AdminCmd {
    let mut cmd = cmd.clone();
    match &mut cmd {
        AdminCmd::CreateColumnKey { ns, .. }
        | AdminCmd::RotateColumnKey { ns, .. }
        | AdminCmd::DropColumnKey { ns, .. }
        | AdminCmd::EncryptProperty { ns, .. }
        | AdminCmd::DecryptProperty { ns, .. }
        | AdminCmd::AuditReads { ns, .. } => *ns = number.0,
        AdminCmd::ShowEncrypted { graph: Some((_, ns)) } => *ns = number.0,
        _ => {}
    }
    cmd
}

impl Administration {
    /// `cmd`, a column statement `ON … DATABASE name`, as the statement on
    /// that database's graph. `None`: it names no database, and runs as it
    /// is.
    pub(super) fn columns_of_a_database(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        cmd: &AdminCmd,
    ) -> Result<Option<AdminCmd>, AdminRefusal> {
        let databases = self.registry.databases();
        let AdminCmd::OnDatabase { name, of } = cmd else {
            let Some((realm, ns)) = graph_of(cmd).filter(|(realm, ns)| databases.hides(*realm, *ns)) else {
                return Ok(None);
            };
            self.may_state_columns(cx, word, cmd, (realm, ns))?;
            // A listing of a number nothing is under is empty.
            if matches!(cmd, AdminCmd::ShowEncrypted { .. }) {
                return Ok(Some(on(cmd, Namespace(u32::MAX))));
            }
            return Err(invalid(format!("graph {}/{} is not declared on this server", realm.0, ns.0)));
        };
        let Some((realm, home)) = graph_of(of) else {
            return Err(invalid("a database is named after the graph of a column statement"));
        };
        self.may_state_columns(cx, word, of, (realm, home))?;
        if name.eq_ignore_ascii_case(HOME) {
            return Ok(Some(AdminCmd::clone(of)));
        }
        let policy = cx.caller.policy;
        let named = policy.has_right(AdminRight::TenantSchema(realm)) || policy.has_right(AdminRight::TenantGrants(realm));
        match self.database_called(realm, home, name, named) {
            Some(d) => Ok(Some(on(of, d.number))),
            None => Err(AdminRefusal::new(
                "Neo.ClientError.Database.DatabaseNotFound",
                format!("graph {}/{} has no database of this name", realm.0, home.0),
            )),
        }
    }

    /// `text` with each database's graph in it, a realm and a hidden number,
    /// as a statement names it: its home, and `DATABASE` with its identity.
    /// What is said of a column names its graph by two numbers, and tells
    /// what to run on it; no statement reaches a database by the second. For
    /// whoever named the database, and for the server's log.
    pub(crate) fn in_words(&self, text: &str) -> String {
        let databases = self.registry.databases();
        let digit = |c: char| c.is_ascii_digit();
        let (mut said, mut rest) = (String::with_capacity(text.len()), text);
        while let Some(slash) = rest.find('/') {
            let (before, after) = (&rest[..slash], &rest[slash + 1..]);
            let start = before.trim_end_matches(digit).len();
            let end = after.len() - after.trim_start_matches(digit).len();
            let graph = before[start..].parse::<u32>().ok().zip(after[..end].parse::<u32>().ok());
            match graph.and_then(|(realm, number)| databases.at(Realm(realm), Namespace(number))) {
                Some(d) => {
                    said.push_str(&before[..start]);
                    said.push_str(&format!("{}/{} DATABASE `{}`", d.realm.0, d.home.0, d.identity()));
                }
                None => said.push_str(&rest[..slash + 1 + end]),
            }
            rest = &after[end..];
        }
        said.push_str(rest);
        said
    }

    /// What `cmd`, a column statement on `graph`, asks of its session before
    /// anything is said of the graph: by the checks it meets again as it
    /// runs.
    fn may_state_columns(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        cmd: &AdminCmd,
        (realm, ns): (Realm, Namespace),
    ) -> Result<(), AdminRefusal> {
        match cmd {
            AdminCmd::AuditReads { on, .. } => self.may_audit_reads(cx, word, realm, ns, *on),
            AdminCmd::ShowEncrypted { .. } => self.may_list_encrypted(cx, word, Some(realm)),
            _ => self.column_rights(cx, word, realm, ns).map(|_| ()),
        }
    }
}
