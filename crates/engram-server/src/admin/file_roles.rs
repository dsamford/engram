//! A role the configuration file declares under the name of one the catalogue holds.
//!
//! THE FILE'S IS THE ONE THAT COUNTS, as it is written there. While the file has the name, every
//! GRANT to the stored role is void, and every binding of it: what was given under a name is not
//! for whom the file gives the name to, nor the other way about. A DENY stands, and falls on the
//! file's role: closed rather than open.
//!
//! NOTHING IS DELETED FOR IT. The stored rows stay, `SHOW PRIVILEGES` lists the void grants as
//! void, and once the file has the name no more the stored role is whole again. It is said at
//! every start, among the weakened defaults and so on the configuration's audit record, with
//! both ways out: another name in the file, or `DROP ROLE`, which takes the stored role with its
//! grants and bindings, and nothing of the file's. A DENY that falls on the file's role stays
//! then too, until it is revoked: dropping a role opens nothing.
//!
//! WHICH ROLES: two that cannot both be declared ([`clash`]), so of one realm, or one of the
//! two the whole server's. Realms have names of their own, and two realms' roles of one name
//! stand beside each other.
//!
//! WHOSE A ROW IS goes by the stored roles alone, as if there were no file: a grant names its
//! role and not where that is declared. One made by statement to a role that only the file
//! declares is that role's. So while both are there no statement grants to the name: the next
//! start would find it void.
//!
//! WHAT A NAME LEAVES BEHIND. A grant or a binding made by statement to a role of the file stays
//! in the catalogue when the file has the name no more, and gives nobody anything there. The next
//! role made by statement under the name is another one: `CREATE ROLE` takes them away
//! ([`Administration::left_to`]), and a DENY among them falls on the new role.

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

use engram_audit::{DdlTarget, Party, SchemaName};
use engram_authz::{Action, CatalogueRow, Effect, Grant, PolicyError, PolicySnapshot, Resource, RoleKey};
use engram_bolt::{AdminContext, AdminRefusal};
use engram_cypher::{AdminUser, Value};
use engram_graph::QueryResult;
use engram_key::{Kind, Realm};
use engram_observe::counted;

use super::{
    Administration, ddl_on, describe, describe_condition, done, format_rfc3339, invalid, issuer_of, later_rights, may_belong,
    member_realm, role_realms, stored_catalogue_rows, table, text,
};

/// What `SHOW PRIVILEGES` says of a void grant.
const VOID: &str = "void: the configuration file declares a role of this name";

/// Whether roles of one name, of realm `a` and of realm `b`, cannot both be declared.
fn clash(a: Option<Realm>, b: Option<Realm>) -> bool {
    a == b || a.is_none() || b.is_none()
}

/// Both ways out for whom a stored role `name` of `realm` stands beside the file's. The name as
/// a statement writes it, and on one line whatever is in it.
fn ways_out(name: &str, realm: Option<Realm>) -> String {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let plain = name.chars().all(word) && !name.starts_with(|c: char| c.is_ascii_digit());
    let written = if plain {
        name.to_string()
    } else {
        format!("`{}`", engram_observe::escape_for_log(&name.replace('`', "``")))
    };
    let which = realm.map_or(String::new(), |r| format!(" FOR REALM {}", r.0));
    format!("give the role in the file another name, or DROP ROLE {written}{which}")
}

/// Whose a role of `realm` is, after its name.
fn whose(realm: Option<Realm>) -> String {
    realm.map_or(String::new(), |r| format!(" of realm {}", r.0))
}

/// What the file's roles make void of the catalogue.
#[derive(Default)]
struct Void {
    /// Every stored role, and no other. Of a server's and a realm's of one name, which no
    /// statement makes, the realm's.
    stored: PolicySnapshot,
    /// Those of them whose name the file has.
    roles: BTreeSet<RoleKey>,
    grants: Vec<Grant>,
    /// Their bindings, as they are stored.
    bindings: Vec<CatalogueRow>,
}

impl Void {
    /// The stored role `row` is about, where the file has its name.
    fn role_of(&self, row: &CatalogueRow) -> Option<&RoleKey> {
        let key = match row {
            CatalogueRow::Role { name, realm } => (*realm, name.clone()),
            // One that is no realm's role's is the server's.
            CatalogueRow::Grant(g) => self.stored.grant_role(g).unwrap_or_else(|_| (None, g.role().to_string())),
            CatalogueRow::Binding { role, realm, .. } => (*realm, role.clone()),
            CatalogueRow::LegacyBinding { role, .. } => self.stored.resolve_role(role).ok()?,
            _ => return None,
        };
        self.roles.get(&key)
    }

    /// Whether `row` counts for nothing beside the roles of `file`: all that is of such a role,
    /// but a deny that falls on the file's.
    fn has(&self, file: &PolicySnapshot, row: &CatalogueRow) -> bool {
        // As nearly always.
        if self.roles.is_empty() {
            return false;
        }
        let falls = |g: &Grant| g.effect() == Effect::Deny && file.grant_role(g).is_ok();
        self.role_of(row).is_some() && !matches!(row, CatalogueRow::Grant(g) if falls(g))
    }
}

/// The void rows of an open catalogue.
pub(super) struct FileRoles(Mutex<Void>);

impl FileRoles {
    /// What `file` makes void of `rows`, the catalogue's.
    pub(super) fn of(file: &PolicySnapshot, rows: &[CatalogueRow]) -> FileRoles {
        let mut void = Void::default();
        let mut stored: Vec<(Option<Realm>, &String)> = rows
            .iter()
            .filter_map(|row| match row {
                CatalogueRow::Role { name, realm } => Some((*realm, name)),
                _ => None,
            })
            .collect();
        // The realms' first, whichever order the rows lie in: a catalogue may hold a server's and
        // a realm's of one name, made while the file's stood before the server's and nothing
        // said so.
        stored.sort_by_key(|(realm, _)| realm.is_none());
        for (realm, name) in stored {
            let _ = void.stored.declare_role(name, realm);
            if file.roles_named(name).any(|d| clash(realm, d.realm())) {
                void.roles.insert((realm, name.clone()));
            }
        }
        // As nearly always.
        if void.roles.is_empty() {
            return FileRoles(Mutex::new(void));
        }
        for row in rows {
            if !void.has(file, row) {
                continue;
            }
            match row {
                CatalogueRow::Grant(g) => void.grants.push(g.clone()),
                CatalogueRow::Binding { .. } | CatalogueRow::LegacyBinding { .. } => void.bindings.push(row.clone()),
                _ => {}
            }
        }
        FileRoles(Mutex::new(void))
    }

    fn held(&self) -> MutexGuard<'_, Void> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `row` is left out of the policy that begins with `file`.
    pub(super) fn takes(&self, file: &PolicySnapshot, row: &CatalogueRow) -> bool {
        self.held().has(file, row)
    }

    /// What the start says, a line for each stored role.
    pub(super) fn said(&self) -> Vec<String> {
        let void = self.held();
        counted!("admin.stored roles void beside one of the file", void.roles.len() as u64);
        let line = |key: &RoleKey| {
            let of = |row: &CatalogueRow| void.role_of(row) == Some(key);
            let given = |effect: Effect| {
                let theirs = |g: &&Grant| g.effect() == effect && of(&CatalogueRow::Grant((*g).clone()));
                void.grants.iter().filter(theirs).count()
            };
            let (grants, denies) = (given(Effect::Allow), given(Effect::Deny));
            let bindings = void.bindings.iter().filter(|b| of(b)).count();
            let (realm, name) = key;
            let missed = match denies {
                0 => String::new(),
                n => format!(", and so are {n} DENY(s) on what the file's role does not reach"),
            };
            format!(
                "the configuration file declares role {name:?}, and the security catalogue holds a role \
                 {name:?}{}: the file's is the one that counts, a DENY to the stored one falls on it, and \
                 {grants} grant(s) and {bindings} binding(s) of the stored one are void{missed} — {}",
                whose(*realm),
                ways_out(name, *realm)
            )
        };
        void.roles.iter().map(line).collect()
    }

    /// Refuses `row`, a grant or a binding a statement asks for, where the next start would find
    /// it void.
    pub(super) fn may_be_given(&self, row: &CatalogueRow) -> Result<(), AdminRefusal> {
        match self.held().role_of(row) {
            None => Ok(()),
            Some((realm, name)) => Err(invalid(format!(
                "role {name:?} is declared in the configuration file, and the security catalogue holds a role of that \
                 name{}, whose grants and bindings are void: this one would be too, from the next start — {} first",
                whose(*realm),
                ways_out(name, *realm)
            ))),
        }
    }

    /// Why no statement gives or takes singly what is of realm `realm`'s stored role `name`,
    /// where the file's of the name is the whole server's.
    pub(super) fn out_of_reach(&self, name: &str, realm: Option<Realm>) -> Option<String> {
        self.held().roles.contains(&(realm, name.to_string())).then(|| {
            format!(
                "role {name:?} is declared in the configuration file, and the security catalogue holds a role of that \
                 name{}, whose grants and bindings are void: none is made or taken away by itself there — {}, which \
                 takes them all",
                whose(realm),
                ways_out(name, realm)
            )
        })
    }

    /// Refuses a role `name` of `realm` that could not be declared beside a stored one, which is
    /// void and so in no policy.
    pub(super) fn may_be_made(&self, name: &str, realm: Option<Realm>) -> Result<(), AdminRefusal> {
        let void = self.held();
        match void.roles.iter().find(|(r, n)| n == name && clash(*r, realm)) {
            None => Ok(()),
            Some((r, _)) => Err(invalid(format!(
                "{}: the security catalogue holds it{}, void beside the configuration file's role of that name — {} first",
                PolicyError::RoleExists(name.into()),
                whose(*r),
                ways_out(name, *r)
            ))),
        }
    }

    /// Keeps a role made by statement among the stored ones.
    pub(super) fn made(&self, name: &str, realm: Option<Realm>) {
        let _ = self.held().stored.declare_role(name, realm);
    }

    /// Refuses a binding that names its role and no realm where stored roles of several realms
    /// have the name: were they void, the file's would be the only one left to find.
    pub(super) fn one_is_meant(&self, name: &str) -> Result<(), PolicyError> {
        match self.held().stored.resolve_role(name) {
            Err(e @ PolicyError::AmbiguousRole(_)) => Err(e),
            _ => Ok(()),
        }
    }

    /// The void grants a `REVOKE` names.
    pub(super) fn grants_of(&self, role: &str, effect: Option<Effect>, action: Action, on: &Resource) -> Vec<Grant> {
        let named = |g: &&Grant| {
            g.role() == role && g.action() == action && g.resource() == on && effect.is_none_or(|e| g.effect() == e)
        };
        self.held().grants.iter().filter(named).cloned().collect()
    }

    /// The void bindings of the role `key` to `issuer`/`subject`.
    pub(super) fn bindings_of(&self, key: &RoleKey, issuer: &str, subject: &str) -> Vec<CatalogueRow> {
        let void = self.held();
        let theirs = |row: &&CatalogueRow| bound(row) == Some((issuer, subject)) && void.role_of(row) == Some(key);
        void.bindings.iter().filter(theirs).cloned().collect()
    }

    /// Lets go of `gone`, rows taken away.
    pub(super) fn forget(&self, gone: &[CatalogueRow]) {
        let mut void = self.held();
        for row in gone {
            match row {
                CatalogueRow::Role { name, realm } => {
                    void.roles.remove(&(*realm, name.clone()));
                    let _ = void.stored.drop_role_in(*realm, name);
                }
                CatalogueRow::Grant(g) => void.grants.retain(|x| x != g),
                row => void.bindings.retain(|x| x != row),
            }
        }
    }
}

/// Whom `row` binds.
fn bound(row: &CatalogueRow) -> Option<(&str, &str)> {
    match row {
        CatalogueRow::Binding { issuer, subject, .. } | CatalogueRow::LegacyBinding { issuer, subject, .. } => {
            Some((issuer.as_str(), subject.as_str()))
        }
        _ => None,
    }
}

impl Administration {
    /// The void stored role `name` names to this session, `FOR REALM realm` where it says so,
    /// among those it administers: the server's, which nothing else names, or a realm's. Refused
    /// where it could be either of two realms' and one is void: the session says which.
    pub(super) fn void_role(
        &self,
        cx: &AdminContext<'_>,
        name: &str,
        realm: Option<Realm>,
    ) -> Result<Option<RoleKey>, AdminRefusal> {
        let administered = role_realms(cx);
        let may = |r: Option<Realm>| administered.as_ref().is_none_or(|v| r.is_some_and(|r| v.contains(&r)));
        let void = self.file_roles.held();
        let named: BTreeSet<Option<Realm>> = void
            .stored
            .roles_named(name)
            .map(|d| d.realm())
            .chain(void.roles.iter().filter(|(_, n)| n == name).map(|(r, _)| *r))
            .filter(|r| may(*r) && realm.is_none_or(|want| *r == Some(want)))
            .collect();
        let key = |r: Option<Realm>| void.roles.get(&(r, name.to_string())).cloned();
        // The server's comes first of all.
        let first = named.first().copied().and_then(key);
        if named.len() < 2 || first.as_ref().is_some_and(|(r, _)| r.is_none()) {
            return Ok(first);
        }
        if !named.iter().any(|r| key(*r).is_some()) {
            return Ok(None);
        }
        let realms: Vec<String> = named.iter().flatten().map(|r| r.0.to_string()).collect();
        Err(invalid(format!("roles of realms {} are named {name:?}: say which, with FOR REALM n", realms.join(" and "))))
    }

    /// What the catalogue still holds for the role `key`, which `next` has just been given: the
    /// grants and bindings of an earlier role of its name, which are not for this one. A DENY
    /// stays, and is put in `next`, as every later start would: how many did is the second.
    pub(super) fn left_to(
        &self,
        next: &mut PolicySnapshot,
        key: &RoleKey,
    ) -> Result<(Vec<CatalogueRow>, usize), AdminRefusal> {
        let (mut left, mut denies) = (Vec::new(), 0);
        for kind in [Kind::GRANT, Kind::LATER_GRANT, Kind::SUBJECT_ROLE] {
            for (body, value) in stored_catalogue_rows(&self.store, kind)? {
                if kind == Kind::LATER_GRANT && body == later_rights::MARK {
                    continue;
                }
                // A right to come is for the version that knows it.
                let Ok(row) = CatalogueRow::decode(kind, &value) else {
                    continue;
                };
                let whose = match &row {
                    CatalogueRow::Grant(g) => next.grant_role(g).ok(),
                    CatalogueRow::Binding { role, realm, .. } => Some((*realm, role.clone())),
                    CatalogueRow::LegacyBinding { role, .. } => next.resolve_role(role).ok(),
                    _ => None,
                };
                if whose.as_ref() != Some(key) {
                    continue;
                }
                let deny = match &row {
                    CatalogueRow::Grant(g) if g.effect() == Effect::Deny => Some(g.clone()),
                    _ => None,
                };
                match deny {
                    Some(deny) => denies += usize::from(next.grant(deny).is_ok()),
                    None => left.push(row),
                }
            }
        }
        Ok((left, denies))
    }

    /// Puts what [`Self::left_to`] found on the record, each as the statement that takes such a
    /// one away is. One the trail does not take makes no role.
    pub(super) fn record_left(
        &self,
        cx: &mut AdminContext<'_>,
        (realm, name): &RoleKey,
        left: &[CatalogueRow],
    ) -> Result<(), AdminRefusal> {
        for row in left {
            let of = DdlTarget::role(name, *realm);
            match row {
                CatalogueRow::Grant(g) => {
                    let on = SchemaName(describe(g.resource()));
                    ddl_on(cx, "REVOKE", of.privilege(Some(g.effect().word()), g.action().word(), on))?;
                }
                row => {
                    if let Some((issuer, subject)) = bound(row) {
                        ddl_on(cx, "REVOKE ROLE", of.grantee(Party::subject(issuer, subject)))?;
                    }
                }
            }
        }
        Ok(())
    }

    /// How many DENYs stored for the void role `key` fall on the file's.
    fn denies_that_fall(&self, key: &RoleKey) -> usize {
        let void = self.file_roles.held();
        let theirs = |g: &&Grant| {
            g.effect() == Effect::Deny
                && !self.base.grants().contains(g)
                && void.role_of(&CatalogueRow::Grant((*g).clone())) == Some(key)
        };
        self.live.load().grants().iter().filter(theirs).count()
    }

    /// `DROP ROLE` of a stored role whose name the file has: it, its void grants and its
    /// bindings. `None`: the statement names no such role. Under the catalogue's lock. The answer
    /// says how many DENYs stay, and on which role.
    pub(super) fn drop_void_role(
        &self,
        cx: &mut AdminContext<'_>,
        word: &'static str,
        name: &str,
        realm: Option<Realm>,
    ) -> Result<Option<QueryResult>, AdminRefusal> {
        let Some(key) = self.void_role(cx, name, realm)? else {
            return Ok(None);
        };
        // Filed under the realm whose role it is, as every drop is.
        if let Some(r) = key.0 {
            cx.caller.realm = r;
        }
        let mut rows: Vec<CatalogueRow> = {
            let void = self.file_roles.held();
            let grants = void.grants.iter().cloned().map(CatalogueRow::Grant);
            grants.chain(void.bindings.iter().cloned()).filter(|row| void.role_of(row) == Some(&key)).collect()
        };
        rows.push(CatalogueRow::Role { name: name.into(), realm: key.0 });
        ddl_on(cx, word, DdlTarget::role(name, key.0))?;
        let writes = rows.iter().map(|row| self.delete(row)).collect::<Result<Vec<_>, _>>()?;
        let stay = self.denies_that_fall(&key);
        self.commit(writes, PolicySnapshot::clone(&self.live.load()))?;
        self.file_roles.forget(&rows);
        let status = match stay {
            0 => format!("dropped; the configuration file's role {name:?} is as it was, and no DENY made by statement falls on it"),
            n => format!(
                "dropped; {n} DENY(s) made by statement stay and fall on the configuration file's role {name:?}: REVOKE \
                 DENY takes one away"
            ),
        };
        let realm = key.0.map_or(Value::Null, |r| Value::Int(i64::from(r.0)));
        let row = vec![text(name), realm, Value::Int(i64::try_from(stay).unwrap_or(i64::MAX)), text(status)];
        Ok(Some(table(&["role", "realm", "denies_left", "status"], vec![row])))
    }

    /// The rows `SHOW PRIVILEGES` has of the void grants, held to what it lists of the others:
    /// the realms this session may see, and what the statement asks for.
    pub(super) fn void_privileges(
        &self,
        cx: &AdminContext<'_>,
        visible: Option<&[Realm]>,
        on: Option<&Resource>,
        role: Option<&str>,
        user: Option<&AdminUser>,
    ) -> Vec<Vec<Value>> {
        let void = self.file_roles.held();
        let listed = |g: &&Grant| {
            visible.is_none_or(|v| g.resource().realm().is_some_and(|r| v.contains(&r)))
                && on.is_none_or(|res| g.resource().covers(res) || res.covers(g.resource()))
                && role.is_none_or(|r| g.role() == r)
        };
        let asked = user.map(|u| (issuer_of(u), u.subject.clone()));
        let live = self.live.load();
        let mut rows = Vec::new();
        for g in void.grants.iter().filter(listed) {
            let key = void.role_of(&CatalogueRow::Grant(g.clone()));
            // Of a role of the whole server, those alone that can belong to the grant's realm: as
            // the grants in force are listed.
            let within = member_realm(g).filter(|_| key.is_some_and(|k| k.0.is_none()));
            let reached = |who: &(&str, &str)| {
                within.is_none_or(|r| may_belong(&live, &self.options.conferrers, who.0, who.1, r))
            };
            let holders: Vec<(&str, &str)> =
                void.bindings.iter().filter(|b| void.role_of(b) == key).filter_map(bound).filter(reached).collect();
            if asked.as_ref().is_some_and(|(i, s)| !holders.iter().any(|h| h.0 == i && h.1 == s)) {
                continue;
            }
            let subjects: Vec<Value> = holders.iter().map(|(i, s)| text(format!("{i}/{s}"))).collect();
            rows.push(vec![
                text(g.role()),
                text(if g.effect() == Effect::Allow { "GRANTED" } else { "DENIED" }),
                text(g.action().word()),
                text(self.described(cx, g.resource())),
                g.valid_until_ms().map_or(Value::Null, |u| text(format_rfc3339(u))),
                text(g.provenance()),
                Value::List(subjects.into()),
                text(VOID),
                if g.condition().is_empty() { Value::Null } else { text(describe_condition(g.condition())) },
                Value::List(Vec::new().into()),
            ]);
        }
        rows
    }
}

/// What `CREATE ROLE` answers: what went of an earlier role of the name, `left`, and how many of
/// its DENYs fall on this one. No row where there was nothing.
pub(super) fn made_anew((realm, name): &RoleKey, left: &[CatalogueRow], denies: usize) -> QueryResult {
    if left.is_empty() && denies == 0 {
        return done();
    }
    let grants = left.iter().filter(|row| matches!(row, CatalogueRow::Grant(_))).count();
    let bindings = left.len() - grants;
    let n = |n: usize| Value::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let status = format!(
        "created; {grants} grant(s) and {bindings} binding(s) stored for an earlier role of this name were taken away, \
         and {denies} DENY(s) stored for it fall on role {name:?}"
    );
    table(
        &["role", "realm", "grants_removed", "bindings_removed", "denies_left", "status"],
        vec![vec![
            text(name.as_str()),
            realm.map_or(Value::Null, |r| Value::Int(i64::from(r.0))),
            n(grants),
            n(bindings),
            n(denies),
            text(status),
        ]],
    )
}

#[cfg(test)]
mod tests {
    use super::super::tests::{
        as_principal, audited_as, by_tad, catalogue, keys, principal, principal_of, sealed_store, statement, tad,
    };
    use super::super::{AdminOptions, Loaded, PARTITION, in_catalogue, key_for};
    use super::*;
    use engram_audit::AuditEvent;
    use engram_authz::AUTHZ_NS;
    use engram_bolt::{AuditRefused, AuditSink, AuditTicket};
    use engram_key::Namespace;
    use engram_store::{Store, StoredValue, SystemWrite, system_commit};

    type Role = (&'static str, Option<u32>);

    /// The catalogue opened where the configuration file declares `roles`, each granted READ of
    /// graph 7/2 there and bound to `filip`, every statement run alone.
    fn opened(store: &Store, roles: &[Role]) -> Loaded {
        let (reg, cap) = catalogue();
        let mut file = PolicySnapshot::new();
        for (name, realm) in roles {
            let realm = realm.map(Realm);
            file.declare_role(name, realm).expect("declared");
            if realm.is_none_or(|r| r == Realm(7)) {
                file.grant(grant(name, Effect::Allow, 2)).expect("granted");
            }
            file.bind_in("local", "filip", realm, name).expect("bound");
        }
        let options = AdminOptions { dual_control: false, request_window_ms: 60_000, clock: || 1_000, ..AdminOptions::default() };
        Administration::open(store.clone(), reg, cap, file, options, Box::new(|_| {})).expect("open")
    }

    fn grant(role: &str, effect: Effect, ns: u32) -> Grant {
        Grant::new(role, effect, Action::Read, Resource::Namespace(Realm(7), Namespace(ns))).expect("a grant")
    }

    /// Writes `rows` as a version does that knows nothing of this rule.
    fn planted(store: &Store, rows: &[CatalogueRow]) {
        let (reg, cap) = catalogue();
        let put = |row: &CatalogueRow| SystemWrite::Put {
            kind: row.kind(),
            partition: PARTITION,
            body: key_for(store, row).expect("a key"),
            value: StoredValue::Plain(row.encode()),
        };
        let writes = in_catalogue(store, || rows.iter().map(put).collect::<Vec<_>>()).expect("keys");
        in_catalogue(store, || system_commit(store, &reg.load(), &cap, AUTHZ_NS, writes)).expect("a view").expect("written");
    }

    fn by_sue(admin: &Administration, src: &str) -> Result<QueryResult, String> {
        as_principal(admin, &principal("sue", &["security_admin"]), &statement(src)).map_err(|r| r.message)
    }

    /// Another tenant's administrator.
    fn eva() -> engram_authz::Principal {
        principal_of("eva", &[8], &["tenant_admin:8"])
    }

    /// Role `packers` of realm 7 with two grants and a deny, bound to `ann`: by statement.
    fn stored(store: &Store) {
        let admin = opened(store, &[]).admin;
        for src in [
            "CREATE ROLE packers FOR REALM 7",
            "GRANT READ ON GRAPH 7/1 TO packers",
            "GRANT IMPORT ON GRAPH 7/1 TO packers",
            "DENY READ ON GRAPH 7/3 TO packers",
            "GRANT ROLE packers FOR REALM 7 TO USER 'ann'",
        ] {
            by_tad(&admin, src);
        }
    }

    /// The policy's grants: effect, action and graph.
    fn grants(admin: &Administration) -> BTreeSet<String> {
        let live = admin.policy().load_full();
        live.grants().iter().map(|g| format!("{} {} {:?}", g.effect().word(), g.action().word(), g.resource())).collect()
    }

    fn named(all: &[Grant]) -> BTreeSet<String> {
        all.iter().map(|g| format!("{} {} {:?}", g.effect().word(), g.action().word(), g.resource())).collect()
    }

    /// What the file grants, and the stored DENY.
    fn of_the_file() -> BTreeSet<String> {
        named(&[grant("packers", Effect::Allow, 2), grant("packers", Effect::Deny, 3)])
    }

    fn has(admin: &Administration, who: &str) -> bool {
        admin.policy().load().is_bound("local", who, "packers")
    }

    /// How many rows the catalogue keeps of roles, grants, later grants with their mark, bindings.
    fn rows(store: &Store) -> [usize; 4] {
        [Kind::ROLE_DEF, Kind::GRANT, Kind::LATER_GRANT, Kind::SUBJECT_ROLE].map(|kind| keys(store, kind).len())
    }

    /// `SHOW PRIVILEGES`' rows whose enforcement says void: access, action and subjects.
    fn shown_void(shown: &QueryResult) -> Vec<String> {
        let void = |row: &&Vec<Value>| matches!(&row[7], Value::Str(s) if s == VOID);
        shown.rows.iter().filter(void).map(|row| format!("{:?} {:?} {:?}", row[1], row[2], row[6])).collect()
    }

    /// The file's role is what the file says, whichever of the two is the whole server's; the
    /// stored one is whole again without it, and no row goes, start after start.
    #[test]
    fn the_files_role_has_nothing_of_the_stored_one_but_its_deny() {
        for store in [Store::new(), sealed_store()] {
            stored(&store);
            let before = rows(&store);
            for role in [("packers", Some(7)), ("packers", None), ("packers", Some(7))] {
                let loaded = opened(&store, &[role]);
                assert_eq!(grants(&loaded.admin), of_the_file(), "a stored grant went to the file's role {role:?}");
                assert!(!has(&loaded.admin, "ann"), "a stored binding gave the file's role {role:?}");
                assert!(has(&loaded.admin, "filip"), "the file's own binding");
                assert_eq!(loaded.admin.take_away_void_rights(&|_, _| Ok(())), None);
                assert_eq!(rows(&store), before, "a void row was deleted beside {role:?}");
                let said: Vec<_> = loaded.weakened.iter().filter(|w| w.contains("\"packers\" of realm 7")).collect();
                assert_eq!(said.len(), 1, "a stored role void beside {role:?} is not said once: {:?}", loaded.weakened);
                assert!(said[0].contains("2 grant(s) and 1 binding(s)"), "{said:?}");
                assert!(said[0].contains("another name, or DROP ROLE packers FOR REALM 7"), "both ways out: {said:?}");
                assert!(!loaded.notices.iter().any(|n| n.contains("not applied")), "{:?}", loaded.notices);
            }
            let admin = opened(&store, &[]).admin;
            assert_eq!(grants(&admin).len(), 3, "the stored role is not whole again once the file has the name no more");
            assert!(has(&admin, "ann") && !has(&admin, "filip"));
        }
    }

    /// A stored role of the whole server beside one of a realm in the file: void in every realm,
    /// and a deny the file's role is out of reach of is listed as void too.
    #[test]
    fn a_stored_role_of_the_whole_server_is_void_beside_a_realms_in_the_file() {
        let store = Store::new();
        let admin = opened(&store, &[]).admin;
        for src in [
            "CREATE ROLE packers",
            "GRANT READ ON GRAPH 0/5 TO packers",
            "DENY READ ON GRAPH 0/6 TO packers",
            "GRANT ROLE packers TO USER 'ann'",
        ] {
            by_sue(&admin, src).unwrap_or_else(|e| panic!("{src}: {e}"));
        }
        let loaded = opened(&store, &[("packers", Some(7))]);
        assert_eq!(grants(&loaded.admin), named(&[grant("packers", Effect::Allow, 2)]));
        assert!(!has(&loaded.admin, "ann"), "a binding of the server's role gave the file's");
        let void = shown_void(&by_sue(&loaded.admin, "SHOW PRIVILEGES").expect("listed"));
        assert_eq!(void.len(), 2, "a deny that falls on nobody is not listed as void: {void:?}");
        assert!(loaded.weakened.iter().any(|w| w.ends_with("or DROP ROLE packers")), "{:?}", loaded.weakened);
        assert!(
            loaded.weakened.iter().any(|w| w.contains("1 grant(s) and 1 binding(s)") && w.contains("1 DENY(s)")),
            "a void deny is said to be a grant: {:?}",
            loaded.weakened
        );
        // The two of the server's name can't be there at once, void or not.
        let made = by_sue(&loaded.admin, "CREATE ROLE packers FOR REALM 8");
        assert!(
            made.as_ref().is_err_and(|e| e.contains("another name, or DROP ROLE packers first")),
            "a role was made beside the server's void one: {made:?}"
        );
        let said = by_sue(&loaded.admin, "DROP ROLE packers").expect("dropped");
        assert_eq!(said.rows[0][2], Value::Int(0), "{said:?}");
        by_sue(&loaded.admin, "CREATE ROLE packers FOR REALM 8").expect("the name is free in realm 8");
    }

    /// A server's role and a realm's of one name, both stored: the realm's stays whole beside a
    /// file's of another realm, and the server's is void, said, and dropped by its name.
    #[test]
    fn a_stored_role_of_the_server_takes_nothing_from_a_realms_of_its_name() {
        for store in [Store::new(), sealed_store()] {
            let of = |realm: Option<u32>| CatalogueRow::Role { name: "packers".into(), realm: realm.map(Realm) };
            let eight = Resource::Namespace(Realm(8), Namespace(1));
            let theirs = Grant::new("packers", Effect::Allow, Action::Read, eight).expect("a grant");
            opened(&store, &[]);
            planted(&store, &[of(None), of(Some(8)), CatalogueRow::Grant(theirs.clone())]);
            let loaded = opened(&store, &[("packers", Some(7))]);
            let live = loaded.admin.policy().load_full();
            assert!(live.grants().contains(&theirs), "a grant of realm 8's role is void beside a file's of realm 7");
            assert!(loaded.weakened.iter().any(|w| w.ends_with("or DROP ROLE packers")), "{:?}", loaded.weakened);
            by_sue(&loaded.admin, "DROP ROLE packers").expect("the server's is dropped by its name");
            assert_eq!(rows(&store)[..2], [1, 1], "realm 8's role or its grant went with the server's");
        }
    }

    /// A binding from before role names had realms names a name alone. Where stored roles of two
    /// realms have it, both void, it is not the file's role that was meant.
    #[test]
    fn a_binding_by_name_alone_does_not_come_to_the_files_role() {
        let store = Store::new();
        let admin = opened(&store, &[]).admin;
        for src in ["CREATE ROLE packers FOR REALM 7", "CREATE ROLE packers FOR REALM 8"] {
            by_sue(&admin, src).expect(src);
        }
        let ann = CatalogueRow::LegacyBinding { issuer: "local".into(), subject: "ann".into(), role: "packers".into() };
        planted(&store, &[ann]);
        for _ in 0..2 {
            let loaded = opened(&store, &[("packers", None)]);
            assert!(!has(&loaded.admin, "ann"), "a binding by name alone gave the file's role");
            assert!(loaded.notices.iter().any(|n| n.contains("not applied")), "{:?}", loaded.notices);
        }
        let which = by_sue(&opened(&store, &[("packers", None)]).admin, "DROP ROLE packers");
        assert!(which.as_ref().is_err_and(|e| e.contains("say which, with FOR REALM n")), "{which:?}");
    }

    /// What was given by statement to a role of the file is not for the next role of the name.
    #[test]
    fn a_role_made_anew_has_nothing_that_was_given_to_one_of_the_file() {
        for store in [Store::new(), sealed_store()] {
            let admin = opened(&store, &[("packers", Some(7))]).admin;
            for src in GIVEN {
                by_tad(&admin, src);
            }
            let admin = opened(&store, &[]).admin;
            assert_eq!(grants(&admin).len(), 0, "no role has the name");
            let said = by_tad(&admin, "CREATE ROLE packers FOR REALM 7");
            let numbers = [2, 1, 1].map(Value::Int);
            assert_eq!(said.rows[0][2..5], numbers, "a CREATE ROLE does not say what it took away and what stays: {said:?}");
            assert_eq!(said.columns[2..5], ["grants_removed", "bindings_removed", "denies_left"]);
            assert_eq!(by_tad(&admin, "CREATE ROLE loaders FOR REALM 7").rows.len(), 0, "there was nothing to say");
            let deny = named(&[grant("packers", Effect::Deny, 3)]);
            for admin in [&admin, &opened(&store, &[]).admin] {
                assert_eq!(grants(admin), deny, "a new role has what was granted to the file's, or lacks its deny");
                assert!(!has(admin, "bo"), "a new role is bound to whom the file's was given");
            }
        }
    }

    /// Two grants, a deny and a binding, by statement, of role `packers` of realm 7.
    const GIVEN: [&str; 4] = [
        "GRANT READ ON GRAPH 7/1 TO packers",
        "GRANT WRITE ON GRAPH 7/1 TO packers",
        "DENY READ ON GRAPH 7/3 TO packers",
        "GRANT ROLE packers FOR REALM 7 TO USER 'bo'",
    ];

    /// A trail that takes every record but those of the statement it names.
    struct Refusing(&'static str);

    impl AuditSink for Refusing {
        fn record(
            &self,
            _: u64,
            _: Realm,
            _: Option<&engram_authz::Principal>,
            event: AuditEvent,
        ) -> Result<Option<AuditTicket>, AuditRefused> {
            match event {
                AuditEvent::Ddl { command, .. } if command == self.0 => Err(AuditRefused),
                _ => Ok(None),
            }
        }
    }

    /// Each record comes before the change: where the trail takes one of them not, no role is
    /// made and nothing stored is touched.
    #[test]
    fn a_role_is_not_made_anew_off_the_record() {
        let store = Store::new();
        let admin = opened(&store, &[("packers", Some(7))]).admin;
        for src in GIVEN {
            by_tad(&admin, src);
        }
        let admin = opened(&store, &[]).admin;
        let before = rows(&store);
        let create = statement("CREATE ROLE packers FOR REALM 7");
        for off in ["CREATE ROLE", "REVOKE", "REVOKE ROLE"] {
            let made = audited_as(&admin, &tad(), &create, &Refusing(off)).map_err(|r| r.message);
            assert!(
                made.as_ref().is_err_and(|e| e.contains("audit trail is unavailable")),
                "a role was made though the trail did not take the record of {off}: {made:?}"
            );
            assert_eq!(rows(&store), before, "a refused CREATE ROLE changed the catalogue: {off}");
            assert!(admin.policy().load().roles_named("packers").next().is_none(), "the role is there: {off}");
        }
        audited_as(&admin, &tad(), &create, &Refusing("DROP ROLE")).map_err(|r| r.message).expect("made");
        assert_eq!(rows(&store), [1, 1, 1, 0]);
    }

    /// Whom a void role of the whole server was bound to is not told to one realm's
    /// administrator, as it is not of a role in force.
    #[test]
    fn a_void_grant_names_no_identity_of_another_realm() {
        let store = Store::new();
        let role = CatalogueRow::Role { name: "packers".into(), realm: None };
        let (issuer, subject) = ("local".into(), "ann".into());
        let ann = CatalogueRow::Binding { issuer, subject, role: "packers".into(), realm: None };
        opened(&store, &[]);
        planted(&store, &[role, ann, CatalogueRow::Grant(grant("packers", Effect::Allow, 1))]);
        let admin = opened(&store, &[("packers", Some(7))]).admin;
        let shown = shown_void(&by_tad(&admin, "SHOW PRIVILEGES"));
        assert_eq!(shown.len(), 1, "{shown:?}");
        assert!(!shown[0].contains("ann"), "a void grant told a realm's administrator of another's identity: {shown:?}");
    }

    /// A role's name is what a statement wrote: whatever is in it, the start says one line.
    #[test]
    fn a_name_with_a_line_break_makes_no_second_line() {
        let store = Store::new();
        by_tad(&opened(&store, &[]).admin, "CREATE ROLE `pack\ners` FOR REALM 7");
        let said = opened(&store, &[("pack\ners", Some(7))]).weakened;
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(!said[0].contains('\n'), "a role's name began a line of the log: {said:?}");
    }

    /// The case nearly every server is: a role of the file alone, given more by statement. What it
    /// was given stands, before a restart and after, and no start says a word.
    #[test]
    fn a_role_of_the_file_alone_keeps_what_statements_gave_it() {
        for (store, realm) in [(Store::new(), Some(7)), (sealed_store(), Some(7)), (sealed_store(), None)] {
            let file = [("packers", realm)];
            let first = opened(&store, &file).admin;
            // Of the whole server's role a security administrator, on what is the server's.
            let given: &[&str] = match realm {
                Some(_) => &GIVEN,
                None => &["GRANT READ ON GRAPH 0/5 TO packers", "GRANT ROLE packers TO USER 'bo'"],
            };
            for src in given {
                let who = if realm.is_some() { tad() } else { principal("sue", &["security_admin"]) };
                as_principal(&first, &who, &statement(src)).unwrap_or_else(|r| panic!("{src}: {}", r.message));
            }
            let (held, stored) = (grants(&first), rows(&store));
            // One of them is a binding, and the file has a grant of its own.
            assert_eq!((held.len(), stored[1] + stored[3]), (given.len(), given.len()), "{held:?}, {stored:?}");
            for start in 1..=2 {
                let loaded = opened(&store, &file);
                assert_eq!(grants(&loaded.admin), held, "a role of the file alone lost what it was granted, start {start}");
                assert!(has(&loaded.admin, "bo"), "a role of the file alone lost whom it was given to, start {start}");
                assert!(has(&loaded.admin, "filip"));
                assert_eq!(loaded.weakened, Vec::<String>::new(), "a start warns of a role of the file alone");
                assert!(!loaded.notices.iter().any(|n| n.contains("packers")), "{:?}", loaded.notices);
                assert_eq!(loaded.admin.take_away_void_rights(&|_, _| Ok(())), None);
                assert_eq!(rows(&store), stored, "a start changed the catalogue");
                let shown = by_sue(&loaded.admin, "SHOW PRIVILEGES").expect("listed");
                assert_eq!((shown_void(&shown).len(), shown.rows.len()), (0, held.len()), "{shown:?}");
            }
        }
    }

    /// Realms have names of their own: a role the file declares for another realm takes nothing.
    #[test]
    fn a_role_of_another_realm_in_the_file_leaves_the_stored_one_whole() {
        let store = Store::new();
        stored(&store);
        let loaded = opened(&store, &[("packers", Some(8)), ("loaders", None)]);
        assert_eq!(grants(&loaded.admin).len(), 4, "a role of realm 8 took from realm 7's, or loaders have not the file's");
        assert!(has(&loaded.admin, "ann"), "a role of realm 8 made realm 7's void");
        assert!(!loaded.weakened.iter().any(|w| w.contains("packers")), "{:?}", loaded.weakened);
    }

    /// A void grant is listed as void, with whom it was for; the file's as enforced. Of roles
    /// there is the file's alone.
    #[test]
    fn a_void_grant_is_shown_as_void() {
        let store = Store::new();
        stored(&store);
        let admin = opened(&store, &[("packers", Some(7))]).admin;
        let shown = by_tad(&admin, "SHOW PRIVILEGES");
        let void = shown_void(&shown);
        assert_eq!((void.len(), shown.rows.len()), (2, 4), "a void grant is not listed as void: {shown:?}");
        assert!(void.iter().all(|row| row.contains("GRANTED") && row.contains("local/ann")), "{void:?}");
        assert_eq!(shown_void(&by_tad(&admin, "SHOW PRIVILEGES FOR USER 'ann'")).len(), 2);
        assert_eq!(shown_void(&by_tad(&admin, "SHOW PRIVILEGES FOR USER 'filip'")).len(), 0);
        let elsewhere = as_principal(&admin, &eva(), &statement("SHOW PRIVILEGES")).expect("listed");
        assert_eq!(elsewhere.rows.len(), 0, "another realm's void grants were listed");
        let roles = by_sue(&admin, "SHOW ROLES").expect("listed");
        let of_name = roles.rows.iter().filter(|row| matches!(&row[0], Value::Str(s) if s == "packers"));
        assert_eq!(of_name.count(), 1);
    }

    /// `DROP ROLE` takes the stored role, its void grants and its bindings; the file's stays as it
    /// was, and so does the deny that falls on it. The name may be granted to again, and that
    /// stands at the next start.
    #[test]
    fn a_drop_takes_the_stored_role_and_never_the_files() {
        for (store, file) in [(Store::new(), Some(7)), (sealed_store(), Some(7)), (sealed_store(), None)] {
            stored(&store);
            let file = [("packers", file)];
            let admin = opened(&store, &file).admin;
            for src in ["GRANT READ ON GRAPH 7/1 TO packers", "GRANT ROLE packers FOR REALM 7 TO USER 'bo'"] {
                let refused = as_principal(&admin, &super::super::tests::tad(), &statement(src));
                let said = refused.map(|_| ()).map_err(|r| r.message);
                assert!(said.is_err(), "{src}: given beside a void role, it would be void at the next start");
                assert!(
                    said.as_ref().is_err_and(|e| e.contains("another name, or DROP ROLE packers FOR REALM 7")),
                    "{src}: a refusal does not say both ways out: {said:?}"
                );
            }
            // Where the file's is the whole server's, a tenant's administrator takes nothing away
            // singly, and is told what does.
            if file[0].1.is_none() {
                for src in ["REVOKE READ ON GRAPH 7/1 FROM packers", "REVOKE ROLE packers FROM USER 'ann'"] {
                    let refused = as_principal(&admin, &super::super::tests::tad(), &statement(src)).map_err(|r| r.message);
                    assert!(
                        refused.as_ref().is_err_and(|e| e.contains("or DROP ROLE packers FOR REALM 7")),
                        "{src}: a tenant's administrator is not told of DROP ROLE: {refused:?}"
                    );
                }
            }
            let other = as_principal(&admin, &eva(), &statement("DROP ROLE packers FOR REALM 7"));
            let other = other.map(drop).map_err(|r| r.message);
            assert!(
                other.as_ref().is_err_and(|e| e.contains("this session may not drop role")),
                "another tenant's administrator dropped the stored role: {other:?}"
            );

            let said = by_tad(&admin, "DROP ROLE packers FOR REALM 7");
            assert_eq!(said.rows[0][2], Value::Int(1), "a drop does not say how many DENYs stay: {said:?}");
            let on = "1 DENY(s) made by statement stay and fall on the configuration file's role \"packers\"";
            assert!(matches!(&said.rows[0][3], Value::Str(s) if s.contains(on)), "nor on which role: {said:?}");
            assert_eq!(rows(&store), [0, 1, 1, 0], "the stored role's rows are not gone, or more went: {file:?}");
            assert_eq!(shown_void(&by_sue(&admin, "SHOW PRIVILEGES").expect("listed")).len(), 0);
            let again = by_sue(&admin, "DROP ROLE packers");
            assert!(again.is_err_and(|e| e.contains("declared in the configuration file")), "the file's role was dropped");
            for admin in [&admin, &opened(&store, &file).admin] {
                assert_eq!(grants(admin), of_the_file(), "a drop of the stored role changed the file's: {file:?}");
                assert!(has(admin, "filip") && !has(admin, "ann"));
            }
            assert!(!opened(&store, &file).weakened.iter().any(|w| w.contains("packers")), "said though it is gone");
            assert_eq!(grants(&opened(&store, &[]).admin).len(), 0, "a dropped role came back with the name gone from the file");
        }
        let store = Store::new();
        stored(&store);
        let file = [("packers", Some(7))];
        let admin = opened(&store, &file).admin;
        by_tad(&admin, "DROP ROLE packers");
        by_tad(&admin, "GRANT READ ON GRAPH 7/1 TO packers");
        assert_eq!(grants(&opened(&store, &file).admin).len(), 3, "a grant to the role of the file alone fell");
    }

    /// A grant or a binding taken away while it is void is gone for good.
    #[test]
    fn what_is_revoked_while_void_does_not_come_back() {
        let store = sealed_store();
        stored(&store);
        let admin = opened(&store, &[("packers", Some(7))]).admin;
        by_tad(&admin, "REVOKE READ ON GRAPH 7/1 FROM packers");
        by_tad(&admin, "REVOKE ROLE packers FOR REALM 7 FROM USER 'ann'");
        assert_eq!(shown_void(&by_tad(&admin, "SHOW PRIVILEGES")).len(), 1);
        let twice = as_principal(&admin, &super::super::tests::tad(), &statement("REVOKE READ ON GRAPH 7/1 FROM packers"));
        assert!(twice.is_err_and(|r| r.message.contains("nothing grants READ")), "it was there still");
        let admin = opened(&store, &[]).admin;
        assert_eq!(grants(&admin).len(), 2, "a grant revoked while it was void came back");
        assert!(!has(&admin, "ann"), "a binding revoked while it was void came back");
    }
}
