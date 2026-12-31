//! Grants of the rights a version before this one does not know, and what becomes of them when
//! such a version has served the directory.
//!
//! A version refuses to start over a grant whose right it does not know. So a right past the
//! eleventh is stored under a KIND of its own ([`Kind::LATER_GRANT`]), which a version that
//! does not know the KIND never scans: it starts, and serves without the right. It does not
//! know what it leaves behind either. It drops a role and leaves the grant; made anew, for
//! somebody else, the role would have the right again once a version that knows it is back.
//!
//! THE MARK. Every change this version makes of the catalogue writes one row more, under the
//! same KIND and in the same commit ([`mark`]). It says two things of the rows that say who
//! holds what ([`COMPARED`]):
//!
//! - WHICH THERE ARE, by a digest of their keys as the change leaves them. A row more, a row
//!   fewer or another in its place is another digest.
//! - THAT NONE IS NEWER: a commit's rows all have its stamp, so the mark's own is that of the
//!   last change made by a version that writes one, and a row written since, under whatever
//!   key, has a later one.
//!
//! So at a start the rows are exactly those this version left, or somebody changed them who
//! does not know the later rights: every GRANT of one is then VOID, all of them, since nothing
//! says which role was meant. It is said by name, and an administrator grants again. A row
//! TAKEN AWAY matters as one written does: a role dropped there whose name the configuration
//! file declares since, or an organisation's own binding, gone from before an older one that
//! puts its members elsewhere, gives a right to people who never had it.
//!
//! The mark holds how many rights its writer knew, too: a grant of a right past those is void
//! as well, so that the versions to come can rely on this as this one does. A mark that cannot
//! be read, or is of a form this version does not know, is none.
//!
//! - A DENY is never void for that. It takes nothing from anybody that was theirs.
//! - A grant or a deny whose role is not there any more goes, as it does with a role dropped
//!   here; and so does one on a realm shredded or a namespace dropped.
//!
//! VOID AT ONCE, GONE ONCE RECORDED. A void grant is in no policy from the first. Its row goes
//! when the audit trail has taken the record of it
//! ([`Administration::take_away_void_rights`]); until then no mark is written, so it is void at
//! the next start too.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use engram_audit::{AuditEvent, SchemaName};
use engram_authz::{AUTHZ_NS, Action, CatalogueRow, Effect, Grant, PolicySnapshot, Resource};
use engram_key::{KeyPrefix, Kind, Realm};
use engram_observe::counted;
use engram_store::{
    NamespaceRegistry, OverlayError, SYSTEM_REALM, Store, StoredValue, SystemWrite, SystemWriteCap, system_commit,
};

use super::{Administration, PARTITION, describe_fact, in_catalogue};

/// Where the mark lies: no grant's key, which is a hash of sixteen bytes.
pub(super) const MARK: &[u8] = b"engram-catalogue-last-changed-by-one-who-knows";

/// The rights this version knows.
const KNOWN: u8 = Action::ALL.len() as u8;

/// The mark's form, its first byte: then how many rights its writer knew, then the digest.
const FORM: u8 = 1;

/// The KINDs whose rows the mark speaks of: every one that says who somebody is, what they
/// hold, or what a name stands for. Left out are
///
/// - the later rights' own, which an older version never touches;
/// - the column policy's, which names no role: a reseal writes its progress in its graph's
///   transactions, beside the catalogue's lock, and a mark there would have an administrator's
///   GRANT collide with it;
/// - the requests that wait for a second principal: each start clears those that lapsed, an
///   older version's too, and one gives nobody anything until it is approved, which writes or
///   takes away the rows it is about.
const COMPARED: [Kind; 7] = [
    Kind::NAMESPACE_DECL,
    Kind::ROLE_DEF,
    Kind::GRANT,
    Kind::SUBJECT_ROLE,
    Kind::ORG_BINDING,
    Kind::SUBJECT_REVOCATION,
    Kind::LEGAL_HOLD,
];

/// The keys of compared rows, each with its KIND: in one order, whoever collects them.
type Keys = BTreeSet<(u8, Vec<u8>)>;

/// What the mark says of `keys`: SHA-256 over each, its KIND and its length before it.
fn digest_of(keys: &Keys) -> Vec<u8> {
    let mut all = ring::digest::Context::new(&ring::digest::SHA256);
    for (kind, body) in keys {
        all.update(&[*kind]);
        all.update(&(body.len() as u64).to_be_bytes());
        all.update(body);
    }
    all.finish().as_ref().to_vec()
}

/// What the start says of the grants it found void.
const WHY: &str = "the security catalogue was changed by a version of engram that does not know the rights below, and may \
                   have dropped a role and made another of its name: these grants are taken away, and an administrator \
                   grants again what is still meant";

fn prefix(kind: Kind) -> KeyPrefix {
    KeyPrefix { realm: SYSTEM_REALM, namespace: AUTHZ_NS, kind, partition: PARTITION }
}

/// The mark for the commit of `writes`: of the compared rows as `store` has them, and as these
/// leave them. Under the catalogue's view, and with no other change of it meanwhile.
fn mark(store: &Store, writes: &[SystemWrite]) -> SystemWrite {
    let mut keys = Keys::new();
    for kind in COMPARED {
        keys.extend(store.scan_bodies_prefix(&prefix(kind), &[]).into_iter().map(|body| (kind.byte(), body)));
    }
    for w in writes {
        match w {
            SystemWrite::Put { kind, body, .. } if COMPARED.contains(kind) => {
                keys.insert((kind.byte(), body.clone()));
            }
            SystemWrite::Delete { kind, body, .. } => {
                keys.remove(&(kind.byte(), body.clone()));
            }
            SystemWrite::Put { .. } => {}
        }
    }
    let mut value = vec![FORM, KNOWN];
    value.extend(digest_of(&keys));
    SystemWrite::Put {
        kind: Kind::LATER_GRANT,
        partition: PARTITION,
        body: MARK.to_vec(),
        value: StoredValue::Plain(value),
    }
}

/// Whether a grant of right number `right` is void by a mark whose writer knew the first `knew`
/// rights, `since`: whether the rows are others than it left.
fn falls(right: u8, knew: u8, since: bool) -> bool {
    since || right > knew
}

/// The grants of later rights that are void: in no policy, their rows there until they are on
/// the record.
#[derive(Debug, Default)]
pub(super) struct Void(Vec<CatalogueRow>);

impl Void {
    /// Which of `found`, the catalogue's rows as they are stored, are void.
    pub(super) fn of(store: &Store, found: &[(Kind, Vec<u8>, CatalogueRow)]) -> Void {
        let given = || found.iter().filter_map(|(_, _, row)| later_grant(row).filter(|g| g.effect() == Effect::Allow));
        if given().next().is_none() {
            return Void::default();
        }
        let marked = store.get_versioned(&prefix(Kind::LATER_GRANT), MARK);
        let (knew, said, at) = match &marked {
            Some((value, at)) => match &value[..] {
                [FORM, knew, said @ ..] => (*knew, said, *at),
                _ => (0, &[][..], 0),
            },
            None => (0, &[][..], 0),
        };
        let compared = || found.iter().filter(|(kind, _, _)| COMPARED.contains(kind));
        let newer = compared()
            .any(|(kind, body, _)| store.get_versioned(&prefix(*kind), body).is_none_or(|(_, written)| written > at));
        let others = digest_of(&compared().map(|(kind, body, _)| (kind.byte(), body.clone())).collect()) != said;
        let since = newer || others;
        let void = |g: &&Grant| falls(engram_authz::right_number(g.action()), knew, since);
        Void(given().filter(void).map(|g| CatalogueRow::Grant(g.clone())).collect())
    }

    /// Whether `row` is applied to `policy`, which has the roles by now: not one that is void,
    /// nor one whose role is not there, which is void from here.
    pub(super) fn lets(&mut self, policy: &PolicySnapshot, row: &CatalogueRow) -> bool {
        if self.0.contains(row) {
            return false;
        }
        let gone = later_grant(row).is_some_and(|g| policy.grant_role(g).is_err());
        if gone {
            self.0.push(row.clone());
        }
        !gone
    }

    /// Takes out of `policy` those on a realm shredded or a namespace dropped, but what the
    /// configuration grants, `base`.
    pub(super) fn with_the_dead(&mut self, policy: &mut PolicySnapshot, base: &PolicySnapshot) {
        let dead = |g: &&Grant| {
            let on = g.resource();
            let dropped = matches!(on, Resource::Namespace(r, n) if policy.is_dropped(*r, *n));
            dropped || on.realm().is_some_and(|r| policy.is_shredded(r))
        };
        let stored = |g: &&Grant| engram_authz::is_later_right(g.action()) && !base.grants().contains(g);
        let dead: Vec<Grant> = policy.grants().iter().filter(stored).filter(dead).cloned().collect();
        for g in dead {
            policy.revoke(&g);
            self.0.push(CatalogueRow::Grant(g));
        }
    }

    /// Commits `writes`, a change of the catalogue, with the mark where nothing void waits:
    /// under the catalogue's view, as every write of it is.
    pub(super) fn commit(
        &self,
        store: &Store,
        registry: &NamespaceRegistry,
        cap: &SystemWriteCap,
        mut writes: Vec<SystemWrite>,
    ) -> Result<u64, OverlayError> {
        if self.0.is_empty() {
            let mark = mark(store, &writes);
            writes.push(mark);
        }
        system_commit(store, registry, cap, AUTHZ_NS, writes)
    }

    /// What the start says of them.
    pub(super) fn said(&self) -> Option<String> {
        let named: Vec<String> = self.0.iter().map(describe_fact).collect();
        (!named.is_empty()).then(|| format!("{WHY}; or their role, realm or namespace is gone: {}", named.join("; ")))
    }
}

/// The grant `row` is, where it is one of a later right.
fn later_grant(row: &CatalogueRow) -> Option<&Grant> {
    match row {
        CatalogueRow::Grant(g) if engram_authz::is_later_right(g.action()) => Some(g),
        _ => None,
    }
}

/// The void grants of an open catalogue.
pub(super) struct Waiting(Mutex<Void>);

impl Waiting {
    pub(super) fn new(void: Void) -> Waiting {
        Waiting(Mutex::new(void))
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Void> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// [`Void::commit`], one at a time, whichever of the catalogue's locks its caller holds:
    /// what the mark says is of the rows this very change leaves.
    pub(super) fn commit(
        &self,
        store: &Store,
        registry: &NamespaceRegistry,
        cap: &SystemWriteCap,
        writes: Vec<SystemWrite>,
    ) -> Result<u64, OverlayError> {
        self.held().commit(store, registry, cap, writes)
    }
}

impl Administration {
    /// At a start, before anything is served: put each void grant on the record, by `record`,
    /// and take their rows away. What could not be done, which the next start does.
    pub fn take_away_void_rights(&self, record: &dyn Fn(Realm, AuditEvent) -> Result<(), String>) -> Option<String> {
        let _g = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut void = self.void_rights.held();
        if void.0.is_empty() {
            return None;
        }
        let stopped = |why: String| Some(format!("grants void since this start wait for the next to be taken away: {why}"));
        let mut writes = Vec::with_capacity(void.0.len() + 1);
        for row in &void.0 {
            let realm = later_grant(row).and_then(|g| g.resource().realm()).unwrap_or(SYSTEM_REALM);
            let event = AuditEvent::privileged_on("void grant taken away at boot", SchemaName(describe_fact(row)));
            if let Err(e) = record(realm, event) {
                return stopped(e);
            }
            match self.delete(row) {
                Ok(w) => writes.push(w),
                Err(e) => return stopped(e.message),
            }
        }
        let written = in_catalogue(&self.store, || {
            let mark = mark(&self.store, &writes);
            writes.push(mark);
            system_commit(&self.store, &self.registry.load(), &self.cap, AUTHZ_NS, writes)
        });
        if let Err(e) = written.map_err(OverlayError::Store).and_then(|w| w) {
            return stopped(e.to_string());
        }
        counted!("admin.void grants of later rights taken away", void.0.len() as u64);
        self.file_roles.forget(&void.0);
        void.0.clear();
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{as_principal, by_tad, catalogue, holding_trail, keys, open, principal, sealed_store, statement};
    use super::super::{AdminOptions, Loaded};
    use super::*;
    use engram_key::Namespace;
    use std::cell::RefCell;

    /// Writes `rows` as a version does that knows neither the KIND nor the mark.
    fn as_the_older_version(store: &Store, rows: Vec<SystemWrite>) {
        let (reg, cap) = catalogue();
        in_catalogue(store, || system_commit(store, &reg.load(), &cap, AUTHZ_NS, rows)).expect("a view").expect("written");
    }

    fn role(name: &str) -> CatalogueRow {
        CatalogueRow::Role { name: name.into(), realm: Some(Realm(7)) }
    }

    fn key(store: &Store, row: &CatalogueRow) -> Vec<u8> {
        super::super::key_for(store, row).expect("a key")
    }

    fn put(store: &Store, row: &CatalogueRow) -> SystemWrite {
        let value = StoredValue::Plain(row.encode());
        SystemWrite::Put { kind: row.kind(), partition: PARTITION, body: key(store, row), value }
    }

    fn delete(store: &Store, row: &CatalogueRow) -> SystemWrite {
        SystemWrite::Delete { kind: row.kind(), partition: PARTITION, body: key(store, row) }
    }

    fn import(effect: Effect, role: &str) -> Grant {
        Grant::new(role, effect, Action::Import, Resource::Namespace(Realm(7), Namespace(1))).expect("a grant")
    }

    /// The later grants in the policy, by effect and role.
    fn held(admin: &Administration) -> Vec<(Effect, String)> {
        let live = admin.policy().load_full();
        let later = live.grants().iter().filter(|g| engram_authz::is_later_right(g.action()));
        later.map(|g| (g.effect(), g.role().to_string())).collect()
    }

    /// The catalogue opened where the configuration file declares `roles` for realm 7, every
    /// statement run alone, at `clock`.
    fn opened(store: &Store, roles: &[&str], clock: fn() -> u64) -> Loaded {
        let (reg, cap) = catalogue();
        let mut file = PolicySnapshot::new();
        roles.iter().for_each(|name| file.declare_role(name, Some(Realm(7))).expect("declared"));
        let options = AdminOptions { dual_control: false, request_window_ms: 60_000, clock, ..AdminOptions::default() };
        Administration::open(store.clone(), reg, cap, file, options, Box::new(|_| {})).expect("open")
    }

    /// The mark as it is stored.
    fn the_mark(store: &Store) -> Vec<u8> {
        store.get(&prefix(Kind::LATER_GRANT), MARK).expect("a mark")
    }

    /// The rows under the later rights' KIND, the mark left out.
    fn stored(store: &Store) -> usize {
        keys(store, Kind::LATER_GRANT).iter().filter(|k| *k != MARK).count()
    }

    /// Two roles that may import, and one that may not, made by statement.
    fn granted(store: &Store) {
        let admin = open(store).expect("open").admin;
        for src in [
            "CREATE ROLE loaders FOR REALM 7",
            "CREATE ROLE clerks FOR REALM 7",
            "GRANT IMPORT ON GRAPH 7/1 TO loaders",
            "GRANT IMPORT ON GRAPH 7/1 TO clerks",
            "DENY IMPORT ON GRAPH 7/1 TO clerks",
        ] {
            by_tad(&admin, src);
        }
        assert_eq!(keys(store, Kind::GRANT).len(), 0, "a right an older version does not know is where it reads grants");
        assert_eq!((held(&admin).len(), stored(store)), (3, 3), "the premise: each is held and stored");
    }

    fn deny_alone() -> Vec<(Effect, String)> {
        vec![(Effect::Deny, "clerks".to_string())]
    }

    /// No row a version before this one scans holds a right it does not know; and with nothing
    /// changed since, every grant stands, start after start, and a change made here leaves them.
    #[test]
    fn a_later_right_is_under_a_kind_of_its_own_and_stands_while_only_this_version_writes() {
        for store in [Store::new(), sealed_store()] {
            granted(&store);
            for _ in 0..2 {
                let loaded = open(&store).expect("open");
                assert_eq!(held(&loaded.admin).len(), 3, "{:?}", loaded.notices);
                by_tad(&loaded.admin, "GRANT READ ON GRAPH 7/1 TO loaders");
                by_tad(&loaded.admin, "REVOKE READ ON GRAPH 7/1 FROM loaders");
            }
            let admin = open(&store).expect("open").admin;
            by_tad(&admin, "DROP ROLE loaders FOR REALM 7");
            assert_eq!((held(&admin).len(), stored(&store)), (2, 2), "a role's later rights go with it");
        }
    }

    /// An older version drops a role and makes another of its name: whoever has that one does
    /// not have the right, nor does anybody else until it is granted again. The deny stands.
    #[test]
    fn a_grant_is_void_once_a_version_that_does_not_know_it_changed_the_catalogue() {
        for store in [Store::new(), sealed_store()] {
            granted(&store);
            as_the_older_version(&store, vec![delete(&store, &role("loaders"))]);
            as_the_older_version(&store, vec![put(&store, &role("loaders"))]);

            let loaded = open(&store).expect("open");
            assert_eq!(held(&loaded.admin), deny_alone(), "a right went to a role made anew by an older version");
            let said = loaded.notices.join("\n");
            let named = |role: &str| said.contains(&format!("GRANT IMPORT on graph 7/1 to role \"{role}\""));
            assert!(named("loaders") && named("clerks"), "the start names each it takes away: {said}");

            // Not on the record, they stay, and are void at the next start too, whatever is changed.
            let refused = loaded.admin.take_away_void_rights(&|_, _| Err("the trail is full".into()));
            assert!(refused.is_some_and(|s| s.contains("the trail is full")), "a grant went that no record names");
            by_tad(&loaded.admin, "GRANT READ ON GRAPH 7/1 TO loaders");
            assert_eq!(stored(&store), 3, "a grant went that is not on the record");
            let loaded = open(&store).expect("open");
            assert_eq!(held(&loaded.admin), deny_alone(), "a void grant came back at the next start");

            let recorded = RefCell::new(Vec::new());
            let done = loaded.admin.take_away_void_rights(&|realm, event| {
                recorded.borrow_mut().push((realm, event));
                Ok(())
            });
            assert_eq!(done, None);
            assert_eq!((recorded.borrow().len(), stored(&store)), (2, 1), "each is on the record, and then gone");
            assert!(recorded.borrow().iter().all(|(realm, _)| *realm == Realm(7)));

            by_tad(&loaded.admin, "GRANT IMPORT ON GRAPH 7/1 TO loaders");
            assert_eq!(held(&open(&store).expect("open").admin).len(), 2, "granted again, it stands");
        }
    }

    /// Without a mark that can be read, with one of a form not known, and with one of a version
    /// that knew fewer rights.
    #[test]
    fn a_grant_is_void_without_a_mark_of_one_who_knows_its_right() {
        type Changed = fn(Vec<u8>) -> Option<Vec<u8>>;
        let cases: [(&str, Changed, bool); 7] = [
            ("the one it left", Some, true),
            ("none", |_| None, false),
            ("nothing in it", |_| Some(Vec::new()), false),
            ("no digest", |m| Some(m[..2].to_vec()), false),
            ("a digest cut short", |m| Some(m[..m.len() - 1].to_vec()), false),
            ("another form", |m| Some([&[FORM + 1][..], &m[1..]].concat()), false),
            ("one who knew less", |m| Some([&[FORM, KNOWN - 1][..], &m[2..]].concat()), false),
        ];
        for (what, changed, stands) in cases {
            let store = Store::new();
            granted(&store);
            let (kind, body) = (Kind::LATER_GRANT, MARK.to_vec());
            let write = match changed(the_mark(&store)) {
                None => SystemWrite::Delete { kind, partition: PARTITION, body },
                Some(value) => SystemWrite::Put { kind, partition: PARTITION, body, value: StoredValue::Plain(value) },
            };
            as_the_older_version(&store, vec![write]);
            let held = held(&open(&store).expect("open").admin);
            assert_eq!(held.len(), if stands { 3 } else { 1 }, "a grant stands or falls by a mark: {what}: {held:?}");
        }
    }

    /// What makes this a road for the rights to come: one who knows thirteen, reading the mark of
    /// one who knew twelve, keeps the twelfth and voids the thirteenth.
    #[test]
    fn the_mark_of_one_who_knew_twelve_keeps_the_twelfth_and_voids_the_thirteenth() {
        let store = Store::new();
        granted(&store);
        assert_eq!(the_mark(&store)[..2], [FORM, KNOWN], "the mark does not say how many rights its writer knew");
        assert_eq!(engram_authz::right_number(Action::Import), 12, "a right's number is for good");
        assert!(!falls(12, 12, false), "the twelfth fell by the mark of one who knew it");
        assert!(falls(13, 12, false), "the thirteenth stood by the mark of one who did not know it");
        assert!(falls(12, 12, true), "the twelfth stood though the rows are others");
    }

    /// A role gone from the configuration file takes its deny along, too; and a right to come is
    /// passed over, and stays.
    #[test]
    fn what_has_no_role_goes_and_a_right_to_come_stays() {
        let store = Store::new();
        let admin = opened(&store, &["loaders", "clerks"], || 1_000).admin;
        for src in
            ["GRANT IMPORT ON GRAPH 7/1 TO loaders", "GRANT IMPORT ON GRAPH 7/1 TO clerks", "DENY IMPORT ON GRAPH 7/1 TO clerks"]
        {
            by_tad(&admin, src);
        }
        let mut to_come = CatalogueRow::Grant(import(Effect::Allow, "loaders")).encode();
        let at = to_come.iter().rposition(|b| *b == KNOWN).expect("the right's number");
        to_come[at] = KNOWN + 1;
        let body = vec![9; 16];
        let value = StoredValue::Plain(to_come);
        as_the_older_version(&store, vec![SystemWrite::Put { kind: Kind::LATER_GRANT, partition: PARTITION, body, value }]);

        let mut file = PolicySnapshot::new();
        file.declare_role("loaders", Some(Realm(7))).expect("declared");
        let (reg, cap) = catalogue();
        let loaded = Administration::open(store.clone(), reg, cap, file, AdminOptions::default(), Box::new(|_| {}));
        let loaded = loaded.unwrap_or_else(|e| panic!("a start over a right to come: {e}"));
        assert_eq!(held(&loaded.admin), [(Effect::Allow, "loaders".to_string())]);
        let passed_over = format!("right number {}, which this version does not know, to role \"loaders\"", KNOWN + 1);
        let said = loaded.notices.iter().filter(|n| n.contains(&passed_over)).count();
        assert_eq!(said, 1, "a right passed over is said once, by its number and its role: {:?}", loaded.notices);
        assert_eq!(loaded.admin.take_away_void_rights(&|_, _| Ok(())), None);
        assert_eq!(stored(&store), 2, "one that stands and one to come");
    }

    /// A role with a grant and a deny, dropped and made anew by an older version: the grant is
    /// void, and the deny stands for whoever has the role now.
    #[test]
    fn of_a_role_an_older_version_made_anew_the_deny_stands_and_the_grant_is_void() {
        for store in [Store::new(), sealed_store()] {
            granted(&store);
            as_the_older_version(&store, vec![delete(&store, &role("clerks"))]);
            as_the_older_version(&store, vec![put(&store, &role("clerks"))]);
            for start in ["the first start", "the next"] {
                let admin = open(&store).expect("open").admin;
                assert_eq!(held(&admin), deny_alone(), "a deny went with its role though the name is there, {start}");
                assert_eq!(admin.take_away_void_rights(&|_, _| Ok(())), None);
                assert_eq!(stored(&store), 1, "the deny's row, {start}");
            }
        }
    }

    /// Only under the KIND of the later rights is a right passed over. Among the grants every
    /// version reads, one that is not known there, or is a later one, refuses the start.
    #[test]
    fn a_right_nobody_knows_among_the_earlier_ones_refuses_the_start() {
        for number in [KNOWN + 1, KNOWN, 0] {
            let store = Store::new();
            granted(&store);
            let mut row = CatalogueRow::Grant(import(Effect::Allow, "loaders")).encode();
            let at = row.iter().rposition(|b| *b == KNOWN).expect("the right's number");
            row[at] = number;
            let (body, value) = (vec![9; 16], StoredValue::Plain(row));
            as_the_older_version(&store, vec![SystemWrite::Put { kind: Kind::GRANT, partition: PARTITION, body, value }]);
            let refused = open(&store).err().unwrap_or_default();
            assert!(refused.contains("a grant's action"), "a start over right number {number} among the earlier: {refused:?}");
        }
    }

    /// A role dropped by an older version, whose name the configuration file declares since: its
    /// old right goes to nobody the file names. No row is newer; one is gone.
    #[test]
    fn a_role_dropped_there_and_declared_by_the_file_since_has_no_right_of_the_old_one() {
        for store in [Store::new(), sealed_store()] {
            granted(&store);
            as_the_older_version(&store, vec![delete(&store, &role("loaders"))]);
            let admin = opened(&store, &["loaders"], || 1_000).admin;
            assert_eq!(held(&admin), deny_alone(), "a dropped role's right went to the one the file declares");
        }
    }

    /// An organisation's own binding taken away by an older version leaves its members to one
    /// made for every issuer, in another realm: they have no later right there.
    #[test]
    fn members_an_unbinding_there_moved_have_no_right_where_they_come_to() {
        for store in [Store::new(), sealed_store()] {
            let org = |issuer: &str, realm| CatalogueRow::Org { issuer: issuer.into(), org: "acme".into(), realm: Realm(realm) };
            let (own, old) = (org("https://a.example", 8), org("", 7));
            as_the_older_version(&store, vec![put(&store, &own), put(&store, &old)]);
            granted(&store);
            let of = |admin: &Administration| admin.policy().load().org_realm("https://a.example", "acme");
            assert_eq!(of(&open(&store).expect("open").admin), Some(Realm(8)), "the premise: realm 8's members");

            as_the_older_version(&store, vec![delete(&store, &own)]);
            let admin = open(&store).expect("open").admin;
            assert_eq!(of(&admin), Some(Realm(7)), "the premise: they are realm 7's now");
            assert_eq!(held(&admin), deny_alone(), "members moved by an older version found a later right there");
        }
    }

    /// Whatever this version writes and takes away itself, by statement or at a start, leaves the
    /// later rights as they were: start after start, nothing is void.
    #[test]
    fn what_this_version_takes_away_itself_makes_nothing_void() {
        let store = sealed_store();
        granted(&store);
        let (sam, sue, kate, tad) = (
            principal("sam", &["server_admin"]),
            principal("sue", &["security_admin"]),
            principal("kate", &["key_admin"]),
            super::super::tests::tad(),
        );
        let mut met = BTreeSet::new();
        let mut look = |after: &str| {
            met.extend(COMPARED.iter().filter(|kind| !keys(&store, **kind).is_empty()).map(|kind| kind.byte()));
            let loaded = open(&store).expect("open");
            assert_eq!(held(&loaded.admin).len(), 3, "a later right fell by this version's own hand, after {after}");
            assert_eq!(loaded.admin.void_rights.held().0.len(), 0, "{after}");
        };
        let admin = opened(&store, &[], || 1_000).admin;
        // A legal hold is placed in an audit trail, and nowhere else.
        let (dir, trail) = holding_trail("later-rights");
        admin.set_trail(trail.clone());
        for (who, src) in [
            (&sam, "CREATE NAMESPACE 5 AS OVERLAY FOR REALM 8"),
            (&tad, "CREATE ROLE packers FOR REALM 7"),
            (&tad, "GRANT READ ON GRAPH 7/1 TO packers"),
            (&tad, "DENY WRITE ON GRAPH 7/1 TO packers"),
            (&tad, "GRANT ROLE packers FOR REALM 7 TO USER 'ann'"),
            (&tad, "REVOKE ROLE packers FOR REALM 7 FROM USER 'ann'"),
            (&tad, "GRANT ROLE packers FOR REALM 7 TO USER 'ann'"),
            (&tad, "REVOKE READ ON GRAPH 7/1 FROM packers"),
            (&tad, "DROP ROLE packers FOR REALM 7"),
            (&sue, "BIND ORG 'acme' ISSUER 'https://a.example' TO REALM 8"),
            (&sue, "UNBIND ORG 'acme' ISSUER 'https://a.example'"),
            (&sue, "SET LEGAL HOLD ON REALM 9"),
            (&sue, "RELEASE LEGAL HOLD ON REALM 9"),
            (&sue, "REVOKE SESSIONS FOR USER 'ann'"),
            (&kate, "DROP REALM 8"),
        ] {
            as_principal(&admin, who, &statement(src)).unwrap_or_else(|r| panic!("{src}: {}", r.message));
            look(src);
        }
        assert_eq!(met.len(), COMPARED.len(), "the premise: a row of each KIND was there: {met:?}");

        // A request that lapsed is cleared at a start, by whichever version.
        drop(admin);
        let asks = open(&store).expect("open").admin;
        asks.set_trail(trail.clone());
        as_principal(&asks, &sue, &statement("SET LEGAL HOLD ON REALM 9")).expect("held");
        as_principal(&asks, &sue, &statement("RELEASE LEGAL HOLD ON REALM 9")).expect("requested");
        assert_eq!(keys(&store, Kind::ADMIN_REQUEST).len(), 1, "the premise: a request waits");
        drop(asks);
        for start in 0..2 {
            let loaded = opened(&store, &[], || u64::MAX / 2);
            assert_eq!(keys(&store, Kind::ADMIN_REQUEST).len(), 0, "the premise: it lapsed");
            assert_eq!(held(&loaded.admin).len(), 3, "a lapsed request took the later rights along, at start {start}");
        }
        trail.stop(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A directory first encrypted at rest moves every row under another key; and what one start
    /// moves is what the next finds.
    #[test]
    fn a_first_encryption_moves_the_rows_and_the_mark_with_them() {
        let store = sealed_store();
        let (loaders, right) = (role("loaders"), CatalogueRow::Grant(import(Effect::Allow, "loaders")));
        let in_the_clear = |row: &CatalogueRow| SystemWrite::Put {
            kind: row.kind(),
            partition: PARTITION,
            body: super::super::unkeyed_key(&row.identity()),
            value: StoredValue::Plain(row.encode()),
        };
        let writes = vec![in_the_clear(&loaders), in_the_clear(&right)];
        in_catalogue(&store, || {
            let (reg, cap) = catalogue();
            Void::default().commit(&store, &reg.load(), &cap, writes)
        })
        .expect("a view")
        .expect("written");
        let before = the_mark(&store);
        for start in 0..3 {
            let loaded = open(&store).expect("open");
            assert_eq!(held(&loaded.admin), [(Effect::Allow, "loaders".to_string())], "start {start}");
        }
        assert_ne!(the_mark(&store), before, "the premise: the rows lie under other keys");
    }

    /// So does a right to come, which this version passes over: a later one finds it under the key
    /// it computes, and as it was.
    #[test]
    fn a_first_encryption_moves_a_right_to_come_too() {
        let store = sealed_store();
        let right = CatalogueRow::Grant(import(Effect::Allow, "loaders").valid_until(9_000).granted_by("local/tad"));
        let to_come = |mut bytes: Vec<u8>| {
            let at = bytes.iter().rposition(|b| *b == KNOWN).expect("the right's number");
            bytes[at] = KNOWN + 1;
            bytes
        };
        let (id, value) = (to_come(right.identity()), to_come(right.encode()));
        let hasher = store.at_rest().expect("sealed").name_hasher(SYSTEM_REALM, AUTHZ_NS).expect("the catalogue's hasher");
        let moved = hasher.hash_bytes(super::super::KEY_DOMAIN, &id).to_vec();
        let (kind, body) = (Kind::LATER_GRANT, super::super::unkeyed_key(&id));
        let write = SystemWrite::Put { kind, partition: PARTITION, body, value: StoredValue::Plain(value.clone()) };
        as_the_older_version(&store, vec![write]);
        for start in 0..2 {
            open(&store).expect("open");
            let of: Vec<_> = keys(&store, Kind::LATER_GRANT).into_iter().filter(|k| k != MARK).collect();
            assert_eq!(of, std::slice::from_ref(&moved), "a right to come is under the key a later version refuses, start {start}");
            assert_eq!(store.get(&prefix(Kind::LATER_GRANT), &moved), Some(value.clone()), "start {start}");
        }
    }

    /// A compaction, a purge of the history, a backup and its restore keep each row's own stamp:
    /// a grant that stands does afterwards, and one that is void is.
    #[test]
    fn a_compaction_and_a_restore_make_no_right_void_and_none_whole() {
        use crate::paged_backup::{PagedBackupOptions, backup_paged, restore_paged, restored_wal};
        for changed in [false, true] {
            let root = std::env::temp_dir().join(format!("engram-later-rights-{changed}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let (dir, wal) = (root.join("store"), root.join("wal/engram.wal"));
            std::fs::create_dir_all(&dir).expect("a directory");
            std::fs::create_dir_all(root.join("wal")).expect("a directory");
            let (store, cache) = Store::open_paged_dir_with_wal(&dir, 8 << 20, &wal).expect("a paged store");
            let spill = || {
                store.seal();
                let (_, below) = store.spill_sealed_into_reporting(&dir, &cache).expect("spilled");
                below.into_iter().for_each(|seq| {
                    store.checkpoint_wal(seq).expect("a checkpoint");
                });
            };
            granted(&store);
            spill();
            if changed {
                as_the_older_version(&store, vec![delete(&store, &role("loaders"))]);
                spill();
                as_the_older_version(&store, vec![put(&store, &role("loaders"))]);
            } else {
                by_tad(&open(&store).expect("open").admin, "GRANT READ ON GRAPH 7/1 TO loaders");
            }
            spill();
            store.compact_paged_to_dir(&dir, &cache).expect("compacted");
            store.request_history_purge();
            store.compact_paged_purging(&dir, &cache, None).expect("purged");
            let opts = PagedBackupOptions {
                paged_dir: &dir,
                wal_path: &wal,
                at_rest: None,
                read_bytes_per_sec: 0,
                after_cut: None,
                stop: None,
            };
            let (backup, target) = (root.join("backup"), root.join("restored"));
            backup_paged(&store, &backup, &opts).expect("a backup");
            restore_paged(&backup, &target, None, None).expect("a restore");
            let log = restored_wal(&target).expect("its log");
            let (restored, _cache) = Store::open_paged_dir_with_wal(&target, 8 << 20, &log).expect("the restored store");
            for (what, store) in [("compacted and purged", &store), ("restored", &restored)] {
                let held = held(&open(store).expect("open").admin);
                assert_eq!(held.len(), if changed { 1 } else { 3 }, "{what}, changed by an older version {changed}: {held:?}");
            }
            drop((restored, store, cache));
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
