//! The databases of a namespace: the list of them, and what keeps their
//! numbers from every client.
//!
//! **Nothing here may be released alone.** This is the first portion of the
//! work: the list, its row, the numbers and the start. No client reaches a
//! database by it. The statements that make and list one are the second
//! portion, the `db` a driver names the third, and what drops one the fifth.
//! A database one can make and not reach, or reach and not close, is worse
//! than none, so nothing of it ships before portions 1, 2, 3 and 5 are all
//! in one build: `ALL_PORTIONS_ARE_IN` in engram-bolt says whether they are,
//! a build that serves refuses the statements while they are not, and `cargo
//! xtask hygiene` holds both to be true.
//!
//! # A database is a hidden namespace of its realm
//!
//! The home database of a namespace is the namespace itself: its rows, its
//! key and its files are the namespace's, and it has no row here. Every other
//! one is a coordinate `(realm, number)` like any graph's, so its rows are
//! kept apart and sealed under a key of its own by what does that for a
//! namespace.
//!
//! **A database is found by its name, in the list of its own namespace, and
//! by nothing else** ([`Databases::find`]). Its number never goes into the
//! registry of namespaces, which `HELLO` and `USE NAMESPACE` are answered
//! from: it stands in this register alone, and the server's resolver, which
//! every number a client names goes through, refuses each number that stands
//! here ([`Databases::hides`]) in the words it has for a namespace that does
//! not exist. It is asked whatever the registry says, because an
//! administrator of a release that does not know the list can have declared
//! such a number as a namespace.
//!
//! # The rows
//!
//! One row for each database, of a KIND of its own ([`Kind::DATABASE`]), in
//! the security catalogue's namespace. A release that does not know the KIND
//! reads the catalogue's own KINDS by name and never meets it, so it starts,
//! and serves everything but these databases. It is deliberately no
//! `CatalogueRow`: a catalogue row that does not decode refuses the start.
//!
//! A row's key is the realm, the home and the number, facts of the structure,
//! and never the name: the name is in the value, which a sealed store seals.
//! The key is therefore the same before and after a store is encrypted, and a
//! row whose value cannot be read still says which number it closes, and in
//! which namespace.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use engram_authz::AUTHZ_NS;
use engram_crypto::{KeyError, RngUnavailable};
use engram_key::{Kind, Namespace, Partition, Realm};
use engram_store::{NamespaceRegistry, OverlayError, Store, StoredValue, SystemWrite, SystemWriteCap, system_commit};

/// The home database's name: a namespace's own graph, which has no row in
/// the list and whose name nothing else takes.
pub const HOME: &str = "neo4j";

/// The first number a database is given. Those below it are left to the
/// namespaces an operator declares.
pub const FIRST_NUMBER: u32 = 0x8000_0000;

/// One past the last number a database is given: from here on they are the
/// server's own.
pub const PAST_NUMBERS: u32 = 0xFFFF_FF00;

/// The partition the rows are in, as every row of the catalogue's namespace.
const PARTITION: Partition = Partition(0);

/// The first byte of a row's key: a database, by its coordinate. A row under
/// another first byte is no row of this form, and is passed over.
const BY_COORDINATE: u8 = 1;

/// The form of a row's value. A value of another form is one this build
/// cannot read: its database is closed, and the start goes on.
const FORM: u8 = 1;
// In the row of a dropped database the byte `read_only` says that its realm's
// bound on drops for a day does not count it ([`drops`]).

mod change;
pub(crate) mod drops;
pub use drops::{MOST_DROPS_A_DAY, MOST_DROPS_A_SETTING_ALLOWS, PURGE_MINUTES};
pub(crate) mod gates;
pub use change::MOST_A_SETTING_ALLOWS;

/// How many databases a namespace has beside its home, unless the server's
/// configuration says another number ([`Databases::set_most`]). Bounded for each
/// namespace and not for the server: a bound for all would tell one tenant
/// how many the others have made, and let one take what is another's.
pub const MOST: usize = 100;

/// How many rows of dropped databases are kept for each namespace: the newest
/// ones. A row keeps its number from being given again, so nothing kept of the
/// old database, a cursor of its change feed say, is taken for the new one's.
/// A store that seals never gives one again whatever is kept, since its key
/// table holds the number's key destroyed for good. One that does not gives a
/// number whose row was let go of again once in two thousand million draws.
pub const MOST_DROPPED: usize = 1_000;

/// How long after its drop a database's row says that it is gone, at the
/// least, while the server runs: what was under way as it was dropped has
/// mostly ended by then. One that has not is waited for ([`Databases::settle`]).
const SETTLES_AFTER_MS: u64 = 60_000;

/// The most drops looked at in one statement: each look reads a block of each
/// segment.
const SETTLED_AT_ONCE: usize = 32;

/// How many numbers are drawn before a database is refused one. Each number
/// in use is one in two thousand million, so a second draw is rare and the
/// hundredth means that the generator does not draw.
const DRAWS: usize = 100;

/// What a database is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Served.
    Online,
    /// Stopped by a statement: listed, and not served.
    Stopped,
    /// Its drop has begun and is not finished. It has no name any more.
    Dropping,
    /// Dropped. The row stays, so the number is never given again.
    Dropped,
}

impl State {
    fn code(self) -> u8 {
        match self {
            State::Online => 1,
            State::Stopped => 2,
            State::Dropping => 3,
            State::Dropped => 4,
        }
    }

    fn of(code: u8) -> Option<State> {
        [State::Online, State::Stopped, State::Dropping, State::Dropped]
            .into_iter()
            .find(|s| s.code() == code)
    }

    /// Whether a database in this state is found by its name.
    fn named(self) -> bool {
        matches!(self, State::Online | State::Stopped)
    }
}

/// One database of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database {
    /// Its realm: its home's.
    pub realm: Realm,
    /// The namespace whose database it is, and whose sessions alone find it.
    pub home: Namespace,
    /// Its name, in small letters.
    pub name: String,
    /// The namespace its rows are under. No client reaches it by this.
    pub number: Namespace,
    /// Its identity, drawn when it was made.
    pub id: [u8; 16],
    /// What it is doing.
    pub state: State,
    /// Whether it takes no writes; of one that is dropped or going, whether
    /// its realm's bound on drops does not count it.
    pub read_only: bool,
    /// When it was made, in Unix milliseconds; of one that is dropped or
    /// going, when its drop began.
    pub created_ms: u64,
}

impl Database {
    /// Its row, to be written.
    fn row(&self) -> SystemWrite {
        SystemWrite::Put {
            kind: Kind::DATABASE,
            partition: PARTITION,
            body: key_of((self.realm, self.home, self.number)),
            value: StoredValue::Plain(self.value()),
        }
    }

    /// Its row's value.
    fn value(&self) -> Vec<u8> {
        let mut v = vec![FORM];
        v.extend_from_slice(&self.id);
        v.push(self.state.code());
        v.push(u8::from(self.read_only));
        v.extend_from_slice(&self.created_ms.to_be_bytes());
        v.extend_from_slice(self.name.as_bytes());
        v
    }

    /// The database of `(realm, home)` under `number` from its row's value:
    /// `None` for anything this build does not write, never a part of one.
    fn read((realm, home, number): Placed, value: &[u8]) -> Option<Database> {
        let mut rest = value;
        let [form] = take::<1>(&mut rest)?;
        if form != FORM {
            return None;
        }
        let id = take::<16>(&mut rest)?;
        let [state, read_only] = take::<2>(&mut rest)?;
        let created_ms = u64::from_be_bytes(take::<8>(&mut rest)?);
        let written = std::str::from_utf8(rest).ok()?;
        let state = State::of(state)?;
        // One that is dropped or going has no name any more, and its row
        // holds none.
        let name = if state.named() {
            name_of(written).ok().filter(|n| n == written)?
        } else {
            written.is_empty().then(String::new)?
        };
        Some(Database {
            realm,
            home,
            name,
            number,
            id,
            state,
            read_only: match read_only {
                0 => false,
                1 => true,
                _ => return None,
            },
            created_ms,
        })
    }
}

/// The next `N` bytes of `rest`, taken off it.
fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let all = *rest;
    let head: [u8; N] = all.get(..N)?.try_into().ok()?;
    *rest = all.get(N..)?;
    Some(head)
}

/// Where a database is: its realm, its home and its number.
type Placed = (Realm, Namespace, Namespace);

/// The key of the row of the database at `at`.
fn key_of((realm, home, number): Placed) -> Vec<u8> {
    let mut k = vec![BY_COORDINATE];
    k.extend_from_slice(&realm.0.to_be_bytes());
    k.extend_from_slice(&home.0.to_be_bytes());
    k.extend_from_slice(&number.0.to_be_bytes());
    k
}

/// Where a row's key says its database is, or `None` for a key of another
/// form.
fn placed_by(key: &[u8]) -> Option<Placed> {
    let mut rest = key;
    let [form] = take::<1>(&mut rest)?;
    if form != BY_COORDINATE {
        return None;
    }
    let realm = Realm(u32::from_be_bytes(take::<4>(&mut rest)?));
    let home = Namespace(u32::from_be_bytes(take::<4>(&mut rest)?));
    let number = Namespace(u32::from_be_bytes(take::<4>(&mut rest)?));
    rest.is_empty().then_some((realm, home, number))
}

/// The name a database is listed under, from the one a statement gives: its
/// letters small, since a name's case does not count. `Err` says what a name
/// has to be, and never repeats what was given.
pub fn name_of(given: &str) -> Result<String, &'static str> {
    let name = given.to_ascii_lowercase();
    if !(3..=63).contains(&name.len()) {
        return Err("a database's name has 3 to 63 characters");
    }
    if !name.starts_with(|c: char| c.is_ascii_lowercase()) {
        return Err("a database's name begins with a letter from a to z");
    }
    if !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-')) {
        return Err("a database's name holds letters from a to z, digits, dots and dashes");
    }
    if name.starts_with("system") {
        return Err("a database's name does not begin with \"system\", which is kept for the server");
    }
    if name == HOME {
        return Err("\"neo4j\" is the name of the home database");
    }
    Ok(name)
}

/// What a database is found by: its realm, its home and its name.
type Named = (Realm, Namespace, String);

/// The list as it is at one moment.
#[derive(Debug, Clone, Default)]
struct Listed {
    /// Each number that is a database's, whatever became of it.
    numbers: BTreeSet<(Realm, Namespace)>,
    /// The databases found by name.
    names: BTreeMap<Named, Arc<Database>>,
    /// The same by their numbers: every statement on a database asks whether
    /// it stands, and is answered in the same time however many there are.
    by_number: BTreeMap<(Realm, Namespace), Arc<Database>>,
    /// The databases that are closed because their rows cannot be read or
    /// contradict something else, each by its realm, its home and its number:
    /// no new one is made in that namespace, since its name could be the
    /// closed one's.
    closed: BTreeSet<Placed>,
    /// Those whose drop has begun and may not be finished, each with when it
    /// began.
    dropping: BTreeMap<Placed, u64>,
    /// Those dropped, whose rows are kept for their numbers, each with when
    /// its drop began.
    dropped: BTreeMap<Placed, u64>,
    /// Those of the last two whose drop the bound of its realm does not hold
    /// nor count ([`drops`]).
    unheld: BTreeSet<Placed>,
}

impl Listed {
    /// Have `database` found by its name, `named`, and by its number, in the
    /// place of the one that was.
    fn found_as(&mut self, named: Named, database: Arc<Database>) {
        self.by_number.insert((database.realm, database.number), Arc::clone(&database));
        self.names.insert(named, database);
    }

    /// Have the database under `(realm, number)` be found no more.
    fn found_no_more(&mut self, realm: Realm, number: Namespace) {
        if let Some(d) = self.by_number.remove(&(realm, number)) {
            self.names.remove(&(d.realm, d.home, d.name.clone()));
        }
    }

    /// The place of the database under `(realm, number)`, whatever it is
    /// doing.
    fn place(&self, realm: Realm, number: Namespace) -> Option<Placed> {
        let is = |p: &Placed| (p.0, p.2) == (realm, number);
        let named = self.by_number.get(&(realm, number)).map(|d| (d.realm, d.home, d.number));
        named
            .into_iter()
            .chain(self.closed.iter().copied())
            .chain(self.dropping.keys().copied())
            .chain(self.dropped.keys().copied())
            .find(is)
    }
}

/// Why a database was not made. It says what the list holds, so whoever
/// calls [`Databases::make`] has decided before that its caller may be told.
#[derive(Debug)]
pub enum NotMade {
    /// The name is not one a database can have, and why.
    Name(&'static str),
    /// The namespace has a database of the name.
    Exists,
    /// The namespace has as many as it has room for, which is this many
    /// ([`Databases::most`]).
    Full(usize),
    /// The namespace has a database that is closed.
    Closed,
    /// No free number was drawn: the generator is unavailable, or draws the
    /// same again and again.
    NoNumber,
    /// The key table did not say which numbers are taken.
    Keys(KeyError),
    /// The row could not be written.
    Store(OverlayError),
    /// It could not be put on the record, so it was not made.
    Unrecorded,
    /// Asked of a database there is not.
    NotThere,
    /// The realm has dropped as many as it may in a day.
    DropsHeld {
        /// How many that is.
        most: usize,
        /// When it may drop the next, in Unix milliseconds; `None`, never.
        next_ms: Option<u64>,
    },
}

/// What a new database is, before it has a number.
#[derive(Debug, Clone, Copy)]
pub struct NewDatabase<'a> {
    /// The realm it is made in.
    pub realm: Realm,
    /// The namespace whose database it is.
    pub home: Namespace,
    /// Its name, as given.
    pub name: &'a str,
    /// Now, in Unix milliseconds.
    pub now_ms: u64,
}

/// The databases of every namespace a server serves. One for a server,
/// whatever its security configuration, and with none.
#[derive(Debug, Default)]
pub struct Databases {
    listed: ArcSwap<Listed>,
    /// See [`Databases::set_most`].
    most: std::sync::OnceLock<usize>,
    /// How often one is dropped, and what waits for a purge.
    drops: drops::Drops,
    /// Held while a change is written and published, so two changes never
    /// start from the same list.
    changing: Mutex<()>,
}

impl Databases {
    /// Serve `listed` from now on, and count what it holds for the
    /// operator's figures.
    fn publish(&self, listed: Listed) {
        crate::counters::DATABASES.store(listed.names.len() as u64, Ordering::Relaxed);
        crate::counters::DATABASES_CLOSED.store(listed.closed.len() as u64, Ordering::Relaxed);
        self.listed.store(Arc::new(listed));
    }

    /// How many databases the server has beside its namespaces' homes, and
    /// how many are closed.
    pub fn count(&self) -> (usize, usize) {
        let listed = self.listed.load();
        (listed.names.len(), listed.closed.len())
    }

    /// Whether `(realm, number)` is a database's, or was: a coordinate no
    /// number a client names may reach.
    pub fn hides(&self, realm: Realm, number: Namespace) -> bool {
        self.listed.load().numbers.contains(&(realm, number))
    }

    /// The database a session of `(realm, home)` calls `name`, in whatever
    /// case it writes it: online or stopped. Another namespace's is as absent
    /// as one there never was. What the session may do there is not decided
    /// here.
    pub fn find(&self, realm: Realm, home: Namespace, name: &str) -> Option<Arc<Database>> {
        let named = (realm, home, name.to_ascii_lowercase());
        self.listed.load().names.get(&named).cloned()
    }

    /// The database whose rows are under `(realm, number)`, where it has a
    /// name: for what the server says of a coordinate, never for a client
    /// that names one.
    pub fn at(&self, realm: Realm, number: Namespace) -> Option<Arc<Database>> {
        self.listed.load().by_number.get(&(realm, number)).cloned()
    }

    /// The coordinate of every database that has a name, on the whole server:
    /// for what a start does to each graph there is.
    pub fn everywhere(&self) -> Vec<(Realm, Namespace)> {
        self.listed.load().by_number.keys().copied().collect()
    }

    /// Whether `(realm, home)` can be given another database once one it has
    /// is gone: asked before that one goes, so that none is destroyed to make
    /// room for one that is then refused. [`Databases::make`] asks again.
    pub fn may_replace(&self, realm: Realm, home: Namespace) -> Result<(), NotMade> {
        let closed = self.listed.load().closed.iter().any(|(r, h, _)| *r == realm && *h == home);
        if closed {
            return Err(NotMade::Closed);
        }
        let most = self.most();
        if self.of(realm, home).len() > most {
            return Err(NotMade::Full(most));
        }
        Ok(())
    }

    /// The databases of `(realm, home)` in the order of their names, without
    /// the home itself. Nothing is left out here: what of it a session may
    /// see is for the statement that lists them.
    pub fn of(&self, realm: Realm, home: Namespace) -> Vec<Arc<Database>> {
        self.listed
            .load()
            .names
            .range((realm, home, String::new())..)
            .take_while(|((r, h, _), _)| (*r, *h) == (realm, home))
            .map(|(_, d)| Arc::clone(d))
            .collect()
    }

    /// Read the list from `store`, at a start and before anything is served:
    /// what the operator should be told of it, naming no database by its
    /// name. `Err`: the rows could not be read at all, and a server that went
    /// on would not know which numbers to refuse.
    ///
    /// A single row that cannot be served never stops the start. Its number
    /// is refused, no name finds it, and its namespace makes no new database
    /// until it is dropped for good, which what is said of it tells how to
    /// do. `registry` is the namespaces the server declares, where it has a
    /// registry.
    pub fn read(&self, store: &Store, registry: Option<&NamespaceRegistry>) -> Result<Vec<String>, String> {
        let rows = crate::admin::stored_catalogue_rows(store, Kind::DATABASE)
            .map_err(|e| format!("the list of databases could not be read: {}", e.message))?;
        let mut listed = Listed::default();
        let mut said = Vec::new();
        let mut close = |closed: &mut BTreeSet<Placed>, at: Placed, why: &str| {
            closed.insert(at);
            let (realm, home, number) = (at.0.0, at.1.0, at.2.0);
            said.push(format!(
                "the row of database {number} of graph {realm}/{home} is closed: {why}. Nothing opens it, and that \
                 namespace takes no new database, until it is dropped for good: DROP NAMESPACE {number} FOR REALM \
                 {realm}, by a key administrator"
            ));
        };
        let mut passed_over = 0usize;
        // More than one of a name is no list this server wrote, and which of
        // them the name means is not for the order of the rows to say.
        let mut by_name: BTreeMap<Named, Vec<Database>> = BTreeMap::new();
        for (key, value) in rows {
            // A number an operator may declare is never hidden: it would
            // close a namespace that is no database.
            let at = placed_by(&key).filter(|(_, _, n)| (FIRST_NUMBER..PAST_NUMBERS).contains(&n.0));
            let Some(at @ (realm, _, number)) = at else {
                passed_over += 1;
                continue;
            };
            listed.numbers.insert((realm, number));
            let Some(database) = Database::read(at, &value) else {
                close(&mut listed.closed, at, "it is not one this release reads");
                continue;
            };
            match database.state {
                State::Online | State::Stopped => {}
                gone @ (State::Dropping | State::Dropped) => {
                    let of = if gone == State::Dropping { &mut listed.dropping } else { &mut listed.dropped };
                    of.insert(at, database.created_ms);
                    if database.read_only {
                        listed.unheld.insert(at);
                    }
                    continue;
                }
            }
            // Declared as a namespace too, by an administrator of a release
            // that does not know the list, or in the configuration file: its
            // rows may be of either, so it is served as neither.
            if registry.is_some_and(|reg| reg.serves(realm, number)) {
                close(&mut listed.closed, at, "its number is declared as a namespace too");
                continue;
            }
            match gone(store, &database) {
                // The rest of it is still to go.
                Ok(true) => {
                    listed.dropping.insert(at, 0);
                    listed.unheld.insert(at);
                }
                Ok(false) => {
                    let named = (realm, database.home, database.name.clone());
                    by_name.entry(named).or_default().push(database);
                }
                Err(e) => close(
                    &mut listed.closed,
                    at,
                    &format!("the key table did not say whether it was dropped: {e}"),
                ),
            }
        }
        for (named, mut of) in by_name {
            match of.pop() {
                Some(only) if of.is_empty() => {
                    listed.found_as(named, Arc::new(only));
                }
                last => {
                    for d in of.iter().chain(&last) {
                        let at = (d.realm, d.home, d.number);
                        close(&mut listed.closed, at, "another database of its namespace has its name");
                    }
                }
            }
        }
        if passed_over > 0 {
            said.push(format!(
                "{passed_over} row(s) of the list of databases have a key this release writes for no database, \
                 and are passed over"
            ));
        }
        self.publish(listed);
        Ok(said)
    }

    /// Make a database: draw its number and its identity from `draw`, which
    /// fills bytes from the operating system's generator, write its row in
    /// one commit, and list it. The row is in the store before anything finds
    /// the database.
    ///
    /// Whether the caller may is decided before this is called, and so before
    /// the name is looked up. Where namespaces are declared by statement it
    /// is called under the lock those are declared under, so a number is
    /// never drawn that is being declared.
    pub fn make(
        &self,
        store: &Store,
        registry: &NamespaceRegistry,
        cap: &SystemWriteCap,
        new: NewDatabase<'_>,
        draw: &mut dyn FnMut(&mut [u8]) -> Result<(), RngUnavailable>,
    ) -> Result<Arc<Database>, NotMade> {
        self.make_recorded(store, registry, cap, new, draw, &mut |_| true)
    }

    /// [`Databases::make`], with `record` asked once everything about the
    /// database is decided and before anything of it is written: `false`, it
    /// is not on the record, and is not made.
    pub fn make_recorded(
        &self,
        store: &Store,
        registry: &NamespaceRegistry,
        cap: &SystemWriteCap,
        new: NewDatabase<'_>,
        draw: &mut dyn FnMut(&mut [u8]) -> Result<(), RngUnavailable>,
        record: &mut dyn FnMut(&Database) -> bool,
    ) -> Result<Arc<Database>, NotMade> {
        let name = name_of(new.name).map_err(NotMade::Name)?;
        let _one = self.changing.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = Listed::clone(&self.listed.load());
        let named = (new.realm, new.home, name.clone());
        if next.names.contains_key(&named) {
            return Err(NotMade::Exists);
        }
        if next.closed.iter().any(|(r, h, _)| (*r, *h) == (new.realm, new.home)) {
            return Err(NotMade::Closed);
        }
        let first = (new.realm, new.home, String::new());
        let most = self.most();
        if next.names.range(first..).take_while(|((r, h, _), _)| (*r, *h) == (new.realm, new.home)).count() >= most {
            return Err(NotMade::Full(most));
        }
        let number = free_number(store, registry, &next.numbers, new.realm, &mut *draw)?;
        let mut id = [0u8; 16];
        draw(&mut id).map_err(|_| NotMade::NoNumber)?;
        let database = Arc::new(Database {
            realm: new.realm,
            home: new.home,
            name,
            number,
            id,
            state: State::Online,
            read_only: false,
            created_ms: new.now_ms,
        });
        if !record(&database) {
            return Err(NotMade::Unrecorded);
        }
        write(store, registry, cap, vec![database.row()])?;
        next.numbers.insert((new.realm, number));
        next.found_as(named, Arc::clone(&database));
        self.publish(next);
        Ok(database)
    }
}

impl Databases {
    /// Whether `(realm, number)` is a database that is closed.
    pub fn is_closed(&self, realm: Realm, number: Namespace) -> bool {
        self.listed.load().closed.iter().any(|(r, _, n)| (*r, *n) == (realm, number))
    }

    /// The databases whose drop is not known to be finished.
    pub fn unfinished(&self) -> Vec<(Realm, Namespace)> {
        self.listed.load().dropping.keys().map(|(r, _, n)| (*r, *n)).collect()
    }

    /// Begin the drop of the database under `(realm, number)`: its row says
    /// from now on that it is going, its name is free, and its number stays
    /// hidden. Durable before anything of it is destroyed, so a stop leaves
    /// the next start to go on. One whose drop began before, or is done,
    /// stays as it is. Held to its realm's bound ([`Databases::may_drop`]).
    pub fn begin_drop(
        &self,
        store: &Store,
        registry: &NamespaceRegistry,
        cap: &SystemWriteCap,
        realm: Realm,
        number: Namespace,
        now_ms: u64,
    ) -> Result<(), NotMade> {
        self.begin((store, registry, cap), (realm, number), now_ms, true)
    }

    /// [`Databases::begin_drop`] of one that goes with its home or its realm,
    /// or on a key administrator's word: no bound holds it or counts it.
    pub fn begin_drop_unheld(
        &self,
        store: &Store,
        registry: &NamespaceRegistry,
        cap: &SystemWriteCap,
        realm: Realm,
        number: Namespace,
        now_ms: u64,
    ) -> Result<(), NotMade> {
        self.begin((store, registry, cap), (realm, number), now_ms, false)
    }

    fn begin(
        &self,
        (store, registry, cap): (&Store, &NamespaceRegistry, &SystemWriteCap),
        (realm, number): (Realm, Namespace),
        now_ms: u64,
        held: bool,
    ) -> Result<(), NotMade> {
        let _one = self.changing.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = Listed::clone(&self.listed.load());
        let Some(at) = next.place(realm, number) else {
            return Err(NotMade::NotThere);
        };
        if next.dropped.contains_key(&at) || next.dropping.get(&at).is_some_and(|began| *began > 0) {
            return Ok(());
        }

        if held {
            next.may_drop(realm, self.most_drops_a_day(), now_ms)?;
        } else {
            next.unheld.insert(at);
        }
        write(store, registry, cap, vec![left(at, State::Dropping, now_ms, !held)])?;
        next.found_no_more(realm, number);
        next.closed.remove(&at);
        next.dropping.insert(at, now_ms);
        self.publish(next);
        Ok(())
    }

    /// Have the rows of drops that are finished say so, and let go of the
    /// oldest beyond [`MOST_DROPPED`] for each namespace. A drop is finished
    /// once its keys are destroyed, where the store seals, nothing stands on
    /// the database any more, and then no version of any row of it is held.
    /// `at_start`: nothing is served yet, so each is
    /// asked after; else those that began a while ago, and some of them.
    pub fn settle(
        &self,
        store: &Store,
        registry: &NamespaceRegistry,
        cap: &SystemWriteCap,
        now_ms: u64,
        at_start: bool,
    ) -> Result<(), NotMade> {
        let _one = self.changing.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = Listed::clone(&self.listed.load());
        let mut writes = Vec::new();
        let due: Vec<Placed> = next
            .dropping
            .iter()
            .filter(|(_, began)| at_start || began.saturating_add(SETTLES_AFTER_MS) <= now_ms)
            .map(|(at, _)| *at)
            .take(if at_start { usize::MAX } else { SETTLED_AT_ONCE })
            .collect();
        for at in due {
            let (realm, _, number) = at;
            let destroyed = match store.at_rest() {
                Some(at_rest) => at_rest.ring().is_namespace_dropped(realm, number).map_err(NotMade::Keys)?,
                None => true,
            };
            // In this order: what still stands may write until it has ended.
            let ended = at_start || self.has_ended(store, realm, number);
            if destroyed && ended && !store.may_hold_namespace(realm, number) {
                // Its row keeps when it began: by that a realm's drops are
                // counted.
                let began = next.dropping.remove(&at).filter(|began| *began > 0).unwrap_or(now_ms);
                next.dropped.insert(at, began);
                writes.push(left(at, State::Dropped, began, next.unheld.contains(&at)));
            }
        }
        let mut of_a_home: BTreeMap<(Realm, Namespace), Vec<(u64, Placed)>> = BTreeMap::new();
        for (at, when) in &next.dropped {
            of_a_home.entry((at.0, at.1)).or_default().push((*when, *at));
        }
        for mut rows in of_a_home.into_values().filter(|rows| rows.len() > MOST_DROPPED) {
            rows.sort_unstable();
            for (_, at) in rows.iter().take(rows.len() - MOST_DROPPED) {
                next.dropped.remove(at);
                next.unheld.remove(at);
                next.numbers.remove(&(at.0, at.2));
                writes.push(SystemWrite::Delete {
                    kind: Kind::DATABASE,
                    partition: PARTITION,
                    body: key_of(*at),
                });
            }
        }
        if writes.is_empty() {
            return Ok(());
        }
        write(store, registry, cap, writes)?;
        self.publish(next);
        Ok(())
    }
}

/// The row a database leaves when it is dropped or going: nothing of it but
/// its place, what it is doing, since when, and whether no bound counts it.
fn left(at: Placed, state: State, since_ms: u64, unheld: bool) -> SystemWrite {
    let (realm, home, number) = at;
    let database = Database {
        realm,
        home,
        name: String::new(),
        number,
        id: [0; 16],
        state,
        read_only: unheld,
        created_ms: since_ms,
    };
    database.row()
}

/// Write `rows` of the list, as one commit.
fn write(store: &Store, registry: &NamespaceRegistry, cap: &SystemWriteCap, rows: Vec<SystemWrite>) -> Result<(), NotMade> {
    crate::admin::in_catalogue(store, || system_commit(store, registry, cap, AUTHZ_NS, rows))
        .map_err(OverlayError::Store)
        .and_then(|written| written)
        .map(|_| ())
        .map_err(NotMade::Store)
}

/// What opens a graph by its coordinate: a namespace's own, or, where the
/// last says so, a database of the list. What it opens as the one it refuses
/// as the other.
pub(crate) type Opens =
    dyn Fn(Realm, Namespace, bool) -> Result<Arc<engram_graph::Graph>, engram_bolt::ResolveError> + Send + Sync;

/// The server's way to its databases, by name: what a session's `db` extra is
/// answered from.
pub(crate) struct Door {
    /// The list.
    pub(crate) list: Arc<Databases>,
    /// The server's one builder of graphs.
    pub(crate) opens: Arc<Opens>,
}

impl engram_bolt::server::DatabaseDoor for Door {
    fn find(&self, home: (Realm, Namespace), name: &str) -> Option<engram_bolt::server::NamedDatabase> {
        let found = self.list.find(home.0, home.1, name)?;
        Some(engram_bolt::server::NamedDatabase {
            number: found.number,
            name: Arc::from(found.name.as_str()),
            online: found.state == State::Online,
        })
    }

    fn open(&self, realm: Realm, number: Namespace) -> Result<Arc<engram_graph::Graph>, engram_bolt::ResolveError> {
        let graph = (self.opens)(realm, number, true)?;
        // Asked once more with the graph in hand: one dropped or stopped as
        // it was made ready is not stood on.
        if !self.stands(realm, number) {
            return Err(engram_bolt::ResolveError::NotServed);
        }
        // What `db.info()` answers there: the same for as long as the number
        // is this database's, so it is said once.
        if graph.database_info().is_none() {
            if let Some(database) = self.list.at(realm, number) {
                graph.set_database_info(Arc::new(database.info()));
            }
        }
        Ok(graph)
    }

    fn stands(&self, realm: Realm, number: Namespace) -> bool {
        self.list.at(realm, number).is_some_and(|d| d.state == State::Online)
    }

    fn stopped(&self, realm: Realm, number: Namespace) -> bool {
        self.list.at(realm, number).is_some_and(|d| d.state == State::Stopped)
    }

    fn takes_writes(&self, realm: Realm, number: Namespace) -> bool {
        self.list.at(realm, number).is_some_and(|d| !d.read_only)
    }
}

/// Whether the key table holds `database` dropped, or its home, or their
/// realm shredded: as a release leaves it that drops the home without knowing
/// of its databases, or that carries out a drop which waited for its
/// approval. It has no name then, and what is left of it is a drop's to
/// finish.
fn gone(store: &Store, database: &Database) -> Result<bool, KeyError> {
    let Some(at_rest) = store.at_rest() else {
        return Ok(false);
    };
    let ring = at_rest.ring();
    Ok(ring.is_namespace_dropped(database.realm, database.number)?
        || ring.is_namespace_dropped(database.realm, database.home)?)
}

/// A number of `realm` that nothing is or was under: drawn at random, since
/// one given in order would tell whoever sees it how many databases there
/// are, and drawn again where the list, the registry, the key table or a row
/// of the store has it.
fn free_number(
    store: &Store,
    registry: &NamespaceRegistry,
    listed: &BTreeSet<(Realm, Namespace)>,
    realm: Realm,
    draw: &mut dyn FnMut(&mut [u8]) -> Result<(), RngUnavailable>,
) -> Result<Namespace, NotMade> {
    for _ in 0..DRAWS {
        let mut b = [0u8; 4];
        draw(&mut b).map_err(|_| NotMade::NoNumber)?;
        let number = Namespace(FIRST_NUMBER + u32::from_be_bytes(b) % (PAST_NUMBERS - FIRST_NUMBER));
        if listed.contains(&(realm, number)) {
            continue;
        }
        if registry.role_in(realm, number).is_some() {
            continue;
        }
        if let Some(at_rest) = store.at_rest() {
            let ring = at_rest.ring();
            let keyed = ring.namespace_keyed(realm, number).map_err(NotMade::Keys)?;
            if keyed || ring.is_namespace_dropped(realm, number).map_err(NotMade::Keys)? {
                continue;
            }
        }
        if store.may_hold_namespace(realm, number) {
            continue;
        }
        return Ok(number);
    }
    Err(NotMade::NoNumber)
}
