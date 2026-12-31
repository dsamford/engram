//! The statements on a namespace's databases, as they are written.
//!
//! `DATABASE` and the words around it are no reserved words: a statement is
//! one of these by its first words alone, so a property called `database`
//! means what it always meant.

use super::{AdminCmd, AdminResource, word_is};
use crate::parser::{ParseError, Parser};
use crate::stmt::ShowTail;
use crate::token::TokenKind;

/// A statement on the databases of a namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatabaseCmd {
    /// `CREATE [OR REPLACE] DATABASE name [IF NOT EXISTS] [ON GRAPH r/n]
    /// [WAIT [n [SECONDS]] | NOWAIT]`. It is done when it is answered, so
    /// what it says of waiting is met either way.
    Create {
        /// The name, as written.
        name: String,
        /// A database of the name is replaced by an empty one.
        or_replace: bool,
        /// A database of the name is left as it is.
        if_not_exists: bool,
        /// The namespace it is made in; `None`: the session's own.
        graph: Option<(u32, u32)>,
    },
    /// `DROP DATABASE name [IF EXISTS] [DESTROY DATA] [ON GRAPH r/n] [WAIT [n
    /// [SECONDS]] | NOWAIT]`: its keys are destroyed and its rows go.
    Drop {
        /// The name, as written.
        name: String,
        /// Where there is none of the name, nothing is done.
        if_exists: bool,
        /// The namespace it is of; `None`: the session's own.
        graph: Option<(u32, u32)>,
    },
    /// `START DATABASE name`, `STOP DATABASE name` and `ALTER DATABASE name
    /// [IF EXISTS] SET ACCESS {READ ONLY | READ WRITE}`, each `[ON GRAPH r/n]
    /// [WAIT [n [SECONDS]] | NOWAIT]`.
    Change {
        /// The name, as written.
        name: String,
        /// What it is to be.
        to: DatabaseChange,
        /// Where there is none of the name, nothing is done.
        if_exists: bool,
        /// The namespace it is of; `None`: the session's own.
        graph: Option<(u32, u32)>,
    },
    /// `SHOW DATABASES`, `SHOW DATABASE name`, `SHOW HOME DATABASE` and
    /// `SHOW DEFAULT DATABASE`.
    Show(ShowDatabases),
}

/// What a statement changes of a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseChange {
    /// It is served.
    Start,
    /// It is not served, and stays listed.
    Stop,
    /// It takes no writes.
    ReadOnly,
    /// It takes writes.
    ReadWrite,
}

/// A listing of databases: which, and what becomes of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShowDatabases {
    /// Which are listed.
    pub which: WhichDatabases,
    /// What follows the listing.
    pub tail: Option<ListingTail>,
}

/// A listing's `YIELD` or `WHERE`, and what follows it.
#[derive(Debug, Clone, PartialEq)]
pub struct ListingTail {
    /// Whether it says `YIELD`, which reaches every column a listing has. A
    /// bare `WHERE` reaches those the listing shows without one.
    pub yields: bool,
    /// The tail, held to `ShowTail::refusal`.
    pub tail: Box<ShowTail>,
}

/// A tail is itself: what an expression holds of it that need not equal
/// itself is a float that is no number, and none is written as a literal.
impl Eq for ListingTail {}

/// Which databases a `SHOW` lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhichDatabases {
    /// Every one the session may see.
    All,
    /// The one of this name, as written.
    Named(String),
    /// The home database.
    Home,
    /// The default database.
    Default,
}

/// Whether the statement at `p`'s cursor is one on databases.
pub(super) fn starts(p: &Parser<'_>) -> bool {
    let at = |n: usize, w: &str| word_is(p.peek_at(n), w);
    (at(0, "CREATE") && (at(1, "DATABASE") || (at(1, "OR") && at(2, "REPLACE") && at(3, "DATABASE"))))
        || ((at(0, "DROP") || at(0, "START") || at(0, "STOP") || at(0, "ALTER")) && at(1, "DATABASE"))
        || (at(0, "SHOW")
            && (at(1, "DATABASE") || at(1, "DATABASES") || ((at(1, "HOME") || at(1, "DEFAULT")) && at(2, "DATABASE"))))
}

impl Parser<'_> {
    /// The statement [`starts`] found.
    pub(super) fn database_cmd(&mut self) -> Result<AdminCmd, ParseError> {
        if self.eat_word("SHOW") {
            let which = if self.eat_word("DATABASES") {
                WhichDatabases::All
            } else if self.eat_word("HOME") {
                self.expect_word("DATABASE")?;
                WhichDatabases::Home
            } else if self.eat_word("DEFAULT") {
                self.expect_word("DATABASE")?;
                WhichDatabases::Default
            } else {
                self.expect_word("DATABASE")?;
                WhichDatabases::Named(self.database_name()?)
            };
            let tail = self.listing_tail()?;
            return Ok(AdminCmd::Database(DatabaseCmd::Show(ShowDatabases { which, tail })));
        }
        for (word, to) in [("START", DatabaseChange::Start), ("STOP", DatabaseChange::Stop)] {
            if self.eat_word(word) {
                self.expect_word("DATABASE")?;
                let name = self.database_name()?;
                return self.change_of(name, false, to);
            }
        }
        if self.eat_word("ALTER") {
            self.expect_word("DATABASE")?;
            let name = self.database_name()?;
            let if_exists = self.eat_word("IF");
            if if_exists {
                self.expect_word("EXISTS")?;
            }
            self.expect_word("SET")?;
            if !self.eat_word("ACCESS") {
                return self.refuse("ACCESS READ ONLY or ACCESS READ WRITE: a database has no topology and no options to set");
            }
            self.expect_word("READ")?;
            let to = if self.eat_word("ONLY") {
                DatabaseChange::ReadOnly
            } else {
                self.expect_word("WRITE")?;
                DatabaseChange::ReadWrite
            };
            return self.change_of(name, if_exists, to);
        }
        if self.eat_word("DROP") {
            self.expect_word("DATABASE")?;
            let name = self.database_name()?;
            let if_exists = self.eat_word("IF");
            if if_exists {
                self.expect_word("EXISTS")?;
            }
            if self.eat_word("DUMP") {
                return self.refuse("DESTROY DATA or nothing: a dropped database is not dumped, so export it first");
            }
            if self.eat_word("DESTROY") {
                self.expect_word("DATA")?;
            }
            let graph = if word_is(self.peek(), "ON") { Some(self.on_graph()?) } else { None };
            self.waits()?;
            return Ok(AdminCmd::Database(DatabaseCmd::Drop { name, if_exists, graph }));
        }
        self.expect_word("CREATE")?;
        let or_replace = self.eat_word("OR");
        if or_replace {
            self.expect_word("REPLACE")?;
        }
        self.expect_word("DATABASE")?;
        let name = self.database_name()?;
        let if_not_exists = self.eat_word("IF");
        if if_not_exists {
            self.expect_word("NOT")?;
            self.expect_word("EXISTS")?;
            if or_replace {
                return self.refuse("OR REPLACE or IF NOT EXISTS, and not both");
            }
        }
        let graph = if word_is(self.peek(), "ON") { Some(self.on_graph()?) } else { None };
        self.waits()?;
        Ok(AdminCmd::Database(DatabaseCmd::Create {
            name,
            or_replace,
            if_not_exists,
            graph,
        }))
    }

    /// What follows the words of a change to the database `name`.
    fn change_of(&mut self, name: String, if_exists: bool, to: DatabaseChange) -> Result<AdminCmd, ParseError> {
        let graph = if word_is(self.peek(), "ON") { Some(self.on_graph()?) } else { None };
        self.waits()?;
        Ok(AdminCmd::Database(DatabaseCmd::Change {
            name,
            to,
            if_exists,
            graph,
        }))
    }

    /// `[YIELD … | WHERE …]` and the end of the statement.
    fn listing_tail(&mut self) -> Result<Option<ListingTail>, ParseError> {
        if matches!(self.peek(), TokenKind::Eof | TokenKind::Semicolon) {
            return Ok(None);
        }
        let began = self.at;
        let yields = matches!(self.peek(), TokenKind::Keyword("YIELD"));
        let tail = self.show_tail()?;
        if let Some(why) = tail.refusal() {
            self.at = began;
            return self.refuse(why);
        }
        Ok(Some(ListingTail {
            yields,
            tail: Box::new(tail),
        }))
    }

    /// `[WAIT [n [SECONDS]] | NOWAIT]` and the end of the statement: it is
    /// done when it is answered, so nothing is kept of what it says of
    /// waiting.
    fn waits(&mut self) -> Result<(), ParseError> {
        if self.eat_word("WAIT") {
            if matches!(self.peek(), TokenKind::Int(_)) {
                let _ = self.admin_u32("a number of seconds")?;
                let _ = self.eat_word("SECONDS") || self.eat_word("SECOND") || self.eat_word("SEC");
            }
        } else {
            let _ = self.eat_word("NOWAIT");
        }
        if !matches!(self.peek(), TokenKind::Eof | TokenKind::Semicolon) {
            return self.refuse("the end of the statement: a database takes no OPTIONS and no TOPOLOGY");
        }
        Ok(())
    }

    /// A database's name: a word, words with dots between, or a name between
    /// backticks. What a name may hold is the server's to say.
    fn database_name(&mut self) -> Result<String, ParseError> {
        self.dotted_name("a database's name")
    }

    /// `DATABASE name` after `GRAPH realm/namespace` in what a grant is on:
    /// `None` where it does not follow, and the graph is the home's.
    pub(super) fn in_database(&mut self) -> Result<Option<String>, ParseError> {
        if self.eat_word("DATABASE") { self.database_name().map(Some) } else { Ok(None) }
    }
}

impl AdminCmd {
    /// This statement on the database `name` of the graph it names, where one
    /// is named.
    pub(super) fn of_database(self, name: Option<String>) -> AdminCmd {
        match name {
            None => self,
            Some(name) => AdminCmd::OnDatabase {
                name,
                of: Box::new(self),
            },
        }
    }
}

impl AdminResource {
    /// This resource of the database `name`, where one is named.
    pub(super) fn of_database(self, name: Option<String>) -> AdminResource {
        match name {
            None => self,
            Some(name) => AdminResource::InDatabase {
                name,
                of: Box::new(self),
            },
        }
    }
}
