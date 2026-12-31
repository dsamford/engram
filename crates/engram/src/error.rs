//! One error type, with a code that does not change.
//!
//! # Why codes
//!
//! The engine's own errors are enums that grow, and the wire's are Neo4j
//! status strings. Neither is something a program — or a binding in another
//! language — can branch on for long: an enum variant added is a breaking
//! change, and a string compared is a typo waiting.
//!
//! So an [`Error`] carries an [`ErrorCode`]: a number, assigned once and
//! never reused, in a range that says what kind of failure it is. The C ABI
//! returns the same numbers. The message is for a person; the code is for
//! the program.
//!
//! # Where they come from
//!
//! A statement's failure is decided by the same code that decides it for a
//! Bolt client, and arrives here as the same status. [`ErrorCode::of_status`]
//! is the one mapping from those statuses to codes — total over every status
//! the server emits, which a test holds it to — so the classification a
//! driver acts on and the one an embedding acts on are one classification.

use std::fmt;
use std::time::Duration;

/// What kind of failure an [`ErrorCode`] is: who has to do something about
/// it, and whether doing the same thing again can work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Category {
    /// The call itself was wrong — an option that does not exist, a
    /// transaction committed twice. Fix the program.
    Misuse,
    /// The statement was refused for what it says or asks: syntax, a
    /// constraint, a type. Sending it again unchanged fails again.
    Client,
    /// Nothing was wrong with the request and it may succeed if repeated:
    /// a conflict, a rate limit, a provider that did not answer.
    Transient,
    /// Who is asking, or what they may do.
    Security,
    /// The database failed to do what was asked of it.
    Database,
    /// The database cannot go on. Close it.
    Fatal,
}

/// A stable code for every failure this library reports.
///
/// The NUMBER is the contract: it is assigned once, never reused, and is
/// what the C ABI returns. New codes are added; none is renumbered. The
/// thousands digit is the [`Category`]'s range, so a program that does not
/// know a code still knows its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u16)]
pub enum ErrorCode {
    // ── 1xxx: misuse ────────────────────────────────────────────────────
    /// An argument was not one the call takes.
    InvalidArgument = 1001,
    /// The database is closed, or closing.
    Closed = 1002,
    /// The session has ended: it was closed, or the engine dropped it (a
    /// statement panicked, a reply was withheld). Open another.
    SessionClosed = 1003,
    /// No option has that name. The message names the closest one.
    UnknownOption = 1004,
    /// The option exists and cannot hold that value.
    BadOptionValue = 1005,
    /// The call needs a feature this build was made without.
    FeatureNotBuilt = 1006,
    /// A transaction was committed or rolled back that was not open, or one
    /// was begun inside another.
    TransactionState = 1007,
    /// The engine answered with something that is not an answer to what was
    /// asked. A defect in this library or the engine, never in the caller.
    Protocol = 1008,
    /// A reply did not arrive in the time allowed.
    TimedOut = 1009,
    /// The call is not offered in this mode — administration on a database
    /// opened without security, for one.
    NotOffered = 1010,
    // The codes below were appended for the C ABI (`engram-capi`): each is a
    // way of calling it wrongly that Rust's types make unsayable — a handle
    // that names nothing, a pointer that is null, two threads on one session.
    /// A handle names no live object: it was freed, was never issued, or is
    /// a handle of another kind. The C ABI's; a Rust program cannot say it.
    InvalidHandle = 1011,
    /// A pointer the call needs was null.
    NullPointer = 1012,
    /// Text passed in was not UTF-8.
    InvalidUtf8 = 1013,
    /// The object is in use by another call, on another thread. Nothing was
    /// done and nothing waited: call again when the other call has returned.
    Busy = 1014,
    /// A call panicked inside the library. It was caught, the object it
    /// happened on is broken, and that object can now only be freed.
    Panicked = 1015,
    /// A result is being read the other way: by cursor where chunks were
    /// asked for first, or the reverse.
    WrongMode = 1016,
    /// The value a reader is positioned on is not of the kind the read
    /// asked for.
    WrongKind = 1017,
    /// Nothing is left to read where a reader is: the row, list or map is
    /// finished.
    EndOfData = 1018,
    // ── 2xxx: the statement ─────────────────────────────────────────────
    /// The statement does not parse.
    Syntax = 2001,
    /// It parses and does not mean anything the engine will run — a
    /// variable bound twice, an aggregate where none belongs, the row
    /// budget exceeded.
    Semantic = 2002,
    /// A construct the engine does not support.
    NotSupported = 2003,
    /// A bad argument, or an expression that could not be evaluated.
    Argument = 2004,
    /// A value of a type the statement cannot take there — a node passed
    /// as a parameter, text where a number belongs, a map stored as a
    /// property.
    Type = 2005,
    /// A write, in a transaction or statement opened for reading.
    AccessMode = 2006,
    /// The request was made in a state that does not take it.
    InvalidUsage = 2007,
    /// The graph refused it: a node, a relationship, an index or a
    /// constraint that is not there, or a function or procedure of APOC that
    /// failed. Or it was refused once what it wrote took effect, which
    /// running it again would do again, whatever refused it: the message
    /// says why, and what took effect.
    ExecutionFailed = 2008,
    /// A write a constraint refused, or the delete of a node that still has
    /// relationships.
    ConstraintViolation = 2009,
    /// A constraint that could not be created over the data as it stands.
    ConstraintCreationFailed = 2010,
    /// The request itself is malformed.
    RequestInvalid = 2011,
    /// The statement ran past its timeout — the database's statement
    /// timeout, or a shorter one its transaction was given — and was
    /// cancelled. Nothing it computed is answered.
    StatementTimedOut = 2012,
    /// A planner hint, or a wait for an index, names one the graph does not
    /// hold, or one the session may not see. For a hint the statement was
    /// refused and nothing ran; remove it or declare the index.
    IndexNotFound = 2013,
    /// The statement was stopped while it ran: from another thread, by
    /// TERMINATE TRANSACTIONS, or since a graph it stood on is served no
    /// more; the session goes on. The message says which. Nothing it wrote was
    /// kept, and a transaction it ran in is rolled back. But batches that a
    /// CALL { .. } IN TRANSACTIONS had committed stand, and the message says how
    /// many: such a statement is told so whatever stopped it, a close and the
    /// end of its session's right to go on among them. One that ran out of its
    /// time is `StatementTimedOut`.
    StatementStopped = 2014,
    // ── 3xxx: transactions ──────────────────────────────────────────────
    /// A conflict the statement could not outlast, or a transaction
    /// overtaken by a change to what it may do. Nothing was published; run
    /// it again.
    Conflict = 3001,
    /// The transaction could not start.
    TransactionStartFailed = 3002,
    /// The commit failed. Nothing was published, or, where the message says
    /// that the write was not made durable, whether it stands is known only
    /// when the database is opened again.
    TransactionCommitFailed = 3003,
    /// A bookmark this database did not issue for this graph.
    InvalidBookmark = 3004,
    /// A statement that cannot run in the kind of transaction it is in.
    ForbiddenInTransaction = 3005,
    // ── 4xxx: transient ─────────────────────────────────────────────────
    /// A limit was reached: a rate, the statements running at once, the views
    /// of their snapshots a graph's transactions read at once, or the
    /// connections an identity or its tenant may hold. Where the limit
    /// refills, the error says when to try again ([`Error::retry_after`]).
    RateLimited = 4001,
    /// An embedding provider or an identity provider did not answer.
    ProviderUnavailable = 4002,
    /// The graph's keys could not be reached. Nothing was decided.
    KeysUnavailable = 4003,
    /// The audit trail could not take the record, so the statement was not
    /// run (or its answer was withheld, and nothing it wrote took effect).
    AuditUnavailable = 4004,
    /// The database's memory ceiling was reached, or the results this
    /// identity has not yet read take all the room it has. The statement was
    /// not run, or its result not kept and nothing it wrote took effect; the
    /// error says when to try again ([`Error::retry_after`]).
    MemoryCeiling = 4005,
    /// Every thread that verifies logons is busy and as many logons as may
    /// wait are waiting, or a verification ended without an answer. Nothing
    /// was decided about the credential: try again.
    Overloaded = 4006,
    // ── 5xxx: security ──────────────────────────────────────────────────
    /// Not logged on, or the logon failed.
    Unauthorized = 5001,
    /// Logged on, and not allowed.
    Forbidden = 5002,
    /// The credential expired.
    TokenExpired = 5003,
    /// Too many failed logons.
    AuthenticationRateLimit = 5004,
    // ── 6xxx: the database ──────────────────────────────────────────────
    /// The database does not serve that graph.
    GraphNotServed = 6001,
    /// The engine failed in a way that is its own defect.
    Internal = 6002,
    /// The database could not be opened.
    OpenFailed = 6003,
    /// The data directory is in use by another database.
    Locked = 6004,
    /// A file could not be read or written.
    Io = 6005,
    // ── 9xxx: fatal ─────────────────────────────────────────────────────
    /// A durability failure poisoned the database: writes that were visible
    /// could not be made durable, so nothing more is answered. Close it and
    /// open it again; what was acknowledged is there.
    Poisoned = 9001,
    /// The database did not stop: a thread that may still write was running
    /// after the grace period and the cancel of what still ran, so the data
    /// directory's lock was kept. Not final: close again, which waits again,
    /// and releases the directory once everything has ended.
    CloseIncomplete = 9002,
}

impl ErrorCode {
    /// The code's number: what the C ABI returns.
    pub fn number(self) -> u16 {
        self as u16
    }

    /// The kind of failure this is.
    pub fn category(self) -> Category {
        match self.number() / 1000 {
            1 => Category::Misuse,
            2 => Category::Client,
            3 | 4 => Category::Transient,
            5 => Category::Security,
            6 => Category::Database,
            _ => Category::Fatal,
        }
    }

    /// Whether running the same thing again can succeed.
    pub fn is_retryable(self) -> bool {
        // A conflict is; the other transaction codes are the client's.
        matches!(
            self,
            ErrorCode::Conflict
                | ErrorCode::RateLimited
                | ErrorCode::ProviderUnavailable
                | ErrorCode::KeysUnavailable
                | ErrorCode::AuditUnavailable
                | ErrorCode::MemoryCeiling
                | ErrorCode::Overloaded
        )
    }

    /// A short, stable name for the code — for a log line or a binding.
    pub fn name(self) -> &'static str {
        match self {
            ErrorCode::InvalidArgument => "invalid_argument",
            ErrorCode::Closed => "closed",
            ErrorCode::SessionClosed => "session_closed",
            ErrorCode::UnknownOption => "unknown_option",
            ErrorCode::BadOptionValue => "bad_option_value",
            ErrorCode::FeatureNotBuilt => "feature_not_built",
            ErrorCode::TransactionState => "transaction_state",
            ErrorCode::Protocol => "protocol",
            ErrorCode::TimedOut => "timed_out",
            ErrorCode::NotOffered => "not_offered",
            ErrorCode::InvalidHandle => "invalid_handle",
            ErrorCode::NullPointer => "null_pointer",
            ErrorCode::InvalidUtf8 => "invalid_utf8",
            ErrorCode::Busy => "busy",
            ErrorCode::Panicked => "panicked",
            ErrorCode::WrongMode => "wrong_mode",
            ErrorCode::WrongKind => "wrong_kind",
            ErrorCode::EndOfData => "end_of_data",
            ErrorCode::Syntax => "syntax",
            ErrorCode::Semantic => "semantic",
            ErrorCode::NotSupported => "not_supported",
            ErrorCode::Argument => "argument",
            ErrorCode::Type => "type",
            ErrorCode::AccessMode => "access_mode",
            ErrorCode::InvalidUsage => "invalid_usage",
            ErrorCode::ExecutionFailed => "execution_failed",
            ErrorCode::ConstraintViolation => "constraint_violation",
            ErrorCode::ConstraintCreationFailed => "constraint_creation_failed",
            ErrorCode::RequestInvalid => "request_invalid",
            ErrorCode::StatementTimedOut => "statement_timed_out",
            ErrorCode::IndexNotFound => "index_not_found",
            ErrorCode::StatementStopped => "statement_stopped",
            ErrorCode::Conflict => "conflict",
            ErrorCode::TransactionStartFailed => "transaction_start_failed",
            ErrorCode::TransactionCommitFailed => "transaction_commit_failed",
            ErrorCode::InvalidBookmark => "invalid_bookmark",
            ErrorCode::ForbiddenInTransaction => "forbidden_in_transaction",
            ErrorCode::RateLimited => "rate_limited",
            ErrorCode::ProviderUnavailable => "provider_unavailable",
            ErrorCode::KeysUnavailable => "keys_unavailable",
            ErrorCode::AuditUnavailable => "audit_unavailable",
            ErrorCode::MemoryCeiling => "memory_ceiling",
            ErrorCode::Overloaded => "overloaded",
            ErrorCode::Unauthorized => "unauthorized",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::TokenExpired => "token_expired",
            ErrorCode::AuthenticationRateLimit => "authentication_rate_limit",
            ErrorCode::GraphNotServed => "graph_not_served",
            ErrorCode::Internal => "internal",
            ErrorCode::OpenFailed => "open_failed",
            ErrorCode::Locked => "locked",
            ErrorCode::Io => "io",
            ErrorCode::Poisoned => "poisoned",
            ErrorCode::CloseIncomplete => "close_incomplete",
        }
    }

    /// Every code there is, in number order. The C ABI's table and the
    /// reference page are both checked against this.
    pub const ALL: &'static [ErrorCode] = &[
        ErrorCode::InvalidArgument,
        ErrorCode::Closed,
        ErrorCode::SessionClosed,
        ErrorCode::UnknownOption,
        ErrorCode::BadOptionValue,
        ErrorCode::FeatureNotBuilt,
        ErrorCode::TransactionState,
        ErrorCode::Protocol,
        ErrorCode::TimedOut,
        ErrorCode::NotOffered,
        ErrorCode::InvalidHandle,
        ErrorCode::NullPointer,
        ErrorCode::InvalidUtf8,
        ErrorCode::Busy,
        ErrorCode::Panicked,
        ErrorCode::WrongMode,
        ErrorCode::WrongKind,
        ErrorCode::EndOfData,
        ErrorCode::Syntax,
        ErrorCode::Semantic,
        ErrorCode::NotSupported,
        ErrorCode::Argument,
        ErrorCode::Type,
        ErrorCode::AccessMode,
        ErrorCode::InvalidUsage,
        ErrorCode::ExecutionFailed,
        ErrorCode::ConstraintViolation,
        ErrorCode::ConstraintCreationFailed,
        ErrorCode::RequestInvalid,
        ErrorCode::StatementTimedOut,
        ErrorCode::IndexNotFound,
        ErrorCode::StatementStopped,
        ErrorCode::Conflict,
        ErrorCode::TransactionStartFailed,
        ErrorCode::TransactionCommitFailed,
        ErrorCode::InvalidBookmark,
        ErrorCode::ForbiddenInTransaction,
        ErrorCode::RateLimited,
        ErrorCode::ProviderUnavailable,
        ErrorCode::KeysUnavailable,
        ErrorCode::AuditUnavailable,
        ErrorCode::MemoryCeiling,
        ErrorCode::Overloaded,
        ErrorCode::Unauthorized,
        ErrorCode::Forbidden,
        ErrorCode::TokenExpired,
        ErrorCode::AuthenticationRateLimit,
        ErrorCode::GraphNotServed,
        ErrorCode::Internal,
        ErrorCode::OpenFailed,
        ErrorCode::Locked,
        ErrorCode::Io,
        ErrorCode::Poisoned,
        ErrorCode::CloseIncomplete,
    ];

    /// The code with this number, if there is one.
    pub fn from_number(n: u16) -> Option<ErrorCode> {
        ErrorCode::ALL.iter().copied().find(|c| c.number() == n)
    }

    /// The code for a status the engine answered with — the Neo4j status a
    /// Bolt client would have been sent for the same failure.
    ///
    /// Total over every status the server emits ([`STATUSES`], which the
    /// test `every_status_the_server_sends_has_a_code_of_its_own` holds to
    /// the source of the crates that send them). A status it has never seen is
    /// classified by its class, never dropped: an unknown client error is
    /// still [`ErrorCode::ExecutionFailed`], an unknown transient one still
    /// retryable.
    pub fn of_status(status: &str) -> ErrorCode {
        if let Some((_, code)) = STATUSES.iter().find(|(s, _)| *s == status) {
            return *code;
        }
        match status.split('.').nth(1) {
            Some("TransientError") => ErrorCode::Conflict,
            Some("DatabaseError") => ErrorCode::Internal,
            _ => ErrorCode::ExecutionFailed,
        }
    }
}

/// Every status the server emits, with its code.
pub const STATUSES: &[(&str, ErrorCode)] = &[
    ("Neo.ClientError.Statement.SyntaxError", ErrorCode::Syntax),
    (
        "Neo.ClientError.Statement.SemanticError",
        ErrorCode::Semantic,
    ),
    (
        "Neo.ClientError.Statement.NotSupported",
        ErrorCode::NotSupported,
    ),
    (
        "Neo.ClientError.Statement.ArgumentError",
        ErrorCode::Argument,
    ),
    // A parameter the statement names and its caller did not send: an
    // argument it lacks, under the code it had when the evaluator raised it.
    (
        "Neo.ClientError.Statement.ParameterMissing",
        ErrorCode::Argument,
    ),
    // Whole numbers divided by zero or past what one holds: what the statement
    // was given does not compute.
    (
        "Neo.ClientError.Statement.ArithmeticError",
        ErrorCode::Argument,
    ),
    (
        "Neo.ClientError.Procedure.ProcedureCallFailed",
        ErrorCode::ExecutionFailed,
    ),
    (
        "Neo.ClientError.Procedure.ProcedureNotFound",
        ErrorCode::NotSupported,
    ),
    (
        "Neo.ClientError.Statement.EntityNotFound",
        ErrorCode::ExecutionFailed,
    ),
    (
        "Neo.DatabaseError.Schema.IndexDropFailed",
        ErrorCode::ExecutionFailed,
    ),
    (
        "Neo.DatabaseError.Schema.ConstraintDropFailed",
        ErrorCode::ExecutionFailed,
    ),
    ("Neo.ClientError.Statement.TypeError", ErrorCode::Type),
    (
        "Neo.ClientError.Statement.AccessMode",
        ErrorCode::AccessMode,
    ),
    (
        "Neo.ClientError.General.WriteOnReadOnlyAccessDatabase",
        ErrorCode::AccessMode,
    ),
    (
        "Neo.ClientError.Statement.InvalidUsage",
        ErrorCode::InvalidUsage,
    ),
    (
        "Neo.ClientError.Statement.ExecutionFailed",
        ErrorCode::ExecutionFailed,
    ),
    (
        "Neo.ClientError.Schema.ConstraintValidationFailed",
        ErrorCode::ConstraintViolation,
    ),
    (
        "Neo.ClientError.Schema.ConstraintCreationFailed",
        ErrorCode::ConstraintCreationFailed,
    ),
    // Neo4j's code for a constraint an explicit transaction created that
    // could not be built over the data, answered at its COMMIT (ledger
    // L-2370).
    (
        "Neo.DatabaseError.Schema.ConstraintCreationFailed",
        ErrorCode::ConstraintCreationFailed,
    ),
    ("Neo.ClientError.Schema.IndexNotFound", ErrorCode::IndexNotFound),
    // A wait for an index that wasn't built in the time it was given.
    (
        "Neo.ClientError.Procedure.ProcedureTimedOut",
        ErrorCode::ExecutionFailed,
    ),
    // A CREATE CONSTRAINT or CREATE INDEX whose rule, an equivalent one or
    // its name already stands, refused with Neo4j's code (ledger L-2376). The
    // statement failed and declared nothing; the status says which rule met
    // it.
    (
        "Neo.ClientError.Schema.EquivalentSchemaRuleAlreadyExists",
        ErrorCode::ExecutionFailed,
    ),
    (
        "Neo.ClientError.Schema.ConstraintAlreadyExists",
        ErrorCode::ExecutionFailed,
    ),
    (
        "Neo.ClientError.Schema.IndexAlreadyExists",
        ErrorCode::ExecutionFailed,
    ),
    (
        "Neo.ClientError.Schema.ConstraintWithNameAlreadyExists",
        ErrorCode::ExecutionFailed,
    ),
    (
        "Neo.ClientError.Schema.IndexWithNameAlreadyExists",
        ErrorCode::ExecutionFailed,
    ),
    ("Neo.ClientError.Request.Invalid", ErrorCode::RequestInvalid),
    (
        "Neo.TransientError.Transaction.Outdated",
        ErrorCode::Conflict,
    ),
    (
        "Neo.ClientError.Transaction.TransactionStartFailed",
        ErrorCode::TransactionStartFailed,
    ),
    (
        "Neo.DatabaseError.Transaction.TransactionStartFailed",
        ErrorCode::TransactionStartFailed,
    ),
    (
        "Neo.ClientError.Transaction.TransactionCommitFailed",
        ErrorCode::TransactionCommitFailed,
    ),
    (
        "Neo.DatabaseError.Transaction.TransactionCommitFailed",
        ErrorCode::TransactionCommitFailed,
    ),
    (
        "Neo.ClientError.Transaction.InvalidBookmark",
        ErrorCode::InvalidBookmark,
    ),
    (
        "Neo.ClientError.Transaction.ForbiddenDueToTransactionType",
        ErrorCode::ForbiddenInTransaction,
    ),
    (
        "Neo.TransientError.General.RateLimitExceeded",
        ErrorCode::RateLimited,
    ),
    // A transaction's statement past the views of their snapshots its
    // graph's transactions may read at once.
    (
        "Neo.TransientError.Transaction.MaximumTransactionLimitReached",
        ErrorCode::RateLimited,
    ),
    (
        "Neo.TransientError.General.ProviderUnavailable",
        ErrorCode::ProviderUnavailable,
    ),
    (
        "Neo.TransientError.General.DatabaseUnavailable",
        ErrorCode::KeysUnavailable,
    ),
    (
        "Neo.TransientError.General.AuditUnavailable",
        ErrorCode::AuditUnavailable,
    ),
    // A statement a close cancelled once its grace was over.
    (
        "Neo.TransientError.Transaction.Terminated",
        ErrorCode::Closed,
    ),
    // A statement stopped by a program's own stop, by TERMINATE TRANSACTIONS
    // or with its graph: the session goes on. And one that had committed
    // batches, whatever stopped it. The other causes of this status, a RESET and
    // a connection that went, leave no caller waiting in-process.
    (
        "Neo.ClientError.Transaction.Terminated",
        ErrorCode::StatementStopped,
    ),
    (
        "Neo.ClientError.Transaction.TransactionTimedOut",
        ErrorCode::StatementTimedOut,
    ),
    (
        "Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration",
        ErrorCode::StatementTimedOut,
    ),
    (
        "Neo.TransientError.General.MemoryPoolOutOfMemoryError",
        ErrorCode::MemoryCeiling,
    ),
    (
        "Neo.TransientError.Request.NoThreadsAvailable",
        ErrorCode::Overloaded,
    ),
    (
        "Neo.TransientError.Security.AuthProviderFailed",
        ErrorCode::ProviderUnavailable,
    ),
    (
        "Neo.TransientError.General.ConnectionLimitExceeded",
        ErrorCode::RateLimited,
    ),
    (
        "Neo.ClientError.Security.Unauthorized",
        ErrorCode::Unauthorized,
    ),
    ("Neo.ClientError.Security.Forbidden", ErrorCode::Forbidden),
    (
        "Neo.ClientError.Security.TokenExpired",
        ErrorCode::TokenExpired,
    ),
    (
        "Neo.ClientError.Security.AuthenticationRateLimit",
        ErrorCode::AuthenticationRateLimit,
    ),
    (
        "Neo.ClientError.Database.DatabaseNotFound",
        ErrorCode::GraphNotServed,
    ),
    (
        "Neo.ClientError.Database.ExistingDatabaseFound",
        ErrorCode::ExecutionFailed,
    ),
    (
        "Neo.ClientError.Database.DatabaseLimitReached",
        ErrorCode::ExecutionFailed,
    ),
    (
        "Neo.DatabaseError.Statement.ExecutionFailed",
        ErrorCode::Internal,
    ),
    (
        "Neo.DatabaseError.General.UnknownError",
        ErrorCode::Internal,
    ),
];

/// A failure: its [`ErrorCode`], a message for a person, and — for a
/// statement the engine refused — the status a Bolt client would have been
/// sent for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    code: ErrorCode,
    message: String,
    status: Option<String>,
    retry_after_ms: Option<u64>,
}

impl Error {
    /// An error with `code` and `message`.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Error {
        Error {
            code,
            message: message.into(),
            status: None,
            retry_after_ms: None,
        }
    }

    /// The error the engine's `status` and `message` are: what a Bolt
    /// client would have been sent, classified.
    pub fn from_status(
        status: &str,
        message: impl Into<String>,
        retry_after_ms: Option<u64>,
    ) -> Error {
        Error {
            code: ErrorCode::of_status(status),
            message: message.into(),
            status: Some(status.to_string()),
            retry_after_ms,
        }
    }

    /// The stable code.
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// The kind of failure.
    pub fn category(&self) -> Category {
        self.code.category()
    }

    /// The message, for a person. Not a contract: branch on [`Error::code`].
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The Neo4j status a Bolt client would have been sent for this
    /// failure, when the engine decided it. `None` for a failure of the
    /// library's own (a closed database, an unknown option).
    pub fn status(&self) -> Option<&str> {
        self.status.as_deref()
    }

    /// Whether running the same thing again can succeed.
    pub fn is_retryable(&self) -> bool {
        self.code.is_retryable()
    }

    /// When a retry can succeed, for a failure that says: a rate limit
    /// names the moment its budget refills.
    pub fn retry_after(&self) -> Option<Duration> {
        self.retry_after_ms.map(Duration::from_millis)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({} {})",
            self.message,
            self.code.name(),
            self.code.number()
        )
    }
}

impl std::error::Error for Error {}

impl From<engram_server::host::Refused> for Error {
    fn from(r: engram_server::host::Refused) -> Error {
        use engram_server::host::Refused;
        match r {
            Refused::Closed => Error::new(ErrorCode::Closed, "the database is closed"),
            Refused::Poisoned(why) => Error::new(
                ErrorCode::Poisoned,
                format!("the database is poisoned by a durability failure: {why}"),
            ),
            Refused::ConnectionClosed => Error::new(
                ErrorCode::SessionClosed,
                "the session was closed by the engine; open another",
            ),
            Refused::TimedOut => {
                Error::new(ErrorCode::TimedOut, "the reply did not arrive in time")
            }
        }
    }
}

impl From<engram_server::levers::LeverError> for Error {
    fn from(e: engram_server::levers::LeverError) -> Error {
        use engram_server::levers::LeverError;
        let code = match &e {
            LeverError::Unknown { .. } | LeverError::NotALever { .. } => ErrorCode::UnknownOption,
            LeverError::BadValue { .. } => ErrorCode::BadOptionValue,
        };
        Error::new(code, e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn no_two_codes_share_a_number_and_every_code_is_listed() {
        let numbers: BTreeSet<u16> = ErrorCode::ALL.iter().map(|c| c.number()).collect();
        assert_eq!(
            numbers.len(),
            ErrorCode::ALL.len(),
            "a number is used twice"
        );
        let names: BTreeSet<&str> = ErrorCode::ALL.iter().map(|c| c.name()).collect();
        assert_eq!(names.len(), ErrorCode::ALL.len(), "a name is used twice");
        for c in ErrorCode::ALL {
            assert_eq!(ErrorCode::from_number(c.number()), Some(*c));
        }
        let mut sorted = ErrorCode::ALL.to_vec();
        sorted.sort_by_key(|c| c.number());
        assert_eq!(sorted, ErrorCode::ALL, "ALL is in number order");
    }

    // THE NUMBERS ARE THE CONTRACT. This test is the list a binding was
    // compiled against: a code renumbered fails it, and the only edit that
    // may ever be made here is a new line.
    #[test]
    fn the_numbers_a_binding_was_built_against_have_not_moved() {
        let pinned: &[(&str, u16)] = &[
            ("invalid_argument", 1001),
            ("closed", 1002),
            ("session_closed", 1003),
            ("unknown_option", 1004),
            ("bad_option_value", 1005),
            ("feature_not_built", 1006),
            ("transaction_state", 1007),
            ("protocol", 1008),
            ("timed_out", 1009),
            ("not_offered", 1010),
            ("invalid_handle", 1011),
            ("null_pointer", 1012),
            ("invalid_utf8", 1013),
            ("busy", 1014),
            ("panicked", 1015),
            ("wrong_mode", 1016),
            ("wrong_kind", 1017),
            ("end_of_data", 1018),
            ("syntax", 2001),
            ("semantic", 2002),
            ("not_supported", 2003),
            ("argument", 2004),
            ("type", 2005),
            ("access_mode", 2006),
            ("invalid_usage", 2007),
            ("execution_failed", 2008),
            ("constraint_violation", 2009),
            ("constraint_creation_failed", 2010),
            ("request_invalid", 2011),
            ("statement_timed_out", 2012),
            ("index_not_found", 2013),
            ("statement_stopped", 2014),
            ("conflict", 3001),
            ("transaction_start_failed", 3002),
            ("transaction_commit_failed", 3003),
            ("invalid_bookmark", 3004),
            ("forbidden_in_transaction", 3005),
            ("rate_limited", 4001),
            ("provider_unavailable", 4002),
            ("keys_unavailable", 4003),
            ("audit_unavailable", 4004),
            ("memory_ceiling", 4005),
            ("overloaded", 4006),
            ("unauthorized", 5001),
            ("forbidden", 5002),
            ("token_expired", 5003),
            ("authentication_rate_limit", 5004),
            ("graph_not_served", 6001),
            ("internal", 6002),
            ("open_failed", 6003),
            ("locked", 6004),
            ("io", 6005),
            ("poisoned", 9001),
            ("close_incomplete", 9002),
        ];
        let now: Vec<(&str, u16)> = ErrorCode::ALL
            .iter()
            .map(|c| (c.name(), c.number()))
            .collect();
        assert_eq!(now, pinned);
    }

    #[test]
    fn a_status_never_seen_is_classified_by_its_class_not_dropped() {
        assert_eq!(
            ErrorCode::of_status("Neo.TransientError.Cluster.SomethingNew"),
            ErrorCode::Conflict
        );
        assert!(ErrorCode::of_status("Neo.TransientError.Cluster.SomethingNew").is_retryable());
        assert_eq!(
            ErrorCode::of_status("Neo.DatabaseError.General.SomethingNew"),
            ErrorCode::Internal
        );
        assert_eq!(
            ErrorCode::of_status("Neo.ClientError.Statement.SomethingNew"),
            ErrorCode::ExecutionFailed
        );
    }

    #[test]
    fn the_category_is_the_codes_range() {
        assert_eq!(ErrorCode::UnknownOption.category(), Category::Misuse);
        assert_eq!(ErrorCode::Syntax.category(), Category::Client);
        assert_eq!(ErrorCode::Conflict.category(), Category::Transient);
        assert_eq!(ErrorCode::RateLimited.category(), Category::Transient);
        assert_eq!(ErrorCode::Forbidden.category(), Category::Security);
        assert_eq!(ErrorCode::Internal.category(), Category::Database);
        assert_eq!(ErrorCode::Poisoned.category(), Category::Fatal);
    }
}
