//! What the tests of the C ABI share: the exported functions, called as a C
//! program calls them, behind helpers that keep each test about its subject.
//!
//! Every helper here goes through the EXPORTS — `engram_c::ffi::engram_*`,
//! with raw pointers and lengths — and never through the safe side of the
//! crate, which the tests cannot reach in any case. A helper that took a
//! short cut would be testing something a C program cannot call.
//!
//! A database a test serves is served over TLS, as production's is: it is
//! opened with the test authority's `[tls]` (`crates/engram-test-tls`),
//! given through the C ABI as `security.toml` ([`over_tls`]) or, to a C
//! program, as the file `security.file` names ([`tls_config_file`]). A
//! client reaches it through the harness, which verifies the certificate it
//! presents.

// A test of a C ABI calls it, and calling it is `unsafe`. Each test binary
// uses some of these helpers and not others, so what one leaves unused is
// not dead.
#![allow(unsafe_code, dead_code)]

pub mod bolt;
pub mod eve1;
pub mod native;

use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::OnceLock;

pub use engram::ErrorCode;
use engram_cypher::Value;
pub use engram_c::ffi::*;
// The constants. A test that uses none of them still shares this module.
#[allow(unused_imports)]
pub use engram_c::*;

/// A code's number, as a status.
pub fn code(e: ErrorCode) -> i32 {
    i32::from(e.number())
}

/// What a failed call said: its status, and everything its error held.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    /// The status the call returned.
    pub status: i32,
    /// The error's own code — the same number.
    pub code: i32,
    /// Its category.
    pub category: i32,
    /// Its message.
    pub message: String,
    /// The Neo4j status, or empty.
    pub neo4j: String,
    /// Whether it says a retry can work.
    pub retryable: bool,
}

/// The text a call hands back through a pointer and a length — checking, on
/// the way, the NUL the header promises after it.
pub fn text_of(call: impl FnOnce(*mut *const u8, *mut usize) -> i32) -> Result<String, i32> {
    let (mut at, mut len) = (ptr::null::<u8>(), usize::MAX);
    let status = call(&mut at, &mut len);
    if status != 0 {
        return Err(status);
    }
    assert!(!at.is_null(), "a call that succeeded handed back a null pointer");
    // SAFETY: the call succeeded, so `at` points to `len` bytes and a NUL
    // that the library keeps alive until the object they belong to is
    // freed or used again — which is after this returns.
    let bytes = unsafe { std::slice::from_raw_parts(at, len + 1) };
    assert_eq!(bytes[len], 0, "text handed out has a NUL after its last byte");
    Ok(String::from_utf8(bytes[..len].to_vec()).expect("text handed out is UTF-8"))
}

/// The bytes a call hands back through a pointer and a length, copied.
pub fn bytes_of(call: impl FnOnce(*mut *const u8, *mut usize) -> i32) -> Result<Vec<u8>, i32> {
    let (mut at, mut len) = (ptr::null::<u8>(), usize::MAX);
    let status = call(&mut at, &mut len);
    if status != 0 {
        return Err(status);
    }
    assert!(!at.is_null(), "a call that succeeded handed back a null pointer");
    // SAFETY: as in `text_of`, without the NUL.
    Ok(unsafe { std::slice::from_raw_parts(at, len) }.to_vec())
}

/// Read an error handle whole, and free it.
pub fn take_error(status: i32, error: u64) -> Failure {
    assert_ne!(error, 0, "a call that failed with status {status} handed back no error");
    // SAFETY: `error` is a live error handle the failed call just returned,
    // and every out-pointer is to a local.
    unsafe {
        let (mut code, mut category, mut retryable) = (0i32, 0i32, -1i32);
        assert_eq!(engram_error_code(error, &mut code), 0);
        assert_eq!(engram_error_category(error, &mut category), 0);
        assert_eq!(engram_error_retryable(error, &mut retryable), 0);
        let message = text_of(|at, len| engram_error_message(error, at, len)).expect("a message");
        let neo4j = text_of(|at, len| engram_error_status(error, at, len)).expect("a status");
        assert_eq!(engram_error_free(error), 0);
        assert_eq!(code, status, "an error's code is the status its call returned");
        Failure {
            status,
            code,
            category,
            message,
            neo4j,
            retryable: retryable == 1,
        }
    }
}

/// Run a call that takes an `error_out`: `Ok` on status 0, and otherwise
/// the failure, read and freed.
pub fn checked(call: impl FnOnce(*mut u64) -> i32) -> Result<(), Failure> {
    let mut error = u64::MAX;
    let status = call(&mut error);
    if status == 0 {
        assert_eq!(error, 0, "a call that succeeded sets its error to 0");
        return Ok(());
    }
    Err(take_error(status, error))
}

/// How many handles are live.
pub fn live_handles() -> u64 {
    let mut count = u64::MAX;
    // SAFETY: `count` is a local.
    assert_eq!(unsafe { engram_library_live_handles(&mut count) }, 0);
    count
}

/// One of the library's counters.
pub fn counter(which: u32) -> u64 {
    let mut value = u64::MAX;
    // SAFETY: `value` is a local.
    assert_eq!(unsafe { engram_library_counter(which, &mut value) }, 0);
    value
}

/// Options with these keys set.
pub fn options(pairs: &[(&str, &str)]) -> Result<u64, Failure> {
    let mut handle = 0u64;
    // SAFETY: `handle` is a local.
    checked(|e| unsafe { engram_options_new(&mut handle, e) })?;
    for (key, value) in pairs {
        // SAFETY: the key and the value are live `&str`s.
        let set = checked(|e| unsafe {
            engram_options_set(handle, key.as_ptr(), key.len(), value.as_ptr(), value.len(), e)
        });
        if let Err(refused) = set {
            // SAFETY: `handle` is the options made above.
            assert_eq!(unsafe { engram_options_free(handle) }, 0);
            return Err(refused);
        }
    }
    Ok(handle)
}

/// Open a database with these options, and free the options.
pub fn open(pairs: &[(&str, &str)]) -> Result<u64, Failure> {
    let options = options(pairs)?;
    let mut db = 0u64;
    // SAFETY: `options` is live, and `db` is a local.
    let opened = checked(|e| unsafe { engram_database_open(options, &mut db, e) });
    // SAFETY: `options` is the handle made above.
    assert_eq!(unsafe { engram_options_free(options) }, 0);
    opened.map(|()| db)
}

/// A database in memory, with two workers: enough to be concurrent, few
/// enough that twenty test binaries are not two hundred threads.
pub fn open_memory() -> u64 {
    open(&[("workers", "2")]).expect("a database in memory opens")
}

/// The configuration a database a test serves is opened with: the test
/// authority's `[tls]`, and authentication off.
pub fn tls_config() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| engram_test_tls::pki().unauthenticated_config())
}

/// The options that give a database [`tls_config`], through the C ABI:
/// `security = toml` and its text. A listener of a database opened with
/// them serves TLS, presenting the test authority's server certificate.
pub fn over_tls() -> [(&'static str, &'static str); 2] {
    [("security", "toml"), ("security.toml", tls_config())]
}

/// [`open_memory`], with [`over_tls`]: a database in memory for a test to
/// serve.
pub fn open_memory_over_tls() -> u64 {
    let mut pairs = vec![("workers", "2")];
    pairs.extend(over_tls());
    open(&pairs).expect("a database in memory with the test authority's [tls] opens")
}

/// [`tls_config`], written to `engram.toml` in `dir`: the file a C program
/// is given and names as its `security.file`.
pub fn tls_config_file(dir: &Path) -> PathBuf {
    let file = dir.join("engram.toml");
    std::fs::write(&file, tls_config()).expect("the test configuration is written");
    file
}

/// Close a database, allowing its statements five seconds.
pub fn close(db: u64) -> Result<(), Failure> {
    // SAFETY: `db` is a database handle.
    checked(|e| unsafe { engram_database_close(db, 5_000, e) })
}

/// A session on the default graph.
pub fn session(db: u64) -> Result<u64, Failure> {
    let mut session = 0u64;
    // SAFETY: `session` is a local.
    checked(|e| unsafe { engram_session_open(db, &mut session, e) }).map(|()| session)
}

/// Close a session.
pub fn close_session(session: u64) -> i32 {
    // SAFETY: it takes no pointer.
    unsafe { engram_session_close(session) }
}

/// Run a statement with encoded parameters and flags.
pub fn run_with(session: u64, statement: &str, params: &[u8], flags: u32) -> Result<u64, Failure> {
    let mut result = 0u64;
    // SAFETY: the statement and the parameters are live slices, and
    // `result` is a local.
    checked(|e| unsafe {
        engram_session_run(
            session,
            statement.as_ptr(),
            statement.len(),
            params.as_ptr(),
            params.len(),
            flags,
            &mut result,
            e,
        )
    })
    .map(|()| result)
}

/// Run a statement with no parameters.
pub fn run(session: u64, statement: &str) -> Result<u64, Failure> {
    run_with(session, statement, &[], 0)
}

/// Run a statement for what it does, and free its result.
pub fn exec(session: u64, statement: &str) -> Result<(), Failure> {
    run(session, statement).map(free_result)
}

/// Free a result.
pub fn free_result(result: u64) {
    // SAFETY: it takes no pointer.
    assert_eq!(unsafe { engram_result_free(result) }, 0, "a result is freed once");
}

/// A result's column names.
pub fn columns(result: u64) -> Vec<String> {
    let mut count = usize::MAX;
    // SAFETY: `count` is a local.
    checked(|e| unsafe { engram_result_column_count(result, &mut count, e) }).expect("a column count");
    (0..count)
        .map(|i| {
            // SAFETY: the out-pointers are `text_of`'s locals.
            text_of(|at, len| unsafe { engram_result_column_name(result, i, at, len, ptr::null_mut()) })
                .expect("a column name")
        })
        .collect()
}

/// How many rows a result has.
pub fn row_count(result: u64) -> u64 {
    let mut count = u64::MAX;
    // SAFETY: `count` is a local.
    checked(|e| unsafe { engram_result_row_count(result, &mut count, e) }).expect("a row count");
    count
}

/// Choose a result's encoding.
pub fn set_encoding(result: u64, encoding: u32) -> Result<(), Failure> {
    // SAFETY: it takes no pointer but the error's.
    checked(|e| unsafe { engram_result_set_encoding(result, encoding, e) })
}

/// Fetch one chunk: its bytes, copied, and how many rows it holds.
pub fn fetch(result: u64, max_rows: usize, max_bytes: usize) -> Result<(Vec<u8>, usize), Failure> {
    let (mut at, mut len, mut rows) = (ptr::null::<u8>(), usize::MAX, usize::MAX);
    // SAFETY: every out-pointer is to a local.
    checked(|e| unsafe { engram_result_fetch(result, max_rows, max_bytes, &mut at, &mut len, &mut rows, e) })?;
    // SAFETY: the fetch succeeded, so `at` points to `len` bytes that live
    // until the next fetch on this result — which is after this copy.
    let chunk = unsafe { std::slice::from_raw_parts(at, len) }.to_vec();
    Ok((chunk, rows))
}

/// Every row of a result, decoded from its chunks in the full encoding, and
/// the result freed.
pub fn rows(result: u64) -> Vec<Vec<engram_cypher::Value>> {
    let mut all = Vec::new();
    loop {
        let (chunk, count) = fetch(result, 0, 64 * 1024).expect("a chunk");
        if count == 0 {
            break;
        }
        let decoded = eve1::decode_chunk(&chunk);
        assert_eq!(decoded.len(), count, "a chunk holds the rows it says it holds");
        all.extend(decoded);
    }
    free_result(result);
    all
}

/// Run a statement and decode every row it returns.
pub fn query(session: u64, statement: &str) -> Vec<Vec<engram_cypher::Value>> {
    rows(run(session, statement).unwrap_or_else(|e| panic!("`{statement}` failed: {e:?}")))
}

/// Run a statement that returns one integer, and return it.
pub fn count(session: u64, statement: &str) -> i64 {
    match query(session, statement).as_slice() {
        [row] => match row.as_slice() {
            [engram_cypher::Value::Int(n)] => *n,
            other => panic!("`{statement}` returned {other:?}, not one integer"),
        },
        other => panic!("`{statement}` returned {} rows, not one", other.len()),
    }
}

/// Move a result's cursor to its next row.
pub fn next_row(result: u64) -> Result<bool, Failure> {
    let mut has_row = -1i32;
    // SAFETY: `has_row` is a local.
    checked(|e| unsafe { engram_result_next_row(result, &mut has_row, e) })?;
    Ok(has_row == 1)
}

/// The kind of the reader's next value.
pub fn kind(reader: u64) -> i32 {
    let mut kind = i32::MIN;
    // SAFETY: `kind` is a local.
    checked(|e| unsafe { engram_read_kind(reader, &mut kind, e) }).expect("a kind");
    kind
}

/// Read an integer.
pub fn read_int(reader: u64) -> Result<i64, Failure> {
    let mut value = i64::MIN;
    // SAFETY: `value` is a local.
    checked(|e| unsafe { engram_read_int64(reader, &mut value, e) }).map(|()| value)
}

/// Read a string.
pub fn read_string(reader: u64) -> Result<String, Failure> {
    let mut error = u64::MAX;
    // SAFETY: the out-pointers are `text_of`'s locals, and `error` is one.
    match text_of(|at, len| unsafe { engram_read_string(reader, at, len, &mut error) }) {
        Ok(text) => Ok(text),
        Err(status) => Err(take_error(status, error)),
    }
}

/// Serve a database on a free loopback port: the server's handle, and the
/// address it was bound to. A database opened with [`over_tls`] serves TLS
/// there.
pub fn serve(db: u64, flags: u32) -> Result<(u64, String), Failure> {
    let address = "127.0.0.1:0";
    let mut server = 0u64;
    // SAFETY: the address is a live `&str`, and `server` is a local.
    checked(|e| unsafe { engram_database_serve(db, address.as_ptr(), address.len(), flags, &mut server, e) })?;
    // SAFETY: the out-pointers are `text_of`'s locals.
    let bound = text_of(|at, len| unsafe { engram_server_address(server, at, len, ptr::null_mut()) })
        .expect("a served database has an address");
    Ok((server, bound))
}

/// A writer, with the methods a test needs to build parameters.
pub struct Writer(pub u64);

impl Writer {
    /// A new writer.
    pub fn new() -> Writer {
        let mut handle = 0u64;
        // SAFETY: `handle` is a local.
        checked(|e| unsafe { engram_writer_new(&mut handle, e) }).expect("a writer");
        Writer(handle)
    }

    /// Open a map of `entries` entries.
    pub fn map(&self, entries: usize) -> &Writer {
        // SAFETY: it takes no pointer but the error's.
        checked(|e| unsafe { engram_write_map(self.0, entries, e) }).expect("a map");
        self
    }

    /// Open a list of `count` values.
    pub fn list(&self, count: usize) -> &Writer {
        // SAFETY: it takes no pointer but the error's.
        checked(|e| unsafe { engram_write_list(self.0, count, e) }).expect("a list");
        self
    }

    /// Write a string.
    pub fn string(&self, text: &str) -> &Writer {
        // SAFETY: `text` is a live `&str`.
        checked(|e| unsafe { engram_write_string(self.0, text.as_ptr(), text.len(), e) }).expect("a string");
        self
    }

    /// Write an integer.
    pub fn int(&self, value: i64) -> &Writer {
        // SAFETY: it takes no pointer but the error's.
        checked(|e| unsafe { engram_write_int64(self.0, value, e) }).expect("an integer");
        self
    }

    /// Write a float.
    pub fn float(&self, value: f64) -> &Writer {
        // SAFETY: it takes no pointer but the error's.
        checked(|e| unsafe { engram_write_float64(self.0, value, e) }).expect("a float");
        self
    }

    /// Write a boolean.
    pub fn bool(&self, value: bool) -> &Writer {
        // SAFETY: it takes no pointer but the error's.
        checked(|e| unsafe { engram_write_bool(self.0, i32::from(value), e) }).expect("a boolean");
        self
    }

    /// Write a null.
    pub fn null(&self) -> &Writer {
        // SAFETY: it takes no pointer but the error's.
        checked(|e| unsafe { engram_write_null(self.0, e) }).expect("a null");
        self
    }

    /// What has been written, copied.
    pub fn bytes(&self) -> Result<Vec<u8>, Failure> {
        let mut error = u64::MAX;
        // SAFETY: the out-pointers are `bytes_of`'s locals, and `error` is
        // one.
        match bytes_of(|at, len| unsafe { engram_writer_bytes(self.0, at, len, &mut error) }) {
            Ok(bytes) => Ok(bytes),
            Err(status) => Err(take_error(status, error)),
        }
    }

    /// What has been written, and the writer freed.
    pub fn finish(self) -> Vec<u8> {
        self.bytes().expect("a finished value")
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // SAFETY: it takes no pointer.
        let _ = unsafe { engram_writer_free(self.0) };
    }
}

/// A directory of this test's own under the build's temporary directory,
/// empty.
pub fn scratch_dir(name: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("capi-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a scratch directory");
    dir
}

// ─── Comparing values ───────────────────────────────────────────────────────

/// What kind of value this is, by name. No wildcard arm, on purpose: a kind
/// added to the engine fails this to compile, and with it every test that
/// claims to cover every kind.
pub fn kind_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Int(_) => "int",
        Value::Float(_) => "float",
        Value::Str(_) => "string",
        Value::List(_) => "list",
        Value::Path(_) => "path",
        Value::Vector(_) => "vector",
        Value::Matrix(_) => "matrix",
        Value::Sparse(_) => "sparse",
        Value::Map(_) => "map",
        Value::Node { .. } => "node",
        Value::Date(_) => "date",
        Value::Time { .. } => "time",
        Value::LocalTime(_) => "local time",
        Value::DateTime { zone: None, .. } => "datetime",
        Value::DateTime { zone: Some(_), .. } => "zoned datetime",
        Value::LocalDateTime { .. } => "local datetime",
        Value::Duration { .. } => "duration",
        Value::Point(_) => "point",
        Value::Peer { .. } => "peer",
        Value::Rel { .. } => "relationship",
    }
}

/// Every kind in `v`, however deep.
pub fn kinds_in(v: &Value, seen: &mut std::collections::BTreeSet<&'static str>) {
    seen.insert(kind_of(v));
    match v {
        Value::List(items) | Value::Path(items) => items.iter().for_each(|i| kinds_in(i, seen)),
        Value::Map(m) => m.values().for_each(|i| kinds_in(i, seen)),
        Value::Node { props, .. } | Value::Rel { props, .. } => props.values().for_each(|i| kinds_in(i, seen)),
        Value::Peer { value, .. } => kinds_in(value, seen),
        _ => {}
    }
}

/// Bit-for-bit equality: `-0.0` is not `0.0` here, though `==` says it is.
pub fn same(a: &[Vec<Value>], b: &[Vec<Value>]) -> bool {
    a == b && format!("{a:?}") == format!("{b:?}")
}

// ─── A corpus of values ─────────────────────────────────────────────────────

/// Statements that between them return every kind of value a database with
/// no security can.
pub const VALUE_SETUP: &[&str] = &[
    "CREATE (a:Person:Admin {name: 'Ada', born: 1815, tags: ['x', 'y'], lat: 51.5})\
     -[:KNOWS {since: date('1833-06-05'), weight: 0.75}]->\
     (b:Person {name: 'Charles', embedding: vector([0.25, -0.5, 1.0], 3, FLOAT32)})",
    "MATCH (b:Person {name: 'Charles'}) CREATE (b)-[:BUILT]->(:Engine {name: 'Difference', n: 2})",
];

/// Statements that between them return every kind of value there is but a
/// peer, at every size the encoding has a form for.
pub const VALUE_STATEMENTS: &[&str] = &[
    // The scalars, and an integer of every width the encoding has.
    "RETURN null AS n, true AS t, false AS f, 0 AS zero, -1 AS minus, 127 AS tiny, -17 AS i8, 128 AS i16, \
     -32769 AS i32, 2147483648 AS i64, 9223372036854775807 AS max, -9223372036854775807 - 1 AS min",
    "RETURN 0.0 AS zero, -0.0 AS negative_zero, 1.5 AS f, 1.0e300 AS big, 5e-324 AS small",
    "RETURN '' AS empty, 'short' AS short, 'ünïcödé — ✓ 日本語' AS unicode, 'a\0b' AS nul",
    // Strings at each length form: 15, 16, 255, 256 and 65536 bytes.
    "RETURN reduce(s = '', i IN range(1, 15) | s + 'x') AS s15, reduce(s = '', i IN range(1, 16) | s + 'x') AS s16, \
     reduce(s = '', i IN range(1, 255) | s + 'x') AS s255, reduce(s = '', i IN range(1, 256) | s + 'x') AS s256",
    "RETURN reduce(s = '', i IN range(1, 4096) | s + '0123456789abcdef') AS s65536",
    // Lists and maps, empty, nested, and at each size form.
    "RETURN [] AS empty, [1, 'two', 3.0, null, [true, [false]]] AS mixed, range(1, 16) AS l16, range(1, 300) AS l300",
    "RETURN {} AS empty, {a: 1, b: {c: [1, {d: null}]}, `key with space`: 'v'} AS nested",
    // The temporal values.
    "RETURN date('2020-02-29') AS d, date('1066-10-14') AS old",
    "RETURN time('10:11:12.5+01:00') AS t, time('23:59:59-08:30') AS west, localtime('10:11:12.000000001') AS lt",
    "RETURN datetime('2020-01-01T00:00:00+02:00') AS offset, datetime('2020-07-01T12:00:00[Europe/Berlin]') AS zoned, \
     datetime('1969-12-31T23:59:59.999Z') AS before_epoch",
    "RETURN localdatetime('2020-01-01T10:00:00.25') AS ldt, duration('P1Y2M3DT4H5M6.007S') AS du, \
     duration('-P1D') AS negative",
    // Entities, and a path.
    "MATCH (a:Person {name: 'Ada'}) RETURN a",
    "MATCH (:Person)-[r:KNOWS]->(:Person) RETURN r",
    "MATCH p = (:Person {name: 'Ada'})-[:KNOWS]->(:Person)-[:BUILT]->(:Engine) RETURN p, length(p) AS hops",
    "MATCH p = (e:Engine) RETURN p",
    "MATCH (n) RETURN n ORDER BY id(n)",
    "MATCH (a)-[r]->(b) RETURN [a, r, b] AS triple, {from: a, to: b} AS ends ORDER BY id(r)",
    // Vectors of every coordinate type, a matrix held each way, a sparse
    // vector.
    "RETURN vector([1, -2, 3], 3, INTEGER8) AS i8, vector([300, -300], 2, INTEGER16) AS i16, \
     vector([70000, -70000], 2, INTEGER32) AS i32, vector([5000000000, -1], 2, INTEGER) AS i64, \
     vector([0.5, -1.5], 2, FLOAT32) AS f32, vector([0.1, 1.0e200], 2, FLOAT) AS f64",
    "MATCH (b:Person {name: 'Charles'}) RETURN b.embedding AS stored",
    "RETURN engram.matrix([[0.5, 1.0, -0.25], [1.5, 2.0, 0.0]], 3, FLOAT16) AS half, \
     engram.matrix([[0.5, 1.0], [1.5, 2.0]], 2, INTEGER8) AS coded, \
     engram.matrix([[0.5, -1.0, 2.0], [-1.5, 2.0, -3.0]], 3, BINARY) AS signs",
    "RETURN engram.sparse([3, 7, 4000000000], [1.25, 0.5, -2.0]) AS sparse, engram.sparse({`9`: 0.125}) AS one",
    // Many rows, so that chunks have boundaries.
    "UNWIND range(1, 700) AS i RETURN i, toString(i) AS s, [i, i * 2] AS l, {n: i} AS m",
    // No rows, and no columns worth of values.
    "MATCH (n:Nothing) RETURN n",
];
