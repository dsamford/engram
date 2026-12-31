# The C API

`engram_c` is a shared library with one header, `engram.h`. It lets C, and any language that can call C, open an
Engram database in its own process. This page gets you to a working program and explains the few rules that hold
everywhere. [C API functions](./c-api-functions.md) lists every function.

## Build the library

```sh
cargo build --release -p engram-capi
```

| | |
|---|---|
| header | `crates/engram-capi/include/engram.h` |
| library on Linux | `target/release/libengram_c.so` |
| library on Windows | `target\release\engram_c.dll`, with the import library `engram_c.dll.lib` |

It is built and tested for 64-bit Windows (MSVC) and Linux (gcc). There is no `pkg-config` file or CMake package.

## A complete program

This program opens a database in memory, writes a node with parameters, and reads it back.

```c
#include "engram.h"

#include <stdio.h>

/* A string literal, as a pointer and a length. */
#define S(literal) ((const uint8_t *)(literal)), (sizeof(literal) - 1)

/* Print why a call failed, free the error, and say whether it failed. */
static int failed(int32_t status, engram_error error, const char *what)
{
    const uint8_t *message = NULL;
    size_t len = 0;
    if (status == ENGRAM_OK) {
        return 0;
    }
    if (error != 0 && engram_error_message(error, &message, &len) == ENGRAM_OK) {
        fprintf(stderr, "%s: %.*s (%d)\n", what, (int)len, (const char *)message, (int)status);
    } else {
        fprintf(stderr, "%s: status %d\n", what, (int)status);
    }
    if (error != 0) {
        engram_error_free(error);
    }
    return 1;
}

int main(void)
{
    engram_options options = 0;
    engram_database db = 0;
    engram_session session = 0;
    engram_writer params = 0;
    engram_result result = 0;
    engram_error error = 0;
    const uint8_t *bytes = NULL;
    size_t len = 0;
    int32_t has_row = 0;
    int32_t status;

    if ((engram_abi_version() >> 16) != ENGRAM_ABI_MAJOR) {
        fprintf(stderr, "built for another version of the library\n");
        return 1;
    }

    /* Open. For a database on disk: storage = durable, path = a directory. */
    status = engram_options_new(&options, &error);
    if (failed(status, error, "options")) return 1;
    status = engram_options_set(options, S("storage"), S("memory"), &error);
    if (failed(status, error, "storage")) return 1;
    status = engram_database_open(options, &db, &error);
    if (failed(status, error, "open")) return 1;
    engram_options_free(options);
    status = engram_session_open(db, &session, &error);
    if (failed(status, error, "session")) return 1;

    /* The parameters {name: "Ada", born: 1815}. */
    status = engram_writer_new(&params, &error);
    if (failed(status, error, "writer")) return 1;
    engram_write_map(params, 2, NULL);
    engram_write_string(params, S("name"), NULL);
    engram_write_string(params, S("Ada"), NULL);
    engram_write_string(params, S("born"), NULL);
    engram_write_int64(params, 1815, NULL);
    status = engram_writer_bytes(params, &bytes, &len, &error);
    if (failed(status, error, "parameters")) return 1;

    /* Write. */
    status = engram_session_run(session, S("CREATE (:Person {name: $name, born: $born})"),
                                bytes, len, 0, &result, &error);
    if (failed(status, error, "create")) return 1;
    engram_result_free(result);
    engram_writer_free(params);

    /* Read, a row at a time and a value at a time. */
    status = engram_session_run(session, S("MATCH (p:Person) RETURN p.name, p.born"),
                                NULL, 0, 0, &result, &error);
    if (failed(status, error, "match")) return 1;
    while (engram_result_next_row(result, &has_row, NULL) == ENGRAM_OK && has_row) {
        const uint8_t *name = NULL;
        size_t name_len = 0;
        int64_t born = 0;
        status = engram_read_string(result, &name, &name_len, &error);
        if (failed(status, error, "name")) return 1;
        status = engram_read_int64(result, &born, &error);
        if (failed(status, error, "born")) return 1;
        printf("%s was born in %lld\n", (const char *)name, (long long)born);
    }
    engram_result_free(result);

    /* Close. */
    engram_session_close(session);
    status = engram_database_close(db, ENGRAM_DEFAULT_CLOSE_GRACE_MS, &error);
    if (failed(status, error, "close")) return 1;
    return 0;
}
```

Compile and run it on Linux, from the repository's root:

```sh
gcc -o people people.c -Icrates/engram-capi/include -Ltarget/release -lengram_c
LD_LIBRARY_PATH=target/release ./people
```

```text
Ada was born in 1815
```

More programs are in `crates/engram-capi/examples/c/`, and the crate's tests compile and run them:

| program | shows |
|---|---|
| `hello.c` | the program above |
| `transactions.c` | commit, rollback, a failed statement, and retrying a conflict |
| `bulk_fetch.c` | reading many rows in chunks with a decoder of your own |
| `server.c` | serving the database over Bolt with TLS |

## The rules

### Every function returns a status

The status is an `int32_t`: `ENGRAM_OK`, which is 0, or an `ENGRAM_ERR_*` code. `engram_abi_version` is the one
exception. The codes are the same numbers as in Rust, and they never change. See
[Library error codes](../reference/library-errors.md).

Most functions take a last argument `engram_error *error_out`:

- Pass null, and the status is all you get.
- Pass a pointer, and on failure it receives an error to read and free. On success it is set to 0.

There is no "last error" for a thread. Use `engram_status_category` to learn what kind of failure a bare status
is. Do not work it out from the number, because two ranges of codes share a category.

### Everything you hold is a handle

A handle is a `uint64_t`, and 0 is never one. A handle that was freed, or is of the wrong kind, is refused with
`ENGRAM_ERR_INVALID_HANDLE`. It is looked up and never dereferenced, so a use after free is an error code and
not a crash.

| you get it from | you free it with | may be used by |
|---|---|---|
| `engram_options_new` | `engram_options_free` | one call at a time |
| `engram_database_open` | `engram_database_close` | any number of threads at once |
| `engram_session_open`, `_open_on`, `_authenticate`, `_authenticate_from` | `engram_session_close` | one call at a time |
| any call with a `result_out` | `engram_result_free` | one call at a time |
| `engram_reader_open` | `engram_reader_free` | one call at a time |
| `engram_writer_new` | `engram_writer_free` | one call at a time |
| `engram_database_serve` | `engram_server_free` | any number of threads at once |
| any call with an `error_out` | `engram_error_free` | any number of threads at once |

"One call at a time" means any thread may use the handle, but a second call that arrives while the first is
running is refused at once with `ENGRAM_ERR_BUSY`. It never waits. The one exception is `engram_session_stop`.

`engram_library_live_handles` counts what you have not freed.

### Text is a pointer and a length

Text is UTF-8 and may contain NUL characters. Going in, it needs no terminator. Coming out, it has a NUL after
its last byte, not counted in the length, so `%s` prints it. The library copies what you pass in, so you may
free it when the call returns.

### What you are given has an owner and a lifetime

A pointer the library hands you points into its own memory:

| pointer | valid until |
|---|---|
| an error's message or status | the error is freed |
| a status's name, the library's version | the library is unloaded |
| a result's column names | the result is freed |
| a chunk from `engram_result_fetch` | the next fetch on that result, or its free |
| what `engram_read_*` returns from a result | the next row of that result, or its free |
| what `engram_read_*` returns from a reader | the reader is freed |
| a session's bookmark | the next call on that session |
| a writer's bytes | the next write, reset or free of that writer |
| a server's address | the server handle is freed |

`engram_hash_password` is different: it writes into a buffer of yours.

### What it does to your process

- No function throws or unwinds into your code, installs a signal handler or reads the environment.
- A panic inside the library is caught and returned as `ENGRAM_ERR_PANICKED`. The object it happened on can
  then only be freed.
- Two things end the process: the option `on_fatal = abort`, and running out of memory inside the engine. An
  allocation of a size that you supply, such as a chunk, is refused with `ENGRAM_ERR_INVALID_ARGUMENT` instead.
- **Give your thread at least 512 KiB of stack.** Statements run on the database's own threads. Yours carries the bytes in and
  out, and what it makes of them on the way takes stack: most of all a parameter nested as deep as one may be, 62 lists or maps
  in one another. Measured: at most 384 KiB, on x86-64 Linux, in an unoptimised build. A stack that runs out ends the process,
  and the library cannot catch it. musl gives a thread 128 KiB where nobody says otherwise.

## Common tasks

### Read a result

```mermaid
flowchart TD
    A[engram_session_run] --> B{Decode it yourself?}
    B -- no --> C[engram_result_next_row]
    C --> D[engram_read_* for each column]
    D --> C
    B -- yes --> E[engram_result_fetch]
    E --> E
    C -- no more rows --> F[engram_result_free]
    E -- "rows = 0" --> F
```

Use one way or the other for a result. Mixing them is refused with `ENGRAM_ERR_WRONG_MODE`.

- **Row by row.** Call `engram_read_kind` when you do not know a column's type. A list, map, node, relationship
  or path is entered, and then its parts are read in turn. A read that fails moves nothing, so you can try
  another.
- **In chunks.** `engram_result_fetch` returns many rows as one encoded list. It suits bulk reads, and bindings
  that decode in their own language.

### Use a transaction

A transaction is a state of its session:

```c
int32_t status = engram_session_begin(session, 0, NULL, 0, &error);
/* ... engram_session_run(session, ...) as usual ... */
status = engram_session_commit(session, NULL, NULL, &error);
```

If a statement in it fails, the transaction is already rolled back. The session then refuses every statement
with `ENGRAM_ERR_TRANSACTION_STATE` until you call `engram_session_rollback`. If the commit fails and
`engram_error_retryable` says 1, run the whole transaction again. `transactions.c` shows both.

### Limit or stop a statement

```c
engram_session_set_timeout(session, 10000, &error);   /* ten seconds for each call from here on. 0 takes it away */

/* On another thread. `done` is a flag of yours, set when the call is back. */
int32_t stopped = 0;
while (!done && !stopped) engram_session_stop(session, &stopped, &error);
```

A stopped statement answers `ENGRAM_ERR_STATEMENT_STOPPED` (2014), and one past its time `ENGRAM_ERR_STATEMENT_TIMED_OUT`
(2012). The session goes on. The [Rust page](./rust-api.md#limit-or-stop-a-statement) has the rules.

### Turn text into vectors

Name what `ai.text.embed` asks before you open the database:

| what | how |
|---|---|
| a function of yours | `engram_options_set_embedder`. [`embedder.c`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/examples/c/embedder.c) is a whole program |
| an embedding service | the option `embed_provider`, or `engram_options_add_embed_provider` to give the key from memory |
| the [built-in embedder](../using/operations-built-in-embedder.md) | the option `embed_builtin` |

Your function writes one vector of `dimension` floats for each text and returns `ENGRAM_OK`, or `ENGRAM_EMBED_UNAVAILABLE` or
`ENGRAM_EMBED_REFUSED` with a reason. The memory it is given is the library's, until it returns. Free what `user` points at only
after a close that answered `ENGRAM_OK` or `ENGRAM_ERR_POISONED`.

### Close

`engram_database_close` waits up to `grace_ms` for running statements. Check what it returns:

| status | the handle | do |
|---|---|---|
| `ENGRAM_OK` | is gone | nothing |
| `ENGRAM_ERR_POISONED` | is gone | the disk had failed. Open the directory again |
| `ENGRAM_ERR_CLOSE_INCOMPLETE` | stays, and the directory stays locked | call it again |
| `ENGRAM_ERR_BUSY` | stays | another thread is closing it |

Sessions left open still need `engram_session_close`. Results you hold stay readable.
`engram_database_health` never waits, and answers `ENGRAM_HEALTH_CLOSING` while a close runs.

### Receive log lines

`engram_log_set_callback` sends log lines to a function of yours. It is called from one thread of the library's
own, with no engine lock held, through a bounded queue. A slow callback loses lines and never slows a statement.
Lost lines are counted in `ENGRAM_COUNTER_LOG_LINES_DROPPED`.

The callback must return normally. A C++ exception or a `longjmp` out of it is undefined behaviour. It may not
call `engram_log_set_callback`. There is one callback for the whole process. When a call that replaces or
removes it returns, the old one will not run again. If a new one cannot be installed, the old one stays.

## What is not there

| missing | note |
|---|---|
| language bindings | a Python `ctypes` test drives the library, so a binding can be written |
| callbacks other than the log and an embedder | an authenticator or key custodian cannot be supplied from C |
| anything the Rust library lacks | see [What is not there yet](./overview.md#what-is-not-there-yet) |

## `unsafe` in the source

A C interface needs Rust's `unsafe`. Here it is confined to `crates/engram-capi/src/ffi/`, where every exported
function is one guarded call that catches a panic. The engine's other crates forbid it, except for six platform
files that call the operating system:

| file for | platform | calls |
|---|---|---|
| the keystore | Windows | file access lists, owner-only files, the volume a path is on |
| the server's console | Windows | the handler for a console close, logoff or shutdown |
| the server's service | Windows | the service control manager |
| the server's memory reader | Windows | the memory held and allowed, and whether the process is in a job |
| the server's memory reader | macOS | the memory held and allowed |
| the server's CPU reader | Windows | the affinity mask and the job's CPU cap |

`cargo xtask unsafe-fence` fails on `unsafe`, an `extern` ABI or `no_mangle` anywhere else outside the crate's
own tests, and on `repr(C)` anywhere, because the interface has no public structs.

## In the source

| What | Where |
|---|---|
| the header | [`crates/engram-capi/include/engram.h`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/include/engram.h) |
| handles, guards and lifetimes | [`crates/engram-capi/src/safe/handles.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/safe/handles.rs), [`guard.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/safe/guard.rs) |
| examples | [`hello.c`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/examples/c/hello.c), [`transactions.c`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/examples/c/transactions.c) |
| tests | [`a_freed_handle_is_refused_not_dereferenced.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/tests/a_freed_handle_is_refused_not_dereferenced.rs), [`a_transaction_publishes_everything_or_nothing.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/tests/a_transaction_publishes_everything_or_nothing.rs) |
