/*
 * hello.c - open a database, write to it, read it back.
 *
 * The whole shape of the interface is here: every function returns a
 * status; text goes in as a pointer and a length; a statement's parameters
 * are built with a writer; a result is read one value at a time; and every
 * handle that was given is freed.
 *
 * Build it against include/engram.h and link it with the engram_c library.
 */

#include "engram.h"

#include <stdio.h>
#include <string.h>

/* A string literal, as the two arguments text takes: its bytes, its length. */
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
    int people = 0;

    /* The library this program loaded is the one it was compiled for. */
    if ((engram_abi_version() >> 16) != ENGRAM_ABI_MAJOR) {
        fprintf(stderr, "this program was built for another version of the library\n");
        return 1;
    }

    /* A database in memory. For one on disk: storage = durable, path = ... */
    if (failed(engram_options_new(&options, &error), error, "options")) return 1;
    if (failed(engram_options_set(options, S("storage"), S("memory"), &error), error, "storage")) return 1;
    if (failed(engram_database_open(options, &db, &error), error, "open")) return 1;
    engram_options_free(options);
    if (failed(engram_session_open(db, &session, &error), error, "session")) return 1;

    /* The parameters: {name: "Ada", born: 1815}. */
    if (failed(engram_writer_new(&params, &error), error, "writer")) return 1;
    engram_write_map(params, 2, NULL);
    engram_write_string(params, S("name"), NULL);
    engram_write_string(params, S("Ada"), NULL);
    engram_write_string(params, S("born"), NULL);
    engram_write_int64(params, 1815, NULL);
    if (failed(engram_writer_bytes(params, &bytes, &len, &error), error, "parameters")) return 1;

    if (failed(engram_session_run(session, S("CREATE (:Person {name: $name, born: $born})"), bytes, len, 0, &result,
                                  &error),
               error, "create")) {
        return 1;
    }
    engram_result_free(result);
    engram_writer_free(params);

    /* Read it back, a row at a time and a value at a time. */
    if (failed(engram_session_run(session, S("MATCH (p:Person) RETURN p.name, p.born"), NULL, 0, 0, &result, &error),
               error, "match")) {
        return 1;
    }
    while (engram_result_next_row(result, &has_row, NULL) == ENGRAM_OK && has_row) {
        const uint8_t *name = NULL;
        size_t name_len = 0;
        int64_t born = 0;
        if (failed(engram_read_string(result, &name, &name_len, &error), error, "name")) return 1;
        if (failed(engram_read_int64(result, &born, &error), error, "born")) return 1;
        /* Text handed out has a NUL after it, so it prints with %s. */
        printf("%s was born in %lld\n", (const char *)name, (long long)born);
        people++;
    }
    engram_result_free(result);

    engram_session_close(session);
    if (failed(engram_database_close(db, ENGRAM_DEFAULT_CLOSE_GRACE_MS, &error), error, "close")) return 1;
    return people == 1 ? 0 : 1;
}
