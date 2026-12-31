/*
 * conformance.c - every function engram.h declares, called from C.
 *
 * What this guards. The header is generated from Rust and checked by Rust.
 * None of that is a C compiler reading it. A prototype can be valid Rust,
 * render to something a C compiler rejects - a reserved word for a
 * parameter, a type the header never defined - or to something it accepts
 * and a linker cannot resolve. So this is a C program: compiled against the
 * real header with warnings as errors, linked against the built library,
 * and run. It calls every exported function at least once and checks what
 * each answers. The test that drives it also checks, from the header, that
 * no function was left out of this file.
 *
 * It takes two arguments: a directory of its own to write in, and the
 * security configuration file the database it serves is opened with. The
 * test gives it the test authority's [tls] and authentication off, so the
 * listener serves TLS, as production's does.
 */

#include "engram.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks = 0;
static int failures = 0;
static engram_error err = 0;

/* The bytes and the length of a string literal, as two arguments. */
#define S(literal) ((const uint8_t *)(literal)), (sizeof(literal) - 1)
/* The bytes and the length of a C string, as two arguments. */
#define Z(string) ((const uint8_t *)(string)), strlen(string)

#define CHECK(condition) check((condition) ? 1 : 0, #condition, __LINE__)
#define OK(call) ok((call), #call, __LINE__)
#define FAILS(call, code) fails((call), (code), #call, __LINE__)

static void check(int held, const char *what, int line)
{
    checks++;
    if (!held) {
        failures++;
        fprintf(stderr, "conformance.c:%d: CHECK failed: %s\n", line, what);
    }
}

/* Whether the len bytes at text are the C string want, with a NUL after. */
static int text_is(const uint8_t *text, size_t len, const char *want)
{
    return text != NULL && len == strlen(want) && memcmp(text, want, len) == 0 && text[len] == 0;
}

/* Print and free whatever error the last call left, if it left one. */
static void drop_error(void)
{
    if (err != 0) {
        const uint8_t *message = NULL;
        size_t len = 0;
        if (engram_error_message(err, &message, &len) == ENGRAM_OK) {
            fprintf(stderr, "    %.*s\n", (int)len, (const char *)message);
        }
        engram_error_free(err);
        err = 0;
    }
}

static void ok(int32_t status, const char *what, int line)
{
    checks++;
    if (status != ENGRAM_OK) {
        const uint8_t *name = NULL;
        size_t len = 0;
        failures++;
        engram_status_name(status, &name, &len);
        fprintf(stderr, "conformance.c:%d: %s returned %d (%s)\n", line, what, (int)status,
                name != NULL ? (const char *)name : "?");
    }
    drop_error();
}

static void fails(int32_t status, int32_t code, const char *what, int line)
{
    checks++;
    if (status != code) {
        failures++;
        fprintf(stderr, "conformance.c:%d: %s returned %d, and %d was expected\n", line, what, (int)status,
                (int)code);
    }
    if (err != 0) {
        engram_error_free(err);
        err = 0;
    }
}

/* ---- The log callback ---------------------------------------------------- */

static int log_calls = 0;
static int log_bad = 0;
static int log_token = 7;

/* Counts every call, and every call that was given something other than the
 * header promises: the `user` that was installed, a level that is one of
 * the four, and `len` bytes with a NUL after them and none inside them that
 * would end the text early. Both counts are checked once the callback has
 * been removed - a callback that only counted its good calls would let a
 * wrong `user` pass as no call at all. */
static void on_log(void *user, int32_t level, const uint8_t *line, size_t len)
{
    log_calls++;
    if (user != &log_token || level < ENGRAM_LOG_ERROR || level > ENGRAM_LOG_DEBUG || line == NULL ||
        line[len] != 0) {
        log_bad++;
    }
}

/* ---- The embedding callback ---------------------------------------------- */

static int embed_bad = 0;
static int embed_token = 11;

/* Answers the length of each text and a one; "no" it refuses. Counts every
 * call that was given something other than the header promises. */
static int32_t on_embed(void *user, const uint8_t *const *texts, const size_t *text_lens, size_t count,
                        float *vectors, size_t vectors_len, uint8_t *message, size_t message_len)
{
    size_t i;
    if (user != &embed_token || count == 0 || vectors_len != count * 2 || message_len != ENGRAM_EMBED_MESSAGE_BYTES) {
        embed_bad++;
        return ENGRAM_EMBED_REFUSED;
    }
    for (i = 0; i < count; i++) {
        if (text_lens[i] == 2 && memcmp(texts[i], "no", 2) == 0) {
            memcpy(message, "it says no", 11);
            return ENGRAM_EMBED_REFUSED;
        }
        vectors[i * 2] = (float)text_lens[i];
        vectors[i * 2 + 1] = 1.0f;
    }
    return ENGRAM_OK;
}

static void embedding(void)
{
    engram_options options = 0;
    engram_database db = 0;
    engram_session session = 0;
    engram_result r = 0;
    engram_error kept = 0;
    const uint8_t *text = NULL;
    size_t len = 0;
    int32_t has_row = 0;
    int32_t same = 0;

    OK(engram_options_new(&options, &err));
    OK(engram_options_set(options, S("workers"), S("2"), &err));
    FAILS(engram_options_set_embedder(options, S(""), S("lengths@1"), 2, on_embed, &embed_token, &err),
          ENGRAM_ERR_BAD_OPTION_VALUE);
    FAILS(engram_options_set_embedder(options, S("mine"), S("lengths@1"), 0, on_embed, &embed_token, &err),
          ENGRAM_ERR_INVALID_ARGUMENT);
    FAILS(engram_options_set_embedder(options, S("mine"), S("lengths@1"), 4097, on_embed, &embed_token, &err),
          ENGRAM_ERR_INVALID_ARGUMENT);
    OK(engram_options_set_embedder(options, S("gone"), S("lengths@1"), 2, on_embed, &embed_token, &err));
    OK(engram_options_set_embedder(options, S("gone"), NULL, 0, 0, NULL, NULL, &err));
    OK(engram_options_set_embedder(options, S("mine"), S("lengths@1"), 2, on_embed, &embed_token, &err));
    /* Services outside the process: named, and asked nothing here. */
    OK(engram_options_add_embed_provider(options, S("name=near,url=http://127.0.0.1:9/v1,space=s@1,model=m"),
                                         ENGRAM_EMBED_KEY_NONE, NULL, 0, &err));
    OK(engram_options_add_embed_provider(options, S("name=near,url=http://127.0.0.1:9/v1,space=s@1,model=m"),
                                         ENGRAM_EMBED_KEY_BEARER, S("a-key"), &err));
    OK(engram_options_set(options, S("embed_provider"), S("name=also,url=http://127.0.0.1:9/v1,space=s@1,model=m"),
                          &err));
    FAILS(engram_options_add_embed_provider(options, S("name=far,url=http://10.0.0.5/v1,space=s@1,model=m"),
                                            ENGRAM_EMBED_KEY_BEARER, S("a-key"), &err),
          ENGRAM_ERR_BAD_OPTION_VALUE);
    FAILS(engram_options_add_embed_provider(options, S("name=near,url=http://127.0.0.1:9/v1,space=s@1,model=m"), 9,
                                            S("a-key"), &err),
          ENGRAM_ERR_INVALID_ARGUMENT);
    OK(engram_database_open(options, &db, &err));
    OK(engram_options_free(options));
    OK(engram_session_open(db, &session, &err));

    OK(engram_session_run(session, S("RETURN ai.text.embed('four', 'mine') = vector([4.0, 1.0], 2, FLOAT32)"), NULL, 0,
                          0, &r, &err));
    OK(engram_result_next_row(r, &has_row, &err));
    OK(engram_read_bool(r, &same, &err));
    CHECK(has_row == 1 && same == 1);
    OK(engram_result_free(r));

    CHECK(engram_session_run(session, S("RETURN ai.text.embed('no', 'mine')"), NULL, 0, 0, &r, &kept) ==
          ENGRAM_ERR_ARGUMENT);
    OK(engram_error_message(kept, &text, &len));
    CHECK(strstr((const char *)text, "it says no") != NULL);
    OK(engram_error_free(kept));
    FAILS(engram_session_run(session, S("RETURN ai.text.embed('a', 'gone')"), NULL, 0, 0, &r, &err),
          ENGRAM_ERR_ARGUMENT);

    OK(engram_session_close(session));
    OK(engram_database_close(db, 5000, &err));
    CHECK(embed_bad == 0);
}

/* ---- The library, and errors --------------------------------------------- */

static void library(void)
{
    const uint8_t *text = NULL;
    size_t len = 0;
    uint64_t count = 99;
    uint64_t issued = 0;
    engram_options options = 0;
    engram_error kept = 0;
    int32_t code = 0;
    int32_t category = 0;
    int32_t of_status = 0;
    int32_t has_retry = 9;
    int32_t retryable = 9;
    uint64_t retry_ms = 9;

    CHECK(engram_abi_version() == ((ENGRAM_ABI_MAJOR << 16) | ENGRAM_ABI_MINOR));
    OK(engram_library_version(&text, &len));
    CHECK(len > 0 && text[len] == 0 && strlen((const char *)text) == len);
    OK(engram_status_name(ENGRAM_OK, &text, &len));
    CHECK(text_is(text, len, "ok"));
    OK(engram_status_name(ENGRAM_ERR_BUSY, &text, &len));
    CHECK(text_is(text, len, "busy"));
    FAILS(engram_status_name(12345, &text, &len), ENGRAM_ERR_INVALID_ARGUMENT);
    /* A status's category is asked for, not worked out: two ranges of codes
     * are one category, and a category's number is not a thousands digit. */
    OK(engram_status_category(ENGRAM_ERR_BUSY, &of_status));
    CHECK(of_status == ENGRAM_CATEGORY_MISUSE);
    OK(engram_status_category(ENGRAM_ERR_CONFLICT, &of_status));
    CHECK(of_status == ENGRAM_CATEGORY_TRANSIENT);
    OK(engram_status_category(ENGRAM_ERR_RATE_LIMITED, &of_status));
    CHECK(of_status == ENGRAM_CATEGORY_TRANSIENT);
    OK(engram_status_category(ENGRAM_ERR_UNAUTHORIZED, &of_status));
    CHECK(of_status == ENGRAM_CATEGORY_SECURITY && of_status != ENGRAM_ERR_UNAUTHORIZED / 1000);
    FAILS(engram_status_category(ENGRAM_OK, &of_status), ENGRAM_ERR_INVALID_ARGUMENT);
    FAILS(engram_status_category(12345, &of_status), ENGRAM_ERR_INVALID_ARGUMENT);
    FAILS(engram_status_category(ENGRAM_ERR_BUSY, NULL), ENGRAM_ERR_NULL_POINTER);
    OK(engram_library_live_handles(&count));
    CHECK(count == 0);
    OK(engram_library_counter(ENGRAM_COUNTER_HANDLES_ISSUED, &issued));
    FAILS(engram_library_counter(999, &issued), ENGRAM_ERR_INVALID_ARGUMENT);
    FAILS(engram_library_live_handles(NULL), ENGRAM_ERR_NULL_POINTER);

    OK(engram_log_set_callback(on_log, &log_token, ENGRAM_LOG_DEBUG, &err));

    /* An error, read whole. It is kept in a variable of its own: the
     * helpers above free whatever is left in `err`. */
    OK(engram_options_new(&options, &err));
    CHECK(engram_options_set(options, S("grup_commit"), S("false"), &kept) == ENGRAM_ERR_UNKNOWN_OPTION);
    CHECK(kept != 0);
    OK(engram_error_code(kept, &code));
    CHECK(code == ENGRAM_ERR_UNKNOWN_OPTION);
    OK(engram_error_category(kept, &category));
    CHECK(category == ENGRAM_CATEGORY_MISUSE);
    OK(engram_status_category(code, &of_status));
    CHECK(of_status == category);
    OK(engram_error_message(kept, &text, &len));
    CHECK(len > 0 && text[len] == 0 && strstr((const char *)text, "group_commit") != NULL);
    OK(engram_error_status(kept, &text, &len));
    CHECK(len == 0 && text != NULL && text[0] == 0);
    OK(engram_error_retry_after_ms(kept, &has_retry, &retry_ms));
    CHECK(has_retry == 0 && retry_ms == 0);
    OK(engram_error_retryable(kept, &retryable));
    CHECK(retryable == 0);
    OK(engram_error_free(kept));
    FAILS(engram_error_free(kept), ENGRAM_ERR_INVALID_HANDLE);
    /* A call that succeeds sets the caller's error to 0. */
    kept = 12345;
    OK(engram_options_set(options, S("workers"), S("2"), &kept));
    CHECK(kept == 0);
    OK(engram_options_free(options));
}

/* ---- Values: written, passed, returned, read ------------------------------ */

static void values(engram_session session)
{
    engram_writer w = 0;
    engram_result r = 0;
    engram_reader reader = 0;
    const uint8_t *params = NULL;
    size_t params_len = 0;
    const uint8_t *text = NULL;
    size_t len = 0;
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    const uint8_t *coordinates = NULL;
    size_t coordinate_count = 0;
    const float vector[3] = {0.25f, -1.5f, 3.0f};
    int32_t kind = 0;
    int32_t has_row = 0;
    int32_t flag = 9;
    int64_t i = 0;
    int64_t seconds = 0;
    int64_t months = 0;
    int64_t days = 0;
    int64_t duration_seconds = 0;
    double f = 0.0;
    uint64_t count = 0;
    uint64_t id = 0;
    uint64_t start = 0;
    uint64_t end = 0;
    uint32_t nanos = 9;
    uint32_t realm = 0;
    uint32_t ns = 0;
    int32_t offset = 9;
    int32_t duration_nanos = 9;
    size_t columns = 0;
    uint64_t rows = 0;
    size_t chunk_rows = 0;
    size_t total = 0;

    /* One map, `p`, holding a list of one of everything. */
    OK(engram_writer_new(&w, &err));
    OK(engram_write_map(w, 1, &err));
    OK(engram_write_string(w, S("p"), &err));
    OK(engram_write_list(w, 14, &err));
    OK(engram_write_null(w, &err));
    OK(engram_write_bool(w, 1, &err));
    OK(engram_write_int64(w, -9000000000LL, &err));
    OK(engram_write_float64(w, 2.5, &err));
    OK(engram_write_string(w, S("Ada"), &err));
    OK(engram_write_list(w, 2, &err));
    OK(engram_write_int64(w, 1, &err));
    OK(engram_write_int64(w, 2, &err));
    OK(engram_write_map(w, 1, &err));
    OK(engram_write_string(w, S("k"), &err));
    OK(engram_write_int64(w, 7, &err));
    OK(engram_write_date(w, 18295, &err));
    OK(engram_write_time(w, 36672000000000LL, 3600, &err));
    OK(engram_write_local_time(w, 5, &err));
    OK(engram_write_datetime(w, 1577829600LL, 6, 7200, NULL, 0, &err));
    OK(engram_write_local_datetime(w, 1577872800LL, 250000000u, &err));
    OK(engram_write_duration(w, 14, 3, 14400, 7, &err));
    OK(engram_write_vector_f32(w, vector, 3, &err));
    OK(engram_writer_bytes(w, &params, &params_len, &err));
    CHECK(params != NULL && params_len > 0);

    OK(engram_session_run(session, S("RETURN $p AS p"), params, params_len, 0, &r, &err));
    OK(engram_result_column_count(r, &columns, &err));
    CHECK(columns == 1);
    OK(engram_result_column_name(r, 0, &text, &len, &err));
    CHECK(text_is(text, len, "p"));
    OK(engram_result_row_count(r, &rows, &err));
    CHECK(rows == 1);
    OK(engram_result_set_encoding(r, ENGRAM_ENC_FULL, &err));
    OK(engram_result_next_row(r, &has_row, &err));
    CHECK(has_row == 1);

    OK(engram_read_kind(r, &kind, &err));
    CHECK(kind == ENGRAM_KIND_LIST);
    OK(engram_read_list(r, &count, &err));
    CHECK(count == 14);
    OK(engram_read_null(r, &err));
    OK(engram_read_bool(r, &flag, &err));
    CHECK(flag == 1);
    FAILS(engram_read_string(r, &text, &len, &err), ENGRAM_ERR_WRONG_KIND);
    OK(engram_read_int64(r, &i, &err));
    CHECK(i == -9000000000LL);
    OK(engram_read_float64(r, &f, &err));
    CHECK(f == 2.5);
    OK(engram_read_string(r, &text, &len, &err));
    CHECK(text_is(text, len, "Ada"));
    OK(engram_read_skip(r, &err));
    OK(engram_read_map(r, &count, &err));
    CHECK(count == 1);
    OK(engram_read_string(r, &text, &len, &err));
    CHECK(text_is(text, len, "k"));
    OK(engram_read_int64(r, &i, &err));
    CHECK(i == 7);
    OK(engram_read_date(r, &i, &err));
    CHECK(i == 18295);
    OK(engram_read_time(r, &i, &offset, &err));
    CHECK(i == 36672000000000LL && offset == 3600);
    OK(engram_read_local_time(r, &i, &err));
    CHECK(i == 5);
    OK(engram_read_datetime(r, &seconds, &nanos, &offset, &text, &len, &err));
    CHECK(seconds == 1577829600LL && nanos == 6 && offset == 7200 && len == 0);
    OK(engram_read_local_datetime(r, &seconds, &nanos, &err));
    CHECK(seconds == 1577872800LL && nanos == 250000000u);
    OK(engram_read_duration(r, &months, &days, &duration_seconds, &duration_nanos, &err));
    CHECK(months == 14 && days == 3 && duration_seconds == 14400 && duration_nanos == 7);
    OK(engram_read_kind(r, &kind, &err));
    CHECK(kind == ENGRAM_KIND_VECTOR);
    OK(engram_read_vector_f32(r, &coordinates, &coordinate_count, &err));
    CHECK(coordinate_count == 3 && memcmp(coordinates, vector, sizeof vector) == 0);
    OK(engram_read_kind(r, &kind, &err));
    CHECK(kind == ENGRAM_KIND_END);
    FAILS(engram_read_int64(r, &i, &err), ENGRAM_ERR_END_OF_DATA);
    FAILS(engram_result_fetch(r, 0, 0, &raw, &raw_len, &chunk_rows, &err), ENGRAM_ERR_WRONG_MODE);
    OK(engram_result_free(r));

    /* The writer is emptied and used again. */
    OK(engram_writer_reset(w, &err));
    OK(engram_writer_bytes(w, &params, &params_len, &err));
    CHECK(params_len == 0);
    OK(engram_write_list(w, 2, &err));
    OK(engram_write_int64(w, 1, &err));
    FAILS(engram_writer_bytes(w, &params, &params_len, &err), ENGRAM_ERR_INVALID_ARGUMENT);
    OK(engram_writer_free(w));

    /* A node, a relationship and a path. */
    OK(engram_session_run(session,
                          S("CREATE (a:Person:Admin {name: 'Ada'})-[k:KNOWS {since: 1833}]->(b:Person {name: 'Charles'}) "
                            "RETURN a, k"),
                          NULL, 0, 0, &r, &err));
    OK(engram_result_next_row(r, &has_row, &err));
    OK(engram_read_kind(r, &kind, &err));
    CHECK(kind == ENGRAM_KIND_NODE);
    FAILS(engram_read_peer(r, &realm, &ns, &err), ENGRAM_ERR_WRONG_KIND);
    OK(engram_read_node(r, &id, &err));
    OK(engram_read_list(r, &count, &err));
    CHECK(count == 2);
    OK(engram_read_string(r, &text, &len, &err));
    OK(engram_read_string(r, &text, &len, &err));
    OK(engram_read_map(r, &count, &err));
    CHECK(count == 1);
    OK(engram_read_string(r, &text, &len, &err));
    CHECK(text_is(text, len, "name"));
    OK(engram_read_string(r, &text, &len, &err));
    CHECK(text_is(text, len, "Ada"));
    OK(engram_read_kind(r, &kind, &err));
    CHECK(kind == ENGRAM_KIND_RELATIONSHIP);
    OK(engram_read_relationship(r, &id, &start, &end, &text, &len, &err));
    CHECK(start != end && text_is(text, len, "KNOWS"));
    OK(engram_read_map(r, &count, &err));
    OK(engram_read_string(r, &text, &len, &err));
    OK(engram_read_int64(r, &i, &err));
    CHECK(i == 1833);
    OK(engram_read_kind(r, &kind, &err));
    CHECK(kind == ENGRAM_KIND_END);
    OK(engram_result_free(r));

    OK(engram_session_run(session, S("MATCH p = (:Person)-[:KNOWS]->(:Person) RETURN p"), NULL, 0, 0, &r, &err));
    OK(engram_result_next_row(r, &has_row, &err));
    OK(engram_read_kind(r, &kind, &err));
    CHECK(kind == ENGRAM_KIND_PATH);
    OK(engram_read_path(r, &count, &err));
    CHECK(count == 3);
    /* The path's first node, taken as its own bytes and read by a reader. */
    OK(engram_read_raw(r, &raw, &raw_len, &err));
    OK(engram_reader_open(raw, raw_len, &reader, &err));
    OK(engram_read_node(reader, &id, &err));
    OK(engram_read_skip(reader, &err));
    OK(engram_read_skip(reader, &err));
    OK(engram_read_kind(reader, &kind, &err));
    CHECK(kind == ENGRAM_KIND_END);
    OK(engram_reader_free(reader));
    OK(engram_read_skip(r, &err));
    OK(engram_read_skip(r, &err));
    OK(engram_result_free(r));

    /* By chunk, in the encoding a Bolt decoder reads. */
    OK(engram_session_run(session, S("UNWIND range(1, 1000) AS i RETURN i, toString(i) AS s"), NULL, 0, 0, &r, &err));
    OK(engram_result_set_encoding(r, ENGRAM_ENC_COMPAT, &err));
    for (;;) {
        OK(engram_result_fetch(r, 256, 0, &raw, &raw_len, &chunk_rows, &err));
        if (chunk_rows == 0) {
            CHECK(raw_len == 1 && raw[0] == 0x90);
            break;
        }
        CHECK(chunk_rows <= 256 && raw_len > chunk_rows);
        total += chunk_rows;
    }
    CHECK(total == 1000);
    FAILS(engram_result_next_row(r, &has_row, &err), ENGRAM_ERR_WRONG_MODE);
    OK(engram_result_free(r));
    FAILS(engram_result_free(r), ENGRAM_ERR_INVALID_HANDLE);
}

/* ---- Typed graph operations ---------------------------------------------- */

static void graph(engram_session session)
{
    engram_writer w = 0;
    engram_result r = 0;
    const uint8_t *labels = NULL;
    size_t labels_len = 0;
    uint8_t properties[64];
    size_t properties_len = 0;
    const uint8_t *bytes = NULL;
    size_t len = 0;
    const float query[2] = {0.0f, 1.0f};
    uint64_t ada = 0;
    uint64_t charles = 0;
    uint64_t knows = 0;
    uint64_t count = 0;
    uint64_t rows = 0;
    int32_t found = 9;

    OK(engram_writer_new(&w, &err));

    /* Properties: {name: "Ada"}, kept in a buffer of our own. */
    OK(engram_write_map(w, 1, &err));
    OK(engram_write_string(w, S("name"), &err));
    OK(engram_write_string(w, S("Ada"), &err));
    OK(engram_writer_bytes(w, &bytes, &len, &err));
    CHECK(len <= sizeof properties);
    memcpy(properties, bytes, len);
    properties_len = len;

    /* Labels: ["Scientist"]. */
    OK(engram_writer_reset(w, &err));
    OK(engram_write_list(w, 1, &err));
    OK(engram_write_string(w, S("Scientist"), &err));
    OK(engram_writer_bytes(w, &labels, &labels_len, &err));

    OK(engram_graph_node_create(session, labels, labels_len, properties, properties_len, &ada, &err));
    OK(engram_graph_node_create(session, labels, labels_len, NULL, 0, &charles, &err));
    CHECK(ada != charles);
    OK(engram_graph_count_nodes(session, S("Scientist"), &count, &err));
    CHECK(count == 2);
    OK(engram_graph_node_get(session, ada, &r, &err));
    OK(engram_result_row_count(r, &rows, &err));
    CHECK(rows == 1);
    OK(engram_result_free(r));
    OK(engram_graph_node_set_properties(session, charles, properties, properties_len, &found, &err));
    CHECK(found == 1);
    OK(engram_graph_node_set_properties(session, 99999, properties, properties_len, &found, &err));
    CHECK(found == 0);

    OK(engram_graph_relationship_create(session, ada, S("WROTE_TO"), charles, NULL, 0, &knows, &err));
    OK(engram_graph_count_relationships(session, S("WROTE_TO"), &count, &err));
    CHECK(count == 1);
    OK(engram_graph_relationship_get(session, knows, &r, &err));
    OK(engram_result_row_count(r, &rows, &err));
    CHECK(rows == 1);
    OK(engram_result_free(r));
    OK(engram_graph_neighbors(session, ada, ENGRAM_DIRECTION_OUTGOING, NULL, 0, &r, &err));
    OK(engram_result_row_count(r, &rows, &err));
    CHECK(rows == 1);
    OK(engram_result_free(r));
    OK(engram_graph_neighbors(session, ada, ENGRAM_DIRECTION_INCOMING, S("WROTE_TO"), &r, &err));
    OK(engram_result_row_count(r, &rows, &err));
    CHECK(rows == 0);
    OK(engram_result_free(r));
    FAILS(engram_graph_neighbors(session, ada, 9, NULL, 0, &r, &err), ENGRAM_ERR_INVALID_ARGUMENT);

    /* Seek: Scientist.name = "Ada" - both nodes carry it now. */
    OK(engram_writer_reset(w, &err));
    OK(engram_write_string(w, S("Ada"), &err));
    OK(engram_writer_bytes(w, &bytes, &len, &err));
    OK(engram_graph_find_nodes(session, S("Scientist"), S("name"), bytes, len, &r, &err));
    OK(engram_result_row_count(r, &rows, &err));
    CHECK(rows == 2);
    OK(engram_result_free(r));

    /* Labels added and removed. */
    OK(engram_writer_reset(w, &err));
    OK(engram_write_list(w, 1, &err));
    OK(engram_write_string(w, S("Countess"), &err));
    OK(engram_writer_bytes(w, &labels, &labels_len, &err));
    OK(engram_graph_node_add_labels(session, ada, labels, labels_len, &found, &err));
    CHECK(found == 1);
    OK(engram_graph_count_nodes(session, S("Countess"), &count, &err));
    CHECK(count == 1);
    OK(engram_graph_node_remove_labels(session, ada, labels, labels_len, &found, &err));
    OK(engram_graph_count_nodes(session, S("Countess"), &count, &err));
    CHECK(count == 0);

    /* A procedure, by name. */
    OK(engram_graph_call(session, S("db.labels"), NULL, 0, &r, &err));
    OK(engram_result_row_count(r, &rows, &err));
    CHECK(rows >= 2);
    OK(engram_result_free(r));
    FAILS(engram_graph_call(session, S("db.labels() RETURN 1 //"), NULL, 0, &r, &err), ENGRAM_ERR_INVALID_ARGUMENT);

    /* Search. */
    OK(engram_session_run(session, S("CREATE VECTOR INDEX emb FOR (d:Doc) ON d.e"), NULL, 0, 0, &r, &err));
    OK(engram_result_free(r));
    OK(engram_session_run(session, S("CREATE FULLTEXT INDEX words FOR (d:Doc) ON EACH [d.t]"), NULL, 0, 0, &r, &err));
    OK(engram_result_free(r));
    OK(engram_session_run(session,
                          S("CREATE (:Doc {t: 'east', e: [1.0, 0.0]}), (:Doc {t: 'north', e: [0.0, 1.0]})"),
                          NULL, 0, 0, &r, &err));
    OK(engram_result_free(r));
    OK(engram_graph_vector_search(session, S("emb"), query, 2, 1, &r, &err));
    OK(engram_result_row_count(r, &rows, &err));
    CHECK(rows == 1);
    OK(engram_result_free(r));
    OK(engram_graph_fulltext_search(session, S("words"), S("north"), &r, &err));
    OK(engram_result_row_count(r, &rows, &err));
    CHECK(rows == 1);
    OK(engram_result_free(r));

    /* Deleting. */
    FAILS(engram_graph_node_delete(session, ada, 0, &found, &err), ENGRAM_ERR_CONSTRAINT_VIOLATION);
    OK(engram_graph_relationship_delete(session, knows, &found, &err));
    CHECK(found == 1);
    OK(engram_graph_node_delete(session, ada, 0, &found, &err));
    CHECK(found == 1);
    OK(engram_graph_node_delete(session, charles, 1, &found, &err));
    OK(engram_graph_count_nodes(session, S("Scientist"), &count, &err));
    CHECK(count == 0);

    OK(engram_writer_free(w));
}

/* ---- Transactions --------------------------------------------------------- */

static void transactions(engram_database db, engram_session session)
{
    engram_session other = 0;
    engram_result r = 0;
    const uint8_t *bookmark = NULL;
    size_t bookmark_len = 0;
    int32_t open = 9;
    uint64_t count = 0;
    engram_writer w = 0;
    const uint8_t *list = NULL;
    size_t list_len = 0;

    OK(engram_session_open(db, &other, &err));
    OK(engram_session_in_transaction(session, &open, &err));
    CHECK(open == 0);
    OK(engram_session_begin(session, 0, NULL, 0, &err));
    OK(engram_session_in_transaction(session, &open, &err));
    CHECK(open == 1);
    OK(engram_session_run(session, S("CREATE (:Draft)"), NULL, 0, 0, &r, &err));
    OK(engram_result_change(r, ENGRAM_CHANGE_NODES_CREATED, &count, &err));
    CHECK(count == 1);
    OK(engram_result_change(r, ENGRAM_CHANGE_NODES_DELETED, &count, &err));
    CHECK(count == 0);
    FAILS(engram_result_change(r, 99, &count, &err), ENGRAM_ERR_INVALID_ARGUMENT);
    OK(engram_result_free(r));
    OK(engram_graph_count_nodes(other, S("Draft"), &count, &err));
    CHECK(count == 0);
    OK(engram_session_commit(session, &bookmark, &bookmark_len, &err));
    CHECK(bookmark_len > 0 && bookmark[bookmark_len] == 0);
    OK(engram_graph_count_nodes(other, S("Draft"), &count, &err));
    CHECK(count == 1);
    OK(engram_session_last_bookmark(session, &bookmark, &bookmark_len, &err));
    CHECK(bookmark_len > 0);

    /* The other session begins no earlier than that commit. */
    OK(engram_writer_new(&w, &err));
    OK(engram_write_list(w, 1, &err));
    OK(engram_write_string(w, bookmark, bookmark_len, &err));
    OK(engram_writer_bytes(w, &list, &list_len, &err));
    OK(engram_session_begin_after(other, ENGRAM_TX_READ_ONLY, list, list_len, &err));
    OK(engram_graph_count_nodes(other, S("Draft"), &count, &err));
    CHECK(count == 1);
    OK(engram_session_rollback(other, &err));
    OK(engram_writer_free(w));

    OK(engram_session_begin(session, ENGRAM_TX_READ_ONLY, NULL, 0, &err));
    FAILS(engram_session_run(session, S("CREATE (:Draft)"), NULL, 0, 0, &r, &err), ENGRAM_ERR_ACCESS_MODE);
    OK(engram_session_rollback(session, &err));
    FAILS(engram_session_rollback(session, &err), ENGRAM_ERR_TRANSACTION_STATE);
    FAILS(engram_session_commit(session, NULL, NULL, &err), ENGRAM_ERR_TRANSACTION_STATE);
    FAILS(engram_session_run(session, S("CREATE (:Draft)"), NULL, 0, ENGRAM_RUN_READ_ONLY, &r, &err),
          ENGRAM_ERR_ACCESS_MODE);
    OK(engram_graph_count_nodes(other, S("Draft"), &count, &err));
    CHECK(count == 1);

    /* A time for what is run from here on, and none again. Its being kept is
     * what a transaction's own time shows: it is refused inside one. A stop
     * with nothing running says so, and the next statement isn't touched. */
    OK(engram_session_set_timeout(session, 60000, &err));
    OK(engram_session_begin(session, 0, NULL, 0, &err));
    FAILS(engram_session_set_timeout(session, 0, &err), ENGRAM_ERR_TRANSACTION_STATE);
    OK(engram_session_rollback(session, &err));
    OK(engram_session_set_timeout(session, 0, &err));
    OK(engram_session_stop(session, &open, &err));
    CHECK(open == 0);
    FAILS(engram_session_stop(session, NULL, &err), ENGRAM_ERR_NULL_POINTER);
    OK(engram_graph_count_nodes(session, S("Draft"), &count, &err));
    OK(engram_session_close(other));
    FAILS(engram_session_stop(other, &open, &err), ENGRAM_ERR_INVALID_HANDLE);
}

/* ---- Serving -------------------------------------------------------------- */

/* A database opened from the configuration file `config` names
 * (`security = file`), and served. Its [tls] section is what the listener
 * presents; its authentication is off, so serving it is refused until the
 * flags say ENGRAM_SERVE_ALLOW_UNAUTHENTICATED. */
static void serving(const char *config)
{
    engram_options options = 0;
    engram_database db = 0;
    engram_server server = 0;
    const uint8_t *address = NULL;
    size_t len = 0;
    int32_t accepting = 9;
    int32_t stopped = 9;
    engram_result weakened = 0;
    size_t weakened_columns = 9;
    uint64_t weakened_rows = 9;
    const uint8_t *column = NULL;
    size_t column_len = 0;

    OK(engram_options_new(&options, &err));
    OK(engram_options_set(options, S("workers"), S("2"), &err));
    OK(engram_options_set(options, S("security"), S("file"), &err));
    OK(engram_options_set(options, S("security.file"), Z(config), &err));
    OK(engram_database_open(options, &db, &err));
    OK(engram_options_free(options));

    FAILS(engram_database_serve(db, S("127.0.0.1:0"), 0, &server, &err), ENGRAM_ERR_NOT_OFFERED);
    OK(engram_database_serve(db, S("127.0.0.1:0"), ENGRAM_SERVE_ALLOW_UNAUTHENTICATED, &server, &err));
    OK(engram_server_address(server, &address, &len, &err));
    CHECK(len > 10 && memcmp(address, "127.0.0.1:", 10) == 0 && address[len] == 0);
    OK(engram_server_accepting(server, &accepting, &err));
    CHECK(accepting == 1);
    /* The database authenticates nobody, and that is said for whoever
     * reaches the listener's address: one column, a row for each line. */
    OK(engram_server_weakened(server, &weakened, &err));
    OK(engram_result_column_count(weakened, &weakened_columns, &err));
    CHECK(weakened_columns == 1);
    OK(engram_result_column_name(weakened, 0, &column, &column_len, &err));
    CHECK(text_is(column, column_len, "text"));
    OK(engram_result_row_count(weakened, &weakened_rows, &err));
    CHECK(weakened_rows >= 1);
    OK(engram_result_free(weakened));
    OK(engram_server_shutdown(server, 5000, &stopped, &err));
    CHECK(stopped == 1);
    OK(engram_server_accepting(server, &accepting, &err));
    CHECK(accepting == 0);
    OK(engram_server_free(server));
    FAILS(engram_server_free(server), ENGRAM_ERR_INVALID_HANDLE);
    CHECK((ENGRAM_SERVE_ALLOW_UNAUTHENTICATED & ENGRAM_SERVE_ALLOW_OFF_LOOPBACK) == 0);
    OK(engram_database_close(db, ENGRAM_DEFAULT_CLOSE_GRACE_MS, &err));
}

/* ---- A database in memory -------------------------------------------------- */

static void in_memory(void)
{
    engram_options options = 0;
    engram_database db = 0;
    engram_session session = 0;
    engram_session on_graph = 0;
    engram_session nobody = 0;
    engram_result r = 0;
    const uint8_t *name = NULL;
    size_t len = 0;
    size_t columns = 0;
    int32_t health = 9;
    int32_t has_row = 0;
    int64_t segments = -1;

    OK(engram_options_new(&options, &err));
    OK(engram_options_set(options, S("workers"), S("2"), &err));
    OK(engram_database_open(options, &db, &err));
    OK(engram_options_free(options));
    OK(engram_database_health(db, &health, &err));
    CHECK(health == ENGRAM_HEALTH_READY);

    OK(engram_database_report(db, S("store"), &r, &err));
    OK(engram_result_column_count(r, &columns, &err));
    CHECK(columns == 3);
    OK(engram_result_column_name(r, 0, &name, &len, &err));
    CHECK(text_is(name, len, "segments"));
    OK(engram_result_next_row(r, &has_row, &err));
    CHECK(has_row == 1);
    OK(engram_read_int64(r, &segments, &err));
    CHECK(segments >= 0);
    OK(engram_result_free(r));
    FAILS(engram_database_report(db, S("no such report"), &r, &err), ENGRAM_ERR_INVALID_ARGUMENT);
    /* A paged database alone; that one is backed up is held in Rust. */
    FAILS(engram_database_backup(db, S("nowhere"), &r, &err), ENGRAM_ERR_NOT_OFFERED);

    OK(engram_session_open(db, &session, &err));
    OK(engram_session_open_on(db, 1, 2, &on_graph, &err));
    OK(engram_session_close(on_graph));
    /* This database authenticates nobody, so it checks no credential: a
     * logon is refused, whatever the password, and no session is handed
     * back that would look like one that had succeeded. */
    FAILS(engram_session_authenticate(db, S("basic"), S("ada"), S("password"), 0, 0, 0, &nobody, &err),
          ENGRAM_ERR_NOT_OFFERED);
    CHECK(nobody == 0);
    FAILS(engram_session_authenticate(db, S("kerberos"), S("ada"), S("x"), 0, 0, 0, &nobody, &err),
          ENGRAM_ERR_INVALID_ARGUMENT);
    /* The same for a client the program relays; and a relayed client needs
     * a label to be counted under. */
    FAILS(engram_session_authenticate_from(db, S("gateway-7"), S("basic"), S("ada"), S("password"), 0, 0, 0,
                                           &nobody, &err),
          ENGRAM_ERR_NOT_OFFERED);
    CHECK(nobody == 0);
    FAILS(engram_session_authenticate_from(db, S(""), S("basic"), S("ada"), S("password"), 0, 0, 0, &nobody, &err),
          ENGRAM_ERR_INVALID_ARGUMENT);

    values(session);
    graph(session);
    transactions(db, session);

    OK(engram_database_sync(db, &err));
    OK(engram_database_seal(db, &err));
    OK(engram_database_compact(db, &err));

    OK(engram_session_close(session));
    FAILS(engram_session_close(session), ENGRAM_ERR_INVALID_HANDLE);
    OK(engram_database_close(db, ENGRAM_DEFAULT_CLOSE_GRACE_MS, &err));
    FAILS(engram_database_health(db, &health, &err), ENGRAM_ERR_INVALID_HANDLE);
}

/* ---- A durable database, and the offline tools ----------------------------- */

static void durable(const char *scratch)
{
    char data[1024];
    char backup[1024];
    char restored[1024];
    char dataset[1024];
    char imported[1024];
    char imported_with[1024];
    char sealed[1024];
    char sealed_export[1024];
    char sealed_copy[1024];
    char unparsed[1024];
    uint8_t verifier[256];
    size_t verifier_len = 0;
    engram_options options = 0;
    engram_options keyed = 0;
    engram_options unparseable = 0;
    engram_database db = 0;
    engram_session session = 0;
    engram_result r = 0;
    uint64_t rows = 0;
    uint64_t count = 0;

    snprintf(data, sizeof data, "%s/data", scratch);
    snprintf(backup, sizeof backup, "%s/engram.backup", scratch);
    snprintf(restored, sizeof restored, "%s/restored", scratch);
    snprintf(dataset, sizeof dataset, "%s/people.arrow", scratch);
    snprintf(imported, sizeof imported, "%s/imported", scratch);
    snprintf(imported_with, sizeof imported_with, "%s/imported-with", scratch);
    snprintf(sealed, sizeof sealed, "%s/sealed", scratch);
    snprintf(sealed_export, sizeof sealed_export, "%s/sealed.parquet", scratch);
    snprintf(sealed_copy, sizeof sealed_copy, "%s/sealed-copy", scratch);
    snprintf(unparsed, sizeof unparsed, "%s/unparsed", scratch);

    OK(engram_options_new(&options, &err));
    OK(engram_options_set(options, S("storage"), S("durable"), &err));
    OK(engram_options_set(options, S("path"), Z(data), &err));
    OK(engram_options_set(options, S("workers"), S("2"), &err));
    OK(engram_database_open(options, &db, &err));
    OK(engram_session_open(db, &session, &err));
    OK(engram_session_run(session, S("UNWIND range(1, 25) AS i CREATE (:Person {n: i})"), NULL, 0, 0, &r, &err));
    OK(engram_result_free(r));
    OK(engram_session_close(session));
    OK(engram_database_close(db, 5000, &err));

    /* Reopened: what was written is there. */
    OK(engram_database_open(options, &db, &err));
    OK(engram_session_open(db, &session, &err));
    OK(engram_graph_count_nodes(session, S("Person"), &count, &err));
    CHECK(count == 25);
    OK(engram_session_close(session));
    OK(engram_database_close(db, 5000, &err));

    OK(engram_backup(Z(data), Z(backup), &r, &err));
    OK(engram_result_row_count(r, &rows, &err));
    CHECK(rows == 1);
    OK(engram_result_free(r));
    OK(engram_verify_backup(Z(backup), &r, &err));
    OK(engram_result_free(r));
    OK(engram_restore(Z(backup), Z(restored), 0, 0, &r, &err));
    OK(engram_result_free(r));
    /* With keys to ask, where there are none to be asked for. */
    OK(engram_verify_backup_with(options, Z(backup), &r, &err));
    OK(engram_result_free(r));
    FAILS(engram_backup_with(options, Z(data), Z(backup), &r, &err), ENGRAM_ERR_IO);
    FAILS(engram_restore_with(options, Z(backup), Z(restored), 0, 0, 0, &r, &err), ENGRAM_ERR_IO);
    /* No paged backup, and into a directory that holds data: refused, and the
       directory is left as it was. */
    FAILS(engram_restore_paged(options, Z(backup), Z(restored), NULL, 0, 0, 0, 0, &r, &err), ENGRAM_ERR_IO);
    OK(engram_export(Z(data), Z(dataset), S("Person"), NULL, 0, 0, 0, ENGRAM_FORMAT_ARROW, &r, &err));
    OK(engram_result_free(r));
    OK(engram_import(Z(imported), Z(dataset), S("Imported"), 1, &r, &err));
    OK(engram_result_free(r));
    FAILS(engram_export(Z(data), Z(dataset), S("Person"), NULL, 0, 0, 0, 9, &r, &err), ENGRAM_ERR_INVALID_ARGUMENT);
    /* The keyed forms judge the directory by the keys the options name; these
       name none, so they judge it as the plain ones do. */
    OK(engram_export_with(options, Z(data), Z(dataset), S("Person"), NULL, 0, 0, 0, ENGRAM_FORMAT_ARROW, &r, &err));
    OK(engram_result_row_count(r, &rows, &err));
    CHECK(rows == 1);
    OK(engram_result_free(r));
    FAILS(engram_import_with(options, Z(imported_with), Z(dataset), S("Imported"), 0, &r, &err), ENGRAM_ERR_IO);
    OK(engram_import_with(options, Z(imported_with), Z(dataset), S("Imported"), 1, &r, &err));
    OK(engram_result_free(r));
    FAILS(engram_import_with(options, Z(imported_with), Z(dataset), S("Imported"), 2, &r, &err), ENGRAM_ERR_INVALID_ARGUMENT);

    /* A directory encrypted at rest, under keys generated beside it: the
       plain export refuses it, and a key holder's keyed forms round-trip it -
       out in the clear, and into a new directory they encrypt first. */
    OK(engram_options_new(&keyed, &err));
    OK(engram_options_set(keyed, S("storage"), S("durable"), &err));
    OK(engram_options_set(keyed, S("path"), Z(sealed), &err));
    OK(engram_options_set(keyed, S("workers"), S("2"), &err));
    OK(engram_options_set(keyed, S("security"), S("toml"), &err));
    OK(engram_options_set(keyed, S("security.toml"), S("[auth]\nmode = \"off\"\n"), &err));
    OK(engram_database_open(keyed, &db, &err));
    OK(engram_session_open(db, &session, &err));
    OK(engram_session_run(session, S("UNWIND range(1, 7) AS i CREATE (:Sealed {n: i})"), NULL, 0, 0, &r, &err));
    OK(engram_result_free(r));
    OK(engram_session_close(session));
    OK(engram_database_close(db, 5000, &err));
    FAILS(engram_export(Z(sealed), Z(sealed_export), S("Sealed"), NULL, 0, 0, 0, ENGRAM_FORMAT_PARQUET, &r, &err), ENGRAM_ERR_IO);
    OK(engram_export_with(keyed, Z(sealed), Z(sealed_export), S("Sealed"), NULL, 0, 0, 0, ENGRAM_FORMAT_PARQUET, &r, &err));
    OK(engram_result_free(r));
    OK(engram_import_with(keyed, Z(sealed_copy), Z(sealed_export), S("Sealed"), 0, &r, &err));
    OK(engram_result_free(r));
    OK(engram_options_set(keyed, S("path"), Z(sealed_copy), &err));
    OK(engram_database_open(keyed, &db, &err));
    OK(engram_session_open(db, &session, &err));
    OK(engram_graph_count_nodes(session, S("Sealed"), &count, &err));
    CHECK(count == 7);
    OK(engram_session_close(session));
    OK(engram_database_close(db, 5000, &err));
    OK(engram_options_free(keyed));

    /* A security configuration that does not parse is the caller's mistake,
       and the open and the keyed tools refuse it with the one code. */
    OK(engram_options_new(&unparseable, &err));
    OK(engram_options_set(unparseable, S("storage"), S("durable"), &err));
    OK(engram_options_set(unparseable, S("path"), Z(unparsed), &err));
    OK(engram_options_set(unparseable, S("security"), S("toml"), &err));
    OK(engram_options_set(unparseable, S("security.toml"), S("[auth\nmode = "), &err));
    FAILS(engram_database_open(unparseable, &db, &err), ENGRAM_ERR_INVALID_ARGUMENT);
    FAILS(engram_export_with(unparseable, Z(unparsed), Z(sealed_export), S("Sealed"), NULL, 0, 0, 0, ENGRAM_FORMAT_PARQUET, &r, &err),
          ENGRAM_ERR_INVALID_ARGUMENT);
    FAILS(engram_import_with(unparseable, Z(unparsed), Z(sealed_export), S("Sealed"), 1, &r, &err), ENGRAM_ERR_INVALID_ARGUMENT);
    OK(engram_options_free(unparseable));

    /* The restored directory is a database. */
    OK(engram_options_set(options, S("path"), Z(restored), &err));
    OK(engram_database_open(options, &db, &err));
    OK(engram_session_open(db, &session, &err));
    OK(engram_graph_count_nodes(session, S("Person"), &count, &err));
    CHECK(count == 25);
    OK(engram_session_close(session));
    OK(engram_database_close(db, 5000, &err));
    OK(engram_options_free(options));

    OK(engram_hash_password(S("correct horse"), verifier, sizeof verifier, &verifier_len, &err));
    CHECK(verifier_len > 20 && verifier[verifier_len] == 0 && memcmp(verifier, "$argon2id$", 10) == 0);
    FAILS(engram_hash_password(S("correct horse"), verifier, 4, &verifier_len, &err), ENGRAM_ERR_INVALID_ARGUMENT);
}

int main(int argc, char **argv)
{
    uint64_t live = 99;

    if (argc < 3) {
        fprintf(stderr, "usage: conformance <a directory to write in> <a configuration file with [tls]>\n");
        return 2;
    }
    library();
    in_memory();
    embedding();
    serving(argv[2]);
    durable(argv[1]);

    /* The callback is removed: after this it is never called again, so the
     * counts it kept are read here with nothing still writing them. It was
     * called - a database that opened and closed several times logged - and
     * every call was given what the header promises. */
    OK(engram_log_set_callback(NULL, NULL, ENGRAM_LOG_DEBUG, &err));
    CHECK(log_calls > 0);
    CHECK(log_bad == 0);
    if (log_calls == 0 || log_bad != 0) {
        fprintf(stderr, "the log callback was called %d time(s), %d of them wrongly\n", log_calls, log_bad);
    }

    OK(engram_library_live_handles(&live));
    CHECK(live == 0);

    printf("conformance: %d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
