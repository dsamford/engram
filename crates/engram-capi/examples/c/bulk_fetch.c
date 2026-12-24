/*
 * bulk_fetch.c - a large result, fetched in chunks and decoded here.
 *
 * engram_result_fetch hands back many rows in one buffer: one call across
 * the boundary for thousands of rows. This is the way to read a large
 * result, and the way a binding for another language is built - it decodes
 * each chunk in its own language.
 *
 * A chunk is one encoded list of rows, and a row a list of its column
 * values. The encoding is described at the top of engram.h. This decodes
 * just enough of it for two columns - an integer and a string - to show
 * that a decoder is small.
 */

#include "engram.h"

#include <stdio.h>
#include <string.h>

#define S(literal) ((const uint8_t *)(literal)), (sizeof(literal) - 1)

/* A position in a chunk. `bad` is set if the bytes are not what is expected
 * or end early; every read after that returns zero. */
typedef struct cursor {
    const uint8_t *at;
    const uint8_t *end;
    int bad;
} cursor;

static uint64_t big_endian(cursor *c, size_t width)
{
    uint64_t value = 0;
    size_t i;
    if (c->bad || (size_t)(c->end - c->at) < width) {
        c->bad = 1;
        return 0;
    }
    for (i = 0; i < width; i++) {
        value = (value << 8) | c->at[i];
    }
    c->at += width;
    return value;
}

/* The size after a marker: `tiny` is the marker of size 0, `sized` the
 * marker whose size follows in one byte; two and four bytes come after. */
static size_t size_of(cursor *c, uint8_t tiny, uint8_t sized)
{
    uint8_t marker = (uint8_t)big_endian(c, 1);
    if (marker >= tiny && marker <= (uint8_t)(tiny + 15)) return (size_t)(marker - tiny);
    if (marker == sized) return (size_t)big_endian(c, 1);
    if (marker == (uint8_t)(sized + 1)) return (size_t)big_endian(c, 2);
    if (marker == (uint8_t)(sized + 2)) return (size_t)big_endian(c, 4);
    c->bad = 1;
    return 0;
}

static int64_t read_integer(cursor *c)
{
    uint8_t marker = (uint8_t)big_endian(c, 1);
    if (marker <= 0x7F) return marker;
    if (marker >= 0xF0) return (int64_t)marker - 256;
    if (marker == 0xC8) return (int8_t)big_endian(c, 1);
    if (marker == 0xC9) return (int16_t)big_endian(c, 2);
    if (marker == 0xCA) return (int32_t)big_endian(c, 4);
    if (marker == 0xCB) return (int64_t)big_endian(c, 8);
    c->bad = 1;
    return 0;
}

/* A string: its length is returned, and `text` set to its bytes, which are
 * in the chunk and are NOT followed by a NUL. */
static size_t read_string(cursor *c, const uint8_t **text)
{
    size_t len = size_of(c, 0x80, 0xD0);
    if (c->bad || (size_t)(c->end - c->at) < len) {
        c->bad = 1;
        return 0;
    }
    *text = c->at;
    c->at += len;
    return len;
}

int main(void)
{
    engram_options options = 0;
    engram_database db = 0;
    engram_session session = 0;
    engram_result result = 0;
    engram_error error = 0;
    uint64_t expected = 0;
    uint64_t rows = 0;
    int64_t sum = 0;
    size_t text_bytes = 0;
    int chunks = 0;

    engram_options_new(&options, NULL);
    if (engram_database_open(options, &db, NULL) != ENGRAM_OK) return 1;
    engram_options_free(options);
    engram_session_open(db, &session, NULL);

    if (engram_session_run(session, S("UNWIND range(1, 200000) AS i RETURN i, 'row ' + toString(i) AS label"), NULL, 0,
                           0, &result, &error) != ENGRAM_OK) {
        engram_error_free(error);
        return 1;
    }
    /* The whole result exists before the call returns: its size is known. */
    engram_result_row_count(result, &expected, NULL);

    for (;;) {
        const uint8_t *chunk = NULL;
        size_t chunk_len = 0;
        size_t chunk_rows = 0;
        size_t row;
        cursor c;

        /* Up to a megabyte at a time. The chunk is the result's own buffer:
         * it is valid until the next fetch. */
        if (engram_result_fetch(result, 0, 1 << 20, &chunk, &chunk_len, &chunk_rows, NULL) != ENGRAM_OK) return 1;
        if (chunk_rows == 0) break;
        chunks++;

        c.at = chunk;
        c.end = chunk + chunk_len;
        c.bad = 0;
        if (size_of(&c, 0x90, 0xD4) != chunk_rows) return 1; /* the list of rows */
        for (row = 0; row < chunk_rows; row++) {
            const uint8_t *label = NULL;
            if (size_of(&c, 0x90, 0xD4) != 2) return 1; /* a row: two columns */
            sum += read_integer(&c);
            text_bytes += read_string(&c, &label);
        }
        if (c.bad || c.at != c.end) return 1;
        rows += chunk_rows;
    }
    engram_result_free(result);

    printf("%llu rows in %d chunks: the integers sum to %lld, and the labels are %llu bytes\n",
           (unsigned long long)rows, chunks, (long long)sum, (unsigned long long)text_bytes);

    engram_session_close(session);
    engram_database_close(db, ENGRAM_DEFAULT_CLOSE_GRACE_MS, NULL);
    return (rows == expected && rows == 200000 && sum == 20000100000LL && chunks > 1) ? 0 : 1;
}
