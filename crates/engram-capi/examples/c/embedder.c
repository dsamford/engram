/*
 * embedder.c - search a program's own notes by meaning, with an embedding
 * function of its own: no server, and no network.
 *
 * The function here is a toy that counts a few words, so that the example
 * runs anywhere. Yours calls a model.
 *
 * Build it against include/engram.h and link it with the engram_c library.
 */

#include "engram.h"

#include <stdio.h>
#include <string.h>

/* A string literal, as the two arguments text takes: its bytes, its length. */
#define S(literal) ((const uint8_t *)(literal)), (sizeof(literal) - 1)

/* What the toy knows the meaning of: a coordinate for each group of words. */
#define GROUPS 3
#define WORDS 3
static const char *const meanings[GROUPS][WORDS] = {
    {"boat", "harbour", "sail"},
    {"bread", "oven", "flour"},
    {"piano", "song", "tune"},
};

/* Whether `word` stands in the `len` bytes at `text`, which end in no NUL. */
static int holds(const uint8_t *text, size_t len, const char *word)
{
    const size_t n = strlen(word);
    size_t at;
    for (at = 0; at + n <= len; at++) {
        if (memcmp(text + at, word, n) == 0) {
            return 1;
        }
    }
    return 0;
}

/* One vector of GROUPS coordinates for each text. It may be called from
 * several threads at once: it keeps nothing between its calls. */
static int32_t embed(void *user, const uint8_t *const *texts, const size_t *text_lens, size_t count, float *vectors,
                     size_t vectors_len, uint8_t *message, size_t message_len)
{
    size_t i, group, word;
    (void)user;
    (void)vectors_len;
    for (i = 0; i < count; i++) {
        if (text_lens[i] == 0) {
            static const char why[] = "an empty text means nothing";
            if (sizeof why <= message_len) {
                memcpy(message, why, sizeof why);
            }
            return ENGRAM_EMBED_REFUSED;
        }
        for (group = 0; group < GROUPS; group++) {
            float found = 0.1f; /* never all zeros: such a vector is near nothing */
            for (word = 0; word < WORDS; word++) {
                if (holds(texts[i], text_lens[i], meanings[group][word])) {
                    found += 1.0f;
                }
            }
            vectors[i * GROUPS + group] = found;
        }
    }
    return ENGRAM_OK;
}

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

/* Run a statement for what it does. */
static int run(engram_session session, const uint8_t *statement, size_t len)
{
    engram_result result = 0;
    engram_error error = 0;
    if (failed(engram_session_run(session, statement, len, NULL, 0, 0, &result, &error), error, "run")) {
        return 1;
    }
    engram_result_free(result);
    return 0;
}

int main(void)
{
    engram_options options = 0;
    engram_database db = 0;
    engram_session session = 0;
    engram_result result = 0;
    engram_error error = 0;
    const uint8_t *text = NULL;
    size_t len = 0;
    int32_t has_row = 0;
    int right = 0;

    if (failed(engram_options_new(&options, &error), error, "options")) return 1;
    if (failed(engram_options_set_embedder(options, S("toy"), S("toy@1"), GROUPS, embed, NULL, &error), error,
               "embedder")) {
        return 1;
    }
    if (failed(engram_database_open(options, &db, &error), error, "open")) return 1;
    engram_options_free(options);
    if (failed(engram_session_open(db, &session, &error), error, "session")) return 1;

    if (run(session, S("CREATE VECTOR INDEX notes FOR (n:Note) ON n.meaning"))) return 1;
    if (run(session, S("UNWIND ['We set sail from the harbour at dawn', "
                       "'The flour goes in before the oven is hot', "
                       "'A tune she played on the old piano'] AS text "
                       "CREATE (n:Note {text: text}) "
                       "SET n.meaning = ai.text.embed(text, 'toy')"))) {
        return 1;
    }

    if (failed(engram_session_run(session,
                                  S("MATCH (n:Note) "
                                    "SEARCH n IN (VECTOR INDEX notes FOR ai.text.embed('who can bake bread?', 'toy') "
                                    "LIMIT 1) RETURN n.text"),
                                  NULL, 0, 0, &result, &error),
               error, "search")) {
        return 1;
    }
    if (engram_result_next_row(result, &has_row, NULL) == ENGRAM_OK && has_row) {
        if (failed(engram_read_string(result, &text, &len, &error), error, "text")) return 1;
        printf("%s\n", (const char *)text);
        right = strcmp((const char *)text, "The flour goes in before the oven is hot") == 0;
    }
    engram_result_free(result);

    engram_session_close(session);
    /* Once this has answered ENGRAM_OK the function is called no more. */
    if (failed(engram_database_close(db, ENGRAM_DEFAULT_CLOSE_GRACE_MS, &error), error, "close")) return 1;
    return right ? 0 : 1;
}
