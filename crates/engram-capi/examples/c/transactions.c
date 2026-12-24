/*
 * transactions.c - statements that are published together, or not at all.
 *
 * A transaction is a state of its session: begin it, and every statement on
 * the session runs in it until it is committed or rolled back. Two things
 * are shown that are easy to get wrong:
 *
 *   - a statement that FAILS inside a transaction rolls the transaction
 *     back, and the session then refuses everything until the transaction
 *     is ended - so a program that missed the failure cannot go on to
 *     publish its later statements one by one;
 *   - a commit that lost a race is refused with a retryable error, and the
 *     whole transaction is run again.
 */

#include "engram.h"

#include <stdio.h>

#define S(literal) ((const uint8_t *)(literal)), (sizeof(literal) - 1)

static engram_database db = 0;

/* Run a statement for what it does. Returns its status. */
static int32_t exec(engram_session session, const uint8_t *text, size_t len)
{
    engram_result result = 0;
    int32_t status = engram_session_run(session, text, len, NULL, 0, 0, &result, NULL);
    if (status == ENGRAM_OK) {
        engram_result_free(result);
    }
    return status;
}

/* How many nodes carry a label, as a session of its own sees it. */
static uint64_t published(const uint8_t *label, size_t len)
{
    engram_session other = 0;
    uint64_t count = 0;
    engram_session_open(db, &other, NULL);
    engram_graph_count_nodes(other, label, len, &count, NULL);
    engram_session_close(other);
    return count;
}

/* Move one unit from `from` to `to`, as one transaction, retried while it
 * loses a race. */
static int32_t transfer(engram_session session)
{
    int attempt;
    for (attempt = 0; attempt < 5; attempt++) {
        engram_error error = 0;
        int32_t retryable = 0;
        int32_t status = engram_session_begin(session, 0, NULL, 0, NULL);
        if (status != ENGRAM_OK) {
            return status;
        }
        status = exec(session, S("MATCH (a:Account {name: 'from'}) SET a.balance = a.balance - 1"));
        if (status == ENGRAM_OK) {
            status = exec(session, S("MATCH (a:Account {name: 'to'}) SET a.balance = a.balance + 1"));
        }
        if (status != ENGRAM_OK) {
            /* A statement failed: the transaction is already rolled back,
             * and this ends it. */
            engram_session_rollback(session, NULL);
            return status;
        }
        status = engram_session_commit(session, NULL, NULL, &error);
        if (status == ENGRAM_OK) {
            return ENGRAM_OK;
        }
        engram_error_retryable(error, &retryable);
        engram_error_free(error);
        if (!retryable) {
            return status;
        }
        /* Lost a race: nothing was published. Run it again. */
    }
    return ENGRAM_ERR_CONFLICT;
}

int main(void)
{
    engram_options options = 0;
    engram_session session = 0;
    int32_t in_transaction = 0;
    int ok = 1;

    engram_options_new(&options, NULL);
    if (engram_database_open(options, &db, NULL) != ENGRAM_OK) {
        return 1;
    }
    engram_options_free(options);
    engram_session_open(db, &session, NULL);
    exec(session, S("CREATE (:Account {name: 'from', balance: 10}), (:Account {name: 'to', balance: 0})"));

    /* Nothing is published until the commit. */
    engram_session_begin(session, 0, NULL, 0, NULL);
    exec(session, S("CREATE (:Draft)"));
    exec(session, S("CREATE (:Draft)"));
    printf("before the commit, others see %llu drafts\n", (unsigned long long)published(S("Draft")));
    ok = ok && published(S("Draft")) == 0;
    engram_session_commit(session, NULL, NULL, NULL);
    printf("after it, %llu\n", (unsigned long long)published(S("Draft")));
    ok = ok && published(S("Draft")) == 2;

    /* A rollback leaves nothing. */
    engram_session_begin(session, 0, NULL, 0, NULL);
    exec(session, S("CREATE (:Scrapped)"));
    engram_session_rollback(session, NULL);
    ok = ok && published(S("Scrapped")) == 0;

    /* A statement that fails: the transaction is over, and says so. */
    engram_session_begin(session, 0, NULL, 0, NULL);
    exec(session, S("CREATE (:Half)"));
    ok = ok && exec(session, S("RETURN 1 / 0")) != ENGRAM_OK;
    /* The session refuses to go on as if nothing had happened... */
    ok = ok && exec(session, S("CREATE (:Half)")) == ENGRAM_ERR_TRANSACTION_STATE;
    engram_session_in_transaction(session, &in_transaction, NULL);
    ok = ok && in_transaction == 1;
    /* ...until the transaction is ended. Nothing of it was published. */
    engram_session_rollback(session, NULL);
    ok = ok && published(S("Half")) == 0;
    printf("a failed transaction published %llu of its nodes\n", (unsigned long long)published(S("Half")));

    ok = ok && transfer(session) == ENGRAM_OK;

    engram_session_close(session);
    engram_database_close(db, ENGRAM_DEFAULT_CLOSE_GRACE_MS, NULL);
    return ok ? 0 : 1;
}
