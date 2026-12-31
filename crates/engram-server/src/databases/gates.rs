//! What holds of a namespace's databases, each with the plants its tests are
//! to find: the gates of the server's registration that are of them.

use engram_observe::{Canary, Gate, Registration};

/// `r` with the gates of the databases.
pub(crate) fn onto(r: Registration) -> Registration {
    r
        .gate(
            Gate::new(
                "the databases are turned on only in a tree that asks, at a statement that writes \
                 and at the COMMIT, whether one is closed to writes, and until then those a store \
                 holds are found by nobody",
                Canary::new("d3-databases-are-turned-on-with-no-asking-at-the-commit"),
            )
            .and_canary(Canary::new("d3-databases-one-this-build-does-not-serve-is-opened"))
            .and_canary(Canary::new("d3-databases-one-this-build-does-not-serve-is-granted"))
            .and_canary(Canary::new("d3-databases-one-this-build-does-not-serve-is-dropped-on-an-approval"))
            .and_canary(Canary::new("d3-databases-a-write-falls-back-to-the-home"))
            .and_canary(Canary::new("d3-databases-second-a-build-serves-them-unasked"))
            .and_canary(Canary::new("d3-databases-second-a-harness-builds-with-them"))
            .and_canary(Canary::new("d3-databases-second-a-line-stands-ahead-of-the-question")),
        )
        .gate(
            Gate::new(
                "no number a client names reaches a database, the list is read in every mode of a \
                 server, and a row of it that cannot be read closes that one database and stops \
                 no start",
                Canary::new("d3-databases-a-number-opens-a-database"),
            )
            .and_canary(Canary::new("d3-databases-the-list-is-read-only-where-there-is-a-registry"))
            .and_canary(Canary::new("d3-databases-a-database-is-declared-as-a-namespace"))
            .and_canary(Canary::new("d3-databases-a-database-is-dropped-as-a-namespace"))
            .and_canary(Canary::new("d3-databases-a-name-is-found-in-every-namespace-of-the-realm"))
            .and_canary(Canary::new("d3-databases-a-number-is-given-over-rows"))
            .and_canary(Canary::new("d3-databases-a-dropped-number-is-given-again"))
            .and_canary(Canary::new("d3-databases-a-listed-number-is-given-again"))
            .and_canary(Canary::new("d3-databases-a-row-written-otherwise"))
            .and_canary(Canary::new("d3-databases-an-unreadable-rows-number-is-open"))
            .and_canary(Canary::new("d3-databases-an-unreadable-row-stops-the-start"))
            .and_canary(Canary::new("d3-databases-one-of-two-of-a-name-is-served"))
            .and_canary(Canary::new("d3-databases-a-number-declared-as-a-namespace-is-served"))
            .and_canary(Canary::new("d3-databases-a-row-closes-an-operators-namespace"))
            .and_canary(Canary::new("d3-databases-a-database-is-made-beside-a-closed-one"))
            .and_canary(Canary::new("d3-databases-the-catalogue-reads-the-list"))
            .and_canary(Canary::new("d3-databases-a-database-is-called-as-the-server"))
            .and_canary(Canary::new("d3-databases-a-closed-database-cannot-be-dropped"))
            .and_canary(Canary::new("d3-databases-a-closed-row-stops-its-neighbours")),
        )
        .gate(
            Gate::new(
                "a database is made and listed, and a grant on one given, by whoever may, on the \
                 record, and by nobody else, who learns nothing of the names",
                Canary::new("d3-databases-a-name-is-looked-up-before-the-right"),
            )
            .and_canary(Canary::new("d3-databases-a-grants-name-is-looked-up-before-the-right"))
            .and_canary(Canary::new("d3-databases-a-listing-shows-every-database"))
            .and_canary(Canary::new("d3-databases-a-grant-on-a-database-is-its-homes"))
            .and_canary(Canary::new("d3-databases-a-listing-gives-a-databases-number"))
            .and_canary(Canary::new("d3-databases-a-namespace-has-no-bound"))
            .and_canary(Canary::new("d3-databases-one-is-made-that-is-not-on-the-record"))
            .and_canary(Canary::new("d3-databases-where-nobody-logs-on-nobody-may"))
            .and_canary(Canary::new("d3-databases-a-grants-database-is-read-over")),
        )
        .gate(
            Gate::new(
                "a dropped database is gone with its keys, on two principals' word where the \
                 server asks it, whatever stopped on the way",
                Canary::new("d3-databases-one-is-dropped-for-one-that-is-refused"),
            )
            .and_canary(Canary::new("d3-databases-a-drop-leaves-the-key"))
            .and_canary(Canary::new("d3-databases-one-principal-drops-a-database"))
            .and_canary(Canary::new("d3-databases-a-drops-name-is-looked-up-before-the-right"))
            .and_canary(Canary::new("d3-databases-another-realms-administrator-approves-a-drop"))
            .and_canary(Canary::new("d3-databases-a-start-forgets-a-drop-that-was-begun"))
            .and_canary(Canary::new("d3-databases-a-drop-is-done-while-its-rows-are-held"))
            .and_canary(Canary::new("d3-databases-dropped-databases-rows-have-no-bound")),
        )
        .gate(
            Gate::new(
                "a session stands on the database its transaction or its statement named, and on \
                 no other, and what it is sent says which",
                Canary::new("d3-databases-a-choice-outlives-its-statement"),
            )
            .and_canary(Canary::new("d3-databases-a-choice-ends-before-its-transaction"))
            .and_canary(Canary::new("d3-databases-what-one-graph-grants-is-seen-in-the-next"))
            .and_canary(Canary::new("d3-databases-a-second-begin-moves-the-first"))
            .and_canary(Canary::new("d3-databases-a-statement-leaves-its-transaction"))
            .and_canary(Canary::new("d3-databases-a-database-is-opened-without-asking-the-policy"))
            .and_canary(Canary::new("d3-databases-the-last-pull-names-where-the-session-is"))
            .and_canary(Canary::new("d3-databases-an-element-id-is-every-databases"))
            .and_canary(Canary::new("d3-databases-a-node-goes-out-under-a-plain-id"))
            .and_canary(Canary::new("d3-databases-a-transaction-outlives-its-database")),
        )
        .gate(
            Gate::new(
                "what is changed of a database that stays is written, on the record, by whoever \
                 may, and what follows a listing of them runs as a statement does",
                Canary::new("d3-databases-a-change-is-not-written"),
            )
            .and_canary(Canary::new("d3-databases-a-stopped-one-is-opened"))
            .and_canary(Canary::new("d3-databases-a-stranger-hears-that-one-is-stopped"))
            .and_canary(Canary::new("d3-databases-its-administrator-is-not-told-it-is-stopped"))
            .and_canary(Canary::new("d3-databases-a-transaction-outlives-the-stop"))
            .and_canary(Canary::new("d3-databases-a-change-is-off-the-record"))
            .and_canary(Canary::new("d3-databases-a-changes-name-is-looked-up-before-the-right"))
            .and_canary(Canary::new("d3-databases-the-setting-is-not-read"))
            .and_canary(Canary::new("d3-databases-a-tail-is-not-stopped"))
            .and_canary(Canary::new("d3-databases-a-tail-is-passed-over"))
            .and_canary(Canary::new("d3-databases-a-tail-reaches-the-graph"))
            .and_canary(Canary::new("d3-databases-a-name-inside-is-passed-over")),
        )
        .gate(
            Gate::new(
                "a home and a realm take their databases with them before the statement that \
                 drops them answers, and whoever approves it is told how many",
                Canary::new("d3-databases-a-home-goes-alone"),
            )
            .and_canary(Canary::new("d3-databases-a-shredded-realm-lists-its-databases"))
            .and_canary(Canary::new("d3-databases-who-approves-is-not-told-how-many")),
        )
        .gate(
            Gate::new(
                "a database's name is told to its own realm, and to nobody who runs, reviews or \
                 records the server",
                Canary::new("d3-databases-a-corpus-is-granted-by-a-databases-name"),
            )
            .and_canary(Canary::new("d3-databases-whoever-runs-the-server-reads-a-name-in-what-runs"))
            .and_canary(Canary::new("d3-databases-who-reviews-grants-reads-a-name"))
            .and_canary(Canary::new("d3-databases-who-approves-a-drop-reads-a-name"))
            .and_canary(Canary::new("d3-databases-a-guessed-name-is-confirmed"))
            .and_canary(Canary::new("d3-databases-the-record-holds-a-name"))
            .and_canary(Canary::new("d3-databases-a-shape-holds-a-name"))
            .and_canary(Canary::new("d3-databases-one-made-while-its-home-goes-stays")),
        )
        .gate(
            Gate::new(
                "a realm drops so many databases in a day, their rows leave the files with one \
                 purge an interval, one a session is refused is on the record, an id or an export \
                 of one names it as its tenant can, and a refused statement on one tells what is \
                 gone and to nobody its name",
                Canary::new("d3-databases-a-realm-drops-without-a-bound"),
            )
            .and_canary(Canary::new("d3-databases-each-drop-purges-the-store"))
            .and_canary(Canary::new("d3-databases-a-refused-database-is-off-the-record"))
            .and_canary(Canary::new("d3-databases-an-export-names-the-hidden-number"))
            .and_canary(Canary::new("d3-databases-the-c-api-loses-the-number"))
            .and_canary(Canary::new("d3-databases-a-batch-lands-behind-a-drop"))
            .and_canary(Canary::new("d3-databases-a-start-leaves-a-databases-files"))
            .and_canary(Canary::new("d3-databases-a-slip-writes-a-name-down"))
            .and_canary(Canary::new("d3-databases-a-starts-drop-is-held-to-a-bound"))
            .and_canary(Canary::new("d3-databases-a-refused-replacement-hides-the-drop"))
            .and_canary(Canary::new("d3-databases-one-that-goes-as-it-is-opened-is-stood-on")),
        )
        .gate(
            Gate::new(
                "a statement runs on the database its USE names and on no other, `system` takes the \
                 administrative statements alone, and one closed to writes takes none",
                Canary::new("d3-databases-a-use-is-passed-over"),
            )
            .and_canary(Canary::new("d3-databases-a-use-inside-is-passed-over"))
            .and_canary(Canary::new("d3-databases-system-answers-from-the-home"))
            .and_canary(Canary::new("d3-databases-a-closed-database-takes-a-write"))
            .and_canary(Canary::new("d3-databases-a-commit-does-not-ask-whether-it-may-write"))
            .and_canary(Canary::new("d3-databases-db-info-names-the-home"))
            .and_canary(Canary::new("d3-databases-the-library-loses-the-number"))
            .and_canary(Canary::new("d3-databases-a-start-keys-the-homes-markers-alone")),
        )
}
