//! The server's own paths as a registered subsystem (ledger L-1774): its
//! accept loop and connections, its TLS, its at-rest checks and its backups.

use engram_observe::{Canary, Gate, Registration, Subsystem};

/// The server's own paths, as a registered subsystem: the accept loop and the
/// refuser, the connections' readers and their authentication deadline, TLS
/// and its reloads, the at-rest and customer-held key checks a boot makes,
/// backups, and OpenBao's certificates; and the gates of the server's own
/// stop, of its offline export of a data directory and of the key table's
/// place. Administration is [`crate::admin::AdminSeam`]'s.
///
/// Nothing the simulation sweeps reaches it — `engram-sim` builds no server
/// — so its events are driven, every one, by
/// `every_server_event_is_declared_and_fires`, which boots a server in its
/// own trace (the server's threads carry it: [`crate::control::Control`])
/// and also fails a `server.` event the source fires and this does not
/// declare.
pub struct ServerSeam;

impl Subsystem for ServerSeam {
    const NAME: &'static str = "server";

    fn register() -> Registration {
        crate::databases::gates::onto(Registration::new())
            .no_crash_points(
                "the server's own paths refuse and reload and keep nothing on disk between two steps of their own: \
                 a connection, a handshake or a reload refused, or a directory or a backup refused, leaves nothing \
                 half-done; what a boot or a keystore command writes is the store's, the key table's and \
                 administration's, which declare their crash points",
            )
            .gate(
                Gate::new(
                    "a property is encrypted in a second database as in a home, by its name, and \
                     by whoever may there",
                    Canary::new("d3-databases-a-column-statement-runs-on-the-home"),
                )
                .and_canary(Canary::new("d3-databases-a-column-refusal-gives-the-number"))
                .and_canary(Canary::new("d3-databases-a-column-statement-reaches-a-number"))
                .and_canary(Canary::new("d3-databases-a-column-statements-name-is-looked-up-before-the-right"))
                .and_canary(Canary::new("d3-databases-a-key-administrator-learns-a-name"))
                .and_canary(Canary::new("d3-databases-a-column-statements-database-is-read-over")),
            )
            .gate(
                Gate::new(
                    "a hand-off is waited for by spinning where that is on, and whoever stops looking gives its place back",
                    Canary::new("d3-a-standby-worker-off-duty-keeps-its-spin-permit"),
                )
                .and_canary(Canary::new("d3-a-caller-never-spins-for-its-reply")),
            )
            .gate(
                Gate::new(
                    "a purge that fails is counted and says why, and until it is done what waits for it is told",
                    Canary::new("d3-purge-a-dropped-database-is-told-as-purged-once-one-is-asked"),
                )
                .and_canary(Canary::new("d3-purge-a-failed-try-is-not-counted"))
                .and_canary(Canary::new("d3-purge-one-owed-has-no-age"))
                .and_canary(Canary::new("d3-purge-one-that-ended-in-a-panic-is-tried-by-nobody"))
                .and_canary(Canary::new("d3-purge-one-is-asked-again-beside-a-merge"))
                .and_canary(Canary::new("d3-purge-a-callers-is-taken-for-lost")),
            )
            .gate(
                Gate::new(
                    "an export goes to its own graph's folder, and a refusal tells of no other \
                     tenant's file and of no path",
                    Canary::new("d3-exports-of-all-tenants-share-a-folder"),
                )
                .and_canary(Canary::new("d3-exports-a-refusal-names-the-servers-path")),
            )
            .gate(
                Gate::new(
                    "a C program is told in a backup's row and in a restore's how many keys nobody could ask",
                    Canary::new("d3-third-keys-nobody-could-ask-are-not-told-in-c"),
                ),
            )
            .gate(
                Gate::new(
                    "a program's own embedding function is waited for by its statement alone, no longer than it may run, \
                     and may not call the database that calls it",
                    Canary::new("d3-calls-nobody-waits-for-have-no-bound"),
                )
                .and_canary(Canary::new("d3-a-statement-waits-for-its-embedder-past-its-end"))
                .and_canary(Canary::new("d3-an-embedder-may-call-the-database-that-calls-it"))
                .and_canary(Canary::new("d3-an-embedders-reason-of-any-length-is-passed-on"))
                .and_canary(Canary::new("d3-a-call-of-a-programs-embedder-leaves-no-line"))
                .and_canary(Canary::new("d3-third-a-key-that-is-none-is-read"))
                .and_canary(Canary::new("d3-third-an-ended-statement-asks-for-the-rest"))
                .and_canary(Canary::new("d3-third-a-function-takes-the-built-in-ones-name"))
                .and_canary(Canary::new("d3-third-a-session-is-closed-inside-the-callback"))
                .and_canary(Canary::new("d3-third-a-database-let-go-of-inside-keeps-its-directory"))
                .and_canary(Canary::new("d3-third-a-call-nobody-waits-for-is-made"))
                .and_canary(Canary::new("d3-third-a-close-nobody-waits-for-gives-up"))
                .and_canary(Canary::new("d3-third-a-lost-call-that-panics-stays-lost"))
                .and_canary(Canary::new("d3-third-a-transaction-let-go-of-inside-waits")),
            )
            .gate(
                Gate::new(
                    "the built-in embedder computes by the files it was named by and no other, checked before it answers, \
                     round the tenants, until its statement is told to stop, and its memory is named",
                    Canary::new("d3-builtin-a-file-of-another-sum-is-used"),
                )
                .and_canary(Canary::new("d3-builtin-a-weights-file-may-overlap-itself"))
                .and_canary(Canary::new("d3-builtin-a-mark-somebody-wrote-is-a-mark"))
                .and_canary(Canary::new("d3-builtin-the-oldest-is-always-next"))
                .and_canary(Canary::new("d3-builtin-a-stop-waits-for-a-layer"))
                .and_canary(Canary::new("d3-builtin-a-model-nothing-vouches-for-is-used"))
                .and_canary(Canary::new("d3-builtin-the-memory-line-does-not-name-it"))
                .and_canary(Canary::new("d3-builtin-a-doubled-name-is-taken"))
                .and_canary(Canary::new("d3-builtin-a-vector-of-nothing-passes"))
                .and_canary(Canary::new("d3-builtin-a-tenant-takes-every-place"))
                .and_canary(Canary::new("d3-builtin-a-layer-more-is-left-out"))
                .and_canary(Canary::new("d3-builtin-it-is-read-without-room"))
                .and_canary(Canary::new("d3-builtin-another-word-stands-for-a-byte-without-one"))
                .and_canary(Canary::new("d3-builtin-every-worker-may-be-held"))
                .and_canary(Canary::new("d3-builtin-each-thread-of-a-statement-has-a-place"))
                .and_canary(Canary::new("d3-builtin-later-texts-wait-without-end"))
                .and_canary(Canary::new("d3-builtin-a-model-that-cannot-be-read-is-read-at-every-call"))
                .and_canary(Canary::new("d3-builtin-what-the-model-gave-is-asked-for-again"))
                .and_canary(Canary::new("d3-builtin-capitals-are-left-though-the-model-has-none"))
                .and_canary(Canary::new("d3-builtin-a-model-nobody-asks-for-stays"))
                .and_canary(Canary::new("d3-builtin-more-words-stand-than-may"))
                .and_canary(Canary::new("d3-builtin-each-row-begins-anew"))
                .and_canary(Canary::new("d3-builtin-waits-are-added-up"))
                .and_canary(Canary::new("d3-builtin-two-databases-are-one-tenant"))
                .and_canary(Canary::new("d3-builtin-a-model-of-short-texts-is-refused")),
            )
            .gate(
                Gate::new(
                    "a text goes to the embedding service that was named and to no other, and neither it, nor the key, \
                     nor what the service said of it stands in a log or an error",
                    Canary::new("d3-an-embedding-services-redirect-is-followed"),
                )
                .and_canary(Canary::new("d3-what-an-embedding-service-said-is-logged"))
                .and_canary(Canary::new("d3-one-texts-vector-is-taken-for-anothers"))
                .and_canary(Canary::new("d3-a-trial-that-decides-nothing-closes-the-circuit"))
                .and_canary(Canary::new("d3-a-key-handed-over-is-in-a-debug"))
                .and_canary(Canary::new("d3-a-text-for-this-machine-goes-by-a-proxy"))
                .and_canary(Canary::new("d3-a-key-given-for-its-file-is-repeated"))
                .and_canary(Canary::new("d3-an-answer-of-no-number-is-given-a-text"))
                .and_canary(Canary::new("d3-an-embedding-services-answer-is-read-without-a-bound"))
                .and_canary(Canary::new("d3-where-a-redirect-points-to-is-logged-as-it-stands"))
                .and_canary(Canary::new("d3-a-piece-of-a-credential-is-repeated"))
                .and_canary(Canary::new("d3-a-half-is-taken-for-a-number-of-requests"))
                .and_canary(Canary::new("d3-an-embedding-service-is-told-another-host-than-its-own"))
                .and_canary(Canary::new("d3-each-part-of-a-list-takes-the-rate"))
                .and_canary(Canary::new("d3-a-list-past-the-rate-is-begun"))
                .and_canary(Canary::new("d3-each-part-of-a-list-takes-a-place"))
                .and_canary(Canary::new("d3-a-string-of-any-length-is-held"))
                .and_canary(Canary::new("d3-lists-in-lists-without-an-end-are-remembered"))
                .and_canary(Canary::new("d3-a-request-may-hold-any-number-of-texts"))
                .and_canary(Canary::new("d3-lost-calls-hold-what-they-like")),
            )
            .gate(
                Gate::new(
                    "a program ends what its session runs, by a stop or a time given, and no later statement",
                    Canary::new("d3-a-stop-from-another-thread-finds-no-run"),
                )
                .and_canary(Canary::new("d3-a-stop-with-nothing-running-stops-the-next"))
                .and_canary(Canary::new("d3-a-time-given-to-a-statement-is-not-told"))
                .and_canary(Canary::new("d3-a-statement-that-took-effect-is-told-as-stopped"))
                .and_canary(Canary::new("d3-a-stop-waits-its-turn-on-the-session"))
                .and_canary(Canary::new("d3-a-stopped-statement-says-its-session-has-ended")),
            )
            .gate(Gate::new(
                "a program that embeds the database is told what it can set, and of no server it does not have",
                Canary::new("d3-a-program-is-told-of-a-server-it-does-not-have"),
            ))
            .gate(
                Gate::new(
                    "a paged backup a program restores seals nothing under a key and nonce of its original's, and a \
                     refused one takes nothing away and tells of no key",
                    Canary::new("d3-a-restored-paged-directory-carries-no-mark"),
                )
                .and_canary(Canary::new("d3-a-restore-clears-whatever-lies-at-its-stage"))
                .and_canary(Canary::new("d3-a-restore-takes-a-database-for-its-stage"))
                .and_canary(Canary::new("d3-two-restores-write-one-stage"))
                .and_canary(Canary::new("d3-a-restore-under-older-keys-says-it-is-whole"))
                .and_canary(Canary::new("d3-a-sealed-backup-that-says-it-is-clear-is-restored"))
                .and_canary(Canary::new("d3-a-sealed-backup-that-says-it-is-clear-is-refused-as-a-bad-file"))
                .and_canary(Canary::new("d3-a-paged-restore-goes-beneath-a-purge"))
                .and_canary(Canary::new("d3-a-refused-restore-says-where-a-key-is-kept")),
            )
            .gate(
                Gate::new(
                    "`restore` given keys takes a backup in the clear only where it is told to, and `verify-backup` says \
                     that they do not prove it",
                    Canary::new("d3-restore-clear-one-is-taken-though-keys-were-given"),
                )
                .and_canary(Canary::new("d3-restore-clear-one-is-refused-where-no-keys-were-given"))
                .and_canary(Canary::new("d3-restore-clear-a-verification-under-keys-is-silent-of-it"))
                .and_canary(Canary::new("d3-restore-clear-one-not-proved-ends-as-a-proved-one"))
                .and_canary(Canary::new("d3-restore-clear-one-not-checked-ends-as-a-checked-one")),
            )
            .gate(
                Gate::new(
                    "a program is told that a sealed backup was authenticated only where its keys were asked",
                    Canary::new("d3-a-backup-nobody-proved-says-it-was"),
                )
                .and_canary(Canary::new("d3-a-backup-in-the-clear-is-taken-for-an-encrypted-databases"))
                .and_canary(Canary::new("d3-a-key-only-a-backups-log-needs-is-not-missed"))
                .and_canary(Canary::new("d3-a-backup-is-written-over-anothers-manifest"))
                .and_canary(Canary::new("d3-backup-keys-an-accepted-backup-is-opened-under-keys-it-has-none-of"))
                .and_canary(Canary::new("d3-backup-keys-a-key-that-cannot-be-had-is-not-told-of"))
                .and_canary(Canary::new("d3-backup-keys-a-restore-is-silent-of-a-key-it-could-not-ask-for"))
                .and_canary(Canary::new("d3-backup-keys-a-backup-is-silent-of-a-key-it-could-not-ask-for"))
                .and_canary(Canary::new("d3-backup-keys-a-lock-on-a-file-taken-away-holds-a-place")),
            )
            .gate(
                Gate::new(
                    "a program's own backup is not a way round the right to one, and no backup fills its volume",
                    Canary::new("d3-a-program-is-not-told-that-a-backup-is-a-right"),
                )
                .and_canary(Canary::new("d3-a-backup-on-demand-leaves-its-volume-nothing")),
            )
            .gate(
                Gate::new(
                    "a copy of the keystore doesn't go out of date without a word: a new key is named as one no older \
                     copy holds, and a start and a gauge count those no verified copy does",
                    Canary::new("d3-a-new-key-is-made-without-a-word"),
                )
                .and_canary(Canary::new("d3-a-verified-copy-is-taken-to-hold-later-keys"))
                .and_canary(Canary::new("d3-backup-keys-one-rings-count-is-anothers"))
                .and_canary(Canary::new("d3-backup-keys-a-key-made-meanwhile-is-taken-for-proven"))
                .and_canary(Canary::new("d3-backup-keys-a-stamp-that-was-cut-is-a-proof"))
                .and_canary(Canary::new("d3-backup-keys-a-stamp-is-written-over-in-its-place"))
                .and_canary(Canary::new("d3-a-start-says-nothing-of-keys-no-copy-holds"))
                .and_canary(Canary::new("d3-a-copy-cut-on-its-way-is-taken-for-whole"))
                .and_canary(Canary::new("d3-one-of-two-keystores-in-an-archive-is-taken")),
            )
            // Connections: the accept loop, the refuser and the readers.
            .sometimes("server.a connection was refused at the cap")
            .sometimes("server.an unauthenticated connection was refused at its cap")
            .sometimes("server.a connection that did not authenticate within its deadline was closed")
            // TLS.
            .sometimes("server.a TLS connection was refused by its handshake")
            .sometimes("server.a TLS connection was refused after its handshake: its client chain admits none")
            .sometimes("server.a resumed TLS session was refused: its client chain no longer verifies")
            .sometimes("server.a TLS reload was refused and the previous certificate kept")
            .sometimes("server.a TLS reload was deferred: the audit trail did not take its record")
            // A boot's at-rest checks.
            .sometimes("server.a data directory whose at-rest marker was deleted was refused")
            // Backups.
            .sometimes("server.a backup of a sealed directory whose manifest carried no MAC was refused")
            .sometimes("server.a backup whose manifest's MAC did not verify was refused")
            // Counted in at_rest.rs.
            .counter("server.refused a data directory whose at-rest marker was deleted")
            .counter("server.key table anchors refused at a check-and-set")
            .counter("server.key table anchors whose column generations the policy keeps in the record")
            // Counted in audit.rs.
            .counter("server.a realm's customer-held key is no longer declared")
            // Counted in memory_reclaim.rs (ledger L-2056).
            .counter("server.a refusal kept: memory rose over its window")
            .counter("server.a realm with a key off its binding was named at a start")
            .counter("server.refused a customer-held key declared for another realm than the one it holds")
            // Counted in backup.rs.
            .counter("backup.sealed manifests that carried no MAC")
            .counter("backup.manifests whose MAC did not verify")
            // Counted in bao.rs.
            .counter("server.certificates issued by OpenBao PKI")
            // Counted in keystore.rs.
            .counter("server.key material zeroed before it was removed")
            // Counted in lib.rs.
            .counter("server.a parallel grant was capped at its realm's share")
            .counter("server.a parallel grant was short of the slots its realm's own statements hold")
            .counter("server.undeclared coordinate refused")
            .counter("server.dropped namespace refused")
            .counter("server.a resolver waited for its graph to be made ready")
            .counter("server.a graph refused a moment ago was refused again at once")
            .counter("server.a dropped graph was opened again where it left off")
            .counter("server.connection refused at the cap")
            .counter("server.connection refused: no peer address")
            .counter("server.connection refused: its socket could not be made blocking")
            .counter("server.unauthenticated connection refused at its cap")
            .counter("server.connection refused: no random connection id")
            .counter("server.connections closed unanswered: they waited past their time")
            .counter("server.connections closed unanswered: their source's share of the refusals waiting is taken")
            .counter("server.connections refused by name")
            .counter("server.connections refused unanswered: they said nothing in time")
            .counter("server.tls connection refused")
            .counter("server.reader parked on backpressure")
            .counter("server.idle read timeout held for a statement running")
            .counter("server.a read a signal interrupted was read again")
            .counter("server.a connection did not authenticate within its deadline")
            .counter("server.write pace given way to a stop")
            // Counted in tls.rs.
            .counter("server.tls resumed session refused: its client chain no longer verifies")
            .counter("server.tls connection refused after its handshake: its client chain admits none")
            .counter("server.tls chain refusal not logged: its source logged one this interval")
            .counter("server.tls configuration reloaded")
            .counter("server.tls reload refused")
            .counter("server.tls revocation list past its next update")
            .counter("server.tls reload given up: the database stopped while its record was waited for")
            .counter("server.tls reload deferred: the audit trail did not take its record")
            .counter("server.tls handshake completed")
            .counter("server.tls client certificate verified")
            .gate(
                Gate::new(
                    "a paged backup holds every record below the head it was cut at, or is no backup; a restore as of a \
                     moment holds every commit up to it, and counts what it holds; and what either writes is durable",
                    Canary::new("d3-backup-whole-a-damaged-log-is-copied-up-to-the-damage"),
                )
                .and_canary(Canary::new("d3-backup-whole-what-the-store-writes-meanwhile-is-damage"))
                .and_canary(Canary::new("d3-backup-whole-a-backup-that-lacks-commits-verifies"))
                .and_canary(Canary::new("d3-backup-whole-a-moment-that-is-whole-is-refused"))
                .and_canary(Canary::new("d3-backup-whole-what-no-beacon-covers-is-cut-without-a-word"))
                .and_canary(Canary::new("d3-backup-whole-a-moment-between-two-beacons-loses-commits"))
                .and_canary(Canary::new("d3-backup-whole-the-segments-directory-is-not-synced")),
            )
            .gate(
                Gate::new(
                    "a scheduled backup that is refused is tried again within the hour, waits for a paged merge and not \
                     for ever, and says why it did not run",
                    Canary::new("d3-backup-rounds-a-refused-one-waits-a-whole-period"),
                )
                .and_canary(Canary::new("d3-backup-rounds-why-the-last-did-not-run-is-not-said"))
                .and_canary(Canary::new("d3-backup-rounds-one-begins-beside-a-merge"))
                .and_canary(Canary::new("d3-backup-rounds-one-waits-for-a-merge-for-ever"))
                .and_canary(Canary::new("d3-backup-rounds-the-oldest-in-the-way-goes-unsaid")),
            )
            .gate(
                Gate::new(
                    "a scheduled round that does not stand is one failure however often it is tried again, and a backup \
                     asked for by hand is left its room by merges from its start to its end",
                    Canary::new("d3-backup-by-hand-a-round-fails-at-every-try"),
                )
                .and_canary(Canary::new("d3-backup-by-hand-merges-do-not-see-a-statements"))
                .and_canary(Canary::new("d3-backup-by-hand-one-that-ended-holds-merges"))
                .and_canary(Canary::new("d3-backup-by-hand-a-round-that-begins-leaves-no-mark")),
            )
            .gate(
                Gate::new(
                    "a paged merge leaves a scheduled backup its room unless it is urgent, and neither waits for the \
                     other without an end",
                    Canary::new("d3-merge-leaves-room-a-round-begins-beside-the-merge-that-came-first"),
                )
                .and_canary(Canary::new("d3-merge-leaves-room-a-backup-that-runs-is-not-seen"))
                .and_canary(Canary::new("d3-merge-leaves-room-one-that-begins-leaves-no-mark"))
                .and_canary(Canary::new("d3-merge-leaves-room-a-round-that-is-due-is-not-seen"))
                .and_canary(Canary::new("d3-merge-leaves-room-a-purge-is-put-off"))
                .and_canary(Canary::new("d3-merge-leaves-room-one-is-put-off-for-ever")),
            )
            .gate(
                Gate::new(
                    "a store that is only read is merged once it holds as many segments as may stay, not at every tick \
                     where there is no room, and a merge cut short leaves the store as it was",
                    Canary::new("d3-the-segment-count-waits-for-a-write"),
                )
                .and_canary(Canary::new("d3-an-idle-stores-merge-is-declined-at-every-tick"))
                .and_canary(Canary::new("d3-a-cut-merges-file-is-left-in-the-directory")),
            )
            .gate(
                Gate::new(
                    "a backup is taken beside its store and its log, and never into the directory of either",
                    Canary::new("d3-backup-beside-a-neighbour-is-taken-for-the-log"),
                )
                .and_canary(Canary::new("d3-backup-beside-one-in-the-logs-own-directory-is-taken"))
                .and_canary(Canary::new("d3-backup-beside-a-place-that-holds-the-store-is-only-called-full"))
                .and_canary(Canary::new("d3-backup-beside-a-way-back-out-of-nothing-is-taken-by-its-name")),
            )
            .gate(
                Gate::new(
                    "the figures of a backup say that records are missing from it, by an exit code of their own, and are \
                     taken for no verification",
                    Canary::new("d3-backup-figures-missing-records-go-unsaid"),
                )
                .and_canary(Canary::new("d3-backup-figures-the-last-backup-asked-for-answers-for-all"))
                .and_canary(Canary::new("d3-backup-figures-a-stopped-backup-has-figures"))
                .and_canary(Canary::new("d3-backup-figures-pass-for-a-verification"))
                .and_canary(Canary::new("d3-backup-figures-the-end-of-a-backup-does-not-tell-its-head")),
            )
            .gate(Gate::new(
                "a stop wakes every thread that waits on a condition of its own, so a host's close waits out no \
                 quiet socket's poll",
                Canary::new("d3-a-stop-leaves-its-wakers-asleep"),
            ))
            .gate(Gate::new(
                "the largest message the operator lets a client send reaches every session the server opens, \
                 raised past the default as well as lowered, and holds for a client once it has logged on \
                 (ledger L-2632)",
                Canary::new("d3-a-raised-message-bound-reaches-no-session"),
            ))
            .gate(Gate::new(
                "a data directory the key table records encrypted is never served with encryption at rest off",
                Canary::new("d3-an-emptied-sealed-directory-is-served-in-the-clear"),
            ))
            .gate(Gate::new(
                "the governor counts as statements' only what the process shows of what they were charged: not \
                 what a builder was charged for in advance and has not made, nor what was charged since its last \
                 reading (ledger L-2622)",
                Canary::new("d3-what-was-charged-and-not-touched-stands-beside-the-pool"),
            ))
            .gate(Gate::new(
                "the block cache's cut step is a 64th of the governed ceiling, 1 MiB at least and 64 MiB at most, \
                 so at a small ceiling a statement that holds little leaves the cache filled and one that needs \
                 its room gets it (ledger L-2534, the image's pre-gate)",
                Canary::new("d3-the-cut-step-is-64-mib-at-every-ceiling"),
            ))
            .gate(Gate::new(
                "the block cache's room is not lent to statements: the pool counts none of it and no sizing cuts \
                 the cache, so a statement past the pool is refused at its own sizing and the cache stays as it \
                 was (ledger L-2534)",
                Canary::new("d3-the-cache-room-is-lent-by-default"),
            ))
            .gate(
                Gate::new(
                    "where no room is lent, the reclaim line refuses the statements past their share before the block \
                     cache moves where they hold all that is past its target together, whatever earlier steps have \
                     yet to show fall; where they hold less, the cache and the rest that costs no rebuild give way \
                     first (ledgers L-2534, L-2625)",
                    Canary::new("d3-the-lines-order-is-the-lent-rooms-without-the-room"),
                )
                .and_canary(Canary::new("d3-the-line-refuses-first-whatever-the-borrowers-hold"))
                .and_canary(Canary::new("d3-the-line-never-refuses-before-the-first-tier"))
                .and_canary(Canary::new("d3-the-line-judges-the-borrowers-by-the-need-less-what-is-pending")),
            )
            .gate(
                Gate::new(
                    "the server stops through its stop path, on a signal or a log's refusal: its trails closed and \
                     its data directory's lock released",
                    Canary::new("d3-a-signal-stops-the-server-where-it-stands"),
                )
                .and_canary(Canary::new("d3-a-latched-log-aborts-the-process")),
            )
            .gate(
                Gate::new(
                    "a data directory exported offline is the whole label at a moment the directory saw, or the \
                     export is refused by name and leaves no file",
                    Canary::new("d3-an-export-beneath-the-history-floor-is-taken"),
                )
                .and_canary(Canary::new("d3-an-export-passes-over-a-node-it-cannot-read")),
            )
            .gate(
                Gate::new(
                    "a change the audit trail refused does not stand on it as made: behind its record stands that it \
                     was not, under its realm, and behind no other",
                    Canary::new("d3-a-change-the-trail-refused-stands-as-made"),
                )
                .and_canary(Canary::new("d3-a-change-recorded-too-late-stands-as-made"))
                .and_canary(Canary::new("d3-a-change-refused-for-its-beacon-stands-as-made"))
                .and_canary(Canary::new("d3-what-was-done-is-called-unmade"))
                .and_canary(Canary::new("d3-a-realm-is-told-of-anothers-refused-change"))
                .and_canary(Canary::new("d3-a-release-the-trail-refused-stands-as-one"))
                .and_canary(Canary::new("d3-a-hold-that-stands-is-told-as-doubtful"))
                .and_canary(Canary::new("d3-refused-changes-are-kept-without-bound"))
                .and_canary(Canary::new("d3-a-commands-refused-record-stands-as-done")),
            )
            .gate(Gate::new(
                "an offline import that ends at a batch it could not make durable says that the batch may be there, \
                 and what is there before it",
                Canary::new("d3-an-import-calls-a-batch-refused-that-may-be-there"),
            ))
            .gate(Gate::new(
                "a key table whose generation OpenBao records is held to its record at the KV mount `[keys] \
                 anchor_mount` names alone, so a copy of a store served elsewhere under a mount of its own is \
                 treated as restored and writes nothing at its source's record",
                Canary::new("d3-a-copy-records-its-table-at-the-sources-place"),
            ))
            .gate(Gate::new(
                "a start that owes the file of its derived bases answers before it writes it: the maintenance \
                 thread writes it once the boot has ended (ledger L-2654)",
                Canary::new("d3-a-start-writes-its-owed-derived-file-before-it-answers"),
            ))
            .gate(Gate::new(
                "a start answers before it builds its fulltext indexes: the working set's thread builds them once \
                 the server serves, before its columns but those asked for (ledger L-2664)",
                Canary::new("d3-a-start-builds-its-fulltext-indexes-before-it-answers"),
            ))
            .gate(Gate::new(
                "a slow statement's line says what it built or waited for of the structures it reads (ledger L-2710)",
                Canary::new("d3-l2710-a-slow-line-does-not-say-what-was-built"),
            ))
            .gate(
                Gate::new(
                    "a slow statement's line says how many blocks it and its helpers read from the disk and how long \
                     that took (ledger L-2782)",
                    Canary::new("d3-l2782-a-slow-line-leaves-the-disk-out"),
                )
                .and_canary(Canary::new("d3-l2782-what-a-helper-read-is-lost-with-it")),
            )
            .gate(
                Gate::new(
                    "a connection the server has closed runs nothing more: its reader hands on nothing it had read \
                     and not handed on, in plaintext or over TLS (ledger L-2769)",
                    Canary::new("d3-l2769-a-closed-connections-reader-hands-on-what-it-read"),
                )
                .and_canary(Canary::new("d3-l2769-a-closed-tls-connections-reader-hands-on-what-it-read")),
            )
            .gate(
                Gate::new(
                    "LOAD CSV opens a regular file of its graph's own folder and nothing a link, a pipe, a second name or \
                     a folder others may write to leads to; it reads to the end the file had, and gives its turn back",
                    Canary::new("d3-a-csv-file-is-opened-through-a-link"),
                )
                .and_canary(Canary::new("d3-a-csv-pipe-is-waited-for"))
                .and_canary(Canary::new("d3-a-csv-file-of-two-names-is-read"))
                .and_canary(Canary::new("d3-a-csv-folder-others-may-write-to-is-read"))
                .and_canary(Canary::new("d3-a-swapped-csv-folder-is-followed"))
                .and_canary(Canary::new("d3-the-logs-directory-may-be-the-csv-folder"))
                .and_canary(Canary::new("d3-every-refused-csv-file-has-a-line"))
                .and_canary(Canary::new("d3-a-csv-file-that-grows-is-read-on"))
                .and_canary(Canary::new("d3-a-refused-csv-file-keeps-its-turn"))
                .and_canary(Canary::new("d3-any-client-reads-the-csv-folder")),
            )
            .gate(
                Gate::new(
                    "memory a statement freed is asked back from the allocator while memory is short and nobody works, \
                     so that it does not stand against the ceiling until the next one, and not for ever",
                    Canary::new("d3-freed-memory-stands-until-the-next-statement"),
                )
                .and_canary(Canary::new("d3-freed-memory-is-asked-for-ever"))
                .and_canary(Canary::new("d3-freed-memory-is-asked-for-beside-a-statement")),
            )
            .gate(
                Gate::new(
                    "what the memory reclaim nets its steps with and leaves room for is read in one place, and its sums \
                     are the same whatever the rest of the process holds in a test of them",
                    Canary::new("d3-a-reclaims-sums-are-read-with-its-neighbours-builds"),
                )
                .and_canary(Canary::new("d3-a-raises-room-is-read-with-its-neighbours-builds"))
                .and_canary(Canary::new("d3-a-servers-reclaim-reads-nothing-beside-it"))
                .and_canary(Canary::new("d3-a-servers-reclaim-takes-nothing-ended-statements-freed"))
                .and_canary(Canary::new("d3-a-servers-reclaim-asks-for-freed-memory-while-others-work")),
            )
            .gate(Gate::new(
                "a connection leaves no thread behind once it has gone",
                Canary::new("d3-a-connection-leaves-a-thread-behind"),
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every counter the server's own paths count is declared by its
    /// registration, as the admin seam's are by its.
    #[test]
    fn every_counter_the_server_seam_counts_is_declared() {
        let declared: std::collections::BTreeSet<&str> = ServerSeam::register().counters().iter().map(|c| c.0).collect();
        let mut counted = std::collections::BTreeSet::new();
        for source in [
            include_str!("lib.rs"),
            include_str!("tls.rs"),
            include_str!("at_rest.rs"),
            include_str!("audit.rs"),
            include_str!("memory_reclaim.rs"),
            include_str!("backup.rs"),
            include_str!("bao.rs"),
            include_str!("keystore.rs"),
        ] {
            // `engram_observe::counted!("…")` ends in the same needle.
            for (at, _) in source.match_indices("counted!(\"") {
                let name = &source[at + "counted!(\"".len()..];
                let name = &name[..name.find('"').unwrap_or(0)];
                if name.starts_with("server.") || name.starts_with("backup.") {
                    counted.insert(name);
                }
            }
        }
        assert!(counted.len() > 30, "the scan found {} counters: the `counted!(\"…\"` shape must have changed", counted.len());
        let undeclared: Vec<&&str> = counted.difference(&declared).collect();
        assert!(undeclared.is_empty(), "the server counts {undeclared:?}, which its registration does not declare");
    }
}
