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
        Registration::new()
            .no_crash_points(
                "the server's own paths refuse and reload and keep nothing on disk between two steps of their own: \
                 a connection, a handshake or a reload refused, or a directory or a backup refused, leaves nothing \
                 half-done; what a boot or a keystore command writes is the store's, the key table's and \
                 administration's, which declare their crash points",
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
                 the server serves, before its columns (ledger L-2664)",
                Canary::new("d3-a-start-builds-its-fulltext-indexes-before-it-answers"),
            ))
            .gate(Gate::new(
                "a slow statement's line says what it built or waited for of the structures it reads (ledger L-2710)",
                Canary::new("d3-l2710-a-slow-line-does-not-say-what-was-built"),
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
