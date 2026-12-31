#![allow(clippy::disallowed_methods)]
//! A key table is one server's, and a restore of it is caught (remediation
//! plan M19, decision D13).
//!
//! The table holds every tenant key's wrapping, every tombstone a shred
//! wrote, and every nonce-stream fence: how far each key's streams have been
//! handed out. Two servers over one table each keep their own fences, so both
//! hand out the same streams; a table put back from an older backup has its
//! fences rewound, so the server hands them out again; and an older table
//! still holds the keys of a tenant shredded since. Every one of those seals
//! two values under one key and one nonce, or brings a deleted tenant back.
//!
//! Each test boots the key ring the way the server and the library do,
//! through `engram_server::audit::open_ring`, but the last, which runs the
//! shipped binary: a column key's generation stays closed after a restore
//! until the key is rotated, and only the server knows the key by its name.
//!
//! Several tests drop a ring and open it again at once while others of this
//! binary start the shipped server. A ring's drop gives its table's lock
//! back whatever copy of the lock's descriptor a process being started still
//! holds (ledger L-2275), so those reopens are asked once, as a program's
//! are.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_crypto::{KeyId, OpenOutcome, Secret};
use engram_cypher::Value;
use engram_key::Realm;
use engram_server::audit::open_ring;
use engram_server::config::{KeySettings, SecurityConfig};
use engram_test_tls::{Stream, pki};

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let d = std::env::temp_dir().join(format!("engram-one-table-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for sub in ["keys", "conf"] {
            std::fs::create_dir_all(d.join(sub)).expect("dir");
        }
        Dirs(d)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// A keystore with its unlock file, as `[keys]` names them.
fn keys(d: &Dirs) -> KeySettings {
    let sec = SecurityConfig::parse(&format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n",
        lit(&d.p("keys/keystore")),
        lit(&d.p("conf/unlock")),
    ))
    .expect("the configuration parses");
    sec.keys.expect("[keys]")
}

const NOW: u64 = 1_000;

#[test]
fn two_servers_sharing_a_key_table_refuse_the_second() {
    let d = Dirs::new("two");
    let k = keys(&d);
    let first = open_ring(&k, None).expect("the first server opens its key table");
    first.provision(Realm(3), NOW).expect("provision");
    let e = open_ring(&k, None)
        .err()
        .expect("a second server over the same key table was let in");
    assert!(
        e.contains("keystore.table") && e.contains("another"),
        "the refusal names the table and why: {e}"
    );
    drop(first);
    let again = open_ring(&k, None).expect("once the first server is gone, the table opens");
    assert_eq!(
        again.current_epoch(Realm(3)).expect("current").0,
        1,
        "and it is the same table"
    );
}

#[test]
fn a_key_table_restored_from_an_older_backup_never_reissues_a_stream() {
    let d = Dirs::new("restore");
    let k = keys(&d);
    let table = d.p("keys/keystore.table");
    let backup = d.p("backup.table");
    let mut handed_out: BTreeSet<(KeyId, u32)> = BTreeSet::new();

    let (env, column) = {
        let ring = open_ring(&k, None).expect("ring");
        ring.provision(Realm(3), NOW).expect("provision");
        let column = ring.create_column_key(Realm(3), NOW).expect("a column key");
        // The backup is taken here; the streams handed out after it are
        // recorded in the live table only.
        std::fs::copy(&table, &backup).expect("the backup");
        let mut s = ring.sealer(Realm(3)).expect("sealer");
        handed_out.insert((s.key_id(), s.stream().0));
        let env = s.seal(&Secret::new(b"sealed after the backup".to_vec()));
        let c = ring.column_sealer(column).expect("column sealer");
        handed_out.insert((c.key_id(), c.stream().0));
        (env, column)
    };

    // The older table is put back over the live one.
    std::fs::copy(&backup, &table).expect("restore the backup");
    let ring = open_ring(&k, None).expect("the restored table opens");
    for _ in 0..3 {
        let s = ring.sealer(Realm(3)).expect("a sealer after the restore");
        assert!(
            handed_out.insert((s.key_id(), s.stream().0)),
            "stream {} under {} was handed out before the restore and again after it",
            s.stream().0,
            s.key_id()
        );
    }
    match ring.column_sealer(column) {
        Ok(c) => assert!(
            handed_out.insert((c.key_id(), c.stream().0)),
            "the column key's stream {} was handed out before the restore and again after it",
            c.stream().0
        ),
        Err(e) => assert!(
            e.to_string().contains("restored"),
            "a column key whose fence was rewound is refused, and says why: {e}"
        ),
    }
    match ring.open(Realm(3), &env, &[]).expect("open") {
        OpenOutcome::Opened(p) => assert_eq!(p.expose(), b"sealed after the backup"),
        other => panic!("a value sealed before the restore no longer opens: {other:?}"),
    }
    let rotated = ring.current_epoch(Realm(3)).expect("current");
    drop(ring);

    // The restore was dealt with once: the next boot is an ordinary one.
    let ring = open_ring(&k, None).expect("the next boot");
    assert_eq!(
        ring.current_epoch(Realm(3)).expect("current"),
        rotated,
        "a boot after the restore was settled rotated the realm again"
    );
}

#[test]
fn a_restored_key_table_never_brings_a_shredded_realm_back() {
    let d = Dirs::new("shred");
    let k = keys(&d);
    let table = d.p("keys/keystore.table");
    let backup = d.p("backup.table");

    let env = {
        let ring = open_ring(&k, None).expect("ring");
        ring.provision(Realm(5), NOW).expect("provision");
        ring.provision(Realm(6), NOW).expect("a neighbour");
        let env = ring
            .sealer(Realm(5))
            .expect("sealer")
            .seal(&Secret::new(b"the shredded tenant's row".to_vec()));
        std::fs::copy(&table, &backup).expect("the backup, from before the shred");
        ring.destroy_realm(Realm(5), NOW).expect("the shred");
        assert!(ring.is_shredded(Realm(5)).expect("shredded"));
        env
    };

    std::fs::copy(&backup, &table).expect("restore the backup from before the shred");
    let ring = open_ring(&k, None).expect("the restored table opens");
    assert!(
        ring.is_shredded(Realm(5)).expect("is_shredded"),
        "a key table restored from before the shred brought realm 5's keys back"
    );
    assert!(
        matches!(ring.open(Realm(5), &env, &[]), Ok(OpenOutcome::Shredded(_))),
        "the shredded tenant's value opens again"
    );
    assert!(
        ring.provision(Realm(5), NOW).is_err_and(|e| e.to_string().contains("was destroyed")),
        "a shredded realm is not provisioned again by asking"
    );
    ring.provision(Realm(6), NOW).expect("THE CONTROL: the neighbour is");
    assert!(
        !ring.is_shredded(Realm(6)).expect("the neighbour"),
        "the neighbour is untouched"
    );
}

/// [`keys`], over a data directory on the same filesystem as the unlock file,
/// as a test's temporary directories are.
fn keys_beside_data(d: &Dirs) -> KeySettings {
    let sec = SecurityConfig::parse(&format!(
        "[keys]
keystore = {}
unlock_file = {}
allow_colocated_unlock = true
",
        lit(&d.p("keys/keystore")),
        lit(&d.p("conf/unlock")),
    ))
    .expect("the configuration parses");
    sec.keys.expect("[keys]")
}

/// A copy of the directory `from` at `to`: every file in it but the key
/// table's lock, which holds nothing, and which a server holding the table
/// keeps locked — a copy made beside a running server leaves it out.
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("dir");
    for e in std::fs::read_dir(from).expect("read the directory") {
        let e = e.expect("an entry");
        if e.file_name().to_string_lossy().ends_with(".lock") {
            continue;
        }
        std::fs::copy(e.path(), to.join(e.file_name())).expect("copy a file");
    }
}

/// A copy of the whole keys directory — the keystore, its table and the
/// table's ledger together — put back over the live one is caught too (the
/// R4 review's F157.b). The ledger records how far the table has got, and a
/// copy that puts an older ledger back with its table moves both back:
/// nothing in the keys directory shows the table is older than the last one
/// the server wrote. The data directory does: it keeps a witness of the
/// table's generation, written at every change, which a copy of the keys
/// directory does not reach. The copy here is taken while a server runs, and
/// the streams it hands out after the copy are in the live table alone; the
/// boot after the restore hands out none of them again, and moves every live
/// realm to a fresh generation.
#[test]
fn a_keys_directory_restored_whole_from_an_older_copy_is_caught() {
    let d = Dirs::new("whole");
    let k = keys_beside_data(&d);
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let mut handed_out: BTreeSet<(KeyId, u32)> = BTreeSet::new();

    let column = {
        let ring = open_ring(&k, Some(&data)).expect("ring");
        ring.provision(Realm(3), NOW).expect("provision");
        ring.provision(Realm(4), NOW).expect("a second tenant");
        ring.create_column_key(Realm(3), NOW).expect("a column key")
    };
    let (env, before) = {
        let ring = open_ring(&k, Some(&data)).expect("the next boot");
        // The copy, of the whole directory, taken while this server runs.
        copy_dir(&d.p("keys"), &d.p("keys-copy"));
        let mut s = ring.sealer(Realm(3)).expect("sealer");
        handed_out.insert((s.key_id(), s.stream().0));
        let env = s.seal(&Secret::new(b"sealed after the copy".to_vec()));
        let c = ring.column_sealer(column).expect("column sealer");
        handed_out.insert((c.key_id(), c.stream().0));
        let before = [Realm(3), Realm(4)].map(|r| ring.current_epoch(r).expect("current"));
        (env, before)
    };

    // The whole directory put back: the keystore, the table and its ledger.
    std::fs::remove_dir_all(d.p("keys")).expect("the live keys directory");
    copy_dir(&d.p("keys-copy"), &d.p("keys"));
    let ring = open_ring(&k, Some(&data)).expect("the restored keys directory opens");
    for _ in 0..3 {
        let s = ring.sealer(Realm(3)).expect("a sealer after the restore");
        assert!(
            handed_out.insert((s.key_id(), s.stream().0)),
            "stream {} under {} was handed out before the restore and again after it",
            s.stream().0,
            s.key_id()
        );
    }
    for (realm, was) in [Realm(3), Realm(4)].into_iter().zip(before) {
        let now = ring.current_epoch(realm).expect("current");
        assert!(
            now > was,
            "realm {} was left on generation {} after its keys directory was put back from an older copy",
            realm.0,
            now.0
        );
    }
    match ring.column_sealer(column) {
        Ok(c) => assert!(
            handed_out.insert((c.key_id(), c.stream().0)),
            "the column key's stream {} was handed out before the restore and again after it",
            c.stream().0
        ),
        Err(e) => assert!(e.to_string().contains("restored"), "a column key whose fence was rewound is refused, and says why: {e}"),
    }
    match ring.open(Realm(3), &env, &[]).expect("open") {
        OpenOutcome::Opened(p) => assert_eq!(p.expose(), b"sealed after the copy"),
        other => panic!("a value sealed before the restore no longer opens: {other:?}"),
    }
    let rotated = ring.current_epoch(Realm(3)).expect("current");
    drop(ring);

    // The restore was dealt with once: the next boot is an ordinary one.
    let ring = open_ring(&k, Some(&data)).expect("the next boot");
    assert_eq!(
        ring.current_epoch(Realm(3)).expect("current"),
        rotated,
        "a boot after the restore was settled rotated the realm again"
    );
}

/// The witness is MACed under the store's integrity key, so a writer to the
/// data directory alone cannot raise the generation it records — which would
/// have every key's fence closed and every realm rotated — nor put any other
/// bytes there. One that does not verify refuses the boot, by name: whether
/// the table was put back cannot be told. Removed, it is written afresh, and
/// the table, which records writing it there, is taken for one that may have
/// been put back — whoever restored the keys directory would remove the
/// witness to hide it — so its realms move to fresh generations.
#[test]
fn a_key_table_witness_that_does_not_verify_refuses_the_boot() {
    let d = Dirs::new("witness");
    let k = keys_beside_data(&d);
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let epoch = {
        let ring = open_ring(&k, Some(&data)).expect("ring");
        ring.provision(Realm(3), NOW).expect("provision");
        ring.current_epoch(Realm(3)).expect("current")
    };
    let witness = data.join(engram_server::at_rest::KEY_TABLE_WITNESS);
    let written = std::fs::read(&witness).expect("the data directory holds the key table's witness");
    let mut raised = written.clone();
    raised[9] ^= 0x40;
    std::fs::write(&witness, &raised).expect("a witness raised by a writer without the keys");
    let refused = open_ring(&k, Some(&data)).err().expect("a witness that does not verify was taken");
    assert!(
        refused.contains("witness") && refused.contains("does not verify") && refused.contains(&witness.display().to_string()),
        "the refusal names the witness and why: {refused}"
    );
    std::fs::remove_file(&witness).expect("the operator removes it");
    let ring = open_ring(&k, Some(&data)).expect("with the witness removed, the boot goes on");
    assert!(
        ring.current_epoch(Realm(3)).expect("current") > epoch,
        "a boot that found the witness its table records writing removed did not take the table for restored"
    );
    drop(ring);
    assert!(std::fs::read(&witness).is_ok_and(|w| w.len() == written.len()), "the witness was not written afresh");
}

/// The data generation `realm`'s key is at in the key table at `table`, read
/// without its lock, as a verifier reads it.
fn generation_in(table: &Path, realm: Realm) -> u32 {
    use engram_crypto::KeyTable;
    let t = engram_keystore::FileKeyTable::open_read_only(table).expect("read the key table");
    t.epochs(realm)
        .expect("its generations")
        .into_iter()
        .filter(|e| *e != engram_crypto::STABLE_EPOCH && !engram_crypto::is_column_epoch(*e))
        .map(|e| e.0)
        .max()
        .expect("a generation")
}

/// `audit quarantine` holds the key table as a server does, and writes under
/// it: the record that names the quarantined chain is sealed under the audit
/// key. So it is held to the witness its data directory keeps, as a boot is
/// (the review of the R4 review's F157.b). Run over a keys directory put back
/// whole from an older copy before any server had booted over it, it found
/// nothing: it sealed its record on the audit key's rewound fence — streams a
/// server had sealed records under since the copy — and moved the table on
/// without writing the witness, which can hide the restore from the next
/// boot. Now it finds the copy, and moves every live realm, the audit key's
/// among them, to a fresh generation before it seals anything; the boot after
/// it is an ordinary one.
#[test]
fn an_audit_quarantine_over_a_keys_directory_put_back_whole_is_held_to_its_witness() {
    use engram_audit::{AUDIT_KEY_REALM, AuditEvent};
    let d = Dirs::new("quarantine");
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let conf = d.p("conf/engram.toml");
    std::fs::write(
        &conf,
        format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n[audit]\ndir = {}\nbeacons = {}\nbeacon_every = 1\n",
            lit(&d.p("keys/keystore")),
            lit(&d.p("conf/unlock")),
            lit(&d.p("audit")),
            lit(&d.p("conf/beacons")),
        ),
    )
    .expect("the configuration");
    let sec = SecurityConfig::load(&conf).expect("the configuration loads");
    let k = sec.keys.clone().expect("[keys]");
    let place = sec.audit_place().expect("the trail's place");
    let table = d.p("keys/keystore.table");
    let boot = |records: u64| {
        let ring = open_ring(&k, Some(&data)).expect("the boot's key ring");
        let boot = engram_server::audit::BootReport {
            source: "test".into(),
            digest: sec.digest(),
            weakened: Vec::new(),
        };
        let trail = engram_server::audit::start(&sec.audit, &place, ring, boot).expect("the trail");
        for i in 0..records {
            trail
                .durable(Realm(3), None, Some(i), AuditEvent::tls_refused(), Duration::from_secs(5))
                .expect("a durable record");
        }
        trail.close();
    };
    boot(2);
    // The copy of the whole keys directory. The next boot seals records
    // under the audit key on streams past the copy's fence.
    copy_dir(&d.p("keys"), &d.p("keys-copy"));
    boot(2);
    let before = generation_in(&table, AUDIT_KEY_REALM);

    // The copy put back, and a chain the quarantine is for: cut short.
    std::fs::remove_dir_all(d.p("keys")).expect("the live keys directory");
    copy_dir(&d.p("keys-copy"), &d.p("keys"));
    let wal = d.p("audit/audit.wal");
    let len = engram_log::Wal::logical_len(&wal).expect("the chain's length");
    let f = std::fs::OpenOptions::new().write(true).open(&wal).expect("open the chain");
    f.set_len(len - 30).expect("cut the chain short");
    drop(f);
    let arg = |p: &Path| p.display().to_string();
    let code = engram_server::audit::command(&[
        "quarantine".into(),
        arg(&d.p("audit")),
        "--config".into(),
        arg(&conf),
        "--data-dir".into(),
        arg(&data),
    ]);
    assert_eq!(code, 0, "the quarantine did not happen");
    assert!(
        generation_in(&table, AUDIT_KEY_REALM) > before,
        "the quarantine sealed under the audit key's generation {before}, whose fence the keys directory put back \
         from an older copy had rewound"
    );

    // The boot after it finds the restore settled, and the new chain stands.
    let after = generation_in(&table, AUDIT_KEY_REALM);
    boot(1);
    assert_eq!(
        generation_in(&table, AUDIT_KEY_REALM),
        after,
        "the boot after the quarantine took the keys directory for one put back again"
    );
}

/// [`an_audit_quarantine_over_a_keys_directory_put_back_whole_is_held_to_its_witness`],
/// told no data directory (the P-keyring follow-up): with `[audit] dir`
/// outside the data directory and no `--data-dir`, the quarantine could not
/// tell where the witness was, held the table to none, and sealed its record
/// on the audit key's rewound fence. The table records each witness it has
/// written, so a command told no data directory holds it to those.
#[test]
fn an_audit_quarantine_told_no_data_directory_is_held_to_the_witness_its_table_records() {
    use engram_audit::{AUDIT_KEY_REALM, AuditEvent};
    let d = Dirs::new("quarantine-no-data");
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let conf = d.p("conf/engram.toml");
    std::fs::write(
        &conf,
        format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n[audit]\ndir = {}\nbeacons = {}\nbeacon_every = 1\n",
            lit(&d.p("keys/keystore")),
            lit(&d.p("conf/unlock")),
            lit(&d.p("audit")),
            lit(&d.p("conf/beacons")),
        ),
    )
    .expect("the configuration");
    let sec = SecurityConfig::load(&conf).expect("the configuration loads");
    let k = sec.keys.clone().expect("[keys]");
    let place = sec.audit_place().expect("the trail's place");
    let table = d.p("keys/keystore.table");
    let boot = |records: u64| {
        let ring = open_ring(&k, Some(&data)).expect("the boot's key ring");
        let boot = engram_server::audit::BootReport {
            source: "test".into(),
            digest: sec.digest(),
            weakened: Vec::new(),
        };
        let trail = engram_server::audit::start(&sec.audit, &place, ring, boot).expect("the trail");
        for i in 0..records {
            trail
                .durable(Realm(3), None, Some(i), AuditEvent::tls_refused(), Duration::from_secs(5))
                .expect("a durable record");
        }
        trail.close();
    };
    boot(2);
    copy_dir(&d.p("keys"), &d.p("keys-copy"));
    boot(2);
    let before = generation_in(&table, AUDIT_KEY_REALM);
    std::fs::remove_dir_all(d.p("keys")).expect("the live keys directory");
    copy_dir(&d.p("keys-copy"), &d.p("keys"));
    let wal = d.p("audit/audit.wal");
    let len = engram_log::Wal::logical_len(&wal).expect("the chain's length");
    let f = std::fs::OpenOptions::new().write(true).open(&wal).expect("open the chain");
    f.set_len(len - 30).expect("cut the chain short");
    drop(f);
    let arg = |p: &Path| p.display().to_string();
    let code = engram_server::audit::command(&["quarantine".into(), arg(&d.p("audit")), "--config".into(), arg(&conf)]);
    assert_eq!(code, 0, "the quarantine did not happen");
    assert!(
        generation_in(&table, AUDIT_KEY_REALM) > before,
        "the quarantine, told no data directory, sealed under the audit key's generation {before}, whose fence the \
         keys directory put back from an older copy had rewound"
    );
}

/// How many records the audit chain at `wal` holds.
fn records_in(wal: &Path) -> usize {
    engram_log::Wal::open_anchored(wal).expect("read the chain").1.len()
}

/// `open-export` and the keystore's ceremonies hold the key table as a server
/// does, and seal under it: each puts its act on the audit record, under the
/// audit key. So each is held to the witness its data directory keeps, as a
/// boot and an audit quarantine are (the review of the R4 review's F157.b).
/// Run with `--data-dir` over a keys directory put back whole from an older
/// copy, each found nothing: it sealed its record on the audit key's rewound
/// fence — streams a server had sealed records under since the copy. Now
/// `open-export` finds the copy and moves every live realm, the audit key's
/// among them, to a fresh generation before it seals anything. A ceremony,
/// which registers no tenant's own custodian and so moves no realm, refuses
/// by name and seals nothing; once a boot has moved them, it runs.
#[test]
fn an_open_export_or_a_ceremony_over_a_keys_directory_put_back_whole_is_held_to_its_witness() {
    use engram_audit::{AUDIT_KEY_REALM, AuditEvent};
    use engram_graph::export::{ExportFile, ExportFormat, ExportOf};
    use engram_key::Namespace;
    let d = Dirs::new("offline");
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("the data directory");
    let conf = d.p("conf/engram.toml");
    std::fs::write(
        &conf,
        format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n[audit]\ndir = {}\nbeacons = {}\n\
             beacon_every = 1\n\n[export]\ndir = {}\n",
            lit(&d.p("keys/keystore")),
            lit(&d.p("conf/unlock")),
            lit(&d.p("audit")),
            lit(&d.p("conf/beacons")),
            lit(&d.p("exports")),
        ),
    )
    .expect("the configuration");
    let sec = SecurityConfig::load(&conf).expect("the configuration loads");
    let k = sec.keys.clone().expect("[keys]");
    let place = sec.audit_place().expect("the trail's place");
    let (table, wal) = (d.p("keys/keystore.table"), d.p("audit/audit.wal"));
    let boot = |records: u64| {
        let ring = open_ring(&k, Some(&data)).expect("the boot's key ring");
        let boot = engram_server::audit::BootReport {
            source: "test".into(),
            digest: sec.digest(),
            weakened: Vec::new(),
        };
        let trail = engram_server::audit::start(&sec.audit, &place, ring, boot).expect("the trail");
        for i in 0..records {
            trail
                .durable(Realm(3), None, Some(i), AuditEvent::tls_refused(), Duration::from_secs(5))
                .expect("a durable record");
        }
        trail.close();
    };
    // A sealed export of realm 3's graph, as `engram.export.file` writes one.
    {
        let ring = open_ring(&k, Some(&data)).expect("ring");
        ring.provision(Realm(3), NOW).expect("provision");
        let at_rest = engram_store::AtRest::new(ring, std::sync::Arc::new(|| NOW));
        let sink = engram_server::export::sink_for(Some(&sec), Some(at_rest))
            .expect("the export directory")
            .expect("a sink for [export] dir");
        let mut w = sink
            .create(&ExportFile {
                realm: Realm(3),
                ns: Namespace(1),
                label: "Person",
                of: ExportOf::Nodes,
                name: "people.export",
                cleartext: false,
                format: ExportFormat::JsonLines,
                properties: &[],
                named: false,
                decrypted: &[],
                withheld: &[],
            })
            .expect("a sealed export");
        w.record(br#"{"id":1,"labels":["Person"],"properties":{}}"#).expect("a node");
        w.finish(1).expect("the export's end");
    }
    let arg = |p: &Path| p.display().to_string();
    let config_and_data = ["--config".to_string(), arg(&conf), "--data-dir".to_string(), arg(&data)];

    // open-export, over a copy of the whole keys directory put back after a
    // boot sealed records under the audit key past the copy's fence.
    boot(1);
    copy_dir(&d.p("keys"), &d.p("keys-copy"));
    boot(2);
    let before = generation_in(&table, AUDIT_KEY_REALM);
    std::fs::remove_dir_all(d.p("keys")).expect("the live keys directory");
    copy_dir(&d.p("keys-copy"), &d.p("keys"));
    engram_keystore::create_dir_owner_only(&d.p("mine")).expect("an owner-only directory");
    let opened = d.p("mine/opened.jsonl");
    let mut args = vec![arg(&d.p("exports/3/1/people.export"))];
    args.extend(config_and_data.iter().cloned());
    args.extend(["--out".to_string(), arg(&opened)]);
    assert_eq!(engram_server::export::command_open(&args), 0, "the export did not open");
    assert!(std::fs::read(&opened).is_ok_and(|o| !o.is_empty()), "open-export wrote nothing");
    assert!(
        generation_in(&table, AUDIT_KEY_REALM) > before,
        "open-export sealed its record under the audit key's generation {before}, whose fence the keys directory \
         put back from an older copy had rewound"
    );
    let after = generation_in(&table, AUDIT_KEY_REALM);
    boot(1);
    assert_eq!(
        generation_in(&table, AUDIT_KEY_REALM),
        after,
        "the boot after open-export took the keys directory for one put back again"
    );

    // rotate-root, likewise: refused, and nothing sealed.
    std::fs::remove_dir_all(d.p("keys-copy")).expect("the first copy");
    copy_dir(&d.p("keys"), &d.p("keys-copy"));
    boot(2);
    std::fs::remove_dir_all(d.p("keys")).expect("the live keys directory");
    copy_dir(&d.p("keys-copy"), &d.p("keys"));
    let chain = records_in(&wal);
    let mut rotate = vec!["rotate-root".to_string()];
    rotate.extend(config_and_data.iter().cloned());
    assert_eq!(
        engram_server::keystore::command(&rotate),
        1,
        "keystore rotate-root ran over a keys directory put back from an older copy, and sealed its record on \
         the audit key's rewound fence"
    );
    assert_eq!(records_in(&wal), chain, "the refused ceremony put a record on the chain");
    // A boot moves the realms to fresh generations; the ceremony then runs.
    boot(0);
    let chain = records_in(&wal);
    assert_eq!(engram_server::keystore::command(&rotate), 0, "rotate-root after the boot that settled the restore");
    assert!(records_in(&wal) > chain, "the rotation is not on the record");
}

// ─── The shipped binary ─────────────────────────────────────────────────────

/// A data directory beside its keys (`DATA.keys/`, as a server with no
/// `[keys]` makes them), and the configuration of realm 7's administrator
/// and one member.
struct Served(PathBuf);

impl Served {
    fn new(tag: &str) -> Served {
        let root = std::env::temp_dir().join(format!("engram-one-table-bin-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data")).expect("dir");
        std::fs::create_dir_all(root.join("secrets")).expect("dir");
        Served(root)
    }
    fn data(&self) -> PathBuf {
        self.0.join("data")
    }
    fn table(&self) -> PathBuf {
        self.0.join("data.keys").join("keystore.table")
    }
    /// The server serves TLS, as a deployment does, and `tad` administers
    /// over it with `admin_step_up` off.
    fn config(&self) -> PathBuf {
        self.config_with("")
    }
    /// [`Served::config`], with `rest` — sections of its own — in it too.
    fn config_with(&self, rest: &str) -> PathBuf {
        let mut text = format!(
            "[auth]\nadmin_step_up = false\n\n{}\n{rest}\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
            pki().tls_section()
        );
        for (who, roles) in [("tad", "[\"tenant_admin:7\"]"), ("alice", "[]")] {
            let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
                .expect("hash");
            let p = self.0.join("secrets").join(format!("{who}.phc"));
            std::fs::write(&p, format!("{phc}\n")).expect("write");
            text.push_str(&format!(
                "[[auth.local]]\nsubject = \"{who}\"\nverifier = 'file:{}'\nrealms = [7]\nroles = {roles}\n",
                p.display()
            ));
        }
        let p = self.0.join("engram.toml");
        std::fs::write(&p, text).expect("write");
        p
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A running server and what it says on stderr.
struct Server {
    child: Child,
    lines: Receiver<String>,
    said: Vec<String>,
    addr: SocketAddr,
}

impl Server {
    fn start(config: &Path, data: &Path) -> Server {
        // The operator step after a kill: the dead server's lock.
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(data)
            .arg("--config")
            .arg(config)
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let (tx, lines) = channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let mut s = Server {
            child,
            lines,
            said: Vec::new(),
            addr: "127.0.0.1:1".parse().expect("addr"),
        };
        let line = s.wait_for("listening on", Duration::from_secs(60));
        let addr = line.rsplit("://").next().expect("an address").trim();
        s.addr = addr.parse().expect("the listening address");
        s
    }

    /// The first line it has said, or says within `within`, containing
    /// `needle`.
    fn wait_for(&mut self, needle: &str, within: Duration) -> String {
        if let Some(l) = self.said.iter().find(|l| l.contains(needle)) {
            return l.clone();
        }
        let deadline = Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(l) => {
                    self.said.push(l.clone());
                    if l.contains(needle) {
                        return l;
                    }
                }
                Err(_) => {
                    let _ = self.child.kill();
                    panic!("the server never said {needle:?}:\n{}", self.said.join("\n"));
                }
            }
        }
    }

    /// Every line it has said so far, and what it says within `within`.
    fn said_by(&mut self, within: Duration) -> Vec<String> {
        let deadline = Instant::now() + within;
        while let Ok(l) = self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            self.said.push(l);
        }
        self.said.clone()
    }
}

impl Drop for Server {
    /// A failing test never leaves a server running.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn read_one(sock: &mut impl Read) -> (u8, Vec<Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return (tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect());
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A session of `who`, logged on. The server serves its first session only
/// once its boot is done, when it says it listens, and a boot refused after
/// the bind exits without saying it: so a session opened after a start is
/// also the end of that boot, and of everything the boot said.
/// [`Server::start`] waits for the line; the TLS handshake is still tried
/// again, and the first read still waits, as long as a boot may take, a
/// second check that costs nothing once the boot is done.
fn session(addr: SocketAddr, who: &str) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut sock);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// RUN + PULL: `Ok(records)`, or `Err` with the failure, the session reset
/// after it.
fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    let failure = if tag == 0x70 {
        let mut rows = Vec::new();
        loop {
            let (tag, f) = read_one(sock);
            match tag {
                0x71 => rows.push(match f.into_iter().next() {
                    Some(Value::List(l)) => l.to_vec(),
                    other => panic!("a record that is not a list: {other:?}"),
                }),
                0x70 => return Ok(rows),
                0x7F => break f,
                other => panic!("unexpected 0x{other:02X} while pulling {q}"),
            }
        }
    } else {
        assert_eq!(read_one(sock).0, 0x7E, "PULL after a failure is IGNORED");
        f
    };
    sock.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_one(sock).0, 0x70, "RESET");
    Err(format!("{failure:?}"))
}

fn ok(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    run(sock, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// What SHOW ENCRYPTED PROPERTIES says of `salary` under `key_closed`.
fn salary_key_closed(tad: &mut Stream) -> Value {
    let listed = ok(tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
    let row = listed
        .iter()
        .find(|r| r.get(1) == Some(&s("salary")))
        .unwrap_or_else(|| panic!("salary is not listed: {listed:?}"));
    row.get(9).cloned().unwrap_or_else(|| panic!("the listing has no key_closed column: {row:?}"))
}

/// What SHOW ENCRYPTED PROPERTIES says of `salary` under `generations_lost`.
fn salary_generations_lost(tad: &mut Stream) -> Value {
    let listed = ok(tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
    let row = listed
        .iter()
        .find(|r| r.get(1) == Some(&s("salary")))
        .unwrap_or_else(|| panic!("salary is not listed: {listed:?}"));
    row.get(10).cloned().unwrap_or_else(|| panic!("the listing has no generations_lost column: {row:?}"))
}

fn salaries(alice: &mut Stream) -> Vec<Value> {
    ok(alice, "MATCH (n:P) RETURN n.salary ORDER BY n.name").into_iter().map(|r| r[0].clone()).collect()
}

const CLOSED: &str = "column key hr of graph 7/1 seals nothing more";
const REMEDY: &str = "ROTATE COLUMN KEY hr ON GRAPH 7/1";

/// A key table put back from an older copy closes every key it holds; the
/// boot moves each realm's data to a fresh generation, and leaves a column
/// key closed, its properties' writes refused, until its administrator
/// rotates it (remediation plan M19). Only the server knows the key by its
/// name, so it names it — at the boot, and in SHOW ENCRYPTED PROPERTIES —
/// with the statement that opens it again; and once rotated, the column
/// seals again and every value sealed before opens.
#[test]
fn a_column_key_closed_by_a_detected_restore_is_reported_and_reopened_by_its_rotation() {
    let d = Served::new("column");
    let config = d.config();
    let backup = d.0.join("backup.table");

    let srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT READ ON REALM 7 TO payroll",
        "GRANT WRITE ON REALM 7 TO payroll",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll",
        "GRANT ROLE payroll TO USER 'alice'",
        "CREATE COLUMN KEY hr ON GRAPH 7/1",
        "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr",
    ] {
        ok(&mut tad, q);
    }
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'ann', salary: 'sealed before the backup'})");
    assert_eq!(salary_key_closed(&mut tad), Value::Null, "an ordinary key is not closed");
    assert_eq!(salary_generations_lost(&mut tad), Value::Null, "an ordinary key lost no generation");
    drop(srv);

    // The backup is taken here. The next server reserves the column key's
    // streams past it, in the live table only.
    std::fs::copy(d.table(), &backup).expect("the backup");
    let srv = Server::start(&config, &d.data());
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'bob', salary: 'sealed after the backup'})");
    drop(srv);

    // The older table is put back, its ledger kept.
    std::fs::copy(&backup, d.table()).expect("restore the backup");
    let mut srv = Server::start(&config, &d.data());
    // Served once the boot is over: what it said is all said by now.
    let mut tad = session(srv.addr, "tad");
    let line = srv.wait_for(CLOSED, Duration::from_secs(10));
    assert!(line.contains(REMEDY), "the boot names the closed key and not what opens it: {line}");
    match salary_key_closed(&mut tad) {
        Value::Str(said) => assert!(said.contains(REMEDY), "the listing names no remedy: {said}"),
        other => panic!("SHOW ENCRYPTED PROPERTIES does not say the key is closed: {other:?}"),
    }
    let mut alice = session(srv.addr, "alice");
    let refused = run(&mut alice, "CREATE (:P {name: 'cat', salary: 'refused'})")
        .expect_err("a write sealed under the closed key was accepted");
    // Refused by name, and not as an outage: a driver retries a transient
    // error, and a closed key is closed again at every retry.
    assert!(
        refused.contains("Neo.ClientError.Statement.ExecutionFailed")
            && refused.contains("restored")
            && refused.contains("ROTATE COLUMN KEY"),
        "the refusal says why, and what opens the key: {refused}"
    );
    assert_eq!(
        salaries(&mut alice),
        vec![s("sealed before the backup"), s("sealed after the backup")],
        "a value sealed before the restore opens"
    );

    // The rotation the boot named opens the column again.
    ok(&mut tad, REMEDY);
    assert_eq!(salary_key_closed(&mut tad), Value::Null, "a rotated key is still listed closed");
    ok(&mut alice, "CREATE (:P {name: 'cat', salary: 'sealed after the rotation'})");
    assert_eq!(
        salaries(&mut alice),
        vec![s("sealed before the backup"), s("sealed after the backup"), s("sealed after the rotation")]
    );
    drop(srv);

    // And the next boot names nothing: asked once that boot is over, and the
    // listing that reads the same ring says the key seals.
    let mut srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    assert_eq!(salary_key_closed(&mut tad), Value::Null, "a rotated key is listed closed after a restart");
    let said = srv.said_by(Duration::from_secs(1));
    assert!(!said.iter().any(|l| l.contains(CLOSED)), "a rotated key was named closed at the next boot: {said:?}");
}

/// The generation of column key `hr` a rotation by `tad` made.
fn rotated(tad: &mut Stream) -> i64 {
    match ok(tad, REMEDY).first().and_then(|r| r.get(1)) {
        Some(Value::Int(g)) => *g,
        other => panic!("the rotation names no generation: {other:?}"),
    }
}

/// A rotation made after the key table's copy was taken gave the column key
/// a generation the restored table does not hold at all (remediation plan
/// M19): nothing is sealed under it again, and what was sealed under it does
/// not open. The boot and SHOW ENCRYPTED PROPERTIES name it lost, with the
/// rotation that opens the key; a write is refused by name, not as an outage
/// a driver retries; the values under the generations the table holds open;
/// and the rotation makes a generation past the lost one, never the lost one
/// again — which another column key of the realm could take, so that a drop
/// of one destroyed the other's.
#[test]
fn a_column_key_rotated_after_the_backup_is_named_at_the_restore_boot() {
    let d = Served::new("lost");
    let config = d.config();
    let backup = d.0.join("backup.table");

    let srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT READ ON REALM 7 TO payroll",
        "GRANT WRITE ON REALM 7 TO payroll",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll",
        "GRANT ROLE payroll TO USER 'alice'",
        "CREATE COLUMN KEY hr ON GRAPH 7/1",
        "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr",
    ] {
        ok(&mut tad, q);
    }
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'ann', salary: 'sealed before the backup'})");
    drop(srv);

    // The backup is taken here, and the key rotated after it: its new
    // generation is in the live table only.
    std::fs::copy(d.table(), &backup).expect("the backup");
    let srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    let lost = rotated(&mut tad);
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'bob', salary: 'sealed under the lost generation'})");
    drop(srv);

    std::fs::copy(&backup, d.table()).expect("restore the backup");
    let mut srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    let line = srv.wait_for(CLOSED, Duration::from_secs(10));
    assert!(
        line.contains(&format!("generation {lost}")) && line.contains("lost") && line.contains(REMEDY),
        "the boot names the lost generation and what opens the key: {line}"
    );
    match salary_key_closed(&mut tad) {
        Value::Str(said) => assert!(
            said.contains(&format!("generation {lost}")) && said.contains("lost") && said.contains(REMEDY),
            "the listing names the lost generation and what opens the key: {said}"
        ),
        other => panic!("SHOW ENCRYPTED PROPERTIES does not say the key is lost: {other:?}"),
    }
    let mut alice = session(srv.addr, "alice");
    let refused = run(&mut alice, "CREATE (:P {name: 'cat', salary: 'refused'})")
        .expect_err("a write sealed under a generation the key table does not hold was accepted");
    assert!(
        refused.contains("Neo.ClientError.Statement.ExecutionFailed")
            && refused.contains("restored")
            && refused.contains("ROTATE COLUMN KEY"),
        "the refusal says why, and what opens the key: {refused}"
    );
    assert_eq!(
        salaries(&mut alice),
        vec![s("sealed before the backup"), Value::Null],
        "a value under a generation the table holds opens, and one under the lost generation reads as absent"
    );

    // The rotation the boot named opens the column, under a generation no
    // value was sealed under.
    let fresh = rotated(&mut tad);
    assert!(fresh > lost, "the rotation made generation {fresh} again, which values were sealed under (lost {lost})");
    assert_eq!(salary_key_closed(&mut tad), Value::Null, "a rotated key is still listed closed");
    ok(&mut alice, "CREATE (:P {name: 'cat', salary: 'sealed after the rotation'})");
    assert_eq!(
        salaries(&mut alice),
        vec![s("sealed before the backup"), Value::Null, s("sealed after the rotation")]
    );
    // The lost generation stays in the key, so its id is never made again,
    // and the listing still says what it holds once the key seals again:
    // values that read as absent (the M18+M19 review's follow-up). Before,
    // the rotation that opened the key took the only word of it away.
    match salary_generations_lost(&mut tad) {
        Value::Str(said) => assert!(
            said.contains(&format!("generation {lost}")) && said.contains("absent"),
            "the listing does not name the lost generation, or what reads under it: {said}"
        ),
        other => panic!("SHOW ENCRYPTED PROPERTIES no longer names the lost generation once the key was rotated: {other:?}"),
    }
}

/// `engram-server COMMAND ARGS…`, which must succeed: what it said.
fn command(args: &[&std::ffi::OsStr]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_engram-server")).args(args).output().expect("run the server's command");
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{args:?} failed: {said}");
    said
}

/// One key table serves every data directory booted with the same `[keys]`:
/// a backup restored into a new directory is served only with the keys it
/// was taken under (durability.md), and its catalogue is the one as of the
/// backup. A column key rotated after the backup has a generation that
/// catalogue does not name — and the directory the backup was taken of
/// does, with the values sealed under it. The restored directory's first
/// boot destroyed every live column generation its own catalogue named
/// nowhere (L-1795), that one among them: the original directory's values
/// under it stopped opening, and so did every backup taken after it. A boot
/// destroys only a generation a column statement of its own directory made
/// and its catalogue does not name; the newer generation stays live, and the
/// original directory reads its values after the restored copy has served.
#[test]
fn a_directory_restored_from_before_a_rotation_leaves_the_newer_generation_live() {
    let d = Served::new("restored-copy");
    for (sub, what) in [("conf", "the unlock file's directory"), ("keys", "the keystore's directory")] {
        std::fs::create_dir_all(d.0.join(sub)).expect(what);
    }
    let config = d.config_with(&format!(
        "[keys]\nkeystore = '{}'\nunlock_file = '{}'\nallow_colocated_unlock = true\n",
        d.0.join("keys").join("keystore").display(),
        d.0.join("conf").join("unlock").display()
    ));
    let (backup, restored) = (d.0.join("before-the-rotation.wal"), d.0.join("restored"));

    let srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT READ ON REALM 7 TO payroll",
        "GRANT WRITE ON REALM 7 TO payroll",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll",
        "GRANT ROLE payroll TO USER 'alice'",
        "CREATE COLUMN KEY hr ON GRAPH 7/1",
        "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr",
    ] {
        ok(&mut tad, q);
    }
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'ann', salary: 'sealed before the backup'})");
    drop(srv);
    command(&[
        "backup".as_ref(),
        "--data-dir".as_ref(),
        d.data().as_os_str(),
        "--out".as_ref(),
        backup.as_os_str(),
        "--config".as_ref(),
        config.as_os_str(),
    ]);

    // The key rotated after the backup, and a value sealed under its new
    // generation, which the backup's catalogue does not name.
    let srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    let newer = rotated(&mut tad);
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'bob', salary: 'sealed under the newer generation'})");
    drop(srv);

    // The backup restored into a directory of its own, and served with the
    // same keys. What the restored boot finishes once it is served is done
    // within moments; a boot that destroyed the newer generation said so.
    command(&[
        "restore".as_ref(),
        "--from".as_ref(),
        backup.as_os_str(),
        "--data-dir".as_ref(),
        restored.as_os_str(),
        "--config".as_ref(),
        config.as_os_str(),
    ]);
    let mut srv = Server::start(&config, &restored);
    let mut alice = session(srv.addr, "alice");
    assert_eq!(salaries(&mut alice), vec![s("sealed before the backup")], "the restored directory reads what it was restored with");
    let said = srv.said_by(Duration::from_secs(5));
    let destroyed: Vec<&String> = said.iter().filter(|l| l.contains("destroyed") && l.contains("column key")).collect();
    assert!(
        destroyed.is_empty(),
        "the restored directory's boot destroyed column key generations (the newer is {newer}): {destroyed:?}"
    );
    drop(srv);

    // The original directory still reads every value, the newer
    // generation's among them.
    let srv = Server::start(&config, &d.data());
    let mut alice = session(srv.addr, "alice");
    assert_eq!(
        salaries(&mut alice),
        vec![s("sealed before the backup"), s("sealed under the newer generation")],
        "a value sealed under generation {newer}, made after the backup, no longer opens in the directory the backup was taken of once the restored copy had booted"
    );
}

// ─── A machine lost, and restored (L-2613) ──────────────────────────────────

impl Server {
    /// [`Server::start`] over a paged directory, which `BACKUP STORE` backs up
    /// while the server serves it.
    fn start_paged(config: &Path, paged: &Path) -> Server {
        let _ = std::fs::remove_file(paged.join(engram_store::dirlock::LOCK_FILE));
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--paged-dir")
            .arg(paged)
            // The test's volume is whatever it is.
            .args(["--backup-reserve-mb", "0"])
            .arg("--config")
            .arg(config)
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let (tx, lines) = channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let mut s = Server {
            child,
            lines,
            said: Vec::new(),
            addr: "127.0.0.1:1".parse().expect("addr"),
        };
        let line = s.wait_for("listening on", Duration::from_secs(60));
        let addr = line.rsplit("://").next().expect("an address").trim();
        s.addr = addr.parse().expect("the listening address");
        s
    }

    /// The line the start said, before it listened, that moved realms to
    /// fresh keys, if it said one.
    fn moved(&self) -> Option<&String> {
        self.said.iter().find(|l| l.contains("moved to a fresh generation before anything was sealed"))
    }
}

/// [`Served::config_with`], the keys in a directory of their own (`keys/`,
/// which a lost machine takes with it), and `sam`, the server's
/// administrator, who backs the store up.
fn lost_machine_config(d: &Served) -> PathBuf {
    for sub in ["conf", "keys"] {
        std::fs::create_dir_all(d.0.join(sub)).expect("a directory");
    }
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let sam = d.0.join("secrets").join("sam.phc");
    std::fs::write(&sam, format!("{phc}\n")).expect("write");
    d.config_with(&format!(
        "[keys]\nkeystore = '{}'\nunlock_file = '{}'\nallow_colocated_unlock = true\n\n\
         [[auth.local]]\nsubject = \"sam\"\nverifier = 'file:{}'\nrealms = []\nroles = [\"server_admin\"]\n",
        d.0.join("keys").join("keystore").display(),
        d.0.join("conf").join("unlock").display(),
        sam.display()
    ))
}

/// `BACKUP STORE TO 'dest'`, by the server's administrator, waited for until
/// it has finished.
fn back_up(addr: SocketAddr, dest: &Path) {
    // Forward slashes: a Cypher string takes a backslash as an escape, and
    // Windows takes either.
    let named = dest.display().to_string().replace('\\', "/");
    let mut sam = session(addr, "sam");
    let rows = ok(&mut sam, &format!("BACKUP STORE TO '{named}'"));
    assert_eq!(rows.first().and_then(|r| r.get(1)), Some(&s("started")), "{rows:?}");
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let shown = ok(&mut sam, "SHOW BACKUP");
        if shown.len() == 1 && shown[0].get(1) != Some(&s("running")) {
            assert_eq!(shown[0].get(1), Some(&s("finished")), "the backup did not finish: {shown:?}");
            return;
        }
        assert!(Instant::now() < deadline, "the backup did not end: {shown:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Realm 7's graph, a payroll role over it, and its salaries encrypted under
/// a column key of its own.
fn payroll(addr: SocketAddr) {
    let mut tad = session(addr, "tad");
    for q in [
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT READ ON REALM 7 TO payroll",
        "GRANT WRITE ON REALM 7 TO payroll",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll",
        "GRANT ROLE payroll TO USER 'alice'",
        "CREATE COLUMN KEY hr ON GRAPH 7/1",
        "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr",
    ] {
        ok(&mut tad, q);
    }
}

/// The road everyone takes once a machine is lost (L-2613): its data comes
/// back from `BACKUP STORE`, and its keys from the owner's copy — the
/// keystore and its table, kept as the book says, without the table's ledger,
/// which is the running server's own — taken before the lost server's last
/// writes, so its fences are below streams the lost server sealed on. A table
/// found with no ledger beside it is taken for one put back: the first start
/// moves every live realm to a fresh generation before anything is sealed,
/// so no key seals on a stream it sealed on before; a column's key stays
/// closed, its writes refused by name, until it is rotated; and everything
/// the backup holds opens.
#[test]
fn a_machine_restored_from_its_backup_and_the_owners_copy_of_the_keys_seals_on_no_stream_again() {
    let d = Served::new("lost-machine");
    let config = lost_machine_config(&d);
    let (paged, keys, copy, backup) = (d.0.join("paged"), d.0.join("keys"), d.0.join("owners-copy"), d.0.join("backup"));

    let srv = Server::start_paged(&config, &paged);
    payroll(srv.addr);
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'ann', salary: 'sealed before the copy'})");
    drop(srv);
    // The owner's copy: the keystore and its table.
    std::fs::create_dir_all(&copy).expect("the copy's directory");
    for name in ["keystore", "keystore.table"] {
        std::fs::copy(keys.join(name), copy.join(name)).expect("the owner's copy");
    }
    let copied = generation_in(&copy.join("keystore.table"), Realm(7));

    // The server goes on past the copy, on streams above its fences, and its
    // store is backed up while it serves.
    let srv = Server::start_paged(&config, &paged);
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'bob', salary: 'sealed after the copy'})");
    back_up(srv.addr, &backup);
    drop(srv);
    assert_eq!(
        generation_in(&keys.join("keystore.table"), Realm(7)),
        copied,
        "realm 7 was rotated after the copy: the generations below would not show a stream handed out again"
    );

    // The machine is lost, its data and its keys with it. The keys come back
    // from the owner's copy, and the data from the backup.
    std::fs::remove_dir_all(&paged).expect("the data, lost");
    std::fs::remove_dir_all(&keys).expect("the keys, lost");
    std::fs::create_dir_all(&keys).expect("a keys directory");
    for name in ["keystore", "keystore.table"] {
        std::fs::copy(copy.join(name), keys.join(name)).expect("the owner's copy, put back");
    }
    command(&[
        "restore".as_ref(),
        "--from".as_ref(),
        backup.as_os_str(),
        "--paged-dir".as_ref(),
        paged.as_os_str(),
        "--config".as_ref(),
        config.as_os_str(),
    ]);

    let srv = Server::start_paged(&config, &paged);
    let moved = srv
        .moved()
        .unwrap_or_else(|| panic!("the restored start moved no realm to a fresh key:\n{}", srv.said.join("\n")))
        .clone();
    assert!(moved.contains("realm 7 to generation"), "realm 7 was not moved: {moved}");
    let now = generation_in(&keys.join("keystore.table"), Realm(7));
    assert!(now > copied, "realm 7 seals under generation {now}, whose streams the lost server sealed on");
    let mut alice = session(srv.addr, "alice");
    assert_eq!(
        salaries(&mut alice),
        vec![s("sealed before the copy"), s("sealed after the copy")],
        "what the backup holds does not open"
    );
    let refused = run(&mut alice, "CREATE (:P {name: 'cat', salary: 'refused'})")
        .expect_err("a write under the column key the copy rewound was accepted");
    // By its words: the property, why, and the statement that opens the key.
    for words in [
        "writing `salary` is refused: its column key seals nothing more",
        "its nonce streams were closed when the key table was found restored from an older copy",
        "ROTATE COLUMN KEY on its graph gives the key a new generation that seals again",
        "SHOW ENCRYPTED PROPERTIES names the key and the statement",
    ] {
        assert!(refused.contains(words), "the refusal does not say {words:?}: {refused}");
    }
    ok(&mut alice, "CREATE (:P {name: 'dan'})");
    let mut tad = session(srv.addr, "tad");
    ok(&mut tad, REMEDY);
    ok(&mut alice, "CREATE (:P {name: 'eve', salary: 'sealed after the rotation'})");
    assert_eq!(
        salaries(&mut alice),
        vec![s("sealed before the copy"), s("sealed after the copy"), Value::Null, s("sealed after the rotation")]
    );
    drop(srv);

    // The restore was dealt with once: the next start is an ordinary one.
    let srv = Server::start_paged(&config, &paged);
    assert!(srv.moved().is_none(), "a start after the restore was settled moved realms again: {:?}", srv.moved());
    assert_eq!(generation_in(&keys.join("keystore.table"), Realm(7)), now);
}

/// The whole keys directory — the keystore, its table and the table's ledger
/// together — copied before the store's last writes, and put back with a
/// store restored from `BACKUP STORE` into a directory of its own. Nothing in
/// the keys directory shows the table older than the last one the lost
/// server wrote, and the restored directory is new to the table, with no
/// witness of its own: only the mark `engram-server restore` leaves in it
/// shows it (L-2613). Its first start takes the table for a restored one,
/// moves every live realm to a fresh generation before anything is sealed,
/// and lets go of the mark; the next start is an ordinary one.
#[test]
fn a_store_restored_beside_a_keys_directory_copied_whole_is_taken_for_a_restore() {
    let d = Served::new("copied-whole");
    let config = lost_machine_config(&d);
    let (paged, keys, copy, backup) = (d.0.join("paged"), d.0.join("keys"), d.0.join("keys-copy"), d.0.join("backup"));
    let restored = d.0.join("restored");
    let owed = restored.join(engram_server::at_rest::KEY_TABLE_RESTORE_OWED);

    let srv = Server::start_paged(&config, &paged);
    payroll(srv.addr);
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'ann', salary: 'sealed before the copy'})");
    drop(srv);
    copy_dir(&keys, &copy);
    let copied = generation_in(&copy.join("keystore.table"), Realm(7));

    let srv = Server::start_paged(&config, &paged);
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'bob', salary: 'sealed after the copy'})");
    back_up(srv.addr, &backup);
    drop(srv);

    // The keys directory put back whole, and the backup restored elsewhere.
    std::fs::remove_dir_all(&paged).expect("the data, lost");
    std::fs::remove_dir_all(&keys).expect("the keys, lost");
    copy_dir(&copy, &keys);
    command(&[
        "restore".as_ref(),
        "--from".as_ref(),
        backup.as_os_str(),
        "--paged-dir".as_ref(),
        restored.as_os_str(),
        "--config".as_ref(),
        config.as_os_str(),
    ]);
    assert!(owed.exists(), "the restore left no mark in the directory it wrote");

    let srv = Server::start_paged(&config, &restored);
    assert!(
        srv.said.iter().any(|l| l.contains("was restored from a backup") && l.contains("treated as a restored table")),
        "the start did not say why it took the table for a restored one:\n{}",
        srv.said.join("\n")
    );
    let moved = srv
        .moved()
        .unwrap_or_else(|| panic!("the restored start moved no realm to a fresh key:\n{}", srv.said.join("\n")))
        .clone();
    assert!(moved.contains("realm 7 to generation"), "realm 7 was not moved: {moved}");
    assert!(generation_in(&keys.join("keystore.table"), Realm(7)) > copied);
    assert!(!owed.exists(), "the mark was kept once the table held the restore");
    let mut alice = session(srv.addr, "alice");
    assert_eq!(salaries(&mut alice), vec![s("sealed before the copy"), s("sealed after the copy")]);
    let now = generation_in(&keys.join("keystore.table"), Realm(7));
    drop(srv);

    let srv = Server::start_paged(&config, &restored);
    assert!(srv.moved().is_none(), "a start after the restore was settled moved realms again: {:?}", srv.moved());
    assert_eq!(generation_in(&keys.join("keystore.table"), Realm(7)), now);
}

/// The owner's copy of the keys is the keystore and its table, without the
/// ledger: a table this build wrote, found with no ledger beside it, is
/// taken for one put back from an older copy, whatever data directory it
/// serves, and none (L-2613). The ring moves the realm to a fresh
/// generation, and no stream the table handed out before comes again.
#[test]
fn a_key_table_found_without_its_ledger_is_taken_for_a_restore() {
    let d = Dirs::new("no-ledger");
    let k = keys(&d);
    let mut handed_out: BTreeSet<(KeyId, u32)> = BTreeSet::new();
    {
        let ring = open_ring(&k, None).expect("ring");
        ring.provision(Realm(3), NOW).expect("provision");
    }
    std::fs::copy(d.p("keys/keystore.table"), d.p("owners.table")).expect("the owner's copy");
    let before = {
        let ring = open_ring(&k, None).expect("the next boot");
        let s = ring.sealer(Realm(3)).expect("sealer");
        handed_out.insert((s.key_id(), s.stream().0));
        ring.current_epoch(Realm(3)).expect("current")
    };

    // The table comes back from the owner's copy, and its ledger does not.
    std::fs::remove_file(d.p("keys/keystore.table.ledger")).expect("the ledger, lost");
    std::fs::copy(d.p("owners.table"), d.p("keys/keystore.table")).expect("the owner's copy, put back");
    let ring = open_ring(&k, None).expect("the table opens");
    assert!(
        ring.current_epoch(Realm(3)).expect("current") > before,
        "realm 3 was left on generation {} under a table found without its ledger",
        before.0
    );
    for _ in 0..3 {
        let s = ring.sealer(Realm(3)).expect("a sealer after the restore");
        assert!(
            handed_out.insert((s.key_id(), s.stream().0)),
            "stream {} under {} was handed out before the restore and again after it",
            s.stream().0,
            s.key_id()
        );
    }
}

// ─── A restored store served beside its original (L-2613) ───────────────────

/// Every value the data log at `wal` holds sealed at rest, by what it was
/// sealed under — the first eight bytes of its record's routing header (its
/// realm and namespace), then its envelope's key generation and nonce — with
/// its ciphertext. Read as the log lays its records out: a 64-byte head that
/// holds the first record's position at bytes 12 to 20; then each record's
/// position, its 22-byte header, its payload's length, the payload and a
/// 32-byte hash. A payload sealed at rest is its body's length with the top
/// bit set, the body, then the envelope (`version | alg | epoch:4 | nonce:12
/// | ciphertext`); a beacon's is not a value.
fn sealed_in(wal: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    let b = std::fs::read(wal).expect("the data log");
    let be32 = |at: usize| u32::from_be_bytes(b[at..at + 4].try_into().expect("four bytes"));
    let be64 = |at: usize| u64::from_be_bytes(b[at..at + 8].try_into().expect("eight bytes"));
    let mut out = Vec::new();
    let (mut at, mut seq) = (64usize, be64(12));
    while at + 34 <= b.len() && be64(at) == seq {
        let len = be32(at + 30) as usize;
        let Some(payload) = b.get(at + 34..at + 34 + len) else {
            break;
        };
        if payload.len() >= 4 && !payload.starts_with(b"ENGRBCN1") {
            let body = u32::from_be_bytes(payload[..4].try_into().expect("four bytes"));
            if body >> 31 == 1 {
                let env = payload.get(4 + (body & 0x7fff_ffff) as usize..).unwrap_or_default();
                if env.len() > 18 {
                    let mut under = b[at + 8..at + 16].to_vec();
                    under.extend_from_slice(&env[2..18]);
                    out.push((under, env[18..].to_vec()));
                }
            }
        }
        seq += 1;
        at += 34 + len + 32;
    }
    out
}

/// A STORE RESTORED BESIDE A WHOLE COPY OF ITS KEYS, SERVED BESIDE ITS
/// ORIGINAL, SEALS UNDER NO KEY AND NONCE THE ORIGINAL SEALS UNDER (L-2613,
/// the reviewer's condition). The keys directory copied whole — the keystore,
/// its table and the table's ledger — while its server is stopped; the store
/// backed up, and restored by `engram-server restore` into a directory of
/// its own beside that copy; then the original served on over its own keys,
/// and the restored directory over the copy, each sealing a value of its
/// own. Nothing in the copy shows it older, and the restored directory is
/// new to the table: before L-2613 its start took the copy as current, and
/// the two sealed different values under one key and nonce. The mark the
/// restore left has its first start close the copy's fences, every live
/// realm moved to a fresh generation before anything is sealed; and no key
/// and nonce seals two values across the two logs.
#[test]
fn a_store_restored_beside_a_whole_copy_of_its_keys_seals_under_no_key_and_nonce_its_original_seals_under() {
    let d = Served::new("beside");
    let config = d.config();
    let (data, restored, backup) = (d.data(), d.0.join("restored"), d.0.join("now.wal"));
    let (keys, copy, restored_keys) = (d.0.join("data.keys"), d.0.join("keys-copy"), d.0.join("restored.keys"));

    let srv = Server::start(&config, &data);
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE writer FOR REALM 7",
        "GRANT READ ON REALM 7 TO writer",
        "GRANT WRITE ON REALM 7 TO writer",
        "GRANT ROLE writer TO USER 'alice'",
    ] {
        ok(&mut tad, q);
    }
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'ann, sealed before the copy'})");
    drop(srv);

    // The keys copied whole with the server stopped, the store backed up,
    // and restored into a directory of its own beside the copy.
    copy_dir(&keys, &copy);
    let copied = generation_in(&copy.join("keystore.table"), Realm(7));
    command(&[
        "backup".as_ref(),
        "--data-dir".as_ref(),
        data.as_os_str(),
        "--out".as_ref(),
        backup.as_os_str(),
        "--config".as_ref(),
        config.as_os_str(),
    ]);
    copy_dir(&copy, &restored_keys);
    command(&[
        "restore".as_ref(),
        "--from".as_ref(),
        backup.as_os_str(),
        "--data-dir".as_ref(),
        restored.as_os_str(),
        "--config".as_ref(),
        config.as_os_str(),
    ]);
    assert!(
        restored.join(engram_server::at_rest::KEY_TABLE_RESTORE_OWED).exists(),
        "the restore left no mark in the directory it wrote"
    );

    // The original goes on over its own keys, and the restored directory
    // over the copy: each seals a value of its own.
    let srv = Server::start(&config, &data);
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'bob, sealed by the original'})");
    drop(srv);
    let srv = Server::start(&config, &restored);
    let (moved, said) = (srv.moved().cloned(), srv.said.join("\n"));
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'cat, sealed by the restored copy'})");
    drop(srv);

    // The fences closed: realm 7 moved to a fresh generation in the copy,
    // and left where it was in the original's keys.
    assert!(
        moved.as_deref().is_some_and(|l| l.contains("realm 7 to generation")),
        "the restored directory's first start did not close the copy's fences: it moved no realm to a fresh \
         generation before it sealed:\n{said}"
    );
    assert!(
        generation_in(&restored_keys.join("keystore.table"), Realm(7)) > copied,
        "the restored directory's first start did not close the copy's fences: realm 7 stayed on generation \
         {copied}"
    );
    assert_eq!(
        generation_in(&keys.join("keystore.table"), Realm(7)),
        copied,
        "the fixture: the original moved realm 7 to another generation"
    );

    // 0 reused: no key and nonce seals one value in one log and another in
    // the other. What the restore copied from the backup is the same value.
    let original: std::collections::BTreeMap<Vec<u8>, Vec<u8>> =
        sealed_in(&data.join("engram.wal")).into_iter().collect();
    let copied_log = sealed_in(&restored.join("engram.wal"));
    let under_the_copy: BTreeSet<&Vec<u8>> = copied_log.iter().map(|(under, _)| under).collect();
    assert!(
        copied_log.iter().any(|(under, sealed)| original.get(under) != Some(sealed)),
        "the fixture: the restored directory's log holds no value it sealed itself"
    );
    assert!(
        original.keys().any(|under| !under_the_copy.contains(under)),
        "the fixture: the original's log holds no value it sealed after the backup"
    );
    let reused = copied_log
        .iter()
        .filter(|(under, sealed)| original.get(under).is_some_and(|theirs| theirs != sealed))
        .count();
    assert_eq!(
        reused, 0,
        "the restored directory and its original sealed {reused} different value(s) under one key and nonce"
    );
}
