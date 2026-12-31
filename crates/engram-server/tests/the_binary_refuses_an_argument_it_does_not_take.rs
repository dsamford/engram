#![allow(clippy::disallowed_methods)]
//! The server binary refuses an argument it does not take, by name, before
//! it reads, locks, binds or writes anything (ledger L-1685).
//!
//! Its parser looked for each flag it knew and passed over everything else.
//! Before the binary had `--no-realm-worker-share`, that switch was accepted
//! and ignored: the failing-first run of its own test booted, served and
//! held turns at the realm share as if no flag had been given. So a
//! comparison run whose switch was misspelt timed the default arm, and said
//! nothing; so did one that wrote a value as `--flag=value`, gave a number
//! that does not parse, gave a flag twice, or put the address anywhere but
//! first. Each is refused now with exit status 2, naming the argument, and a
//! misspelt flag names the flag it is closest to. The commands the binary
//! parses itself — backup, verify-backup, restore, export and import —
//! refuse theirs the same way, before they write anything, and so do the
//! audit trail's commands, which the library runs too
//! (`engram::tools::audit`), and `open-export` (ledger L-1779).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use engram_cypher::parse_any;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::pki;

/// A scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-not-taken-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("dir");
        Scratch(root)
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The shipped binary run with `args`: its exit status, or `None` once it
/// says it is listening (it is then killed), and every line it said.
fn exited_or_served(args: &[&OsStr]) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run the server binary");
    let (tx, lines) = std::sync::mpsc::channel();
    for out in [
        Box::new(child.stderr.take().expect("stderr")) as Box<dyn std::io::Read + Send>,
        Box::new(child.stdout.take().expect("stdout")),
    ] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut said = Vec::new();
    loop {
        match lines.recv_timeout(Duration::from_millis(200)) {
            Ok(l) => {
                let listening = l.contains("listening on");
                said.push(l);
                if listening {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (None, said.join("\n"));
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                let status = child.wait().expect("the binary's status");
                return (status.code(), said.join("\n"));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    panic!("the binary neither exited nor listened within 90 s:\n{}", said.join("\n"));
                }
            }
        }
    }
}

/// Refused with status 2, saying each of `named`, with nothing locked,
/// bound or written: `data`, the directory or file the command line names,
/// was never made. What the binary said, for what else a case asks of it.
fn refused(case: &str, (status, said): (Option<i32>, String), named: &[&str], data: &Path) -> String {
    match status {
        None => panic!("{case}: the binary served, the argument it does not take passed over:\n{said}"),
        Some(2) => {}
        Some(other) => panic!("{case}: the binary exited {other}, not 2, a usage error's status:\n{said}"),
    }
    for n in named {
        assert!(said.contains(n), "{case}: the refusal does not say `{n}`:\n{said}");
    }
    assert!(!data.exists(), "{case}: {} was made before the argument was refused", data.display());
    assert!(!said.contains("listening on"), "{case}: the binary said it was listening:\n{said}");
    said
}

/// THE DEFECT. A server's command line with an argument it does not take is
/// refused by name before its data directory is locked and its port bound;
/// the same command line without that argument serves, so each refusal is
/// the argument's.
#[test]
fn the_server_binary_refuses_an_argument_it_does_not_take_before_its_lock_and_its_port() {
    let d = Scratch::new("serve");
    let config = d.p("engram.toml");
    std::fs::write(&config, pki().unauthenticated_config()).expect("write the configuration");
    let line = |data: &Path, extra: &[&str]| -> Vec<std::ffi::OsString> {
        let mut args: Vec<std::ffi::OsString> =
            vec!["127.0.0.1:0".into(), "--config".into(), config.clone().into(), "--data-dir".into(), data.into()];
        args.extend(extra.iter().map(Into::into));
        args
    };
    let run = |args: &[std::ffi::OsString]| exited_or_served(&args.iter().map(|a| a.as_os_str()).collect::<Vec<_>>());

    // The control: the command line serves as it is.
    let served = run(&line(&d.p("data-control"), &["--workers", "2"]));
    assert_eq!(served.0, None, "the control's command line did not serve:\n{}", served.1);

    // Each case: its name, the extra arguments, what the refusal says, and
    // what it never says. An argument not shaped as a flag is named by its
    // place alone: what stands where a flag belongs may be a secret pasted
    // in the wrong place, and a refusal printed to a terminal or a log must
    // not carry it there.
    type Case<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a [&'a str]);
    let cases: &[Case] = &[
        ("a misspelt flag", &["--workres", "2"], &["`--workres`", "`--workers`"], &[]),
        (
            "a misspelt switch",
            &["--no-realm-workers-share"],
            &["`--no-realm-workers-share`", "`--no-realm-worker-share`"],
            &[],
        ),
        ("a value after `=`", &["--workers=2"], &["`--workers`", "next argument"], &[]),
        ("a number that does not parse", &["--workers", "two"], &["`--workers`", "`two`"], &[]),
        ("a flag with no value", &["--workers"], &["`--workers`", "needs"], &[]),
        ("a flag given twice", &["--workers", "2", "--workers", "3"], &["`--workers`", "twice"], &[]),
        ("an address after the flags", &["0.0.0.0:0"], &["argument 6", "ADDR"], &["0.0.0.0:0"]),
        ("a secret where a flag belongs", &["not-a-flag-s3cret"], &["argument 6"], &["s3cret"]),
        ("a secret after `=`", &["hunter2=s3cret"], &["argument 6"], &["hunter2", "s3cret"]),
    ];
    for (i, (case, extra, named, unsaid)) in cases.iter().enumerate() {
        let data = d.p(&format!("data-{i}"));
        let said = refused(case, run(&line(&data, extra)), named, &data);
        for u in *unsaid {
            assert!(!said.contains(u), "{case}: the refusal repeats `{u}`, which it must name by its place alone:\n{said}");
        }
    }
}

fn run(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

/// Each command the binary parses itself refuses a flag it does not take,
/// naming the flag closest to it, before it writes anything. Each of these
/// command lines did its work before, the misspelt flag passed over: a
/// backup with no keys, a restore of everything, an export of every
/// property.
#[test]
fn each_command_the_binary_parses_refuses_a_flag_it_does_not_take_before_it_writes() {
    let d = Scratch::new("commands");
    let src = d.p("src");
    std::fs::create_dir_all(&src).expect("dir");
    {
        let store = Store::open_wal(&src.join("engram.wal")).expect("open the log");
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        for i in 0..4 {
            run(&g, &format!("CREATE (:Item {{i: {i}, tag: 't{i}'}})"));
        }
    }
    let bak = d.p("bak/b.wal");
    for dir in ["bak", "out", "exported"] {
        std::fs::create_dir_all(d.p(dir)).expect("dir");
    }
    engram_server::backup::backup(&src, &bak).expect("a backup to restore from");
    let s = |p: &Path| p.display().to_string();
    let cases: Vec<(&str, Vec<String>, &[&str], PathBuf)> = vec![
        (
            "backup",
            vec!["backup".into(), "--data-dir".into(), s(&src), "--out".into(), s(&d.p("out/b2.wal")), "--confg".into(), "x.toml".into()],
            &["`--confg`", "`--config`"],
            d.p("out/b2.wal"),
        ),
        (
            "restore",
            vec!["restore".into(), "--from".into(), s(&bak), "--data-dir".into(), s(&d.p("restored")), "--as-off".into(), "1".into()],
            &["`--as-off`", "`--as-of`"],
            d.p("restored/engram.wal"),
        ),
        (
            "export",
            vec![
                "export".into(),
                "--data-dir".into(),
                s(&src),
                "--label".into(),
                "Item".into(),
                "--out".into(),
                s(&d.p("exported/items.parquet")),
                "--prop".into(),
                "i".into(),
            ],
            &["`--prop`", "`--props`"],
            d.p("exported/items.parquet"),
        ),
        (
            "verify-backup",
            vec!["verify-backup".into(), s(&bak), "--data-dri".into(), s(&d.p("verified"))],
            &["`--data-dri`", "`--data-dir`"],
            d.p("verified"),
        ),
        (
            "import",
            vec![
                "import".into(),
                "--data-dir".into(),
                s(&d.p("imported")),
                "--label".into(),
                "Item".into(),
                "--in".into(),
                s(&d.p("exported/items.parquet")),
                "--plaintxt".into(),
            ],
            &["`--plaintxt`", "`--plaintext`"],
            d.p("imported"),
        ),
    ];
    for (case, args, named, written) in cases {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        refused(case, exited_or_served(&args), named, &written);
    }
}

/// `verify-backup` checks its own required argument: a command line that
/// starts with a flag gives no backup FILE, and is refused as the command
/// with no argument at all is, rather than taking the flag for the file.
/// `verify-backup --data-dir DIR` passed the check of its flags and then
/// looked for a backup named `--data-dir`, refused with "the backup's
/// manifest: --data-dir.manifest.json" and no word that FILE was missing.
#[test]
fn verify_backup_refuses_a_command_line_that_gives_no_backup_file() {
    let d = Scratch::new("no-file");
    let (data, config) = (d.p("data"), d.p("engram.toml"));
    let (bare, bare_said) = exited_or_served(&[OsStr::new("verify-backup")]);
    assert_eq!(bare, Some(1), "verify-backup with no FILE was not refused with status 1:\n{bare_said}");
    assert!(bare_said.contains("it needs the backup FILE"), "verify-backup with no FILE did not say so:\n{bare_said}");
    for args in [
        &[OsStr::new("verify-backup"), OsStr::new("--data-dir"), data.as_os_str()][..],
        &[OsStr::new("verify-backup"), OsStr::new("--config"), config.as_os_str()][..],
    ] {
        let (status, said) = exited_or_served(args);
        assert_eq!(status, Some(1), "{args:?}: not refused as a command line with no FILE is:\n{said}");
        assert!(said.contains("it needs the backup FILE"), "{args:?}: the refusal does not say FILE is missing:\n{said}");
        assert!(!said.contains("manifest"), "{args:?}: a flag was taken for the backup FILE:\n{said}");
        assert!(!data.exists(), "{args:?}: {} was made", data.display());
    }
}

// ─── The audit trail's commands and open-export (ledger L-1779) ─────────────

const NOW: u64 = 1_000;

/// A path as a TOML literal string.
fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// What the audit and open-export cases run over: a configuration with a
/// keystore, an audit trail of its own and an export directory; the chain
/// that trail keeps, of two records and their beacon, as a server leaves it;
/// and a sealed export of realm 3's people, as `engram.export.file` writes
/// one.
struct Keyed {
    config: PathBuf,
    chain: PathBuf,
    beacons: PathBuf,
    export: PathBuf,
}

fn keyed(d: &Scratch) -> Keyed {
    use engram_graph::export::{ExportFile, ExportFormat, ExportOf};
    for dir in ["keys", "conf"] {
        std::fs::create_dir_all(d.p(dir)).expect("dir");
    }
    let config = d.p("conf/engram.toml");
    std::fs::write(
        &config,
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
    let sec = SecurityConfig::load(&config).expect("the configuration loads");
    let k = sec.keys.clone().expect("[keys]");
    {
        let ring = engram_server::audit::open_ring(&k, None).expect("the key ring");
        ring.provision(Realm(3), NOW).expect("provision realm 3");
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
        w.record(br#"{"id":1,"labels":["Person"],"properties":{"name":"Ada"}}"#).expect("a node");
        w.finish(1).expect("the export's end");
    }
    {
        let ring = engram_server::audit::open_ring(&k, None).expect("the boot's key ring");
        let boot = engram_server::audit::BootReport {
            source: "test".into(),
            digest: sec.digest(),
            weakened: Vec::new(),
        };
        let place = sec.audit_place().expect("the trail's place");
        let trail = engram_server::audit::start(&sec.audit, &place, ring, boot).expect("the trail");
        for i in 0..2 {
            trail
                .durable(Realm(3), None, Some(i), engram_audit::AuditEvent::tls_refused(), Duration::from_secs(5))
                .expect("a durable record");
        }
        trail.close();
    }
    Keyed {
        config,
        chain: d.p("audit"),
        beacons: d.p("conf/beacons"),
        export: d.p("exports/3/1/people.export"),
    }
}

/// How many records the audit chain in `dir` holds.
fn records_in(dir: &Path) -> usize {
    engram_log::Wal::open_anchored(&dir.join("audit.wal")).expect("read the chain").1.len()
}

/// The names of the files in `dir`, in order.
fn files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read the directory")
        .map(|e| e.expect("an entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// THE DEFECT (ledger L-1779). `audit verify` and `audit quarantine` read
/// their flags by position and passed over every other argument, so
/// `--beacon FILE`, misspelt, verified as if no beacon file were named, and a
/// quarantine given `--data-dri` set the chain aside as if it had been told
/// no data directory. Each is refused now, by name, with status 2, before
/// the configuration is read or the chain touched — by the binary and by
/// `engram_server::audit::command`, which the library's `tools::audit` runs.
/// The same command lines spelt right do their work, so each refusal is the
/// argument's.
#[test]
fn the_audit_commands_refuse_a_flag_they_do_not_take_before_they_read_or_set_aside_the_chain() {
    let d = Scratch::new("audit");
    let k = keyed(&d);
    let s = |p: &Path| p.display().to_string();
    let line = |sub: &str, extra: &[String]| -> Vec<String> {
        let mut args = vec!["audit".to_string(), sub.to_string(), s(&k.chain), "--config".into(), s(&k.config)];
        args.extend(extra.iter().cloned());
        args
    };
    let run = |args: &[String]| exited_or_served(&args.iter().map(OsStr::new).collect::<Vec<_>>());
    let absent = d.p("never-made");

    // The control: the chain stands, compared against the beacon file named.
    let (status, said) = run(&line("verify", &["--beacons".into(), s(&k.beacons)]));
    assert_eq!(status, Some(0), "the control's verify did not find the chain standing:\n{said}");

    // Each case: its name, the command, the extra arguments, what the
    // refusal says, and what it never says.
    type Case<'a> = (&'a str, &'a str, Vec<String>, &'a [&'a str], &'a [&'a str]);
    let cases: &[Case] = &[
        (
            "a misspelt flag",
            "verify",
            vec!["--beacon".into(), s(&k.beacons)],
            &["`--beacon`", "`--beacons`", "`audit verify`"],
            &[],
        ),
        ("a value after `=`", "verify", vec![format!("--beacons={}", s(&k.beacons))], &["`--beacons`", "next argument"], &[]),
        ("a flag with no value", "verify", vec!["--data-dir".into()], &["`--data-dir`", "needs"], &[]),
        ("a flag given twice", "verify", vec!["--config".into(), s(&k.config)], &["`--config`", "twice"], &[]),
        ("a secret where a flag belongs", "verify", vec!["not-a-flag-s3cret".into()], &["argument 6"], &["s3cret"]),
        ("a misspelt flag", "quarantine", vec!["--data-dri".into(), s(&absent)], &["`--data-dri`", "`--data-dir`", "`audit quarantine`"], &[]),
    ];
    for (case, sub, extra, named, unsaid) in cases {
        let case = format!("audit {sub}, {case}");
        let said = refused(&case, run(&line(sub, extra)), named, &absent);
        for u in *unsaid {
            assert!(!said.contains(u), "{case}: the refusal repeats `{u}`, which it must name by its place alone:\n{said}");
        }
    }
    // DIR first: a command line that gives the chain's directory after its
    // flags is refused, never read with a flag taken for the directory.
    let late = vec!["audit".to_string(), "verify".into(), "--config".into(), s(&k.config), s(&k.chain)];
    refused("audit verify, DIR after the flags", run(&late), &["argument 5", "DIR"], &absent);

    // The library runs the same command: it refuses the same.
    let mut in_process = line("verify", &["--beacon".into(), s(&k.beacons)]);
    in_process.remove(0);
    assert_eq!(engram_server::audit::command(&in_process), 2, "the library's audit command passed over `--beacon`");

    // A chain cut short, which a quarantine is for: told `--data-dri`, it
    // sets nothing aside and changes no byte of the chain.
    let wal = k.chain.join("audit.wal");
    let len = engram_log::Wal::logical_len(&wal).expect("the chain's length");
    let f = std::fs::OpenOptions::new().write(true).open(&wal).expect("open the chain");
    f.set_len(len - 30).expect("cut the chain short");
    drop(f);
    let (bytes, files) = (std::fs::read(&wal).expect("the chain"), files_in(&k.chain));
    let quarantine = line("quarantine", &["--data-dri".into(), s(&d.p("data"))]);
    refused("audit quarantine over a cut chain, a misspelt flag", run(&quarantine), &["`--data-dri`"], &absent);
    let mut in_process = quarantine.clone();
    in_process.remove(0);
    assert_eq!(engram_server::audit::command(&in_process), 2, "the library's audit command passed over `--data-dri`");
    assert_eq!(std::fs::read(&wal).expect("the chain"), bytes, "a refused quarantine changed the chain");
    assert_eq!(files_in(&k.chain), files, "a refused quarantine set the chain aside");
    // Spelt right, the quarantine sets it aside.
    let (status, said) = run(&line("quarantine", &["--data-dir".into(), s(&d.p("data"))]));
    assert_eq!(status, Some(0), "the control's quarantine did not set the cut chain aside:\n{said}");
    assert!(
        files_in(&k.chain).iter().any(|f| f.starts_with("audit.wal.quarantined-")),
        "the control's quarantine set nothing aside: {:?}",
        files_in(&k.chain)
    );
}

/// THE DEFECT (ledger L-1779). `open-export` read its flags by position and
/// passed over every other argument, so `--outt FILE`, misspelt, printed the
/// export's cleartext to standard output, which a terminal or a log keeps,
/// instead of writing it to the new owner-only file `--out` names. It is
/// refused now, by name, with status 2, before the configuration or the
/// export is read, and nothing is printed, written or put on the audit
/// trail — by the binary and by `engram_server::export::command_open`. The
/// same command line spelt right opens the export into its file.
#[test]
fn open_export_refuses_a_flag_it_does_not_take_before_it_prints_or_writes_the_export() {
    let d = Scratch::new("open-export");
    let k = keyed(&d);
    let s = |p: &Path| p.display().to_string();
    engram_keystore::create_dir_owner_only(&d.p("mine")).expect("an owner-only directory");
    let line = |extra: &[String]| -> Vec<String> {
        let mut args = vec!["open-export".to_string(), s(&k.export), "--config".into(), s(&k.config)];
        args.extend(extra.iter().cloned());
        args
    };
    let run = |args: &[String]| {
        let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run the server binary");
        let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
        (out.status.code(), stdout, stderr)
    };

    // The control: spelt right, the export is opened into its file, on the
    // record, and nothing is printed.
    let opened = d.p("mine/opened.jsonl");
    let (status, stdout, stderr) = run(&line(&["--out".into(), s(&opened)]));
    assert_eq!(status, Some(0), "the control's open-export did not open the export:\n{stderr}");
    assert!(stdout.is_empty(), "the control's open-export printed the export:\n{stdout}");
    assert!(std::fs::read_to_string(&opened).is_ok_and(|o| o.contains("Ada")), "the control's open-export wrote nothing");
    let records = records_in(&k.chain);

    let elsewhere = d.p("mine/elsewhere.jsonl");
    type Case<'a> = (&'a str, Vec<String>, &'a [&'a str], &'a [&'a str]);
    let cases: &[Case] = &[
        ("a misspelt flag", vec!["--outt".into(), s(&elsewhere)], &["`--outt`", "`--out`", "`open-export`"], &[]),
        ("a value after `=`", vec![format!("--out={}", s(&elsewhere))], &["`--out`", "next argument"], &[]),
        ("a flag given twice", vec!["--config".into(), s(&k.config)], &["`--config`", "twice"], &[]),
        ("a secret where a flag belongs", vec!["not-a-flag-s3cret".into()], &["argument 5"], &["s3cret"]),
    ];
    for (case, extra, named, unsaid) in cases {
        let (status, stdout, stderr) = run(&line(extra));
        assert_eq!(status, Some(2), "{case}: open-export exited {status:?}, not 2, a usage error's status:\n{stderr}");
        assert!(stdout.is_empty(), "{case}: open-export printed the export, the argument passed over:\n{stdout}");
        for n in *named {
            assert!(stderr.contains(n), "{case}: the refusal does not say `{n}`:\n{stderr}");
        }
        for u in *unsaid {
            assert!(!stderr.contains(u), "{case}: the refusal repeats `{u}`, which it must name by its place alone:\n{stderr}");
        }
        assert!(!elsewhere.exists(), "{case}: {} was written", elsewhere.display());
        assert_eq!(records_in(&k.chain), records, "{case}: a refused open-export put an opening on the audit trail");
    }

    // engram-server's own function refuses the same.
    let mut in_process = line(&["--outt".into(), s(&elsewhere)]);
    in_process.remove(0);
    assert_eq!(engram_server::export::command_open(&in_process), 2, "`export::command_open` passed over `--outt`");
    assert!(!elsewhere.exists(), "a refused `export::command_open` wrote {}", elsewhere.display());
    assert_eq!(records_in(&k.chain), records, "a refused `export::command_open` put an opening on the audit trail");
}
