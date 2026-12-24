#![allow(clippy::disallowed_methods)]
//! Unlock material on the filesystem of a paged store's log kept apart
//! (`--wal-dir`) is refused, as it is on the data's.
//!
//! The write-ahead log holds sealed values, as the segments do: everything
//! committed since the last checkpoint. With `--wal-dir` it is in a directory
//! of its own, often on a filesystem of its own, and the refusal of unlock
//! material beside the data compared the unlock material with the data
//! directory alone. An unlock file on the log's filesystem was taken without
//! a word, and a stolen log disk carried the key to the records it holds.
//!
//! Where the host has two filesystems — the system's temporary directory and
//! the build's — the data is put on one and the log and the keys on the
//! other, so only the log's comparison can refuse. On a host with one, all of
//! it shares the filesystem, and the refusal must still name the log.
//!
//! A server these tests boot serves TLS, as a deployment does.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_test_tls::pki;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of this test's own under `base`, removed at the end.
struct Root(PathBuf);

impl Root {
    fn under(base: &Path, tag: &str) -> Root {
        let r = base.join(format!(
            "engram-unlock-beside-log-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(&r).expect("dir");
        Root(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// Where the data goes and where the log and the keys go: two filesystems
/// when the host has them.
fn places() -> (Root, Root, bool) {
    let (a, b) = (std::env::temp_dir(), PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
    std::fs::create_dir_all(&b).expect("the build's temporary directory");
    let apart = !engram_keystore::same_filesystem(&a, &b).expect("compare the two filesystems");
    if apart {
        (Root::under(&b, "data"), Root::under(&a, "log"), true)
    } else {
        (Root::under(&a, "data"), Root::under(&a, "log"), false)
    }
}

#[test]
fn an_unlock_file_on_the_logs_filesystem_is_refused_by_name() {
    let (data, log, apart) = places();
    let only_the_log = if apart { ", the data on another filesystem" } else { "" };
    std::fs::create_dir_all(log.p("keys")).expect("keys dir");
    std::fs::create_dir_all(data.p("beacons")).expect("beacons dir");
    let (paged, wal, unlock) = (data.p("paged"), log.p("wal"), log.p("keys/unlock"));
    let conf = data.p("engram.toml");
    std::fs::write(
        &conf,
        format!(
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n\n{}",
            lit(&log.p("keys/keystore")),
            lit(&unlock),
            lit(&data.p("audit")),
            lit(&data.p("beacons/beacons")),
            pki().tls_section(),
        ),
    )
    .expect("write the configuration");
    let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .arg("127.0.0.1:0")
        .arg("--config")
        .arg(&conf)
        .arg("--paged-dir")
        .arg(&paged)
        .arg("--wal-dir")
        .arg(&wal)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run the server");
    // A refusal comes before anything is served, in well under a second; a
    // boot that took the unlock file serves until it is stopped.
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait") {
            break Some(s);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut said = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = std::io::Read::read_to_string(&mut e, &mut said);
    }
    let status = status.unwrap_or_else(|| {
        panic!(
            "the server SERVED with its unlock file on the filesystem of its write-ahead log ({}){only_the_log}:\n{said}",
            wal.display(),
        )
    });
    assert_eq!(status.code(), Some(2), "the boot was not refused as a configuration it will not serve:\n{said}");
    assert!(
        said.contains("write-ahead log") && said.contains(&wal.display().to_string()),
        "the refusal does not name the log directory{only_the_log}:\n{said}"
    );
    assert!(said.contains("allow_colocated_unlock"), "the refusal does not say what would allow it:\n{said}");
    assert!(!unlock.exists(), "the refused boot made an unlock file on the log's filesystem");
    assert!(!paged.join(engram_store::dirlock::LOCK_FILE).exists(), "the refused boot left its data directory's lock");
    assert!(!wal.join(engram_store::dirlock::LOCK_FILE).exists(), "the refused boot left its log directory's lock");
}

/// What a ceremony said, on either stream.
fn said(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr)
}

/// `engram-server keystore init` told of the log directory (`--wal-dir`)
/// refuses an unlock file on its filesystem, as a boot over that log does,
/// before it makes anything: a keystore made there was refused only at the
/// first boot. Where the host has two filesystems, the data's comparison
/// cannot refuse it, and the same ceremony with the log on the data's
/// filesystem, apart from the unlock file's, makes the keystore.
#[test]
fn keystore_init_refuses_an_unlock_file_on_the_logs_filesystem_by_name() {
    let (data, log, apart) = places();
    let only_the_log = if apart { ", the data on another filesystem" } else { "" };
    let (keystore, unlock) = (log.p("keys/keystore"), log.p("keys/unlock"));
    // The data's comparison is made with a directory that is there.
    std::fs::create_dir_all(data.p("paged")).expect("data dir");
    let init = |wal: &Path| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-server"));
        cmd.args(["keystore", "init", "--keystore"]).arg(&keystore);
        cmd.arg("--unlock").arg(format!("file:{}", unlock.display()));
        if apart {
            cmd.arg("--data-dir").arg(data.p("paged"));
        }
        cmd.arg("--wal-dir").arg(wal).stdin(Stdio::null()).output().expect("run the ceremony")
    };
    let wal = log.p("wal");
    let out = init(&wal);
    let text = said(&out);
    assert!(
        text.contains("write-ahead log") && text.contains(&wal.display().to_string()),
        "the ceremony did not refuse the unlock file on the filesystem of the log directory {}{only_the_log}:\n{text}",
        wal.display()
    );
    assert_eq!(out.status.code(), Some(1), "the ceremony was not refused as one not done:\n{text}");
    assert!(text.contains("allow_colocated_unlock"), "the refusal does not say what would allow it:\n{text}");
    assert!(!keystore.exists(), "the refused ceremony made the keystore");
    assert!(!unlock.exists(), "the refused ceremony made an unlock file on the log's filesystem");
    if apart {
        let out = init(&data.p("wal"));
        assert!(out.status.success(), "the log apart from the unlock file's filesystem was refused:\n{}", said(&out));
        assert!(keystore.exists() && unlock.exists(), "the ceremony made neither the keystore nor its unlock file");
    }
}

/// `engram-server keystore change-unlock` told of the log directory refuses
/// new unlock material on its filesystem, before it opens the keystore: the
/// keystore still opens with the material it had, and nothing new is made.
#[test]
fn a_change_of_unlock_to_a_file_on_the_logs_filesystem_is_refused_by_name() {
    let (data, log, _) = places();
    let (keystore, old) = (data.p("keys/keystore"), data.p("keys/unlock"));
    let made = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["keystore", "init", "--keystore"])
        .arg(&keystore)
        .arg("--unlock")
        .arg(format!("file:{}", old.display()))
        .stdin(Stdio::null())
        .output()
        .expect("run the ceremony");
    assert!(made.status.success(), "keystore init failed:\n{}", said(&made));
    let conf = data.p("engram.toml");
    std::fs::write(
        &conf,
        format!("[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n", lit(&keystore), lit(&old)),
    )
    .expect("write the configuration");
    std::fs::create_dir_all(log.p("keys")).expect("keys dir");
    let (wal, new) = (log.p("wal"), log.p("keys/new-unlock"));
    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["keystore", "change-unlock", "--config"])
        .arg(&conf)
        .arg("--to")
        .arg(format!("file:{}", new.display()))
        .arg("--wal-dir")
        .arg(&wal)
        .stdin(Stdio::null())
        .output()
        .expect("run the ceremony");
    let text = said(&out);
    assert!(
        text.contains("write-ahead log") && text.contains(&wal.display().to_string()) && text.contains(&new.display().to_string()),
        "the change to new unlock material on the filesystem of the log directory {} was not refused by name:\n{text}",
        wal.display()
    );
    assert_eq!(out.status.code(), Some(1), "the ceremony was not refused as one not done:\n{text}");
    assert!(!new.exists(), "the refused ceremony made the new unlock file");
    engram_keystore::Keystore::open(&keystore, &engram_keystore::UnlockSource::File(old.clone()), None)
        .expect("the keystore still opens with the material it had");
}

/// `engram-server keystore init --keystore KEYSTORE --unlock file:UNLOCK`,
/// told of no log directory: a keystore whose unlock file may be anywhere.
fn init_unlocked_by(keystore: &Path, unlock: &Path) {
    let made = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["keystore", "init", "--keystore"])
        .arg(keystore)
        .arg("--unlock")
        .arg(format!("file:{}", unlock.display()))
        .stdin(Stdio::null())
        .output()
        .expect("run the ceremony");
    assert!(made.status.success(), "keystore init failed:\n{}", said(&made));
}

/// A configuration at `conf` naming `keystore`, unlocked by the file
/// `unlock`, with `allow_colocated_unlock` as `allowed`, whose audit trail is
/// kept under `trail`: these ceremonies are given no data directory, so the
/// trail is where `[audit]` names.
fn keys_config(conf: &Path, keystore: &Path, unlock: &Path, allowed: bool, trail: &Root) {
    std::fs::create_dir_all(trail.p("beacons")).expect("beacons dir");
    std::fs::write(
        conf,
        format!(
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = {allowed}\n\n\
             [audit]\ndir = {}\nbeacons = {}\n",
            lit(keystore),
            lit(unlock),
            lit(&trail.p("audit")),
            lit(&trail.p("beacons/beacons")),
        ),
    )
    .expect("write the configuration");
}

/// `engram-server keystore WHAT --config CONF ARGS --wal-dir WAL`, with the
/// variables `env`.
fn ceremony_over_the_log(what: &str, conf: &Path, args: &[String], wal: &Path, env: &[(&str, &str)]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["keystore", what, "--config"])
        .arg(conf)
        .args(args)
        .arg("--wal-dir")
        .arg(wal)
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .output()
        .expect("run the ceremony")
}

/// The keystore at `keystore` and its key table, byte for byte, as far as
/// they are there: what a refused ceremony leaves as it found it.
fn as_left(keystore: &Path) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (std::fs::read(keystore).ok(), std::fs::read(keystore.with_extension("table")).ok())
}

/// The root generations of the keystore at `keystore`, opened with the
/// unlock file `unlock`.
fn roots(keystore: &Path, unlock: &Path) -> Vec<u32> {
    engram_keystore::Keystore::open(keystore, &engram_keystore::UnlockSource::File(unlock.to_path_buf()), None)
        .unwrap_or_else(|e| panic!("the keystore does not open with {}: {e}", unlock.display()))
        .root_epochs()
}

/// `engram-server keystore rotate-root` told of the log directory refuses
/// the unlock material the configuration names on the log's filesystem, as
/// a boot over that log does, before it opens the keystore: the keystore
/// keeps its root, and nothing is rewrapped. No data directory is given, so
/// only the log's comparison can refuse, on a host with one filesystem or
/// two. With `allow_colocated_unlock`, which a boot takes too, the same
/// rotation is done.
#[test]
fn rotate_root_refuses_configured_unlock_material_on_the_logs_filesystem_by_name() {
    let (data, log, _) = places();
    let (keystore, unlock, wal) = (log.p("keys/keystore"), log.p("keys/unlock"), log.p("wal"));
    init_unlocked_by(&keystore, &unlock);
    let conf = data.p("engram.toml");
    keys_config(&conf, &keystore, &unlock, false, &data);
    let before = as_left(&keystore);

    let out = ceremony_over_the_log("rotate-root", &conf, &[], &wal, &[]);
    let text = said(&out);
    assert!(
        text.contains("write-ahead log") && text.contains(&wal.display().to_string()) && text.contains(&unlock.display().to_string()),
        "the rotation over the unlock file {} on the filesystem of the log directory {} was not refused by name:\n{text}",
        unlock.display(),
        wal.display()
    );
    assert!(text.contains("refusing to open the keystore"), "the rotation was not refused as it opened the keystore:\n{text}");
    assert_eq!(out.status.code(), Some(1), "the ceremony was not refused as one not done:\n{text}");
    assert!(text.contains("allow_colocated_unlock"), "the refusal does not say what would allow it:\n{text}");
    assert!(as_left(&keystore) == before, "the refused rotation changed the keystore or its key table");
    assert_eq!(roots(&keystore, &unlock), vec![1], "the refused rotation gave the keystore a new root");

    keys_config(&conf, &keystore, &unlock, true, &data);
    let out = ceremony_over_the_log("rotate-root", &conf, &[], &wal, &[]);
    let text = said(&out);
    assert_eq!(out.status.code(), Some(0), "allow_colocated_unlock did not accept the unlock file on the log's filesystem:\n{text}");
    assert!(text.contains("root generation 2"), "the rotation does not say the root it rotated to:\n{text}");
    assert_eq!(roots(&keystore, &unlock), vec![2], "the rotation did not leave the new root alone");
}

/// `engram-server keystore change-unlock` told of the log directory opens a
/// keystore whose unlock material — the configuration's, which it opens with
/// — is on the log's filesystem, which `rotate-root` and a boot refuse:
/// changing the unlock is how that material is moved off (remediation plan
/// L-1405). The new key, read from a variable, has no filesystem to compare;
/// the change is done, the keystore unlocks with the new key under a new
/// root, and the old file is retired.
#[test]
fn a_change_of_unlock_moves_material_off_the_logs_filesystem() {
    let (data, log, _) = places();
    let (keystore, old, wal) = (log.p("keys/keystore"), log.p("keys/unlock"), log.p("wal"));
    init_unlocked_by(&keystore, &old);
    let conf = data.p("engram.toml");
    keys_config(&conf, &keystore, &old, false, &data);

    // The control: another ceremony refuses the keystore, its unlock file on
    // the log's filesystem.
    let out = ceremony_over_the_log("rotate-root", &conf, &[], &wal, &[]);
    assert_eq!(out.status.code(), Some(1), "rotate-root opened unlock material on the log's filesystem:\n{}", said(&out));

    const NEW: &str = "ENGRAM_TEST_UNLOCK_BESIDE_LOG_NEW_KEY";
    let new_key = "5a".repeat(32);
    let out = ceremony_over_the_log("change-unlock", &conf, &["--to".into(), format!("env:{NEW}")], &wal, &[(NEW, &new_key)]);
    let text = said(&out);
    assert_eq!(
        out.status.code(),
        Some(0),
        "change-unlock refused to move the unlock file {} off the filesystem of the log directory {}:\n{text}",
        old.display(),
        wal.display()
    );
    assert!(!old.exists(), "the old unlock file, on the log's filesystem, was left in place");
    // The configuration as the change says to set it: the keystore unlocks
    // with the new key, beside no log, and a ceremony that refused it before
    // now opens it, at the root the change rotated to.
    std::fs::write(
        &conf,
        format!(
            "[auth]
mode = \"off\"

[keys]
keystore = {}
unlock_env = \"{NEW}\"

[audit]
dir = {}
beacons = {}
",
            lit(&keystore),
            lit(&data.p("audit")),
            lit(&data.p("beacons/beacons")),
        ),
    )
    .expect("write the configuration");
    let out = ceremony_over_the_log("rotate-root", &conf, &[], &wal, &[(NEW, &new_key)]);
    let text = said(&out);
    assert_eq!(out.status.code(), Some(0), "the keystore does not open with the new key, beside no log:
{text}");
    assert!(text.contains("root generation 3"), "the change did not rotate the root, or the rotation does not say so:
{text}");
}

/// `engram-server keystore change-unlock` told of the log directory does the
/// change when neither the new unlock file nor the old is on the log's
/// filesystem: the keystore opens with the new file, and the old is retired.
/// Where the host has two filesystems the data, the keys and both files are
/// on one and the log on the other; on a host with one, everything shares it,
/// and the change is done under `allow_colocated_unlock`, which accepts
/// material there.
#[test]
fn a_change_of_unlock_to_a_file_off_the_logs_filesystem_is_done() {
    let (data, log, apart) = places();
    let (keystore, old, new, wal) = (data.p("keys/keystore"), data.p("keys/unlock"), data.p("keys/new-unlock"), log.p("wal"));
    init_unlocked_by(&keystore, &old);
    let conf = data.p("engram.toml");
    keys_config(&conf, &keystore, &old, !apart, &data);
    let out = ceremony_over_the_log("change-unlock", &conf, &["--to".into(), format!("file:{}", new.display())], &wal, &[]);
    let text = said(&out);
    let off = if apart { "off the log's filesystem" } else { "accepted by allow_colocated_unlock" };
    assert_eq!(out.status.code(), Some(0), "the change to {} ({off}) was refused:\n{text}", new.display());
    assert!(new.exists(), "the change wrote no new unlock file:\n{text}");
    assert!(!old.exists(), "the change did not retire the old unlock file:\n{text}");
    assert_eq!(roots(&keystore, &new), vec![2], "the keystore does not open with the new file under its rotated root");
}

/// The weakened default a boot with no `[keys]` says of the keystore it
/// generates, booted over the paged directory `paged` with `--wal-dir wal`
/// and the configuration it writes at `conf`, which serves TLS, as a
/// deployment does: the line, and everything the boot said up to it.
fn generated_keys_line(conf: &Path, paged: &Path, wal: &Path) -> (String, String) {
    std::fs::write(conf, pki().unauthenticated_config()).expect("write the configuration");
    let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .arg("127.0.0.1:0")
        .arg("--config")
        .arg(conf)
        .arg("--paged-dir")
        .arg(paged)
        .arg("--wal-dir")
        .arg(wal)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run the server");
    let (tx, lines) = std::sync::mpsc::channel();
    let err = child.stderr.take().expect("stderr");
    std::thread::spawn(move || {
        for l in std::io::BufRead::lines(std::io::BufReader::new(err)).map_while(Result::ok) {
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    // The keys' line is in the boot's one list of weakened defaults
    // (remediation plan M33), said once the boot has found what it weakens,
    // after the line that says encryption at rest is on.
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut said = Vec::new();
    while let Ok(l) = lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        let done = l.contains("WEAKENED DEFAULT: keys: no [keys] configured");
        said.push(l);
        if done {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let text = said.join("\n");
    let line = said
        .iter()
        .find(|l| l.contains("WEAKENED DEFAULT: keys: no [keys] configured"))
        .unwrap_or_else(|| panic!("the boot did not say its keystore was generated:\n{text}"))
        .clone();
    (line, text)
}

/// A boot with no `[keys]` generates its keystore beside the data, and says
/// as a weakened default that its unlock file shares the data's filesystem.
/// With the log kept apart, the check against the log's filesystem is not
/// made (the generated keystore allows colocated unlock material), so the
/// line names the log directory too, and says whether the unlock file shares
/// its filesystem. A `--wal-dir` that is the paged directory itself keeps
/// the log beside the data, as no `--wal-dir` does (`engram_log::place_wal`):
/// nothing is kept apart, and the line is the one a boot without it says.
#[test]
fn a_generated_keystores_weakened_default_names_the_log_kept_apart() {
    let (data, log, apart) = places();
    let (paged, wal) = (data.p("paged"), log.p("wal"));
    let (line, _) = generated_keys_line(&data.p("engram.toml"), &paged, &wal);
    assert!(
        line.contains(&wal.display().to_string()),
        "the weakened default does not name the log directory kept apart, {}:\n{line}",
        wal.display()
    );
    let (says, kind) = if apart {
        ("not that of its write-ahead log", "another filesystem")
    } else {
        ("and that of its write-ahead log", "the same filesystem")
    };
    assert!(line.contains(says), "the weakened default does not say the log is on {kind}:\n{line}");

    // The log directory is the data directory: the log is beside the data,
    // and the line says no more than a boot with no log directory does.
    let beside = data.p("beside");
    let (line, text) = generated_keys_line(&data.p("beside.toml"), &beside, &beside);
    assert!(
        !line.contains("kept apart") && !line.contains("write-ahead log"),
        "the weakened default names a log kept apart, though --wal-dir is the paged directory {} and the log is \
         beside the data:\n{line}\n\nthe boot said:\n{text}",
        beside.display()
    );
    assert!(
        line.contains(
            "whose unlock file shares the data's filesystem: a copy of the data directory is protected, a copy of the \
             whole disk is not"
        ),
        "the weakened default is not the one a boot with its log beside the data says:\n{line}"
    );
}

/// A `--wal-dir` that is the paged directory itself keeps the log beside
/// the data, so a configured keystore's unlock material there is refused as
/// beside the data, by the keystore's own comparison, and not as on the
/// filesystem of a log kept apart: there is none.
#[test]
fn unlock_material_beside_a_log_kept_with_the_data_is_refused_as_beside_the_data() {
    let (data, _, _) = places();
    let dir = data.p("paged");
    std::fs::create_dir_all(&dir).expect("data dir");
    std::fs::create_dir_all(data.p("keys")).expect("keys dir");
    let unlock = data.p("keys/unlock");
    let sec = engram_server::config::SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n{}",
        lit(&data.p("keys/keystore")),
        lit(&unlock),
        pki().tls_section(),
    ))
    .expect("parses");
    let refused = match engram_server::at_rest::prepare_with_log_dir(&sec, &dir, Some(&dir)) {
        Ok(_) => panic!("unlock material beside the data, {}, was taken", unlock.display()),
        Err(e) => e,
    };
    // An unlock file not made yet is judged by the directory it would be
    // made in, which the refusal names.
    assert!(
        refused.contains(&data.p("keys").display().to_string()) && refused.contains("same filesystem as the data"),
        "the unlock file beside the data was not refused as beside the data:\n{refused}"
    );
    assert!(
        !refused.contains("write-ahead log"),
        "the unlock file was refused as on the filesystem of a log kept apart, though the log is beside the data:\n{refused}"
    );
    assert!(!unlock.exists(), "the refused boot made the unlock file beside the data");
}
