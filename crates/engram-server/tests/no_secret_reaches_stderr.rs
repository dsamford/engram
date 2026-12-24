#![allow(clippy::disallowed_methods)]
//! No secret reaches stderr (remediation gate G8; the posture review's H9).
//! Wherever a container platform runs the server, stderr is a log pipeline:
//! every line is collected, shipped and kept, and whoever reads the logs
//! reads it. So the two pieces of recovery material the server once printed
//! there are delivered another way:
//!
//! - a split keystore is never created at boot. `engram-server keystore init`
//!   is the ceremony, and it writes each share to a file of its own. A boot
//!   with split unlock and no keystore refuses and names the command;
//! - the bootstrap token is written to a file in the configuration's
//!   directory, readable by its owner only, and the log names only the path.
//!
//! Each test runs the shipped binary and reads everything it prints.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_keystore::{Keystore, KeystoreError, SecretRef, UnlockSource};
use engram_test_tls::{Stream, pki};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-no-secret-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data")).expect("dir");
        Scratch(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn write(&self, rel: &str, text: &str) -> PathBuf {
        let p = self.p(rel);
        std::fs::write(&p, text).expect("write");
        p
    }
    /// `engram.toml`, holding `text` after the harness's `[tls]`: the server
    /// serves TLS, as a deployment does.
    fn configure(&self, text: &str) -> PathBuf {
        self.write("engram.toml", &format!("{}\n{text}", pki().tls_section()))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Fail unless `path` is readable by its owner only, as the platform says
/// and not as the code under test reads it: on Unix by its mode; on Windows
/// by its security descriptor as PowerShell's `Get-Acl` gives it, in SDDL —
/// its access control list PROTECTED, taking nothing from its directory, and
/// letting in no one but its owner, SYSTEM, Administrators and the account
/// the server runs as, this test's, which the server grants. That account
/// need not be the owner: a directory a test made with `std` and the server
/// then closed keeps the owner it was made with, which for an elevated
/// administrator on Windows Server is Administrators. The account is read as
/// SDDL writes it: its SID, or `LA` for a machine's built-in administrator.
fn assert_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o077, 0, "{} is readable by its owner only: {mode:o}", path.display());
    }
    #[cfg(windows)]
    {
        let out = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-Acl -LiteralPath $env:ENGRAM_ACL_OF).Sddl; \
                 $me = [Security.Principal.WindowsIdentity]::GetCurrent().User; \
                 (New-Object Security.AccessControl.RawSecurityDescriptor ([Security.AccessControl.ControlFlags]::None, \
                 $me, $null, $null, $null)).GetSddlForm('Owner')",
            ])
            .env("ENGRAM_ACL_OF", path)
            // A parent PowerShell 7 hands on its own modules, which this one cannot load.
            .env_remove("PSModulePath")
            .output()
            .expect("run powershell");
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let mut lines = text.lines().map(str::trim);
        let (s, me) = (lines.next().unwrap_or_default(), lines.next().unwrap_or_default());
        assert!(
            out.status.success() && s.starts_with("O:") && me.starts_with("O:"),
            "Get-Acl {}: {text}",
            path.display()
        );
        let me = &me[2..];
        let owner = s[2..].split(['G', 'D']).next().unwrap_or_default().trim_end_matches(':');
        let dacl = s.split("D:").nth(1).unwrap_or_default();
        let dacl = dacl.split("S:").next().unwrap_or_default();
        let (flags, entries) = dacl.split_at(dacl.find('(').unwrap_or(dacl.len()));
        assert!(flags.contains('P'), "{} takes its directory's access control list: {s}", path.display());
        for entry in entries.trim_start_matches('(').trim_end_matches(')').split(")(") {
            let fields: Vec<&str> = entry.split(';').collect();
            let (kind, trustee) = (fields[0], fields.get(5).copied().unwrap_or_default());
            assert!(
                kind == "D" || (kind == "A" && [owner, me, "SY", "BA"].contains(&trustee)),
                "{} lets {trustee} in ({entry}): {s}",
                path.display()
            );
        }
    }
}

/// A process of the binary and every line it printed, on either stream.
struct Run {
    child: Child,
    lines: Receiver<String>,
    said: Vec<String>,
}

impl Run {
    fn start(args: &[&std::ffi::OsStr]) -> Run {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-server"));
        cmd.args(args);
        Run::spawn(cmd)
    }

    /// The binary, run from `dir`, so relative paths are relative to it.
    fn start_in(dir: &Path, args: &[&std::ffi::OsStr]) -> Run {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-server"));
        cmd.args(args).current_dir(dir);
        Run::spawn(cmd)
    }

    fn spawn(mut cmd: Command) -> Run {
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let (tx, lines) = channel();
        let out = child.stdout.take().expect("stdout");
        let err = child.stderr.take().expect("stderr");
        let tx2 = tx.clone();
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                if tx2.send(l).is_err() {
                    break;
                }
            }
        });
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Run {
            child,
            lines,
            said: Vec::new(),
        }
    }

    /// Read until a line contains `needle` (`Some(line)`), the process exits
    /// (`None`, with everything it printed read), or `within` passes.
    fn until(&mut self, needle: &str, within: Duration) -> Option<String> {
        let deadline = Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                let _ = self.child.kill();
                panic!("the binary neither said {needle:?} nor exited:\n{}", self.said.join("\n"));
            }
            match self.lines.recv_timeout(left.min(Duration::from_millis(200))) {
                Ok(l) => {
                    self.said.push(l.clone());
                    if l.contains(needle) {
                        return Some(l);
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return None,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }

    /// Wait until the server is SERVING — it prints "listening on" once its
    /// boot is done, and a HELLO answered over TLS is what serving is — and
    /// return its address, with every line the boot printed read. `None`
    /// when the process exited instead.
    fn serving(&mut self) -> Option<SocketAddr> {
        self.serving_by(|addr| hello(addr).is_some())
    }

    /// [`Run::serving`], with `answered` saying whether the server at an
    /// address answered a HELLO: for a server with no configuration file,
    /// which cannot have `[tls]`.
    fn serving_by(&mut self, answered: impl Fn(SocketAddr) -> bool) -> Option<SocketAddr> {
        let line = self.until("listening on", Duration::from_secs(60))?;
        let addr: SocketAddr = line
            .rsplit("://")
            .next()
            .expect("an address")
            .trim()
            .parse()
            .expect("the listening address");
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if answered(addr) {
                // What the boot printed before it served is in the pipe.
                let settle = Instant::now() + Duration::from_millis(300);
                while let Ok(l) = self.lines.recv_timeout(settle.saturating_duration_since(Instant::now())) {
                    self.said.push(l);
                }
                return Some(addr);
            }
            if self.child.try_wait().expect("try_wait").is_some() {
                while let Ok(l) = self.lines.recv_timeout(Duration::from_millis(300)) {
                    self.said.push(l);
                }
                return None;
            }
            assert!(Instant::now() < deadline, "the server never served:\n{}", self.text());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Run to completion: its exit status, with everything it printed read.
    fn finish(mut self, within: Duration) -> (ExitStatus, Vec<String>) {
        assert!(
            self.until("\u{0}never printed\u{0}", within).is_none(),
            "unreachable: the needle is never printed"
        );
        let status = self.child.wait().expect("wait");
        (status, std::mem::take(&mut self.said))
    }

    fn text(&self) -> String {
        self.said.join("\n")
    }
}

impl Drop for Run {
    /// A failing test never leaves a server running.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn os<S: AsRef<std::ffi::OsStr> + ?Sized>(s: &S) -> &std::ffi::OsStr {
    s.as_ref()
}

/// Every run of 60 or more hex digits in `text`. A share is 66 of them, an
/// unlock key 64 and a bootstrap token 64 after its prefix; nothing the
/// server prints of its own is that long.
fn long_hex(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut run = String::new();
    for c in text.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_hexdigit() {
            run.push(c);
        } else {
            if run.len() >= 60 {
                out.push(run.clone());
            }
            run.clear();
        }
    }
    out
}

/// A `[keys]` section unlocking with the shares at `shares`. Colocated
/// unlock material is accepted because a test's scratch directory shares a
/// filesystem with its data; what is under test is where the shares go.
fn split_config(d: &Scratch, shares: &[PathBuf]) -> PathBuf {
    let list = shares
        .iter()
        .map(|p| format!("'file:{}'", p.display()))
        .collect::<Vec<_>>()
        .join(", ");
    d.configure(&format!(
        "[auth]\nbootstrap_minutes = 0\n\n[keys]\nkeystore = '{}'\nunlock_shares = [{list}]\n\
         allow_colocated_unlock = true\n",
        d.p("keys/keystore").display()
    ))
}

#[test]
fn the_keystore_shares_never_reach_stderr() {
    let d = Scratch::new("shares");
    std::fs::create_dir_all(d.p("keys")).expect("dir");
    let share_dir = d.p("ceremony");
    let chosen = [share_dir.join("share-1"), share_dir.join("share-3")];
    let config = split_config(&d, &chosen);
    let serve = |d: &Scratch| {
        Run::start(&[
            os("127.0.0.1:0"),
            os("--data-dir"),
            d.p("data").as_os_str(),
            os("--config"),
            config.as_os_str(),
        ])
    };

    // A boot with split unlock and no keystore: no share reaches the log,
    // because none is dealt. The boot refuses, and names the ceremony.
    let mut boot = serve(&d);
    let served = boot.serving();
    let leaked = long_hex(&boot.text());
    assert!(leaked.is_empty(), "a share reached stderr at boot: {leaked:?}\n{}", boot.text());
    assert!(served.is_none(), "a split keystore was created at boot:\n{}", boot.text());
    let (status, said) = boot.finish(Duration::from_secs(30));
    assert!(!status.success(), "the boot is refused: {said:?}");
    assert!(
        said.iter().any(|l| l.contains("keystore init") && l.contains("--split")),
        "the refusal names the ceremony: {said:?}"
    );
    assert!(!d.p("keys/keystore").exists(), "the refused boot created no keystore");

    // The ceremony: every share goes to a file of its own, and none to either
    // stream.
    let init = Run::start(&[
        os("keystore"),
        os("init"),
        os("--config"),
        config.as_os_str(),
        os("--split"),
        os("2/3"),
        os("--share-dir"),
        share_dir.as_os_str(),
    ]);
    let (status, said) = init.finish(Duration::from_secs(60));
    assert!(status.success(), "keystore init failed: {said:?}");
    let shares: Vec<String> = (1..=3)
        .map(|i| std::fs::read_to_string(share_dir.join(format!("share-{i}"))).expect("a share file"))
        .collect();
    let printed = said.join("\n");
    for (i, s) in shares.iter().enumerate() {
        assert!(s.trim().len() >= 60, "share {} holds a share: {s:?}", i + 1);
        assert!(!printed.contains(s.trim()), "share {} reached the ceremony's output", i + 1);
    }
    assert!(long_hex(&printed).is_empty(), "the ceremony printed key material: {printed}");
    assert!(
        printed.contains(&share_dir.join("share-1").display().to_string()),
        "the ceremony names where each share went: {printed}"
    );

    // Two of the three open it, and the boot that does says none of them.
    let mut boot = serve(&d);
    let served = boot.serving();
    assert!(served.is_some(), "two shares open the keystore:\n{}", boot.text());
    let text = boot.text();
    for (i, s) in shares.iter().enumerate() {
        assert!(!text.contains(s.trim()), "share {} reached stderr at boot", i + 1);
    }
    assert!(long_hex(&text).is_empty(), "key material reached stderr at boot: {text}");
}

#[test]
fn a_keystore_init_writes_k_of_n_shares_any_k_of_which_open_it() {
    let d = Scratch::new("init");
    let keystore = d.p("keys/keystore");
    let share_dir = d.p("ceremony");
    let init = || {
        Run::start(&[
            os("keystore"),
            os("init"),
            os("--keystore"),
            keystore.as_os_str(),
            os("--split"),
            os("3/5"),
            os("--share-dir"),
            share_dir.as_os_str(),
        ])
    };
    let (status, said) = init().finish(Duration::from_secs(60));
    assert!(status.success(), "keystore init failed: {said:?}");
    assert!(keystore.exists(), "the keystore was created: {said:?}");
    let files: Vec<PathBuf> = (1..=5).map(|i| share_dir.join(format!("share-{i}"))).collect();
    for f in &files {
        assert!(f.exists(), "{} was written: {said:?}", f.display());
        assert_owner_only(f);
    }
    assert_owner_only(&keystore);
    assert!(!share_dir.join("share-6").exists(), "five shares, not more");

    // Any three open it; two do not.
    let refs = |pick: &[usize]| {
        UnlockSource::Split(pick.iter().map(|i| SecretRef::File(files[*i].clone())).collect())
    };
    for pick in [[0usize, 1, 2], [0, 2, 4], [1, 3, 4]] {
        Keystore::open(&keystore, &refs(&pick), None)
            .unwrap_or_else(|e| panic!("shares {pick:?} open the keystore: {e}"));
    }
    assert_eq!(
        Keystore::open(&keystore, &refs(&[1, 4]), None).err(),
        Some(KeystoreError::NotEnoughShares { got: 2, need: 3 })
    );

    // A second ceremony over the same keystore refuses, and leaves every
    // share as it was.
    let before: Vec<Vec<u8>> = files.iter().map(|f| std::fs::read(f).expect("read")).collect();
    let (status, said) = init().finish(Duration::from_secs(60));
    assert!(!status.success(), "a second ceremony over a keystore is refused: {said:?}");
    let after: Vec<Vec<u8>> = files.iter().map(|f| std::fs::read(f).expect("read")).collect();
    assert_eq!(before, after, "the refused ceremony changed a share");
    Keystore::open(&keystore, &refs(&[0, 1, 2]), None).expect("the keystore still opens");
}

/// A share file that is created and then cannot be written — a full disk —
/// is removed, not left holding part of a share: a share file already there
/// refuses every later ceremony into that directory. The ceremony runs under
/// a file-size limit of zero, with SIGXFSZ ignored so that a write past it
/// fails with EFBIG instead of killing the process: every file is created,
/// and nothing can be written to one.
#[cfg(unix)]
#[test]
fn a_share_that_cannot_be_written_whole_leaves_no_file_behind() {
    let d = Scratch::new("efbig");
    let keystore = d.p("keys/keystore");
    let share_dir = d.p("ceremony");
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg("trap '' XFSZ; ulimit -f 0; exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_engram-server"))
        .args([os("keystore"), os("init"), os("--keystore"), keystore.as_os_str()])
        .args([os("--split"), os("2/3"), os("--share-dir"), share_dir.as_os_str()]);
    let (status, said) = Run::spawn(cmd).finish(Duration::from_secs(60));
    assert!(!status.success(), "a ceremony that cannot write its shares fails: {said:?}");
    assert!(
        said.iter().any(|l| l.contains("write a share")),
        "it says which write failed: {said:?}"
    );
    let left = files(&share_dir);
    assert!(left.is_empty(), "no share file is left behind: {left:?}\n{said:?}");
    assert!(!keystore.exists(), "and no keystore is created");
}

/// An operator who types the passphrase itself where `keystore init` wants
/// to be told where it is (`--unlock hunter2` for `--unlock
/// passphrase:file:PATH`), or pastes it where an option belongs, is refused
/// — and the refusal names the mistake, never the value: what it would
/// repeat is the secret.
#[test]
fn a_mistyped_unlock_value_never_reaches_stderr() {
    let d = Scratch::new("mistyped");
    let keystore = d.p("keys/keystore");
    for args in [
        vec![os("keystore"), os("init"), os("--keystore"), keystore.as_os_str(), os("--unlock"), os("correct-horse-battery-staple")],
        vec![os("keystore"), os("init"), os("correct-horse-battery-staple"), keystore.as_os_str()],
    ] {
        let (status, said) = Run::start(&args).finish(Duration::from_secs(60));
        assert!(!status.success(), "a mistyped keystore init is refused: {said:?}");
        let text = said.join("\n");
        assert!(
            !text.contains("correct-horse-battery-staple") && !text.contains("horse"),
            "the mistyped value reached the log:\n{text}"
        );
        assert!(text.contains("keystore init"), "the refusal says what it refused:\n{text}");
        assert!(!keystore.exists(), "and no keystore is created");
    }
}

// ─── The bootstrap token ────────────────────────────────────────────────────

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
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

/// The next message's tag; `None` when the connection fails first.
fn read_one(sock: &mut impl Read) -> Option<u8> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return Some(tag);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// A TLS connection that has said HELLO and been answered — which only a
/// server past its boot does. `None` on any failure.
fn hello(addr: SocketAddr) -> Option<Stream> {
    let sock = engram_test_tls::stream(addr).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(20))).ok()?;
    greeted(sock)
}

/// `sock` past Bolt's handshake and an answered HELLO. `None` on any
/// failure.
fn greeted<S: Read + Write>(mut sock: S) -> Option<S> {
    sock.write_all(&DRIVER_HANDSHAKE).ok()?;
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).ok()?;
    sock.write_all(&msg(0x01, vec![map(&[])])).ok()?;
    (read_one(&mut sock)? == 0x70).then_some(sock)
}

/// LOGON as `who` with `password` over TLS: the reply's tag.
fn logon(addr: SocketAddr, who: &str, password: &str) -> u8 {
    logon_on(hello(addr).expect("HELLO"), who, password)
}

/// LOGON as `who` with `password` on `sock`, a connection past HELLO: the
/// reply's tag.
fn logon_on<S: Read + Write>(mut sock: S, who: &str, password: &str) -> u8 {
    let s = |v: &str| Value::Str(v.into());
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s(password))])],
    ))
    .expect("logon");
    read_one(&mut sock).expect("a reply to LOGON")
}

/// Every file under `dir`, recursively.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn the_bootstrap_token_is_written_to_an_owner_only_file_not_the_log() {
    let d = Scratch::new("bootstrap");
    // The token is presented over TLS below.
    let config = d.configure("[auth]\nbootstrap_minutes = 5\n");
    let mut srv = Run::start(&[
        os("127.0.0.1:0"),
        os("--data-dir"),
        d.p("data").as_os_str(),
        os("--config"),
        config.as_os_str(),
    ]);
    let addr = srv
        .serving()
        .unwrap_or_else(|| panic!("the server did not start:\n{}", srv.text()));
    let log = srv.text();
    assert!(
        !log.contains(engram_authz::BOOTSTRAP_TOKEN_PREFIX) && long_hex(&log).is_empty(),
        "the bootstrap token reached the log:\n{log}"
    );

    // The file, beside the configuration, and named by the log.
    let file = d.p("engram.bootstrap-token");
    assert!(
        log.lines().any(|l| l.contains("bootstrap token") && l.contains(&file.display().to_string())),
        "the log names the token's file, {}:\n{log}",
        file.display()
    );
    // The file's contents, exactly as they are, are the password: the boot
    // line says so, and a password is compared byte for byte.
    let token = std::fs::read_to_string(&file).expect("the token file");
    let token = token.as_str();
    assert!(token.starts_with(engram_authz::BOOTSTRAP_TOKEN_PREFIX), "a token: {token:?}");
    assert!(!log.contains(token), "the token reached the log");
    // Owner-only on Unix by its mode, and on Windows by its access control
    // list (remediation plan M17), which once was its directory's.
    assert_owner_only(&file);
    // Where the file cannot be made readable by its owner only, that is a
    // weakened default, said at boot like every other — and nowhere else.
    let weakened = log
        .lines()
        .any(|l| l.contains("WEAKENED DEFAULT: auth.bootstrap_minutes") && l.contains("bootstrap token"));
    assert_eq!(
        weakened,
        !engram_keystore::OWNER_ONLY_FILES,
        "the token file is a weakened default exactly where it is not owner-only:\n{log}"
    );
    let elsewhere: Vec<PathBuf> = files(&d.0)
        .into_iter()
        .filter(|p| *p != file)
        .filter(|p| std::fs::read(p).is_ok_and(|b| b.windows(token.len()).any(|w| w == token.as_bytes())))
        .collect();
    assert!(elsewhere.is_empty(), "the token is written only to its file: {elsewhere:?}");

    // It is the token: it opens a session over loopback, once.
    assert_eq!(logon(addr, engram_authz::BOOTSTRAP_PRINCIPAL, token), 0x70, "the token opens a session");
    assert_eq!(logon(addr, engram_authz::BOOTSTRAP_PRINCIPAL, token), 0x7F, "and only one");
}

/// Nothing of a token reached `log`, and no file under `d` holds one.
fn no_token_anywhere(d: &Scratch, log: &str) {
    assert!(
        !log.contains(engram_authz::BOOTSTRAP_TOKEN_PREFIX) && long_hex(log).is_empty(),
        "a bootstrap token reached the log:\n{log}"
    );
    let prefix = engram_authz::BOOTSTRAP_TOKEN_PREFIX.as_bytes();
    let holding: Vec<PathBuf> = files(&d.0)
        .into_iter()
        .filter(|p| std::fs::read(p).is_ok_and(|b| b.windows(prefix.len()).any(|w| w == prefix)))
        .collect();
    assert!(holding.is_empty(), "a token was left on disk: {holding:?}");
}

/// A configuration file named without a directory — `--config engram.toml`,
/// run from the directory that holds it — has its token written beside it,
/// and armed. The file's parent is the empty path, which names the working
/// directory; synced as it stands, it opened nothing on Unix, and the token
/// was written and then not armed, leaving a server with no administrator
/// and no way to make one.
#[test]
fn a_bootstrap_token_is_armed_beside_a_configuration_file_named_without_a_directory() {
    let d = Scratch::new("bare");
    // The token is presented over TLS below.
    d.configure("[auth]\nbootstrap_minutes = 5\n");
    let mut srv = Run::start_in(
        &d.0,
        &[os("127.0.0.1:0"), os("--data-dir"), os("data"), os("--config"), os("engram.toml")],
    );
    let addr = srv
        .serving()
        .unwrap_or_else(|| panic!("the server did not start:\n{}", srv.text()));
    let log = srv.text();
    assert!(
        log.lines()
            .any(|l| l.contains("bootstrap token was minted") && l.contains("engram.bootstrap-token")),
        "the token is armed, and the log names its file:\n{log}"
    );
    let token = std::fs::read_to_string(d.p("engram.bootstrap-token")).expect("the token file");
    assert!(!log.contains(&token), "the token reached the log");
    assert_eq!(logon(addr, engram_authz::BOOTSTRAP_PRINCIPAL, &token), 0x70, "the token opens a session");
}

/// A token that cannot be written is not armed, and goes nowhere else: not
/// to the log, and not left in a temporary file. The log says so and names
/// the path. Here a directory stands where the file would go.
#[test]
fn a_bootstrap_token_that_cannot_be_written_is_not_armed() {
    let d = Scratch::new("unwritable");
    let config = d.configure("[auth]\nbootstrap_minutes = 5\n");
    let file = d.p("engram.bootstrap-token");
    std::fs::create_dir_all(&file).expect("a directory where the token file would go");
    let mut srv = Run::start(&[
        os("127.0.0.1:0"),
        os("--data-dir"),
        d.p("data").as_os_str(),
        os("--config"),
        config.as_os_str(),
    ]);
    let addr = srv
        .serving()
        .unwrap_or_else(|| panic!("the server did not start:\n{}", srv.text()));
    let log = srv.text();
    no_token_anywhere(&d, &log);
    assert!(
        log.lines()
            .any(|l| l.contains("no bootstrap token was armed") && l.contains(&file.display().to_string())),
        "the log says no token was armed, and names where it would have gone:\n{log}"
    );
    assert_eq!(
        logon(addr, engram_authz::BOOTSTRAP_PRINCIPAL, "bootstrap-anything"),
        0x7F,
        "no bootstrap session opens"
    );
}

/// With no configuration file the server has no `[tls]` and runs the default
/// profile, so it refuses a bootstrap token over plaintext before it checks
/// it (decision D11), and no client could present one it minted: it mints
/// none (ledger L-944, the owner's decision of 2026-10-17) — not in the keys
/// directory generated beside the data directory, where one went before —
/// and the log says that bootstrapping needs a configuration file with
/// `[tls]`. A token an earlier boot left there opens nothing, and is removed
/// as at any boot that mints none. With no data directory either, the same
/// line is said, and nothing is left where the server runs. (A token with
/// nowhere to be delivered, which the binary no longer reaches, is a
/// library's case: `a_database_with_nowhere_to_deliver_a_bootstrap_token_mints_none`.)
///
/// Nothing connects: the boot's own lines are the evidence, read as they are
/// said.
#[test]
fn with_no_configuration_file_no_bootstrap_token_is_written_and_the_log_says_bootstrapping_needs_one_with_tls() {
    let d = Scratch::new("no-config");
    // What an earlier boot left where a token went with no configuration
    // file, `DATA.keys/bootstrap-token`.
    let earlier = d.p("data.keys").join("bootstrap-token");
    std::fs::create_dir_all(d.p("data.keys")).expect("the keys directory");
    std::fs::write(&earlier, format!("{}{}", engram_authz::BOOTSTRAP_TOKEN_PREFIX, "0".repeat(64)))
        .expect("an earlier boot's token");
    let mut srv = Run::start(&[os("127.0.0.1:0"), os("--data-dir"), d.p("data").as_os_str()]);
    // The first line the boot says of a bootstrap token.
    let line = srv
        .until("bootstrap token", Duration::from_secs(60))
        .unwrap_or_else(|| panic!("the server exited before it said anything of a bootstrap token:\n{}", srv.text()));
    assert!(
        line.contains("no bootstrap token was minted")
            && line.contains("no configuration file")
            && line.contains("bootstrapping needs a configuration file with [tls]"),
        "the boot did not say that bootstrapping needs a configuration file with [tls]: {line}\n{}",
        srv.text()
    );
    srv.until("removed the bootstrap token an earlier boot left", Duration::from_secs(60))
        .unwrap_or_else(|| panic!("the server exited before it removed the earlier token:\n{}", srv.text()));
    assert!(
        !srv.text().contains("bootstrap token was minted and"),
        "a bootstrap token was minted with no configuration file:\n{}",
        srv.text()
    );
    assert!(!earlier.exists(), "the token an earlier boot left was not removed");
    no_token_anywhere(&d, &srv.text());
    drop(srv);

    // Neither a configuration file nor a data directory: run from a
    // directory of its own, where a token with a relative path would land.
    let bare = Scratch::new("no-config-no-data");
    let mut srv = Run::start_in(&bare.0, &[os("127.0.0.1:0")]);
    let line = srv
        .until("bootstrap token", Duration::from_secs(60))
        .unwrap_or_else(|| panic!("the server exited before it said anything of a bootstrap token:\n{}", srv.text()));
    assert!(
        line.contains("no bootstrap token was minted") && line.contains("bootstrapping needs a configuration file with [tls]"),
        "with no data directory either, the boot did not say that bootstrapping needs a configuration file with \
         [tls]: {line}\n{}",
        srv.text()
    );
    no_token_anywhere(&bare, &srv.text());
}

/// A keys directory a build before owner-only directories made beside the
/// data — with the default mode on Unix, and on Windows with a list taken
/// from the directory it is in — is not left as it is for being there
/// first: the next boot over it closes it to its owner, and says so. The
/// configuration file holds only `[tls]`, so no `[keys]` is configured and
/// the keystore is generated beside the data.
#[test]
fn a_keys_directory_an_earlier_build_left_open_is_closed_when_the_server_boots() {
    let d = Scratch::new("open-keys-dir");
    let config = d.configure("");
    let log = a_boot_over_an_open_keys_directory(
        &d,
        &[os("127.0.0.1:0"), os("--config"), config.as_os_str(), os("--data-dir"), d.p("data").as_os_str()],
    );
    assert!(
        log.lines().any(|l| l.contains("the data is encrypted at rest under a keystore generated beside it")),
        "the boot went another way than encryption at rest's:\n{log}"
    );
}

/// The same with encryption at rest off: the keys directory then holds only
/// the audit key's keystore, which the audit trail's boot makes and closes
/// in place of encryption at rest's.
#[test]
fn a_keys_directory_an_earlier_build_left_open_is_closed_when_a_server_with_encryption_at_rest_off_boots() {
    let d = Scratch::new("open-keys-dir-plain");
    let config = d.configure("[auth]\nmode = \"off\"\n\n[encryption]\nat_rest = false\n");
    let log = a_boot_over_an_open_keys_directory(
        &d,
        &[os("127.0.0.1:0"), os("--config"), config.as_os_str(), os("--data-dir"), d.p("data").as_os_str()],
    );
    assert!(
        log.lines().any(|l| l.contains("the audit trail is sealed under a keystore generated beside the data")),
        "the boot went another way than the audit trail's alone:\n{log}"
    );
}

/// Boot with `args` over `d`, whose `data.keys` is made first and opened to
/// others as an earlier build left it; fail unless the boot closes it and
/// says so. What the boot printed.
fn a_boot_over_an_open_keys_directory(d: &Scratch, args: &[&std::ffi::OsStr]) -> String {
    let keys = d.p("data.keys");
    std::fs::create_dir(&keys).expect("the keys directory, as an earlier build made it");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    #[cfg(windows)]
    {
        let out = Command::new("icacls")
            .arg(&keys)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)(R)"])
            .output()
            .expect("run icacls");
        assert!(out.status.success(), "icacls: {}", String::from_utf8_lossy(&out.stdout));
    }
    let mut srv = Run::start(args);
    srv.serving()
        .unwrap_or_else(|| panic!("the server did not start:\n{}", srv.text()));
    let log = srv.text();
    assert_owner_only(&keys);
    assert!(
        log.lines()
            .any(|l| l.contains("the keys directory") && l.contains("it is now readable by its owner only")),
        "the log says the keys directory was closed:\n{log}"
    );
    log
}

/// A server whose security administrators come from single sign-on — an
/// `[[oidc.issuer]]` listing `admin_orgs`, whose members' tokens carry the
/// server's roles — has an administrator, and mints no bootstrap token at any
/// boot (remediation plan L3). The same issuer with no organisation listed
/// confers no server role, and a token is minted.
#[test]
fn an_administrator_from_single_sign_on_suppresses_the_bootstrap_token() {
    let issuer = |admin_orgs: &str| {
        format!(
            "[auth]\nbootstrap_minutes = 5\n\n[[oidc.issuer]]\nissuer = \"https://idp.example\"\n\
             audiences = [\"engram\"]\nadmin_orgs = {admin_orgs}\n"
        )
    };
    let d = Scratch::new("sso-admin");
    let config = d.configure(&issuer("[\"org-operator\"]"));
    let mut srv = Run::start(&[
        os("127.0.0.1:0"),
        os("--data-dir"),
        d.p("data").as_os_str(),
        os("--config"),
        config.as_os_str(),
    ]);
    let addr = srv
        .serving()
        .unwrap_or_else(|| panic!("the server did not start:\n{}", srv.text()));
    let log = srv.text();
    assert!(
        !log.contains("bootstrap token was minted") && !d.p("engram.bootstrap-token").exists(),
        "a server whose administrators come from single sign-on minted a bootstrap token:\n{log}"
    );
    no_token_anywhere(&d, &log);
    assert_eq!(
        logon(addr, engram_authz::BOOTSTRAP_PRINCIPAL, "bootstrap-anything"),
        0x7F,
        "no bootstrap session opens"
    );
    drop(srv);

    let d = Scratch::new("sso-tenants");
    let config = d.configure(&issuer("[]"));
    let mut srv = Run::start(&[
        os("127.0.0.1:0"),
        os("--data-dir"),
        d.p("data").as_os_str(),
        os("--config"),
        config.as_os_str(),
    ]);
    srv.serving()
        .unwrap_or_else(|| panic!("the server did not start:\n{}", srv.text()));
    assert!(
        srv.text().contains("bootstrap token was minted") && d.p("engram.bootstrap-token").exists(),
        "an issuer listing no organisation named an administrator:\n{}",
        srv.text()
    );
}

/// `[auth] bootstrap_token_file` puts the token where the operator names —
/// a directory of secrets the server may write when its configuration's
/// directory is read-only — and nowhere else; the directory made to hold it
/// is owner-only, and the log names the file.
#[test]
fn the_bootstrap_token_file_setting_places_the_token() {
    let d = Scratch::new("token-file");
    let file = d.p("secrets/engram/token");
    // The token is presented over TLS below.
    let config = d.configure(&format!(
        "[auth]\nbootstrap_minutes = 5\nbootstrap_token_file = '{}'\n",
        file.display()
    ));
    let mut srv = Run::start(&[
        os("127.0.0.1:0"),
        os("--data-dir"),
        d.p("data").as_os_str(),
        os("--config"),
        config.as_os_str(),
    ]);
    let addr = srv
        .serving()
        .unwrap_or_else(|| panic!("the server did not start:\n{}", srv.text()));
    let log = srv.text();
    assert!(
        log.lines()
            .any(|l| l.contains("bootstrap token was minted") && l.contains(&file.display().to_string())),
        "the log names the token's file, {}:\n{log}",
        file.display()
    );
    let token = std::fs::read_to_string(&file).expect("the token, where the setting put it");
    assert!(token.starts_with(engram_authz::BOOTSTRAP_TOKEN_PREFIX), "a token: {token:?}");
    assert!(!log.contains(&token), "the token reached the log");
    assert!(!d.p("engram.bootstrap-token").exists(), "the token went beside the configuration too");
    assert_owner_only(&file);
    assert_owner_only(&d.p("secrets/engram"));
    let elsewhere: Vec<PathBuf> = files(&d.0)
        .into_iter()
        .filter(|p| *p != file)
        .filter(|p| std::fs::read(p).is_ok_and(|b| b.windows(token.len()).any(|w| w == token.as_bytes())))
        .collect();
    assert!(elsewhere.is_empty(), "the token is written only to its file: {elsewhere:?}");
    assert_eq!(logon(addr, engram_authz::BOOTSTRAP_PRINCIPAL, &token), 0x70, "the token opens a session");
}

/// A token's file outlives its token: the token opened one session in the
/// process that minted it, and opens nothing in any other. The next boot
/// that finds a security administrator removes the file, says so naming
/// only its path, and leaves no token anywhere.
#[test]
fn a_spent_bootstrap_token_file_is_removed_once_an_administrator_exists() {
    let d = Scratch::new("spent");
    let start = |config: &Path| {
        // The operator's step after a kill: the dead server's lock.
        let _ = std::fs::remove_file(d.p("data").join(engram_store::dirlock::LOCK_FILE));
        let mut srv = Run::start(&[
            os("127.0.0.1:0"),
            os("--data-dir"),
            d.p("data").as_os_str(),
            os("--config"),
            config.as_os_str(),
        ]);
        let addr = srv
            .serving()
            .unwrap_or_else(|| panic!("the server did not start:\n{}", srv.text()));
        (srv, addr)
    };
    // The token is presented over TLS below.
    let config = d.configure("[auth]\nbootstrap_minutes = 5\n");
    let file = d.p("engram.bootstrap-token");
    let (srv, addr) = start(&config);
    let token = std::fs::read_to_string(&file).expect("the token file");
    assert_eq!(logon(addr, engram_authz::BOOTSTRAP_PRINCIPAL, &token), 0x70, "the token opens a session");
    drop(srv);
    assert!(file.exists(), "the spent token's file is still there");

    // The next boot finds a security administrator, named in the file.
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let verifier = d.write("sec.phc", &format!("{phc}\n"));
    d.configure(&format!(
        "[auth]\nbootstrap_minutes = 5\n\n[[auth.local]]\nsubject = \"sec\"\nverifier = 'file:{}'\n\
         roles = [\"security_admin\"]\n",
        verifier.display()
    ));
    let (srv, _) = start(&config);
    let log = srv.text();
    assert!(!file.exists(), "the spent token's file was left in place:\n{log}");
    assert!(
        log.lines().any(|l| l.contains("removed") && l.contains(&file.display().to_string())),
        "the log says the file was removed, naming it:\n{log}"
    );
    assert!(!log.contains("bootstrap token was minted"), "a token was minted beside an administrator:\n{log}");
    no_token_anywhere(&d, &log);
}

/// What an operator's file holds before the server is pointed at it.
const NOT_A_TOKEN: &str = "{\"db\": \"keep-these-bytes\"}\n";

/// A `bootstrap_token_file` that names a file holding something other than
/// a token — a mis-set path naming a secret, the keystore or the
/// configuration — is not replaced by the token: the boot leaves it as it
/// was, arms no token, and says why, naming the path.
#[test]
fn a_bootstrap_token_file_naming_another_file_is_never_overwritten() {
    let d = Scratch::new("token-file-taken");
    let file = d.write("secrets.json", NOT_A_TOKEN);
    let config = d.configure(&format!("[auth]\nbootstrap_minutes = 5\nbootstrap_token_file = '{}'\n", file.display()));
    let mut srv = Run::start(&[
        os("127.0.0.1:0"),
        os("--data-dir"),
        d.p("data").as_os_str(),
        os("--config"),
        config.as_os_str(),
    ]);
    let addr = srv
        .serving()
        .unwrap_or_else(|| panic!("the server did not start:\n{}", srv.text()));
    let log = srv.text();
    assert_eq!(
        std::fs::read_to_string(&file).expect("the operator's file"),
        NOT_A_TOKEN,
        "the bootstrap token replaced another file:\n{log}"
    );
    no_token_anywhere(&d, &log);
    assert!(
        log.lines().any(|l| l.contains("no bootstrap token was armed")
            && l.contains(&file.display().to_string())
            && l.contains("something other than a bootstrap token")),
        "the log says no token was armed, and why, naming the file:\n{log}"
    );
    assert_eq!(
        logon(addr, engram_authz::BOOTSTRAP_PRINCIPAL, "bootstrap-anything"),
        0x7F,
        "no bootstrap session opens"
    );
}

/// A boot that mints no token removes only a token from the file it names:
/// a `bootstrap_token_file` naming another file keeps it, byte for byte, and
/// the log says nothing of removing it. A token left in the delivery's
/// temporary beside it is removed, and the log names that path only.
#[test]
fn a_bootstrap_token_file_naming_another_file_is_never_removed() {
    let d = Scratch::new("token-file-kept");
    let file = d.write("secrets.json", NOT_A_TOKEN);
    let tmp = file.with_extension("bootstrap-token-tmp");
    std::fs::write(&tmp, format!("{}{}", engram_authz::BOOTSTRAP_TOKEN_PREFIX, "ab".repeat(32))).expect("plant");
    let config = d.configure(&format!("[auth]\nbootstrap_minutes = 0\nbootstrap_token_file = '{}'\n", file.display()));
    let mut srv = Run::start(&[
        os("127.0.0.1:0"),
        os("--data-dir"),
        d.p("data").as_os_str(),
        os("--config"),
        config.as_os_str(),
    ]);
    srv.serving()
        .unwrap_or_else(|| panic!("the server did not start:\n{}", srv.text()));
    let log = srv.text();
    assert_eq!(
        std::fs::read_to_string(&file).ok().as_deref(),
        Some(NOT_A_TOKEN),
        "a boot that minted no token removed or changed another file:\n{log}"
    );
    assert!(
        !log.lines().any(|l| l.contains("bootstrap token") && l.contains(&file.display().to_string())),
        "the log speaks of a token in a file that holds none:\n{log}"
    );
    assert!(!tmp.exists(), "the token left in the delivery's temporary was kept:\n{log}");
    assert!(
        log.lines()
            .any(|l| l.contains("removed the bootstrap token") && l.contains(&tmp.display().to_string())),
        "the log says the temporary was removed, naming it:\n{log}"
    );
    no_token_anywhere(&d, &log);
}

/// `bootstrap_token_file = ""` names no file, and is refused naming the
/// setting rather than taken as the working directory or ignored.
#[test]
fn an_empty_bootstrap_token_file_is_refused_naming_the_setting() {
    for empty in ["\"\"", "\"  \""] {
        let text = format!("[auth]\nbootstrap_token_file = {empty}\n");
        match engram_server::config::SecurityConfig::parse(&text) {
            Ok(_) => panic!("an empty bootstrap_token_file was accepted:\n{text}"),
            Err(e) => assert!(e.to_string().contains("auth.bootstrap_token_file"), "{e}"),
        }
    }
}

/// A FIFO standing at the token's path — which anyone who can write its
/// directory can plant — neither hangs the boot nor takes a token. A boot
/// that mints none does not open it, since opening a FIFO waits for a
/// writer, and serves; one that would mint a token arms none, and leaves
/// the FIFO where it is.
#[cfg(unix)]
#[test]
fn a_fifo_at_the_bootstrap_token_file_neither_hangs_the_boot_nor_takes_a_token() {
    use std::os::unix::fs::FileTypeExt;
    for (tag, auth) in [("fifo-spent", "bootstrap_minutes = 0"), ("fifo-minted", "bootstrap_minutes = 5")] {
        let d = Scratch::new(tag);
        let file = d.p("token");
        let made = Command::new("mkfifo").arg(&file).status().expect("run mkfifo");
        assert!(made.success(), "mkfifo {}", file.display());
        let config = d.configure(&format!("[auth]\n{auth}\nbootstrap_token_file = '{}'\n", file.display()));
        let mut srv = Run::start(&[
            os("127.0.0.1:0"),
            os("--data-dir"),
            d.p("data").as_os_str(),
            os("--config"),
            config.as_os_str(),
        ]);
        let addr = srv
            .serving()
            .unwrap_or_else(|| panic!("{auth}: the server did not start:\n{}", srv.text()));
        let log = srv.text();
        assert!(
            std::fs::symlink_metadata(&file).is_ok_and(|m| m.file_type().is_fifo()),
            "{auth}: the FIFO was replaced or removed:\n{log}"
        );
        assert!(!log.contains("bootstrap token was minted"), "{auth}: a token was armed over a FIFO:\n{log}");
        assert_eq!(
            logon(addr, engram_authz::BOOTSTRAP_PRINCIPAL, "bootstrap-anything"),
            0x7F,
            "{auth}: no bootstrap session opens"
        );
    }
}
