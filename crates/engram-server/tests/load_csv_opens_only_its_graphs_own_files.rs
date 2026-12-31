//! What `LOAD CSV` may open: a plain file of its graph's own folder, and
//! nothing a name, a link, a pipe or a neighbour's number leads to.
//!
//! The links, the pipe and the modes are asked on Unix, where a test may make
//! them; the names, the hard link and the lengths everywhere.

#![allow(clippy::disallowed_methods)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_graph::csv_source::{CsvRefusal, CsvSource, plain_name};
use engram_key::{Namespace, Realm};
use engram_server::config::{AuditSettings, SecurityConfig};
use engram_server::ServerConfig;
use engram_server::csv_files::{own_places, source_for};

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Only its owner may write to `dir`; others may read it.
fn closed(dir: &Path) {
    #[cfg(unix)]
    mode(dir, 0o755);
    #[cfg(not(unix))]
    let _ = dir;
}

#[cfg(unix)]
fn mode(at: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

impl Folder {
    /// `csv/7/3/people.csv` and `csv/8/3/theirs.csv`, and `outside.csv`.
    fn new(name: &str) -> Folder {
        let dir = std::env::temp_dir().join(format!("engram-load-csv-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = Folder(dir);
        for (realm, file) in [("7", "people.csv"), ("8", "theirs.csv")] {
            std::fs::create_dir_all(d.p(&format!("csv/{realm}/3"))).expect("mkdir");
            std::fs::write(d.p(&format!("csv/{realm}/3/{file}")), "id,name\n1,Ada\n").expect("write");
            closed(&d.p(&format!("csv/{realm}")));
            closed(&d.p(&format!("csv/{realm}/3")));
        }
        closed(&d.p("csv"));
        std::fs::write(d.p("outside.csv"), "secret\n").expect("write");
        // Whose it is says who may own the others, where that is asked.
        std::fs::create_dir(d.p("data")).expect("mkdir");
        d
    }

    fn p(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn config(&self) -> SecurityConfig {
        self.config_of("csv")
    }

    fn config_of(&self, name: &str) -> SecurityConfig {
        SecurityConfig { load_csv_dir: Some(self.p(name)), data_dir: Some(self.p("data")), ..SecurityConfig::default() }
    }

    fn source(&self) -> Arc<dyn CsvSource> {
        source_for(Some(&self.config()), &self.config().own_places(), 8).expect("a folder of its own").expect("a source")
    }
}

/// The whole of what `url` names for realm `realm`'s namespace 3.
fn read(source: &dyn CsvSource, realm: u32, url: &str) -> Result<String, CsvRefusal> {
    let mut file = source.open(Realm(realm), Namespace(3), url)?;
    let (mut out, mut piece) = (Vec::new(), [0u8; 5]);
    loop {
        match file.read(&mut piece)? {
            0 => return Ok(String::from_utf8(out).expect("text")),
            n => out.extend_from_slice(&piece[..n]),
        }
    }
}

const PEOPLE: &str = "id,name\n1,Ada\n";

#[test]
fn without_a_folder_there_is_no_source() {
    assert!(source_for(None, &[], 8).expect("no configuration").is_none());
    assert!(source_for(Some(&SecurityConfig::default()), &[], 8).expect("none named").is_none());
}

#[test]
fn a_graph_reads_its_own_files_and_no_neighbours() {
    let d = Folder::new("own");
    let s = d.source();
    for url in ["people.csv", "file:///people.csv", "FILE:///people.csv"] {
        assert_eq!(read(&*s, 7, url).as_deref(), Ok(PEOPLE), "{url}");
        assert_eq!(read(&*s, 8, url), Err(CsvRefusal::NoFile), "realm 8 read realm 7's by {url}");
    }
    assert_eq!(read(&*s, 7, "theirs.csv"), Err(CsvRefusal::NoFile));
    // A realm and a namespace with no folder have no file.
    assert_eq!(read(&*s, 9, "people.csv"), Err(CsvRefusal::NoFile));
    assert!(matches!(s.open(Realm(7), Namespace(4), "people.csv"), Err(CsvRefusal::NoFile)));
}

/// What is no plain name is refused as one, before anything is looked for: a
/// path to a file that is there and one to none are told alike.
#[test]
fn only_a_plain_name_is_a_file() {
    let d = Folder::new("names");
    let s = d.source();
    let outside = d.p("outside.csv").display().to_string();
    let long = format!("{}.csv", "x".repeat(200));
    for url in [
        "",
        "file:///",
        "../people.csv",
        "../../8/3/theirs.csv",
        "..\\..\\8\\3\\theirs.csv",
        "file:///../../8/3/theirs.csv",
        "file:///%2e%2e/theirs.csv",
        "file:///people%2Ecsv",
        "file://people.csv",
        "file:people.csv",
        "file://host/people.csv",
        "file:////people.csv",
        "sub/people.csv",
        "/people.csv",
        "http://example.com/people.csv",
        "https://example.com/people.csv",
        "ftp://example.com/people.csv",
        "jar:file:///people.csv",
        ".people.csv",
        "people.csv.",
        "people.csv:stream",
        "people.csv\0",
        "people.csv ",
        "nul",
        "CON.csv",
        "~root",
        &outside,
        &format!("file:///{outside}"),
        &long,
    ] {
        assert_eq!(plain_name(url), None, "{url:?} is taken for a name");
        assert_eq!(read(&*s, 7, url), Err(CsvRefusal::NotAName), "{url:?}");
    }
    let says = CsvRefusal::NoFile.to_string() + &CsvRefusal::NotAName.to_string();
    assert!(!says.contains(&d.0.display().to_string()), "{says}");
}

#[test]
fn a_file_of_two_names_is_not_read() {
    let d = Folder::new("hard");
    let s = d.source();
    std::fs::hard_link(d.p("outside.csv"), d.p("csv/7/3/linked.csv")).expect("a hard link");
    assert_eq!(read(&*s, 7, "linked.csv"), Err(CsvRefusal::NoFile), "a hard link gave a file outside the folder");
    // The other name gone, it is a file as any other.
    std::fs::remove_file(d.p("outside.csv")).expect("remove");
    assert_eq!(read(&*s, 7, "linked.csv").as_deref(), Ok("secret\n"));
}

#[test]
fn a_folder_is_no_file() {
    let d = Folder::new("folder");
    std::fs::create_dir(d.p("csv/7/3/inner.csv")).expect("mkdir");
    assert_eq!(read(&*d.source(), 7, "inner.csv"), Err(CsvRefusal::NoFile));
}

/// One that grows while it is read ends where it ended as it was opened, and
/// one that is cut short is refused and not taken for whole.
#[test]
fn a_file_that_changes_while_it_is_read() {
    use std::io::Write;
    let d = Folder::new("changes");
    let s = d.source();
    let at = d.p("csv/7/3/people.csv");
    let mut file = s.open(Realm(7), Namespace(3), "people.csv").expect("open");
    let first = file.identity();
    assert_eq!(first.bytes, PEOPLE.len() as u64);
    let mut piece = [0u8; 4];
    assert_eq!(file.read(&mut piece), Ok(4));
    std::fs::OpenOptions::new().append(true).open(&at).expect("open").write_all(&[b'x'; 100_000]).expect("append");
    let mut more = 4;
    loop {
        match file.read(&mut piece).expect("read on") {
            0 => break,
            n => more += n,
        }
    }
    assert_eq!(more, PEOPLE.len(), "it was read past the end it had");
    // A second open sees another file than the first did.
    let mut file = s.open(Realm(7), Namespace(3), "people.csv").expect("open");
    assert_ne!(file.identity(), first);
    assert_eq!((file.identity().volume, file.identity().index), (first.volume, first.index));
    std::fs::OpenOptions::new().write(true).open(&at).expect("open").set_len(2).expect("cut");
    assert_eq!(file.read(&mut piece), Ok(2));
    assert_eq!(file.read(&mut piece), Err(CsvRefusal::CutShort));
}

/// One file for each two workers, given back as it is closed and as one is
/// refused.
#[test]
fn so_many_files_are_read_at_once() {
    let d = Folder::new("turns");
    let s = source_for(Some(&d.config()), &[], 4).expect("a folder").expect("a source");
    for _ in 0..5 {
        assert_eq!(read(&*s, 7, "none.csv"), Err(CsvRefusal::NoFile), "a refused one kept its turn");
    }
    let (one, _two) = (s.open(Realm(7), Namespace(3), "people.csv"), s.open(Realm(8), Namespace(3), "theirs.csv"));
    assert!(one.is_ok());
    assert_eq!(read(&*s, 7, "people.csv"), Err(CsvRefusal::Busy));
    drop(one);
    assert_eq!(read(&*s, 7, "people.csv").as_deref(), Ok(PEOPLE));
    // A server of one worker reads one.
    let s = source_for(Some(&d.config()), &[], 1).expect("a folder").expect("a source");
    assert_eq!(read(&*s, 7, "people.csv").as_deref(), Ok(PEOPLE));
}

fn refused(sec: &SecurityConfig) -> String {
    match source_for(Some(sec), &sec.own_places(), 8) {
        Err(why) => why,
        Ok(_) => panic!("the boot took {:?}", sec.load_csv_dir),
    }
}

/// None of the server's own folders is, holds or lies in it.
#[test]
fn the_servers_own_folders_are_no_folder_of_csv_files() {
    let d = Folder::new("own-folders");
    for name in ["data", "audit", "exports", "etc", "csv/inner"] {
        std::fs::create_dir_all(d.p(name)).expect("mkdir");
    }
    type Set = fn(&mut SecurityConfig, PathBuf);
    let audit: Set = |c, p| c.audit = AuditSettings { dir: Some(p), ..AuditSettings::default() };
    let rules: [(&str, &str, Set); 4] = [
        ("data", "data directory", |c, p| c.data_dir = Some(p)),
        ("audit", "audit trail", audit),
        ("exports", "export directory", |c, p| c.export_dir = Some(p)),
        ("etc", "configuration", |c, p| c.source = Some(p.join("engram.toml"))),
    ];
    for (own, what, set) in rules {
        for (csv, at) in [(own.to_string(), own.to_string()), (format!("{own}/in"), own.to_string()), ("csv".to_string(), "csv/inner".to_string())] {
            std::fs::create_dir_all(d.p(&csv)).expect("mkdir");
            let mut c = SecurityConfig { load_csv_dir: Some(d.p(&csv)), ..SecurityConfig::default() };
            set(&mut c, d.p(&at));
            let why = refused(&c);
            assert!(why.contains("[load_csv] dir") && why.contains(what), "{csv} beside {at}: {why}");
        }
    }
    // One that is not there is not made.
    let c = SecurityConfig { load_csv_dir: Some(d.p("missing")), ..SecurityConfig::default() };
    assert!(refused(&c).contains("make it"));
    assert!(!d.p("missing").exists());
}

/// Every file the configuration keeps or reads a secret from, and every folder
/// the server's flags name, is held against it as well: each put into the
/// folder, or the folder into it.
#[test]
fn every_place_of_the_servers_own_is_held_against_it() {
    let d = Folder::new("places");
    let at = |name: &str| d.p(&format!("csv/{name}")).display().to_string().replace('\\', "/");
    let f = at("secret");
    for (what, text) in [
        ("beacons", format!("[audit]\ndir = \"/elsewhere/audit\"\nbeacons = \"{f}\"\n")),
        ("exported audit trail", format!("[[audit.export]]\nkind = \"jsonl\"\npath = \"{f}\"\n")),
        ("collector", format!("[[audit.export]]\nkind = \"syslog\"\naddress = \"siem.example:6514\"\ntls = true\nca = \"{f}\"\n")),
        ("TLS certificate", format!("[tls]\ncertificate = \"{f}\"\nprivate_key = \"file:/run/key\"\n")),
        ("TLS private key", format!("[tls]\ncertificate = \"/run/cert\"\nprivate_key = \"file:{f}\"\n")),
        ("TLS authority", format!("[tls]\ncertificate = \"/run/cert\"\nprivate_key = \"file:/run/key\"\nclient_auth = \"required\"\nclient_ca = \"{f}\"\n")),
        ("verifier", format!("[[auth.local]]\nsubject = \"alice\"\nverifier = \"file:{f}\"\nrealms = [1]\nroles = [\"reader\"]\n")),
        ("OpenBao's authority", format!("[bao]\naddress = \"https://bao.internal:8200\"\nca = \"{f}\"\n[bao.auth]\nmethod = \"kubernetes\"\nrole = \"r\"\n")),
        ("the keystore ", format!("[keys]\nkeystore = \"{f}\"\nunlock_file = \"/run/unlock\"\n")),
        ("unlock file", format!("[keys]\nkeystore = \"/run/keys\"\nunlock_file = \"{f}\"\n")),
    ] {
        let mut c = SecurityConfig::parse(&text).unwrap_or_else(|e| panic!("{what}: {e}"));
        c.load_csv_dir = Some(d.p("csv"));
        let why = refused(&c);
        assert!(why.contains(what), "{what}: {why}");
    }
    type Set = fn(&mut ServerConfig, PathBuf);
    let flags: [(&str, Set); 4] = [
        ("paged store", |c, p| c.paged_dir = Some(p)),
        ("write-ahead log", |c, p| c.wal_dir = Some(p.display().to_string())),
        ("backups", |c, p| c.backup_dir = Some(p)),
        ("a file a flag names", |c, p| c.files_of_flags = vec![p]),
    ];
    for (what, set) in flags {
        let mut c = ServerConfig::default();
        set(&mut c, d.p("csv/own"));
        let own = own_places(&c);
        let why = source_for(Some(&d.config()), &own, 8).err().unwrap_or_else(|| panic!("the boot took {what} inside"));
        assert!(why.contains(what), "{why}");
    }
    assert_eq!(
        engram_server::embed::files_in_spec("name=a,url=https://h/v1, ca=/c.pem,key=/k.hex,space=s@1,model=m"),
        [PathBuf::from("/c.pem"), PathBuf::from("/k.hex")]
    );
}

/// EVERY FIELD THAT NAMES A PLACE IS KNOWN HERE. One this does not know names a
/// place no folder is held against: let it join `SecurityConfig::own_places` or
/// `csv_files::own_places`, and then this list.
#[test]
fn every_setting_that_names_a_place_is_on_the_list() {
    let fields = |source: &str, public: bool| -> Vec<String> {
        let names_a_place = |t: &&str| {
            let ty = t.strip_prefix("pub ").unwrap_or(t);
            let name = ty.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(0);
            let ty = ty[name..].strip_prefix(": ").or_else(|| ty[name..].strip_prefix('('));
            let ty = ty.and_then(|t| t.strip_suffix(',')).map(|t| t.trim_end_matches(')'));
            let ty = ty.map(|t| t.trim_start_matches("Option<").trim_start_matches("Vec<").trim_end_matches('>'));
            name > 0 && matches!(ty, Some("PathBuf" | "std::path::PathBuf" | "Reference"))
        };
        let mut found: Vec<String> =
            source.lines().map(str::trim).filter(names_a_place).filter(|t| !public || t.starts_with("pub ")).map(str::to_string).collect();
        found.sort();
        found
    };
    // Each as often as it stands there: a second `ca` is another place.
    let known = |list: &[&str]| list.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    assert_eq!(
        fields(include_str!("../src/config.rs"), false),
        known(&[
            "File(PathBuf),",
            "File(PathBuf),",
            "Passphrase(Reference),",
            "Shares(Vec<Reference>),",
            "Token(Reference),",
            "ca: Option<Reference>,",
            "dir: PathBuf,",
            "jwt_file: PathBuf,",
            "path: Option<PathBuf>,",
            "pub admin_client_ca: Option<Reference>,",
            "pub at: PathBuf,",
            "pub beacons: Option<PathBuf>,",
            "pub beacons: PathBuf,",
            "pub bootstrap_token_file: Option<PathBuf>,",
            "pub ca: Option<PathBuf>,",
            "pub ca: Option<PathBuf>,",
            "pub certificate: Reference,",
            "pub client_ca: Option<Reference>,",
            "pub client_secret: Reference,",
            "pub config: Option<PathBuf>,",
            "pub crls: Vec<Reference>,",
            "pub data_dir: Option<PathBuf>,",
            "pub dir: Option<PathBuf>,",
            "pub dir: PathBuf,",
            "pub export_dir: Option<PathBuf>,",
            "pub keystore: PathBuf,",
            "pub load_csv_dir: Option<PathBuf>,",
            "pub private_key: Reference,",
            "pub source: Option<PathBuf>,",
            "pub verifier: Reference,",
            "secret_id: Reference,",
        ]),
        "the configuration's fields"
    );
    assert_eq!(
        fields(include_str!("../src/lib.rs"), true),
        known(&[
            "pub backup_dir: Option<std::path::PathBuf>,",
            "pub files_of_flags: Vec<std::path::PathBuf>,",
            "pub paged_dir: Option<std::path::PathBuf>,",
        ]),
        "the server's fields; `wal_dir`, a string, is on the list too"
    );
}

/// Read by any client, only where a word of its own says so.
#[test]
fn authentication_off_wants_a_word_of_its_own() {
    let anywhere = "0.0.0.0:7687".parse().expect("an address");
    let here = "127.0.0.1:7687".parse().expect("an address");
    let open = "[auth]\nmode = \"off\"\nallow_off_loopback = true\n[tls]\ncertificate = \"/run/cert\"\nprivate_key = \"file:/run/key\"\n[audit]\nenabled = false\nallow_unaudited = true\n";
    let parsed = |more: &str| SecurityConfig::parse(&format!("{open}{more}")).expect("a configuration");
    parsed("").check_bind(anywhere).expect("this shows nothing unless it is served without the folder");
    let c = parsed("[load_csv]\ndir = \"/srv/csv\"\n");
    let why = c.check_bind(anywhere).expect_err("any client could read the files").to_string();
    assert!(why.contains("without_authentication"), "{why}");
    c.check_bind(here).expect("on loopback");
    let c = parsed("[load_csv]\ndir = \"/srv/csv\"\nwithout_authentication = true\n");
    c.check_bind(anywhere).expect("said by name");
    assert!(c.weakened(anywhere).iter().any(|w| w.starts_with("load_csv.without_authentication")));
    // A setting misspelt, and a folder of no name, are no configuration.
    assert!(SecurityConfig::parse("[load_csv]\ndirectory = \"/srv/csv\"\n").is_err());
    assert!(SecurityConfig::parse("[load_csv]\ndir = \" \"\n").is_err());
}

#[cfg(unix)]
mod on_unix {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_link_leads_nowhere() {
        let d = Folder::new("links");
        let s = d.source();
        symlink(d.p("outside.csv"), d.p("csv/7/3/out.csv")).expect("a link");
        symlink("people.csv", d.p("csv/7/3/in.csv")).expect("a link");
        for name in ["out.csv", "in.csv"] {
            assert_eq!(read(&*s, 7, name), Err(CsvRefusal::NoFile), "a link was followed: {name}");
        }
        // A folder that is a link, a realm's and a namespace's.
        symlink(d.p("csv/8"), d.p("csv/9")).expect("a link");
        assert_eq!(read(&*s, 9, "theirs.csv"), Err(CsvRefusal::NoFile), "realm 9 read realm 8's by a link");
        symlink(d.p("csv/8/3"), d.p("csv/7/4")).expect("a link");
        assert!(matches!(s.open(Realm(7), Namespace(4), "theirs.csv"), Err(CsvRefusal::NoFile)));
        // The folder itself may be named by a link: it is what that led to at
        // the boot.
        symlink(d.p("csv"), d.p("by-name")).expect("a link");
        let c = d.config_of("by-name");
        let s = source_for(Some(&c), &c.own_places(), 8).expect("a folder").expect("a source");
        std::fs::remove_file(d.p("by-name")).expect("remove");
        symlink(d.p("elsewhere"), d.p("by-name")).expect("a link");
        assert_eq!(read(&*s, 7, "people.csv").as_deref(), Ok(PEOPLE));
    }

    /// A pipe nobody writes to would hold its worker for good: asked on a
    /// thread of its own, so that this fails and does not hang.
    #[test]
    fn a_pipe_and_a_device_hold_nobody() {
        let d = Folder::new("pipe");
        let made = std::process::Command::new("mkfifo").arg(d.p("csv/7/3/pipe.csv")).status().expect("mkfifo");
        assert!(made.success());
        let s = d.source();
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || tell.send(read(&*s, 7, "pipe.csv")));
        let got = told.recv_timeout(std::time::Duration::from_secs(20)).expect("a pipe held its reader");
        assert_eq!(got, Err(CsvRefusal::NoFile));
    }

    /// Whoever may write to one of the three folders could put a link there
    /// between two looks. Asked at the boot, and again at each open.
    #[test]
    fn a_folder_others_may_write_to_is_not_read_from() {
        let d = Folder::new("modes");
        let s = d.source();
        for folder in ["csv", "csv/7", "csv/7/3"] {
            for bits in [0o775, 0o757, 0o777, 0o1777] {
                mode(&d.p(folder), bits);
                assert_eq!(read(&*s, 7, "people.csv"), Err(CsvRefusal::NoFile), "{folder} was {bits:o}");
            }
            for bits in [0o700, 0o755] {
                mode(&d.p(folder), bits);
                assert_eq!(read(&*s, 7, "people.csv").as_deref(), Ok(PEOPLE), "{folder} was {bits:o}");
            }
        }
        mode(&d.p("csv"), 0o775);
        let why = refused(&d.config());
        assert!(why.contains("others than its owner may write"), "{why}");
    }
}
