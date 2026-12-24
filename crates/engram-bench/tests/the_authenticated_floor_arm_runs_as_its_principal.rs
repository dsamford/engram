//! The Bolt floor's authenticated arm runs every statement as its tenant's
//! principal, and a round that did not is never quoted as it.
//!
//! `boltfloor --ab auth` prices what an authenticated session adds to a
//! statement against a server with authentication off. Both arms produce a
//! plausible number whatever they ran — an "authenticated" arm whose clients
//! fell back to scheme `none`, or never logged on and timed their refusals,
//! would read as a free policy. So the arm is held to what only an
//! authenticated session does: each statement begins under its principal's
//! standing (`engram_bolt::counters::STATEMENTS_BEGUN_AS_A_PRINCIPAL`) and is
//! handed a sealed bookmark, each tenant's sessions find their own realm's
//! data and no other's, and a client whose LOGON is refused stops the round
//! before anything is timed. The bookmark pair's withheld arm is held to the
//! same: no reply of it carries a bookmark, and no round of it passes for the
//! sealed arm. A pair whose probe proves one realm times no other.
//!
//! `boltfloor` pointed at a server from outside (`--auth`) has no counters to
//! read, so it is held to what it can see: a client whose LOGON is refused,
//! or whose credentials a server without security took unchecked, stops the
//! run before anything is timed.
//!
//! Every arm serves Bolt over TLS, as a deployment does, presenting the
//! certificate of this binary's test authority (`engram_test_tls::pki`), and
//! its clients reach it through the harness, which verifies it; `boltfloor`
//! run from outside is given that authority with `--tls`. The one arm in the
//! clear is the P7 pair's plaintext arm, whose identity is tested here: its
//! rounds make no handshake, and are never taken for the TLS arm's.
//!
//! The counters are the process's, so the tests here take turns.

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Mutex;

use engram_bench::floor::{self, AbOptions, Arm, ArmSpec, Login, Target, Tenants};
use engram_cypher::Value;
use engram_test_tls::pki;

/// One test at a time: the counters a round reads are process-wide.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

const PEOPLE: u64 = 200;

fn tenants_seen(target: &Target, cid: usize) -> Vec<Value> {
    target
        .connect(cid)
        .expect("a tenant connects")
        .query("MATCH (t:FloorTenant) RETURN t.name")
        .expect("a tenant reads its graph")
}

fn one(name: &str) -> Vec<Value> {
    vec![Value::List(vec![Value::Str(name.to_string())].into())]
}

#[test]
fn the_authenticated_floor_arm_runs_as_its_principal() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secured = Arm::boot(ArmSpec::SECURED, PEOPLE).expect("the authenticated arm boots");
    let open = Arm::boot(ArmSpec::OPEN, PEOPLE).expect("the open arm boots");
    let shape = floor::shape("return-1").expect("the floor's shape");

    // Each tenant is in its own realm, as its principal: alice finds alice's
    // mark and bob bob's, though both graphs were seeded alike.
    let both = secured.target(Tenants::Both);
    assert_eq!(tenants_seen(&both, 0), one("alice"), "client 0 runs as alice, in realm 1");
    assert_eq!(tenants_seen(&both, 1), one("bob"), "client 1 runs as bob, in realm 2");

    // Every statement the arm times began under a principal, and carried a
    // sealed bookmark home.
    let r = floor::round(&both, shape, 2, 0.3, 0, PEOPLE).expect("the authenticated arm's round");
    assert!(r.ops > 0, "the round ran statements: {r:?}");
    assert_eq!(
        r.begun_as_principal, r.ops,
        "every statement of the authenticated arm began under its principal: {r:?}"
    );
    assert_eq!(r.sealed_bookmarks, r.ops, "and was handed a sealed bookmark: {r:?}");
    assert_eq!(floor::refuted(&ArmSpec::SECURED, &r, 2), None, "the round is quoted as the authenticated arm");

    // The open arm begins none so, and a round of it is never quoted as the
    // authenticated arm.
    let o = floor::round(&open.target(Tenants::Both), shape, 2, 0.3, 1, PEOPLE).expect("the open arm's round");
    assert!(o.ops > 0, "the open round ran statements: {o:?}");
    assert_eq!(o.begun_as_principal, 0, "no statement of the open arm began under a principal: {o:?}");
    assert_eq!(floor::refuted(&ArmSpec::OPEN, &o, 2), None, "the round is quoted as the open arm");
    let why = floor::refuted(&ArmSpec::SECURED, &o, 2).expect("an open round is not the authenticated arm");
    assert!(why.contains("began under a principal"), "{why}");

    // A session that did not authenticate is never timed: a refused LOGON,
    // or scheme none against the secured server, refuses the round.
    let mut wrong = secured.target(Tenants::Both);
    wrong.logins[1] = Login::Basic {
        principal: "bob".into(),
        password: "not bob's password".into(),
    };
    let refused = floor::round(&wrong, shape, 2, 0.3, 2, PEOPLE).expect_err("a round with a refused LOGON");
    assert!(
        refused.contains("LOGON was refused") && refused.contains("nothing was timed"),
        "the refusal names the LOGON and says nothing was timed: {refused}"
    );
    assert!(!refused.contains("not bob's password"), "the refusal never repeats a password: {refused}");
    let anonymous = Target {
        logins: Vec::new(),
        ..secured.target(Tenants::Both)
    };
    let refused = floor::round(&anonymous, shape, 1, 0.3, 3, PEOPLE).expect_err("scheme none on the secured server");
    assert!(refused.contains("nothing was timed"), "{refused}");
}

/// More clients than a source may hold connections that have not
/// authenticated yet (`[auth] unauthenticated_per_source`, 8 by default,
/// which the arms keep as a deployment does) are each connected and logged
/// on before the clock starts, on the secured arm and on the open one, and
/// the round is quoted as its arm. `boltfloor --ab` runs 32 clients on the
/// pod (`measurements/pod/v12-pod.sh replies`, ledger L-386).
#[test]
fn a_round_of_more_clients_than_a_source_may_hold_unauthenticated_connects_every_one() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let shape = floor::shape("return-1").expect("the floor's shape");
    const CLIENTS: usize = 32;
    for (name, spec) in [("secured", ArmSpec::SECURED), ("open", ArmSpec::OPEN)] {
        let arm = Arm::boot(spec, PEOPLE).expect("the arm boots");
        let r = floor::round(&arm.target(Tenants::Both), shape, CLIENTS, 0.3, 0, PEOPLE)
            .unwrap_or_else(|e| panic!("the {name} arm's round of {CLIENTS} clients: {e}"));
        assert!(r.ops > 0, "the {name} arm's round ran statements: {r:?}");
        assert_eq!(floor::refuted(&spec, &r, CLIENTS), None, "the {name} arm's round is quoted as its arm");
    }
}

#[test]
fn the_tls_floor_arm_makes_one_handshake_a_client_and_the_plaintext_arm_none() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // P7 prices TLS against the same secured server in the clear, and that
    // is the one arm that serves without it.
    let tls_spec = ArmSpec::SECURED;
    assert!(tls_spec.tls, "the secured arm serves TLS");
    let plain_spec = ArmSpec {
        tls: false,
        ..ArmSpec::SECURED
    };
    assert_eq!(plain_spec, ArmSpec::PLAINTEXT, "the plaintext arm is the secured arm without TLS, and no more");
    let pair = floor::pair("tls").expect("the TLS pair");
    assert_eq!((pair.a.1, pair.b.1), (ArmSpec::PLAINTEXT, tls_spec), "the TLS pair times the plaintext arm against TLS");
    assert!(
        floor::PAIRS.iter().filter(|p| p.name != "tls").all(|p| p.a.1.tls && p.b.1.tls),
        "every other pair's arms serve TLS"
    );
    let tls = Arm::boot(tls_spec, PEOPLE).expect("the TLS arm boots and its tenants log on over TLS");
    let plain = Arm::boot(plain_spec, PEOPLE).expect("the plaintext arm boots");
    let shape = floor::shape("stream-over-64k").expect("the floor's shape");

    let verified = engram_test_tls::handshakes();
    let t = floor::round(&tls.target(Tenants::Both), shape, 2, 0.3, 0, PEOPLE).expect("the TLS round");
    assert!(t.ops > 0, "{t:?}");
    assert_eq!(t.tls_handshakes, 2, "one handshake for each of the round's two clients: {t:?}");
    assert_eq!(
        engram_test_tls::handshakes() - verified,
        2,
        "and each a handshake the harness completed, the server's certificate verified: {t:?}"
    );
    assert_eq!(floor::refuted(&tls_spec, &t, 2), None, "the round is quoted as the TLS arm");

    let p = floor::round(&plain.target(Tenants::Both), shape, 2, 0.3, 1, PEOPLE).expect("the plaintext round");
    assert!(p.ops > 0, "{p:?}");
    assert_eq!(p.tls_handshakes, 0, "{p:?}");
    let why = floor::refuted(&tls_spec, &p, 2).expect("a plaintext round is not the TLS arm");
    assert!(why.contains("TLS handshake"), "{why}");
}

/// Turns the bookmark switch off when dropped, so a round that fails part
/// way does not leave the process's sessions withholding bookmarks.
struct Withheld;

impl Withheld {
    fn on() -> Withheld {
        engram_bolt::server::withhold_bookmarks_for_measurement(true);
        Withheld
    }
}

impl Drop for Withheld {
    fn drop(&mut self) {
        engram_bolt::server::withhold_bookmarks_for_measurement(false);
    }
}

#[test]
fn a_round_with_its_bookmarks_withheld_is_handed_none_and_is_not_the_sealed_arm() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secured = Arm::boot(ArmSpec::SECURED, PEOPLE).expect("the authenticated arm boots");
    let shape = floor::shape("return-1").expect("the floor's shape");
    let withheld = ArmSpec {
        withhold_bookmarks: true,
        ..ArmSpec::SECURED
    };

    // With the switch on, every reply of the secured arm comes home with no
    // bookmark, and the round is the withheld arm's and not the sealed one's.
    let w = {
        let _on = Withheld::on();
        floor::round(&secured.target(Tenants::Both), shape, 2, 0.3, 0, PEOPLE)
    }
    .expect("the withheld round");
    assert!(w.ops > 0, "the round ran statements: {w:?}");
    assert_eq!(w.begun_as_principal, w.ops, "its statements still began under their principals: {w:?}");
    assert_eq!(w.sealed_bookmarks, 0, "no reply was handed a sealed bookmark: {w:?}");
    assert_eq!(w.no_bookmark, w.ops, "every reply was handed none: {w:?}");
    assert_eq!(floor::refuted(&withheld, &w, 2), None, "the round is quoted as the withheld arm");
    let why = floor::refuted(&ArmSpec::SECURED, &w, 2).expect("a withheld round is not the sealed arm");
    assert!(why.contains("sealed bookmark"), "{why}");

    // Off again, the same server seals every reply, and a round of it is not
    // quoted as the withheld arm.
    let s = floor::round(&secured.target(Tenants::Both), shape, 2, 0.3, 1, PEOPLE).expect("the sealed round");
    assert!(s.ops > 0, "{s:?}");
    assert_eq!(s.sealed_bookmarks, s.ops, "the switch is off again: {s:?}");
    assert_eq!(floor::refuted(&ArmSpec::SECURED, &s, 2), None);
    let why = floor::refuted(&withheld, &s, 2).expect("a sealed round is not the withheld arm");
    assert!(why.contains("sealed bookmark"), "{why}");
}

/// The remote and columns pairs prove their mechanism in the first
/// tenant's realm, the one they time: realm 2 is the realm bound to the
/// stand-in key manager, and its `firstName` is plain. So a run that would
/// time the second tenant too is refused by name before anything boots, and
/// one that keeps the pair's own tenants runs: each pair's arms boot and are
/// seeded — the columns pair's encrypted arm with its administrator's
/// `CREATE COLUMN KEY` and `ENCRYPT` — and every round is quoted.
#[test]
fn a_pair_whose_probe_reads_one_realm_refuses_to_time_another() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let opts = |tenants| AbOptions {
        clients: vec![1],
        secs: 0.1,
        rounds: 1,
        people: PEOPLE,
        shapes: Some(vec!["return-1".to_string()]),
        tenants: Some(tenants),
    };
    for name in ["remote", "columns"] {
        let pair = floor::pair(name).expect("the pair");
        let why = floor::run_ab(pair, &opts(Tenants::Both)).expect_err("both tenants timed under a one-realm probe");
        assert!(
            why.contains(&format!("--ab {name}")) && why.contains("--tenants") && why.contains("nothing was timed"),
            "the refusal names the pair, the option and that nothing was timed: {why}"
        );
    }
    for name in ["remote", "columns"] {
        let pair = floor::pair(name).expect("the pair");
        assert_eq!(
            floor::run_ab(pair, &opts(Tenants::First)),
            Ok(0),
            "the {name} pair's own tenants, named, are timed and every round quoted"
        );
    }
}

/// The sealed pair prices sealing at rest by itself, on the write and on the
/// read: both arms' stores are paged and their seeded graphs read from
/// segment files, and its probe has each tenant read and write on each arm,
/// under a trace — the read opens values at rest and the write seals them on
/// the arm with a keystore, and neither on the one without. A pair whose
/// arms are the other way round, or whose sealed arm keeps its graphs in
/// memory, where a read opens nothing, is refused before anything is timed.
#[test]
fn the_sealed_pair_seals_on_the_keyed_arm_alone() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let opts = AbOptions {
        clients: vec![1],
        secs: 0.1,
        rounds: 1,
        people: PEOPLE,
        shapes: Some(vec!["return-1".to_string()]),
        tenants: None,
    };
    let sealed = floor::pair("sealed").expect("the pair");
    assert!(!sealed.a.1.keys && sealed.b.1.keys, "arm B alone has a keystore");
    assert!(!sealed.a.1.audit && !sealed.b.1.audit, "neither arm keeps an audit trail: the pair prices the seal alone");
    // Its reads open what was sealed, as a deployed store's do: a read of a
    // seeded person's node, read again once the graph has read it before as
    // a timed round does, opens values at rest on B and none on A, and the
    // two answer alike.
    let q = "MATCH (p:Person {id: 1}) RETURN p";
    assert!(sealed.shapes.contains(&"node-read") && !sealed.shapes.contains(&"point-read"));
    let read = |spec: ArmSpec| {
        let arm = Arm::boot(spec, PEOPLE).expect("the arm boots");
        floor::traced(&arm.target(Tenants::First), q).expect("the first read");
        let (c, rows) = floor::traced(&arm.target(Tenants::First), q).expect("the traced read");
        (c.get("store.values opened at rest").copied().unwrap_or(0), rows)
    };
    let (opened_a, rows_a) = read(sealed.a.1);
    let (opened_b, rows_b) = read(sealed.b.1);
    assert_eq!(opened_a, 0, "the unsealed arm opened values at rest");
    assert!(opened_b > 0, "the sealed arm's read opened no value at rest: it read nothing that was sealed");
    assert_eq!(rows_a, rows_b, "the arms answered the read differently");
    assert_eq!(floor::run_ab(sealed, &opts), Ok(0), "the pair's probe proved its arms and every round was quoted");
    let backwards = floor::Pair {
        a: sealed.b,
        b: sealed.a,
        ..*sealed
    };
    let why = floor::run_ab(&backwards, &opts).expect_err("a pair whose unsealed arm is B was timed");
    assert!(why.contains("sealed probe"), "{why}");
    assert!(sealed.a.1.paged && sealed.b.1.paged, "both arms read their graphs from segment files");
    let in_memory = floor::Pair {
        b: (
            "sealed, in memory",
            ArmSpec {
                paged: false,
                ..sealed.b.1
            },
        ),
        ..*sealed
    };
    let why = floor::run_ab(&in_memory, &opts).expect_err("a sealed arm whose reads open nothing was timed");
    assert!(why.contains("sealed probe"), "{why}");
}

/// `boltfloor <addr> <clients> <secs> [args] --tls <the test authority>`:
/// the binary's external mode, over TLS to an arm, which presents this
/// binary's test authority's certificate for `localhost`.
fn boltfloor(addr: &str, clients: usize, args: &[String]) -> Output {
    boltfloor_ending(addr, clients, args, &[])
}

/// [`boltfloor`], with `last` after its `--tls <the test authority>`: the
/// run's last arguments, so that a flag among them can be given no value.
fn boltfloor_ending(addr: &str, clients: usize, args: &[String], last: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_boltfloor"))
        .arg(addr)
        .arg(clients.to_string())
        .arg("1")
        .args(args)
        .arg("--tls")
        .arg(pki().ca_file())
        .args(last)
        .output()
        .expect("boltfloor runs")
}

/// A password file for `--auth`, removed with its directory on drop.
struct PasswordFiles(PathBuf);

impl PasswordFiles {
    fn new(tag: &str) -> PasswordFiles {
        let d = std::env::temp_dir().join(format!("engram-boltfloor-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("the password directory");
        PasswordFiles(d)
    }

    /// `--auth basic:<who>:<a file holding password>`.
    fn auth(&self, who: &str, password: &str) -> [String; 2] {
        let f = self.0.join(format!("{who}-{}", password.len()));
        std::fs::write(&f, format!("{password}\n")).expect("the password file");
        ["--auth".to_string(), format!("basic:{who}:{}", f.display())]
    }
}

impl Drop for PasswordFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The floor's own password, as the arm's targets carry it.
fn password_of(arm: &Arm) -> String {
    match &arm.target(Tenants::First).logins[0] {
        Login::Basic { password, .. } => password.clone(),
        Login::None => panic!("a secured arm's tenants log on with passwords"),
    }
}

/// What a refused run must show: exit 2, nothing timed, and the password
/// never repeated.
fn assert_refused(out: &Output, wrong: &str, what: &str) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{what}: boltfloor exits 2\nstdout: {stdout}\nstderr: {stderr}");
    assert!(!stdout.contains("ops_per_s"), "{what}: no shape was timed\nstdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains("nothing was timed"), "{what}: the refusal says nothing was timed: {stderr}");
    assert!(!stderr.contains(wrong) && !stdout.contains(wrong), "{what}: the password is never repeated: {stderr}");
}

#[test]
fn boltfloor_times_nothing_when_a_client_cannot_log_on() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secured = Arm::boot(ArmSpec::SECURED, PEOPLE).expect("the authenticated arm boots");
    let addr = secured.target(Tenants::First).addr;
    let files = PasswordFiles::new("logon");
    let wrong = "not the floor's password";

    // One client, its LOGON refused.
    let out = boltfloor(&addr, 1, &files.auth("alice", wrong));
    assert_refused(&out, wrong, "one client, refused");

    // Eight clients taking two accounts in turn, one of them refused: the
    // run is not timed on the four that logged on.
    let mut args = files.auth("alice", &password_of(&secured)).to_vec();
    args.extend(files.auth("bob", wrong));
    let out = boltfloor(&addr, 8, &args);
    assert_refused(&out, wrong, "eight clients, half of them refused");

    // The floor's own password: every shape is timed, and none failed.
    let out = boltfloor(&addr, 2, &files.auth("alice", &password_of(&secured)));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    let timed: Vec<&str> = stdout.lines().filter(|l| l.contains("ops_per_s")).collect();
    assert_eq!(timed.len(), 5, "every shape was timed: {stdout}");
    assert!(timed.iter().all(|l| l.contains("\"errors\":0")), "and no statement failed: {stdout}");
}

/// `boltfloor <addr> <clients>` pointed at a secured server, with more
/// clients than one source may hold connections that have not authenticated
/// yet (`[auth] unauthenticated_per_source`, 8 by default, which the arm
/// keeps as a deployment does), connects and logs on every one of them
/// before the clock starts, and times every shape (ledger L-1636). Every
/// client comes from one address, and made all at once the ninth was
/// refused while the first eight were still handshaking: the run stopped
/// with nothing timed, as `floor::round` did before it connected one client
/// at a time.
#[test]
fn boltfloor_pointed_at_a_secured_server_connects_more_clients_than_a_source_may_hold_unauthenticated() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    const CLIENTS: usize = 16;
    let secured = Arm::boot(ArmSpec::SECURED, PEOPLE).expect("the authenticated arm boots");
    let addr = secured.target(Tenants::First).addr;
    let files = PasswordFiles::new("many");
    let mut args = files.auth("alice", &password_of(&secured)).to_vec();
    args.extend(files.auth("bob", &password_of(&secured)));
    let out = boltfloor(&addr, CLIENTS, &args);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "boltfloor's {CLIENTS} clients against a secured server: exit {:?}\nstdout: {stdout}\nstderr: {stderr}",
        out.status.code()
    );
    let timed: Vec<&str> = stdout.lines().filter(|l| l.contains("ops_per_s")).collect();
    assert_eq!(timed.len(), 5, "every shape was timed: {stdout}\n{stderr}");
    assert!(
        timed.iter().all(|l| l.contains(&format!("\"clients\":{CLIENTS},")) && l.contains("\"errors\":0")),
        "each at {CLIENTS} clients, and no statement failed: {stdout}"
    );
}

/// `boltfloor <addr> <clients> <secs> --shapes <names>` pointed at a secured
/// server times the shapes it is given and no others, the floor's two
/// streaming reads among them: P7's budget is a streaming read's, and the
/// pod's one production run quotes it against the release candidate's
/// security-off run of the same binary (ledger L-1474), so the floor it runs
/// against one server must time those reads. A name it does not know stops
/// the run with nothing timed, as a client that cannot log on does, and so
/// does a `--shapes` given no names.
#[test]
fn boltfloor_pointed_at_a_server_times_the_shapes_it_is_given_the_streaming_reads_among_them() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secured = Arm::boot(ArmSpec::SECURED, PEOPLE).expect("the authenticated arm boots");
    let addr = secured.target(Tenants::First).addr;
    let files = PasswordFiles::new("shapes");
    let mut args = files.auth("alice", &password_of(&secured)).to_vec();
    args.extend(["--shapes".to_string(), "return-1,stream-under-64k,stream-over-64k".to_string()]);
    let out = boltfloor(&addr, 2, &args);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}\nstderr: {stderr}");
    let timed: Vec<&str> = stdout.lines().filter(|l| l.contains("ops_per_s")).collect();
    let names: Vec<&str> = timed
        .iter()
        .filter_map(|l| l.split("\"shape\":\"").nth(1).and_then(|r| r.split('"').next()))
        .collect();
    assert_eq!(
        names,
        ["return-1", "stream-under-64k", "stream-over-64k"],
        "boltfloor timed the shapes it was given, in order, and no others: {stdout}\n{stderr}"
    );
    assert!(timed.iter().all(|l| l.contains("\"errors\":0")), "and no statement failed: {stdout}");

    let mut unknown = files.auth("alice", &password_of(&secured)).to_vec();
    unknown.extend(["--shapes".to_string(), "return-1,no-such-shape".to_string()]);
    let out = boltfloor(&addr, 1, &unknown);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "an unknown shape is refused: stdout: {stdout}\nstderr: {stderr}");
    assert!(!stdout.contains("ops_per_s"), "nothing was timed: {stdout}");
    assert!(
        stderr.contains("no-such-shape") && stderr.contains("nothing was timed"),
        "the refusal names the shape and says nothing was timed: {stderr}"
    );

    // `--shapes` with no names after it, the run's last argument, is refused
    // too: read as no `--shapes`, it would time the five SNB shapes, which a
    // run that asked for its shapes did not ask for.
    let out = boltfloor_ending(&addr, 1, &files.auth("alice", &password_of(&secured)), &["--shapes"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "a --shapes given no names: stdout: {stdout}\nstderr: {stderr}");
    assert!(!stdout.contains("ops_per_s"), "nothing was timed: {stdout}");
    assert!(
        stderr.contains("--shapes") && stderr.contains("nothing was timed"),
        "the refusal names --shapes and says nothing was timed: {stderr}"
    );
}

/// The `"pulls_per_op"` of `shape`'s line in boltfloor's `stdout`.
fn pulls_per_op(stdout: &str, shape: &str) -> Option<f64> {
    let line = stdout.lines().find(|l| l.contains(&format!("\"shape\":\"{shape}\"")))?;
    line.split("\"pulls_per_op\":").nth(1)?.split([',', '}']).next()?.parse().ok()
}

/// `boltfloor <addr> <clients> <secs> --fetch <n>` pointed at a server that
/// asks every client for a certificate (mutual TLS, `client_auth =
/// "required"`) presents the one it is given (`--tls-client-cert`,
/// `--tls-client-key`) and reads each statement's records `n` at a time, as
/// a driver with that fetch size does: the benchmark machine's battery times an
/// authenticated mutual-TLS session's paging PULLs so (ledger L-1745), where
/// a PULL that leaves records to come gives back what its held result freed
/// and every PULL reads which configuration's revocation lists the server
/// serves, the lists asked of the connection's certificate once for each.
/// Each shape's line says the fetch and the PULLs a statement took:
/// `stream-over-64k`'s 16,000 records in sixteen PULLs of 1,000, and the
/// 1,000 of `stream-under-64k` in one. Without the certificate, the server
/// refuses every client and nothing is timed; a `--fetch` that is not a
/// count of at least one record, or is given none, is refused by name.
#[test]
fn boltfloor_pointed_at_a_mutual_tls_server_presents_its_certificate_and_reads_a_fetch_at_a_time() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let spec = ArmSpec {
        client_certificates: true,
        ..ArmSpec::SECURED
    };
    let arm = Arm::boot(spec, PEOPLE).expect("the mutual-TLS arm boots, and its tenants log on presenting certificates");
    let addr = arm.target(Tenants::First).addr;
    let files = PasswordFiles::new("mtls");
    let id = arm.client_identity().expect("a mutual-TLS arm's clients present a certificate");
    let (cert, key) = (files.0.join("client.pem"), files.0.join("client.key"));
    std::fs::write(&cert, &id.cert_pem).expect("the client certificate");
    std::fs::write(&key, &id.key_pem).expect("its key");
    let presenting = [
        "--tls-client-cert".to_string(),
        cert.display().to_string(),
        "--tls-client-key".to_string(),
        key.display().to_string(),
    ];
    let mut args = files.auth("alice", &password_of(&arm)).to_vec();
    args.extend(files.auth("bob", &password_of(&arm)));
    args.extend(["--shapes".to_string(), "return-1,stream-under-64k,stream-over-64k".to_string()]);
    args.extend(["--fetch".to_string(), "1000".to_string()]);

    let mut given = args.clone();
    given.extend(presenting.iter().cloned());
    let out = boltfloor(&addr, 2, &given);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "boltfloor presenting its certificate: stdout: {stdout}\nstderr: {stderr}");
    let timed: Vec<&str> = stdout.lines().filter(|l| l.contains("ops_per_s")).collect();
    assert_eq!(timed.len(), 3, "every shape was timed: {stdout}\n{stderr}");
    assert!(
        timed.iter().all(|l| l.contains("\"fetch\":1000,") && l.contains("\"errors\":0}")),
        "each shape's line says its fetch, and no statement failed: {stdout}"
    );
    assert_eq!(pulls_per_op(&stdout, "stream-over-64k"), Some(16.0), "16,000 records a statement, 1,000 a PULL: {stdout}");
    assert_eq!(pulls_per_op(&stdout, "stream-under-64k"), Some(1.0), "1,000 records, one PULL: {stdout}");
    assert_eq!(pulls_per_op(&stdout, "return-1"), Some(1.0), "{stdout}");

    // The same run without the certificate: the server refuses every client.
    let out = boltfloor(&addr, 2, &args);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "without its certificate: stdout: {stdout}\nstderr: {stderr}");
    assert!(!stdout.contains("ops_per_s") && stderr.contains("nothing was timed"), "nothing was timed: {stderr}");

    // A fetch of no records is no fetch size.
    for bad in ["0", "-1", "all"] {
        let mut wrong = given.clone();
        let at = wrong.iter().position(|a| a == "--fetch").expect("--fetch") + 1;
        wrong[at] = bad.to_string();
        let out = boltfloor(&addr, 1, &wrong);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "--fetch {bad}: {stderr}");
        assert!(stderr.contains("--fetch") && stderr.contains("nothing was timed"), "--fetch {bad}: {stderr}");
    }
    // Nor is a `--fetch` with no count after it, the run's last argument:
    // read as no `--fetch`, it would time every record in one PULL, which is
    // not the run it was asked for.
    let mut bare = given.clone();
    let at = bare.iter().position(|a| a == "--fetch").expect("--fetch");
    bare.drain(at..at + 2);
    let out = boltfloor_ending(&addr, 1, &bare, &["--fetch"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "a --fetch given no count: stdout: {stdout}\nstderr: {stderr}");
    assert!(
        !stdout.contains("ops_per_s") && stderr.contains("--fetch") && stderr.contains("nothing was timed"),
        "a --fetch given no count: {stderr}"
    );
}

/// An engram server with authentication off answers any LOGON with SUCCESS
/// and checks nothing, so `--auth` against it would time sessions that never
/// authenticated as an authenticated run. Such a server hands out its
/// bookmarks in the clear (`eg:`), and the run is refused on the first one.
#[test]
fn boltfloor_refuses_credentials_a_server_without_security_did_not_check() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let open = Arm::boot(ArmSpec::OPEN, PEOPLE).expect("the open arm boots");
    let addr = open.target(Tenants::First).addr;
    let files = PasswordFiles::new("unchecked");
    let password = "any password at all";
    let out = boltfloor(&addr, 2, &files.auth("alice", password));
    assert_refused(&out, password, "credentials a server without security accepted");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("did not authenticate"), "the refusal says why: {stderr}");

    // The same server, measured as it is: scheme none, every shape timed.
    let out = boltfloor(&addr, 2, &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout.lines().filter(|l| l.contains("ops_per_s")).count(), 5, "{stdout}");
}

/// The `reserve` pair prices the reserve-based share of the engine workers
/// (ledger L-1367) against the uniform share, two tenants on each arm: what
/// it changes for a statement is its admission, every turn by the dispatch's
/// queue under its lock, never handed past it to the worker that served the
/// session last. The arms are told apart by that, both ways: before
/// anything is timed the uniform arm hands turns past the queue and the
/// reserve's hands none, and a round of the reserve arm that handed one is
/// never quoted as it.
#[test]
fn the_reserve_pair_hands_no_turn_past_the_queue_on_its_reserve_arm() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let pair = floor::pair("reserve").expect("the reserve pair");
    assert_eq!(pair.a.1, ArmSpec::SECURED, "arm A is the secured arm under the uniform share");
    assert!(
        pair.b.1.worker_reserve.is_some() && ArmSpec { worker_reserve: None, ..pair.b.1 } == ArmSpec::SECURED,
        "arm B is the secured arm with the reserve set, and nothing else"
    );
    let handed = floor::Round {
        ops: 10,
        begun_as_principal: 10,
        tls_handshakes: 1,
        sealed_bookmarks: 10,
        handed_past_the_queue: 3,
        ..floor::Round::default()
    };
    let why = floor::refuted(&pair.b.1, &handed, 1).expect("a round that handed turns past the queue is not the reserve's");
    assert!(why.contains("handed past the dispatch's queue"), "the refusal does not say why: {why}");
    assert_eq!(floor::refuted(&pair.a.1, &handed, 1), None, "the uniform arm hands turns past the queue");
    let opts = AbOptions {
        clients: vec![1],
        secs: 0.1,
        rounds: 1,
        people: PEOPLE,
        shapes: Some(vec!["return-1".to_string()]),
        tenants: None,
    };
    assert_eq!(floor::run_ab(pair, &opts), Ok(0), "the reserve pair's probe and every round came out as its arms say");
}
