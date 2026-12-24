#![allow(clippy::disallowed_methods)]
//! A constraint left BUILDING is built by the server's maintenance once its
//! keys are back, whichever graph it is in and whatever happened to the
//! graph since (the review of ledger L-2029), over TLS, by a server
//! configured as production is.
//!
//! A constraint's online build that fails drops what it declared; when the
//! drop itself is refused — the realm's key withdrawn while the build read
//! its population, so the drop's read of the constraint's row is refused
//! too — the constraint stays building: enforced, a marker miss proving
//! nothing, and `CREATE CONSTRAINT` told it exists. The maintenance builds it
//! again once a tick finds its keys back. But it knew of one only from a note
//! in the memory of the graph's instance, which a holder's trim or a restart
//! let go of, and a start resumed the default graph's constraints alone: a
//! tenant's constraint left so was never built. Its graph's opening now
//! reads the catalogue for constraints left building, and the tick builds
//! them; and a start whose own resume is left building says so, and its
//! tick builds it once the key is back.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use engram_crypto::{
    Custodian, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable,
    SystemKeyRng, WrappedKey,
};
use engram_cypher::Value;
use engram_graph::{ColumnGrants, Graph, RunError};
use engram_key::{Namespace, Realm};
use engram_observe::log::{Level, LogSink};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::{AtRest, Store};
use engram_test_tls::{Logon, pki};

/// Every line the servers of this file log, kept: one sink for the process,
/// each test looking for the lines of its own constraint's name.
struct Kept(Mutex<Vec<String>>);

impl LogSink for Kept {
    fn log(&self, _: Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

fn kept() -> &'static Arc<Kept> {
    static KEPT: OnceLock<Arc<Kept>> = OnceLock::new();
    KEPT.get_or_init(|| {
        let k = Arc::new(Kept(Mutex::new(Vec::new())));
        engram_observe::log::set_sink(Some(Arc::clone(&k) as Arc<dyn LogSink>));
        k
    })
}

/// The first line logged holding `what`, waited for `within` at most; every
/// line logged when none does.
fn logged(what: &str, within: Duration) -> Result<String, String> {
    let until = Instant::now() + within;
    loop {
        {
            let lines = kept().0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(l) = lines.iter().find(|l| l.contains(what)) {
                return Ok(l.clone());
            }
            if Instant::now() >= until {
                return Err(lines.join("\n"));
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Realm 7's key manager in this process, which can be made to stop
/// answering: not remote, so a statement or a pass resolves none of its keys
/// at its start, and each is unwrapped where it is first needed — in the
/// middle of a build too. Realm 7's alone: the server's own realms are kept
/// by the keystore, which goes on answering.
struct Withdrawable {
    inner: LocalCustodian,
    out: AtomicBool,
}

impl Custodian for Withdrawable {
    fn name(&self) -> &str {
        "tenant-seven"
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        false
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let mut w = self.inner.wrap(id, material)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        if self.out.load(Ordering::SeqCst) {
            return Err(KeyError::Unavailable {
                detail: "the key manager is not answering".into(),
            });
        }
        self.inner.unwrap(id, wrapped)
    }
}

/// `q`, a statement of its own on `g`, run by a session holding no grant.
fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(&ColumnGrants::default(), || {
        engram_graph::run_stmt(g, &stmt, std::collections::BTreeMap::new()).map(|r| r.rows)
    })
    .expect("keys")
    .0
}

/// A store sealed at rest, its values in segment files, realm 7's graph
/// keyed by a [`Withdrawable`] key manager and holding 1,500 `:K` nodes —
/// two of a build's batches — a constraint made first, so the graph holds
/// the keyed digest its constraints are named by, and the constraint `name`
/// left BUILDING: its build failed as realm 7's key was withdrawn, which
/// refused its drop as well. The key manager answers again after: the store
/// is the one a process stopped, its constraint left so, would leave.
struct Rig {
    store: Store,
    ring: Arc<KeyRing>,
    custodian: Arc<Withdrawable>,
    dir: PathBuf,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Rig {
    fn left_building(name: &str) -> Rig {
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
            rng.clone(),
            KeyRingConfig::default(),
        ));
        let custodian = Arc::new(Withdrawable {
            inner: LocalCustodian::new(vec![(1, [8; 32])], rng),
            out: AtomicBool::new(false),
        });
        ring.register(Arc::clone(&custodian) as Arc<dyn Custodian>);
        ring.bind_realm(Realm(7), Arc::clone(&custodian) as Arc<dyn Custodian>);
        let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
        ring.provision(Realm(7), 1).expect("the tenant's key");
        let writer = Graph::new(store.clone(), Realm(7), Namespace(1));
        run(&writer, "UNWIND range(1, 1500) AS v CREATE (:K {v: v})").expect("the nodes");
        drop(writer);
        let dir = std::env::temp_dir().join(format!("engram-srv-con-left-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch dir");
        let _cache = store.into_paged(&dir, 64 << 10).expect("into paged");
        let rig = Rig {
            store,
            ring,
            custodian,
            dir,
        };
        let g = Graph::new(rig.store.clone(), Realm(7), Namespace(1));
        run(&g, "CREATE CONSTRAINT q_v FOR (n:Q) REQUIRE n.v IS UNIQUE").expect("the constraint made first");
        let (ring, custodian) = (Arc::clone(&rig.ring), Arc::clone(&rig.custodian));
        engram_graph::schema::set_constraint_build_hook_for_test(Some(Box::new(move |_: &Graph| {
            ring.evict(Realm(7));
            custodian.out.store(true, Ordering::SeqCst);
        })));
        let q = format!("CREATE CONSTRAINT {name} FOR (n:K) REQUIRE n.v IS UNIQUE");
        let (r, t) = engram_observe::with_trace(|| run(&g, &q));
        engram_graph::schema::set_constraint_build_hook_for_test(None);
        let said = r.expect_err("the premise: the build failed").to_string();
        assert_eq!(
            t.counters().get("graph.constraint failed builds left to the next boot").copied(),
            Some(1),
            "the premise: `{name}` was left building: {said}"
        );
        drop(g);
        rig.custodian.out.store(false, Ordering::SeqCst);
        rig
    }

    /// Realm 7's key withdrawn: gone from the ring, and its key manager not
    /// answering.
    fn withdraw(ring: &KeyRing, custodian: &Withdrawable) {
        ring.evict(Realm(7));
        custodian.out.store(true, Ordering::SeqCst);
    }

    /// The store served over TLS with authentication, its default graph
    /// realm `default`'s, and the maintenance ticking every 25 ms: `tess`
    /// reads, writes and declares in realm 7, which serves namespace 1 from
    /// the file where it is not the default.
    fn serve(&self, default: Realm) -> (Host, std::net::SocketAddr, ServerHandle) {
        let phc = engram_authz::hash_password("pw", &SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let verifier = self.dir.with_extension("tess.phc");
        std::fs::write(&verifier, format!("{phc}\n")).expect("the verifier");
        let namespace = if default == Realm(7) { "" } else { "[[namespace]]\nrealm = 7\nnamespace = 1\n\n" };
        let text = format!(
            "[auth]\nadmin_step_up = false\n\n{}\n{namespace}\
             [[auth.role]]\nname = \"tenant\"\n\
             [[auth.grant]]\nrole = \"tenant\"\naction = \"read\"\nresource = \"realm:7\"\n\
             [[auth.grant]]\nrole = \"tenant\"\naction = \"write\"\nresource = \"realm:7\"\n\
             [[auth.grant]]\nrole = \"tenant\"\naction = \"schema_write\"\nresource = \"realm:7\"\n\
             [[auth.local]]\nsubject = \"tess\"\nverifier = \"file:{}\"\nrealms = [7]\nroles = [\"tenant\"]\n",
            pki().tls_section(),
            verifier.display().to_string().replace('\\', "/")
        );
        let cfg = ServerConfig {
            security: Some(Arc::new(SecurityConfig::parse(&text).expect("the test configuration parses"))),
            workers: 2,
            maintenance_tick: Duration::from_millis(25),
            warm_caches: false,
            ..ServerConfig::default()
        };
        let served = self.store.clone();
        let host = Host::start(
            move || (served, default, Namespace(1)),
            cfg,
            HostOptions {
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
        )
        .expect("the server boots");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = host.serve(listener).expect("serve");
        (host, addr, handle)
    }
}

/// Tess's session in realm 7's namespace 1, over TLS.
fn tess(addr: std::net::SocketAddr) -> engram_test_tls::Client {
    engram_test_tls::connect_in(
        addr,
        Logon::Basic {
            principal: "tess",
            password: "pw",
        },
        1,
    )
    .expect("tess's session")
}

/// A TENANT'S CONSTRAINT LEFT BUILDING BEFORE A RESTART IS BUILT BY THE
/// MAINTENANCE ONCE ITS GRAPH OPENS (the review of ledger L-2029). The
/// server starts over a store whose realm-7 graph holds a constraint left
/// building, its key back; realm 2's graph is the default, which the start
/// resumes. Tess's first statement opens realm 7's graph: its opening finds
/// the constraint left building, a tick builds it, and a duplicate is then
/// refused.
#[test]
fn a_tenants_constraint_left_building_before_a_restart_is_built_once_its_graph_opens() {
    kept();
    let rig = Rig::left_building("k_open");
    let (host, addr, handle) = rig.serve(Realm(2));
    let mut c = tess(addr);
    assert_eq!(
        c.query("MATCH (n:K) RETURN count(n) AS n").expect("the count"),
        vec![Value::List(vec![Value::Int(1500)].into())],
        "the fixture"
    );
    let built = logged("constraint build: `k_open` finished building", Duration::from_secs(30));
    let built = built.unwrap_or_else(|lines| {
        panic!("the server never built the tenant's constraint left building; it logged:\n{lines}")
    });
    assert!(built.contains("[engram-server]"), "{built}");
    let refused = c.query("CREATE (:K {v: 7})").expect_err("a duplicate under the built constraint").to_string();
    assert!(refused.contains("a value already exists"), "a duplicate was refused for some other reason: {refused}");
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
}

/// A START WHOSE RESUME IS LEFT BUILDING SAYS SO, AND ITS MAINTENANCE BUILDS
/// THE CONSTRAINT ONCE ITS KEYS ARE BACK (the review of ledger L-2029). Realm
/// 7's graph is the default, which the start resumes before it serves; its
/// key is withdrawn again as the resumed build commits its first batch, so
/// the build fails and its drop is refused. The start's line says the
/// constraint is left building, though the resume's view then reports the
/// read it refused; once the key manager answers again a tick builds it, and
/// a duplicate is then refused.
#[test]
fn a_start_whose_resume_is_left_building_says_so_and_its_maintenance_builds_it_once_its_keys_are_back() {
    kept();
    let rig = Rig::left_building("k_boot");
    let (ring, custodian) = (Arc::clone(&rig.ring), Arc::clone(&rig.custodian));
    engram_graph::schema::set_constraint_batch_hook_for_test(Some(Box::new(move |_: &Graph, committed| {
        if committed == 1 {
            Rig::withdraw(&ring, &custodian);
        }
    })));
    let served = rig.serve(Realm(7));
    engram_graph::schema::set_constraint_batch_hook_for_test(None);
    let (host, addr, handle) = served;
    let left = logged("constraint build: `k_boot` could not be built and is left building", Duration::from_secs(5));
    let left = left.unwrap_or_else(|lines| panic!("the start did not say its resume was left building; it logged:\n{lines}"));
    assert!(!left.contains("was dropped"), "a constraint left building was said to be dropped: {left}");
    rig.custodian.out.store(false, Ordering::SeqCst);
    let built = logged("constraint build: `k_boot` finished building", Duration::from_secs(30));
    built.unwrap_or_else(|lines| {
        panic!("the maintenance never built the constraint its start left building; it logged:\n{lines}")
    });
    let mut c = tess(addr);
    let refused = c.query("CREATE (:K {v: 7})").expect_err("a duplicate under the built constraint").to_string();
    assert!(refused.contains("a value already exists"), "a duplicate was refused for some other reason: {refused}");
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
}
