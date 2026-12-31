//! The configuration file (security milestone §4.1).
//!
//! Security settings live here and **only** here, never in flags: a command
//! line is readable by every local user through `ps` and `/proc`, and is
//! captured by process supervisors and crash reporters. The performance flags
//! stay where they are.
//!
//! Four rules, each enforced at boot rather than recommended:
//!
//! - **Unknown keys are refused**, at every level, so a misspelt
//!   `requre_client_cert` fails the boot instead of silently running without
//!   client certificates.
//! - **Secrets are references, never values** — `file:/run/secrets/…`,
//!   `env:NAME` or `bao:PATH#FIELD` (a KV field in the OpenBao that `[bao]`
//!   names). A literal secret refuses the boot, so the file itself can be
//!   committed to a configuration repository.
//! - **Secure by default.** With no file at all the server is still secure:
//!   plaintext is refused off loopback, every coordinate but the default one
//!   is refused, and an audit trail is kept beside the data directory. Each
//!   weakening is a deliberate line in the file, and the boot prints every
//!   weakened default by name.
//! - **The effective configuration is reported at boot** as a digest plus the
//!   weakened defaults, so "which settings was this node running" has an
//!   answer that does not depend on anyone's memory. (It enters the audit
//!   chain when the chain exists.)

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

use engram_key::{Namespace, Realm};
use serde::Deserialize;

// ─── The file, as written ───────────────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRoot {
    #[serde(default)]
    profile: Profile,
    #[serde(default)]
    transport: FileTransport,
    tls: Option<FileTls>,
    #[serde(default, rename = "namespace")]
    namespaces: Vec<FileNamespace>,
    #[serde(default)]
    trace: FileTrace,
    #[serde(default)]
    diagnostics: FileDiagnostics,
    keys: Option<FileKeys>,
    audit: Option<FileAudit>,
    #[serde(default)]
    auth: FileAuth,
    #[serde(default)]
    encryption: FileEncryption,
    bao: Option<FileBao>,
    #[serde(default)]
    oidc: FileOidc,
    #[serde(default)]
    limits: FileLimits,
    #[serde(default)]
    export: FileExportDir,
    #[serde(default)]
    load_csv: FileLoadCsv,
}

/// `[load_csv]`: the folder `LOAD CSV` reads from. With no `dir` the clause is
/// refused and the server opens no file for a statement.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileLoadCsv {
    dir: Option<String>,
    without_authentication: bool,
}

/// `[export]`: where `engram.export.file` writes (the security plan's
/// NEW-11). With no `dir`, a file export is refused, and an export is
/// streamed to the client instead.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileExportDir {
    dir: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileLimits {
    statements_per_second: u64,
    statement_burst: u64,
    rows_per_second: u64,
    rows_burst: u64,
    concurrent_statements: u32,
    tracked_principals: usize,
    audit_every_seconds: u64,
    realm_parallel_percent: u8,
    statement_timeout_seconds: u64,
    realm_statements_per_second: u64,
    realm_statement_burst: u64,
    realm_rows_per_second: u64,
    realm_rows_burst: u64,
    realm_concurrent_statements: u32,
    connections_per_principal: u32,
    realm_connection_percent: u8,
    unpulled_results_mb: u64,
    expired_stream_drain_secs: u64,
    snapshot_pin_max_secs: u64,
    databases_per_namespace: usize,
    database_drops_per_day: usize,
    dropped_databases_purge_minutes: u64,
    list_values: Option<usize>,
    #[serde(rename = "realm")]
    realms: Vec<FileRealmLimits>,
}

/// `[[limits.realm]]`: what one realm's statements run under in place of the
/// server's `[limits]` (decision D8).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRealmLimits {
    realm: u32,
    statement_timeout_seconds: u64,
}

impl Default for FileLimits {
    fn default() -> Self {
        let d = LimitSettings::default();
        FileLimits {
            statements_per_second: d.limits.statements_per_sec,
            statement_burst: d.limits.statement_burst,
            rows_per_second: d.limits.rows_per_sec,
            rows_burst: d.limits.rows_burst,
            concurrent_statements: d.limits.concurrent_statements,
            tracked_principals: d.limits.tracked,
            audit_every_seconds: d.limits.audit_every_ms / 1000,
            realm_parallel_percent: d.realm_parallel_percent,
            statement_timeout_seconds: d.statement_timeout_secs,
            realm_statements_per_second: d.limits.realm_statements_per_sec,
            realm_statement_burst: d.limits.realm_statement_burst,
            realm_rows_per_second: d.limits.realm_rows_per_sec,
            realm_rows_burst: d.limits.realm_rows_burst,
            realm_concurrent_statements: d.limits.realm_concurrent_statements,
            connections_per_principal: d.connections_per_principal,
            realm_connection_percent: d.realm_connection_percent,
            unpulled_results_mb: d.unpulled_results_mb,
            expired_stream_drain_secs: d.expired_stream_drain_secs,
            snapshot_pin_max_secs: d.snapshot_pin_max_secs,
            databases_per_namespace: d.databases_per_namespace,
            database_drops_per_day: d.database_drops_per_day,
            dropped_databases_purge_minutes: d.dropped_databases_purge_minutes,
            list_values: d.list_values,
            realms: Vec::new(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileOidc {
    #[serde(default)]
    issuer: Vec<FileIssuer>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileIssuer {
    issuer: String,
    audiences: Vec<String>,
    jwks_uri: Option<String>,
    ca: Option<String>,
    #[serde(default = "default_true")]
    system_roots: bool,
    #[serde(default)]
    algorithms: Vec<String>,
    org_claim: Option<String>,
    roles_claim: Option<String>,
    metadata_claim: Option<String>,
    strong_amr: Option<Vec<String>>,
    #[serde(default)]
    strong_acr: Vec<String>,
    #[serde(default = "default_leeway")]
    leeway_secs: u64,
    #[serde(default)]
    admin_orgs: Vec<String>,
    introspection: Option<FileIntrospection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileIntrospection {
    endpoint: String,
    client_id: String,
    client_secret: String,
    #[serde(default = "default_introspection_cache")]
    cache_secs: u64,
}

fn default_leeway() -> u64 {
    30
}
fn default_introspection_cache() -> u64 {
    60
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBao {
    address: String,
    namespace: Option<String>,
    ca: Option<String>,
    #[serde(default = "default_bao_timeout")]
    timeout_secs: u64,
    #[serde(default = "default_bao_verify")]
    verify_every_secs: u64,
    auth: FileBaoAuth,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBaoAuth {
    method: String,
    mount: Option<String>,
    token: Option<String>,
    role_id: Option<String>,
    secret_id: Option<String>,
    role: Option<String>,
    jwt_file: Option<String>,
}

fn default_bao_timeout() -> u64 {
    10
}
fn default_bao_verify() -> u64 {
    300
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileTenantKey {
    name: String,
    key: String,
    // Required: a customer-held key is one tenant's, and binds that realm
    // and no other (remediation plan M11).
    realm: u32,
    #[serde(default = "default_transit_mount")]
    mount: String,
    namespace: Option<String>,
}

fn default_transit_mount() -> String {
    "transit".into()
}
fn default_transit_prefix() -> String {
    "engram-realm-".into()
}
fn default_anchor_mount() -> String {
    "secret".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePki {
    #[serde(default = "default_pki_mount")]
    mount: String,
    role: String,
    common_name: String,
    #[serde(default)]
    alt_names: Vec<String>,
    ttl: Option<String>,
}

fn default_pki_mount() -> String {
    "pki".into()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEncryption {
    at_rest: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAuth {
    #[serde(default)]
    mode: AuthMode,
    #[serde(default)]
    allow_off_loopback: bool,
    #[serde(default = "default_token_secs")]
    max_token_lifetime_secs: u64,
    #[serde(default = "default_deadline_secs")]
    login_deadline_secs: u64,
    #[serde(default = "default_unauth_total")]
    unauthenticated_connections: usize,
    #[serde(default = "default_unauth_per_source")]
    unauthenticated_per_source: usize,
    #[serde(default = "default_lockout_failures")]
    lockout_failures: u32,
    #[serde(default = "default_lockout_minutes")]
    lockout_minutes: u64,
    #[serde(default = "default_true")]
    admin_step_up: bool,
    #[serde(default = "default_true")]
    dual_control: bool,
    #[serde(default = "default_request_window_hours")]
    request_window_hours: u64,
    #[serde(default = "default_bootstrap_minutes")]
    bootstrap_minutes: u64,
    bootstrap_token_file: Option<String>,
    #[serde(default)]
    local: Vec<FileLocal>,
    #[serde(default)]
    certificate: Vec<FileCert>,
    #[serde(default)]
    role: Vec<FileRole>,
    #[serde(default)]
    grant: Vec<FileGrant>,
    #[serde(default)]
    bind: Vec<FileBind>,
}

impl Default for FileAuth {
    fn default() -> Self {
        FileAuth {
            mode: AuthMode::Required,
            allow_off_loopback: false,
            max_token_lifetime_secs: default_token_secs(),
            login_deadline_secs: default_deadline_secs(),
            unauthenticated_connections: default_unauth_total(),
            unauthenticated_per_source: default_unauth_per_source(),
            lockout_failures: default_lockout_failures(),
            lockout_minutes: default_lockout_minutes(),
            admin_step_up: true,
            dual_control: true,
            request_window_hours: default_request_window_hours(),
            bootstrap_minutes: default_bootstrap_minutes(),
            bootstrap_token_file: None,
            local: Vec::new(),
            certificate: Vec::new(),
            role: Vec::new(),
            grant: Vec::new(),
            bind: Vec::new(),
        }
    }
}

fn default_token_secs() -> u64 {
    3600
}
fn default_deadline_secs() -> u64 {
    10
}
fn default_unauth_total() -> usize {
    64
}
fn default_unauth_per_source() -> usize {
    8
}
fn default_lockout_failures() -> u32 {
    5
}
fn default_lockout_minutes() -> u64 {
    15
}
fn default_true() -> bool {
    true
}
fn default_request_window_hours() -> u64 {
    24
}
fn default_bootstrap_minutes() -> u64 {
    15
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileLocal {
    subject: String,
    verifier: String,
    #[serde(default)]
    realms: Vec<u32>,
    #[serde(default)]
    roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileCert {
    spiffe: Option<String>,
    subject_dn: Option<String>,
    spki_sha256: Option<String>,
    subject: String,
    #[serde(default)]
    realms: Vec<u32>,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    strong: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRole {
    name: String,
    realm: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileGrant {
    role: String,
    #[serde(default = "default_effect")]
    effect: String,
    action: String,
    resource: String,
    valid_until_ms: Option<u64>,
}

fn default_effect() -> String {
    "allow".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBind {
    issuer: String,
    subject: String,
    role: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileKeys {
    keystore: String,
    #[serde(default)]
    custodian: CustodianName,
    #[serde(default = "default_transit_mount")]
    transit_mount: String,
    #[serde(default = "default_transit_prefix")]
    transit_prefix: String,
    #[serde(default = "default_anchor_mount")]
    anchor_mount: String,
    #[serde(default)]
    tenant: Vec<FileTenantKey>,
    unlock_file: Option<String>,
    unlock_env: Option<String>,
    unlock_passphrase: Option<String>,
    unlock_shares: Option<Vec<String>>,
    #[serde(default = "default_verify_days")]
    verify_backup_within_days: u64,
    #[serde(default = "default_rotate_days")]
    rotate_every_days: u64,
    #[serde(default)]
    root_rotation_days: u64,
    #[serde(default)]
    column_rotation_days: u64,
    bookmark_rotation_days: Option<u64>,
    #[serde(default)]
    allow_colocated_unlock: bool,
    #[serde(default = "default_max_resident_keys")]
    max_resident_keys: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAudit {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    allow_unaudited: bool,
    dir: Option<String>,
    beacons: Option<String>,
    #[serde(default = "default_beacon_every")]
    beacon_every: u64,
    #[serde(default = "default_beacon_interval_secs")]
    beacon_interval_secs: u64,
    #[serde(default = "default_retention_days")]
    retention_days: u64,
    #[serde(default)]
    retention: BTreeMap<String, u64>,
    #[serde(default)]
    full_policy: FullPolicy,
    #[serde(default = "default_audit_queue")]
    queue: usize,
    #[serde(default)]
    export_subjects: ExportSubjects,
    #[serde(default)]
    export: Vec<FileExport>,
    #[serde(default = "default_export_outage_secs")]
    export_outage_secs: u64,
    export_unsent_max_mb: Option<u64>,
    #[serde(default = "default_rotation_interval_secs")]
    rotation_interval_secs: u64,
    #[serde(default = "default_subjects_per_tenant")]
    subjects_per_tenant: usize,
}

fn default_subjects_per_tenant() -> usize {
    engram_audit::DEFAULT_SUBJECTS_PER_TENANT
}

/// The most `subjects_per_tenant` takes: a million identities in one
/// tenant's realm of the audit subject table.
pub const MAX_SUBJECTS_PER_TENANT: usize = 1_000_000;

fn default_verify_days() -> u64 {
    30
}

fn default_rotate_days() -> u64 {
    90
}

/// Keys the ring holds unwrapped at once, unless `[keys] max_resident_keys`
/// says otherwise: the key ring's own default.
pub const DEFAULT_MAX_RESIDENT_KEYS: usize = 1024;

/// The fewest `max_resident_keys` takes: the server's own keys — the system
/// realm's, the audit trail's, the bookmarks' — with room for a tenant's
/// beside them.
pub const MIN_RESIDENT_KEYS: usize = 64;

fn default_max_resident_keys() -> usize {
    DEFAULT_MAX_RESIDENT_KEYS
}

fn default_beacon_every() -> u64 {
    100
}

/// How long a trail that has advanced may go without a beacon, unless
/// `[audit] beacon_interval_secs` says otherwise: a minute.
pub const DEFAULT_BEACON_INTERVAL_SECS: u64 = 60;

/// The longest `beacon_interval_secs` takes: an hour. A kill, a crash or a
/// power loss publishes no beacon, so this is how much of a chain's end can
/// be cut unseen.
pub const MAX_BEACON_INTERVAL_SECS: u64 = 3600;

/// The longest `beacon_interval_secs` that is not a weakened default, and
/// the longest the production profile accepts: five minutes.
pub const LONGEST_UNWEAKENED_BEACON_INTERVAL_SECS: u64 = 300;

fn default_beacon_interval_secs() -> u64 {
    DEFAULT_BEACON_INTERVAL_SECS
}

fn default_audit_queue() -> usize {
    4096
}

/// How long an export target may fail to deliver before the trail records
/// the outage, unless `[audit] export_outage_secs` says otherwise: five
/// minutes, past a collector's restart and short of an afternoon's silence.
pub const DEFAULT_EXPORT_OUTAGE_SECS: u64 = 300;

/// The longest `export_outage_secs` takes: a day. An outage noticed later
/// than that is one nobody was told of.
pub const MAX_EXPORT_OUTAGE_SECS: u64 = 86_400;

fn default_export_outage_secs() -> u64 {
    DEFAULT_EXPORT_OUTAGE_SECS
}

/// The most `export_unsent_max_mb` takes, in MiB: a tebibyte. The chain is
/// held in memory as well as on the disk.
pub const MAX_EXPORT_UNSENT_MB: u64 = 1 << 20;

/// How often the trail drops the records past their retention, unless
/// `[audit] rotation_interval_secs` says otherwise: an hour.
pub const DEFAULT_ROTATION_INTERVAL_SECS: u64 = 3600;

/// The longest `rotation_interval_secs` takes: a day. A rotation that comes
/// later only keeps records longer, since retention is the least a record is
/// kept; the bound catches a value meant in other units.
pub const MAX_ROTATION_INTERVAL_SECS: u64 = 86_400;

fn default_rotation_interval_secs() -> u64 {
    DEFAULT_ROTATION_INTERVAL_SECS
}

fn default_retention_days() -> u64 {
    365
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum FileExport {
    Jsonl {
        path: String,
    },
    Syslog {
        address: String,
        #[serde(default)]
        tls: bool,
        ca: Option<String>,
        server_name: Option<String>,
    },
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileTransport {
    #[serde(default)]
    allow_plaintext: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileTls {
    certificate: Option<String>,
    private_key: Option<String>,
    bao_pki: Option<FilePki>,
    #[serde(default)]
    client_auth: ClientAuth,
    client_ca: Option<String>,
    admin_client_ca: Option<String>,
    #[serde(default)]
    crls: Vec<String>,
    #[serde(default)]
    min_version: TlsVersion,
    #[serde(default = "default_reload_secs")]
    reload_interval_secs: u64,
}

fn default_reload_secs() -> u64 {
    60
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileNamespace {
    realm: u32,
    namespace: u32,
    #[serde(default)]
    role: RoleName,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileTrace {
    #[serde(default)]
    marker: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileDiagnostics {
    trace_statements: bool,
    trace_counters: bool,
    trace_plan: bool,
    trace_statement_text: bool,
    slow_statement_ms: Option<u64>,
    type_check: Option<String>,
}

/// The `ENGRAM_TRACE_*` variables that once switched the diagnostics on, and
/// the `[diagnostics]` key that does now.
pub const DIAGNOSTIC_VARIABLES: [(&str, &str); 3] = [
    ("ENGRAM_TRACE_STATEMENTS", "trace_statements"),
    ("ENGRAM_TRACE_COUNTERS", "trace_counters"),
    ("ENGRAM_TRACE_PLAN", "trace_plan"),
];

/// The operator's diagnostics (`[diagnostics]`). Each is off by default and
/// each one on is a weakened default: it writes what statements run into the
/// server log, and a trace costs up to an order of magnitude on the statement
/// it traces. A statement is named by its SHAPE — every literal a
/// placeholder, every control character escaped — unless
/// `trace_statement_text` says otherwise.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiagnosticSettings {
    /// Write every statement to the log as it is received.
    pub trace_statements: bool,
    /// Trace every statement, and write the counters it records, largest
    /// first.
    pub trace_counters: bool,
    /// Write the plan each statement gets.
    pub trace_plan: bool,
    /// Write a traced statement's text — control characters escaped, literals
    /// as the client sent them — instead of its shape.
    pub trace_statement_text: bool,
    /// Name on one line, by its shape and digest, a statement whose time from
    /// its bytes queued to its reply released reaches this many milliseconds
    /// (ledger L-2189); `None` for the default, 1,000; `0` names none. Not a
    /// weakened default: the line carries a shape, never a literal.
    pub slow_statement_ms: Option<u64>,
    /// The statement-wide type check (ledger L-2366): [`TypeCheckMode::Refuse`] by default. Not a weakened default in
    /// report mode: its line names a statement by its digest, never by its text.
    pub type_check: TypeCheckMode,
    /// Switched on by the `ENGRAM_TRACE_*` variables, with no configuration
    /// file (see [`SecurityConfig::adopt_diagnostic_variables`]).
    pub from_environment: bool,
}

/// What the statement-wide type check does with its verdict (`[diagnostics] type_check`, ledger L-2366).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TypeCheckMode {
    /// Nothing is checked.
    Off,
    /// Each statement is given the verdict Neo4j's compiler would give it, and one it would refuse is counted and
    /// named in the log by its digest; nothing a client sees changes.
    Report,
    /// A statement Neo4j's compiler would refuse is refused before it runs, as a syntax error. So it is where nothing
    /// is set.
    #[default]
    Refuse,
}

impl DiagnosticSettings {
    /// The diagnostics the `ENGRAM_TRACE_*` variables switch on, where
    /// nothing else decides them: `set` answers whether one is set. The text
    /// is never among them — only the configuration file writes literals to
    /// the log.
    pub fn from_variables(set: impl Fn(&str) -> bool) -> DiagnosticSettings {
        let mut d = DiagnosticSettings::default();
        for (var, key) in DIAGNOSTIC_VARIABLES {
            if let (true, Some(on)) = (set(var), d.switch(key)) {
                *on = true;
                d.from_environment = true;
            }
        }
        d
    }

    /// The setting a [`DIAGNOSTIC_VARIABLES`] key names.
    fn switch(&mut self, key: &str) -> Option<&mut bool> {
        match key {
            "trace_statements" => Some(&mut self.trace_statements),
            "trace_counters" => Some(&mut self.trace_counters),
            "trace_plan" => Some(&mut self.trace_plan),
            _ => None,
        }
    }
}

// ─── The effective configuration ────────────────────────────────────────────

/// Whether a client must present a certificate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientAuth {
    /// No client certificate is asked for.
    #[default]
    None,
    /// A certificate is asked for and verified if presented.
    Optional,
    /// A connection without a verified client certificate is refused.
    Required,
}

/// The oldest TLS version accepted. TLS 1.3 is always preferred.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum TlsVersion {
    /// TLS 1.2 and 1.3, rustls's default suites only.
    #[default]
    #[serde(rename = "1.2")]
    Tls12,
    /// TLS 1.3 only.
    #[serde(rename = "1.3")]
    Tls13,
}

/// A namespace's role, as written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoleName {
    /// A tenant's own graph.
    #[default]
    Tenant,
    /// A shared corpus, written under the system realm.
    System,
}

/// Whether clients must authenticate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// Every session authenticates at LOGON — the default.
    #[default]
    Required,
    /// No authentication: any client that reaches the port can run any
    /// statement. A weakened default, refused off loopback unless
    /// `allow_off_loopback` says otherwise.
    Off,
}

/// A local account, for bootstrap and emergency administration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAccountSetting {
    /// The subject.
    pub subject: String,
    /// Its argon2id PHC verifier — by reference, since a verifier can be
    /// attacked offline.
    pub verifier: Reference,
    /// Its realms.
    pub realms: Vec<u32>,
    /// Its roles.
    pub roles: Vec<String>,
}

/// What a certificate binding matches on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertMatchSetting {
    /// A SPIFFE ID.
    Spiffe(String),
    /// An exact subject DN.
    SubjectDn(String),
    /// A key's SHA-256.
    Spki([u8; 32]),
}

/// A certificate identity bound to a principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertBindingSetting {
    /// What it matches.
    pub matches: CertMatchSetting,
    /// The principal's subject.
    pub subject: String,
    /// Its realms.
    pub realms: Vec<u32>,
    /// Its roles.
    pub roles: Vec<String>,
    /// A step-up: the binding then accepts only a certificate from `[tls]
    /// admin_client_ca`, and refuses the same identity from any other
    /// authority by name.
    pub strong: bool,
}

/// One grant, as configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSetting {
    /// The grant, validated.
    pub grant: engram_authz::Grant,
}

/// Authentication and the policy it compiles against, until the catalogue's
/// DDL (security milestone step 10) takes the policy over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSettings {
    /// Required or off.
    pub mode: AuthMode,
    /// Serve unauthenticated off loopback. A weakened default.
    pub allow_off_loopback: bool,
    /// The longest-lived token accepted.
    pub max_token_lifetime_secs: u64,
    /// How long a connection has to authenticate.
    pub login_deadline_secs: u64,
    /// Unauthenticated connections, in total.
    pub unauthenticated_connections: usize,
    /// Unauthenticated connections from one source.
    pub unauthenticated_per_source: usize,
    /// Failures in a row that lock a local account.
    pub lockout_failures: u32,
    /// How long it stays locked.
    pub lockout_minutes: u64,
    /// Administrative statements require a stepped-up principal. `false` is a
    /// weakened default.
    pub admin_step_up: bool,
    /// Irreversible operations wait for a second principal's approval.
    /// `false` is a weakened default.
    pub dual_control: bool,
    /// How long a dual-control request waits for its approval.
    pub request_window_hours: u64,
    /// How long a bootstrap token lives; `0` mints none.
    pub bootstrap_minutes: u64,
    /// Where a bootstrap token is written, when it is not to go beside the
    /// configuration file — whose directory may be read-only, which left
    /// none armed. `None` puts it there ([`crate::auth::bootstrap_token_file`]).
    pub bootstrap_token_file: Option<PathBuf>,
    /// Local accounts.
    pub local: Vec<LocalAccountSetting>,
    /// Certificate bindings.
    pub certificates: Vec<CertBindingSetting>,
    /// Declared roles, optionally realm-confined.
    pub roles: Vec<(String, Option<u32>)>,
    /// Grants.
    pub grants: Vec<GrantSetting>,
    /// Subject bindings: `(issuer, subject, role)`.
    pub bindings: Vec<(String, String, String)>,
}

impl Default for AuthSettings {
    fn default() -> Self {
        AuthSettings {
            mode: AuthMode::Required,
            allow_off_loopback: false,
            max_token_lifetime_secs: default_token_secs(),
            login_deadline_secs: default_deadline_secs(),
            unauthenticated_connections: default_unauth_total(),
            unauthenticated_per_source: default_unauth_per_source(),
            lockout_failures: default_lockout_failures(),
            lockout_minutes: default_lockout_minutes(),
            admin_step_up: true,
            dual_control: true,
            request_window_hours: default_request_window_hours(),
            bootstrap_minutes: default_bootstrap_minutes(),
            bootstrap_token_file: None,
            local: Vec::new(),
            certificates: Vec::new(),
            roles: Vec::new(),
            grants: Vec::new(),
            bindings: Vec::new(),
        }
    }
}

impl AuthSettings {
    /// The policy snapshot the configuration describes.
    pub fn policy(&self) -> Result<engram_authz::PolicySnapshot, engram_authz::PolicyError> {
        self.compile().map_err(|(_, _, e)| e)
    }

    /// The policy snapshot, or the entry that refuses it: its table, its place
    /// among that table's entries (from 0), and why — so a refusal of the file
    /// can say which entry ([`entry`]) without quoting the role it names.
    fn compile(&self) -> Result<engram_authz::PolicySnapshot, (&'static str, usize, engram_authz::PolicyError)> {
        let mut p = engram_authz::PolicySnapshot::new();
        for (i, (name, realm)) in self.roles.iter().enumerate() {
            p.declare_role(name, realm.map(Realm)).map_err(|e| ("auth.role", i, e))?;
        }
        for (i, g) in self.grants.iter().enumerate() {
            p.grant(g.grant.clone()).map_err(|e| ("auth.grant", i, e))?;
        }
        for (i, (issuer, subject, role)) in self.bindings.iter().enumerate() {
            p.bind(issuer, subject, role).map_err(|e| ("auth.bind", i, e))?;
        }
        Ok(p)
    }
}

/// Why the policy refuses an entry of the file, in words that quote nothing
/// from it: [`engram_authz::PolicyError`]'s own account names the role, and a
/// role's name is a value the file holds.
fn policy_refusal(e: &engram_authz::PolicyError) -> String {
    use engram_authz::PolicyError as P;
    match e {
        P::UnknownRole(_) => "the role it names is declared by no [[auth.role]], and is not a built-in one".into(),
        P::ReservedName(_) => {
            "the name it declares is a built-in role's, or begins as tenant_admin or follower: does, or it binds the \
             follower role, which only an account's roles or a token's role key confer"
                .into()
        }
        P::RoleExists(_) => "a role of the name it declares is declared already".into(),
        P::DataGrantToBuiltin(_) => "the role it names is a built-in administrative role, and cannot be granted \
                                     tenant data: grant it to a role of that tenant instead"
            .into(),
        P::OutsideRoleRealm { .. } => {
            "the role it names belongs to one realm, and cannot be granted anything outside it".into()
        }
        P::Shredded(_) => "its realm was shredded: nothing in it can be granted or bound again".into(),
        P::BadRoleName(n) => format!(
            "a role name of {n} bytes: a name is 1 to {} bytes",
            engram_authz::MAX_ROLE_NAME
        ),
        P::AmbiguousRole(_) => {
            "roles of more than one realm hold the name it gives, and the name alone does not say which".into()
        }
    }
}

/// `table #n`: the entry at `i` (from 0) of an array of tables, by its place
/// among them, counted from 1. A refusal made after the file has parsed has
/// no line to name, and says which entry this way rather than by a value the
/// entry holds.
fn entry(table: &str, i: usize) -> String {
    format!("{table} #{}", i + 1)
}

/// Why a local account's PHC verifier is weaker than the server's own
/// (`engram_authz::authn::LOCAL_KDF`), or `None` if it is not.
pub fn weak_verifier(phc: &str) -> Option<String> {
    let (m_floor, t_floor, _) = engram_authz::authn::LOCAL_KDF;
    let mut parts = phc.split('$').skip(1);
    if parts.next() != Some("argon2id") {
        return Some("its verifier is not argon2id".into());
    }
    let params = parts.find(|p| p.starts_with("m="))?;
    let get = |k: &str| {
        params
            .split(',')
            .find_map(|kv| kv.strip_prefix(k)?.strip_prefix('=')?.parse::<u32>().ok())
    };
    let (m, t) = (get("m")?, get("t")?);
    (m < m_floor || t < t_floor).then(|| {
        format!("its verifier is weaker (argon2id m={m}, t={t}) than this server's own (m={m_floor}, t={t_floor})")
    })
}

/// Whether `address` (`host:port`) is this host's loopback: an address in
/// `127.0.0.0/8` or `::1`, or `localhost`. A name is not looked up — a boot's
/// report does not wait on a resolver — so any other name is off loopback.
fn on_loopback(address: &str) -> bool {
    if let Ok(a) = address.parse::<SocketAddr>() {
        return a.ip().is_loopback();
    }
    let host = address
        .rsplit_once(':')
        .map_or(address, |(h, _)| h)
        .trim_matches(['[', ']']);
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The setting that reads the keystore's unlock material from an environment
/// variable, when one does: `unlock_env`, or an `env:` reference for the
/// passphrase or a share. A share there is one fewer that a reader of the
/// process must find among the custodians.
fn unlock_from_environment(unlock: &UnlockSetting) -> Option<&'static str> {
    let env = |r: &Reference| matches!(r, Reference::Env(_));
    match unlock {
        UnlockSetting::Env(_) => Some("keys.unlock_env"),
        UnlockSetting::Passphrase(r) if env(r) => Some("keys.unlock_passphrase as an env: reference"),
        UnlockSetting::Shares(rs) if rs.iter().any(env) => Some("keys.unlock_shares as an env: reference"),
        _ => None,
    }
}

/// The setting that reads the keystore's unlock material from a file whose
/// readers this build cannot check — where `access_checked`
/// ([`engram_keystore::UNLOCK_FILE_ACCESS_CHECKED`]) is false — when one
/// does: the unlock file, a passphrase file, or a share in a file, each as
/// open to other users as its directory leaves it (ledger L-789).
fn unlock_file_unchecked(unlock: &UnlockSetting, access_checked: bool) -> Option<&'static str> {
    if access_checked {
        return None;
    }
    let file = |r: &Reference| matches!(r, Reference::File(_));
    match unlock {
        UnlockSetting::File(_) => Some("keys.unlock_file"),
        UnlockSetting::Passphrase(r) if file(r) => Some("keys.unlock_passphrase as a file: reference"),
        UnlockSetting::Shares(rs) if rs.iter().any(file) => Some("keys.unlock_shares as a file: reference"),
        _ => None,
    }
}

/// Parse a configured resource: `server`, `procedure:NAME`, `realm:R`,
/// `namespace:R/N`, `label:R/N/L`, `reltype:R/N/T`, `property:R/N/P`. A
/// refusal says which part is wrong and quotes none of `s`, as every
/// configuration refusal quotes nothing from the file.
pub fn parse_resource(s: &str) -> Result<engram_authz::Resource, String> {
    use engram_authz::Resource;
    let (kind, rest) = s.split_once(':').unwrap_or((s, ""));
    let parts: Vec<&str> = rest.split('/').collect();
    let num = |i: usize| -> Result<u32, String> {
        parts
            .get(i)
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| format!("resource: part {} must be a number", i + 1))
    };
    let name = |i: usize| -> Result<String, String> {
        parts
            .get(i)
            .filter(|p| !p.is_empty())
            .map(|p| p.to_string())
            .ok_or_else(|| format!("resource: part {} is missing", i + 1))
    };
    let arity = |n: usize| -> Result<(), String> {
        (parts.len() == n)
            .then_some(())
            .ok_or_else(|| format!("resource: it has {} parts, and its kind wants {n}", parts.len()))
    };
    Ok(match kind {
        "server" if rest.is_empty() => Resource::Server,
        "procedure" => Resource::Procedure(rest.to_string()),
        "realm" => {
            arity(1)?;
            Resource::Realm(Realm(num(0)?))
        }
        "namespace" => {
            arity(2)?;
            Resource::Namespace(Realm(num(0)?), Namespace(num(1)?))
        }
        "label" => {
            arity(3)?;
            Resource::Label {
                realm: Realm(num(0)?),
                ns: Namespace(num(1)?),
                label: name(2)?,
            }
        }
        "reltype" => {
            arity(3)?;
            Resource::RelType {
                realm: Realm(num(0)?),
                ns: Namespace(num(1)?),
                rel_type: name(2)?,
            }
        }
        "property" => {
            arity(3)?;
            Resource::Property {
                realm: Realm(num(0)?),
                ns: Namespace(num(1)?),
                property: name(2)?,
            }
        }
        _ => return Err("resource: it is none of server, procedure:, realm:, namespace:, label:, reltype:, property:".into()),
    })
}

fn parse_action(s: &str) -> Result<engram_authz::Action, String> {
    use engram_authz::Action::*;
    Ok(match s {
        "read" => Read,
        "write" => Write,
        "delete" => Delete,
        "schema_write" => SchemaWrite,
        "traverse" => Traverse,
        "execute" => Execute,
        "admin" => Admin,
        "decrypt" => Decrypt,
        "search" => Search,
        "trace" => Trace,
        "export" => Export,
        "import" => Import,
        _ => return Err("action: it is none of read, write, delete, schema_write, traverse, execute, admin, decrypt, search, trace, export, import".into()),
    })
}

/// How much a configuration may weaken (remediation plan M22).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// Every weakening the file asks for is accepted, and reported at boot as
    /// the weakened default it is.
    #[default]
    Default,
    /// `profile = "production"`: the weakenings a production server must not
    /// run with are refused, each by its setting's name
    /// ([`SecurityConfig::check_profile`]).
    Production,
    /// `profile = "development"`: as `Default`, and a plaintext connection
    /// from loopback keeps the local privileges — administrative statements
    /// and the bootstrap token without TLS (decision D11). In every other
    /// profile loopback confers nothing: a peer's address is all it is, and
    /// a same-host proxy or sidecar gives remote traffic a loopback one.
    Development,
}

impl Profile {
    /// Its name, as the file writes it.
    pub fn name(self) -> &'static str {
        match self {
            Profile::Default => "default",
            Profile::Production => "production",
            Profile::Development => "development",
        }
    }
}

/// What the audit log does when its channel is full.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FullPolicy {
    /// Refuse what cannot be recorded — the default. An audit trail that drops
    /// under load is one an attacker turns off by generating load.
    #[default]
    FailClosed,
    /// Serve and count what could not be recorded. A weakened default.
    FailOpen,
}

/// Whether the audit export names subjects.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportSubjects {
    /// The SIEM sees who (an erased subject stays pseudonymous).
    #[default]
    Resolved,
    /// The SIEM sees pseudonyms only.
    Pseudonymous,
}

/// Which custodian wraps the tenant keys, as the file names it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodianName {
    /// The built-in keystore — the default, needing nothing outside the node.
    #[default]
    Keystore,
    /// OpenBao Transit: the root key never lands on the node.
    Bao,
}

/// The custodian of the tenant keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyCustodian {
    /// The built-in keystore.
    Keystore,
    /// OpenBao Transit, one Transit key per realm.
    Bao {
        /// The Transit mount.
        mount: String,
        /// The prefix each realm's Transit key is named under.
        prefix: String,
        /// The KV version 2 mount the key table's generation is recorded in,
        /// beside the Transit keys' prefix (`[keys] anchor_mount`, `secret`
        /// by default; L-1563).
        anchor_mount: String,
    },
}

/// A customer-held key: a Transit key the tenant owns, in its own namespace,
/// which `BIND REALM r KEYS TO 'name'` puts its realm under — and no other
/// realm (remediation plan M11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantKeySetting {
    /// The name statements use.
    pub name: String,
    /// The tenant's Transit key.
    pub key: String,
    /// The one realm it holds the keys of.
    pub realm: Realm,
    /// Its Transit mount.
    pub mount: String,
    /// The tenant's own OpenBao namespace, if it has one.
    pub namespace: Option<String>,
}

/// How the server authenticates to OpenBao.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaoAuthSetting {
    /// A static token, by reference. **A weakened default**: development only.
    Token(Reference),
    /// AppRole.
    AppRole {
        /// The auth mount.
        mount: String,
        /// The role id.
        role_id: String,
        /// The secret id, by reference.
        secret_id: Reference,
    },
    /// Kubernetes: the pod's service-account token.
    Kubernetes {
        /// The auth mount.
        mount: String,
        /// The role.
        role: String,
        /// The token file.
        jwt_file: PathBuf,
    },
}

/// An OpenID Connect issuer whose bearer tokens are accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIssuerSetting {
    /// The exact `iss`.
    pub issuer: String,
    /// `aud` must include one of these.
    pub audiences: Vec<String>,
    /// Where its keys are; discovered when `None`.
    pub jwks_uri: Option<String>,
    /// An authority its certificate is verified against.
    pub ca: Option<PathBuf>,
    /// The operating system's roots as well.
    pub system_roots: bool,
    /// Accepted signature algorithms, by name.
    pub algorithms: Vec<String>,
    /// The organisation claim; Zitadel's by default.
    pub org_claim: Option<String>,
    /// The roles claim. `None`, the default: Zitadel's own claim of each
    /// of the issuer's audiences that the token names in `aud`,
    /// `urn:zitadel:iam:org:project:<audience>:roles`.
    pub roles_claim: Option<String>,
    /// The metadata claim; Zitadel's by default.
    pub metadata_claim: Option<String>,
    /// `amr` values that are a step-up; Zitadel's second factors by default.
    pub strong_amr: Option<Vec<String>>,
    /// `acr` values that are a step-up.
    pub strong_acr: Vec<String>,
    /// Clock skew tolerated.
    pub leeway_secs: u64,
    /// Organisations whose tokens may carry the built-in server roles.
    pub admin_orgs: Vec<String>,
    /// Introspection.
    pub introspection: Option<IntrospectionSetting>,
}

/// Token introspection (RFC 7662).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntrospectionSetting {
    /// The endpoint.
    pub endpoint: String,
    /// The client this server introspects as.
    pub client_id: String,
    /// Its secret, by reference.
    pub client_secret: Reference,
    /// How long an answer is trusted.
    pub cache_secs: u64,
}

/// The OpenBao the server talks to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaoConnection {
    /// `https://…`, or `http://` on loopback.
    pub address: String,
    /// An OpenBao namespace.
    pub namespace: Option<String>,
    /// The authority its certificate is verified against.
    pub ca: Option<PathBuf>,
    /// The longest a request may take.
    pub timeout_secs: u64,
    /// How long a customer-held or OpenBao-wrapped realm's keys are trusted
    /// before the next statement in it asks OpenBao again.
    pub verify_every_secs: u64,
    /// How to authenticate.
    pub auth: BaoAuthSetting,
}

/// Where the keystore's unlock key comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockSetting {
    /// A file holding the unlock key.
    File(PathBuf),
    /// An environment variable holding it.
    Env(String),
    /// A passphrase, by reference.
    Passphrase(Reference),
    /// k-of-n shares, by reference.
    Shares(Vec<Reference>),
    /// Nothing to unlock: OpenBao holds the root key.
    Remote,
}

/// The built-in keystore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySettings {
    /// The keystore file.
    pub keystore: PathBuf,
    /// Its unlock source.
    pub unlock: UnlockSetting,
    /// Accept unlock material on the data's filesystem, and on a paged
    /// store's write-ahead log's kept apart. A weakened default.
    pub allow_colocated_unlock: bool,
    /// Days within which a backup of the keystore must have been verified
    /// before the boot says it has not. `0` never says.
    pub verify_backup_within_days: u64,
    /// Days after which a tenant key is rotated: new writes seal under a new
    /// generation, and compaction re-seals older values in passing. `0`
    /// never rotates.
    pub rotate_every_days: u64,
    /// Days after which the keystore's root is rotated by the server: a new
    /// root generation, every key row the keystore wraps rewrapped under it,
    /// and the old root forgotten (remediation plan M25). `0`, the default,
    /// never rotates it on a schedule; `engram-server keystore rotate-root`
    /// rotates it when asked. Meaningless with `custodian = "bao"`, where
    /// OpenBao holds the root.
    pub root_rotation_days: u64,
    /// Days after which the server rotates a column key: one whose newest
    /// generation is older than this gets a new generation, as
    /// `ROTATE COLUMN KEY` gives it, on the audit record. New values seal
    /// under it and older ones keep opening; nothing is rewritten and no
    /// generation destroyed, which `ROTATE COLUMN KEY … RESEAL` does on a
    /// second principal's word. `0`, the default, never rotates one on a
    /// schedule: every rotation adds a generation each lookup asks, up to
    /// the most a key keeps.
    pub column_rotation_days: u64,
    /// Days after which the key bookmarks are sealed under is rotated:
    /// `rotate_every_days` unless `[keys] bookmark_rotation_days` sets its
    /// own. `0` never rotates it on a schedule.
    pub bookmark_rotation_days: u64,
    /// Which custodian wraps the tenant keys.
    pub custodian: KeyCustodian,
    /// Keys held unwrapped at once (`max_resident_keys`, default
    /// [`DEFAULT_MAX_RESIDENT_KEYS`]): past it, a key of the realm holding
    /// the most is let go, each realm keeping a share. Larger serves more
    /// tenants' keys — namespaces, generations, column keys — without
    /// asking a remote custodian again at a statement's start; smaller
    /// bounds what a memory dump of the process could yield.
    pub max_resident_keys: usize,
    /// Customer-held keys a realm can be bound to.
    pub tenants: Vec<TenantKeySetting>,
    /// The OpenBao connection, when the custodian or a tenant key needs one.
    pub bao: Option<BaoConnection>,
}

/// An audit export target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportTarget {
    /// JSON Lines, to a file or to standard output.
    Jsonl {
        /// `None` is standard output.
        path: Option<PathBuf>,
    },
    /// RFC 5424 syslog over TCP, octet-counted, optionally TLS.
    Syslog {
        /// `host:port`.
        address: String,
        /// Over TLS.
        tls: bool,
        /// The authority the collector's certificate is verified against.
        ca: Option<Reference>,
        /// The name the collector's certificate carries; the host by default.
        server_name: Option<String>,
    },
}

/// The audit trail. On by default: a file with no `[audit]` keeps one, in
/// the places [`SecurityConfig::audit_place`] gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSettings {
    /// Keep the trail. `false` is a weakened default, refused off loopback
    /// unless `allow_unaudited`.
    pub enabled: bool,
    /// Serve off loopback with the trail off. A weakened default.
    pub allow_unaudited: bool,
    /// The chain, its key table and its subject table. `None` is `DIR.audit/`
    /// beside the data directory.
    pub dir: Option<PathBuf>,
    /// The beacon file — on another filesystem from the chain. `None` is
    /// `<chain directory's name>.beacons` in the configuration directory.
    pub beacons: Option<PathBuf>,
    /// Records between beacons: the pass of the trail that makes this many
    /// durable since the last beacon publishes one after its fsync, one
    /// however many records the pass holds. Beacons are also published as
    /// the chain is created, every `beacon_interval_secs` while it advances,
    /// and when the server is stopped by SIGTERM or SIGINT; a kill or a crash
    /// publishes none.
    pub beacon_every: u64,
    /// Seconds a trail that has advanced may go without a beacon, from 1 to
    /// [`MAX_BEACON_INTERVAL_SECS`]: how much of the chain's end a kill or a
    /// crash can leave unattested. Past
    /// [`LONGEST_UNWEAKENED_BEACON_INTERVAL_SECS`], a weakened default.
    pub beacon_interval_secs: u64,
    /// The default retention, in days.
    pub retention_days: u64,
    /// Per-class retention, in days.
    pub retention: BTreeMap<String, u64>,
    /// What a full channel does.
    pub full_policy: FullPolicy,
    /// Records the audit thread's channel holds before it is full.
    pub queue: usize,
    /// Whether exports name subjects.
    pub export_subjects: ExportSubjects,
    /// Where records are exported.
    pub export: Vec<ExportTarget>,
    /// Seconds an export target may fail to deliver before the trail records
    /// the outage (remediation plan M34), from 1 to a day.
    pub export_outage_secs: u64,
    /// The MiB of the chain that may wait past their retention for an export
    /// target that was not sent them (ledger L-2766), from 1 to
    /// [`MAX_EXPORT_UNSENT_MB`]: past it the oldest go, named on the chain.
    /// `None` is [`crate::auto_unsent_audit_bytes`].
    pub export_unsent_max_mb: Option<u64>,
    /// Seconds between the trail's rotations, each of which drops the
    /// records past their retention up to the first held by a legal hold,
    /// from 1 to [`MAX_ROTATION_INTERVAL_SECS`].
    pub rotation_interval_secs: u64,
    /// The identities each tenant's realm holds in the audit subject table
    /// (L-962), from 1 to [`MAX_SUBJECTS_PER_TENANT`]: past it, a login or a
    /// grant that would name a new identity there is refused by name. A
    /// tenant's bound, not the process's: an identity costs 370 to 450 bytes
    /// of memory and 112 of the table as measured, so 10,000 tenants at the
    /// default can hold some 40 GB and an 11 GB table, rewritten whole as it
    /// changes.
    pub subjects_per_tenant: usize,
}

impl Default for AuditSettings {
    /// On, in the default places, failing closed.
    fn default() -> Self {
        AuditSettings {
            enabled: true,
            allow_unaudited: false,
            dir: None,
            beacons: None,
            beacon_every: default_beacon_every(),
            beacon_interval_secs: DEFAULT_BEACON_INTERVAL_SECS,
            retention_days: default_retention_days(),
            retention: BTreeMap::new(),
            full_policy: FullPolicy::FailClosed,
            queue: default_audit_queue(),
            export_subjects: ExportSubjects::Resolved,
            export: Vec::new(),
            export_outage_secs: DEFAULT_EXPORT_OUTAGE_SECS,
            export_unsent_max_mb: None,
            rotation_interval_secs: DEFAULT_ROTATION_INTERVAL_SECS,
            subjects_per_tenant: engram_audit::DEFAULT_SUBJECTS_PER_TENANT,
        }
    }
}

/// Where an audit trail lives on disk, resolved: what `[audit]` names, or the
/// defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPlace {
    /// The chain (`audit.wal`), its key table and its subject table.
    pub dir: PathBuf,
    /// The beacon file.
    pub beacons: PathBuf,
    /// The configuration file that placed it — what the operator's
    /// `audit verify` and `audit quarantine` are given as `--config` — or
    /// `None` for a configuration that came from no file.
    pub config: Option<PathBuf>,
}

/// `path` made absolute against the current directory, with its `.` and `..`
/// components taken out, so that its last component is the directory's own
/// name. `.`, `..` and a path ending in either name nothing of their own, and
/// a sibling taken from them lands INSIDE the directory. Nothing on disk is
/// read, so a path resolves the same before its directory exists and after.
fn resolved(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// `DIR.<suffix>` BESIDE the data directory `data` — outside it, so that a
/// copy of the data directory carries none of it. `data` is resolved first,
/// so `--data-dir .` keeps its siblings beside the directory it names. A
/// filesystem root has no directory beside it: [`SecurityConfig::check_bind`]
/// refuses one before anything is kept here.
pub fn beside_data(data: &Path, suffix: &str) -> PathBuf {
    let data = resolved(data);
    match data.file_name() {
        Some(name) => {
            let mut name = name.to_os_string();
            name.push(format!(".{suffix}"));
            data.with_file_name(name)
        }
        None => data.join(format!("engram.{suffix}")),
    }
}

/// The default chain for the data directory `data`: `DIR.audit/` beside it,
/// as the generated keystore is `DIR.keys/`, so that a copy of the data
/// directory carries neither.
pub fn default_audit_dir(data: &Path) -> PathBuf {
    beside_data(data, "audit")
}

/// The default beacon file for the chain in `chain`.
///
/// With a configuration file `source`, in that file's directory — usually on
/// another filesystem from the data — named after the chain and eight hex
/// digits of a digest of where the chain is: one configuration directory can
/// serve data directories of one name in different places (`/srv/a/data`,
/// `/srv/b/data`), and two chains sharing a beacon file would each meet the
/// other's beacons and refuse them. With no configuration file, beside the
/// chain, where its own name is enough.
pub fn default_beacons(chain: &Path, source: Option<&Path>) -> PathBuf {
    let chain = resolved(chain);
    let name = chain
        .file_name()
        .map_or_else(|| "audit".into(), |n| n.to_string_lossy().into_owned());
    match source.and_then(Path::parent) {
        Some(conf) => conf.join(format!("{name}-{}.beacons", place_digest(&chain))),
        None => chain.with_file_name(format!("{name}.beacons")),
    }
}

/// Eight hex digits of a digest of the resolved path `at`: a name, not a
/// secret. On Windows, which opens a path whatever its case, taken without
/// case, so that `D:\srv` and `d:\srv` name one file.
fn place_digest(at: &Path) -> String {
    let bytes = at.as_os_str().as_encoded_bytes();
    let hash = if cfg!(windows) {
        blake3::hash(&bytes.to_ascii_lowercase())
    } else {
        blake3::hash(bytes)
    };
    hash.to_hex()[..8].to_string()
}

/// The OpenBao client one configuration's `bao:` references read through,
/// filled when the server connects. Shared by every reference the
/// configuration parsed, so two servers in one process never read each
/// other's OpenBao.
#[derive(Clone, Default)]
pub struct BaoSlot(pub Arc<OnceLock<Arc<engram_bao::BaoClient>>>);

impl std::fmt::Debug for BaoSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.get().is_some() { "BaoSlot(connected)" } else { "BaoSlot" })
    }
}

impl PartialEq for BaoSlot {
    /// Where a reference reads from is not part of the configuration.
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for BaoSlot {}

/// Bytes the server holds in memory for itself — a certificate and key that
/// OpenBao PKI signed, replaced at each renewal.
#[derive(Clone, Default)]
pub struct Held(pub Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>);

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Held(<in memory>)")
    }
}

impl PartialEq for Held {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Held {}

impl Held {
    /// Replace what is held.
    pub fn set(&self, bytes: Vec<u8>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Some(zeroize::Zeroizing::new(bytes));
    }
}

thread_local! {
    /// The slot the configuration being parsed hands its `bao:` references.
    static PARSING_BAO: std::cell::RefCell<Option<BaoSlot>> = const { std::cell::RefCell::new(None) };
}

/// A place of the server's own ([`SecurityConfig::own_places`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnPlace {
    /// What it is, for an operator.
    pub what: &'static str,
    /// Where.
    pub at: PathBuf,
    /// A directory whose every file is the server's, or one file.
    pub folder: bool,
}

/// Where a value comes from. A secret is ALWAYS one of these; a literal
/// secret refuses the boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reference {
    /// A file's contents.
    File(PathBuf),
    /// An environment variable's value.
    Env(String),
    /// A field of a KV version 2 secret in the OpenBao `[bao]` names:
    /// `bao:secret/data/engram#password`.
    Bao {
        /// The secret's full API path.
        path: String,
        /// The field.
        field: String,
        /// The client it is read through.
        slot: BaoSlot,
    },
    /// Held in memory by the server itself.
    Held(Held),
}

impl Reference {
    fn parse(field: &'static str, s: &str) -> Result<Reference, ConfigError> {
        if let Some(p) = s.strip_prefix("file:") {
            Ok(Reference::File(PathBuf::from(p)))
        } else if let Some(n) = s.strip_prefix("env:") {
            Ok(Reference::Env(n.to_string()))
        } else if let Some(b) = s.strip_prefix("bao:") {
            let (path, field) = b.split_once('#').ok_or(ConfigError::Invalid {
                detail: format!("{field}: a bao: reference names a KV field: bao:PATH#FIELD"),
            })?;
            let slot = PARSING_BAO.with(|p| p.borrow().clone()).unwrap_or_default();
            Ok(Reference::Bao {
                path: path.to_string(),
                field: field.to_string(),
                slot,
            })
        } else {
            Err(ConfigError::LiteralSecret { field })
        }
    }

    /// A non-secret file: a reference, or a bare path.
    fn parse_path(s: &str) -> Reference {
        match s.strip_prefix("file:") {
            Some(p) => Reference::File(PathBuf::from(p)),
            None => Reference::File(PathBuf::from(s)),
        }
    }

    /// Resolve to bytes. Never logged: the caller holds secret material.
    pub fn read(&self) -> Result<Vec<u8>, ConfigError> {
        match self {
            Reference::File(p) => std::fs::read(p).map_err(|e| ConfigError::Unreadable {
                what: p.display().to_string(),
                detail: e.to_string(),
            }),
            Reference::Env(n) => std::env::var(n)
                .map(String::into_bytes)
                .map_err(|_| ConfigError::Unreadable {
                    what: format!("env:{n}"),
                    detail: "the variable is not set".into(),
                }),
            Reference::Bao { path, field, slot } => {
                let client = slot.0.get().ok_or_else(|| ConfigError::Unreadable {
                    what: format!("bao:{path}#{field}"),
                    detail: "no [bao] connection is configured, or it has not connected yet".into(),
                })?;
                client
                    .kv_read(path, field)
                    .map(|z| z.to_vec())
                    .map_err(|e| ConfigError::Unreadable {
                        what: format!("bao:{path}#{field}"),
                        detail: e.to_string(),
                    })
            }
            Reference::Held(h) => h
                .0
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|z| z.to_vec())
                .ok_or_else(|| ConfigError::Unreadable {
                    what: "a certificate from OpenBao PKI".into(),
                    detail: "it has not been issued yet".into(),
                }),
        }
    }

    /// The file this reference names, if it is one — what the certificate
    /// reloader watches.
    pub fn watched_file(&self) -> Option<&Path> {
        match self {
            Reference::File(p) => Some(p),
            _ => None,
        }
    }

    fn render(&self) -> String {
        match self {
            Reference::File(p) => format!("file:{}", p.display()),
            Reference::Env(n) => format!("env:{n}"),
            Reference::Bao { path, field, .. } => format!("bao:{path}#{field}"),
            Reference::Held(_) => "held".into(),
        }
    }
}

/// TLS, resolved to references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSettings {
    /// Certificates from OpenBao PKI, when that is where they come from:
    /// `certificate` and `private_key` are then held in memory and replaced
    /// at each renewal.
    pub pki: Option<PkiSettings>,
    /// The certificate chain, PEM.
    pub certificate: Reference,
    /// The private key, PEM. Always a reference.
    pub private_key: Reference,
    /// Client certificates.
    pub client_auth: ClientAuth,
    /// The CA bundle client certificates are verified against.
    pub client_ca: Option<Reference>,
    /// The ADMINISTRATIVE authorities (remediation plan M2): client
    /// certificates are verified against these as well, and only a
    /// certificate whose chain is named by one of them — the configured
    /// authority nearest its leaf — steps up under a strong
    /// `[[auth.certificate]]` binding. An authority in both bundles is an
    /// administrative one.
    pub admin_client_ca: Option<Reference>,
    /// Certificate revocation lists, PEM.
    pub crls: Vec<Reference>,
    /// The oldest version accepted.
    pub min_version: TlsVersion,
    /// How often the certificate files are checked for replacement.
    pub reload_interval_secs: u64,
}

/// Server certificates from OpenBao PKI, signed from a key generated here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkiSettings {
    /// The PKI mount.
    pub mount: String,
    /// The role.
    pub role: String,
    /// The common name.
    pub common_name: String,
    /// Subject alternative names.
    pub alt_names: Vec<String>,
    /// The lifetime asked for.
    pub ttl: Option<String>,
    /// Where the signed chain is held.
    pub chain: Held,
    /// Where its key is held.
    pub key: Held,
}

/// Rate limits, connection caps and the per-realm parallel share (§5.2):
/// what one principal, and one realm, may take of the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitSettings {
    /// Per principal and realm, and per realm across its principals:
    /// statements, rows and concurrency.
    pub limits: engram_authz::LimitConfig,
    /// The share of the process's parallel workers one realm may hold, in
    /// percent, once the server serves more than one realm. `100` is no share.
    pub realm_parallel_percent: u8,
    /// How long one statement may run before it is cancelled, in seconds
    /// (remediation plan H11, decision D8). A running statement holds its
    /// worker, and every session pinned to that worker waits behind it, so
    /// the bound is the longest any tenant can make the others wait. A
    /// driver's `tx_timeout` may shorten it for a transaction, never lengthen
    /// it. `0` is none — a weakened default.
    pub statement_timeout_secs: u64,
    /// The realms whose statements run under a timeout of their own, in
    /// seconds, in place of `statement_timeout_secs` (`[[limits.realm]]`,
    /// decision D8): shorter for a tenant whose statements must not hold a
    /// worker long, longer for one whose analytical statements need it. A
    /// realm's `0` is none — a weakened default.
    pub realm_statement_timeout_secs: BTreeMap<Realm, u64>,
    /// Connections one principal's sessions may hold at once (remediation
    /// plan M41). `0` is no cap — a weakened default.
    pub connections_per_principal: u32,
    /// The share of `max_connections` one realm's sessions may hold at once,
    /// in percent, once the server serves more than one realm (M41). `100`
    /// is no share — a weakened default.
    pub realm_connection_percent: u8,
    /// The results one principal's sessions may hold built and not yet
    /// pulled, in MiB (remediation plan M40) — and, with authentication off,
    /// what the server's sessions may hold together. A statement's whole
    /// result is built before its RUN is answered, and without a bound a
    /// client that never pulls parks it for as long as its connections live.
    /// `0` is no bound — a weakened default.
    pub unpulled_results_mb: u64,
    /// How long a result keeps streaming after its session's credential
    /// expires, in seconds (security milestone §4.2; the owner's decision of
    /// 2026-10-17, item 65): a stream opened before the expiry drains while
    /// its client reads it, for this long and no longer, and its session's
    /// next statement is refused. At most [`DEFAULT_EXPIRED_STREAM_DRAIN_SECS`],
    /// the default: the operator may lower it, and `0` stops a stream at the
    /// expiry.
    pub expired_stream_drain_secs: u64,
    /// The longest `engram.snapshot.pin` may pin a snapshot for, in seconds:
    /// a pin keeps what is deleted or overwritten since from being purged.
    /// One that asks for longer is refused by name. `0`: none is pinned.
    pub snapshot_pin_max_secs: u64,
    /// How many databases a namespace may have beside its home. For each
    /// namespace, and none for the server: a bound for all would tell one
    /// tenant what the others have made. `0`: none is made. One lowered
    /// under what a namespace has takes none from it.
    pub databases_per_namespace: usize,
    /// How many databases a realm may drop in a day, any day's length back
    /// from now; `CREATE OR REPLACE` over one that exists counts as one. A
    /// key administrator's drops are neither held nor counted. `0`: a realm
    /// drops none itself.
    pub database_drops_per_day: usize,
    /// The minutes between two purges of what dropped databases held, on a
    /// store that is not encrypted at rest: one for the whole server, which
    /// takes every drop since the last. At least 1.
    pub dropped_databases_purge_minutes: u64,
    /// The most list values one evaluation of an expression may build, set
    /// directly: `None` (the default) is the row budget, never under
    /// `engram_graph::LIST_VALUES_FLOOR`; `Some(0)` is no bound.
    pub list_values: Option<usize>,
}

/// The results one principal may leave unpulled by default, in MiB
/// (remediation plan M40), and the sessions of a server that authenticates
/// nobody together: far more than any page of results a driver asks for,
/// and an eighth of the container a small server runs in.
pub const DEFAULT_UNPULLED_RESULTS_MB: u64 = 1024;

/// How long a result keeps streaming after its session's credential expires
/// by default, in seconds: ten minutes, and the longest it may be set to
/// (`[limits] expired_stream_drain_secs`).
pub const DEFAULT_EXPIRED_STREAM_DRAIN_SECS: u64 = engram_bolt::results::EXPIRED_STREAM_DRAIN_MS / 1000;

/// Connections one principal may hold by default (remediation plan M41):
/// more than any connection pool a driver opens by default, and an eighth
/// of the server's default `max_connections`.
pub const DEFAULT_CONNECTIONS_PER_PRINCIPAL: u32 = 64;

impl LimitSettings {
    /// The connections one realm's sessions may hold of `max_connections`
    /// while the server serves two or more realms (remediation plan M41):
    /// `realm_connection_percent` of them, at least one, and no cap (`0`) at
    /// 100%. With one realm served there is no cap at all — a server with one
    /// tenant gives it every connection — which the caps decide as they admit
    /// ([`engram_authz::ConnectionCaps::with_realms`]), as the realm-wide
    /// limits do theirs ([`engram_authz::Limiter::with_realms`]).
    pub fn realm_connection_share(&self, max_connections: usize) -> usize {
        if self.realm_connection_percent >= 100 {
            return 0;
        }
        (max_connections * usize::from(self.realm_connection_percent) / 100).max(1)
    }

    /// How long one of `realm`'s statements may run, in seconds: the bound
    /// `[[limits.realm]]` gives it, or else the server's
    /// `statement_timeout_secs`. `0` is none.
    #[must_use]
    pub fn statement_timeout_secs_in(&self, realm: Realm) -> u64 {
        self.realm_statement_timeout_secs.get(&realm).copied().unwrap_or(self.statement_timeout_secs)
    }
}

/// The statement timeout a configuration that names none runs under: thirty
/// minutes (decision D8). Long enough for an analytical statement a tenant
/// means to run; short enough that one it did not mean returns its worker.
pub const DEFAULT_STATEMENT_TIMEOUT_SECS: u64 = 30 * 60;

impl Default for LimitSettings {
    fn default() -> Self {
        LimitSettings {
            limits: engram_authz::LimitConfig::default(),
            realm_parallel_percent: 50,
            statement_timeout_secs: DEFAULT_STATEMENT_TIMEOUT_SECS,
            realm_statement_timeout_secs: BTreeMap::new(),
            connections_per_principal: DEFAULT_CONNECTIONS_PER_PRINCIPAL,
            realm_connection_percent: 50,
            unpulled_results_mb: DEFAULT_UNPULLED_RESULTS_MB,
            expired_stream_drain_secs: DEFAULT_EXPIRED_STREAM_DRAIN_SECS,
            snapshot_pin_max_secs: engram_graph::DEFAULT_SNAPSHOT_PIN_MAX_SECS,
            databases_per_namespace: crate::databases::MOST,
            database_drops_per_day: crate::databases::MOST_DROPS_A_DAY,
            dropped_databases_purge_minutes: crate::databases::PURGE_MINUTES,
            list_values: None,
        }
    }
}

/// The security configuration the server runs under. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityConfig {
    /// Where it was read from; `None` for the built-in defaults, and for a
    /// configuration given as text ([`SecurityConfig::inline`]). Its
    /// directory holds the default audit beacons.
    pub source: Option<PathBuf>,
    /// Whether it was given as text, from no file: [`SecurityConfig::parse`]'s
    /// own, which a library's caller hands the open inline. Named so in its
    /// audit record ([`SecurityConfig::source_name`]), which otherwise could
    /// not tell it from the built-in defaults.
    pub inline: bool,
    /// How much it may weaken: `production` refuses what a production server
    /// must not run with.
    pub profile: Profile,
    /// TLS, if configured.
    pub tls: Option<TlsSettings>,
    /// Serve plaintext off loopback. A weakened default.
    pub allow_plaintext: bool,
    /// Coordinates served besides the default one.
    pub namespaces: Vec<(Realm, Namespace, RoleName)>,
    /// Honour the per-statement trace marker. A weakened default.
    pub trace_marker: bool,
    /// The operator's diagnostics. Each one on is a weakened default.
    pub diagnostics: DiagnosticSettings,
    /// The built-in keystore, if configured.
    pub keys: Option<KeySettings>,
    /// The audit trail: on unless the file turns it off, which is a weakened
    /// default.
    pub audit: AuditSettings,
    /// Where the data lives — set by the binary, not the file — so unlock
    /// material beside it is refused, and the default audit trail is kept
    /// beside it.
    pub data_dir: Option<PathBuf>,
    /// Authentication, and the policy it compiles against.
    pub auth: AuthSettings,
    /// Encryption at rest: `None` is the default — on for a fresh data
    /// directory, off for one that already holds plaintext until it opts in.
    /// `Some(false)` is a weakened default, and is refused for a directory
    /// that has ever been encrypted.
    pub at_rest: Option<bool>,
    /// The OpenBao the server talks to, if any.
    pub bao: Option<BaoConnection>,
    /// OpenID Connect issuers whose tokens authenticate.
    pub oidc: Vec<OidcIssuerSetting>,
    /// The client every `bao:` reference in this configuration reads through.
    pub bao_slot: BaoSlot,
    /// Rate limits, and the per-realm parallel share.
    pub limits: LimitSettings,
    /// Where `engram.export.file` writes, if anywhere (`[export] dir`): never
    /// the data directory or inside it, which the boot refuses.
    pub export_dir: Option<PathBuf>,
    /// The folder `LOAD CSV` reads from, if any (`[load_csv] dir`): never one
    /// of the server's own, which the boot refuses.
    pub load_csv_dir: Option<PathBuf>,
    /// Serve it off loopback with authentication off, where any client reads
    /// its files. A weakened default.
    pub load_csv_without_authentication: bool,
}

impl Default for SecurityConfig {
    /// Secure: no plaintext off loopback, no coordinate but the default, no
    /// client-triggered tracing, an audit trail.
    fn default() -> Self {
        SecurityConfig {
            source: None,
            inline: false,
            profile: Profile::Default,
            tls: None,
            allow_plaintext: false,
            namespaces: Vec::new(),
            trace_marker: false,
            diagnostics: DiagnosticSettings::default(),
            keys: None,
            audit: AuditSettings::default(),
            data_dir: None,
            auth: AuthSettings::default(),
            at_rest: None,
            bao: None,
            oidc: Vec::new(),
            bao_slot: BaoSlot::default(),
            limits: LimitSettings::default(),
            export_dir: None,
            load_csv_dir: None,
            load_csv_without_authentication: false,
        }
    }
}

/// Why the configuration refused the boot. Every variant is fatal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The file could not be read or parsed — unknown keys included.
    Parse {
        /// The file.
        path: String,
        /// The parser's account, which names the offending key.
        detail: String,
    },
    /// A secret written as a literal.
    LiteralSecret {
        /// The field.
        field: &'static str,
    },
    /// A referenced value could not be read.
    Unreadable {
        /// What.
        what: String,
        /// Why.
        detail: String,
    },
    /// A setting this build cannot honour.
    Unsupported {
        /// What.
        what: String,
        /// Why.
        why: &'static str,
    },
    /// Settings that contradict each other.
    Invalid {
        /// What is wrong.
        detail: String,
    },
    /// Plaintext on a non-loopback address, not allowed.
    PlaintextOffLoopback {
        /// The address.
        addr: SocketAddr,
    },
    /// The audit trail turned off on a non-loopback address, not allowed.
    UnauditedOffLoopback {
        /// The address.
        addr: SocketAddr,
    },
    /// No place for the audit trail — no data directory to keep it beside,
    /// and no `[audit] dir` — on a non-loopback address, not allowed.
    NoAuditPlaceOffLoopback {
        /// The address.
        addr: SocketAddr,
    },
    /// A filesystem root as the data directory: its keystore and its audit
    /// trail are kept beside it, and a root has no directory beside it.
    RootDataDir {
        /// The directory.
        dir: PathBuf,
    },
    /// A weakening the production profile refuses (remediation plan M22).
    Profile {
        /// The setting, by its name in the file.
        setting: &'static str,
        /// Why a production server does not run with it, and what to do.
        why: &'static str,
    },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Parse { path, detail } => {
                write!(f, "the configuration file {path} is refused: {detail}")
            }
            ConfigError::LiteralSecret { field } => write!(
                f,
                "`{field}` is a literal: a secret must be a reference — file:/path, env:NAME or \
                 bao:path — so that the configuration file itself holds no secret"
            ),
            ConfigError::Unreadable { what, detail } => write!(f, "cannot read {what}: {detail}"),
            ConfigError::Unsupported { what, why } => write!(f, "{what} is refused: {why}"),
            ConfigError::Invalid { detail } => write!(f, "the configuration is refused: {detail}"),
            ConfigError::PlaintextOffLoopback { addr } => write!(
                f,
                "refusing to serve plaintext on {addr}, which is not a loopback address: \
                 configure [tls] in the configuration file, bind to 127.0.0.1, or set \
                 `allow_plaintext = true` under [transport] — a weakened default this server \
                 will report on every boot"
            ),
            ConfigError::UnauditedOffLoopback { addr } => write!(
                f,
                "refusing to serve {addr}, which is not a loopback address, with the audit trail \
                 off: remove `enabled = false` from [audit], bind to 127.0.0.1, or set \
                 `allow_unaudited = true` under [audit] — a weakened default this server will \
                 report on every boot"
            ),
            ConfigError::NoAuditPlaceOffLoopback { addr } => write!(
                f,
                "refusing to serve {addr}, which is not a loopback address, with no audit trail: \
                 this server has no data directory to keep one beside, and [audit] names no \
                 `dir`. Serve a data directory (--data-dir, or a database opened on one), set `dir` under [audit] and \
                 configure [keys], bind to 127.0.0.1, or set `allow_unaudited = true` under \
                 [audit] — a weakened default this server will report on every boot"
            ),
            ConfigError::Profile { setting, why } => {
                write!(f, "profile = \"production\" refuses {setting}: {why}")
            }
            ConfigError::RootDataDir { dir } => write!(
                f,
                "refusing to serve the data directory {}: it is a filesystem root, and the \
                 keystore and audit trail a data directory keeps beside it — outside it, so that \
                 a copy of it carries neither — have no directory beside a root to go in. Serve \
                 a directory below it",
                dir.display()
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

/// What a TOML error says of the file `text`, without a value from it: where
/// (line, column, the key the line sets and the table it is under), and the
/// parser's account with every value it quotes taken out.
///
/// The parser's own `Display` quotes the offending line whole, and serde's
/// messages quote the value they could not take (`invalid type: string
/// "…"`, `unknown variant `…``), so a misspelt key holding a secret, a value
/// of the wrong type or an unquoted one reached stderr — a log others read —
/// as written (the library session's v0.3 review, #20). Keys, table names
/// and the words the schema expects are kept: they say what to fix, and none
/// is a value the file holds.
fn toml_refusal(text: &str, e: &toml::de::Error) -> String {
    let mut out = String::new();
    if let Some(span) = e.span() {
        let at = span.start.min(text.len());
        let before = &text[..at];
        let line_no = before.matches('\n').count() + 1;
        let line_start = before.rfind('\n').map_or(0, |i| i + 1);
        let column = text[line_start..at].chars().count() + 1;
        out.push_str(&format!("line {line_no}, column {column}"));
        let line = text[line_start..].lines().next().unwrap_or("");
        // The key the line sets: what precedes its `=`, when it is a key.
        if let Some((key, _)) = line.split_once('=') {
            let key = key.trim();
            if !key.is_empty() && !key.starts_with('#') && !key.contains(['"', '\'']) && !key.starts_with('[') {
                out.push_str(&format!(", `{key}`"));
            }
        }
        // The table the line is in: the nearest header above it.
        if let Some(table) = text[..line_start]
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| l.starts_with('['))
            .and_then(|l| l.split(']').next())
        {
            out.push_str(&format!(" under {}]", table.trim_end_matches(']')));
        }
        out.push_str(": ");
    }
    out.push_str(&without_values(e.message()));
    out
}

/// A TOML or serde message with the values it quotes taken out: every
/// double-quoted string, and every backticked token that is not a key or a
/// word the schema expects — kept are those after `field `, `key `,
/// `expected `, `one of ` and the `, ` of a list of them; taken out is what
/// follows `variant `, `integer `, `boolean `, `point `, `character ` or
/// anything else.
fn without_values(message: &str) -> String {
    let flat = message.split('\n').map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("; ");
    let mut out = String::with_capacity(flat.len());
    let mut chars = flat.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                // A quoted value, escapes and all: taken out, and the space
                // before it with it.
                while let Some(d) = chars.next() {
                    match d {
                        '\\' => {
                            chars.next();
                        }
                        '"' => break,
                        _ => {}
                    }
                }
                while out.ends_with(' ') {
                    out.pop();
                }
            }
            '`' => {
                let mut token = String::new();
                for d in chars.by_ref() {
                    if d == '`' {
                        break;
                    }
                    token.push(d);
                }
                let kept = ["field ", "key ", "expected ", "one of ", "`, "].iter().any(|p| out.ends_with(p));
                if kept {
                    out.push('`');
                    out.push_str(&token);
                    out.push('`');
                } else {
                    while out.ends_with(' ') {
                        out.pop();
                    }
                }
            }
            _ => out.push(c),
        }
    }
    out
}

impl SecurityConfig {
    /// Read and validate the file at `path`.
    pub fn load(path: &Path) -> Result<SecurityConfig, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Parse {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
        let mut cfg = Self::parse(&text).map_err(|e| match e {
            ConfigError::Parse { detail, .. } => ConfigError::Parse {
                path: path.display().to_string(),
                detail,
            },
            other => other,
        })?;
        cfg.source = Some(path.to_path_buf());
        cfg.inline = false;
        Ok(cfg)
    }

    /// Where this configuration came from, as the boot and the audit
    /// trail's record of it name it: the file it was read from, inline
    /// configuration text, or the built-in secure defaults.
    pub fn source_name(&self) -> String {
        match (&self.source, self.inline) {
            (Some(path), _) => path.display().to_string(),
            (None, true) => "inline configuration text".to_string(),
            (None, false) => "built-in secure defaults".to_string(),
        }
    }

    /// Validate configuration text — inline text ([`SecurityConfig::inline`])
    /// unless [`SecurityConfig::load`] read it from a file. A refusal quotes
    /// no value from it: one the parser makes names the line, column, key and
    /// table; one the validator makes afterwards names the setting, the entry
    /// by its place among its table's (`auth.grant #2`), and the words the
    /// setting takes. A refusal goes to stderr, a log others read, and a
    /// secret pasted into the wrong field would otherwise go with it.
    pub fn parse(text: &str) -> Result<SecurityConfig, ConfigError> {
        /// Clears the parse's slot however the parse ends.
        struct Parsing;
        impl Drop for Parsing {
            fn drop(&mut self) {
                PARSING_BAO.with(|p| *p.borrow_mut() = None);
            }
        }
        let bao_slot = BaoSlot::default();
        PARSING_BAO.with(|p| *p.borrow_mut() = Some(bao_slot.clone()));
        let _parsing = Parsing;
        let root: FileRoot = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: "(text)".into(),
            detail: toml_refusal(text, &e),
        })?;
        let bad = |detail: String| ConfigError::Invalid { detail };
        let bao = match root.bao {
            None => None,
            Some(b) => {
                let local_ref = |field: &'static str, v: &Option<String>| -> Result<Reference, ConfigError> {
                    let v = v
                        .as_deref()
                        .ok_or_else(|| bad(format!("bao.auth.{field} is required for this method")))?;
                    let r = Reference::parse(field, v)?;
                    if matches!(r, Reference::Bao { .. }) {
                        return Err(bad(format!(
                            "bao.auth.{field}: OpenBao's own credential cannot be read from OpenBao"
                        )));
                    }
                    Ok(r)
                };
                let a = &b.auth;
                let auth = match a.method.as_str() {
                    "token" => BaoAuthSetting::Token(local_ref("token", &a.token)?),
                    "approle" => BaoAuthSetting::AppRole {
                        mount: a.mount.clone().unwrap_or_else(|| "approle".into()),
                        role_id: a
                            .role_id
                            .clone()
                            .ok_or_else(|| bad("bao.auth.role_id is required for approle".into()))?,
                        secret_id: local_ref("secret_id", &a.secret_id)?,
                    },
                    "kubernetes" => BaoAuthSetting::Kubernetes {
                        mount: a.mount.clone().unwrap_or_else(|| "kubernetes".into()),
                        role: a
                            .role
                            .clone()
                            .ok_or_else(|| bad("bao.auth.role is required for kubernetes".into()))?,
                        jwt_file: PathBuf::from(a.jwt_file.clone().unwrap_or_else(|| {
                            "/var/run/secrets/kubernetes.io/serviceaccount/token".into()
                        })),
                    },
                    _ => return Err(bad("bao.auth.method: it is none of token, approle, kubernetes".into())),
                };
                let at = engram_observe::address_of(b.address.trim_end_matches('/'))
                    .map_err(|why| bad(format!("bao.address: it is {why}")))?;
                if at.is_https() && b.ca.is_none() {
                    return Err(bad(
                        "bao.ca: an https OpenBao is verified against the authority this names; \
                         none is assumed"
                            .into(),
                    ));
                }
                Some(BaoConnection {
                    address: b.address,
                    namespace: b.namespace,
                    ca: b.ca.map(PathBuf::from),
                    timeout_secs: b.timeout_secs.max(1),
                    verify_every_secs: b.verify_every_secs.max(1),
                    auth,
                })
            }
        };
        let tls = match root.tls {
            None => None,
            Some(t) => {
                let (pki, certificate, private_key) = match (t.bao_pki, t.certificate, t.private_key) {
                    (Some(p), None, None) => {
                        if bao.is_none() {
                            return Err(bad("tls.bao_pki needs a [bao] connection".into()));
                        }
                        let (chain, key) = (Held::default(), Held::default());
                        (
                            Some(PkiSettings {
                                mount: p.mount,
                                role: p.role,
                                common_name: p.common_name,
                                alt_names: p.alt_names,
                                ttl: p.ttl,
                                chain: chain.clone(),
                                key: key.clone(),
                            }),
                            Reference::Held(chain),
                            Reference::Held(key),
                        )
                    }
                    (None, Some(c), Some(k)) => (
                        None,
                        Reference::parse_path(&c),
                        Reference::parse("tls.private_key", &k)?,
                    ),
                    _ => {
                        return Err(bad(
                            "[tls] takes either certificate and private_key, or [tls.bao_pki] — \
                             exactly one of the two"
                                .into(),
                        ));
                    }
                };
                let tls = TlsSettings {
                    pki,
                    certificate,
                    private_key,
                    client_auth: t.client_auth,
                    client_ca: t.client_ca.as_deref().map(Reference::parse_path),
                    admin_client_ca: t.admin_client_ca.as_deref().map(Reference::parse_path),
                    crls: t.crls.iter().map(|c| Reference::parse_path(c)).collect(),
                    min_version: t.min_version,
                    reload_interval_secs: t.reload_interval_secs.max(1),
                };
                let no_authority = tls.client_ca.is_none() && tls.admin_client_ca.is_none();
                if tls.client_auth != ClientAuth::None && no_authority {
                    return Err(ConfigError::Invalid {
                        detail: "tls.client_auth asks for client certificates but neither \
                                 tls.client_ca nor tls.admin_client_ca says which authority \
                                 issues them"
                            .into(),
                    });
                }
                if !tls.crls.is_empty() && no_authority {
                    return Err(ConfigError::Invalid {
                        detail: "tls.crls revoke client certificates, but neither tls.client_ca \
                                 nor tls.admin_client_ca verifies any"
                            .into(),
                    });
                }
                if tls.admin_client_ca.is_some() && tls.client_auth == ClientAuth::None {
                    return Err(ConfigError::Invalid {
                        detail: "tls.admin_client_ca names an administrative authority, but \
                                 tls.client_auth = \"none\" asks no client for a certificate: \
                                 set client_auth to \"optional\" or \"required\""
                            .into(),
                    });
                }
                Some(tls)
            }
        };
        let mut oidc = Vec::new();
        for (n, i) in root.oidc.issuer.into_iter().enumerate() {
            let at = entry("oidc.issuer", n);
            for (field, u) in std::iter::once(("issuer", &i.issuer))
                .chain(i.jwks_uri.iter().map(|u| ("jwks_uri", u)))
                .chain(i.introspection.iter().map(|x| ("introspection.endpoint", &x.endpoint)))
            {
                if let Err(why) = engram_observe::address_of(u) {
                    return Err(bad(format!("{at}: {field} is {why}")));
                }
            }
            if i.audiences.is_empty() {
                return Err(bad(format!(
                    "{at} names no audience — every token it signs, for anyone, would do"
                )));
            }
            const SIGNED: [&str; 9] = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA"];
            if i.algorithms.iter().any(|a| !SIGNED.contains(&a.as_str())) {
                return Err(bad(format!(
                    "{at}: algorithms names one an identity provider does not sign with — it takes {}; \
                     shared-secret algorithms are never accepted",
                    SIGNED.join(", ")
                )));
            }
            let introspection = match i.introspection {
                None => None,
                Some(x) => Some(IntrospectionSetting {
                    endpoint: x.endpoint,
                    client_id: x.client_id,
                    client_secret: Reference::parse("oidc.issuer.introspection.client_secret", &x.client_secret)?,
                    cache_secs: x.cache_secs.max(1),
                }),
            };
            oidc.push(OidcIssuerSetting {
                issuer: i.issuer,
                audiences: i.audiences,
                jwks_uri: i.jwks_uri,
                ca: i.ca.map(PathBuf::from),
                system_roots: i.system_roots,
                algorithms: i.algorithms,
                org_claim: i.org_claim,
                roles_claim: i.roles_claim,
                metadata_claim: i.metadata_claim,
                strong_amr: i.strong_amr,
                strong_acr: i.strong_acr,
                leeway_secs: i.leeway_secs,
                admin_orgs: i.admin_orgs,
                introspection,
            });
        }
        let mut namespaces = Vec::new();
        for (i, n) in root.namespaces.iter().enumerate() {
            if n.role == RoleName::System && n.realm != engram_store::SYSTEM_REALM.0 {
                return Err(ConfigError::Invalid {
                    detail: format!(
                        "{} is a system corpus, which lives in the system realm ({}), and its realm is \
                         another",
                        entry("namespace", i),
                        engram_store::SYSTEM_REALM.0,
                    ),
                });
            }
            namespaces.push((Realm(n.realm), Namespace(n.namespace), n.role));
        }
        let keys = match root.keys {
            None => None,
            Some(k) => {
                let mut sources = Vec::new();
                if let Some(f) = k.unlock_file {
                    sources.push(UnlockSetting::File(PathBuf::from(f)));
                }
                if let Some(e) = k.unlock_env {
                    sources.push(UnlockSetting::Env(e));
                }
                if let Some(p) = k.unlock_passphrase {
                    sources.push(UnlockSetting::Passphrase(Reference::parse(
                        "keys.unlock_passphrase",
                        &p,
                    )?));
                }
                if let Some(sh) = k.unlock_shares {
                    let refs = sh
                        .iter()
                        .map(|x| Reference::parse("keys.unlock_shares", x))
                        .collect::<Result<Vec<_>, _>>()?;
                    sources.push(UnlockSetting::Shares(refs));
                }
                let custodian = match k.custodian {
                    CustodianName::Keystore => {
                        if sources.len() != 1 {
                            return Err(ConfigError::Invalid {
                                detail: format!(
                                    "[keys] needs exactly one of unlock_file, unlock_env, \
                                     unlock_passphrase and unlock_shares; it has {}",
                                    sources.len()
                                ),
                            });
                        }
                        KeyCustodian::Keystore
                    }
                    CustodianName::Bao => {
                        if !sources.is_empty() {
                            return Err(bad(
                                "[keys] custodian = \"bao\" holds the root key in OpenBao, so \
                                 there is nothing to unlock: remove the unlock_* keys"
                                    .into(),
                            ));
                        }
                        if bao.is_none() {
                            return Err(bad("[keys] custodian = \"bao\" needs a [bao] connection".into()));
                        }
                        sources.push(UnlockSetting::Remote);
                        // A mount's path: the record is written at
                        // `<anchor_mount>/data/<transit_prefix>key-table`,
                        // the name put in the request's URL as it is, so a
                        // character a URL reads otherwise — a query, a
                        // fragment, an escape, a space — names no mount.
                        let m = k.anchor_mount.as_str();
                        let segment = |s: &str| {
                            !s.is_empty() && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                        };
                        if !m.split('/').all(segment) {
                            return Err(bad(format!(
                                "[keys] anchor_mount = {m:?} is not a mount: name the KV version 2 mount the key \
                                 table's generation is recorded in, as OpenBao mounts it (`secret` by default) — \
                                 letters, digits, `-`, `_` and `.`, its segments joined by `/`, with no slash at \
                                 either end"
                            )));
                        }
                        KeyCustodian::Bao {
                            mount: k.transit_mount.clone(),
                            prefix: k.transit_prefix.clone(),
                            anchor_mount: k.anchor_mount.clone(),
                        }
                    }
                };
                if k.root_rotation_days > 0 && matches!(custodian, KeyCustodian::Bao { .. }) {
                    return Err(bad(
                        "[keys] root_rotation_days rotates the keystore's root, and with custodian = \
                         \"bao\" OpenBao holds the root: rotate its Transit keys there, and remove \
                         root_rotation_days"
                            .into(),
                    ));
                }
                if !k.tenant.is_empty() && bao.is_none() {
                    return Err(bad("keys.tenant: a customer-held key lives in OpenBao, and needs [bao]".into()));
                }
                let mut names = std::collections::BTreeMap::new();
                for (i, t) in k.tenant.iter().enumerate() {
                    if let Some(first) = names.insert(t.name.clone(), i) {
                        return Err(bad(format!(
                            "{}: its name is {}'s — a customer-held key is declared once",
                            entry("keys.tenant", i),
                            entry("keys.tenant", first)
                        )));
                    }
                }
                if k.max_resident_keys < MIN_RESIDENT_KEYS {
                    return Err(bad(format!(
                        "keys.max_resident_keys is at least {MIN_RESIDENT_KEYS}: the server's own keys (the system \
                         realm's, the audit trail's, the bookmarks') are held beside every tenant's"
                    )));
                }
                Some(KeySettings {
                    keystore: PathBuf::from(k.keystore),
                    unlock: sources.pop().expect("one"),
                    allow_colocated_unlock: k.allow_colocated_unlock,
                    verify_backup_within_days: k.verify_backup_within_days,
                    rotate_every_days: k.rotate_every_days,
                    root_rotation_days: k.root_rotation_days,
                    column_rotation_days: k.column_rotation_days,
                    bookmark_rotation_days: k.bookmark_rotation_days.unwrap_or(k.rotate_every_days),
                    custodian,
                    max_resident_keys: k.max_resident_keys,
                    tenants: k
                        .tenant
                        .into_iter()
                        .map(|t| TenantKeySetting {
                            name: t.name,
                            key: t.key,
                            realm: Realm(t.realm),
                            mount: t.mount,
                            namespace: t.namespace,
                        })
                        .collect(),
                    bao: bao.clone(),
                })
            }
        };
        // An absent [audit] is the defaults, not "off". Its records are sealed
        // under a key the keystore holds: `[keys]`, or the keystore generated
        // beside the data directory. A trail with neither is refused at boot,
        // when it is known whether there is a data directory.
        let audit = match root.audit {
            None => AuditSettings::default(),
            Some(a) => {
                for class in a.retention.keys() {
                    if engram_audit::EventClass::parse(class).is_none() {
                        return Err(ConfigError::Invalid {
                            detail: format!(
                                "audit.retention names {class:?}, which is not an event class \
                                 (session, auth, ddl, denial, key, config, privileged, data_access)"
                            ),
                        });
                    }
                }
                let export = a
                    .export
                    .into_iter()
                    .map(|e| match e {
                        FileExport::Jsonl { path } => ExportTarget::Jsonl {
                            path: (path != "stdout").then(|| PathBuf::from(path)),
                        },
                        FileExport::Syslog {
                            address,
                            tls,
                            ca,
                            server_name,
                        } => ExportTarget::Syslog {
                            address,
                            tls,
                            ca: ca.as_deref().map(Reference::parse_path),
                            server_name,
                        },
                    })
                    .collect();
                AuditSettings {
                    enabled: a.enabled,
                    allow_unaudited: a.allow_unaudited,
                    dir: a.dir.map(PathBuf::from),
                    beacons: a.beacons.map(PathBuf::from),
                    beacon_every: a.beacon_every.max(1),
                    beacon_interval_secs: if (1..=MAX_BEACON_INTERVAL_SECS).contains(&a.beacon_interval_secs) {
                        a.beacon_interval_secs
                    } else {
                        return Err(ConfigError::Invalid {
                            detail: format!(
                                "audit.beacon_interval_secs = {}: between 1 and {MAX_BEACON_INTERVAL_SECS} seconds",
                                a.beacon_interval_secs
                            ),
                        });
                    },
                    retention_days: a.retention_days,
                    retention: a.retention,
                    full_policy: a.full_policy,
                    queue: if (1..=1 << 20).contains(&a.queue) {
                        a.queue
                    } else {
                        return Err(ConfigError::Invalid {
                            detail: "audit.queue: between 1 and 1048576 records".into(),
                        });
                    },
                    export_subjects: a.export_subjects,
                    export,
                    export_outage_secs: if (1..=MAX_EXPORT_OUTAGE_SECS).contains(&a.export_outage_secs) {
                        a.export_outage_secs
                    } else {
                        return Err(ConfigError::Invalid {
                            detail: format!(
                                "audit.export_outage_secs = {}: between 1 and {MAX_EXPORT_OUTAGE_SECS} seconds",
                                a.export_outage_secs
                            ),
                        });
                    },
                    export_unsent_max_mb: match a.export_unsent_max_mb {
                        Some(mb) if !(1..=MAX_EXPORT_UNSENT_MB).contains(&mb) => {
                            return Err(ConfigError::Invalid {
                                detail: format!(
                                    "audit.export_unsent_max_mb = {mb}: between 1 and {MAX_EXPORT_UNSENT_MB} MiB"
                                ),
                            });
                        }
                        mb => mb,
                    },
                    rotation_interval_secs: if (1..=MAX_ROTATION_INTERVAL_SECS).contains(&a.rotation_interval_secs) {
                        a.rotation_interval_secs
                    } else {
                        return Err(ConfigError::Invalid {
                            detail: format!(
                                "audit.rotation_interval_secs = {}: between 1 and {MAX_ROTATION_INTERVAL_SECS} seconds",
                                a.rotation_interval_secs
                            ),
                        });
                    },
                    subjects_per_tenant: if (1..=MAX_SUBJECTS_PER_TENANT).contains(&a.subjects_per_tenant) {
                        a.subjects_per_tenant
                    } else {
                        return Err(ConfigError::Invalid {
                            detail: format!(
                                "audit.subjects_per_tenant = {}: between 1 and {MAX_SUBJECTS_PER_TENANT} identities",
                                a.subjects_per_tenant
                            ),
                        });
                    },
                }
            }
        };
        let a = root.auth;
        let bad = |detail: String| ConfigError::Invalid { detail };
        let mut local = Vec::new();
        for (i, l) in a.local.into_iter().enumerate() {
            if l.subject == engram_authz::BOOTSTRAP_PRINCIPAL {
                return Err(bad(format!(
                    "{}: its subject is the bootstrap token's principal, {:?}, and cannot be a local account",
                    entry("auth.local", i),
                    engram_authz::BOOTSTRAP_PRINCIPAL
                )));
            }
            local.push(LocalAccountSetting {
                subject: l.subject,
                verifier: Reference::parse("auth.local.verifier", &l.verifier)?,
                realms: l.realms,
                roles: l.roles,
            });
        }
        let mut certificates = Vec::new();
        for (i, c) in a.certificate.into_iter().enumerate() {
            let at = entry("auth.certificate", i);
            let hex32 = |h: &str| -> Option<[u8; 32]> {
                if h.len() != 64 {
                    return None;
                }
                let mut out = [0u8; 32];
                for (i, b) in out.iter_mut().enumerate() {
                    *b = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
                }
                Some(out)
            };
            let matches = match (c.spiffe, c.subject_dn, c.spki_sha256) {
                (Some(sp), None, None) => CertMatchSetting::Spiffe(sp),
                (None, Some(dn), None) => CertMatchSetting::SubjectDn(dn),
                (None, None, Some(k)) => CertMatchSetting::Spki(
                    hex32(&k).ok_or_else(|| bad(format!("{at}: spki_sha256 is not 64 hex digits")))?,
                ),
                _ => {
                    return Err(bad(format!("{at} needs exactly one of spiffe, subject_dn, spki_sha256")));
                }
            };
            certificates.push(CertBindingSetting {
                matches,
                subject: c.subject,
                realms: c.realms,
                roles: c.roles,
                strong: c.strong,
            });
        }
        // A strong binding accepts only a certificate an administrative
        // authority issued (remediation plan M2; the owner's decision of
        // 2026-10-17, item 61). With none configured it accepts nothing, and
        // the administrator it names would learn that at their first LOGON:
        // a contradiction, refused.
        let administrative_authority = tls.as_ref().is_some_and(|t| t.admin_client_ca.is_some());
        if let Some(c) = certificates.iter().find(|c| c.strong && !administrative_authority) {
            return Err(bad(format!(
                "auth.certificate {:?} is strong, but a strong binding accepts only a certificate from \
                 tls.admin_client_ca, and [tls] names no admin_client_ca: name the administrative authority, \
                 or remove strong",
                c.subject
            )));
        }
        if a.bootstrap_token_file.as_deref().is_some_and(|f| f.trim().is_empty()) {
            return Err(bad(
                "auth.bootstrap_token_file is empty: name the file a bootstrap token is written to, or leave \
                 it out to write it beside this file"
                    .into(),
            ));
        }
        let mut grants = Vec::new();
        for (i, g) in a.grant.into_iter().enumerate() {
            let at = entry("auth.grant", i);
            let effect = match g.effect.as_str() {
                "allow" => engram_authz::Effect::Allow,
                "deny" => engram_authz::Effect::Deny,
                _ => return Err(bad(format!("{at}: effect is neither allow nor deny"))),
            };
            let action = parse_action(&g.action).map_err(|e| bad(format!("{at}: {e}")))?;
            let resource = parse_resource(&g.resource).map_err(|e| bad(format!("{at}: {e}")))?;
            let mut grant = engram_authz::Grant::new(&g.role, effect, action, resource)
                .map_err(|e| bad(format!("{at}: {e}")))?
                .granted_by("configuration");
            // A grant nothing enforces refuses the boot, as the statement
            // that would make it is refused: a file that says a role is
            // denied something must not serve a role that is not (H3). So is
            // one on a procedure the server does not have — said without
            // the procedure's name, which `no_such_procedure` quotes.
            let why = grant.unenforced().map(|u| u.to_string()).or_else(|| {
                crate::admin::no_such_procedure(grant.resource()).map(|_| {
                    "this server has no procedure of the name its resource gives, so nothing would be granted \
                     or denied: name one the procedure reference lists"
                        .to_string()
                })
            });
            if let Some(why) = why {
                return Err(bad(format!("{at} is refused: {why}")));
            }
            if let Some(u) = g.valid_until_ms {
                grant = grant.valid_until(u);
            }
            grants.push(GrantSetting { grant });
        }
        let auth = AuthSettings {
            mode: a.mode,
            allow_off_loopback: a.allow_off_loopback,
            max_token_lifetime_secs: a.max_token_lifetime_secs,
            login_deadline_secs: a.login_deadline_secs.max(1),
            unauthenticated_connections: a.unauthenticated_connections.max(1),
            unauthenticated_per_source: a.unauthenticated_per_source.max(1),
            lockout_failures: a.lockout_failures.max(1),
            lockout_minutes: a.lockout_minutes,
            admin_step_up: a.admin_step_up,
            dual_control: a.dual_control,
            request_window_hours: a.request_window_hours.max(1),
            bootstrap_minutes: a.bootstrap_minutes,
            bootstrap_token_file: a.bootstrap_token_file.map(PathBuf::from),
            local,
            certificates,
            roles: a.role.into_iter().map(|r| (r.name, r.realm)).collect(),
            grants,
            bindings: a.bind.into_iter().map(|b| (b.issuer, b.subject, b.role)).collect(),
        };
        // The policy must compile: a grant to an undeclared role, or a data
        // grant to a built-in, refuses the boot rather than failing every LOGON.
        auth.compile()
            .map_err(|(table, i, e)| bad(format!("{} is refused: {}", entry(table, i), policy_refusal(&e))))?;
        let l = root.limits;
        for (key, share) in [
            ("realm_parallel_percent", l.realm_parallel_percent),
            ("realm_connection_percent", l.realm_connection_percent),
        ] {
            if !(1..=100).contains(&share) {
                return Err(bad(format!("limits.{key}: a share is a percentage from 1 to 100")));
            }
        }
        for (rate, burst, what) in [
            (l.statements_per_second, l.statement_burst, "statement"),
            (l.rows_per_second, l.rows_burst, "rows"),
            (l.realm_statements_per_second, l.realm_statement_burst, "realm statement"),
            (l.realm_rows_per_second, l.realm_rows_burst, "realm rows"),
        ] {
            if rate > 0 && burst == 0 {
                return Err(bad(format!(
                    "limits: a {what} rate with a burst of 0 admits nothing from rest — set a burst, \
                     or 0 for both to turn the limit off"
                )));
            }
        }
        if l.tracked_principals == 0 || l.audit_every_seconds == 0 {
            return Err(bad(
                "limits.tracked_principals and limits.audit_every_seconds must be at least 1".into(),
            ));
        }
        // Lowered, never raised: how long a stream outlives its credential is
        // how long revoking the credential by its expiry takes to stop it.
        if l.expired_stream_drain_secs > DEFAULT_EXPIRED_STREAM_DRAIN_SECS {
            return Err(bad(format!(
                "limits.expired_stream_drain_secs = {}: a result keeps streaming after its credential expires for \
                 at most {DEFAULT_EXPIRED_STREAM_DRAIN_SECS} seconds; it may be lowered, to 0 to stop a stream at \
                 the expiry, and not raised",
                l.expired_stream_drain_secs
            )));
        }
        if l.databases_per_namespace > crate::databases::MOST_A_SETTING_ALLOWS {
            return Err(bad(format!(
                "limits.databases_per_namespace = {}: a namespace has at most {} databases beside its home",
                l.databases_per_namespace,
                crate::databases::MOST_A_SETTING_ALLOWS
            )));
        }
        if l.database_drops_per_day > crate::databases::MOST_DROPS_A_SETTING_ALLOWS {
            return Err(bad(format!(
                "limits.database_drops_per_day = {}: at most {}, since the rows they are counted by are kept for so many",
                l.database_drops_per_day,
                crate::databases::MOST_DROPS_A_SETTING_ALLOWS
            )));
        }
        if l.dropped_databases_purge_minutes == 0 {
            return Err(bad(
                "limits.dropped_databases_purge_minutes = 0: a purge writes the whole store anew, so at least a \
                 minute lies between two"
                    .into(),
            ));
        }
        // A realm's own statement timeout, in place of the server's
        // (decision D8). One table a realm, so the bound a realm runs under
        // never depends on which of two tables came last.
        let mut realm_statement_timeout_secs = BTreeMap::new();
        for r in &l.realms {
            if realm_statement_timeout_secs.insert(Realm(r.realm), r.statement_timeout_seconds).is_some() {
                return Err(bad(format!("limits.realm {} is declared twice", r.realm)));
            }
        }
        let limits = LimitSettings {
            limits: engram_authz::LimitConfig {
                statements_per_sec: l.statements_per_second,
                statement_burst: l.statement_burst,
                rows_per_sec: l.rows_per_second,
                rows_burst: l.rows_burst,
                concurrent_statements: l.concurrent_statements,
                tracked: l.tracked_principals,
                audit_every_ms: l.audit_every_seconds.saturating_mul(1000),
                realm_statements_per_sec: l.realm_statements_per_second,
                realm_statement_burst: l.realm_statement_burst,
                realm_rows_per_sec: l.realm_rows_per_second,
                realm_rows_burst: l.realm_rows_burst,
                realm_concurrent_statements: l.realm_concurrent_statements,
            },
            realm_parallel_percent: l.realm_parallel_percent,
            statement_timeout_secs: l.statement_timeout_seconds,
            realm_statement_timeout_secs,
            connections_per_principal: l.connections_per_principal,
            realm_connection_percent: l.realm_connection_percent,
            unpulled_results_mb: l.unpulled_results_mb,
            expired_stream_drain_secs: l.expired_stream_drain_secs,
            snapshot_pin_max_secs: l.snapshot_pin_max_secs,
            databases_per_namespace: l.databases_per_namespace,
            database_drops_per_day: l.database_drops_per_day,
            dropped_databases_purge_minutes: l.dropped_databases_purge_minutes,
            list_values: l.list_values,
        };
        let cfg = SecurityConfig {
            source: None,
            inline: true,
            profile: root.profile,
            auth,
            tls,
            allow_plaintext: root.transport.allow_plaintext,
            namespaces,
            trace_marker: root.trace.marker,
            diagnostics: DiagnosticSettings {
                trace_statements: root.diagnostics.trace_statements,
                trace_counters: root.diagnostics.trace_counters,
                trace_plan: root.diagnostics.trace_plan,
                trace_statement_text: root.diagnostics.trace_statement_text,
                slow_statement_ms: root.diagnostics.slow_statement_ms,
                type_check: match root.diagnostics.type_check.as_deref() {
                    None => TypeCheckMode::default(),
                    Some("off") => TypeCheckMode::Off,
                    Some("report") => TypeCheckMode::Report,
                    Some("refuse") => TypeCheckMode::Refuse,
                    Some(_) => {
                        return Err(bad(
                            "diagnostics.type_check is \"off\", \"report\" or \"refuse\"".to_string(),
                        ));
                    }
                },
                from_environment: false,
            },
            keys,
            audit,
            data_dir: None,
            at_rest: root.encryption.at_rest,
            bao,
            oidc,
            bao_slot,
            limits,
            export_dir: match root.export.dir {
                Some(d) if d.trim().is_empty() => {
                    return Err(bad("export.dir: name a directory, or leave [export] out".into()));
                }
                d => d.map(PathBuf::from),
            },
            load_csv_dir: match root.load_csv.dir {
                Some(d) if d.trim().is_empty() => {
                    return Err(bad("load_csv.dir: name a directory, or leave [load_csv] out".into()));
                }
                d => d.map(PathBuf::from),
            },
            load_csv_without_authentication: root.load_csv.without_authentication,
        };
        cfg.check_profile()?;
        Ok(cfg)
    }

    /// Where the audit trail lives, or `None` when it keeps none: turned off,
    /// or with nowhere to go — no `[audit] dir`, and no data directory to keep
    /// it beside (an in-memory server).
    pub fn audit_place(&self) -> Option<AuditPlace> {
        if !self.audit.enabled {
            return None;
        }
        let dir = match (&self.audit.dir, &self.data_dir) {
            (Some(d), _) => d.clone(),
            (None, Some(data)) => default_audit_dir(data),
            (None, None) => return None,
        };
        let beacons = match &self.audit.beacons {
            Some(b) => b.clone(),
            None => default_beacons(&dir, self.source.as_deref()),
        };
        Some(AuditPlace {
            dir,
            beacons,
            config: self.source.clone(),
        })
    }

    /// EVERY PLACE OF THE SERVER'S OWN this configuration names: a directory it
    /// writes to, and a file it keeps or reads a secret from. The one list a
    /// folder given to statements is held against (`[load_csv] dir`): a setting
    /// that names a new one joins it here, which
    /// `tests/load_csv_opens_only_its_graphs_own_files.rs` asks of every field.
    pub fn own_places(&self) -> Vec<OwnPlace> {
        let mut out = Vec::new();
        let mut folder = |what: &'static str, at: Option<&Path>| {
            out.extend(at.map(|p| OwnPlace { what, at: p.to_path_buf(), folder: true }));
        };
        let audit = self.audit_place();
        folder("the data directory", self.data_dir.as_deref());
        folder("the audit trail's directory", audit.as_ref().map(|a| a.dir.as_path()).or(self.audit.dir.as_deref()));
        folder("the export directory", self.export_dir.as_deref());
        let beside = self.source.as_deref().and_then(Path::parent);
        folder(
            "the configuration's directory",
            beside.map(|p| if p.as_os_str().is_empty() { Path::new(".") } else { p }),
        );
        let mut file = |what: &'static str, at: Option<&Path>| {
            out.extend(at.map(|p| OwnPlace { what, at: p.to_path_buf(), folder: false }));
        };
        file("the audit trail's beacons", audit.as_ref().map(|a| a.beacons.as_path()).or(self.audit.beacons.as_deref()));
        for t in &self.audit.export {
            match t {
                ExportTarget::Jsonl { path } => file("an exported audit trail", path.as_deref()),
                ExportTarget::Syslog { ca, .. } => file("an audit collector's authority", ca.as_ref().and_then(Reference::watched_file)),
            }
        }
        if let Some(t) = &self.tls {
            file("the TLS certificate", t.certificate.watched_file());
            file("the TLS private key", t.private_key.watched_file());
            for ca in [&t.client_ca, &t.admin_client_ca].into_iter().flatten().chain(&t.crls) {
                file("a TLS authority or revocation list", ca.watched_file());
            }
        }
        for a in &self.auth.local {
            file("a local account's verifier", a.verifier.watched_file());
        }
        file("the bootstrap token", self.auth.bootstrap_token_file.as_deref());
        for b in self.bao.iter().chain(self.keys.iter().filter_map(|k| k.bao.as_ref())) {
            file("OpenBao's authority", b.ca.as_deref());
            match &b.auth {
                BaoAuthSetting::Token(t) => file("OpenBao's token", t.watched_file()),
                BaoAuthSetting::AppRole { secret_id, .. } => file("OpenBao's secret id", secret_id.watched_file()),
                BaoAuthSetting::Kubernetes { jwt_file, .. } => file("OpenBao's service account token", Some(jwt_file)),
            }
        }
        for i in &self.oidc {
            file("an identity provider's authority", i.ca.as_deref());
            file(
                "an identity provider's client secret",
                i.introspection.as_ref().and_then(|x| x.client_secret.watched_file()),
            );
        }
        if let Some(k) = &self.keys {
            file("the keystore", Some(&k.keystore));
            match &k.unlock {
                UnlockSetting::File(p) => file("the keystore's unlock file", Some(p)),
                UnlockSetting::Passphrase(r) => file("the keystore's passphrase", r.watched_file()),
                UnlockSetting::Shares(all) => {
                    for r in all {
                        file("a share of the keystore's unlock key", r.watched_file());
                    }
                }
                UnlockSetting::Env(_) | UnlockSetting::Remote => {}
            }
        }
        out
    }

    /// How many days the trail keeps its `privileged` records: the class's
    /// own retention, or `retention_days`.
    fn privileged_retention_days(&self) -> u64 {
        self.audit.retention.get("privileged").copied().unwrap_or(self.audit.retention_days)
    }

    /// Whether a request may outlive the trail's record that settles it
    /// (L-1794): an approval of `ERASE SUBJECT` after a restart learns that
    /// the erasure was made already from the trail's `privileged` record of
    /// it (L-1706), and one approved after that record rotated away erases
    /// again. A record is kept at least its retention and a request is
    /// approvable for `request_window_hours` from its making, before the
    /// record is written, so a retention as long as the window keeps the
    /// record for as long as the request waits. Only where requests are
    /// made: under dual control. Its callers ask it of a trail that is kept.
    fn privileged_records_outlived_by_requests(&self) -> bool {
        self.auth.dual_control && self.privileged_retention_days().saturating_mul(24) < self.auth.request_window_hours
    }

    /// Refuse what the production profile does not permit (remediation plan
    /// M22), each by its setting's name: unlock material beside the data —
    /// `keys.allow_colocated_unlock`, or no `[keys]` at all, whose generated
    /// keystore keeps its unlock file on the data's filesystem — unlock
    /// material in the environment, unlock material read from a file — the
    /// unlock file, a passphrase file, a share — where this build cannot
    /// check who reads it ([`engram_keystore::UNLOCK_FILE_ACCESS_CHECKED`]),
    /// plaintext allowed
    /// off loopback, authentication off, one administrator alone doing what
    /// cannot be undone, a client-chosen trace marker, encryption at rest
    /// turned off, a static OpenBao token or an AppRole secret id in the
    /// environment — for `[bao]` or for the keys' own connection — and so any
    /// other secret there (the TLS private key, an introspection client's
    /// secret, a local account's verifier), the audit trail off, an audit
    /// trail that serves what it cannot record, one that keeps a record no
    /// longer than its next rotation, one that keeps its privileged records
    /// for less time than a request stays approvable (L-1794), one that may go more than five minutes
    /// without a beacon (ledger L-810), and one that exports its records
    /// without TLS to a collector off loopback (the R4 review's F185 added
    /// the environment, authentication, dual control, the marker, encryption,
    /// the token and the secret id). A file is held
    /// to it as it is read; a configuration made in code, at the boot and at
    /// the keys' opening. What is found rather than set — beacons on the
    /// chain's filesystem, a data directory that already holds plaintext, a
    /// durable store handed to the boot without encryption at rest — is
    /// refused where it is found ([`SecurityConfig::check_data_dir`], the
    /// boot, [`crate::at_rest::prepare`]).
    /// Exports are not refused: a key holder can always get its own data out.
    pub fn check_profile(&self) -> Result<(), ConfigError> {
        if self.profile != Profile::Production {
            return Ok(());
        }
        let refuse = |setting, why| Err(ConfigError::Profile { setting, why });
        if self.allow_plaintext {
            return refuse(
                "transport.allow_plaintext",
                "off loopback, credentials and data would cross the network readable. Configure [tls], \
                 or bind to loopback",
            );
        }
        // On loopback too: any local user or process that reaches it, and in a
        // program every session it opens, runs any statement as no one.
        if self.auth.mode == AuthMode::Off {
            return refuse(
                "auth.mode = \"off\"",
                "every client that reaches the server would run any statement unverified, as no one, and \
                 the audit trail could name nobody for what it did. Remove mode from [auth], or set it to \
                 \"required\"",
            );
        }
        if !self.auth.dual_control {
            return refuse(
                "auth.dual_control = false",
                "one administrator alone could destroy a tenant's keys, which no backup undoes, open a realm \
                 to a whole organisation, take an encrypted column's reads off the record, or release a legal \
                 hold, after which the next rotation drops what it kept. Remove dual_control from [auth]",
            );
        }
        // Consulted only with authentication off, which is refused above;
        // refused by name too, so a production file does not carry it.
        if self.trace_marker {
            return refuse(
                "trace.marker",
                "it lets any client choose to trace its own statements into the server's log, each costing up \
                 to an order of magnitude more traced. Remove marker from [trace], and grant TRACE to the \
                 roles that may trace",
            );
        }
        if self.at_rest == Some(false) {
            return refuse(
                "encryption.at_rest = false",
                "data files would hold plaintext values, which a copied disk, a backup or a replica reads. \
                 Remove at_rest = false from [encryption]",
            );
        }
        for b in self.bao_connections() {
            if matches!(b.auth, BaoAuthSetting::Token(_)) {
                return refuse(
                    "bao.auth.method = \"token\"",
                    "a static token is never replaced: when it expires every key OpenBao holds stops opening, \
                     and one copied off the host works until then. Use method = \"approle\" or \"kubernetes\"",
                );
            }
            // With the role id the file names, it logs in as this server and
            // unwraps every key OpenBao holds for it: in the environment it
            // is more exposed than one share of an unlock key there.
            if matches!(&b.auth, BaoAuthSetting::AppRole { secret_id: Reference::Env(_), .. }) {
                return refuse(
                    "bao.auth.secret_id as an env: reference",
                    "the AppRole secret id would be in this process's environment, which is readable from /proc, \
                     inherited by every process it starts and captured by crash reporters, and with the role id it \
                     logs in to OpenBao as this server. Use method = \"kubernetes\", or a file: secret_id",
                );
            }
        }
        // Every other secret is as exposed in the environment as the secret
        // id: a private key that presents this server's certificate, a client
        // secret that introspects tokens as it, a verifier a guesser attacks
        // offline.
        if let Some(setting) = self.secret_from_environment() {
            return refuse(
                setting,
                "the secret would be in this process's environment, which is readable from /proc, inherited by \
                 every process it starts and captured by crash reporters. Give it as a file: reference, or a bao: \
                 one",
            );
        }
        if !self.audit.enabled {
            return refuse(
                "audit.enabled = false",
                "a production server keeps an audit trail. Remove `enabled = false` from [audit]",
            );
        }
        if self.audit.full_policy == FullPolicy::FailOpen {
            return refuse(
                "audit.full_policy = \"fail_open\"",
                "a trail that serves what it cannot record under load is one an attacker turns off by \
                 making load. Remove full_policy, or set it to \"fail_closed\"",
            );
        }
        // A record is kept at least its retention: none, and the trail's next
        // rotation drops it, so the trail holds no evidence for long.
        if self.audit.retention_days == 0 {
            return refuse(
                "audit.retention_days = 0",
                "a production server keeps an audit trail, and with no retention its next rotation drops every \
                 record it holds. Set retention_days to a day or more",
            );
        }
        if self.audit.retention.values().any(|days| *days == 0) {
            return refuse(
                "audit.retention of 0 days",
                "a production server keeps an audit trail, and its next rotation drops every record of a class \
                 kept for no days. Set each class's retention to a day or more, or remove it to keep the class \
                 for retention_days",
            );
        }
        if self.privileged_records_outlived_by_requests() {
            return refuse(
                "audit.retention.privileged shorter than auth.request_window_hours",
                "an approval of ERASE SUBJECT after a restart learns that the erasure was made already from the \
                 trail's privileged record of it, and a request approvable for longer than that record is kept may \
                 be approved after it rotated away, and erase again. Keep privileged records (audit.retention \
                 privileged, or retention_days) for at least request_window_hours",
            );
        }
        // A kill, a crash or a power loss publishes no beacon, so the
        // interval is how much of the chain's end can be cut unseen (ledger
        // L-810, the owner's decision of 2026-10-17).
        if self.audit.beacon_interval_secs > LONGEST_UNWEAKENED_BEACON_INTERVAL_SECS {
            return refuse(
                "audit.beacon_interval_secs above 300",
                "a kill, a crash or a power loss publishes no beacon, so that many seconds of the audit chain's end \
                 could be cut without anyone seeing it. Set beacon_interval_secs to 300 or less, or remove it for \
                 the default minute",
            );
        }
        // The trail's records cross the network as a plaintext listener's
        // traffic would; a collector on loopback is reached without one.
        if self.audit.export.iter().any(
            |t| matches!(t, ExportTarget::Syslog { address, tls: false, .. } if !on_loopback(address)),
        ) {
            return refuse(
                "audit.export syslog without tls",
                "off loopback, every record it exports would cross the network readable, and its collector \
                 could not tell one altered on the way. Set tls = true and ca for the target, or export to a \
                 collector on loopback",
            );
        }
        let Some(k) = &self.keys else {
            return refuse(
                "a configuration without [keys]",
                "the keystore a server generates without one is kept beside the data directory, its unlock \
                 file on the data's filesystem, so a stolen disk carries the key to its own data. Configure \
                 [keys] with unlock_shares, custodian = \"bao\", or unlock material on another filesystem",
            );
        };
        if k.allow_colocated_unlock {
            return refuse(
                "keys.allow_colocated_unlock",
                "unlock material on the data's filesystem means a stolen disk carries the key to its own \
                 data. Keep it on another filesystem, and remove allow_colocated_unlock",
            );
        }
        if let Some(setting) = unlock_from_environment(&k.unlock) {
            return refuse(
                setting,
                "the unlock material would be in this process's environment, which is readable from /proc, \
                 inherited by every process it starts and captured by crash reporters. Use unlock_shares or \
                 unlock_passphrase from files, an unlock_file, or custodian = \"bao\" with its own credential \
                 out of the environment too",
            );
        }
        if let Some(setting) = unlock_file_unchecked(&k.unlock, engram_keystore::UNLOCK_FILE_ACCESS_CHECKED) {
            return refuse(
                setting,
                "on this platform this build does not check who can read a file of unlock material — the \
                 unlock file, a passphrase file or a share — it takes what its directory gives, so it cannot \
                 refuse one other users can read. Use custodian = \"bao\"",
            );
        }
        Ok(())
    }

    /// The first secret, beside the keystore's unlock material and OpenBao's
    /// own credential, that this configuration reads from an environment
    /// variable, by the setting that reads it: the TLS private key, an
    /// introspection client's secret, a local account's verifier.
    fn secret_from_environment(&self) -> Option<&'static str> {
        let env = |r: &Reference| matches!(r, Reference::Env(_));
        if self.tls.as_ref().is_some_and(|t| env(&t.private_key)) {
            return Some("tls.private_key as an env: reference");
        }
        if self
            .oidc
            .iter()
            .any(|i| i.introspection.as_ref().is_some_and(|x| env(&x.client_secret)))
        {
            return Some("oidc.issuer.introspection.client_secret as an env: reference");
        }
        if self.auth.local.iter().any(|l| env(&l.verifier)) {
            return Some("auth.local.verifier as an env: reference");
        }
        None
    }

    /// Every OpenBao connection this configuration logs in through: `[bao]`,
    /// and the keys' own, which their custodians and every customer-held key
    /// use ([`crate::bao::custodians`]). A file sets both to its `[bao]`; a
    /// configuration made in code can set them apart, and is held to both.
    fn bao_connections(&self) -> impl Iterator<Item = &BaoConnection> {
        let keys = self.keys.as_ref().and_then(|k| k.bao.as_ref());
        self.bao.iter().chain(keys.filter(|k| self.bao.as_ref() != Some(*k)))
    }

    /// Refuse a data directory that has no directory beside it — a
    /// filesystem root — for the keystore and the audit trail it keeps there;
    /// and, under the production profile, an audit trail whose beacons share
    /// its chain's filesystem, which is found where the trail is placed, not
    /// in the file. The binary and the library ask before they lock the
    /// directory, so a refused one is left with no lock file in it.
    pub fn check_data_dir(&self) -> Result<(), ConfigError> {
        match &self.data_dir {
            Some(d) if resolved(d).file_name().is_none() => Err(ConfigError::RootDataDir { dir: d.clone() }),
            _ => crate::audit::beacons_under_the_profile(self),
        }
    }

    /// Refuse what this configuration does not permit on `addr`: a data
    /// directory with nothing beside it ([`SecurityConfig::check_data_dir`]);
    /// and, on anything but loopback, unless allowed, plaintext, no audit
    /// trail — turned off, or with no place to be kept, as a server with no
    /// data directory and no `[audit] dir` has none — or authentication off.
    pub fn check_bind(&self, addr: SocketAddr) -> Result<(), ConfigError> {
        self.check_data_dir()?;
        if self.tls.is_none() && !addr.ip().is_loopback() && !self.allow_plaintext {
            return Err(ConfigError::PlaintextOffLoopback { addr });
        }
        if !addr.ip().is_loopback() && !self.audit.allow_unaudited {
            if !self.audit.enabled {
                return Err(ConfigError::UnauditedOffLoopback { addr });
            }
            if self.audit_place().is_none() {
                return Err(ConfigError::NoAuditPlaceOffLoopback { addr });
            }
        }
        if self.auth.mode == AuthMode::Off && !addr.ip().is_loopback() && !self.auth.allow_off_loopback {
            return Err(ConfigError::Invalid {
                detail: format!(
                    "refusing to serve {addr} with authentication off: it is not a loopback \
                     address. Configure [auth], bind to 127.0.0.1, or set \
                     `allow_off_loopback = true` under [auth] — a weakened default this server \
                     reports on every boot"
                ),
            });
        }
        // `allow_off_loopback` says that anyone may run statements. That one
        // of them reads the machine's files is said by a word of its own.
        if self.auth.mode == AuthMode::Off
            && !addr.ip().is_loopback()
            && self.load_csv_dir.is_some()
            && !self.load_csv_without_authentication
        {
            return Err(ConfigError::Invalid {
                detail: format!(
                    "refusing to serve {addr} with [load_csv] dir set and authentication off: any client that \
                     reaches it could read the files there. Configure [auth], bind to 127.0.0.1, or set \
                     `without_authentication = true` under [load_csv] — a weakened default this server reports \
                     on every boot"
                ),
            });
        }
        Ok(())
    }

    /// Every default this configuration weakens, by name, for the boot report.
    /// `addr` is where the server listens: plaintext on loopback is not a
    /// weakening, plaintext elsewhere is. The boot puts these first in the one
    /// list it prints and its audit record carries, followed by what it finds
    /// itself: the keys, the beacons, its row budget and timeouts.
    pub fn weakened(&self, addr: SocketAddr) -> Vec<String> {
        let mut out = Vec::new();
        if self.profile == Profile::Development {
            out.push(
                "profile = \"development\": administrative statements and the bootstrap token are \
                 accepted over plaintext from loopback — any local process, or a proxy on this host \
                 relaying remote traffic, administers without TLS"
                    .into(),
            );
        }
        if self.tls.is_none() && !addr.ip().is_loopback() {
            out.push(format!(
                "transport.allow_plaintext: serving plaintext on {addr} — credentials and data \
                 cross the network readable"
            ));
        } else if self.allow_plaintext && self.tls.is_none() {
            out.push("transport.allow_plaintext is set (inert while bound to loopback)".into());
        }
        if self.trace_marker {
            out.push(
                "trace.marker: any client may trace its own statements, at a traced statement's \
                 cost, into this log"
                    .into(),
            );
        }
        out.extend(self.diagnostics_weakened());
        match self.auth.mode {
            AuthMode::Off => out.push(format!(
                "auth.mode = off: any client that reaches {addr} can run any statement"
            )),
            AuthMode::Required
                if self.auth.local.is_empty() && self.auth.certificates.is_empty() && self.oidc.is_empty() =>
            {
                out.push(
                    "auth: authentication is required and no way to authenticate is configured — \
                     every LOGON but a bootstrap session's will be refused (configure \
                     [[auth.local]], [[auth.certificate]] or [[oidc.issuer]])"
                        .into(),
                )
            }
            AuthMode::Required => {}
        }
        if self.auth.mode == AuthMode::Required && !self.auth.admin_step_up {
            out.push(
                "auth.admin_step_up = false: an administrator authenticated by a password alone \
                 can change grants, roles and keys"
                    .into(),
            );
        }
        if self.auth.mode == AuthMode::Required && !self.auth.dual_control {
            out.push(
                "auth.dual_control = false: one administrator alone can destroy a tenant's keys, \
                 which no backup undoes, take a realm off its tenant's key or move it to another, \
                 bind an organisation to a realm or move it to another, take an encrypted \
                 column's reads off the record, drop a column key or decrypt a column, and release a \
                 legal hold, after which the next rotation drops what it kept"
                    .into(),
            );
        }
        // A lock of no minutes ends as it begins: an account is locked until
        // its last failure's time, which has already passed.
        if self.auth.mode == AuthMode::Required && self.auth.lockout_minutes == 0 {
            out.push(
                "auth.lockout_minutes = 0: a local account is never locked, however many wrong \
                 passwords it is sent — only the login throttle slows a guesser"
                    .into(),
            );
        }
        // A verifier weaker than the one `--hash-password` makes is accepted —
        // it carries its own parameters — but not silently. An unreadable one
        // is not judged here: the boot refuses it when the account is loaded.
        for l in &self.auth.local {
            if let Ok(bytes) = l.verifier.read() {
                let phc = String::from_utf8_lossy(&bytes);
                if let Some(why) = weak_verifier(phc.trim()) {
                    out.push(format!(
                        "auth.local {:?}: {why} — replace it with one from --hash-password, or the library's `tools::hash_password`",
                        l.subject
                    ));
                }
            }
        }
        if self.at_rest == Some(false) {
            out.push(
                "encryption.at_rest = false: data files hold plaintext values — a copied disk, \
                 backup or replica reads them"
                    .into(),
            );
        }
        // Not refused under the production profile — a key holder keeps a
        // cleartext export (owner direction, 2026-09-30) — but a weakened
        // default there, as each cleartext export written is (remediation
        // plan M22): reported here, so the configuration's record names it.
        if let (Profile::Production, Some(dir)) = (self.profile, &self.export_dir) {
            out.push(format!(
                "export.dir {} under profile = \"production\": a session holding EXPORT may write \
                 a graph's data there in the clear, outside the store's encryption",
                dir.display()
            ));
        }
        if let Some(dir) = &self.load_csv_dir {
            if self.auth.mode == AuthMode::Off && !addr.ip().is_loopback() {
                out.push(format!(
                    "load_csv.without_authentication = true: any client that reaches {addr} can read the CSV files in {}",
                    dir.display()
                ));
            } else if self.profile == Profile::Production {
                out.push(format!(
                    "load_csv.dir {} under profile = \"production\": a session holding IMPORT may read its graph's \
                     files there, which are outside the store's encryption",
                    dir.display()
                ));
            }
        }
        let l = &self.limits.limits;
        if l.statements_per_sec == 0 {
            out.push(
                "limits.statements_per_second = 0: one principal may start statements as fast as \
                 it can send them"
                    .into(),
            );
        }
        if l.rows_per_sec == 0 {
            out.push(
                "limits.rows_per_second = 0: one principal may be returned rows without bound, a \
                 statement's row budget at a time"
                    .into(),
            );
        }
        if l.concurrent_statements == 0 {
            out.push(
                "limits.concurrent_statements = 0: one principal may hold every worker the server has"
                    .into(),
            );
        }
        // A tenant mints identities, and each brought its own allowance
        // before the realm's (remediation plan M37).
        for (off, key, what) in [
            (l.realm_statements_per_sec == 0, "realm_statements_per_second", "start statements as fast as they can send them"),
            (l.realm_rows_per_sec == 0, "realm_rows_per_second", "be returned rows without bound"),
            (l.realm_concurrent_statements == 0, "realm_concurrent_statements", "hold every worker the server has"),
        ] {
            if off {
                out.push(format!(
                    "limits.{key} = 0: one tenant's identities together may {what}, each to its own limit"
                ));
            }
        }
        if self.limits.connections_per_principal == 0 {
            out.push(
                "limits.connections_per_principal = 0: one principal may hold every connection its realm may"
                    .into(),
            );
        }
        if self.limits.unpulled_results_mb == 0 {
            out.push(
                "limits.unpulled_results_mb = 0: one principal may hold results it never pulls without bound"
                    .into(),
            );
        }
        if self.limits.realm_connection_percent >= 100 {
            out.push(
                "limits.realm_connection_percent = 100: one realm's sessions may hold every connection, and \
                 another tenant's is then closed as it is accepted"
                    .into(),
            );
        }
        if self.limits.realm_parallel_percent >= 100 {
            out.push(
                "limits.realm_parallel_percent = 100: one realm may take every parallel worker \
                 from the others"
                    .into(),
            );
        }
        if self.limits.statement_timeout_secs == 0 {
            out.push(
                "limits.statement_timeout_seconds = 0: a statement may run for ever, holding its \
                 worker and every session that worker serves"
                    .into(),
            );
        }
        for realm in self.limits.realm_statement_timeout_secs.iter().filter(|(_, s)| **s == 0).map(|(r, _)| r.0) {
            out.push(format!(
                "limits.realm {realm}: statement_timeout_seconds = 0: a statement of realm {realm} may run \
                 for ever, holding its worker and every session that worker serves"
            ));
        }
        match self.limits.list_values {
            Some(0) => out.push(
                "limits.list_values = 0: an expression may build a list of any length, so one \
                 statement can take the server's memory"
                    .into(),
            ),
            Some(v) if v < engram_graph::LIST_VALUES_FLOOR => out.push(format!(
                "limits.list_values = {v}: under the {}-value floor a row budget keeps, an \
                 expression may build no list of more than {v} values — an embedding or a token \
                 list past it is refused",
                engram_graph::LIST_VALUES_FLOOR
            )),
            _ => {}
        }
        if !self.audit.enabled {
            out.push(format!(
                "audit.enabled = false: no audit trail is kept — authentication, denials and \
                 administration on {addr} are recorded nowhere"
            ));
        } else if self.audit_place().is_none() {
            out.push(format!(
                "audit: no audit trail is kept — this server has no data directory to keep one \
                 beside, and [audit] names no dir: authentication, denials and administration on \
                 {addr} are recorded nowhere (serve a data directory, or configure [audit] dir and \
                 [keys])"
            ));
        } else if self.audit.full_policy == FullPolicy::FailOpen {
            out.push(
                "audit.full_policy = fail_open: under load, events that cannot be recorded are \
                 served and counted rather than refused"
                    .into(),
            );
        }
        // A kill, a crash or a power loss publishes no beacon, so a kept
        // trail's interval is how long a cut to the chain's end goes unseen.
        let interval = self.audit.beacon_interval_secs;
        if self.audit.enabled && self.audit_place().is_some() && interval > LONGEST_UNWEAKENED_BEACON_INTERVAL_SECS {
            out.push(format!(
                "audit.beacon_interval_secs = {interval}: a trail may go {interval} seconds without a beacon, \
                 so after a kill, a crash or a power loss that much of the chain's end can be cut unseen"
            ));
        }
        // A record is kept at least its retention, so one of no days is kept
        // only until the next rotation drops it, unless a legal hold keeps
        // its realm's records.
        if self.audit.enabled && self.audit_place().is_some() {
            let every = self.audit.rotation_interval_secs;
            if self.audit.retention_days == 0 {
                out.push(format!(
                    "audit.retention_days = 0: every record that no class's own retention keeps is dropped at the \
                     trail's next rotation, at most {every} seconds after it is written, unless a legal hold keeps \
                     its realm's records — the trail holds no evidence older than that"
                ));
            }
            for class in self.audit.retention.iter().filter(|(_, days)| **days == 0).map(|(c, _)| c) {
                out.push(format!(
                    "audit.retention.{class} = 0: every {class} record is dropped at the trail's next rotation, at \
                     most {every} seconds after it is written, unless a legal hold keeps its realm's records — the \
                     trail holds no evidence of them older than that"
                ));
            }
            // One kept for no days is said above, as dropped at the next
            // rotation, which says more.
            let days = self.privileged_retention_days();
            if days > 0 && self.privileged_records_outlived_by_requests() {
                let set_by = if self.audit.retention.contains_key("privileged") {
                    "audit.retention.privileged"
                } else {
                    "audit.retention_days"
                };
                out.push(format!(
                    "audit.retention.privileged shorter than auth.request_window_hours: privileged records are kept \
                     {days} day(s) ({set_by}), and a request stays approvable for {} hours — an ERASE SUBJECT request \
                     approved again after a restart, once the record that its erasure was made rotated away, erases \
                     again",
                    self.auth.request_window_hours
                ));
            }
        }
        // An export runs only beside a trail that is kept. A collector on
        // loopback is reached without crossing a network, as a plaintext
        // listener there is.
        if self.audit.enabled && self.audit_place().is_some() {
            for t in &self.audit.export {
                if let ExportTarget::Syslog { address, tls: false, .. } = t {
                    if !on_loopback(address) {
                        out.push(format!(
                            "audit.export syslog {address} without tls: every record it exports crosses the \
                             network readable, and its collector cannot tell one altered on the way"
                        ));
                    }
                }
            }
        }
        if let Some(k) = &self.keys {
            if k.allow_colocated_unlock {
                out.push(
                    "keys.allow_colocated_unlock: unlock material on the data's filesystem, or on a \
                     paged store's write-ahead log's kept apart, is accepted — a stolen disk carries the \
                     key to itself"
                        .into(),
                );
            }
            if matches!(k.unlock, UnlockSetting::Env(_)) {
                out.push(
                    "keys.unlock_env: the unlock key is in an environment variable, readable from \
                     /proc, inherited by children and captured by crash reporters"
                        .into(),
                );
            }
            // A passphrase or a share read from a variable is as exposed as
            // the key itself (the R4 review's F185): one line for each.
            let from_env = |r: &Reference| match r {
                Reference::Env(n) => Some(n.clone()),
                _ => None,
            };
            match &k.unlock {
                UnlockSetting::Passphrase(r) => out.extend(from_env(r).map(|n| {
                    format!(
                        "keys.unlock_passphrase env:{n}: the unlock passphrase is in an environment variable, \
                         readable from /proc, inherited by children and captured by crash reporters"
                    )
                })),
                UnlockSetting::Shares(rs) => out.extend(rs.iter().filter_map(from_env).map(|n| {
                    format!(
                        "keys.unlock_shares env:{n}: a share of the unlock key is in an environment variable, \
                         readable from /proc, inherited by children and captured by crash reporters"
                    )
                })),
                UnlockSetting::File(_) | UnlockSetting::Env(_) | UnlockSetting::Remote => {}
            }
            // Checked on Unix by mode and on Windows by access control list
            // (remediation plan M17); a build for a platform with neither
            // reports it, and the production profile refuses it.
            if unlock_file_unchecked(&k.unlock, engram_keystore::UNLOCK_FILE_ACCESS_CHECKED).is_some() {
                out.push(
                    "keys: on this platform this build does not check who can read a file of unlock \
                     material — the unlock file, a passphrase file or a share — so one other users \
                     can read is accepted"
                        .into(),
                );
            }
        }
        for b in self.bao_connections() {
            if matches!(b.auth, BaoAuthSetting::Token(_)) {
                out.push(
                    "bao.auth.method = \"token\": a static OpenBao token — development only; it \
                     is never replaced when it expires. Use approle or kubernetes"
                        .into(),
                );
            }
            if let BaoAuthSetting::AppRole { secret_id: Reference::Env(n), .. } = &b.auth {
                out.push(format!(
                    "bao.auth.secret_id env:{n}: the AppRole secret id that logs in to OpenBao is in an \
                     environment variable, readable from /proc, inherited by children and captured by crash \
                     reporters"
                ));
            }
            if b.address.starts_with("http://") {
                out.push(format!(
                    "bao.address {}: plain http, accepted only on loopback",
                    b.address
                ));
            }
        }
        // Every other secret read from a variable, one line each, naming it,
        // as the unlock material's and OpenBao's credential's are.
        if let Some(TlsSettings { private_key: Reference::Env(n), .. }) = &self.tls {
            out.push(format!(
                "tls.private_key env:{n}: the TLS private key is in an environment variable, readable from /proc, \
                 inherited by children and captured by crash reporters — whoever reads it can present this \
                 server's certificate"
            ));
        }
        for i in &self.oidc {
            if let Some(IntrospectionSetting { client_secret: Reference::Env(n), .. }) = &i.introspection {
                out.push(format!(
                    "oidc.issuer.introspection.client_secret env:{n} ({}): the secret this server introspects \
                     tokens with is in an environment variable, readable from /proc, inherited by children and \
                     captured by crash reporters",
                    i.issuer
                ));
            }
        }
        for l in &self.auth.local {
            if let Reference::Env(n) = &l.verifier {
                out.push(format!(
                    "auth.local.verifier env:{n} ({:?}): a local account's password verifier is in an environment \
                     variable, readable from /proc, inherited by children and captured by crash reporters, and \
                     whoever reads it can guess against it offline",
                    l.subject
                ));
            }
        }
        out
    }

    /// The diagnostics this configuration runs, each a weakened default — and,
    /// switched on by a variable with no configuration file, naming it.
    fn diagnostics_weakened(&self) -> Vec<String> {
        let d = &self.diagnostics;
        let by = |var: &str| {
            if d.from_environment {
                format!(" (by {var}, with no configuration file)")
            } else {
                String::new()
            }
        };
        let mut out = Vec::new();
        if d.trace_statements {
            out.push(format!(
                "diagnostics.trace_statements{}: every statement is written to this log as it is \
                 received",
                by("ENGRAM_TRACE_STATEMENTS")
            ));
        }
        if d.trace_counters {
            out.push(format!(
                "diagnostics.trace_counters{}: every statement runs traced, at a traced \
                 statement's cost, and is written to this log with its counters",
                by("ENGRAM_TRACE_COUNTERS")
            ));
        }
        if d.trace_plan {
            out.push(format!(
                "diagnostics.trace_plan{}: the plan each statement gets, with the names it binds, \
                 is written to this log",
                by("ENGRAM_TRACE_PLAN")
            ));
        }
        if d.trace_statement_text {
            out.push(
                "diagnostics.trace_statement_text: a traced statement's TEXT, its literals \
                 included, is written to this log instead of its shape"
                    .into(),
            );
        }
        out
    }

    /// The `ENGRAM_TRACE_*` diagnostic variables, as this configuration takes
    /// them — `set` answers whether one is set — and a notice for each one it
    /// ignores.
    ///
    /// Under a configuration file every one is ignored: the file's
    /// `[diagnostics]` section is what switches a diagnostic on, so what the
    /// log carries is decided where the rest of the security configuration
    /// is, and is in its digest and its audit record. Ignoring one is the safe
    /// direction, but an operator who set it is owed the reason their
    /// diagnostics stopped. With no file — the built-in defaults — each set
    /// variable switches its diagnostic on, and [`SecurityConfig::weakened`]
    /// reports it like any other weakening.
    pub fn adopt_diagnostic_variables(&mut self, set: impl Fn(&str) -> bool) -> Vec<String> {
        if self.source.is_none() {
            let from = DiagnosticSettings::from_variables(set);
            let d = &mut self.diagnostics;
            d.trace_statements |= from.trace_statements;
            d.trace_counters |= from.trace_counters;
            d.trace_plan |= from.trace_plan;
            d.from_environment |= from.from_environment;
            return Vec::new();
        }
        DIAGNOSTIC_VARIABLES
            .iter()
            .filter(|(var, _)| set(var))
            .map(|(var, key)| {
                format!(
                    "{var} is IGNORED under a configuration file: the diagnostic is `{key} = \
                     true` under [diagnostics]"
                )
            })
            .collect()
    }

    /// The effective configuration, rendered canonically — references, never
    /// resolved values — and the digest of that rendering.
    pub fn digest(&self) -> String {
        let canonical = self.render();
        let h = blake3::hash(canonical.as_bytes());
        h.to_hex()[..16].to_string()
    }

    /// The canonical rendering the digest is taken over. Holds no secret: a
    /// secret is only ever a reference here.
    pub fn render(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!("profile={:?}\n", self.profile));
        s.push_str(&format!("transport.allow_plaintext={}\n", self.allow_plaintext));
        s.push_str(&format!("encryption.at_rest={:?}\n", self.at_rest));
        // Only when set, so a configuration that names none keeps its digest.
        if let Some(d) = &self.export_dir {
            s.push_str(&format!("export.dir={}\n", d.display()));
        }
        if let Some(d) = &self.load_csv_dir {
            s.push_str(&format!("load_csv.dir={}\n", d.display()));
            s.push_str(&format!("load_csv.without_authentication={}\n", self.load_csv_without_authentication));
        }
        match &self.tls {
            None => s.push_str("tls=none\n"),
            Some(t) => {
                s.push_str(&format!("tls.certificate={}\n", t.certificate.render()));
                s.push_str(&format!("tls.private_key={}\n", t.private_key.render()));
                s.push_str(&format!("tls.client_auth={:?}\n", t.client_auth));
                s.push_str(&format!(
                    "tls.client_ca={}\n",
                    t.client_ca.as_ref().map_or("none".into(), Reference::render)
                ));
                // Only when set, so a configuration that names none keeps its digest.
                if let Some(a) = &t.admin_client_ca {
                    s.push_str(&format!("tls.admin_client_ca={}\n", a.render()));
                }
                for c in &t.crls {
                    s.push_str(&format!("tls.crl={}\n", c.render()));
                }
                s.push_str(&format!("tls.min_version={:?}\n", t.min_version));
                s.push_str(&format!("tls.reload_interval_secs={}\n", t.reload_interval_secs));
            }
        }
        let mut ns = self.namespaces.clone();
        ns.sort_by_key(|(r, n, _)| (r.0, n.0));
        for (r, n, role) in ns {
            s.push_str(&format!("namespace={}/{}/{:?}\n", r.0, n.0, role));
        }
        s.push_str(&format!("trace.marker={}\n", self.trace_marker));
        let d = &self.diagnostics;
        s.push_str(&format!(
            "diagnostics.trace_statements={} trace_counters={} trace_plan={} \
             trace_statement_text={} from_environment={}\n",
            d.trace_statements, d.trace_counters, d.trace_plan, d.trace_statement_text, d.from_environment
        ));
        let l = &self.limits.limits;
        s.push_str(&format!(
            "limits={}/{} rows={}/{} concurrent={} tracked={} audit_every_ms={} realm_parallel_percent={} \
             statement_timeout_secs={}\n",
            l.statements_per_sec,
            l.statement_burst,
            l.rows_per_sec,
            l.rows_burst,
            l.concurrent_statements,
            l.tracked,
            l.audit_every_ms,
            self.limits.realm_parallel_percent,
            self.limits.statement_timeout_secs
        ));
        s.push_str(&format!(
            "limits.realm={}/{} rows={}/{} concurrent={} connections_per_principal={} realm_connection_percent={} \
             unpulled_results_mb={}\n",
            l.realm_statements_per_sec,
            l.realm_statement_burst,
            l.realm_rows_per_sec,
            l.realm_rows_burst,
            l.realm_concurrent_statements,
            self.limits.connections_per_principal,
            self.limits.realm_connection_percent,
            self.limits.unpulled_results_mb
        ));
        // Only when set, so a configuration without it keeps its digest.
        if let Some(v) = self.limits.list_values {
            s.push_str(&format!("limits.list_values={v}\n"));
        }
        // Only when lowered, as above.
        if self.limits.expired_stream_drain_secs != DEFAULT_EXPIRED_STREAM_DRAIN_SECS {
            s.push_str(&format!(
                "limits.expired_stream_drain_secs={}\n",
                self.limits.expired_stream_drain_secs
            ));
        }
        // Only when it is another number than the default, as above.
        if self.limits.snapshot_pin_max_secs != engram_graph::DEFAULT_SNAPSHOT_PIN_MAX_SECS {
            s.push_str(&format!("limits.snapshot_pin_max_secs={}\n", self.limits.snapshot_pin_max_secs));
        }
        if self.limits.databases_per_namespace != crate::databases::MOST {
            s.push_str(&format!(
                "limits.databases_per_namespace={}\n",
                self.limits.databases_per_namespace
            ));
        }
        if self.limits.database_drops_per_day != crate::databases::MOST_DROPS_A_DAY {
            s.push_str(&format!("limits.database_drops_per_day={}\n", self.limits.database_drops_per_day));
        }
        if self.limits.dropped_databases_purge_minutes != crate::databases::PURGE_MINUTES {
            s.push_str(&format!(
                "limits.dropped_databases_purge_minutes={}\n",
                self.limits.dropped_databases_purge_minutes
            ));
        }
        // Each only when set, as above.
        for (realm, secs) in &self.limits.realm_statement_timeout_secs {
            s.push_str(&format!("limits.realm.{}.statement_timeout_secs={secs}\n", realm.0));
        }
        s.push_str(&format!("auth.mode={:?}\n", self.auth.mode));
        s.push_str(&format!("auth.allow_off_loopback={}\n", self.auth.allow_off_loopback));
        s.push_str(&format!("auth.max_token_lifetime_secs={}\n", self.auth.max_token_lifetime_secs));
        s.push_str(&format!("auth.login_deadline_secs={}\n", self.auth.login_deadline_secs));
        s.push_str(&format!(
            "auth.unauthenticated={}/{}\n",
            self.auth.unauthenticated_per_source, self.auth.unauthenticated_connections
        ));
        s.push_str(&format!(
            "auth.lockout={}x{}m\n",
            self.auth.lockout_failures, self.auth.lockout_minutes
        ));
        s.push_str(&format!(
            "auth.admin_step_up={} auth.dual_control={} auth.request_window_hours={} auth.bootstrap_minutes={}\n",
            self.auth.admin_step_up,
            self.auth.dual_control,
            self.auth.request_window_hours,
            self.auth.bootstrap_minutes
        ));
        // Only when set, so a configuration without it keeps its digest.
        if let Some(f) = &self.auth.bootstrap_token_file {
            s.push_str(&format!("auth.bootstrap_token_file={}\n", f.display()));
        }
        for l in &self.auth.local {
            s.push_str(&format!(
                "auth.local={}:{}:{:?}:{:?}\n",
                l.subject,
                l.verifier.render(),
                l.realms,
                l.roles
            ));
        }
        for c in &self.auth.certificates {
            s.push_str(&format!("auth.certificate={c:?}\n"));
        }
        for r in &self.auth.roles {
            s.push_str(&format!("auth.role={r:?}\n"));
        }
        for g in &self.auth.grants {
            s.push_str(&format!("auth.grant={:?}\n", g.grant));
        }
        for b in &self.auth.bindings {
            s.push_str(&format!("auth.bind={b:?}\n"));
        }
        match &self.keys {
            None => s.push_str("keys=none\n"),
            Some(k) => {
                s.push_str(&format!("keys.keystore={}\n", k.keystore.display()));
                let unlock = match &k.unlock {
                    UnlockSetting::File(p) => format!("file:{}", p.display()),
                    UnlockSetting::Env(n) => format!("env:{n}"),
                    UnlockSetting::Passphrase(r) => format!("passphrase:{}", r.render()),
                    UnlockSetting::Shares(rs) => format!(
                        "shares:{}",
                        rs.iter().map(Reference::render).collect::<Vec<_>>().join(",")
                    ),
                    UnlockSetting::Remote => "remote".into(),
                };
                s.push_str(&format!("keys.custodian={:?}\n", k.custodian));
                for t in &k.tenants {
                    s.push_str(&format!("keys.tenant={t:?}\n"));
                }
                s.push_str(&format!("keys.unlock={unlock}\n"));
                s.push_str(&format!("keys.allow_colocated_unlock={}\n", k.allow_colocated_unlock));
                s.push_str(&format!("keys.verify_backup_within_days={}\n", k.verify_backup_within_days));
                s.push_str(&format!("keys.rotate_every_days={}\n", k.rotate_every_days));
                s.push_str(&format!("keys.root_rotation_days={}\n", k.root_rotation_days));
                // Only when set, so a configuration that names none keeps its
                // digest.
                if k.max_resident_keys != DEFAULT_MAX_RESIDENT_KEYS {
                    s.push_str(&format!("keys.max_resident_keys={}\n", k.max_resident_keys));
                }
                if k.column_rotation_days != 0 {
                    s.push_str(&format!("keys.column_rotation_days={}\n", k.column_rotation_days));
                }
                if k.bookmark_rotation_days != k.rotate_every_days {
                    s.push_str(&format!("keys.bookmark_rotation_days={}\n", k.bookmark_rotation_days));
                }
            }
        }
        for i in &self.oidc {
            s.push_str(&format!(
                "oidc.issuer={} aud={:?} jwks={:?} ca={:?} system_roots={} alg={:?} claims={:?}/{:?}/{:?} amr={:?} acr={:?} leeway={} admin_orgs={:?} introspection={}\n",
                i.issuer,
                i.audiences,
                i.jwks_uri,
                i.ca,
                i.system_roots,
                i.algorithms,
                i.org_claim,
                i.roles_claim,
                i.metadata_claim,
                i.strong_amr,
                i.strong_acr,
                i.leeway_secs,
                i.admin_orgs,
                i.introspection.as_ref().map_or("none".to_string(), |x| format!(
                    "{}:{}:{}:{}",
                    x.endpoint,
                    x.client_id,
                    x.client_secret.render(),
                    x.cache_secs
                )),
            ));
        }
        match &self.bao {
            None => s.push_str("bao=none\n"),
            Some(b) => {
                let auth = match &b.auth {
                    BaoAuthSetting::Token(r) => format!("token:{}", r.render()),
                    BaoAuthSetting::AppRole { mount, role_id, secret_id } => {
                        format!("approle:{mount}:{role_id}:{}", secret_id.render())
                    }
                    BaoAuthSetting::Kubernetes { mount, role, jwt_file } => {
                        format!("kubernetes:{mount}:{role}:{}", jwt_file.display())
                    }
                };
                s.push_str(&format!(
                    "bao={} ns={:?} ca={:?} timeout={} verify={} auth={auth}\n",
                    b.address, b.namespace, b.ca, b.timeout_secs, b.verify_every_secs
                ));
            }
        }
        let a = &self.audit;
        s.push_str(&format!(
            "audit.enabled={} audit.allow_unaudited={}\n",
            a.enabled, a.allow_unaudited
        ));
        // As configured: a default place is resolved at boot, from the data
        // directory and this file's own, neither of which is configuration.
        let path = |p: &Option<PathBuf>| p.as_ref().map_or("default".into(), |p| p.display().to_string());
        s.push_str(&format!("audit.dir={}\n", path(&a.dir)));
        s.push_str(&format!("audit.beacons={}\n", path(&a.beacons)));
        s.push_str(&format!("audit.beacon_every={}\n", a.beacon_every));
        s.push_str(&format!("audit.retention_days={}\n", a.retention_days));
        for (c, d) in &a.retention {
            s.push_str(&format!("audit.retention.{c}={d}\n"));
        }
        s.push_str(&format!("audit.full_policy={:?}\n", a.full_policy));
        s.push_str(&format!("audit.queue={}\n", a.queue));
        s.push_str(&format!("audit.export_subjects={:?}\n", a.export_subjects));
        for e in &a.export {
            s.push_str(&format!("audit.export={e:?}\n"));
        }
        // Only when set, so a configuration that names none keeps its digest.
        if a.export_outage_secs != DEFAULT_EXPORT_OUTAGE_SECS {
            s.push_str(&format!("audit.export_outage_secs={}\n", a.export_outage_secs));
        }
        if let Some(mb) = a.export_unsent_max_mb {
            s.push_str(&format!("audit.export_unsent_max_mb={mb}\n"));
        }
        if a.beacon_interval_secs != DEFAULT_BEACON_INTERVAL_SECS {
            s.push_str(&format!("audit.beacon_interval_secs={}\n", a.beacon_interval_secs));
        }
        if a.rotation_interval_secs != DEFAULT_ROTATION_INTERVAL_SECS {
            s.push_str(&format!("audit.rotation_interval_secs={}\n", a.rotation_interval_secs));
        }
        if a.subjects_per_tenant != engram_audit::DEFAULT_SUBJECTS_PER_TENANT {
            s.push_str(&format!("audit.subjects_per_tenant={}\n", a.subjects_per_tenant));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On a platform where this build cannot check who reads a file
    /// (`UNLOCK_FILE_ACCESS_CHECKED` false: neither Unix nor Windows), every
    /// file of unlock material is as unchecked as the unlock file — a
    /// passphrase file, a share file — and the production profile refuses
    /// each by its setting's name. Unlock material that is not a file is not
    /// this refusal's, and where files are checked nothing is.
    #[test]
    fn every_file_of_unlock_material_is_refused_where_its_readers_are_not_checked() {
        let file = |p: &str| Reference::File(PathBuf::from(p));
        let bao = || Reference::Bao {
            path: "secret/data/engram".into(),
            field: "share".into(),
            slot: BaoSlot::default(),
        };
        for (unlock, setting) in [
            (UnlockSetting::File(PathBuf::from("/run/engram/unlock")), "keys.unlock_file"),
            (UnlockSetting::Passphrase(file("/run/engram/passphrase")), "keys.unlock_passphrase"),
            (UnlockSetting::Shares(vec![bao(), file("/run/engram/share-2")]), "keys.unlock_shares"),
        ] {
            let refused = unlock_file_unchecked(&unlock, false);
            assert!(
                refused.is_some_and(|s| s.starts_with(setting)),
                "{setting} read from a file whose readers are not checked was not refused by its name: {refused:?}"
            );
            assert_eq!(unlock_file_unchecked(&unlock, true), None, "{setting} was refused where files are checked");
        }
        for unlock in [UnlockSetting::Passphrase(bao()), UnlockSetting::Shares(vec![bao(), bao()]), UnlockSetting::Remote] {
            assert_eq!(unlock_file_unchecked(&unlock, false), None, "{unlock:?} reads no file, and was refused as one");
        }
    }
}
