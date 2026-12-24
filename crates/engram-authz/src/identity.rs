//! Who is asking: principals, the credentials that prove one, and a verified
//! client certificate as data.

use std::collections::{BTreeMap, BTreeSet};

use engram_key::Realm;

/// A verified client certificate, as DATA — how a TLS peer's identity crosses
/// from the transport into the sans-io layers. The transport verified it
/// against the configured authority; nothing here parses or trusts X.509.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCert {
    /// The subject, as an RFC 4514 distinguished name.
    pub subject_dn: String,
    /// Every URI subject-alternative name — where a SPIFFE ID lives.
    pub san_uris: Vec<String>,
    /// SHA-256 of the certificate's SubjectPublicKeyInfo: the key's identity,
    /// stable across reissues of a certificate for the same key.
    pub spki_sha256: [u8; 32],
    /// SHA-256 of the SubjectPublicKeyInfo of the configured authority its
    /// chain verified to — which of the server's roots vouched for it — or
    /// `None` where the transport could not name one, and then nothing
    /// steps its principal up, whatever `administrative` says.
    pub root_spki_sha256: Option<[u8; 32]>,
    /// Whether that root is an ADMINISTRATIVE authority's (the server's
    /// `[tls] admin_client_ca`): only then does a binding's `strong` step
    /// its principal up (remediation plan M2). Any authority the server
    /// trusts can mint a certificate naming any identity, so a certificate
    /// from a workload authority that names an administrator is not one.
    pub administrative: bool,
    /// The last instant its chain is valid at, in Unix milliseconds: the end
    /// of the last second of the earliest notAfter among the certificate and
    /// the intermediates it verified through. A principal it authenticates
    /// expires after it, so its session ends there (remediation plan L1).
    /// `None` where the transport named none, and nothing expires it.
    pub not_after_ms: Option<u64>,
    /// The certificate, then each intermediate it verified through, as a
    /// revocation list names them: what the server asks of the lists it
    /// serves now, at each statement of the session (remediation plan L1).
    pub chain_serials: Vec<CertSerial>,
}

/// A certificate as a revocation list names it: its issuer's distinguished
/// name and its serial number, each as the certificate carries them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CertSerial {
    /// The issuer's name, as the DER inside its `SEQUENCE`.
    pub issuer: Vec<u8>,
    /// The serial number, as the big-endian two's complement of its DER
    /// `INTEGER`.
    pub serial: Vec<u8>,
}

impl PeerCert {
    /// The SPIFFE ID the certificate carries, if it carries one — workload
    /// identity from SPIRE or a service mesh, with no password anywhere.
    pub fn spiffe_id(&self) -> Option<&str> {
        self.san_uris
            .iter()
            .map(String::as_str)
            .find(|u| u.starts_with("spiffe://"))
    }
}

/// How a principal authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthMethod {
    /// A local account's password — bootstrap and emergency administration.
    Local,
    /// A verified client certificate.
    Certificate,
    /// An OpenID Connect token.
    Oidc,
    /// The one-shot bootstrap token.
    Bootstrap,
}

/// What a client presents. Borrowed: the transport owns the bytes, and holds
/// them in memory that is overwritten when it is dropped.
#[derive(Clone, Copy)]
pub enum Credentials<'a> {
    /// Nothing — refused wherever authentication is on.
    None,
    /// A principal name and a password (Bolt's `basic` scheme).
    Basic {
        /// Who.
        principal: &'a str,
        /// The password.
        password: &'a str,
    },
    /// A bearer token (Bolt's `bearer` scheme).
    Bearer {
        /// The token.
        token: &'a str,
    },
    /// The client certificate the transport verified.
    Certificate(&'a PeerCert),
}

impl std::fmt::Debug for Credentials<'_> {
    /// Names the scheme, never the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Credentials::None => f.write_str("Credentials::None"),
            Credentials::Basic { principal, .. } => {
                write!(f, "Credentials::Basic {{ principal: {principal:?}, password: <redacted> }}")
            }
            Credentials::Bearer { .. } => f.write_str("Credentials::Bearer { token: <redacted> }"),
            Credentials::Certificate(c) => write!(f, "Credentials::Certificate({:?})", c.subject_dn),
        }
    }
}

impl Credentials<'_> {
    /// The scheme's name, for dispatch and the audit record.
    pub fn scheme(&self) -> &'static str {
        match self {
            Credentials::None => "none",
            Credentials::Basic { .. } => "basic",
            Credentials::Bearer { .. } => "bearer",
            Credentials::Certificate(_) => "certificate",
        }
    }

    /// The name a password is presented under, before anything verified it.
    /// Never an identity. Login throttling keys on
    /// [`crate::Authenticator::claimed`], whose default this is: a token's
    /// authenticator claims the issuer and subject the token names instead,
    /// which this does not read.
    pub fn claimed(&self) -> Option<&str> {
        match self {
            Credentials::Basic { principal, .. } => Some(principal),
            _ => None,
        }
    }
}

/// [`Credentials`] that own what they carry: for a verification that runs
/// after the message that carried them is gone, on a thread of its own
/// (remediation plan H11). A password or token is overwritten when this is
/// dropped.
pub enum OwnedCredentials {
    /// Nothing.
    None,
    /// A principal name and a password.
    Basic {
        /// Who.
        principal: String,
        /// The password.
        password: zeroize::Zeroizing<String>,
    },
    /// A bearer token.
    Bearer {
        /// The token.
        token: zeroize::Zeroizing<String>,
    },
    /// The client certificate the transport verified.
    Certificate(PeerCert),
}

impl OwnedCredentials {
    /// The credentials, borrowed, as an authenticator takes them.
    pub fn borrow(&self) -> Credentials<'_> {
        match self {
            OwnedCredentials::None => Credentials::None,
            OwnedCredentials::Basic { principal, password } => Credentials::Basic {
                principal,
                password,
            },
            OwnedCredentials::Bearer { token } => Credentials::Bearer { token },
            OwnedCredentials::Certificate(c) => Credentials::Certificate(c),
        }
    }
}

impl From<&Credentials<'_>> for OwnedCredentials {
    fn from(c: &Credentials<'_>) -> Self {
        match *c {
            Credentials::None => OwnedCredentials::None,
            Credentials::Basic { principal, password } => OwnedCredentials::Basic {
                principal: principal.to_string(),
                password: zeroize::Zeroizing::new(password.to_string()),
            },
            Credentials::Bearer { token } => OwnedCredentials::Bearer {
                token: zeroize::Zeroizing::new(token.to_string()),
            },
            Credentials::Certificate(c) => OwnedCredentials::Certificate(c.clone()),
        }
    }
}

impl std::fmt::Debug for OwnedCredentials {
    /// Names the scheme, never the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.borrow().fmt(f)
    }
}

/// An authenticated identity.
///
/// Built by an [`crate::Authenticator`] from credentials it verified — "given,
/// not claimed", the discipline `SystemWriteCap` sets. A session holds the
/// principal its authenticator returned and nothing else can supply one: no
/// client input is ever turned into a `Principal` except by verifying it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    subject: String,
    issuer: String,
    realms: BTreeSet<Realm>,
    org: Option<String>,
    roles: BTreeSet<String>,
    attrs: BTreeMap<String, BTreeSet<String>>,
    authenticated_at_ms: u64,
    /// As [`PrincipalParts::issued_at_unknown`].
    issued_at_unknown: bool,
    expires_at_ms: Option<u64>,
    method: AuthMethod,
    strong: bool,
    /// Whether its authenticator handed it attributes past the bounds below,
    /// which were cut to fit. Such a principal compiles no policy: a
    /// condition decided on part of an attribute could answer True or False
    /// where the whole says Unknown (decision D16).
    attrs_over_bounds: bool,
    /// As [`PrincipalParts::metadata_not_taken`].
    metadata_not_taken: u32,
}

/// Everything a principal is made of, for an authenticator to fill in.
#[derive(Debug, Clone, Default)]
pub struct PrincipalParts {
    /// The subject, unique within its issuer.
    pub subject: String,
    /// Who vouched for it: `local`, `cert`, or an OIDC issuer URL.
    pub issuer: String,
    /// The realms the identity belongs to — decided by the SERVER (an org
    /// binding, an account, a certificate binding), never read from a claim.
    pub realms: BTreeSet<Realm>,
    /// The organisation a single sign-on token named, as it named it; `None`
    /// for every other identity. Kept so a session's realm is its
    /// organisation's binding at each statement, not only at its LOGON: a
    /// compiled policy reads the realm from the catalogue's binding for it
    /// ([`crate::SessionPolicy::compile`]), so `UNBIND ORG` and a rebinding
    /// reach sessions already open.
    pub org: Option<String>,
    /// Role names the authenticator vouches for.
    pub roles: BTreeSet<String>,
    /// Attributes for grant conditions, each possibly multi-valued.
    pub attrs: BTreeMap<String, BTreeSet<String>>,
    /// When the credential was verified.
    pub authenticated_at_ms: u64,
    /// Whether the credential named no time it was issued — a token without
    /// `iat` — so `authenticated_at_ms` is only when it was presented. A
    /// session revocation cannot tell such a credential from one issued
    /// before it, so any revocation of its subject refuses it (remediation
    /// plan L2). `false` for every credential verified as it is presented.
    pub issued_at_unknown: bool,
    /// When the credential stops being valid; `None` for one that does not
    /// expire by itself (a local password). A certificate's is its chain's
    /// notAfter.
    pub expires_at_ms: Option<u64>,
    /// How.
    pub method: Option<AuthMethod>,
    /// Whether the authentication was STRONG — a second factor, or a
    /// certificate from an administrative authority. Administrative statements
    /// require it (step-up).
    pub strong: bool,
    /// How many entries of the credential's metadata the authenticator left
    /// out of `attrs` — past what it takes, or unreadable — rather than
    /// refusing the credential: 0 for one that left none out, and for every
    /// credential that carries none. A count only, never which entries.
    pub metadata_not_taken: u32,
}

/// The attributes a principal may carry are bounded, so a token cannot make a
/// session's policy compile expensive: at most this many attributes...
pub const MAX_ATTRS: usize = 64;
/// ...each with at most this many values...
pub const MAX_ATTR_VALUES: usize = 64;
/// ...each at most this many bytes.
pub const MAX_ATTR_BYTES: usize = 256;

impl Principal {
    /// Assemble a principal. For authenticators: attribute sets beyond the
    /// bounds above are cut to fit, so a principal's memory is bounded, and
    /// the principal is marked ([`Principal::attrs_over_bounds`]) — its
    /// session's policy then refuses to compile, and the LOGON is refused,
    /// rather than a grant's condition being decided on part of an attribute.
    pub fn new(parts: PrincipalParts) -> Principal {
        let attrs_over_bounds = parts.attrs.len() > MAX_ATTRS
            || parts.attrs.iter().any(|(k, vs)| {
                k.len() > MAX_ATTR_BYTES || vs.len() > MAX_ATTR_VALUES || vs.iter().any(|v| v.len() > MAX_ATTR_BYTES)
            });
        let attrs = parts
            .attrs
            .into_iter()
            .filter(|(k, _)| k.len() <= MAX_ATTR_BYTES)
            .take(MAX_ATTRS)
            .map(|(k, vs)| {
                let vs = vs
                    .into_iter()
                    .filter(|v| v.len() <= MAX_ATTR_BYTES)
                    .take(MAX_ATTR_VALUES)
                    .collect();
                (k, vs)
            })
            .collect();
        Principal {
            subject: parts.subject,
            issuer: parts.issuer,
            realms: parts.realms,
            org: parts.org,
            roles: parts.roles,
            attrs,
            authenticated_at_ms: parts.authenticated_at_ms,
            issued_at_unknown: parts.issued_at_unknown,
            expires_at_ms: parts.expires_at_ms,
            method: parts.method.unwrap_or(AuthMethod::Local),
            strong: parts.strong,
            attrs_over_bounds,
            metadata_not_taken: parts.metadata_not_taken,
        }
    }

    /// Whether its authenticator handed it more attributes, more values of
    /// one, or a longer name or value than the bounds above take — cut to
    /// fit, and so never to be decided on.
    pub fn attrs_over_bounds(&self) -> bool {
        self.attrs_over_bounds
    }

    /// How many entries of its credential's metadata its authenticator left
    /// out of its attributes rather than refusing the credential — for its
    /// logon's audit record, which says how many and never which.
    pub fn metadata_not_taken(&self) -> u32 {
        self.metadata_not_taken
    }

    /// The subject.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The issuer.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The realms the principal belongs to, as its authenticator found them.
    /// For a single sign-on identity that is its organisation's binding when
    /// it logged on; its session's policy re-reads the binding
    /// ([`crate::SessionPolicy::realms`]).
    pub fn realms(&self) -> &BTreeSet<Realm> {
        &self.realms
    }

    /// The organisation its single sign-on token named, if it is one.
    pub fn org(&self) -> Option<&str> {
        self.org.as_deref()
    }

    /// The role names its authenticator vouched for.
    pub fn roles(&self) -> &BTreeSet<String> {
        &self.roles
    }

    /// Attribute `key`'s values, if it has any.
    pub fn attr(&self, key: &str) -> Option<&BTreeSet<String>> {
        self.attrs.get(key)
    }

    /// When it authenticated.
    pub fn authenticated_at_ms(&self) -> u64 {
        self.authenticated_at_ms
    }

    /// Whether its credential named no time it was issued
    /// ([`PrincipalParts::issued_at_unknown`]).
    pub fn issued_at_unknown(&self) -> bool {
        self.issued_at_unknown
    }

    /// When its credential expires, if it does.
    pub fn expires_at_ms(&self) -> Option<u64> {
        self.expires_at_ms
    }

    /// How it authenticated.
    pub fn method(&self) -> AuthMethod {
        self.method
    }

    /// Whether it stepped up.
    pub fn is_strong(&self) -> bool {
        self.strong
    }

    /// Whether the credential has expired at `now_ms`.
    pub fn expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|e| now_ms >= e)
    }

    /// The identity key: `(issuer, subject)`. The same subject from two
    /// issuers is two identities.
    pub fn key(&self) -> (&str, &str) {
        (&self.issuer, &self.subject)
    }
}
