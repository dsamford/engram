//! Which procedures a session's rights let it call: what `SHOW PROCEDURES`
//! lists to it, so that it is told of no other.

use std::collections::BTreeSet;
use std::sync::Arc;

use engram_authz::{Action, AdminRight, Resource, SessionPolicy};
use engram_key::{Namespace, Realm};
use engram_proc::{CATALOG, ProcMode, ProcedureSignature, PropertyReads, Scope};

/// The function that does for one text what [`EMBED_BATCH`] does for a list,
/// and is held to a deny on it.
pub(super) const EMBED: &str = "ai.text.embed";
pub(super) const EMBED_BATCH: &str = "ai.text.embedbatch";

/// Procedures, each by its lower-case name in the catalogue.
pub(super) type Names = Arc<BTreeSet<&'static str>>;

/// Whether a session under `policy` on the graph `(realm, ns)` may call `sig`:
/// every need `BoltServer::authorize` asks for a call of it, at once, with
/// nothing recorded and nothing refused. `authorize` decides the call and says
/// why; a build with debug assertions holds the two to one answer at each call
/// it decides.
pub(super) fn may_call(policy: &SessionPolicy, realm: Realm, ns: Namespace, sig: &ProcedureSignature) -> bool {
    let graph = Resource::Namespace(realm, ns);
    if policy.denied_by(Action::Execute, &Resource::Procedure(sig.name.to_string())).is_some() {
        return false;
    }
    // What a few need beside what their mode does.
    let its_own = match sig.name {
        "engram.export.file" => policy.may(Action::Export, &graph),
        "engram.load.csv" => policy.may(Action::Import, &graph),
        "engram.identity.adopt" => policy.has_right(AdminRight::TenantSchema(realm)),
        name if name.starts_with("engram.follower.") => policy.may_replay(realm),
        _ => true,
    };
    its_own
        && match (sig.scope, sig.mode) {
            (Scope::Server, _) => policy.has_right(AdminRight::ManageConfiguration),
            (Scope::Graph, ProcMode::Write) if sig.properties == PropertyReads::AsItsClause => {
                super::WriteNeed::Write.holds(policy, realm, ns)
            }
            (Scope::Graph, ProcMode::Write) => policy.may(Action::Write, &graph),
            (Scope::Graph, ProcMode::SchemaWrite) => policy.may(Action::SchemaWrite, &graph),
            (Scope::Graph, ProcMode::Read | ProcMode::Dbms) => {
                policy.may(Action::Read, &graph) || policy.may_read_ns(realm, ns)
            }
        }
}

/// Every procedure a session under `policy` may call on the graph `(realm, ns)`.
pub(super) fn named(policy: &SessionPolicy, realm: Realm, ns: Namespace) -> Names {
    Arc::new(CATALOG.iter().filter(|sig| may_call(policy, realm, ns, sig)).map(|sig| sig.name).collect())
}
