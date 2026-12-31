//! Rendering records for the customer's SIEM: JSON Lines, and RFC 5424
//! syslog carrying the same JSON. Every exported line carries the entry's
//! `seq` and chain hash, so the receiver can detect a gap or a reorder on its
//! own. Rendering is pure; transport lives in the server, downstream of the
//! chain and never authoritative.

use engram_log::Entry;

use crate::record::{AuditEvent, AuditRecord, DdlTarget, Party, Pseudonym};

/// Whether an export names subjects or only their pseudonyms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectExport {
    /// Resolve pseudonyms that still resolve: the SIEM sees who. An erased
    /// subject exports as its pseudonym either way.
    Resolved,
    /// Pseudonyms only: the SIEM sees that two events share an actor, never
    /// who — for regimes where the SIEM is outside the erasure boundary.
    Pseudonymous,
}

/// `s` as a JSON string. A subject, a resource, a label is the client's
/// text, and every character the log's escape writes as an escape
/// ([`engram_observe::is_log_control`]: C0, DEL, C1, the bidirectional
/// controls, the line and paragraph separators) is written as JSON's `\u`
/// escape here, so the one set holds wherever a client's text is written and
/// a receiver still reads the text as it was sent.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if engram_observe::is_log_control(c) => {
                // JSON escapes UTF-16 units: one past the basic plane is
                // written as its surrogate pair.
                for unit in c.encode_utf16(&mut [0; 2]) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One JSON object, no trailing newline.
pub fn json_line(
    e: &Entry,
    rec: &AuditRecord,
    resolve: &dyn Fn(crate::Pseudonym) -> Option<(String, String)>,
    subjects: SubjectExport,
) -> String {
    let mut f: Vec<(&str, String)> = vec![
        ("seq", e.seq.to_string()),
        ("hash", esc(&hex(&e.hash))),
        ("at_ms", rec.at_ms.to_string()),
        ("class", esc(rec.event.class().as_str())),
        ("event", esc(rec.event.name())),
        ("realm", rec.realm.0.to_string()),
    ];
    if let Some(p) = rec.actor {
        f.push(("actor", esc(&p.to_hex())));
        if subjects == SubjectExport::Resolved {
            if let Some((iss, sub)) = resolve(p) {
                f.push(("issuer", esc(&iss)));
                f.push(("subject", esc(&sub)));
            }
        }
    }
    if let Some(c) = rec.connection {
        f.push(("connection", c.to_string()));
    }
    // Only a record standing for more than one event says how many: every
    // other record is one, and exports as it always has.
    if rec.count > 1 {
        f.push(("count", rec.count.to_string()));
    }
    // Only a record reporting a loss says so: events the trail dropped
    // before it, and the record they were dropped since.
    if let Some(d) = rec.dropped {
        f.push(("dropped", d.events.to_string()));
        f.push(("dropped_since", d.since.to_string()));
    }
    match &rec.event {
        AuditEvent::SessionOpened { tls, origin, source } => {
            f.push(("tls", tls.to_string()));
            if let Some(origin) = origin {
                f.push(("origin", esc(origin)));
            }
            source_of(&mut f, source, resolve, subjects);
        }
        AuditEvent::SessionClosed => {}
        // Only a refusal naming its cause says it: one recorded before
        // refusals named theirs exports as it always has.
        AuditEvent::TlsRefused { cause } => {
            if let Some(cause) = cause {
                f.push(("cause", esc(cause)));
            }
        }
        AuditEvent::AuthSucceeded {
            method,
            metadata_not_taken,
        } => {
            f.push(("method", esc(method)));
            // Only a logon that lost metadata entries says how many.
            if *metadata_not_taken > 0 {
                f.push(("metadata_not_taken", metadata_not_taken.to_string()));
            }
        }
        AuditEvent::AuthFailed {
            scheme,
            reason,
            source,
            claimed,
        } => {
            f.push(("scheme", esc(scheme)));
            f.push(("reason", esc(reason)));
            source_of(&mut f, source, resolve, subjects);
            claimed_by(&mut f, claimed, resolve, subjects);
        }
        AuditEvent::LoginThrottled {
            refusals,
            source,
            claimed,
        } => {
            f.push(("refusals", refusals.to_string()));
            source_of(&mut f, source, resolve, subjects);
            claimed_by(&mut f, claimed, resolve, subjects);
        }
        AuditEvent::Denied {
            action,
            resource,
            statement,
        } => {
            f.push(("action", esc(action)));
            f.push(("resource", esc(&resource.0)));
            f.push(("statement", esc(&hex(&statement.0))));
        }
        AuditEvent::RateLimited { bucket, refusals } => {
            f.push(("bucket", esc(bucket)));
            f.push(("refusals", refusals.to_string()));
        }
        AuditEvent::Ddl {
            command,
            statement,
            target,
        } => {
            f.push(("command", esc(command)));
            f.push(("statement", esc(&hex(&statement.0))));
            if let Some(t) = target {
                target_of(&mut f, t, resolve, subjects);
            }
        }
        AuditEvent::Key {
            op,
            key_realm,
            namespace,
            column_key,
            reference,
            values_deleted,
            epoch,
        } => {
            f.push(("op", esc(op)));
            f.push(("key_realm", key_realm.0.to_string()));
            if let Some(ns) = namespace {
                f.push(("namespace", ns.0.to_string()));
            }
            // Only a column key's record names the key, only a refusal for
            // unavailable keys the reference its client was told — in the
            // hex the client and the server's log line spell it in — and
            // only a column key's drop, a statement's or one the server's
            // next start goes on with, and a start's deletion of shredded
            // values, the values left in the clear that it deletes.
            if let Some(k) = column_key {
                f.push(("column_key", esc(&k.0)));
            }
            if let Some(r) = reference {
                f.push(("reference", esc(&hex(r))));
            }
            if let Some(n) = values_deleted {
                f.push(("values_deleted", n.to_string()));
            }
            f.push(("epoch", epoch.to_string()));
        }
        AuditEvent::Config {
            source,
            digest,
            weakened,
            inputs,
        } => {
            f.push(("source", esc(source)));
            f.push(("digest", esc(digest)));
            let w: Vec<String> = weakened.iter().map(|x| esc(x)).collect();
            f.push(("weakened", format!("[{}]", w.join(","))));
            // Only a record naming inputs says so, each by name.
            if !inputs.is_empty() {
                let i: Vec<String> = inputs.iter().map(|(n, d)| format!("{}:{}", esc(n), esc(d))).collect();
                f.push(("inputs", format!("{{{}}}", i.join(","))));
            }
        }
        AuditEvent::Privileged { op, target } => {
            f.push(("op", esc(op)));
            if let Some(target) = target {
                f.push(("target", esc(&target.0)));
            }
        }
        AuditEvent::DataAccess {
            property,
            rows,
            statement,
        } => {
            f.push(("property", esc(&property.0)));
            f.push(("rows", rows.to_string()));
            f.push(("statement", esc(&hex(&statement.0))));
        }
        AuditEvent::Export(x) => {
            let crate::record::ExportAccess {
                graph,
                label,
                rows,
                to,
                decrypted,
                statement,
            } = &**x;
            f.push(("graph", esc(&graph.0)));
            f.push(("label", esc(&label.0)));
            f.push(("rows", rows.to_string()));
            f.push(("to", esc(to)));
            let d: Vec<String> = decrypted.iter().map(|p| esc(&p.0)).collect();
            f.push(("decrypted", format!("[{}]", d.join(","))));
            f.push(("statement", esc(&hex(&statement.0))));
        }
        AuditEvent::Import(x) => {
            f.push(("graph", esc(&x.graph.0)));
            f.push(("file", esc(&x.file)));
            for (name, n) in [
                ("openings", x.openings),
                ("bytes", x.bytes),
                ("records", x.records),
                ("left_out", x.left_out),
                ("same_headers", x.same_headers),
            ] {
                f.push((name, n.to_string()));
            }
            f.push(("ended", esc(&x.ended)));
            f.push(("statement", esc(&hex(&x.statement.0))));
        }
        AuditEvent::Rotated { below } => f.push(("below", below.to_string())),
        AuditEvent::Erased { pseudonym } => f.push(("pseudonym", esc(&pseudonym.to_hex()))),
        AuditEvent::LegalHold { realm, on } => {
            f.push(("held_realm", realm.0.to_string()));
            f.push(("on", on.to_string()));
        }
        AuditEvent::Quarantined {
            file,
            broken,
            last_good_hash,
            resumes_at,
            missing,
        } => {
            f.push(("file", esc(file)));
            // Only a quarantine of a missing chain says so: one of a chain
            // that was there exports as it always has.
            if *missing {
                f.push(("missing", "true".into()));
            }
            if let Some((seq, offset)) = broken {
                f.push(("broken_seq", seq.to_string()));
                f.push(("broken_offset", offset.to_string()));
            }
            f.push(("last_good_hash", esc(&hex(last_good_hash))));
            f.push(("resumes_at", resumes_at.to_string()));
        }
        AuditEvent::ExportOutage {
            target,
            out_ms,
            recovered,
        } => {
            f.push(("export_target", target.to_string()));
            f.push(("out_ms", out_ms.to_string()));
            f.push(("recovered", recovered.to_string()));
        }
        AuditEvent::ExportLost { target, from, below } => {
            f.push(("export_target", target.to_string()));
            f.push(("from", from.to_string()));
            f.push(("below", below.to_string()));
        }
        AuditEvent::NumbersSkipped { from, below } => {
            f.push(("from", from.to_string()));
            f.push(("below", below.to_string()));
        }
        AuditEvent::PartiesLetGo { sessions, logins } => {
            f.push(("sessions", sessions.to_string()));
            f.push(("logins", logins.to_string()));
        }
    }
    let body: Vec<String> = f.into_iter().map(|(k, v)| format!("{}:{v}", esc(k))).collect();
    format!("{{{}}}", body.join(","))
}

/// Who resolves a pseudonym, as [`json_line`] is handed it.
type Resolve<'a> = &'a dyn Fn(Pseudonym) -> Option<(String, String)>;

/// The source an event names (remediation plan M31): its pseudonym as
/// `source`, and, where the export resolves subjects and the table still
/// holds it, its address as `source_address`. Only where there is one.
fn source_of(f: &mut Vec<(&str, String)>, source: &Option<Party>, resolve: Resolve<'_>, subjects: SubjectExport) {
    let Some(p) = source.as_ref().and_then(Party::pseudonym) else {
        return;
    };
    f.push(("source", esc(&p.to_hex())));
    if subjects == SubjectExport::Resolved {
        if let Some((_, address)) = resolve(p) {
            f.push(("source_address", esc(&address)));
        }
    }
}

/// The principal an event names as claimed: its pseudonym as `claimed`,
/// and, resolved, its issuer and subject as `claimed_issuer` and
/// `claimed_subject` — as an actor is exported.
fn claimed_by(f: &mut Vec<(&str, String)>, claimed: &Option<Party>, resolve: Resolve<'_>, subjects: SubjectExport) {
    let Some(p) = claimed.as_ref().and_then(Party::pseudonym) else {
        return;
    };
    f.push(("claimed", esc(&p.to_hex())));
    if subjects == SubjectExport::Resolved {
        if let Some((issuer, subject)) = resolve(p) {
            f.push(("claimed_issuer", esc(&issuer)));
            f.push(("claimed_subject", esc(&subject)));
        }
    }
}

/// What a DDL record acted on (remediation plan L13), each field only where
/// it names one: `role` and `role_realm`, `effect`, `action` and `resource`,
/// `condition` and `valid_until_ms`; `target_realm` — the realm acted on,
/// apart from the `realm` the record is filed under — `namespace`,
/// `organisation` and `org_issuer`, `column_key` and `property`; and the
/// grantee's pseudonym as `grantee` — resolved, where the export resolves
/// subjects and the table still holds it, as `grantee_issuer` and
/// `grantee_subject`, as an actor is exported.
fn target_of(f: &mut Vec<(&str, String)>, t: &DdlTarget, resolve: Resolve<'_>, subjects: SubjectExport) {
    if let Some(role) = &t.role {
        f.push(("role", esc(&role.0)));
    }
    if let Some(r) = t.role_realm {
        f.push(("role_realm", r.0.to_string()));
    }
    if let Some(effect) = &t.effect {
        f.push(("effect", esc(effect)));
    }
    if let Some(action) = &t.action {
        f.push(("action", esc(action)));
    }
    if let Some(resource) = &t.resource {
        f.push(("resource", esc(&resource.0)));
    }
    if let Some(condition) = &t.condition {
        f.push(("condition", esc(condition)));
    }
    if let Some(ms) = t.valid_until_ms {
        f.push(("valid_until_ms", ms.to_string()));
    }
    if let Some(r) = t.realm {
        f.push(("target_realm", r.0.to_string()));
    }
    if let Some(ns) = t.namespace {
        f.push(("namespace", ns.0.to_string()));
    }
    if let Some(org) = &t.organisation {
        f.push(("organisation", esc(&org.0)));
    }
    if let Some(issuer) = &t.org_issuer {
        f.push(("org_issuer", esc(issuer)));
    }
    if let Some(key) = &t.column_key {
        f.push(("column_key", esc(&key.0)));
    }
    if let Some(property) = &t.property {
        f.push(("property", esc(&property.0)));
    }
    let Some(p) = t.grantee.as_ref().and_then(Party::pseudonym) else {
        return;
    };
    f.push(("grantee", esc(&p.to_hex())));
    if subjects == SubjectExport::Resolved {
        if let Some((issuer, subject)) = resolve(p) {
            f.push(("grantee_issuer", esc(&issuer)));
            f.push(("grantee_subject", esc(&subject)));
        }
    }
}

/// RFC 3339 UTC from Unix milliseconds — civil-from-days, no calendar crate.
pub fn rfc3339(ms: u64) -> String {
    let secs = ms / 1000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        ms % 1000
    )
}

/// An RFC 5424 message carrying `json`: facility 13 (log audit), severity
/// notice, or warning for a refusal and for a loss — a record reporting
/// events dropped before it, an export outage, or parties the subject table
/// let go. A statement refused because its realm's keys are unavailable —
/// the `key` record with the `op` `unavailable` — is a refusal (the owner's
/// decision of 2026-10-17). The octet-counted
/// framing of RFC 6587 is applied, so the stream is unambiguous whatever the
/// JSON contains.
pub fn syslog_frame(rec: &AuditRecord, json: &str, hostname: &str, procid: u32) -> String {
    let refusal = matches!(
        rec.event,
        AuditEvent::AuthFailed { .. }
            | AuditEvent::TlsRefused { .. }
            | AuditEvent::LoginThrottled { .. }
            | AuditEvent::Denied { .. }
            | AuditEvent::RateLimited { .. }
    ) || matches!(&rec.event, AuditEvent::Key { op, .. } if op == "unavailable");
    let loss = rec.dropped.is_some()
        || matches!(
            rec.event,
            AuditEvent::ExportOutage { recovered: false, .. }
                | AuditEvent::ExportLost { .. }
                | AuditEvent::PartiesLetGo { .. }
        );
    let severity = if refusal || loss { 4 } else { 5 };
    let pri = 13 * 8 + severity;
    let host: String = hostname
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(255)
        .collect();
    let host = if host.is_empty() { "-".to_string() } else { host };
    let msg = format!(
        "<{pri}>1 {} {host} engram {procid} {} - {json}",
        rfc3339(rec.at_ms),
        rec.event.name()
    );
    format!("{} {msg}", msg.len())
}
