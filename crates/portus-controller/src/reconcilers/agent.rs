//! Agent reconciler: a logical agent that workloads (pods, by their service
//! account) may be, registered with an IdentityProvider.
//!
//! An accepted, enabled Agent goes to portus-idp, which then issues it
//! tokens (service-account login, client credentials, token exchange). A
//! disabled Agent, or one its IdentityProvider no longer allows, stays in the
//! store as denied: portus-idp stops issuing for it and the data planes
//! refuse its live tokens (`IssuerKeys.denied_subjects`). Deleting an Agent
//! stops new tokens; the ones it holds run out within `tokenTTL`.

use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, Time};
use kube::api::Api;
use kube::runtime::controller::Action;
use portus_types::idp::{Agent, Delegation};

use super::identity_provider::{client_allowed, parse_gateway_duration, registration_status};
use super::{ReconcileContext, ReconcileError};
use crate::idp_types::{Agent as AgentResource, AgentSpec};
use crate::status;
use crate::store::{AgentState, ConfigStore, NamespacedName};

pub const DEFAULT_TOKEN_TTL: u64 = 300;
pub const MAX_TOKEN_TTL: u64 = 3600;
pub const MAX_DEPTH: u32 = 5;

/// `agent:<namespace>/<name>`: the agent's subject in tokens.
pub fn agent_id(namespace: &str, name: &str) -> String {
    format!("agent:{namespace}/{name}")
}

/// A DNS-1123 label, as Kubernetes names service accounts.
pub(crate) fn dns_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && !s.starts_with(['-', '.'])
        && !s.ends_with(['-', '.'])
}

/// An audience: an absolute URI without a fragment, or another Agent's id.
fn valid_audience(a: &str) -> Result<(), String> {
    if let Some(rest) = a.strip_prefix("agent:") {
        return match rest.split_once('/') {
            Some((ns, name)) if dns_label(ns) && dns_label(name) => Ok(()),
            _ => Err(format!("audience {a:?} must be agent:<namespace>/<name>")),
        };
    }
    let host = a.split_once("://").filter(|(scheme, _)| !scheme.is_empty() && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))).map(|(_, rest)| rest.split(['/', '?']).next().unwrap_or_default());
    if a.contains('#') || a.chars().any(|c| c.is_whitespace() || c.is_control()) || host.is_none_or(str::is_empty) {
        return Err(format!("audience {a:?} must be an absolute URI without a fragment, or agent:<namespace>/<name>"));
    }
    Ok(())
}

/// `revokedBefore` as unix seconds, rounded up: a certificate whose
/// NotBefore (whole seconds) is earlier is refused.
fn cutoff_secs(v: &str) -> Result<u64, String> {
    let t: k8s_openapi::jiff::Timestamp = v.parse().map_err(|_| format!("workloads: revokedBefore {v:?} is not an RFC 3339 time such as 2026-12-12T20:31:00Z"))?;
    let secs = t.as_second() + i64::from(t.subsec_nanosecond() > 0);
    u64::try_from(secs).map_err(|_| format!("workloads: revokedBefore {v:?} is before 1970"))
}

/// The path of a well-formed SPIFFE id (`spiffe://<trust domain>/<path>`):
/// a lowercase trust domain and non-empty path segments, none `.` or `..`.
pub(crate) fn spiffe_path(id: &str) -> Option<&str> {
    let (domain, path) = id.strip_prefix("spiffe://")?.split_once('/')?;
    let domain_ok = !domain.is_empty() && domain.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._".contains(&b));
    let path_ok = path.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b) || b == b'/');
    (domain_ok && path_ok && id.len() <= 2048).then_some(path)
}

/// Whether a well-formed SPIFFE id is a workload of `namespace`:
/// `spiffe://<trust domain>/ns/<namespace>/<more>`.
fn in_namespace(id: &str, namespace: &str) -> bool {
    spiffe_path(id).is_some_and(|p| p.strip_prefix("ns/").and_then(|p| p.strip_prefix(namespace)).is_some_and(|t| t.len() > 1 && t.starts_with('/')))
}

/// A SPIFFE id an Agent in `namespace` may list. Under `/ns/` it must be its
/// own namespace's: the rule service accounts follow, an Agent speaks only for
/// workloads of its own namespace. Any other path is admitted here and must
/// then fall under a prefix its IdentityProvider grants the namespace
/// (`workloadCertificates.spiffeIDPrefixes`, checked in `decide`).
fn valid_spiffe_id(id: &str, namespace: &str) -> Result<String, String> {
    let bad = || format!("workloads: {id:?} is not a SPIFFE id under spiffe://<trust domain>/ns/{namespace}/ or outside /ns/");
    let path = spiffe_path(id).ok_or_else(bad)?;
    if (path == "ns" || path.starts_with("ns/")) && !in_namespace(id, namespace) {
        return Err(bad());
    }
    Ok(id.to_string())
}

/// The spec, checked, as portus-idp will see it, with its IdentityProvider.
pub fn validate(spec: &AgentSpec, namespace: &str, name: &str) -> Result<(NamespacedName, Agent), String> {
    let r = &spec.identity_provider_ref;
    if r.name.is_empty() {
        return Err("identityProviderRef.name is empty".into());
    }
    if spec.workloads.is_empty() {
        return Err("workloads must name at least one service account or SPIFFE id".into());
    }
    let mut service_accounts = Vec::new();
    let mut spiffe_ids = Vec::new();
    let mut revoked_before = std::collections::BTreeMap::new();
    for w in &spec.workloads {
        match (&w.service_account, &w.spiffe_id) {
            (Some(_), None) if w.revoked_before.is_some() => {
                return Err("workloads: revokedBefore applies to spiffeID workloads (service-account tokens are short-lived and bound to their pod)".into())
            }
            (Some(sa), None) if dns_label(sa) => service_accounts.push(format!("{namespace}/{sa}")),
            (Some(sa), None) => return Err(format!("workloads: {sa:?} is not a service account name")),
            (None, Some(id)) => {
                let id = valid_spiffe_id(id, namespace)?;
                if let Some(t) = w.revoked_before.as_deref() {
                    let cutoff = cutoff_secs(t)?;
                    let at = revoked_before.entry(id.clone()).or_insert(cutoff);
                    *at = (*at).max(cutoff);
                }
                spiffe_ids.push(id);
            }
            _ => return Err("workloads: each entry names exactly one of serviceAccount and spiffeID".into()),
        }
    }
    service_accounts.sort();
    service_accounts.dedup();
    spiffe_ids.sort();
    spiffe_ids.dedup();
    if spec.audiences.is_empty() {
        return Err("audiences must name at least one resource".into());
    }
    for a in &spec.audiences {
        valid_audience(a)?;
    }
    if let Some(t) = spec.tools.iter().find(|t| t.is_empty() || t.chars().any(char::is_whitespace)) {
        return Err(format!("tools: {t:?} is not a tool name or prefix.*"));
    }
    let token_ttl_secs = match spec.token_ttl.as_deref() {
        None => DEFAULT_TOKEN_TTL,
        Some(v) => {
            let secs = parse_gateway_duration(v).ok_or_else(|| format!("tokenTTL {v:?} is not a duration such as 5m"))? / 1000;
            if secs == 0 || secs > MAX_TOKEN_TTL {
                return Err(format!("tokenTTL must be between 1s and {MAX_TOKEN_TTL}s"));
            }
            secs
        }
    };
    let delegation = match spec.delegation.as_ref().filter(|d| d.enabled) {
        None => None,
        Some(d) => {
            let max_depth = d.max_depth.unwrap_or(1);
            if max_depth == 0 || max_depth > MAX_DEPTH {
                return Err(format!("delegation.maxDepth must be between 1 and {MAX_DEPTH}"));
            }
            if let Some(s) = d.max_scopes.iter().find(|s| s.is_empty() || s.chars().any(|c| c.is_whitespace() || c == '"' || c == '\\')) {
                return Err(format!("delegation.maxScopes: {s:?} is not a scope"));
            }
            for a in &d.subject_audiences {
                if !a.starts_with("https://") || valid_audience(a).is_err() {
                    return Err(format!("delegation.subjectAudiences: {a:?} must be an https URL without a fragment"));
                }
            }
            let mut subject_audiences = d.subject_audiences.clone();
            subject_audiences.sort();
            subject_audiences.dedup();
            Some(Delegation { groups: d.groups.clone(), max_scopes: d.max_scopes.clone(), max_depth, subject_audiences })
        }
    };
    let mut audiences = spec.audiences.clone();
    audiences.sort();
    audiences.dedup();
    Ok((
        NamespacedName { namespace: r.namespace.clone().unwrap_or_else(|| namespace.to_string()), name: r.name.clone() },
        Agent {
            id: agent_id(namespace, name),
            service_accounts,
            spiffe_ids,
            audiences,
            tools: spec.tools.clone(),
            delegation,
            token_ttl_secs,
            certificate_bound: spec.certificate_bound.unwrap_or(false),
            revoked_before,
        },
    ))
}

/// Eviction hook: the Agent is gone.
pub fn forget(store: &ConfigStore, namespace: &str, name: &str) -> bool {
    let key = NamespacedName { namespace: namespace.to_string(), name: name.to_string() };
    let gone = store.remove_and_notify(&store.idp.agents, &key).is_some();
    if gone {
        store.idp.changed.notify_one();
    }
    gone
}

fn store_agent(store: &ConfigStore, key: NamespacedName, state: AgentState) {
    if store.insert_and_notify(&store.idp.agents, key, state) {
        store.idp.changed.notify_one();
    }
}

/// What the store should hold for an Agent and the conditions to report.
/// `None` state: nothing to remember (invalid, or no such IdentityProvider).
pub fn decide(
    store: &ConfigStore,
    spec: &AgentSpec,
    namespace: &str,
    name: &str,
    created: &Option<Time>,
    labels: &std::collections::BTreeMap<String, String>,
    generation: i64,
) -> (Option<AgentState>, Vec<Condition>) {
    let cond = |t: &str, ok: bool, reason: &str, msg: &str| status::build_condition(t, ok, reason, msg, generation);
    let (idp_key, agent) = match validate(spec, namespace, name) {
        Ok(v) => v,
        Err(why) => return (None, vec![cond("Accepted", false, "Invalid", &why)]),
    };
    let Some(idp) = store.idp.providers.get(&idp_key).map(|s| s.clone()) else {
        return (None, super::identity_provider::not_found_conditions(store, &idp_key, generation));
    };
    let deny = |agent: Agent, reason: &str, msg: &str| {
        (Some(AgentState { identity_provider: idp_key.clone(), agent, enabled: false, created: created.clone() }), vec![cond("Accepted", false, reason, msg)])
    };
    if !client_allowed(&idp.allowed_agents, &idp_key.namespace, namespace, labels) {
        return deny(agent, "NotAllowed", &format!("IdentityProvider {idp_key} does not allow Agents from namespace {namespace} (allowedAgents)"));
    }
    if agent.delegation.is_some() && !client_allowed(&idp.allowed_delegation, &idp_key.namespace, namespace, labels) {
        return deny(agent, "NotAllowed", &format!("IdentityProvider {idp_key} does not let Agents in namespace {namespace} act for users (allowedDelegation)"));
    }
    let granted = |id: &str| idp.spiffe_id_prefixes.iter().any(|(ns, prefix)| ns == namespace && id.starts_with(prefix.as_str()));
    if let Some(id) = agent.spiffe_ids.iter().find(|id| !in_namespace(id, namespace) && !granted(id)).cloned() {
        return deny(agent, "NotAllowed", &format!("IdentityProvider {idp_key} does not let Agents in namespace {namespace} claim {id} (workloadCertificates.spiffeIDPrefixes)"));
    }
    let id = agent.id.clone();
    let shared = shared_workloads(store, &idp_key, &agent);
    let enabled = spec.disabled != Some(true);
    let mut conditions = vec![
        cond("Accepted", true, "Accepted", &format!("Registered as {id}")),
        match enabled {
            true => cond("Enabled", true, "Enabled", "tokens are issued"),
            false => cond("Enabled", false, "Disabled", "disabled: no new tokens, and data planes refuse its live ones"),
        },
    ];
    if !shared.is_empty() {
        let msg = format!("{}: any of their pods can log in as this Agent by naming it (client_id); give each Agent its own service account", shared.join("; "));
        conditions.push(cond("WorkloadShared", true, "SharedServiceAccount", &msg));
    }
    if agent.certificate_bound {
        conditions.push(match issuer_requests_client_certificates(store, &idp_key) {
            Ok(()) => cond("ClientCertificates", true, "Requested", "every Gateway listener serving the issuer asks clients for a certificate"),
            Err((reason, msg)) => cond("ClientCertificates", false, reason, &msg),
        });
    }
    let me = NamespacedName { namespace: namespace.to_string(), name: name.to_string() };
    let taken: Vec<String> = subject_audience_holders(store, &idp_key, Some((&me, created, &agent)))
        .into_iter()
        .filter(|(url, holder)| holder.id != agent.id && agent.delegation.as_ref().is_some_and(|d| d.subject_audiences.contains(url)))
        .map(|(url, holder)| format!("{url} is claimed by {}", holder.id))
        .collect();
    if !taken.is_empty() {
        let msg = format!("{}: this Agent cannot exchange tokens for them. Each URL belongs to the oldest Agent that claims it; remove it here or from that Agent", taken.join("; "));
        conditions.push(cond("SubjectAudiences", false, "Conflicted", &msg));
    }
    (Some(AgentState { identity_provider: idp_key, agent, enabled, created: created.clone() }), conditions)
}

/// Which enabled Agent of `idp` each `delegation.subjectAudiences` URL
/// belongs to: the oldest claim, ties by namespace/name. `candidate` is an
/// Agent being decided, counted in place of its stored state.
pub fn subject_audience_holders(
    store: &ConfigStore,
    idp: &NamespacedName,
    candidate: Option<(&NamespacedName, &Option<Time>, &Agent)>,
) -> std::collections::BTreeMap<String, Agent> {
    let stored: Vec<(NamespacedName, Option<Time>, Agent)> = store
        .idp
        .agents
        .iter()
        .filter(|e| e.identity_provider == *idp && e.enabled && candidate.is_none_or(|(k, _, _)| e.key() != k))
        .map(|e| (e.key().clone(), e.created.clone(), e.agent.clone()))
        .collect();
    let all = stored.iter().map(|(k, c, a)| (k, c, a)).chain(candidate);
    let mut holders: std::collections::BTreeMap<String, (NamespacedName, Option<Time>, Agent)> = std::collections::BTreeMap::new();
    for (key, created, agent) in all {
        for url in agent.delegation.iter().flat_map(|d| &d.subject_audiences) {
            let wins = holders.get(url).is_none_or(|(k, c, _)| !crate::policy_types::is_policy_winner(c, k, created, key));
            if wins {
                holders.insert(url.clone(), (key.clone(), created.clone(), agent.clone()));
            }
        }
    }
    holders.into_iter().map(|(url, (_, _, a))| (url, a)).collect()
}

/// Certificate-bound tokens need the client's certificate at the issuer, and
/// a Gateway only asks for one on a port with frontend validation. Checks
/// every HTTPS listener the issuer's HTTPRoute (`idp-<name>`) is bound to;
/// `Err` is the condition's reason and message.
fn issuer_requests_client_certificates(store: &ConfigStore, idp: &NamespacedName) -> Result<(), (&'static str, String)> {
    let route_key = NamespacedName { namespace: idp.namespace.clone(), name: format!("idp-{}", idp.name) };
    let parents = store.routes.http.get(&route_key).map(|r| r.parent_refs.clone()).unwrap_or_default();
    let mut ports = Vec::new();
    for p in parents.iter().filter(|p| p.accepted && p.parent_kind == crate::store::ParentKind::Gateway) {
        let gateway = NamespacedName { namespace: p.gateway_namespace.clone(), name: p.gateway_name.clone() };
        let Some(gw) = store.gw.gateways.get(&gateway) else { continue };
        let bound = gw.listeners.iter().filter(|l| {
            l.protocol == "HTTPS" && p.section_name.as_ref().is_none_or(|s| *s == l.name) && p.port.is_none_or(|port| port == l.port)
        });
        for l in bound {
            ports.push((gateway.clone(), l.port));
        }
    }
    if ports.is_empty() {
        return Err((
            "IssuerNotBound",
            format!("certificateBound: true, but the issuer's HTTPRoute {route_key} is bound to no HTTPS Gateway listener yet, so whether clients are asked for a certificate cannot be checked"),
        ));
    }
    let missing: Vec<String> = ports
        .iter()
        .filter(|(gw, port)| {
            !store.gw.tls.get(gw).is_some_and(|t| matches!(t.frontend_validation_for_port(*port), Some(crate::store::ClientValidationOutcome::Valid(_))))
        })
        .map(|(gw, port)| format!("Gateway {gw} port {port}"))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err((
        "NotRequested",
        format!(
            "certificateBound: true, but {} serves the issuer without client-certificate validation, so the Agent's pods present no certificate and every login is refused with a 401. Set spec.tls.frontend (default, or perPort for that port) on the Gateway",
            missing.join(", ")
        ),
    ))
}

/// Other Agents of the same IdentityProvider that name one of `agent`'s
/// service accounts, as "`<sa>` is also `<agent id>`".
fn shared_workloads(store: &ConfigStore, idp: &NamespacedName, agent: &Agent) -> Vec<String> {
    let mut out: Vec<String> = store
        .idp.agents
        .iter()
        .filter(|o| o.identity_provider == *idp && o.agent.id != agent.id)
        .flat_map(|o| {
            agent
                .service_accounts
                .iter()
                .filter(|sa| o.agent.service_accounts.contains(sa))
                .map(|sa| format!("service account {sa} is also {}", o.agent.id))
                .collect::<Vec<_>>()
        })
        .collect();
    out.sort();
    out
}

pub async fn reconcile_agent(a: Arc<AgentResource>, ctx: Arc<ReconcileContext>) -> Result<Action, ReconcileError> {
    let name = a.metadata.name.clone().ok_or_else(|| ReconcileError::MissingField("metadata.name".into()))?;
    let namespace = a.metadata.namespace.clone().ok_or_else(|| ReconcileError::MissingField("metadata.namespace".into()))?;
    let generation = a.metadata.generation.unwrap_or(0);
    let key = NamespacedName { namespace: namespace.clone(), name: name.clone() };
    let labels = super::oidc_client::namespace_labels(&ctx, &namespace).await;
    let (state, conditions) = decide(&ctx.store, &a.spec, &namespace, &name, &a.metadata.creation_timestamp, &labels, generation);
    match state {
        Some(state) => store_agent(&ctx.store, key, state),
        None => {
            forget(&ctx.store, &namespace, &name);
        }
    }

    let accepted = conditions.iter().any(|c| c.type_ == "Accepted" && c.status == "True");
    let current: Vec<Condition> = a.status.as_ref().map(|s| s.conditions.clone()).unwrap_or_default();
    let current_id = a.status.as_ref().and_then(|s| s.agent_id.clone());
    let desired_id = accepted.then(|| agent_id(&namespace, &name));
    let desired_status = registration_status::<crate::idp_types::Agent>(&namespace, &name, "agentID", desired_id.as_deref(), &conditions);
    let api: Api<AgentResource> = Api::namespaced(ctx.client.clone(), &namespace);
    if current_id != desired_id {
        status::with_write_timeout(
            "Agent status",
            api.patch_status(&name, &kube::api::PatchParams::apply("portus-controller").force(), &kube::api::Patch::Apply(&desired_status)),
        )
        .await?;
    } else {
        status::patch_status_if_changed(&api, &name, desired_status, &current, &conditions).await?;
    }
    Ok(Action::requeue(Duration::from_secs(600)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idp_types::{AgentDelegation, AgentWorkload, IdentityProviderRef};
    use crate::store::{AllowedClientsState, IdentityProviderState};
    use std::collections::BTreeMap;

    fn spec() -> AgentSpec {
        AgentSpec {
            identity_provider_ref: IdentityProviderRef { name: "corp".into(), namespace: Some("portus".into()) },
            workloads: vec![AgentWorkload { service_account: Some("helper".into()), spiffe_id: None, revoked_before: None }],
            audiences: vec!["https://mcp.example.com/mcp".into()],
            ..Default::default()
        }
    }

    fn store_with(agents: AllowedClientsState, delegation: AllowedClientsState) -> ConfigStore {
        let store = ConfigStore::new();
        store.idp.providers.insert(
            NamespacedName { namespace: "portus".into(), name: "corp".into() },
            IdentityProviderState { issuer: "https://login.example.com".into(), allowed_agents: agents, allowed_delegation: delegation, ..Default::default() },
        );
        store
    }

    #[test]
    fn a_valid_agent_is_its_namespace_s_service_accounts_with_defaults() {
        let (idp, a) = validate(&spec(), "apps", "helper").unwrap();
        assert_eq!(idp, NamespacedName { namespace: "portus".into(), name: "corp".into() });
        assert_eq!(a.id, "agent:apps/helper");
        assert_eq!(a.service_accounts, vec!["apps/helper".to_string()], "only service accounts in the Agent's own namespace");
        assert_eq!(a.token_ttl_secs, 300);
        assert!(a.delegation.is_none());
        assert!(!a.certificate_bound, "bearer tokens unless asked");
        let spiffe = |id: &str| AgentWorkload { service_account: None, spiffe_id: Some(id.into()), revoked_before: None };
        let with = AgentSpec { workloads: vec![spiffe("spiffe://example.org/ns/apps/sa/helper"), spiffe("spiffe://example.org/ns/apps/sa/helper")], ..spec() };
        let (_, a) = validate(&with, "apps", "helper").unwrap();
        assert_eq!((a.service_accounts.len(), a.spiffe_ids), (0, vec!["spiffe://example.org/ns/apps/sa/helper".to_string()]));
        for wrong in ["spiffe://example.org/ns/other/sa/helper", "spiffe://example.org/ns/apps/", "spiffe://Example.org/ns/apps/sa/x", "spiffe://example.org/ns/apps/../x", "https://example.org/ns/apps/sa/x", "spiffe:///ns/apps/sa/x"] {
            let e = validate(&AgentSpec { workloads: vec![spiffe(wrong)], ..spec() }, "apps", "helper").unwrap_err();
            assert!(e.contains("SPIFFE"), "{wrong}: {e}");
        }
        let both = AgentWorkload { service_account: Some("helper".into()), spiffe_id: Some("spiffe://example.org/ns/apps/sa/helper".into()), revoked_before: None };
        assert!(validate(&AgentSpec { workloads: vec![both], ..spec() }, "apps", "helper").unwrap_err().contains("exactly one"));
        assert!(validate(&AgentSpec { workloads: vec![AgentWorkload::default()], ..spec() }, "apps", "helper").unwrap_err().contains("exactly one"));
        let bound = AgentSpec { certificate_bound: Some(true), ..spec() };
        assert!(validate(&bound, "apps", "helper").unwrap().1.certificate_bound);
        let mut s = spec();
        s.delegation = Some(AgentDelegation { enabled: true, ..Default::default() });
        assert_eq!(validate(&s, "apps", "helper").unwrap().1.delegation.unwrap().max_depth, 1);
        s.delegation = Some(AgentDelegation { enabled: false, max_depth: Some(9), ..Default::default() });
        assert!(validate(&s, "apps", "helper").unwrap().1.delegation.is_none(), "a disabled delegation block is ignored");
    }

    #[test]
    fn a_revoked_before_cut_off_is_kept_per_spiffe_id_rounded_up_to_the_second() {
        let at = |t: &str| AgentWorkload { service_account: None, spiffe_id: Some("spiffe://example.org/ns/apps/sa/helper".into()), revoked_before: Some(t.into()) };
        let (_, a) = validate(&AgentSpec { workloads: vec![at("2026-12-12T20:31:00Z")], ..spec() }, "apps", "helper").unwrap();
        assert_eq!(a.revoked_before.get("spiffe://example.org/ns/apps/sa/helper"), Some(&1_797_107_460));
        let (_, a) = validate(&AgentSpec { workloads: vec![at("2026-12-12T20:31:00.2Z"), at("2026-12-12T20:30:00Z")], ..spec() }, "apps", "helper").unwrap();
        assert_eq!(a.tokens_revoked_before(), Some(1_797_107_461), "a fraction rounds up; the later of two entries for one id wins");
        assert!(validate(&AgentSpec { workloads: vec![at("yesterday")], ..spec() }, "apps", "helper").unwrap_err().contains("RFC 3339"));
        let sa = AgentWorkload { service_account: Some("helper".into()), spiffe_id: None, revoked_before: Some("2026-12-12T20:31:00Z".into()) };
        assert!(validate(&AgentSpec { workloads: vec![sa], ..spec() }, "apps", "helper").unwrap_err().contains("spiffeID"));
        assert!(validate(&spec(), "apps", "helper").unwrap().1.revoked_before.is_empty());
    }

    #[test]
    fn invalid_agents_are_refused_with_the_reason() {
        let bad = |f: &dyn Fn(&mut AgentSpec)| {
            let mut s = spec();
            f(&mut s);
            validate(&s, "apps", "helper").unwrap_err()
        };
        assert!(bad(&|s| s.workloads.clear()).contains("workloads"));
        assert!(bad(&|s| s.workloads[0].service_account = Some("Bad_Name".into())).contains("service account"));
        assert!(bad(&|s| s.audiences.clear()).contains("audiences"));
        assert!(bad(&|s| s.audiences = vec!["mcp".into()]).contains("absolute URI"));
        assert!(bad(&|s| s.audiences = vec!["https://x.example.com/#f".into()]).contains("fragment"));
        assert!(bad(&|s| s.audiences = vec!["agent:apps".into()]).contains("agent:<namespace>/<name>"));
        assert!(validate(&AgentSpec { audiences: vec!["agent:apps/other".into()], ..spec() }, "apps", "helper").is_ok());
        assert!(bad(&|s| s.token_ttl = Some("2h".into())).contains("tokenTTL"));
        assert!(bad(&|s| s.delegation = Some(AgentDelegation { enabled: true, max_depth: Some(6), ..Default::default() })).contains("maxDepth"));
        assert!(bad(&|s| s.delegation = Some(AgentDelegation { enabled: true, max_scopes: vec!["a b".into()], ..Default::default() })).contains("maxScopes"));
        assert!(bad(&|s| s.identity_provider_ref.name.clear()).contains("identityProviderRef"));
        for wrong in ["http://hub.example.com/mcp", "agent:apps/other", "https://hub.example.com/mcp#f", "/mcp"] {
            let e = bad(&|s| s.delegation = Some(AgentDelegation { enabled: true, subject_audiences: vec![wrong.into()], ..Default::default() }));
            assert!(e.contains("subjectAudiences") && e.contains("https URL"), "{wrong}: {e}");
        }
    }

    #[test]
    fn a_subject_audience_belongs_to_the_oldest_agent_that_claims_it() {
        use k8s_openapi::jiff::Timestamp;
        let labels = BTreeMap::new();
        let store = store_with(AllowedClientsState::All, AllowedClientsState::All);
        let idp = NamespacedName { namespace: "portus".into(), name: "corp".into() };
        if let Some(mut p) = store.idp.providers.get_mut(&idp) {
            p.provider = Some(Default::default());
        }
        let at = |secs: i64| Some(Time(Timestamp::from_second(secs).unwrap()));
        let claiming = |sa: &str, urls: &[&str]| AgentSpec {
            workloads: vec![AgentWorkload { service_account: Some(sa.into()), spiffe_id: None, revoked_before: None }],
            delegation: Some(AgentDelegation { enabled: true, subject_audiences: urls.iter().map(|u| u.to_string()).collect(), ..Default::default() }),
            ..spec()
        };
        let mcp = "https://hub.example.com/mcp";
        let sent = |store: &ConfigStore| -> Vec<(String, Vec<String>)> {
            super::super::identity_provider::build_config(store).providers[0].agents.iter().map(|a| (a.id.clone(), a.delegation.clone().unwrap_or_default().subject_audiences)).collect()
        };
        let put = |name: &str, spec: &AgentSpec, created: &Option<Time>| {
            let (state, conds) = decide(&store, spec, "apps", name, created, &labels, 1);
            store.idp.agents.insert(NamespacedName { namespace: "apps".into(), name: name.into() }, state.unwrap());
            conds.into_iter().find(|c| c.type_ == "SubjectAudiences")
        };

        assert!(put("hub", &claiming("hub", &[mcp]), &at(100)).is_none());
        let late = put("late", &claiming("late", &[mcp, "https://late.example.com/mcp"]), &at(200)).expect("a conflict is reported");
        assert_eq!((late.status.as_str(), late.reason.as_str()), ("False", "Conflicted"));
        assert!(late.message.contains("https://hub.example.com/mcp is claimed by agent:apps/hub"), "{}", late.message);
        assert_eq!(
            sent(&store),
            vec![("agent:apps/hub".into(), vec![mcp.to_string()]), ("agent:apps/late".into(), vec!["https://late.example.com/mcp".to_string()])],
            "portus-idp sees the URL on its holder only"
        );

        let older = put("older", &claiming("older", &[mcp]), &at(50));
        assert!(older.is_none(), "an older claim wins even when it arrives later");
        assert_eq!(sent(&store)[0], ("agent:apps/hub".into(), vec![]), "{:?}", sent(&store));

        store.idp.agents.remove(&NamespacedName { namespace: "apps".into(), name: "older".into() });
        assert_eq!(sent(&store)[0], ("agent:apps/hub".into(), vec![mcp.to_string()]), "the URL goes back when the holder goes");
    }

    #[test]
    fn agents_need_allowed_agents_and_delegation_needs_allowed_delegation() {
        let labels = BTreeMap::new();
        let none = store_with(AllowedClientsState::None, AllowedClientsState::None);
        let (state, conds) = decide(&none, &spec(), "apps", "helper", &None, &labels, 1);
        let state = state.expect("remembered so its live tokens are refused");
        assert!(!state.enabled);
        assert_eq!((conds[0].status.as_str(), conds[0].reason.as_str()), ("False", "NotAllowed"));

        let agents_only = store_with(AllowedClientsState::All, AllowedClientsState::None);
        let (state, conds) = decide(&agents_only, &spec(), "apps", "helper", &None, &labels, 1);
        assert!(state.unwrap().enabled);
        assert_eq!(conds[0].status, "True");
        let mut delegating = spec();
        delegating.delegation = Some(AgentDelegation { enabled: true, ..Default::default() });
        let (state, conds) = decide(&agents_only, &delegating, "apps", "helper", &None, &labels, 1);
        assert!(!state.unwrap().enabled);
        assert!(conds[0].message.contains("allowedDelegation"));

        let both = store_with(AllowedClientsState::All, AllowedClientsState::All);
        assert!(decide(&both, &delegating, "apps", "helper", &None, &labels, 1).0.unwrap().enabled);
    }

    #[test]
    fn spiffe_ids_outside_ns_need_a_prefix_the_identity_provider_grants_the_namespace() {
        let labels = BTreeMap::new();
        let site = |id: &str| AgentSpec { workloads: vec![AgentWorkload { service_account: None, spiffe_id: Some(id.into()), revoked_before: None }], ..spec() };
        let site_a = site("spiffe://agentkit.qumulo.com/site/a");
        assert!(validate(&site_a, "agentkit", "site-a").is_ok(), "well-formed outside /ns/: admitted, then checked against the grants");
        for other_ns in ["spiffe://agentkit.qumulo.com/ns/other/sa/x", "spiffe://agentkit.qumulo.com/ns"] {
            assert!(validate(&site(other_ns), "agentkit", "x").unwrap_err().contains("SPIFFE"), "{other_ns}: another namespace's ids are never claimable");
        }

        let store = store_with(AllowedClientsState::All, AllowedClientsState::None);
        let (state, conds) = decide(&store, &site_a, "agentkit", "site-a", &None, &labels, 1);
        assert!(!state.expect("remembered so its live tokens are refused").enabled, "no grant: denied");
        assert_eq!((conds[0].status.as_str(), conds[0].reason.as_str()), ("False", "NotAllowed"));
        assert!(conds[0].message.contains("spiffeIDPrefixes") && conds[0].message.contains("site/a"), "{}", conds[0].message);

        let key = NamespacedName { namespace: "portus".into(), name: "corp".into() };
        store.idp.providers.alter(&key, |_, mut idp| {
            idp.spiffe_id_prefixes = vec![("agentkit".into(), "spiffe://agentkit.qumulo.com/site/".into())];
            idp
        });
        let (state, conds) = decide(&store, &site_a, "agentkit", "site-a", &None, &labels, 1);
        assert!(state.unwrap().enabled, "granted to its namespace: {}", conds[0].message);
        let mixed = AgentSpec { workloads: [site_a.workloads.clone(), site("spiffe://agentkit.qumulo.com/ns/agentkit/sa/expert").workloads].concat(), ..spec() };
        assert!(decide(&store, &mixed, "agentkit", "both", &None, &labels, 1).0.unwrap().enabled, "its own namespace's ids still need no grant");

        assert!(!decide(&store, &site_a, "apps", "site-a", &None, &labels, 1).0.unwrap().enabled, "the grant is for agentkit only");
        for outside in ["spiffe://agentkit.qumulo.com/sites/a", "spiffe://other.example/site/a", "spiffe://agentkit.qumulo.com/hub"] {
            let (state, _) = decide(&store, &site(outside), "agentkit", "x", &None, &labels, 1);
            assert!(!state.unwrap().enabled, "{outside}: not under the granted prefix");
        }
    }

    #[test]
    fn agents_sharing_a_service_account_say_so() {
        let labels = BTreeMap::new();
        let store = store_with(AllowedClientsState::All, AllowedClientsState::None);
        let (state, conds) = decide(&store, &spec(), "apps", "helper", &None, &labels, 1);
        assert!(conds.iter().all(|c| c.type_ != "WorkloadShared"), "alone: no condition");
        store.idp.agents.insert(NamespacedName { namespace: "apps".into(), name: "helper".into() }, state.unwrap());
        let (_, conds) = decide(&store, &spec(), "apps", "other", &None, &labels, 1);
        let shared = conds.iter().find(|c| c.type_ == "WorkloadShared").expect("condition");
        assert_eq!((shared.status.as_str(), shared.reason.as_str()), ("True", "SharedServiceAccount"));
        assert!(shared.message.contains("apps/helper is also agent:apps/helper"), "{}", shared.message);
        let (_, conds) = decide(&store, &spec(), "apps", "helper", &None, &labels, 1);
        assert!(conds.iter().all(|c| c.type_ != "WorkloadShared"), "an Agent does not share with itself");
    }

    #[test]
    fn a_disabled_agent_is_accepted_but_not_enabled_and_a_missing_provider_forgets_it() {
        let labels = BTreeMap::new();
        let store = store_with(AllowedClientsState::All, AllowedClientsState::None);
        let (state, conds) = decide(&store, &AgentSpec { disabled: Some(true), ..spec() }, "apps", "helper", &None, &labels, 1);
        assert!(!state.unwrap().enabled);
        assert_eq!(conds.iter().map(|c| (c.type_.as_str(), c.status.as_str())).collect::<Vec<_>>(), [("Accepted", "True"), ("Enabled", "False")]);
        let mut elsewhere = spec();
        elsewhere.identity_provider_ref.name = "nope".into();
        let (state, conds) = decide(&store, &elsewhere, "apps", "helper", &None, &labels, 1);
        assert!(state.is_none());
        assert_eq!(conds.iter().map(|c| (c.type_.as_str(), c.status.as_str(), c.reason.as_str())).collect::<Vec<_>>(), [("Accepted", "False", "IdentityProviderNotFound"), ("ResolvedRefs", "False", "IdentityProviderNotFound")]);
        assert_eq!(conds[1].message, "identityProviderRef names IdentityProvider portus/nope, which does not exist or is not accepted; accepted IdentityProviders: portus/corp. The ref names an IdentityProvider object (kubectl get identityproviders -A), not the portus-idp Deployment");
    }

    #[test]
    fn a_certificate_bound_agent_says_whether_the_issuer_s_gateway_asks_for_client_certificates() {
        use crate::store::{AllowedRoutesState, ClientValidationOutcome, ClientValidationRefs, GatewayState, GatewayTlsState, HTTPRouteState, ListenerState, ParentKind, ParentRefState};
        let labels = BTreeMap::new();
        let store = store_with(AllowedClientsState::All, AllowedClientsState::None);
        let bound = AgentSpec { certificate_bound: Some(true), ..spec() };
        let condition = |s: &AgentSpec| decide(&store, s, "apps", "helper", &None, &labels, 1).1.into_iter().find(|c| c.type_ == "ClientCertificates").map(|c| (c.status, c.reason, c.message));
        assert_eq!(condition(&spec()), None, "bearer tokens need no client certificate");
        let (status, reason, message) = condition(&bound).unwrap();
        assert_eq!((status.as_str(), reason.as_str()), ("False", "IssuerNotBound"));
        assert_eq!(message, "certificateBound: true, but the issuer's HTTPRoute portus/idp-corp is bound to no HTTPS Gateway listener yet, so whether clients are asked for a certificate cannot be checked");

        let gw = NamespacedName { namespace: "portus".into(), name: "shared".into() };
        let listener = |name: &str, port: u16, protocol: &str| ListenerState {
            filters: Vec::new(),
            name: name.into(),
            port,
            protocol: protocol.into(),
            hostname: None,
            accepted: true,
            conflicted: false,
            resolved_refs: true,
            allowed_routes: AllowedRoutesState { namespaces_from: "Same".into(), namespace_selector: None, kinds: None },
            tls_cert_refs: Vec::new(),
            tls_mode: None,
        };
        store.gw.gateways.insert(gw.clone(), GatewayState { name: "shared".into(), namespace: "portus".into(), listeners: vec![listener("http", 80, "HTTP"), listener("https", 443, "HTTPS"), listener("admin", 8443, "HTTPS")], ..Default::default() });
        let parent = ParentRefState { parent_kind: ParentKind::Gateway, gateway_namespace: "portus".into(), gateway_name: "shared".into(), section_name: Some("https".into()), port: None, accepted: true, resolved_refs: true, reject_reason: None };
        store.routes.http.insert(NamespacedName { namespace: "portus".into(), name: "idp-corp".into() }, HTTPRouteState { namespace: "portus".into(), hostnames: vec!["login.example.com".into()], parent_refs: vec![parent], rules: Vec::new(), generation: 1, creation_timestamp: None });
        let (status, reason, message) = condition(&bound).unwrap();
        assert_eq!((status.as_str(), reason.as_str()), ("False", "NotRequested"));
        assert_eq!(message, "certificateBound: true, but Gateway portus/shared port 443 serves the issuer without client-certificate validation, so the Agent's pods present no certificate and every login is refused with a 401. Set spec.tls.frontend (default, or perPort for that port) on the Gateway");

        let valid = ClientValidationOutcome::Valid(ClientValidationRefs { ca_config_maps: vec![], mode: "AllowValidOnly".into(), ref_error: None });
        store.gw.tls.insert(gw.clone(), GatewayTlsState { frontend_per_port: [(8443, valid.clone())].into_iter().collect(), ..Default::default() });
        assert_eq!(condition(&bound).unwrap().1, "NotRequested", "validation on another port does not count");
        store.gw.tls.insert(gw, GatewayTlsState { frontend_default: Some(valid), ..Default::default() });
        let (status, reason, _) = condition(&bound).unwrap();
        assert_eq!((status.as_str(), reason.as_str()), ("True", "Requested"));
    }

    #[test]
    fn only_enabled_agents_reach_portus_idp() {
        use super::super::identity_provider::build_config;
        let store = store_with(AllowedClientsState::All, AllowedClientsState::None);
        let idp = NamespacedName { namespace: "portus".into(), name: "corp".into() };
        store.idp.providers.alter(&idp, |_, mut s| {
            s.provider = Some(portus_types::idp::Provider { key: "portus/corp".into(), ..Default::default() });
            s
        });
        let labels = BTreeMap::new();
        for (name, disabled) in [("on", None), ("off", Some(true))] {
            let (state, _) = decide(&store, &AgentSpec { disabled, ..spec() }, "apps", name, &None, &labels, 1);
            store_agent(&store, NamespacedName { namespace: "apps".into(), name: name.into() }, state.unwrap());
        }
        let config = build_config(&store);
        assert_eq!(config.providers[0].agents.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(), ["agent:apps/on"]);
    }
}
