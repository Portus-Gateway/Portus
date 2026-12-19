//! Shared generic functions for policy conflict resolution.
//!
//! All policy reconcilers use the same conflict resolution algorithm:
//! oldest creation timestamp wins, with namespace/name tiebreaking.
//! This module provides generic `resolve_conflicts` and `find_winner_key`
//! functions that work with any DashMap of types implementing `PolicyState`.

use crate::policy_types::is_policy_winner;
use crate::reconcilers::ReconcileError;
use crate::store::{ConfigStore, Event, NamespacedName, PolicyTargetKey};
use dashmap::DashMap;
use std::collections::HashMap;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, ObjectMeta, Time};

/// Run a policy's store update and publish [`Event::Policy`] if the stored
/// state changed (including appearing or disappearing), so siblings on the
/// same target re-evaluate their conflict status. An unchanged reconcile
/// publishes nothing, which is what stops siblings re-triggering each other.
pub fn reconcile_publishing<S, F>(
    store: &ConfigStore,
    policies: &DashMap<NamespacedName, S>,
    kind: &'static str,
    meta: &ObjectMeta,
    reconcile: F,
) -> Result<Vec<Condition>, ReconcileError>
where
    S: PolicyState + PartialEq,
    F: FnOnce() -> Result<Vec<Condition>, ReconcileError>,
{
    let key = NamespacedName {
        namespace: meta.namespace.clone().unwrap_or_default(),
        name: meta.name.clone().unwrap_or_default(),
    };
    let before = policies.get(&key).map(|s| s.clone());
    let conditions = reconcile()?;
    let after = policies.get(&key).map(|s| s.clone());
    if before != after
        && let Some(target) = after.as_ref().or(before.as_ref()).map(|s| s.target().clone())
    {
        store.publish(Event::Policy { kind, key, target });
    }
    Ok(conditions)
}

/// Trait implemented by all policy state structs in the ConfigStore.
///
/// Provides the common fields needed for conflict resolution:
/// target key, creation timestamp, and accepted flag.
pub trait PolicyState: Clone {
    fn target(&self) -> &PolicyTargetKey;
    fn creation_timestamp(&self) -> &Option<Time>;
    fn accepted(&self) -> bool;
    fn set_accepted(&mut self, v: bool);
}

/// Evaluate all policies in the given DashMap that target the same resource
/// and set accepted flags. Oldest creation timestamp wins; ties broken
/// alphabetically by namespace/name.
pub fn resolve_conflicts<S: PolicyState>(
    current_key: &NamespacedName,
    target: &PolicyTargetKey,
    policies: &DashMap<NamespacedName, S>,
) {
    // Collect all policies targeting the same resource
    let mut contenders: Vec<(NamespacedName, Option<Time>)> = Vec::new();

    for entry in policies.iter() {
        let t = entry.value().target();
        if t.group == target.group
            && t.kind == target.kind
            && t.namespace == target.namespace
            && t.name == target.name
            && t.section_name == target.section_name
        {
            contenders.push((
                entry.key().clone(),
                entry.value().creation_timestamp().clone(),
            ));
        }
    }

    if contenders.len() <= 1 {
        // No conflict -- ensure the single policy is accepted
        if let Some(mut entry) = policies.get_mut(current_key) {
            entry.set_accepted(true);
        }
        return;
    }

    // Find the winner (oldest timestamp, tiebreak by key)
    let mut winner_key = contenders[0].0.clone();
    let mut winner_ts = contenders[0].1.clone();

    for (key, ts) in &contenders[1..] {
        if !is_policy_winner(&winner_ts, &winner_key, ts, key) {
            winner_key = key.clone();
            winner_ts = ts.clone();
        }
    }

    // Update accepted flags
    for (key, _) in &contenders {
        if let Some(mut entry) = policies.get_mut(key) {
            entry.set_accepted(*key == winner_key);
        }
    }
}

/// Find the winning (accepted) policy key for a given target, excluding
/// the specified key. Used to build conflict messages.
pub fn find_winner_key<S: PolicyState>(
    target: &PolicyTargetKey,
    exclude: &NamespacedName,
    policies: &DashMap<NamespacedName, S>,
) -> Option<NamespacedName> {
    for entry in policies.iter() {
        let t = entry.value().target();
        if t.group == target.group
            && t.kind == target.kind
            && t.namespace == target.namespace
            && t.name == target.name
            && t.section_name == target.section_name
            && entry.value().accepted()
            && entry.key() != exclude
        {
            return Some(entry.key().clone());
        }
    }
    None
}

/// The data of the Secret an auth policy (`kind`, in `policy_namespace`)
/// names, or why it cannot be used. A Secret in another namespace needs a
/// ReferenceGrant; the compiler calls this on every compile, so deleting the
/// grant closes the route without the policy changing.
pub fn auth_secret(
    store: &ConfigStore,
    kind: &str,
    policy_namespace: &str,
    secret_namespace: &str,
    secret_name: &str,
) -> Result<HashMap<String, String>, (&'static str, String)> {
    if secret_namespace != policy_namespace
        && !super::is_reference_allowed_from(&store.reference_grants, "portus-gateway.dev", policy_namespace, kind, secret_namespace, "Secret", Some(secret_name))
    {
        return Err((
            "RefNotPermitted",
            format!("Secret {secret_namespace}/{secret_name} is in another namespace and no ReferenceGrant there permits {kind} from {policy_namespace}; every request is refused (401) until one does"),
        ));
    }
    let key = NamespacedName { namespace: secret_namespace.to_string(), name: secret_name.to_string() };
    match store.referenced.secrets.get(&key) {
        Some(secret) => Ok(secret.data.clone()),
        None => Err(("InvalidSecret", format!("Secret {secret_namespace}/{secret_name} not found; every request is refused (401) until it exists"))),
    }
}

/// `ResolvedRefs` for an auth policy's Secret (see [`auth_secret`]).
pub fn secret_condition(store: &ConfigStore, kind: &str, policy_namespace: &str, secret_namespace: &str, secret_name: &str, generation: i64) -> Condition {
    match auth_secret(store, kind, policy_namespace, secret_namespace, secret_name) {
        Ok(_) => crate::status::build_condition("ResolvedRefs", true, "ResolvedRefs", "Secret reference resolved", generation),
        Err((reason, message)) => crate::status::build_condition("ResolvedRefs", false, reason, &message, generation),
    }
}

/// Route authentication kinds, highest precedence first: a route takes the
/// first that applies to it (the compiler's order).
pub const AUTH_PRECEDENCE: [&str; 3] = ["BasicAuthPolicy", "APIKeyAuthPolicy", "JWTAuthPolicy"];

/// Whether policies of kind `a` take precedence over kind `b` on a route.
pub fn outranks(a: &str, b: &str) -> bool {
    let rank = |k: &str| AUTH_PRECEDENCE.iter().position(|p| *p == k);
    matches!((rank(a), rank(b)), (Some(a), Some(b)) if a < b)
}

/// The attached policy of a higher-precedence authentication kind that wins
/// over a `kind` policy on `target`, as "Kind namespace/name on <where>":
/// one on the same target, or for a route target, one on a Gateway the route
/// is served on (the compiler applies the higher kind first, whatever level
/// it targets).
pub fn shadowed_by(store: &ConfigStore, kind: &str, target: &PolicyTargetKey) -> Option<String> {
    fn find<S: PolicyState>(map: &DashMap<NamespacedName, S>, covers: impl Fn(&PolicyTargetKey) -> bool) -> Option<NamespacedName> {
        map.iter().find(|e| e.value().accepted() && covers(e.value().target())).map(|e| e.key().clone())
    }
    let gateways = route_gateways(store, target);
    // A Gateway policy with a sectionName covers the route only where the
    // route is served on that listener.
    let on_gateway = |t: &PolicyTargetKey| {
        t.kind == "Gateway"
            && gateways.iter().any(|(ns, name, listeners)| {
                t.namespace == *ns && t.name == *name && t.section_name.as_ref().is_none_or(|s| listeners.contains(s))
            })
    };
    let higher = [
        ("BasicAuthPolicy", find(&store.policies.basic_auth_policies, |t| t == target), find(&store.policies.basic_auth_policies, on_gateway)),
        ("APIKeyAuthPolicy", find(&store.policies.api_key_auth_policies, |t| t == target), find(&store.policies.api_key_auth_policies, on_gateway)),
    ];
    higher.into_iter().filter(|(k, ..)| outranks(k, kind)).find_map(|(k, same, gateway)| match (same, gateway) {
        (Some(key), _) => Some(format!("{k} {key} on the same target")),
        (None, Some(key)) => Some(format!("{k} {key} on a Gateway this route is served on")),
        (None, None) => None,
    })
}

/// For an HTTPRoute or GRPCRoute target: each Gateway it is attached to, with
/// the names of the listeners it is served on there (none through a
/// ListenerSet, whose listeners no Gateway sectionName names).
fn route_gateways(store: &ConfigStore, target: &PolicyTargetKey) -> Vec<(String, String, Vec<String>)> {
    let key = NamespacedName { namespace: target.namespace.clone(), name: target.name.clone() };
    let parents = match target.kind.as_str() {
        "HTTPRoute" => store.routes.http_routes.get(&key).map(|r| r.parent_refs.clone()),
        "GRPCRoute" => store.routes.grpc_routes.get(&key).map(|r| r.parent_refs.clone()),
        _ => None,
    };
    parents
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| {
            let parent = NamespacedName { namespace: p.gateway_namespace.clone(), name: p.gateway_name.clone() };
            match p.parent_kind {
                crate::store::ParentKind::Gateway => {
                    let listeners = store.gw.gateways.get(&parent)?.listeners.iter()
                        .map(|l| l.name.clone())
                        .filter(|l| p.section_name.as_ref().is_none_or(|s| s == l))
                        .collect();
                    Some((parent.namespace, parent.name, listeners))
                }
                crate::store::ParentKind::ListenerSet => {
                    let gw = store.gw.listener_sets.get(&parent)?.parent_gateway.clone();
                    Some((gw.namespace, gw.name, Vec::new()))
                }
            }
        })
        .collect()
}

/// `Accepted=False, Conflicted` for a policy another authentication kind
/// shadows on its target (see [`shadowed_by`]).
pub fn shadowed_condition(winner: &str, generation: i64) -> Condition {
    crate::status::build_condition(
        "Accepted",
        false,
        "Conflicted",
        &format!("{winner} takes precedence (a route takes one of BasicAuthPolicy, APIKeyAuthPolicy, JWTAuthPolicy, in that order); this policy is not applied there"),
        generation,
    )
}

/// Request headers an auth policy may not set on the backend request: the
/// client's credentials, routing and framing headers.
pub const RESERVED_HEADERS: &[&str] = &[
    "authorization", "host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer",
    "keep-alive", "proxy-connection", "proxy-authorization",
];

/// An absolute http(s) URL with a host.
pub fn is_http_url(s: &str) -> bool {
    s.strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/') && !rest.contains(char::is_whitespace))
}

/// Whether `path` can start the path of an authorization check request: it
/// begins with `/` and holds only RFC 3986 path and query characters, all of
/// which the data plane's URI parser takes. A path that fails here would fail
/// every request that uses it.
pub fn is_uri_path(path: &str) -> bool {
    path.starts_with('/') && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@%/?".contains(&b))
}

/// RFC 9110 token characters.
pub fn is_header_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}


